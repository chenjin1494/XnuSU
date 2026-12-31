/* SPDX-License-Identifier: MIT
 * xnusu - Native arm64e CLI for managing XnuSU allowlist, modules, overlays, and Safe Mode.
 */
#include "../daemon/app_scan.h"
#include "../daemon/backup_diag.h"
#include "../daemon/kctl_client.h"
#include "../daemon/mod_pkg.h"
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *g_root = XNUSU_ROOT;

static void make_path(char out[PATH_MAX], const char *rel) {
    snprintf(out, PATH_MAX, "%s/%s", g_root, rel);
}

static uint32_t parse_profile_csv(const char *csv, bool *ok) {
    *ok = true;
    uint32_t mask = 0;
    if (!csv || csv[0] == '\0') return XNUSU_PROF_DEFAULT_ROOT;
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", csv);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
        if (strcmp(tok, "root") == 0) mask |= XNUSU_PROF_ROOT;
        else if (strcmp(tok, "module") == 0) mask |= XNUSU_PROF_MODULE_VIEW;
        else if (strcmp(tok, "tweak") == 0) mask |= XNUSU_PROF_TWEAK_INJECT;
        else if (strcmp(tok, "full-fs") == 0) mask |= XNUSU_PROF_FULL_FS;
        else if (strcmp(tok, "no-sandbox") == 0) mask |= XNUSU_PROF_NO_SANDBOX;
        else if (strcmp(tok, "platform") == 0) mask |= XNUSU_PROF_PLATFORM_BIN;
        else if (strcmp(tok, "manager") == 0) mask |= XNUSU_PROF_MANAGER;
        else if (strcmp(tok, "net-exempt") == 0) mask |= XNUSU_PROF_NET_EXEMPT;
        else { *ok = false; return 0; }
    }
    return mask;
}

static void notify_daemon_reload(void) {
    char pfile[PATH_MAX];
    make_path(pfile, "var/run/xnusud.pid");
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(pfile, 64, &buf, &len) == XNUSU_ERR_OK) {
        char tmp[64];
        size_t n = len < sizeof(tmp) - 1u ? len : sizeof(tmp) - 1u;
        memcpy(tmp, buf, n);
        tmp[n] = '\0';
        free(buf);
        long pid = strtol(tmp, NULL, 10);
        if (pid > 1) (void)kill((pid_t)pid, SIGUSR1);
    }
}

static int load_allow(xnusu_policy_table_t *tbl) {
    xnusu_policy_init(tbl);
    char path[PATH_MAX];
    make_path(path, "allowlist.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(path, 256 * 1024, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) return XNUSU_ERR_OK;
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_decode_allowlist(buf, len, tbl);
    free(buf);
    return rc;
}

static int save_and_sync_allow(const xnusu_policy_table_t *tbl) {
    char path[PATH_MAX];
    make_path(path, "allowlist.bin");
    (void)xnusu_fs_mkdir_p(g_root, 0700);
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_encode_allowlist(tbl, &buf, &len);
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_fs_write_atomic(path, buf, len, 0600);
    if (rc == XNUSU_ERR_OK && len <= XNUSU_MAX_PAYLOAD) {
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
            (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_ALLOWLIST, buf, len, NULL, NULL, 0, NULL);
            xnusu_kctl_close(&kc);
        }
    }
    free(buf);
    notify_daemon_reload();
    return rc;
}

static int cmd_status(void) {
    char spath[PATH_MAX], safe_path[PATH_MAX];
    make_path(spath, "state.bin");
    make_path(safe_path, ".safe_mode");

    xnusu_recovery_state_t st;
    xnusu_recovery_init(&st);
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(spath, 4096, &buf, &len) == XNUSU_ERR_OK) {
        (void)xnusu_decode_recovery_state(buf, len, &st);
        free(buf);
    }

    xnusu_policy_table_t allow;
    (void)load_allow(&allow);

    printf("root=%s\n", g_root);
    printf("safe_mode=%s reason=%u boot_attempts=%u manual_file=%s\n",
           st.safe_mode_active ? "ON" : "OFF", st.safe_mode_reason, st.boot_attempts,
           access(safe_path, F_OK) == 0 ? "present" : "absent");
    printf("allowlist_rules=%u\n", allow.rule_count);

    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
        xnusu_status_resp_t resp;
        size_t rlen = 0;
        memset(&resp, 0, sizeof(resp));
        if (xnusu_kctl_call(&kc, XNUSU_CMD_STATUS, NULL, 0, NULL, (uint8_t *)&resp, sizeof(resp), &rlen) == XNUSU_ERR_OK &&
            rlen == sizeof(resp)) {
            printf("kernel=connected proto=%u enabled=%u safe=%u rules=%u overlays=%u sessions=%u grants=%llu denies=%llu injects=%llu ovhits=%llu\n",
                   resp.proto_version, resp.enabled, resp.safe_mode_active,
                   resp.rule_count, resp.overlay_count, resp.session_count,
                   (unsigned long long)resp.grant_count, (unsigned long long)resp.deny_count,
                   (unsigned long long)resp.inject_count, (unsigned long long)resp.overlay_hit_count);
        } else {
            printf("kernel=error\n");
        }
        xnusu_kctl_close(&kc);
    } else {
        printf("kernel=offline\n");
    }
    return 0;
}

static int cmd_allow(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xnusu allow {list | add ... | del <id>}\n");
        return 1;
    }
    xnusu_policy_table_t tbl;
    int rc = load_allow(&tbl);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "xnusu: failed to load allowlist (rc=%d)\n", rc);
        return 1;
    }
    if (strcmp(argv[0], "list") == 0) {
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_allow_rule_t *r = &tbl.rules[i];
            char hex[XNUSU_CDHASH_LEN * 2 + 1];
            xnusu_bytes_to_hex(r->cdhash, XNUSU_CDHASH_LEN, hex);
            printf("id=%u enabled=%u mode=%u profile=0x%x path=%s cdhash=%s sid=%s team=%s note=%s\n",
                   r->rule_id, r->enabled, r->match_mode, r->profile,
                   r->exec_path, hex, r->signing_id, r->team_id, r->note);
        }
        return 0;
    }
    if (strcmp(argv[0], "del") == 0 && argc >= 2) {
        uint32_t id = (uint32_t)strtoul(argv[1], NULL, 10);
        rc = xnusu_policy_remove_rule(&tbl, id);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: remove rule %u failed (rc=%d)\n", id, rc);
            return 1;
        }
        return save_and_sync_allow(&tbl) == XNUSU_ERR_OK ? 0 : 1;
    }
    if (strcmp(argv[0], "add") == 0) {
        xnusu_allow_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.match_mode = XNUSU_MATCH_CDHASH;
        r.profile = XNUSU_PROF_DEFAULT_ROOT;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
                r.rule_id = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) {
                snprintf(r.exec_path, sizeof(r.exec_path), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
                const char *m = argv[++i];
                if (strcmp(m, "cdhash") == 0) r.match_mode = XNUSU_MATCH_CDHASH;
                else if (strcmp(m, "signing-id") == 0) r.match_mode = XNUSU_MATCH_SIGNING_ID;
                else if (strcmp(m, "team-id") == 0) r.match_mode = XNUSU_MATCH_TEAM_ID;
                else { fprintf(stderr, "xnusu: invalid --mode %s\n", m); return 1; }
            } else if (strcmp(argv[i], "--cdhash") == 0 && i + 1 < argc) {
                if (xnusu_hex_to_bytes(argv[++i], r.cdhash, XNUSU_CDHASH_LEN) != 0) {
                    fprintf(stderr, "xnusu: --cdhash must be 40 hex chars\n");
                    return 1;
                }
            } else if (strcmp(argv[i], "--signing-id") == 0 && i + 1 < argc) {
                snprintf(r.signing_id, sizeof(r.signing_id), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--team-id") == 0 && i + 1 < argc) {
                snprintf(r.team_id, sizeof(r.team_id), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) {
                bool ok = false;
                r.profile = parse_profile_csv(argv[++i], &ok);
                if (!ok) { fprintf(stderr, "xnusu: invalid --profile entry\n"); return 1; }
            } else if (strcmp(argv[i], "--note") == 0 && i + 1 < argc) {
                snprintf(r.note, sizeof(r.note), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--disable") == 0) {
                r.enabled = 0;
            } else {
                fprintf(stderr, "xnusu: unknown arg %s\n", argv[i]);
                return 1;
            }
        }
        rc = xnusu_policy_upsert_rule(&tbl, &r);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: invalid rule (rc=%d)\n", rc);
            return 1;
        }
        rc = save_and_sync_allow(&tbl);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: save failed (rc=%d)\n", rc);
            return 1;
        }
        printf("ok rule_id=%u\n", r.rule_id);
        return 0;
    }
    fprintf(stderr, "xnusu: unknown allow subcommand %s\n", argv[0]);
    return 1;
}

static int cmd_module(int argc, char **argv) {
    char mroot[PATH_MAX];
    make_path(mroot, "modules");
    if (argc < 1 || strcmp(argv[0], "list") == 0) {
        DIR *dp = opendir(mroot);
        if (!dp) return 0;
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] == '.' || !xnusu_module_id_valid(de->d_name)) continue;
            char prop[PATH_MAX], dis[PATH_MAX], rm[PATH_MAX];
            snprintf(prop, sizeof(prop), "%s/%s/module.prop", mroot, de->d_name);
            snprintf(dis, sizeof(dis), "%s/%s/disable", mroot, de->d_name);
            snprintf(rm, sizeof(rm), "%s/%s/remove", mroot, de->d_name);
            uint8_t *buf = NULL;
            size_t len = 0;
            if (xnusu_fs_read_file(prop, 16384, &buf, &len) != XNUSU_ERR_OK) continue;
            xnusu_module_meta_t meta;
            if (xnusu_module_parse_prop((const char *)buf, len, &meta) == XNUSU_ERR_OK) {
                bool is_dis = access(dis, F_OK) == 0;
                bool is_rm = access(rm, F_OK) == 0;
                printf("id=%s name=%s version=%s(%u) state=%s\n",
                       meta.id, meta.name, meta.version, meta.version_code,
                       is_rm ? "remove_pending" : (is_dis ? "disabled" : "enabled"));
            }
            free(buf);
        }
        closedir(dp);
        return 0;
    }
    if (strcmp(argv[0], "health") == 0) {
        char hpath[PATH_MAX];
        make_path(hpath, "var/run/mod-health.json");
        uint8_t *hbuf = NULL;
        size_t hlen = 0;
        if (xnusu_fs_read_file(hpath, 65536, &hbuf, &hlen) != XNUSU_ERR_OK) {
            puts("{\"pending_restart\":0,\"warnings\":[]}");
            return 0;
        }
        fwrite(hbuf, 1, hlen, stdout);
        putchar('\n');
        free(hbuf);
        return 0;
    }
    if (argc < 2) {
        fprintf(stderr, "Usage: xnusu module {list | install <pkg.zip> | health | action <id> [args...] | enable <id> | disable <id> | remove <id>}\n");
        return 1;
    }
    if (strcmp(argv[0], "install") == 0) {
        uint8_t *zbuf = NULL;
        size_t zlen = 0;
        int rc = xnusu_fs_read_file(argv[1], XNUSU_MAX_ZIP_BYTES, &zbuf, &zlen);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: failed to read %s (rc=%d)\n", argv[1], rc);
            return 1;
        }
        char mid[XNUSU_MOD_ID_MAX];
        bool is_upg = false;
        char msg[256];
        rc = xnusu_mod_pkg_install_zip(g_root, zbuf, zlen, true, mid, &is_upg, msg, sizeof(msg));
        free(zbuf);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: install failed: %s (rc=%d)\n", msg, rc);
            return 1;
        }
        notify_daemon_reload();
        printf("ok module=%s upgrade=%d msg=%s\n", mid, is_upg ? 1 : 0, msg);
        return 0;
    }
    if (!xnusu_module_id_valid(argv[1])) {
        fprintf(stderr, "Usage: xnusu module {list | install <pkg.zip> | health | action <id> [args...] | enable <id> | disable <id> | remove <id>}\n");
        return 1;
    }
    char mdir[PATH_MAX], flag[PATH_MAX];
    snprintf(mdir, sizeof(mdir), "%s/%s", mroot, argv[1]);
    struct stat st;
    if (lstat(mdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "xnusu: module %s not found\n", argv[1]);
        return 1;
    }
    if (strcmp(argv[0], "action") == 0) {
        char ddir[PATH_MAX], env_mdir[PATH_MAX + 32], env_mid[XNUSU_MOD_ID_MAX + 32], env_mdata[PATH_MAX + 32], env_build[48];
        snprintf(ddir, sizeof(ddir), "%s/moddata/%s", g_root, argv[1]);
        (void)xnusu_fs_mkdir_p(ddir, 0700);
        snprintf(env_mdir, sizeof(env_mdir), "XNUSU_MOD_DIR=%s", mdir);
        snprintf(env_mid, sizeof(env_mid), "XNUSU_MOD_ID=%s", argv[1]);
        snprintf(env_mdata, sizeof(env_mdata), "XNUSU_MOD_DATA_DIR=%s", ddir);
        snprintf(env_build, sizeof(env_build), "XNUSU_OS_BUILD=24C101");
        const char *extra_env[] = { env_mdir, env_mid, env_mdata, env_build, NULL };
        char out_buf[4096];
        int exit_code = -1;
        int rc = xnusu_mod_pkg_run_hook_capture(
            mdir, "action", argv[1], extra_env,
            (argc > 2) ? (const char *const *)(argv + 2) : NULL,
            (argc > 2) ? (argc - 2) : 0,
            15, out_buf, sizeof(out_buf), &exit_code);
        if (out_buf[0] != '\0') fputs(out_buf, stdout);
        if (rc != XNUSU_ERR_OK) return 1;
        return exit_code;
    }
    if (strcmp(argv[0], "disable") == 0) {
        snprintf(flag, sizeof(flag), "%s/disable", mdir);
        int fd = open(flag, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd < 0) return 1;
        close(fd);
    } else if (strcmp(argv[0], "enable") == 0) {
        snprintf(flag, sizeof(flag), "%s/disable", mdir);
        if (unlink(flag) != 0 && errno != ENOENT) return 1;
    } else if (strcmp(argv[0], "remove") == 0) {
        snprintf(flag, sizeof(flag), "%s/remove", mdir);
        int fd = open(flag, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd < 0) return 1;
        close(fd);
    } else {
        fprintf(stderr, "xnusu: unknown module subcommand %s\n", argv[0]);
        return 1;
    }
    notify_daemon_reload();
    printf("ok module=%s action=%s\n", argv[1], argv[0]);
    return 0;
}

static int cmd_overlay_list(void) {
    char opath[PATH_MAX];
    make_path(opath, "overlays.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(opath, 256 * 1024, &buf, &len) != XNUSU_ERR_OK) return 0;
    xnusu_overlay_table_t tbl;
    if (xnusu_decode_overlays(buf, len, &tbl) == XNUSU_ERR_OK) {
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_overlay_rule_t *r = &tbl.rules[i];
            printf("mod=%s vpath=%s -> %s scope=%u prio=%d%s\n",
                   r->module_id, r->virtual_path,
                   r->is_whiteout ? "<whiteout>" : r->real_path,
                   r->scope, r->priority, r->enabled ? "" : " (disabled)");
        }
    }
    free(buf);
    return 0;
}

static int cmd_safemode(int argc, char **argv) {
    const char *sub = argc >= 1 ? argv[0] : "status";
    char safe_path[PATH_MAX], state_path[PATH_MAX];
    make_path(safe_path, ".safe_mode");
    make_path(state_path, "state.bin");

    xnusu_recovery_state_t st;
    xnusu_recovery_init(&st);
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(state_path, 4096, &buf, &len) == XNUSU_ERR_OK) {
        (void)xnusu_decode_recovery_state(buf, len, &st);
        free(buf);
    }

    if (strcmp(sub, "on") == 0 || strcmp(sub, "enable") == 0) {
        (void)xnusu_fs_mkdir_p(g_root, 0700);
        int fd = open(safe_path, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd < 0) return 1;
        close(fd);
        xnusu_recovery_set_manual_safe_mode(&st, true, XNUSU_SAFE_MANUAL_FILE);
    } else if (strcmp(sub, "off") == 0 || strcmp(sub, "disable") == 0) {
        if (unlink(safe_path) != 0 && errno != ENOENT) return 1;
        xnusu_recovery_set_manual_safe_mode(&st, false, XNUSU_SAFE_NONE);
    } else if (strcmp(sub, "status") == 0) {
        printf("safe_mode=%s reason=%u boot_attempts=%u\n",
               st.safe_mode_active ? "ON" : "OFF", st.safe_mode_reason, st.boot_attempts);
        return 0;
    } else {
        fprintf(stderr, "Usage: xnusu safemode [on|off|status]\n");
        return 1;
    }

    uint8_t *out = NULL;
    size_t out_len = 0;
    if (xnusu_encode_recovery_state(&st, &out, &out_len) == XNUSU_ERR_OK) {
        (void)xnusu_fs_write_atomic(state_path, out, out_len, 0600);
        free(out);
    }
    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
        xnusu_safe_mode_req_t req = { st.safe_mode_active, st.safe_mode_reason };
        (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_SAFE_MODE, (const uint8_t *)&req, sizeof(req), NULL, NULL, 0, NULL);
        xnusu_kctl_close(&kc);
    }
    notify_daemon_reload();
    printf("safe_mode=%s\n", st.safe_mode_active ? "ON" : "OFF");
    return 0;
}

static int cmd_boot_done(void) {
    char state_path[PATH_MAX];
    make_path(state_path, "state.bin");
    xnusu_recovery_state_t st;
    xnusu_recovery_init(&st);
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(state_path, 4096, &buf, &len) == XNUSU_ERR_OK) {
        (void)xnusu_decode_recovery_state(buf, len, &st);
        free(buf);
    }
    xnusu_recovery_mark_boot_completed(&st);
    uint8_t *out = NULL;
    size_t out_len = 0;
    if (xnusu_encode_recovery_state(&st, &out, &out_len) == XNUSU_ERR_OK) {
        (void)xnusu_fs_write_atomic(state_path, out, out_len, 0600);
        free(out);
    }
    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
        (void)xnusu_kctl_call(&kc, XNUSU_CMD_MARK_BOOT_COMPLETED, NULL, 0, NULL, NULL, 0, NULL);
        xnusu_kctl_close(&kc);
    }
    puts("boot_completed=ok");
    return 0;
}

static int cmd_tweak_list(void) {
    char tpath[PATH_MAX];
    make_path(tpath, "tweaks.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(tpath, 256 * 1024, &buf, &len) != XNUSU_ERR_OK) return 0;
    xnusu_tweak_table_t tbl;
    if (xnusu_decode_tweaks(buf, len, &tbl) == XNUSU_ERR_OK) {
        printf("tweak_filters=%u gen=%u\n", tbl.rule_count, tbl.generation);
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_tweak_rule_t *r = &tbl.rules[i];
            printf("mod=%s en=%u all=%u cls=%u b=%u e=%u",
                   r->module_id, r->enabled, r->require_all, r->has_classes, r->bundle_count, r->exec_count);
            for (uint32_t j = 0; j < r->bundle_count; j++) printf(" bundle=%s", r->bundles[j]);
            for (uint32_t j = 0; j < r->exec_count; j++) printf(" exec=%s", r->execs[j]);
            putchar('\n');
        }
    }
    free(buf);
    return 0;
}

static int cmd_kernel(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xnusu kernel {allow | overlay | tweaks | inject}\n");
        return 1;
    }
    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open(&kc);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "xnusu: kctl unavailable (%d)\n", rc);
        return 1;
    }
    if (strcmp(argv[0], "allow") == 0) {
        uint8_t *buf = (uint8_t *)malloc(XNUSU_MAX_PAYLOAD);
        if (!buf) { xnusu_kctl_close(&kc); return 1; }
        size_t rlen = 0;
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_ALLOWLIST, NULL, 0, NULL, buf, XNUSU_MAX_PAYLOAD, &rlen);
        xnusu_kctl_close(&kc);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: GET_ALLOWLIST failed (%d)\n", rc);
            free(buf);
            return 1;
        }
        xnusu_policy_table_t tbl;
        rc = xnusu_decode_allowlist(buf, rlen, &tbl);
        free(buf);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: decode kernel allowlist failed (%d)\n", rc);
            return 1;
        }
        printf("kernel_allowlist_rules=%u gen=%u\n", tbl.rule_count, tbl.generation);
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_allow_rule_t *r = &tbl.rules[i];
            char hex[XNUSU_CDHASH_LEN * 2 + 1];
            xnusu_bytes_to_hex(r->cdhash, XNUSU_CDHASH_LEN, hex);
            printf("id=%u enabled=%u mode=%u profile=0x%x path=%s cdhash=%s sid=%s team=%s\n",
                   r->rule_id, r->enabled, r->match_mode, r->profile,
                   r->exec_path, hex, r->signing_id, r->team_id);
        }
        return 0;
    }
    if (strcmp(argv[0], "overlay") == 0) {
        uint8_t *buf = (uint8_t *)malloc(XNUSU_MAX_PAYLOAD);
        if (!buf) { xnusu_kctl_close(&kc); return 1; }
        size_t rlen = 0;
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_OVERLAYS, NULL, 0, NULL, buf, XNUSU_MAX_PAYLOAD, &rlen);
        xnusu_kctl_close(&kc);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: GET_OVERLAYS failed (%d)\n", rc);
            free(buf);
            return 1;
        }
        xnusu_overlay_table_t tbl;
        rc = xnusu_decode_overlays(buf, rlen, &tbl);
        free(buf);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: decode kernel overlays failed (%d)\n", rc);
            return 1;
        }
        printf("kernel_overlay_rules=%u gen=%u\n", tbl.rule_count, tbl.generation);
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_overlay_rule_t *r = &tbl.rules[i];
            printf("mod=%s dir=%u wo=%u vpath=%s -> %s scope=%u prio=%d\n",
                   r->module_id, r->is_dir, r->is_whiteout, r->virtual_path,
                   r->is_whiteout ? "<whiteout>" : r->real_path, r->scope, r->priority);
        }
        return 0;
    }
    if (strcmp(argv[0], "tweaks") == 0) {
        uint8_t *buf = (uint8_t *)malloc(XNUSU_MAX_PAYLOAD);
        if (!buf) { xnusu_kctl_close(&kc); return 1; }
        size_t rlen = 0;
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_TWEAK_FILTERS, NULL, 0, NULL, buf, XNUSU_MAX_PAYLOAD, &rlen);
        xnusu_kctl_close(&kc);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: GET_TWEAK_FILTERS failed (%d)\n", rc);
            free(buf);
            return 1;
        }
        xnusu_tweak_table_t tbl;
        rc = xnusu_decode_tweaks(buf, rlen, &tbl);
        free(buf);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: decode kernel tweaks failed (%d)\n", rc);
            return 1;
        }
        printf("kernel_tweak_filters=%u gen=%u\n", tbl.rule_count, tbl.generation);
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_tweak_rule_t *r = &tbl.rules[i];
            printf("mod=%s en=%u all=%u cls=%u b=%u e=%u",
                   r->module_id, r->enabled, r->require_all, r->has_classes, r->bundle_count, r->exec_count);
            for (uint32_t j = 0; j < r->bundle_count; j++) printf(" bundle=%s", r->bundles[j]);
            for (uint32_t j = 0; j < r->exec_count; j++) printf(" exec=%s", r->execs[j]);
            putchar('\n');
        }
        return 0;
    }
    if (strcmp(argv[0], "inject") == 0) {
        xnusu_inject_resp_t resp;
        size_t rlen = 0;
        memset(&resp, 0, sizeof(resp));
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_QUERY_INJECT, NULL, 0, NULL, (uint8_t *)&resp, sizeof(resp), &rlen);
        xnusu_kctl_close(&kc);
        if (rc != XNUSU_ERR_OK || rlen != sizeof(resp)) {
            fprintf(stderr, "xnusu: QUERY_INJECT failed (%d)\n", rc);
            return 1;
        }
        printf("allow_inject=%u rule=%u profile=0x%x loader=%s\n",
               resp.allow_inject, resp.matched_rule_id, resp.granted_profile, resp.loader_path);
        return 0;
    }
    if (strcmp(argv[0], "diag") == 0) {
        char buf[2048];
        size_t rlen = 0;
        memset(buf, 0, sizeof(buf));
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_DIAG, NULL, 0, NULL, (uint8_t *)buf, sizeof(buf) - 1u, &rlen);
        xnusu_kctl_close(&kc);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: GET_DIAG failed (%d)\n", rc);
            return 1;
        }
        buf[rlen < sizeof(buf) ? rlen : sizeof(buf) - 1u] = '\0';
        puts(buf);
        return 0;
    }
    if (strcmp(argv[0], "log") == 0) {
        char *buf = (char *)calloc(1, XNUSU_LOG_RING_BYTES + 1u);
        if (!buf) { xnusu_kctl_close(&kc); return 1; }
        size_t rlen = 0;
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_LOG, NULL, 0, NULL, (uint8_t *)buf, XNUSU_LOG_RING_BYTES, &rlen);
        xnusu_kctl_close(&kc);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: GET_LOG failed (%d)\n", rc);
            free(buf);
            return 1;
        }
        fputs(buf, stdout);
        free(buf);
        return 0;
    }
    if (strcmp(argv[0], "sync") == 0) {
        xnusu_sync_state_resp_t ss;
        size_t rlen = 0;
        memset(&ss, 0, sizeof(ss));
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_SYNC_STATE, NULL, 0, NULL, (uint8_t *)&ss, sizeof(ss), &rlen);
        xnusu_kctl_close(&kc);
        if (rc != XNUSU_ERR_OK || rlen != sizeof(ss)) {
            fprintf(stderr, "xnusu: GET_SYNC_STATE failed (%d)\n", rc);
            return 1;
        }
        printf("policy_dirty=%u safe_dirty=%u manual_safe=%u reason=%u pending_mod_actions=%u\n",
               ss.policy_dirty_seq, ss.safe_dirty_seq, ss.manual_safe_active,
               ss.manual_safe_reason, ss.pending_mod_actions);
        return 0;
    }
    xnusu_kctl_close(&kc);
    fprintf(stderr, "xnusu: unknown kernel subcommand %s\n", argv[0]);
    return 1;
}

static uint8_t parse_stealth_scope(const char *s, bool *ok) {
    *ok = true;
    if (strcmp(s, "all") == 0) return XNUSU_STEALTH_ALL_NON_EXEMPT;
    if (strcmp(s, "third-party") == 0) return XNUSU_STEALTH_THIRD_PARTY;
    if (strcmp(s, "rule") == 0) return XNUSU_STEALTH_MATCHED_RULE;
    *ok = false;
    return 0;
}

static int load_ports(xnusu_port_table_t *tbl) {
    xnusu_port_init(tbl);
    char path[PATH_MAX];
    make_path(path, "ports.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(path, XNUSU_MAX_PAYLOAD, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) return XNUSU_ERR_OK;
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_decode_ports(buf, len, tbl);
    free(buf);
    return rc;
}

static int save_and_sync_ports(const xnusu_port_table_t *tbl) {
    char path[PATH_MAX];
    make_path(path, "ports.bin");
    (void)xnusu_fs_mkdir_p(g_root, 0700);
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_encode_ports(tbl, &buf, &len);
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_fs_write_atomic(path, buf, len, 0600);
    if (rc == XNUSU_ERR_OK && len <= XNUSU_MAX_PAYLOAD) {
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
            (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_PORTS, buf, len, NULL, NULL, 0, NULL);
            xnusu_kctl_close(&kc);
        }
    }
    free(buf);
    notify_daemon_reload();
    return rc;
}

static int load_hide_procs(xnusu_hide_proc_table_t *tbl) {
    xnusu_hide_proc_init(tbl);
    char path[PATH_MAX];
    make_path(path, "hideprocs.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(path, XNUSU_MAX_PAYLOAD, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) return XNUSU_ERR_OK;
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_decode_hide_procs(buf, len, tbl);
    free(buf);
    return rc;
}

static int save_and_sync_hide_procs(const xnusu_hide_proc_table_t *tbl) {
    char path[PATH_MAX];
    make_path(path, "hideprocs.bin");
    (void)xnusu_fs_mkdir_p(g_root, 0700);
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_encode_hide_procs(tbl, &buf, &len);
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_fs_write_atomic(path, buf, len, 0600);
    if (rc == XNUSU_ERR_OK && len <= XNUSU_MAX_PAYLOAD) {
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
            (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_HIDE_PROCS, buf, len, NULL, NULL, 0, NULL);
            xnusu_kctl_close(&kc);
        }
    }
    free(buf);
    notify_daemon_reload();
    return rc;
}

static int load_hide_sysctls(xnusu_hide_sysctl_table_t *tbl) {
    xnusu_hide_sysctl_init(tbl);
    char path[PATH_MAX];
    make_path(path, "hidesysctl.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(path, XNUSU_MAX_PAYLOAD, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) return XNUSU_ERR_OK;
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_decode_hide_sysctls(buf, len, tbl);
    free(buf);
    return rc;
}

static int save_and_sync_hide_sysctls(const xnusu_hide_sysctl_table_t *tbl) {
    char path[PATH_MAX];
    make_path(path, "hidesysctl.bin");
    (void)xnusu_fs_mkdir_p(g_root, 0700);
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_encode_hide_sysctls(tbl, &buf, &len);
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_fs_write_atomic(path, buf, len, 0600);
    if (rc == XNUSU_ERR_OK && len <= XNUSU_MAX_PAYLOAD) {
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
            (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_HIDE_SYSCTL, buf, len, NULL, NULL, 0, NULL);
            xnusu_kctl_close(&kc);
        }
    }
    free(buf);
    notify_daemon_reload();
    return rc;
}

static int cmd_port(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xnusu port {list | add --start <P> [--end <Q>] [--proto tcp|udp|both] [--addr loopback|any] [--scope all|third-party|rule] [--rule-id <N>] [--module <id>] | del <idx> | clear [--module <id>]}\n");
        return 1;
    }
    xnusu_port_table_t tbl;
    if (load_ports(&tbl) != XNUSU_ERR_OK) {
        fprintf(stderr, "xnusu: failed to load ports.bin\n");
        return 1;
    }
    if (strcmp(argv[0], "list") == 0) {
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_port_rule_t *r = &tbl.rules[i];
            printf("[%u] enabled=%u ports=%u-%u proto=%u addr=%u scope=%u rule=%u mod=%s\n",
                   i, r->enabled, r->port_start, r->port_end, r->proto, r->addr_scope,
                   r->scope, r->target_rule_id, r->module_id[0] ? r->module_id : "cli");
        }
        return 0;
    }
    if (strcmp(argv[0], "add") == 0) {
        xnusu_port_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.proto = XNUSU_PROTO_BOTH;
        r.addr_scope = XNUSU_ADDR_LOOPBACK;
        r.scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
        snprintf(r.module_id, sizeof(r.module_id), "cli");
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--start") == 0 && i + 1 < argc) {
                r.port_start = (uint16_t)strtoul(argv[++i], NULL, 10);
                if (r.port_end == 0) r.port_end = r.port_start;
            } else if (strcmp(argv[i], "--end") == 0 && i + 1 < argc) {
                r.port_end = (uint16_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--proto") == 0 && i + 1 < argc) {
                const char *v = argv[++i];
                if (strcmp(v, "tcp") == 0) r.proto = XNUSU_PROTO_TCP;
                else if (strcmp(v, "udp") == 0) r.proto = XNUSU_PROTO_UDP;
                else if (strcmp(v, "both") == 0) r.proto = XNUSU_PROTO_BOTH;
                else { fprintf(stderr, "xnusu: invalid --proto %s\n", v); return 1; }
            } else if (strcmp(argv[i], "--addr") == 0 && i + 1 < argc) {
                const char *v = argv[++i];
                if (strcmp(v, "loopback") == 0) r.addr_scope = XNUSU_ADDR_LOOPBACK;
                else if (strcmp(v, "any") == 0) r.addr_scope = XNUSU_ADDR_ANY;
                else { fprintf(stderr, "xnusu: invalid --addr %s\n", v); return 1; }
            } else if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc) {
                bool ok = false;
                r.scope = parse_stealth_scope(argv[++i], &ok);
                if (!ok) { fprintf(stderr, "xnusu: invalid --scope\n"); return 1; }
            } else if (strcmp(argv[i], "--rule-id") == 0 && i + 1 < argc) {
                r.target_rule_id = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--module") == 0 && i + 1 < argc) {
                snprintf(r.module_id, sizeof(r.module_id), "%s", argv[++i]);
            } else {
                fprintf(stderr, "xnusu: unknown option %s\n", argv[i]);
                return 1;
            }
        }
        int rc = xnusu_port_add_rule(&tbl, &r);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: invalid port rule (%d)\n", rc); return 1; }
        rc = save_and_sync_ports(&tbl);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: save ports failed (%d)\n", rc); return 1; }
        printf("ok ports=%u\n", tbl.rule_count);
        return 0;
    }
    if (strcmp(argv[0], "del") == 0 && argc >= 2) {
        uint32_t idx = (uint32_t)strtoul(argv[1], NULL, 10);
        int rc = xnusu_port_remove_index(&tbl, idx);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: del failed (%d)\n", rc); return 1; }
        rc = save_and_sync_ports(&tbl);
        return rc == XNUSU_ERR_OK ? 0 : 1;
    }
    if (strcmp(argv[0], "clear") == 0) {
        if (argc >= 3 && strcmp(argv[1], "--module") == 0) {
            (void)xnusu_port_remove_module(&tbl, argv[2]);
        } else {
            xnusu_port_init(&tbl);
        }
        return save_and_sync_ports(&tbl) == XNUSU_ERR_OK ? 0 : 1;
    }
    fprintf(stderr, "xnusu: unknown port subcommand %s\n", argv[0]);
    return 1;
}

static int cmd_proc_hide(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xnusu proc {list | add (--pid <P> | --comm <NAME>) [--scope all|third-party|rule] [--rule-id <N>] [--module <id>] | del <idx> | clear [--module <id>]}\n");
        return 1;
    }
    xnusu_hide_proc_table_t tbl;
    if (load_hide_procs(&tbl) != XNUSU_ERR_OK) {
        fprintf(stderr, "xnusu: failed to load hideprocs.bin\n");
        return 1;
    }
    if (strcmp(argv[0], "list") == 0) {
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_hide_proc_rule_t *r = &tbl.rules[i];
            printf("[%u] enabled=%u match=%s value=%s%u scope=%u rule=%u mod=%s\n",
                   i, r->enabled, r->match_pid ? "pid" : "comm",
                   r->match_pid ? "" : r->comm, r->match_pid ? r->pid : 0u,
                   r->scope, r->target_rule_id, r->module_id[0] ? r->module_id : "cli");
        }
        return 0;
    }
    if (strcmp(argv[0], "add") == 0) {
        xnusu_hide_proc_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
        snprintf(r.module_id, sizeof(r.module_id), "cli");
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
                r.match_pid = 1;
                r.pid = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--comm") == 0 && i + 1 < argc) {
                r.match_pid = 0;
                snprintf(r.comm, sizeof(r.comm), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc) {
                bool ok = false;
                r.scope = parse_stealth_scope(argv[++i], &ok);
                if (!ok) { fprintf(stderr, "xnusu: invalid --scope\n"); return 1; }
            } else if (strcmp(argv[i], "--rule-id") == 0 && i + 1 < argc) {
                r.target_rule_id = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--module") == 0 && i + 1 < argc) {
                snprintf(r.module_id, sizeof(r.module_id), "%s", argv[++i]);
            } else {
                fprintf(stderr, "xnusu: unknown option %s\n", argv[i]);
                return 1;
            }
        }
        int rc = xnusu_hide_proc_add_rule(&tbl, &r);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: invalid hide-proc rule (%d)\n", rc); return 1; }
        rc = save_and_sync_hide_procs(&tbl);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: save hideprocs failed (%d)\n", rc); return 1; }
        printf("ok hprocs=%u\n", tbl.rule_count);
        return 0;
    }
    if (strcmp(argv[0], "del") == 0 && argc >= 2) {
        int rc = xnusu_hide_proc_remove_index(&tbl, (uint32_t)strtoul(argv[1], NULL, 10));
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: del failed (%d)\n", rc); return 1; }
        return save_and_sync_hide_procs(&tbl) == XNUSU_ERR_OK ? 0 : 1;
    }
    if (strcmp(argv[0], "clear") == 0) {
        if (argc >= 3 && strcmp(argv[1], "--module") == 0) {
            (void)xnusu_hide_proc_remove_module(&tbl, argv[2]);
        } else {
            xnusu_hide_proc_init(&tbl);
        }
        return save_and_sync_hide_procs(&tbl) == XNUSU_ERR_OK ? 0 : 1;
    }
    fprintf(stderr, "xnusu: unknown proc subcommand %s\n", argv[0]);
    return 1;
}

static int cmd_sysctl_hide(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xnusu sysctl {list | add --name <KEY> [--prefix] [--scope all|third-party|rule] [--rule-id <N>] [--module <id>] | del <idx> | clear [--module <id>]}\n");
        return 1;
    }
    xnusu_hide_sysctl_table_t tbl;
    if (load_hide_sysctls(&tbl) != XNUSU_ERR_OK) {
        fprintf(stderr, "xnusu: failed to load hidesysctl.bin\n");
        return 1;
    }
    if (strcmp(argv[0], "list") == 0) {
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            const xnusu_hide_sysctl_rule_t *r = &tbl.rules[i];
            printf("[%u] enabled=%u name=%s%s scope=%u rule=%u mod=%s\n",
                   i, r->enabled, r->name, r->is_prefix ? ".*" : "",
                   r->scope, r->target_rule_id, r->module_id[0] ? r->module_id : "cli");
        }
        return 0;
    }
    if (strcmp(argv[0], "add") == 0) {
        xnusu_hide_sysctl_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
        snprintf(r.module_id, sizeof(r.module_id), "cli");
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
                snprintf(r.name, sizeof(r.name), "%s", argv[++i]);
            } else if (strcmp(argv[i], "--prefix") == 0) {
                r.is_prefix = 1;
            } else if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc) {
                bool ok = false;
                r.scope = parse_stealth_scope(argv[++i], &ok);
                if (!ok) { fprintf(stderr, "xnusu: invalid --scope\n"); return 1; }
            } else if (strcmp(argv[i], "--rule-id") == 0 && i + 1 < argc) {
                r.target_rule_id = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--module") == 0 && i + 1 < argc) {
                snprintf(r.module_id, sizeof(r.module_id), "%s", argv[++i]);
            } else {
                fprintf(stderr, "xnusu: unknown option %s\n", argv[i]);
                return 1;
            }
        }
        int rc = xnusu_hide_sysctl_add_rule(&tbl, &r);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: invalid hide-sysctl rule (%d)\n", rc); return 1; }
        rc = save_and_sync_hide_sysctls(&tbl);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: save hidesysctl failed (%d)\n", rc); return 1; }
        printf("ok hsys=%u\n", tbl.rule_count);
        return 0;
    }
    if (strcmp(argv[0], "del") == 0 && argc >= 2) {
        int rc = xnusu_hide_sysctl_remove_index(&tbl, (uint32_t)strtoul(argv[1], NULL, 10));
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: del failed (%d)\n", rc); return 1; }
        return save_and_sync_hide_sysctls(&tbl) == XNUSU_ERR_OK ? 0 : 1;
    }
    if (strcmp(argv[0], "clear") == 0) {
        if (argc >= 3 && strcmp(argv[1], "--module") == 0) {
            (void)xnusu_hide_sysctl_remove_module(&tbl, argv[2]);
        } else {
            xnusu_hide_sysctl_init(&tbl);
        }
        return save_and_sync_hide_sysctls(&tbl) == XNUSU_ERR_OK ? 0 : 1;
    }
    fprintf(stderr, "xnusu: unknown sysctl subcommand %s\n", argv[0]);
    return 1;
}

static int load_hw_spoof(xnusu_hw_spoof_cfg_t *out) {
    xnusu_hw_spoof_init(out);
    char p[PATH_MAX];
    make_path(p, "hwspoof.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(p, XNUSU_MAX_PAYLOAD, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) return XNUSU_ERR_OK;
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_decode_hw_spoof(buf, len, out);
    free(buf);
    return rc;
}

static int save_and_sync_hw_spoof(const xnusu_hw_spoof_cfg_t *cfg) {
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_encode_hw_spoof(cfg, &buf, &len);
    if (rc != XNUSU_ERR_OK) return rc;
    char p[PATH_MAX];
    make_path(p, "hwspoof.bin");
    rc = xnusu_fs_write_atomic(p, buf, len, 0600);
    if (rc == XNUSU_ERR_OK) {
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
            (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_HWSPOOF, buf, len, NULL, NULL, 0, NULL);
            xnusu_kctl_close(&kc);
        }
        notify_daemon_reload();
    }
    free(buf);
    return rc;
}

static int cmd_hw_spoof(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xnusu hw {status | list-presets | preset <id> [--scope ...] | set ... | clear}\n");
        return 1;
    }
    if (strcmp(argv[0], "list-presets") == 0) {
        for (size_t i = 0; i < xnusu_hw_preset_count(); i++) {
            const xnusu_hw_preset_t *p = xnusu_hw_preset_at(i);
            printf("%-16s %-10s %-7s %-6s %uC(%uP+%uE) %lluB Apple%u %s\n",
                   p->preset_id, p->hw_machine, p->hw_model, p->hw_platform,
                   p->ncpu, p->p_cores, p->e_cores, (unsigned long long)p->memsize,
                   p->gpu_family, p->marketing_name);
        }
        return 0;
    }
    xnusu_hw_spoof_cfg_t cfg;
    if (load_hw_spoof(&cfg) != XNUSU_ERR_OK) {
        fprintf(stderr, "xnusu: failed to load hwspoof.bin\n");
        return 1;
    }
    if (strcmp(argv[0], "status") == 0) {
        printf("enabled=%u preset=%s scope=%u rule=%u flags=0x%x machine=%s model=%s plat=%s osrel=%s ncpu=%u(%uP+%uE) mem=%llu cache=%u/%u/%u gpu=%s(Apple%u apps=%u) storage=%uGB\n",
               cfg.enabled, cfg.preset_id, cfg.scope, cfg.target_rule_id, cfg.flags,
               cfg.hw_machine, cfg.hw_model, cfg.hw_platform, cfg.osrelease,
               cfg.ncpu, cfg.p_cores, cfg.e_cores, (unsigned long long)cfg.memsize,
               cfg.l1i_bytes / 1024u, cfg.l1d_bytes / 1024u, cfg.l2_bytes / 1024u,
               cfg.gpu_name, cfg.gpu_family, cfg.gpu_family_app_count, cfg.storage_tier_gb);
        for (uint32_t i = 0; i < cfg.gpu_family_app_count; i++) {
            printf("  gpu_family_app[%u]=%s\n", i, cfg.gpu_family_apps[i]);
        }
        return 0;
    }
    if (strcmp(argv[0], "clear") == 0) {
        xnusu_hw_spoof_init(&cfg);
        cfg.enabled = 0;
        snprintf(cfg.module_id, sizeof(cfg.module_id), "cli");
        return save_and_sync_hw_spoof(&cfg) == XNUSU_ERR_OK ? 0 : 1;
    }
    if (strcmp(argv[0], "preset") == 0 && argc >= 2) {
        if (xnusu_hw_spoof_apply_preset(&cfg, argv[1]) != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: unknown preset %s\n", argv[1]);
            return 1;
        }
        cfg.enabled = 1;
        snprintf(cfg.module_id, sizeof(cfg.module_id), "cli");
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc) {
                bool ok = false;
                cfg.scope = parse_stealth_scope(argv[++i], &ok);
                if (!ok) { fprintf(stderr, "xnusu: invalid --scope\n"); return 1; }
            } else if (strcmp(argv[i], "--rule-id") == 0 && i + 1 < argc) {
                cfg.target_rule_id = (uint32_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--module") == 0 && i + 1 < argc) {
                snprintf(cfg.module_id, sizeof(cfg.module_id), "%s", argv[++i]);
            }
        }
        int rc = save_and_sync_hw_spoof(&cfg);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: save hwspoof failed (%d)\n", rc); return 1; }
        printf("ok preset=%s machine=%s ncpu=%u gpu=%s\n", cfg.preset_id, cfg.hw_machine, cfg.ncpu, cfg.gpu_name);
        return 0;
    }
    if (strcmp(argv[0], "set") == 0) {
        if (!cfg.hw_machine[0]) (void)xnusu_hw_spoof_apply_preset(&cfg, "ipad17_3_m5");
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--enable") == 0) cfg.enabled = 1;
            else if (strcmp(argv[i], "--disable") == 0) cfg.enabled = 0;
            else if (strcmp(argv[i], "--scope") == 0 && i + 1 < argc) {
                bool ok = false;
                cfg.scope = parse_stealth_scope(argv[++i], &ok);
                if (!ok) { fprintf(stderr, "xnusu: invalid --scope\n"); return 1; }
            } else if (strcmp(argv[i], "--rule-id") == 0 && i + 1 < argc) cfg.target_rule_id = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--flags") == 0 && i + 1 < argc) cfg.flags = (uint32_t)strtoul(argv[++i], NULL, 0);
            else if (strcmp(argv[i], "--machine") == 0 && i + 1 < argc) snprintf(cfg.hw_machine, sizeof(cfg.hw_machine), "%s", argv[++i]);
            else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) snprintf(cfg.hw_model, sizeof(cfg.hw_model), "%s", argv[++i]);
            else if (strcmp(argv[i], "--platform") == 0 && i + 1 < argc) snprintf(cfg.hw_platform, sizeof(cfg.hw_platform), "%s", argv[++i]);
            else if (strcmp(argv[i], "--osrelease") == 0 && i + 1 < argc) snprintf(cfg.osrelease, sizeof(cfg.osrelease), "%s", argv[++i]);
            else if (strcmp(argv[i], "--osversion") == 0 && i + 1 < argc) snprintf(cfg.osversion, sizeof(cfg.osversion), "%s", argv[++i]);
            else if (strcmp(argv[i], "--kern-version") == 0 && i + 1 < argc) snprintf(cfg.kern_version, sizeof(cfg.kern_version), "%s", argv[++i]);
            else if (strcmp(argv[i], "--memsize") == 0 && i + 1 < argc) cfg.memsize = strtoull(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--ncpu") == 0 && i + 1 < argc) cfg.ncpu = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--p-cores") == 0 && i + 1 < argc) cfg.p_cores = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--e-cores") == 0 && i + 1 < argc) cfg.e_cores = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--gpu-name") == 0 && i + 1 < argc) {
                snprintf(cfg.gpu_name, sizeof(cfg.gpu_name), "%s", argv[++i]);
                snprintf(cfg.gpu_product, sizeof(cfg.gpu_product), "%s", cfg.gpu_name);
            } else if (strcmp(argv[i], "--gpu-family") == 0 && i + 1 < argc) cfg.gpu_family = (uint32_t)strtoul(argv[++i], NULL, 10);
            else if (strcmp(argv[i], "--gpu-family-on") == 0) cfg.flags |= XNUSU_HW_F_GPU_FAMILY;
            else if (strcmp(argv[i], "--gpu-family-off") == 0) cfg.flags &= ~XNUSU_HW_F_GPU_FAMILY;
            else if (strcmp(argv[i], "--clock-sync") == 0) cfg.flags |= XNUSU_HW_F_CLOCK_SYNC;
            else if (strcmp(argv[i], "--no-clock-sync") == 0) cfg.flags &= ~XNUSU_HW_F_CLOCK_SYNC;
            else if (strcmp(argv[i], "--gpu-family-add") == 0 && i + 1 < argc) {
                if (xnusu_hw_spoof_add_gpu_app(&cfg, argv[++i]) != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: gpu-family-add failed\n"); return 1; }
                cfg.flags |= XNUSU_HW_F_GPU_FAMILY;
            } else if (strcmp(argv[i], "--gpu-family-del") == 0 && i + 1 < argc) {
                (void)xnusu_hw_spoof_del_gpu_app(&cfg, argv[++i]);
            } else if (strcmp(argv[i], "--storage-tier") == 0 && i + 1 < argc) {
                cfg.storage_tier_gb = (uint32_t)strtoul(argv[++i], NULL, 10);
                if (cfg.storage_tier_gb > 0) cfg.flags |= XNUSU_HW_F_STORAGE_TIER;
                else cfg.flags &= ~XNUSU_HW_F_STORAGE_TIER;
            } else if (strcmp(argv[i], "--module") == 0 && i + 1 < argc) {
                snprintf(cfg.module_id, sizeof(cfg.module_id), "%s", argv[++i]);
            } else {
                fprintf(stderr, "xnusu: unknown hw option %s\n", argv[i]);
                return 1;
            }
        }
        int rc = save_and_sync_hw_spoof(&cfg);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: invalid or failed hwspoof (%d)\n", rc); return 1; }
        printf("ok enabled=%u flags=0x%x machine=%s\n", cfg.enabled, cfg.flags, cfg.hw_machine);
        return 0;
    }
    fprintf(stderr, "xnusu: unknown hw subcommand %s\n", argv[0]);
    return 1;
}

static int load_roothide(xnusu_roothide_cfg_t *out) {
    xnusu_roothide_init(out);
    char p[PATH_MAX];
    make_path(p, "roothide.bin");
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(p, XNUSU_MAX_PAYLOAD, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) return XNUSU_ERR_OK;
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_decode_roothide(buf, len, out);
    free(buf);
    return rc;
}

static int save_and_sync_roothide(const xnusu_roothide_cfg_t *cfg) {
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_encode_roothide(cfg, &buf, &len);
    if (rc != XNUSU_ERR_OK) return rc;
    char p[PATH_MAX];
    make_path(p, "roothide.bin");
    rc = xnusu_fs_write_atomic(p, buf, len, 0600);
    if (rc == XNUSU_ERR_OK) {
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
            (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_ROOTHIDE, buf, len, NULL, NULL, 0, NULL);
            xnusu_kctl_close(&kc);
        }
        notify_daemon_reload();
    }
    free(buf);
    return rc;
}

static int cmd_roothide(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: xnusu roothide {status | default | set ... | app {add|del|clear} [id] | path {add|del|clear} [p] | clear}\n");
        return 1;
    }
    xnusu_roothide_cfg_t cfg;
    if (load_roothide(&cfg) != XNUSU_ERR_OK) xnusu_roothide_init(&cfg);
    if (strcmp(argv[0], "status") == 0) {
        printf("enabled=%u mode=%s flags=0x%x apps=%u paths=%u ssv=%s mod=%s\n",
               cfg.enabled,
               cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY ? "denylist" : "all-third-party",
               cfg.flags, cfg.app_count, cfg.custom_path_count,
               cfg.ssv_snapshot_from, cfg.module_id[0] ? cfg.module_id : "-");
        for (uint8_t i = 0; i < cfg.app_count; i++) printf("  app[%u]=%s\n", i, cfg.app_list[i]);
        for (uint8_t i = 0; i < cfg.custom_path_count; i++) printf("  path[%u]=%s\n", i, cfg.custom_paths[i]);
        return 0;
    }
    if (strcmp(argv[0], "default") == 0) {
        xnusu_roothide_init_default(&cfg);
        cfg.generation++;
        int rc = save_and_sync_roothide(&cfg);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: roothide default failed (%d)\n", rc); return 1; }
        printf("ok enabled=%u flags=0x%x\n", cfg.enabled, cfg.flags);
        return 0;
    }
    if (strcmp(argv[0], "clear") == 0) {
        xnusu_roothide_init(&cfg);
        cfg.generation++;
        int rc = save_and_sync_roothide(&cfg);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: roothide clear failed (%d)\n", rc); return 1; }
        printf("ok cleared\n");
        return 0;
    }
    if (strcmp(argv[0], "app") == 0 && argc >= 2) {
        if (strcmp(argv[1], "clear") == 0) {
            cfg.app_count = 0;
            memset(cfg.app_list, 0, sizeof(cfg.app_list));
            cfg.generation++;
        } else if (strcmp(argv[1], "add") == 0 && argc >= 3) {
            int rc = xnusu_roothide_add_app(&cfg, argv[2]);
            if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: app add failed (%d)\n", rc); return 1; }
        } else if (strcmp(argv[1], "del") == 0 && argc >= 3) {
            (void)xnusu_roothide_del_app(&cfg, argv[2]);
        } else {
            fprintf(stderr, "Usage: xnusu roothide app {add <id> | del <id> | clear}\n");
            return 1;
        }
        int rc = save_and_sync_roothide(&cfg);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: save roothide failed (%d)\n", rc); return 1; }
        printf("ok apps=%u mode=%s\n", cfg.app_count,
               cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY ? "denylist" : "all-third-party");
        return 0;
    }
    if (strcmp(argv[0], "path") == 0 && argc >= 2) {
        if (strcmp(argv[1], "clear") == 0) {
            cfg.custom_path_count = 0;
            memset(cfg.custom_paths, 0, sizeof(cfg.custom_paths));
            cfg.generation++;
        } else if (strcmp(argv[1], "add") == 0 && argc >= 3) {
            int rc = xnusu_roothide_add_path(&cfg, argv[2]);
            if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: path add failed (%d)\n", rc); return 1; }
        } else if (strcmp(argv[1], "del") == 0 && argc >= 3) {
            (void)xnusu_roothide_del_path(&cfg, argv[2]);
        } else {
            fprintf(stderr, "Usage: xnusu roothide path {add <abs> | del <abs> | clear}\n");
            return 1;
        }
        int rc = save_and_sync_roothide(&cfg);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: save roothide failed (%d)\n", rc); return 1; }
        printf("ok paths=%u\n", cfg.custom_path_count);
        return 0;
    }
    if (strcmp(argv[0], "set") == 0) {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--enable") == 0) cfg.enabled = 1;
            else if (strcmp(argv[i], "--disable") == 0) cfg.enabled = 0;
            else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
                const char *m = argv[++i];
                if (strcmp(m, "all") == 0 || strcmp(m, "all-third-party") == 0) cfg.app_mode = XNUSU_RH_APPMODE_ALL_THIRD_PARTY;
                else if (strcmp(m, "denylist") == 0) cfg.app_mode = XNUSU_RH_APPMODE_DENYLIST_ONLY;
                else { fprintf(stderr, "xnusu: invalid --mode %s\n", m); return 1; }
            }
            else if (strcmp(argv[i], "--paths-on") == 0) cfg.flags |= XNUSU_RH_F_HIDE_PATHS;
            else if (strcmp(argv[i], "--paths-off") == 0) cfg.flags &= ~XNUSU_RH_F_HIDE_PATHS;
            else if (strcmp(argv[i], "--mounts-on") == 0) cfg.flags |= XNUSU_RH_F_HIDE_MOUNTS;
            else if (strcmp(argv[i], "--mounts-off") == 0) cfg.flags &= ~XNUSU_RH_F_HIDE_MOUNTS;
            else if (strcmp(argv[i], "--ssv-on") == 0) cfg.flags |= XNUSU_RH_F_SSV_SNAPSHOT;
            else if (strcmp(argv[i], "--ssv-off") == 0) cfg.flags &= ~XNUSU_RH_F_SSV_SNAPSHOT;
            else if (strcmp(argv[i], "--env-on") == 0) cfg.flags |= XNUSU_RH_F_CLEAN_ENVIRON;
            else if (strcmp(argv[i], "--env-off") == 0) cfg.flags &= ~XNUSU_RH_F_CLEAN_ENVIRON;
            else if (strcmp(argv[i], "--ls-on") == 0) cfg.flags |= XNUSU_RH_F_LS_GUARD;
            else if (strcmp(argv[i], "--ls-off") == 0) cfg.flags &= ~XNUSU_RH_F_LS_GUARD;
            else if (strcmp(argv[i], "--hosts-on") == 0) cfg.flags |= XNUSU_RH_F_HIDE_HOSTS;
            else if (strcmp(argv[i], "--hosts-off") == 0) cfg.flags &= ~XNUSU_RH_F_HIDE_HOSTS;
            else if (strcmp(argv[i], "--strict-proc-on") == 0) cfg.flags |= XNUSU_RH_F_STRICT_PROC;
            else if (strcmp(argv[i], "--strict-proc-off") == 0) cfg.flags &= ~XNUSU_RH_F_STRICT_PROC;
            else if (strcmp(argv[i], "--ssv-from") == 0 && i + 1 < argc) {
                snprintf(cfg.ssv_snapshot_from, sizeof(cfg.ssv_snapshot_from), "%s", argv[++i]);
            }
            else if (strcmp(argv[i], "--module") == 0 && i + 1 < argc) {
                snprintf(cfg.module_id, sizeof(cfg.module_id), "%s", argv[++i]);
            } else {
                fprintf(stderr, "xnusu: unknown roothide option %s\n", argv[i]);
                return 1;
            }
        }
        cfg.generation++;
        int rc = save_and_sync_roothide(&cfg);
        if (rc != XNUSU_ERR_OK) { fprintf(stderr, "xnusu: invalid or failed roothide (%d)\n", rc); return 1; }
        printf("ok enabled=%u mode=%s flags=0x%x\n", cfg.enabled,
               cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY ? "denylist" : "all-third-party",
               cfg.flags);
        return 0;
    }
    fprintf(stderr, "xnusu: unknown roothide subcommand %s\n", argv[0]);
    return 1;
}

static int cmd_stealth(int argc, char **argv) {
    (void)argc;
    (void)argv;
    xnusu_port_table_t pt;
    xnusu_hide_proc_table_t hp;
    xnusu_hide_sysctl_table_t hs;
    xnusu_hw_spoof_cfg_t hw;
    xnusu_roothide_cfg_t rh;
    (void)load_ports(&pt);
    (void)load_hide_procs(&hp);
    (void)load_hide_sysctls(&hs);
    (void)load_hw_spoof(&hw);
    (void)load_roothide(&rh);
    printf("local ports=%u hprocs=%u hsys=%u hw=%u(%s) rh=%u(0x%x)\n",
           pt.rule_count, hp.rule_count, hs.rule_count,
           hw.enabled, hw.preset_id[0] ? hw.preset_id : "-",
           rh.enabled, rh.flags);
    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
        char diag[2048];
        size_t dlen = 0;
        memset(diag, 0, sizeof(diag));
        if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_DIAG, NULL, 0, NULL,
                            (uint8_t *)diag, sizeof(diag) - 1u, &dlen) == XNUSU_ERR_OK) {
            diag[dlen] = '\0';
            char *nl = strchr(diag, '\n');
            if (nl) *nl = '\0';
            printf("kernel %s\n", diag);
        }
        xnusu_kctl_close(&kc);
    } else {
        printf("kernel=offline\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    int i = 1;
    if (i + 1 < argc && strcmp(argv[i], "--root") == 0) {
        g_root = argv[i + 1];
        i += 2;
    }
    if (i >= argc) {
        fprintf(stderr, "Usage: %s [--root <dir>] {status | allow ... | app list | module ... | port ... | proc ... | sysctl ... | hw ... | roothide ... | stealth [status] | overlay list | tweak list | kernel {allow|overlay|tweaks|inject|diag|log|sync} | safemode [on|off|status] | boot-done | respring | reboot | backup <out.json> | restore <in.json> | bugreport <out.zip>}\n", argv[0]);
        return 1;
    }
    const char *cmd = argv[i++];
    if (strcmp(cmd, "status") == 0) return cmd_status();
    if (strcmp(cmd, "allow") == 0) return cmd_allow(argc - i, argv + i);
    if (strcmp(cmd, "port") == 0) return cmd_port(argc - i, argv + i);
    if (strcmp(cmd, "proc") == 0) return cmd_proc_hide(argc - i, argv + i);
    if (strcmp(cmd, "sysctl") == 0) return cmd_sysctl_hide(argc - i, argv + i);
    if (strcmp(cmd, "hw") == 0) return cmd_hw_spoof(argc - i, argv + i);
    if (strcmp(cmd, "roothide") == 0) return cmd_roothide(argc - i, argv + i);
    if (strcmp(cmd, "stealth") == 0) return cmd_stealth(argc - i, argv + i);
    if (strcmp(cmd, "app") == 0 && i < argc && strcmp(argv[i], "list") == 0) {
        uint8_t *jbuf = NULL;
        size_t jlen = 0;
        if (xnusu_scan_apps_json(&jbuf, &jlen) != XNUSU_ERR_OK || !jbuf) {
            fprintf(stderr, "xnusu: app list failed\n");
            return 1;
        }
        fwrite(jbuf, 1, jlen, stdout);
        putchar('\n');
        free(jbuf);
        return 0;
    }
    if (strcmp(cmd, "module") == 0) return cmd_module(argc - i, argv + i);
    if (strcmp(cmd, "overlay") == 0 && i < argc && strcmp(argv[i], "list") == 0) return cmd_overlay_list();
    if (strcmp(cmd, "tweak") == 0 && i < argc && strcmp(argv[i], "list") == 0) return cmd_tweak_list();
    if (strcmp(cmd, "kernel") == 0) return cmd_kernel(argc - i, argv + i);
    if (strcmp(cmd, "safemode") == 0) return cmd_safemode(argc - i, argv + i);
    if (strcmp(cmd, "boot-done") == 0) return cmd_boot_done();
    if (strcmp(cmd, "backup") == 0 && i < argc) {
        xnusu_policy_table_t allow;
        (void)load_allow(&allow);
        uint8_t *jbuf = NULL;
        size_t jlen = 0;
        if (xnusu_export_backup_json(g_root, &allow, &jbuf, &jlen) != XNUSU_ERR_OK || !jbuf) {
            fprintf(stderr, "xnusu: backup export failed\n");
            return 1;
        }
        int wrc = xnusu_fs_write_atomic(argv[i], jbuf, jlen, 0600);
        free(jbuf);
        if (wrc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: write %s failed (rc=%d)\n", argv[i], wrc);
            return 1;
        }
        printf("ok backup=%s bytes=%zu\n", argv[i], jlen);
        return 0;
    }
    if (strcmp(cmd, "restore") == 0 && i < argc) {
        xnusu_policy_table_t allow;
        (void)load_allow(&allow);
        uint8_t *jbuf = NULL;
        size_t jlen = 0;
        if (xnusu_fs_read_file(argv[i], 512u * 1024u, &jbuf, &jlen) != XNUSU_ERR_OK || !jbuf) {
            fprintf(stderr, "xnusu: read %s failed\n", argv[i]);
            return 1;
        }
        bool changed = false;
        char msg[256];
        int rc = xnusu_import_backup_json(g_root, jbuf, jlen, &allow, &changed, msg, sizeof(msg));
        free(jbuf);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: restore failed: %s\n", msg);
            return 1;
        }
        if (changed) (void)save_and_sync_allow(&allow);
        else notify_daemon_reload();
        printf("ok %s\n", msg);
        return 0;
    }
    if (strcmp(cmd, "bugreport") == 0 && i < argc) {
        xnusu_policy_table_t allow;
        xnusu_overlay_table_t ov;
        xnusu_tweak_table_t tw;
        (void)load_allow(&allow);
        xnusu_overlay_init(&ov);
        xnusu_tweak_init(&tw);
        uint8_t *buf = NULL;
        size_t len = 0;
        char p[PATH_MAX];
        make_path(p, "overlays.bin");
        if (xnusu_fs_read_file(p, 256u * 1024u, &buf, &len) == XNUSU_ERR_OK) {
            (void)xnusu_decode_overlays(buf, len, &ov);
            free(buf);
        }
        buf = NULL; len = 0;
        make_path(p, "tweaks.bin");
        if (xnusu_fs_read_file(p, 256u * 1024u, &buf, &len) == XNUSU_ERR_OK) {
            (void)xnusu_decode_tweaks(buf, len, &tw);
            free(buf);
        }
        buf = NULL; len = 0;
        make_path(p, "var/run/mod-health.json");
        (void)xnusu_fs_read_file(p, 65536u, &buf, &len);
        uint8_t *zbuf = NULL;
        size_t zlen = 0;
        int zrc = xnusu_build_bugreport_zip(g_root, &allow, &ov, &tw, (const char *)buf, len, &zbuf, &zlen);
        free(buf);
        if (zrc != XNUSU_ERR_OK || !zbuf) {
            fprintf(stderr, "xnusu: bugreport failed (rc=%d)\n", zrc);
            return 1;
        }
        int wrc = xnusu_fs_write_atomic(argv[i], zbuf, zlen, 0600);
        free(zbuf);
        if (wrc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: write %s failed (rc=%d)\n", argv[i], wrc);
            return 1;
        }
        printf("ok bugreport=%s bytes=%zu\n", argv[i], zlen);
        return 0;
    }
    if (strcmp(cmd, "respring") == 0) {
        int pid = -1;
        int rc = xnusu_mod_pkg_respring(&pid);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: respring failed (rc=%d)\n", rc);
            return 1;
        }
        printf("ok respring pid=%d\n", pid);
        return 0;
    }
    if (strcmp(cmd, "reboot") == 0) {
        int rc = xnusu_mod_pkg_reboot();
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "xnusu: reboot failed (rc=%d)\n", rc);
            return 1;
        }
        return 0;
    }
    fprintf(stderr, "xnusu: unknown command %s\n", cmd);
    return 1;
}
