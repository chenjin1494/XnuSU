/* SPDX-License-Identifier: MIT
 * xnusu - Native arm64e CLI for managing XnuSU allowlist, modules, overlays, and Safe Mode.
 */
#include "../daemon/kctl_client.h"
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
    if (argc < 2 || !xnusu_module_id_valid(argv[1])) {
        fprintf(stderr, "Usage: xnusu module {list | enable <id> | disable <id> | remove <id>}\n");
        return 1;
    }
    char mdir[PATH_MAX], flag[PATH_MAX];
    snprintf(mdir, sizeof(mdir), "%s/%s", mroot, argv[1]);
    struct stat st;
    if (lstat(mdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "xnusu: module %s not found\n", argv[1]);
        return 1;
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
        char *buf = (char *)calloc(1, XNUSU_LOG_RING_BYTES);
        if (!buf) { xnusu_kctl_close(&kc); return 1; }
        size_t rlen = 0;
        rc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_LOG, NULL, 0, NULL, (uint8_t *)buf, XNUSU_LOG_RING_BYTES - 1u, &rlen);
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

int main(int argc, char **argv) {
    int i = 1;
    if (i + 1 < argc && strcmp(argv[i], "--root") == 0) {
        g_root = argv[i + 1];
        i += 2;
    }
    if (i >= argc) {
        fprintf(stderr, "Usage: %s [--root <dir>] {status | allow ... | module ... | overlay list | tweak list | kernel {allow|overlay|tweaks|inject|diag|log|sync} | safemode [on|off|status] | boot-done}\n", argv[0]);
        return 1;
    }
    const char *cmd = argv[i++];
    if (strcmp(cmd, "status") == 0) return cmd_status();
    if (strcmp(cmd, "allow") == 0) return cmd_allow(argc - i, argv + i);
    if (strcmp(cmd, "module") == 0) return cmd_module(argc - i, argv + i);
    if (strcmp(cmd, "overlay") == 0 && i < argc && strcmp(argv[i], "list") == 0) return cmd_overlay_list();
    if (strcmp(cmd, "tweak") == 0 && i < argc && strcmp(argv[i], "list") == 0) return cmd_tweak_list();
    if (strcmp(cmd, "kernel") == 0) return cmd_kernel(argc - i, argv + i);
    if (strcmp(cmd, "safemode") == 0) return cmd_safemode(argc - i, argv + i);
    if (strcmp(cmd, "boot-done") == 0) return cmd_boot_done();
    fprintf(stderr, "xnusu: unknown command %s\n", cmd);
    return 1;
}
