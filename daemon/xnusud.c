/* SPDX-License-Identifier: MIT
 * xnusud - Native arm64e daemon for XnuSU.
 *
 * Responsibilities:
 *   1. Enforce stealth directory layout & 0700/0600 permissions.
 *   2. Verify SHA-256 protected recovery state, allowlist, and overlay files.
 *   3. Run boot-loop counter -> auto Safe Mode after 2 incomplete boots.
 *   4. Process module lifecycle flags (remove/update/disable) and collect overlay/tweak metadata.
 *   5. Push allowlist/overlay snapshots to kernel kctl (org.unixnu.xnusu) when present.
 *   6. Run stage hooks (post-fs-data -> service -> boot-completed): native Mach-O first,
 *      optional fallback to Procursus sh/bash for .sh scripts.
 *   7. Track spawned service children via kqueue EVFILT_PROC (NOTE_EXIT) and clean shutdown.
 */
#include "kctl_client.h"
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/event.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#endif

extern char **environ;

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;
static pid_t g_service_pids[XNUSU_MAX_MODULES];
static uint32_t g_service_pid_count = 0;

static void on_term(int sig) { (void)sig; g_stop = 1; }
static void on_reload(int sig) { (void)sig; g_reload = 1; }

typedef struct {
    char root[PATH_MAX];
    char safe_file[PATH_MAX];
    char state_file[PATH_MAX];
    char allow_file[PATH_MAX];
    char overlay_file[PATH_MAX];
    char tweaks_file[PATH_MAX];
    char modules_dir[PATH_MAX];
    char log_dir[PATH_MAX];
    char log_file[PATH_MAX];
    char run_dir[PATH_MAX];
    char pid_file[PATH_MAX];
    bool once;
    bool no_kctl;
    bool mark_done;
} daemon_cfg_t;

static int g_log_fd = -1;

static void dlog(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 1u, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(line) - 1u) n = (int)(sizeof(line) - 2u);
    line[n++] = '\n';
    if (g_log_fd >= 0) (void)write(g_log_fd, line, (size_t)n);
    else (void)write(STDERR_FILENO, line, (size_t)n);
}

static void init_cfg_paths(daemon_cfg_t *cfg, const char *root) {
    snprintf(cfg->root, sizeof(cfg->root), "%s", root);
    snprintf(cfg->safe_file, sizeof(cfg->safe_file), "%s/.safe_mode", root);
    snprintf(cfg->state_file, sizeof(cfg->state_file), "%s/state.bin", root);
    snprintf(cfg->allow_file, sizeof(cfg->allow_file), "%s/allowlist.bin", root);
    snprintf(cfg->overlay_file, sizeof(cfg->overlay_file), "%s/overlays.bin", root);
    snprintf(cfg->tweaks_file, sizeof(cfg->tweaks_file), "%s/tweaks.bin", root);
    snprintf(cfg->modules_dir, sizeof(cfg->modules_dir), "%s/modules", root);
    snprintf(cfg->log_dir, sizeof(cfg->log_dir), "%s/var/log", root);
    snprintf(cfg->log_file, sizeof(cfg->log_file), "%s/var/log/xnusud.log", root);
    snprintf(cfg->run_dir, sizeof(cfg->run_dir), "%s/var/run", root);
    snprintf(cfg->pid_file, sizeof(cfg->pid_file), "%s/var/run/xnusud.pid", root);
}

static bool boot_arg_enabled(const char *arg) {
#if defined(__APPLE__)
    char buf[1024];
    size_t sz = sizeof(buf) - 1u;
    memset(buf, 0, sizeof(buf));
    if (sysctlbyname("kern.bootargs", buf, &sz, NULL, 0) != 0) return false;
    buf[sz < sizeof(buf) ? sz : sizeof(buf) - 1u] = '\0';
    return strstr(buf, arg) != NULL;
#else
    (void)arg;
    return false;
#endif
}

static bool boot_arg_safe_enabled(void) {
    return boot_arg_enabled("xnusu-safe=1");
}

static bool boot_arg_xnusu_enabled(void) {
    return boot_arg_enabled("xnusu=1");
}

static bool file_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static bool is_exec_file(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static bool is_exec_target(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static bool is_regular_file(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static const char *find_fallback_shell(void) {
    if (is_exec_target(XNUSU_SH_PATH)) return XNUSU_SH_PATH;
    if (is_exec_target(XNUSU_FALLBACK_SH)) return XNUSU_FALLBACK_SH;
    if (is_exec_target(XNUSU_FALLBACK_BASH)) return XNUSU_FALLBACK_BASH;
    return NULL;
}

static void save_state(const daemon_cfg_t *cfg, const xnusu_recovery_state_t *st) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_encode_recovery_state(st, &buf, &len) == XNUSU_ERR_OK) {
        if (xnusu_fs_write_atomic(cfg->state_file, buf, len, 0600) != XNUSU_ERR_OK) {
            dlog("xnusud: failed to persist %s", cfg->state_file);
        }
        free(buf);
    }
}

static void load_or_init_state(const daemon_cfg_t *cfg, xnusu_recovery_state_t *st) {
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(cfg->state_file, 4096, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) {
        xnusu_recovery_init(st);
        return;
    }
    if (rc != XNUSU_ERR_OK || xnusu_decode_recovery_state(buf, len, st) != XNUSU_ERR_OK) {
        dlog("xnusud: corrupt state.bin detected; forcing safe mode");
        xnusu_recovery_init(st);
        st->safe_mode_active = 1;
        st->safe_mode_reason = XNUSU_SAFE_CORRUPT_DATA;
    }
    free(buf);
}

static void load_allowlist(const daemon_cfg_t *cfg, xnusu_policy_table_t *tbl, bool *corrupt) {
    xnusu_policy_init(tbl);
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(cfg->allow_file, 256 * 1024, &buf, &len);
    if (rc == XNUSU_ERR_NOT_FOUND) return;
    if (rc != XNUSU_ERR_OK || xnusu_decode_allowlist(buf, len, tbl) != XNUSU_ERR_OK) {
        dlog("xnusud: corrupt allowlist.bin; clearing table and forcing safe mode");
        xnusu_policy_init(tbl);
        *corrupt = true;
    }
    free(buf);
}

/* Recursively collect files under <module>/overlay/ into virtual overlay rules. */
static void collect_overlay_dir(
    const char *module_id,
    const char *base_dir,
    const char *rel_prefix,
    xnusu_overlay_table_t *overlays,
    uint32_t depth) {
    if (depth > 16) return;
    char scan_path[PATH_MAX];
    if (rel_prefix[0] == '\0') snprintf(scan_path, sizeof(scan_path), "%s", base_dir);
    else snprintf(scan_path, sizeof(scan_path), "%s%s", base_dir, rel_prefix);

    DIR *dp = opendir(scan_path);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char rel[PATH_MAX];
        int rn = snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, de->d_name);
        if (rn <= 0 || (size_t)rn >= sizeof(rel)) continue;

        char full[PATH_MAX];
        int fn = snprintf(full, sizeof(full), "%s%s", base_dir, rel);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;

        struct stat st;
        if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            char dir_marker[PATH_MAX];
            int dm = snprintf(dir_marker, sizeof(dir_marker), "%s/.xnusu-dir-overlay", full);
            if (dm > 0 && (size_t)dm < sizeof(dir_marker) && file_exists(dir_marker)) {
                xnusu_overlay_rule_t dr;
                memset(&dr, 0, sizeof(dr));
                dr.enabled = 1;
                dr.is_dir = 1;
                dr.scope = XNUSU_SCOPE_ALL_ALLOWED;
                dr.priority = 90;
                snprintf(dr.module_id, sizeof(dr.module_id), "%s", module_id);
                if (strlen(rel) < sizeof(dr.virtual_path) && strlen(full) < sizeof(dr.real_path)) {
                    snprintf(dr.virtual_path, sizeof(dr.virtual_path), "%s", rel);
                    snprintf(dr.real_path, sizeof(dr.real_path), "%s", full);
                    int rc = xnusu_overlay_add_rule(overlays, &dr);
                    if (rc != XNUSU_ERR_OK) {
                        dlog("xnusud: skip dir overlay mod=%s vpath=%s rc=%d", module_id, dr.virtual_path, rc);
                    }
                }
                continue;
            }
            collect_overlay_dir(module_id, base_dir, rel, overlays, depth + 1u);
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;
        if (strcmp(de->d_name, ".xnusu-dir-overlay") == 0) continue;

        xnusu_overlay_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.scope = XNUSU_SCOPE_ALL_ALLOWED;
        r.priority = 100;
        snprintf(r.module_id, sizeof(r.module_id), "%s", module_id);

        const char *wo_suffix = ".xnusu-whiteout";
        size_t rlen = strlen(rel);
        size_t wlen = strlen(wo_suffix);
        if (rlen > wlen && strcmp(rel + rlen - wlen, wo_suffix) == 0) {
            r.is_whiteout = 1;
            size_t vlen = rlen - wlen;
            if (vlen >= sizeof(r.virtual_path)) continue;
            memcpy(r.virtual_path, rel, vlen);
            r.virtual_path[vlen] = '\0';
        } else {
            if (strlen(rel) >= sizeof(r.virtual_path) || strlen(full) >= sizeof(r.real_path)) continue;
            snprintf(r.virtual_path, sizeof(r.virtual_path), "%s", rel);
            snprintf(r.real_path, sizeof(r.real_path), "%s", full);
        }
        int rc = xnusu_overlay_add_rule(overlays, &r);
        if (rc != XNUSU_ERR_OK) {
            dlog("xnusud: skip overlay rule mod=%s vpath=%s rc=%d", module_id, r.virtual_path, rc);
        }
    }
    closedir(dp);
}

/* Collect Filter.{Bundles,Executables,Mode,Classes} from <module>/tweaks/<name>.plist. */
static void collect_tweak_dir(const char *module_id, const char *tdir, xnusu_tweak_table_t *tweaks) {
    DIR *dp = opendir(tdir);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.') continue;
        size_t n = strlen(de->d_name);
        if (n <= 6 || strcmp(de->d_name + n - 6, ".plist") != 0) continue;
        char full[PATH_MAX];
        int fn = snprintf(full, sizeof(full), "%s/%s", tdir, de->d_name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
        uint8_t *pbuf = NULL;
        size_t plen = 0;
        if (xnusu_fs_read_file(full, 65536, &pbuf, &plen) != XNUSU_ERR_OK) continue;
        xnusu_tweak_filter_t f;
        int prc = xnusu_tweak_filter_parse_simple((const char *)pbuf, plen, &f);
        free(pbuf);
        if (prc != XNUSU_ERR_OK) continue;
        int arc = xnusu_tweak_add_from_filter(tweaks, module_id, &f);
        if (arc != XNUSU_ERR_OK) {
            dlog("xnusud: skip tweak filter mod=%s file=%s rc=%d", module_id, de->d_name, arc);
        }
    }
    closedir(dp);
}

static uint32_t scan_modules(
    const daemon_cfg_t *cfg,
    bool safe_mode,
    xnusu_module_meta_t out_mods[XNUSU_MAX_MODULES],
    xnusu_overlay_table_t *overlays,
    xnusu_tweak_table_t *tweaks) {
    xnusu_overlay_init(overlays);
    xnusu_tweak_init(tweaks);
    uint32_t count = 0;
    DIR *dp = opendir(cfg->modules_dir);
    if (!dp) return 0;

    struct dirent *de;
    while ((de = readdir(dp)) != NULL && count < XNUSU_MAX_MODULES) {
        if (de->d_name[0] == '.') continue;
        if (!xnusu_module_id_valid(de->d_name)) continue;

        char mdir[PATH_MAX];
        int mn = snprintf(mdir, sizeof(mdir), "%s/%s", cfg->modules_dir, de->d_name);
        if (mn <= 0 || (size_t)mn >= sizeof(mdir)) continue;

        struct stat mst;
        if (lstat(mdir, &mst) != 0 || !S_ISDIR(mst.st_mode)) continue;

        char rm_flag[PATH_MAX], dis_flag[PATH_MAX], upd_flag[PATH_MAX];
        snprintf(rm_flag, sizeof(rm_flag), "%s/remove", mdir);
        snprintf(dis_flag, sizeof(dis_flag), "%s/disable", mdir);
        snprintf(upd_flag, sizeof(upd_flag), "%s/update", mdir);

        if (file_exists(rm_flag)) {
            dlog("xnusud: removing module %s", de->d_name);
            (void)xnusu_fs_remove_tree(mdir);
            continue;
        }

        char prop_path[PATH_MAX];
        snprintf(prop_path, sizeof(prop_path), "%s/module.prop", mdir);
        uint8_t *pbuf = NULL;
        size_t plen = 0;
        if (xnusu_fs_read_file(prop_path, 16384, &pbuf, &plen) != XNUSU_ERR_OK) {
            dlog("xnusud: skip module %s (missing/unreadable module.prop)", de->d_name);
            continue;
        }
        xnusu_module_meta_t meta;
        int rc = xnusu_module_parse_prop((const char *)pbuf, plen, &meta);
        free(pbuf);
        if (rc != XNUSU_ERR_OK || strcmp(meta.id, de->d_name) != 0) {
            dlog("xnusud: skip module %s (invalid module.prop or id mismatch)", de->d_name);
            continue;
        }

        xnusu_module_plan_flags(&meta, file_exists(dis_flag), false, file_exists(upd_flag));

        char check[PATH_MAX];
        snprintf(check, sizeof(check), "%s/overlay", mdir);
        if (file_exists(check)) meta.flags |= XNUSU_MOD_FLAG_OVERLAY;
        snprintf(check, sizeof(check), "%s/tweaks", mdir);
        if (file_exists(check)) meta.flags |= XNUSU_MOD_FLAG_TWEAKS;
        snprintf(check, sizeof(check), "%s/post-fs-data", mdir);
        bool has_pfd = is_exec_file(check);
        snprintf(check, sizeof(check), "%s/post-fs-data.sh", mdir);
        if (has_pfd || is_regular_file(check)) meta.flags |= XNUSU_MOD_FLAG_POST_FS_DATA;
        snprintf(check, sizeof(check), "%s/service", mdir);
        bool has_svc = is_exec_file(check);
        snprintf(check, sizeof(check), "%s/service.sh", mdir);
        if (has_svc || is_regular_file(check)) meta.flags |= XNUSU_MOD_FLAG_SERVICE;
        snprintf(check, sizeof(check), "%s/boot-completed", mdir);
        bool has_bc = is_exec_file(check);
        snprintf(check, sizeof(check), "%s/boot-completed.sh", mdir);
        if (has_bc || is_regular_file(check)) meta.flags |= XNUSU_MOD_FLAG_BOOT_COMPLETE;

        if (xnusu_module_is_active(&meta, safe_mode) && (meta.flags & XNUSU_MOD_FLAG_OVERLAY)) {
            char odir[PATH_MAX];
            snprintf(odir, sizeof(odir), "%s/overlay", mdir);
            collect_overlay_dir(meta.id, odir, "", overlays, 0);
        }
        if (xnusu_module_is_active(&meta, safe_mode) && (meta.flags & XNUSU_MOD_FLAG_TWEAKS)) {
            char tdir[PATH_MAX];
            snprintf(tdir, sizeof(tdir), "%s/tweaks", mdir);
            collect_tweak_dir(meta.id, tdir, tweaks);
        }
        out_mods[count++] = meta;
    }
    closedir(dp);
    return count;
}

static pid_t spawn_hook(const char *mdir, const char *stage_name, const char *module_id, bool wait_done, int timeout_s) {
    char native_path[PATH_MAX];
    char script_path[PATH_MAX];
    snprintf(native_path, sizeof(native_path), "%s/%s", mdir, stage_name);
    snprintf(script_path, sizeof(script_path), "%s/%s.sh", mdir, stage_name);

    char *argv_buf[3] = { NULL, NULL, NULL };
    const char *exec_path = NULL;
    if (is_exec_file(native_path)) {
        exec_path = native_path;
        argv_buf[0] = native_path;
    } else if (is_regular_file(script_path)) {
        const char *sh = find_fallback_shell();
        if (!sh) {
            dlog("xnusud: skip %s/%s.sh (no Procursus sh present)", module_id, stage_name);
            return -1;
        }
        exec_path = sh;
        argv_buf[0] = (char *)sh;
        argv_buf[1] = script_path;
    } else {
        return -1;
    }

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (g_log_fd >= 0) {
        posix_spawn_file_actions_adddup2(&fa, g_log_fd, STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&fa, g_log_fd, STDERR_FILENO);
    }
    pid_t pid = -1;
    int rc = posix_spawn(&pid, exec_path, &fa, NULL, argv_buf, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0 || pid <= 0) {
        dlog("xnusud: spawn %s/%s failed rc=%d", module_id, stage_name, rc);
        return -1;
    }
    dlog("xnusud: spawned %s/%s pid=%d", module_id, stage_name, (int)pid);
    if (!wait_done) return pid;

    int elapsed_ms = 0;
    int limit_ms = timeout_s * 1000;
    while (elapsed_ms < limit_ms) {
        int status = 0;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            dlog("xnusud: %s/%s exited status=%d", module_id, stage_name, status);
            return 0;
        }
        if (w < 0 && errno != EINTR) break;
        usleep(50000);
        elapsed_ms += 50;
    }
    dlog("xnusud: %s/%s timed out (%ds); killing pid=%d", module_id, stage_name, timeout_s, (int)pid);
    (void)kill(pid, SIGTERM);
    usleep(200000);
    (void)kill(pid, SIGKILL);
    int st = 0;
    (void)waitpid(pid, &st, 0);
    return -1;
}

static void sync_kernel(
    const daemon_cfg_t *cfg,
    const xnusu_policy_table_t *allow,
    const xnusu_overlay_table_t *overlays,
    const xnusu_tweak_table_t *tweaks,
    const xnusu_recovery_state_t *st,
    bool mark_done) {
    if (cfg->no_kctl) return;
    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open(&kc);
    if (rc != XNUSU_ERR_OK) {
        dlog("xnusud: kernel kctl %s unavailable (rc=%d); staying in userspace-only mode", XNUSU_KCTL_NAME, rc);
        return;
    }

    xnusu_safe_mode_req_t sreq = { st->safe_mode_active, st->safe_mode_reason };
    (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_SAFE_MODE, (const uint8_t *)&sreq, sizeof(sreq), NULL, NULL, 0, NULL);

    uint8_t *abuf = NULL;
    size_t alen = 0;
    if (xnusu_encode_allowlist(allow, &abuf, &alen) == XNUSU_ERR_OK) {
        if (alen <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(&kc, XNUSU_CMD_SET_ALLOWLIST, abuf, alen, NULL, NULL, 0, NULL);
            dlog("xnusud: synced allowlist (%u rules) rc=%d", allow->rule_count, krc);
        }
        free(abuf);
    }

    uint8_t *obuf = NULL;
    size_t olen = 0;
    if (xnusu_encode_overlays(overlays, &obuf, &olen) == XNUSU_ERR_OK) {
        if (olen <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(&kc, XNUSU_CMD_SET_OVERLAYS, obuf, olen, NULL, NULL, 0, NULL);
            dlog("xnusud: synced overlays (%u rules) rc=%d", overlays->rule_count, krc);
        }
        free(obuf);
    }

    uint8_t *tbuf = NULL;
    size_t tlen = 0;
    if (xnusu_encode_tweaks(tweaks, &tbuf, &tlen) == XNUSU_ERR_OK) {
        if (tlen <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(&kc, XNUSU_CMD_SET_TWEAK_FILTERS, tbuf, tlen, NULL, NULL, 0, NULL);
            dlog("xnusud: synced tweak_filters (%u rules) rc=%d", tweaks->rule_count, krc);
        }
        free(tbuf);
    }

    if (mark_done) {
        int krc = xnusu_kctl_call(&kc, XNUSU_CMD_MARK_BOOT_COMPLETED, NULL, 0, NULL, NULL, 0, NULL);
        dlog("xnusud: notified kernel boot-completed rc=%d", krc);
    }
    xnusu_kctl_close(&kc);
}

static void run_stage(
    const daemon_cfg_t *cfg,
    const xnusu_module_meta_t *mods,
    uint32_t mod_count,
    bool safe_mode,
    const char *stage,
    uint32_t flag,
    bool wait_done,
    int kq) {
    if (safe_mode) return;
    for (uint32_t i = 0; i < mod_count; i++) {
        if (!xnusu_module_is_active(&mods[i], safe_mode)) continue;
        if ((mods[i].flags & flag) == 0) continue;
        char mdir[PATH_MAX];
        snprintf(mdir, sizeof(mdir), "%s/%s", cfg->modules_dir, mods[i].id);
        pid_t child = spawn_hook(mdir, stage, mods[i].id, wait_done, 15);
        if (!wait_done && child > 0 && g_service_pid_count < XNUSU_MAX_MODULES) {
            g_service_pids[g_service_pid_count++] = child;
        }
#if defined(__APPLE__)
        if (!wait_done && child > 0 && kq >= 0) {
            struct kevent ev;
            EV_SET(&ev, (uintptr_t)child, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
            (void)kevent(kq, &ev, 1, NULL, 0, NULL);
        }
#else
        (void)child;
        (void)kq;
#endif
    }
}

static void persist_overlay_snapshot(const daemon_cfg_t *cfg, const xnusu_overlay_table_t *overlays) {
    uint8_t *obuf = NULL;
    size_t olen = 0;
    if (xnusu_encode_overlays(overlays, &obuf, &olen) == XNUSU_ERR_OK) {
        (void)xnusu_fs_write_atomic(cfg->overlay_file, obuf, olen, 0600);
        free(obuf);
    }
}

static void persist_tweak_snapshot(const daemon_cfg_t *cfg, const xnusu_tweak_table_t *tweaks) {
    uint8_t *tbuf = NULL;
    size_t tlen = 0;
    if (xnusu_encode_tweaks(tweaks, &tbuf, &tlen) == XNUSU_ERR_OK) {
        (void)xnusu_fs_write_atomic(cfg->tweaks_file, tbuf, tlen, 0600);
        free(tbuf);
    }
}

/* Precompile active module tweak entries so XnuSULoader skips scanning every module directory. */
static void persist_tweak_manifest(
    const daemon_cfg_t *cfg,
    const xnusu_module_meta_t *mods,
    uint32_t mod_count,
    bool safe_mode) {
    char mpath[PATH_MAX];
    snprintf(mpath, sizeof(mpath), "%s/.tweak-manifest.plist", cfg->modules_dir);
    size_t cap = 64u * 1024u;
    char *xml = (char *)malloc(cap);
    if (!xml) return;
    size_t off = (size_t)snprintf(xml, cap,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><array>\n");
    if (!safe_mode) {
        for (uint32_t i = 0; i < mod_count && off + 512u < cap; i++) {
            if (!xnusu_module_is_active(&mods[i], safe_mode) || (mods[i].flags & XNUSU_MOD_FLAG_TWEAKS) == 0) {
                continue;
            }
            char tdir[PATH_MAX];
            snprintf(tdir, sizeof(tdir), "%s/%s/tweaks", cfg->modules_dir, mods[i].id);
            DIR *dp = opendir(tdir);
            if (!dp) continue;
            struct dirent *de;
            while ((de = readdir(dp)) != NULL && off + 1024u < cap) {
                if (de->d_name[0] == '.') continue;
                size_t n = strlen(de->d_name);
                if (n <= 6 || strcmp(de->d_name + n - 6, ".dylib") != 0) continue;
                char dylib[PATH_MAX], plist[PATH_MAX];
                snprintf(dylib, sizeof(dylib), "%s/%s", tdir, de->d_name);
                snprintf(plist, sizeof(plist), "%s/%.*s.plist", tdir, (int)(n - 6), de->d_name);
                if (!is_regular_file(plist)) continue;
                int w = snprintf(xml + off, cap - off,
                    "<dict><key>dylib</key><string>%s</string><key>plist</key><string>%s</string></dict>\n",
                    dylib, plist);
                if (w > 0 && off + (size_t)w < cap) off += (size_t)w;
            }
            closedir(dp);
        }
    }
    if (off + 32u < cap) {
        off += (size_t)snprintf(xml + off, cap - off, "</array></plist>\n");
        (void)xnusu_fs_write_atomic(mpath, (const uint8_t *)xml, off, 0644);
    }
    free(xml);
}

static void push_log_tail_to_kernel(const daemon_cfg_t *cfg) {
    if (cfg->no_kctl) return;
    int fd = open(cfg->log_file, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }
    size_t max_bytes = XNUSU_LOG_RING_BYTES - 1u;
    if ((uint64_t)st.st_size > max_bytes) {
        (void)lseek(fd, st.st_size - (off_t)max_bytes, SEEK_SET);
    }
    uint8_t *buf = (uint8_t *)malloc(max_bytes + 1u);
    if (!buf) { close(fd); return; }
    size_t total = 0;
    while (total < max_bytes) {
        ssize_t r = read(fd, buf + total, max_bytes - total);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
        (void)xnusu_kctl_call(&kc, XNUSU_CMD_SET_LOG, buf, total, NULL, NULL, 0, NULL);
        xnusu_kctl_close(&kc);
    }
    free(buf);
}

static void apply_module_action(const daemon_cfg_t *cfg, const xnusu_mod_action_req_t *act) {
    if (!act || !xnusu_module_id_valid(act->module_id)) return;
    char mdir[PATH_MAX], flag[PATH_MAX];
    snprintf(mdir, sizeof(mdir), "%s/%s", cfg->modules_dir, act->module_id);
    struct stat st;
    if (lstat(mdir, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    if (act->action == XNUSU_MOD_ACT_ENABLE) {
        snprintf(flag, sizeof(flag), "%s/disable", mdir);
        (void)unlink(flag);
        dlog("xnusud: mgr enabled module %s", act->module_id);
    } else if (act->action == XNUSU_MOD_ACT_DISABLE) {
        snprintf(flag, sizeof(flag), "%s/disable", mdir);
        int fd = open(flag, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd >= 0) close(fd);
        dlog("xnusud: mgr disabled module %s", act->module_id);
    } else if (act->action == XNUSU_MOD_ACT_REMOVE) {
        snprintf(flag, sizeof(flag), "%s/remove", mdir);
        int fd = open(flag, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd >= 0) close(fd);
        dlog("xnusud: mgr marked remove for module %s", act->module_id);
    }
    g_reload = 1;
}

static void stop_service_children(void) {
    for (uint32_t i = 0; i < g_service_pid_count; i++) {
        if (g_service_pids[i] > 1) {
            (void)kill(g_service_pids[i], SIGTERM);
        }
    }
    for (uint32_t i = 0; i < g_service_pid_count; i++) {
        if (g_service_pids[i] > 1) {
            int st = 0;
            (void)waitpid(g_service_pids[i], &st, WNOHANG);
        }
    }
    g_service_pid_count = 0;
}

#if defined(__APPLE__)
/* Restart SpringBoard at most once per boot if it launched before xnusud pushed
 * matching com.apple.springboard rules and tweak filters to the kernel. */
static void maybe_restart_springboard_once(
    const daemon_cfg_t *cfg,
    const xnusu_policy_table_t *allow,
    const xnusu_tweak_table_t *tweaks,
    bool safe_mode,
    const struct timeval *sync_tv) {
    if (cfg->once || safe_mode || !sync_tv) return;
    static const char kSbExec[] = "/System/Library/CoreServices/SpringBoard.app/SpringBoard";
    static const char kSbBid[] = "com.apple.springboard";

    bool rule_allows_sb = false;
    for (uint32_t i = 0; i < allow->rule_count; i++) {
        const xnusu_allow_rule_t *r = &allow->rules[i];
        if (r->enabled && (r->profile & XNUSU_PROF_TWEAK_INJECT) != 0 &&
            strcmp(r->exec_path, kSbExec) == 0) {
            rule_allows_sb = true;
            break;
        }
    }
    if (!rule_allows_sb || !xnusu_tweak_table_matches(tweaks, kSbBid, "SpringBoard")) {
        return;
    }

    struct timeval boottv;
    size_t blen = sizeof(boottv);
    memset(&boottv, 0, sizeof(boottv));
    if (sysctlbyname("kern.boottime", &boottv, &blen, NULL, 0) != 0 || boottv.tv_sec <= 0) {
        return;
    }

    char marker[PATH_MAX];
    snprintf(marker, sizeof(marker), "%s/sb-restarted", cfg->run_dir);
    uint8_t *mbuf = NULL;
    size_t mlen = 0;
    if (xnusu_fs_read_file(marker, 64, &mbuf, &mlen) == XNUSU_ERR_OK) {
        char tmp[64];
        size_t n = mlen < sizeof(tmp) - 1u ? mlen : sizeof(tmp) - 1u;
        memcpy(tmp, mbuf, n);
        tmp[n] = '\0';
        free(mbuf);
        if (strtoll(tmp, NULL, 10) == (long long)boottv.tv_sec) {
            return;
        }
    }

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t plist_len = 0;
    if (sysctl(mib, 4, NULL, &plist_len, NULL, 0) != 0 || plist_len == 0) {
        return;
    }
    size_t alloc_len = plist_len + 16u * sizeof(struct kinfo_proc);
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(alloc_len);
    if (!procs) return;
    plist_len = alloc_len;
    pid_t sb_pid = -1;
    struct timeval sb_start = { 0, 0 };
    if (sysctl(mib, 4, procs, &plist_len, NULL, 0) == 0) {
        size_t count = plist_len / sizeof(struct kinfo_proc);
        for (size_t i = 0; i < count; i++) {
            if (strcmp(procs[i].kp_proc.p_comm, "SpringBoard") == 0 && procs[i].kp_proc.p_pid > 1) {
                sb_pid = procs[i].kp_proc.p_pid;
                sb_start = procs[i].kp_proc.p_starttime;
                break;
            }
        }
    }
    free(procs);

    if (sb_pid <= 1) return;
    bool started_early = (sb_start.tv_sec < sync_tv->tv_sec) ||
        (sb_start.tv_sec == sync_tv->tv_sec && sb_start.tv_usec < sync_tv->tv_usec);
    if (!started_early) return;

    char btext[32];
    int bn = snprintf(btext, sizeof(btext), "%lld\n", (long long)boottv.tv_sec);
    if (bn > 0) {
        /* Persist marker before signaling so SpringBoard can never restart-loop. */
        (void)xnusu_fs_write_atomic(marker, (const uint8_t *)btext, (size_t)bn, 0600);
    }
    if (kill(sb_pid, SIGTERM) == 0) {
        dlog("xnusud: restarted SpringBoard pid=%d once for boot=%lld (started before rules synced)",
             (int)sb_pid, (long long)boottv.tv_sec);
    } else {
        dlog("xnusud: failed to restart SpringBoard pid=%d errno=%d", (int)sb_pid, errno);
    }
}
#endif

#if defined(__APPLE__)
static void poll_kernel_changes(
    const daemon_cfg_t *cfg,
    xnusu_policy_table_t *allow,
    xnusu_recovery_state_t *rstate,
    uint32_t *last_policy_dirty,
    uint32_t *last_safe_dirty,
    off_t *last_log_size) {
    if (cfg->no_kctl || cfg->once) return;
    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) != XNUSU_ERR_OK) return;

    xnusu_sync_state_resp_t ss;
    memset(&ss, 0, sizeof(ss));
    size_t sslen = 0;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_SYNC_STATE, NULL, 0, NULL,
                        (uint8_t *)&ss, sizeof(ss), &sslen) == XNUSU_ERR_OK &&
        sslen == sizeof(ss)) {
        /* Only persist explicit Manager safe-mode toggles; never persist boot-arg xnusu-safe=1. */
        if (ss.safe_dirty_seq != *last_safe_dirty) {
            if (ss.manual_safe_active != 0) {
                int fd = open(cfg->safe_file, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
                if (fd >= 0) close(fd);
                xnusu_recovery_set_manual_safe_mode(rstate, true, XNUSU_SAFE_MANUAL_FILE);
            } else {
                (void)unlink(cfg->safe_file);
                xnusu_recovery_set_manual_safe_mode(rstate, false, XNUSU_SAFE_NONE);
            }
            save_state(cfg, rstate);
            *last_safe_dirty = ss.safe_dirty_seq;
            g_reload = 1;
            dlog("xnusud: persisted manual safe_mode=%u from manager (seq=%u)",
                 ss.manual_safe_active, ss.safe_dirty_seq);
        }

        if (ss.policy_dirty_seq != *last_policy_dirty) {
            uint8_t *abuf = (uint8_t *)malloc(XNUSU_MAX_PAYLOAD);
            if (abuf) {
                size_t alen = 0;
                if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_ALLOWLIST, NULL, 0, NULL,
                                    abuf, XNUSU_MAX_PAYLOAD, &alen) == XNUSU_ERR_OK) {
                    xnusu_policy_table_t kallow;
                    if (xnusu_decode_allowlist(abuf, alen, &kallow) == XNUSU_ERR_OK &&
                        xnusu_fs_write_atomic(cfg->allow_file, abuf, alen, 0600) == XNUSU_ERR_OK) {
                        *allow = kallow;
                        *last_policy_dirty = ss.policy_dirty_seq;
                        dlog("xnusud: persisted allowlist (%u rules, dirty=%u) from manager",
                             kallow.rule_count, ss.policy_dirty_seq);
                    }
                }
                free(abuf);
            }
        }

        for (uint32_t i = 0; i < ss.pending_mod_actions && i < 16u; i++) {
            xnusu_mod_action_req_t act;
            memset(&act, 0, sizeof(act));
            size_t alen = 0;
            if (xnusu_kctl_call(&kc, XNUSU_CMD_POP_MOD_ACTION, NULL, 0, NULL,
                                (uint8_t *)&act, sizeof(act), &alen) != XNUSU_ERR_OK ||
                alen != sizeof(act)) {
                break;
            }
            apply_module_action(cfg, &act);
        }
    }
    xnusu_kctl_close(&kc);

    struct stat lst;
    if (lstat(cfg->log_file, &lst) == 0 && lst.st_size != *last_log_size) {
        *last_log_size = lst.st_size;
        push_log_tail_to_kernel(cfg);
    }
}
#endif

int main(int argc, char **argv) {
    daemon_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    const char *root = XNUSU_ROOT;
    cfg.mark_done = true;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root = argv[++i];
        } else if (strcmp(argv[i], "--once") == 0) {
            cfg.once = true;
        } else if (strcmp(argv[i], "--no-kctl") == 0) {
            cfg.no_kctl = true;
        } else if (strcmp(argv[i], "--no-boot-done") == 0) {
            cfg.mark_done = false;
        } else {
            fprintf(stderr, "Usage: %s [--root <dir>] [--once] [--no-kctl] [--no-boot-done]\n", argv[0]);
            return 1;
        }
    }
    init_cfg_paths(&cfg, root);

#if defined(__APPLE__)
    /* Under launchd (long-running mode), stay completely dormant when xnusu=1 is absent. */
    if (!cfg.once && !cfg.no_kctl && !boot_arg_xnusu_enabled()) {
        return 0;
    }
#endif

    /* Root uses 0711 traverse and modules 0755 so opted-in uid=501 tweak hosts
     * (e.g. SpringBoard) can load XnuSULoader.dylib and tweaks; sensitive .bin/var/ stay 0600/0700. */
    (void)xnusu_fs_mkdir_p(cfg.root, 0711);
    (void)xnusu_fs_mkdir_p(cfg.modules_dir, 0755);
    (void)xnusu_fs_mkdir_p(cfg.log_dir, 0700);
    (void)xnusu_fs_mkdir_p(cfg.run_dir, 0700);

    g_log_fd = open(cfg.log_file, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    dlog("=== xnusud starting (root=%s) ===", cfg.root);

    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    signal(SIGUSR1, on_reload);

    char pid_text[32];
    int pn = snprintf(pid_text, sizeof(pid_text), "%ld\n", (long)getpid());
    if (pn > 0) (void)xnusu_fs_write_atomic(cfg.pid_file, (const uint8_t *)pid_text, (size_t)pn, 0600);

    xnusu_recovery_state_t rstate;
    load_or_init_state(&cfg, &rstate);
    xnusu_recovery_begin_boot(&rstate, boot_arg_safe_enabled(), file_exists(cfg.safe_file));
    save_state(&cfg, &rstate);

    xnusu_policy_table_t allow;
    bool allow_corrupt = false;
    load_allowlist(&cfg, &allow, &allow_corrupt);
    if (allow_corrupt) {
        xnusu_recovery_set_manual_safe_mode(&rstate, true, XNUSU_SAFE_CORRUPT_DATA);
        save_state(&cfg, &rstate);
    }

    int kq = -1;
#if defined(__APPLE__)
    kq = kqueue();
#endif

    xnusu_module_meta_t mods[XNUSU_MAX_MODULES];
    xnusu_overlay_table_t overlays;
    xnusu_tweak_table_t tweaks;
    bool safe_mode = !xnusu_recovery_modules_allowed(&rstate);
    uint32_t mod_count = scan_modules(&cfg, safe_mode, mods, &overlays, &tweaks);
    persist_overlay_snapshot(&cfg, &overlays);
    persist_tweak_snapshot(&cfg, &tweaks);
    persist_tweak_manifest(&cfg, mods, mod_count, safe_mode);
    dlog("xnusud: safe_mode=%d reason=%u attempts=%u rules=%u mods=%u overlays=%u tweak_filters=%u",
         safe_mode ? 1 : 0, rstate.safe_mode_reason, rstate.boot_attempts,
         allow.rule_count, mod_count, overlays.rule_count, tweaks.rule_count);

    sync_kernel(&cfg, &allow, &overlays, &tweaks, &rstate, false);
#if defined(__APPLE__)
    struct timeval sync_tv = { 0, 0 };
    (void)gettimeofday(&sync_tv, NULL);
#endif

    run_stage(&cfg, mods, mod_count, safe_mode, "post-fs-data", XNUSU_MOD_FLAG_POST_FS_DATA, true, kq);
    run_stage(&cfg, mods, mod_count, safe_mode, "service", XNUSU_MOD_FLAG_SERVICE, false, kq);
    run_stage(&cfg, mods, mod_count, safe_mode, "boot-completed", XNUSU_MOD_FLAG_BOOT_COMPLETE, true, kq);

    if (cfg.mark_done) {
        xnusu_recovery_mark_boot_completed(&rstate);
        save_state(&cfg, &rstate);
        sync_kernel(&cfg, &allow, &overlays, &tweaks, &rstate, true);
    }
#if defined(__APPLE__)
    maybe_restart_springboard_once(&cfg, &allow, &tweaks, safe_mode, &sync_tv);
#endif

    uint32_t last_policy_dirty = 0;
    uint32_t last_safe_dirty = 0;
    off_t last_log_size = -1;
    uint32_t poll_ticks = 0;
#if defined(__APPLE__)
    {
        xnusu_kctl_t kc0;
        if (xnusu_kctl_open(&kc0) == XNUSU_ERR_OK) {
            xnusu_sync_state_resp_t ss0;
            size_t l0 = 0;
            if (xnusu_kctl_call(&kc0, XNUSU_CMD_GET_SYNC_STATE, NULL, 0, NULL,
                                (uint8_t *)&ss0, sizeof(ss0), &l0) == XNUSU_ERR_OK &&
                l0 == sizeof(ss0)) {
                last_policy_dirty = ss0.policy_dirty_seq;
                last_safe_dirty = ss0.safe_dirty_seq;
            }
            xnusu_kctl_close(&kc0);
        }
        push_log_tail_to_kernel(&cfg);
    }
#endif

    while (!cfg.once && !g_stop) {
        if (g_reload) {
            g_reload = 0;
            allow_corrupt = false;
            load_allowlist(&cfg, &allow, &allow_corrupt);
            if (allow_corrupt) xnusu_recovery_set_manual_safe_mode(&rstate, true, XNUSU_SAFE_CORRUPT_DATA);
            load_or_init_state(&cfg, &rstate);
            safe_mode = !xnusu_recovery_modules_allowed(&rstate) || file_exists(cfg.safe_file);
            mod_count = scan_modules(&cfg, safe_mode, mods, &overlays, &tweaks);
            persist_overlay_snapshot(&cfg, &overlays);
            persist_tweak_snapshot(&cfg, &tweaks);
            persist_tweak_manifest(&cfg, mods, mod_count, safe_mode);
            sync_kernel(&cfg, &allow, &overlays, &tweaks, &rstate, false);
            dlog("xnusud: reloaded rules=%u mods=%u overlays=%u tweak_filters=%u safe=%d",
                 allow.rule_count, mod_count, overlays.rule_count, tweaks.rule_count, safe_mode ? 1 : 0);
            push_log_tail_to_kernel(&cfg);
        }
#if defined(__APPLE__)
        if (++poll_ticks >= 2u) {
            poll_ticks = 0;
            poll_kernel_changes(&cfg, &allow, &rstate, &last_policy_dirty, &last_safe_dirty, &last_log_size);
        }
        if (kq >= 0) {
            struct kevent ev;
            struct timespec ts = { 1, 0 };
            int nev = kevent(kq, NULL, 0, &ev, 1, &ts);
            if (nev > 0 && ev.filter == EVFILT_PROC) {
                int st = 0;
                (void)waitpid((pid_t)ev.ident, &st, WNOHANG);
                dlog("xnusud: service child pid=%lu exited status=%d", (unsigned long)ev.ident, st);
            }
            continue;
        }
#endif
        sleep(1);
    }

    if (!cfg.once) {
        stop_service_children();
    }
    (void)unlink(cfg.pid_file);
#if defined(__APPLE__)
    if (kq >= 0) close(kq);
#endif
    dlog("=== xnusud exit ===");
    if (g_log_fd >= 0) close(g_log_fd);
    return 0;
}
