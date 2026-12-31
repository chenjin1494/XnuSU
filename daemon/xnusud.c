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
#include "app_scan.h"
#include "backup_diag.h"
#include "kctl_client.h"
#include "mod_pkg.h"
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
    char ports_file[PATH_MAX];
    char hideprocs_file[PATH_MAX];
    char hidesysctl_file[PATH_MAX];
    char hwspoof_file[PATH_MAX];
    char roothide_file[PATH_MAX];
    char modules_dir[PATH_MAX];
    char moddata_dir[PATH_MAX];
    char staging_dir[PATH_MAX];
    char profiles_file[PATH_MAX];
    char health_file[PATH_MAX];
    char log_dir[PATH_MAX];
    char log_file[PATH_MAX];
    char run_dir[PATH_MAX];
    char pid_file[PATH_MAX];
    bool once;
    bool no_kctl;
    bool mark_done;
} daemon_cfg_t;

static volatile uint32_t g_pending_restart = 0;
static char g_health_json[16384];
static size_t g_health_len = 0;
static size_t g_health_items = 0;

static void health_reset(void) {
    g_health_len = (size_t)snprintf(g_health_json, sizeof(g_health_json),
        "{\"pending_restart\":%u,\"warnings\":[", g_pending_restart ? 1u : 0u);
    g_health_items = 0;
}

static void health_add_warning(const char *mod_id, const char *level, const char *msg) {
    if (!mod_id) mod_id = "";
    if (!level) level = "warn";
    if (!msg) msg = "";
    char em[128], eg[512];
    xnusu_json_escape(mod_id, em, sizeof(em));
    xnusu_json_escape(msg, eg, sizeof(eg));
    if (g_health_len + strlen(em) + strlen(eg) + 64u >= sizeof(g_health_json)) return;
    int w = snprintf(g_health_json + g_health_len, sizeof(g_health_json) - g_health_len,
        "%s{\"id\":\"%s\",\"level\":\"%s\",\"message\":\"%s\"}",
        g_health_items ? "," : "", em, level, eg);
    if (w > 0) {
        g_health_len += (size_t)w;
        g_health_items++;
    }
}

static void health_finish_and_save(const daemon_cfg_t *cfg) {
    if (g_health_len + 4u < sizeof(g_health_json)) {
        g_health_len += (size_t)snprintf(g_health_json + g_health_len,
                                         sizeof(g_health_json) - g_health_len, "]}");
    }
    (void)xnusu_fs_write_atomic(cfg->health_file, (const uint8_t *)g_health_json, g_health_len, 0600);
}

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
    snprintf(cfg->ports_file, sizeof(cfg->ports_file), "%s/ports.bin", root);
    snprintf(cfg->hideprocs_file, sizeof(cfg->hideprocs_file), "%s/hideprocs.bin", root);
    snprintf(cfg->hidesysctl_file, sizeof(cfg->hidesysctl_file), "%s/hidesysctl.bin", root);
    snprintf(cfg->hwspoof_file, sizeof(cfg->hwspoof_file), "%s/hwspoof.bin", root);
    snprintf(cfg->roothide_file, sizeof(cfg->roothide_file), "%s/roothide.bin", root);
    snprintf(cfg->modules_dir, sizeof(cfg->modules_dir), "%s/modules", root);
    snprintf(cfg->moddata_dir, sizeof(cfg->moddata_dir), "%s/moddata", root);
    snprintf(cfg->staging_dir, sizeof(cfg->staging_dir), "%s/var/staging", root);
    snprintf(cfg->profiles_file, sizeof(cfg->profiles_file), "%s/profiles.json", root);
    snprintf(cfg->log_dir, sizeof(cfg->log_dir), "%s/var/log", root);
    snprintf(cfg->log_file, sizeof(cfg->log_file), "%s/var/log/xnusud.log", root);
    snprintf(cfg->run_dir, sizeof(cfg->run_dir), "%s/var/run", root);
    snprintf(cfg->pid_file, sizeof(cfg->pid_file), "%s/var/run/xnusud.pid", root);
    snprintf(cfg->health_file, sizeof(cfg->health_file), "%s/var/run/mod-health.json", root);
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
        if (prc != XNUSU_ERR_OK) {
            char msg[192];
            snprintf(msg, sizeof(msg), "plist 解析失败: %s (rc=%d)", de->d_name, prc);
            health_add_warning(module_id, "error", msg);
            continue;
        }
        int arc = xnusu_tweak_add_from_filter(tweaks, module_id, &f);
        if (arc != XNUSU_ERR_OK) {
            dlog("xnusud: skip tweak filter mod=%s file=%s rc=%d", module_id, de->d_name, arc);
            char msg[192];
            snprintf(msg, sizeof(msg), "tweak 过滤超限/跳过: %s (rc=%d)", de->d_name, arc);
            health_add_warning(module_id, "warn", msg);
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
    health_reset();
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
            char ulog[512];
            ulog[0] = '\0';
            xnusu_mod_pkg_run_uninstall(cfg->root, de->d_name, ulog, sizeof(ulog));
            if (ulog[0] != '\0') dlog("xnusud: %s/uninstall: %s", de->d_name, ulog);
            (void)xnusu_fs_remove_tree(mdir);
            g_pending_restart = 1;
            continue;
        }

        char prop_path[PATH_MAX];
        snprintf(prop_path, sizeof(prop_path), "%s/module.prop", mdir);
        uint8_t *pbuf = NULL;
        size_t plen = 0;
        if (xnusu_fs_read_file(prop_path, 16384, &pbuf, &plen) != XNUSU_ERR_OK) {
            dlog("xnusud: skip module %s (missing/unreadable module.prop)", de->d_name);
            health_add_warning(de->d_name, "error", "缺少或无法读取 module.prop");
            continue;
        }
        xnusu_module_meta_t meta;
        int rc = xnusu_module_parse_prop((const char *)pbuf, plen, &meta);
        free(pbuf);
        if (rc != XNUSU_ERR_OK || strcmp(meta.id, de->d_name) != 0) {
            dlog("xnusud: skip module %s (invalid module.prop or id mismatch)", de->d_name);
            health_add_warning(de->d_name, "error", "module.prop 格式无效或 id 与目录名不匹配");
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
        snprintf(check, sizeof(check), "%s/customize", mdir);
        bool has_cu = is_exec_file(check);
        snprintf(check, sizeof(check), "%s/customize.sh", mdir);
        if (has_cu || is_regular_file(check)) meta.flags |= XNUSU_MOD_FLAG_CUSTOMIZE;
        snprintf(check, sizeof(check), "%s/uninstall", mdir);
        bool has_un = is_exec_file(check);
        snprintf(check, sizeof(check), "%s/uninstall.sh", mdir);
        if (has_un || is_regular_file(check)) meta.flags |= XNUSU_MOD_FLAG_UNINSTALL;
        snprintf(check, sizeof(check), "%s/action", mdir);
        bool has_ac = is_exec_file(check);
        snprintf(check, sizeof(check), "%s/action.sh", mdir);
        if (has_ac || is_regular_file(check)) meta.flags |= XNUSU_MOD_FLAG_ACTION;
        snprintf(check, sizeof(check), "%s/webroot/index.html", mdir);
        if (is_regular_file(check)) meta.flags |= XNUSU_MOD_FLAG_WEBROOT;

        if (!find_fallback_shell()) {
            const char *sh_hooks[] = { "post-fs-data", "service", "boot-completed", "action" };
            for (size_t hi = 0; hi < 4u; hi++) {
                char np[PATH_MAX], sp[PATH_MAX];
                snprintf(np, sizeof(np), "%s/%s", mdir, sh_hooks[hi]);
                snprintf(sp, sizeof(sp), "%s/%s.sh", mdir, sh_hooks[hi]);
                if (!is_exec_file(np) && is_regular_file(sp)) {
                    char wmsg[160];
                    snprintf(wmsg, sizeof(wmsg), "存在 %s.sh 但无可用 shell（将跳过执行）", sh_hooks[hi]);
                    health_add_warning(meta.id, "warn", wmsg);
                }
            }
        }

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
    health_finish_and_save(cfg);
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

static bool module_id_allowed_in_stealth(
    const char *mod_id,
    const xnusu_module_meta_t *mods,
    uint32_t mod_count,
    bool safe_mode) {
    if (safe_mode) return false;
    if (!mod_id || mod_id[0] == '\0' || strcmp(mod_id, "cli") == 0) return true;
    for (uint32_t i = 0; i < mod_count; i++) {
        if (strcmp(mods[i].id, mod_id) == 0) {
            return xnusu_module_is_active(&mods[i], safe_mode);
        }
    }
    return false;
}

static void load_stealth_tables(
    const daemon_cfg_t *cfg,
    const xnusu_module_meta_t *mods,
    uint32_t mod_count,
    bool safe_mode,
    xnusu_port_table_t *out_ports,
    xnusu_hide_proc_table_t *out_hprocs,
    xnusu_hide_sysctl_table_t *out_hsys,
    xnusu_hw_spoof_cfg_t *out_hw,
    xnusu_roothide_cfg_t *out_rh) {
    xnusu_port_init(out_ports);
    xnusu_hide_proc_init(out_hprocs);
    xnusu_hide_sysctl_init(out_hsys);
    if (out_hw) xnusu_hw_spoof_init(out_hw);
    if (out_rh) xnusu_roothide_init(out_rh);

    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(cfg->ports_file, XNUSU_MAX_PAYLOAD, &buf, &len) == XNUSU_ERR_OK) {
        xnusu_port_table_t raw;
        if (xnusu_decode_ports(buf, len, &raw) == XNUSU_ERR_OK) {
            for (uint32_t i = 0; i < raw.rule_count; i++) {
                if (module_id_allowed_in_stealth(raw.rules[i].module_id, mods, mod_count, safe_mode)) {
                    (void)xnusu_port_add_rule(out_ports, &raw.rules[i]);
                }
            }
        }
        free(buf);
    }
    buf = NULL; len = 0;
    if (xnusu_fs_read_file(cfg->hideprocs_file, XNUSU_MAX_PAYLOAD, &buf, &len) == XNUSU_ERR_OK) {
        xnusu_hide_proc_table_t raw;
        if (xnusu_decode_hide_procs(buf, len, &raw) == XNUSU_ERR_OK) {
            for (uint32_t i = 0; i < raw.rule_count; i++) {
                if (module_id_allowed_in_stealth(raw.rules[i].module_id, mods, mod_count, safe_mode)) {
                    (void)xnusu_hide_proc_add_rule(out_hprocs, &raw.rules[i]);
                }
            }
        }
        free(buf);
    }
    buf = NULL; len = 0;
    if (xnusu_fs_read_file(cfg->hidesysctl_file, XNUSU_MAX_PAYLOAD, &buf, &len) == XNUSU_ERR_OK) {
        xnusu_hide_sysctl_table_t raw;
        if (xnusu_decode_hide_sysctls(buf, len, &raw) == XNUSU_ERR_OK) {
            for (uint32_t i = 0; i < raw.rule_count; i++) {
                if (module_id_allowed_in_stealth(raw.rules[i].module_id, mods, mod_count, safe_mode)) {
                    (void)xnusu_hide_sysctl_add_rule(out_hsys, &raw.rules[i]);
                }
            }
        }
        free(buf);
    }
    if (out_hw) {
        buf = NULL; len = 0;
        if (xnusu_fs_read_file(cfg->hwspoof_file, XNUSU_MAX_PAYLOAD, &buf, &len) == XNUSU_ERR_OK) {
            xnusu_hw_spoof_cfg_t raw;
            if (xnusu_decode_hw_spoof(buf, len, &raw) == XNUSU_ERR_OK &&
                raw.enabled != 0 && !safe_mode &&
                module_id_allowed_in_stealth(raw.module_id, mods, mod_count, safe_mode)) {
                *out_hw = raw;
            }
            free(buf);
        }
    }
    if (out_rh) {
        buf = NULL; len = 0;
        if (xnusu_fs_read_file(cfg->roothide_file, XNUSU_MAX_PAYLOAD, &buf, &len) == XNUSU_ERR_OK) {
            xnusu_roothide_cfg_t raw;
            if (xnusu_decode_roothide(buf, len, &raw) == XNUSU_ERR_OK &&
                raw.enabled != 0 && !safe_mode &&
                module_id_allowed_in_stealth(raw.module_id, mods, mod_count, safe_mode)) {
                *out_rh = raw;
            }
            free(buf);
        }
    }
}

static void sync_stealth_tables(
    xnusu_kctl_t *kc,
    const xnusu_port_table_t *ports,
    const xnusu_hide_proc_table_t *hprocs,
    const xnusu_hide_sysctl_table_t *hsys,
    const xnusu_hw_spoof_cfg_t *hw,
    const xnusu_roothide_cfg_t *rh) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (ports && xnusu_encode_ports(ports, &buf, &len) == XNUSU_ERR_OK) {
        if (len <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(kc, XNUSU_CMD_SET_PORTS, buf, len, NULL, NULL, 0, NULL);
            dlog("xnusud: synced ports (%u rules) rc=%d", ports->rule_count, krc);
        }
        free(buf);
    }
    buf = NULL; len = 0;
    if (hprocs && xnusu_encode_hide_procs(hprocs, &buf, &len) == XNUSU_ERR_OK) {
        if (len <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(kc, XNUSU_CMD_SET_HIDE_PROCS, buf, len, NULL, NULL, 0, NULL);
            dlog("xnusud: synced hideprocs (%u rules) rc=%d", hprocs->rule_count, krc);
        }
        free(buf);
    }
    buf = NULL; len = 0;
    if (hsys && xnusu_encode_hide_sysctls(hsys, &buf, &len) == XNUSU_ERR_OK) {
        if (len <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(kc, XNUSU_CMD_SET_HIDE_SYSCTL, buf, len, NULL, NULL, 0, NULL);
            dlog("xnusud: synced hidesysctl (%u rules) rc=%d", hsys->rule_count, krc);
        }
        free(buf);
    }
    buf = NULL; len = 0;
    if (hw && xnusu_encode_hw_spoof(hw, &buf, &len) == XNUSU_ERR_OK) {
        if (len <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(kc, XNUSU_CMD_SET_HWSPOOF, buf, len, NULL, NULL, 0, NULL);
            dlog("xnusud: synced hwspoof (enabled=%u preset=%s flags=0x%x) rc=%d",
                 hw->enabled, hw->preset_id, hw->flags, krc);
        }
        free(buf);
    }
    buf = NULL; len = 0;
    if (rh && xnusu_encode_roothide(rh, &buf, &len) == XNUSU_ERR_OK) {
        if (len <= XNUSU_MAX_PAYLOAD) {
            int krc = xnusu_kctl_call(kc, XNUSU_CMD_SET_ROOTHIDE, buf, len, NULL, NULL, 0, NULL);
            dlog("xnusud: synced roothide (enabled=%u mode=%u flags=0x%x apps=%u paths=%u) rc=%d",
                 rh->enabled, rh->app_mode, rh->flags, rh->app_count, rh->custom_path_count, krc);
        }
        free(buf);
    }
}

static void sync_kernel(
    const daemon_cfg_t *cfg,
    const xnusu_policy_table_t *allow,
    const xnusu_overlay_table_t *overlays,
    const xnusu_tweak_table_t *tweaks,
    const xnusu_port_table_t *ports,
    const xnusu_hide_proc_table_t *hprocs,
    const xnusu_hide_sysctl_table_t *hsys,
    const xnusu_hw_spoof_cfg_t *hw,
    const xnusu_roothide_cfg_t *rh,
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

    sync_stealth_tables(&kc, ports, hprocs, hsys, hw, rh);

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
        g_pending_restart = 1;
        dlog("xnusud: mgr enabled module %s", act->module_id);
    } else if (act->action == XNUSU_MOD_ACT_DISABLE) {
        snprintf(flag, sizeof(flag), "%s/disable", mdir);
        int fd = open(flag, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd >= 0) close(fd);
        g_pending_restart = 1;
        dlog("xnusud: mgr disabled module %s", act->module_id);
    } else if (act->action == XNUSU_MOD_ACT_REMOVE) {
        snprintf(flag, sizeof(flag), "%s/remove", mdir);
        int fd = open(flag, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd >= 0) close(fd);
        g_pending_restart = 1;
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
static bool diag_has_token(const char *diag, const char *token) {
    if (!diag || !token || token[0] == '\0') return false;
    size_t tlen = strlen(token);
    const char *p = diag;
    while ((p = strstr(p, token)) != NULL) {
        bool left_ok = (p == diag) || p[-1] == ' ' || p[-1] == '\n' || p[-1] == '\t';
        char r = p[tlen];
        bool right_ok = (r == '\0' || r == ' ' || r == '\n' || r == '\t');
        if (left_ok && right_ok) return true;
        p += tlen;
    }
    return false;
}

static bool kernel_matches_preloaded(
    const daemon_cfg_t *cfg,
    const xnusu_policy_table_t *allow,
    const xnusu_overlay_table_t *overlays,
    const xnusu_tweak_table_t *tweaks,
    const xnusu_port_table_t *ports,
    const xnusu_hide_proc_table_t *hprocs,
    const xnusu_hide_sysctl_table_t *hsys,
    const xnusu_hw_spoof_cfg_t *hw,
    const xnusu_roothide_cfg_t *rh,
    bool safe_mode) {
    if (cfg->no_kctl || safe_mode) return false;
    char diag[2048];
    size_t dlen = sizeof(diag) - 1u;
    memset(diag, 0, sizeof(diag));
    if (sysctlbyname("kern.unixnu_xnusu_diag", diag, &dlen, NULL, 0) != 0) {
        return false;
    }
    if (!diag_has_token(diag, "pre=1")) {
        return false;
    }
    /* On cold boot the very first exec of SpringBoard can see csvnode_get_blob()==NULL
     * (sb_exec=1/0 r=2 / injects=0) even when rules were preloaded. Only skip the
     * one-shot restart if SpringBoard was actually injected on its initial exec. */
    if (diag_has_token(diag, "sb_exec=1/0") || diag_has_token(diag, "injects=0")) {
        dlog("xnusud: kernel preloaded but initial SpringBoard exec was not injected; allowing one-shot restart");
        return false;
    }
    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) != XNUSU_ERR_OK) return false;
    bool ok = false;
    uint8_t *abuf = NULL, *obuf = NULL, *tbuf = NULL, *pbuf = NULL, *hpbuf = NULL, *hsbuf = NULL, *hwbuf = NULL, *rhbuf = NULL;
    size_t alen = 0, olen = 0, tlen = 0, plen = 0, hplen = 0, hslen = 0, hwlen = 0, rhlen = 0;
    uint8_t *krx = (uint8_t *)malloc(XNUSU_MAX_PAYLOAD);
    if (!krx) goto done;
    if (xnusu_encode_allowlist(allow, &abuf, &alen) != XNUSU_ERR_OK) goto done;
    if (xnusu_encode_overlays(overlays, &obuf, &olen) != XNUSU_ERR_OK) goto done;
    if (xnusu_encode_tweaks(tweaks, &tbuf, &tlen) != XNUSU_ERR_OK) goto done;
    if (xnusu_encode_ports(ports, &pbuf, &plen) != XNUSU_ERR_OK) goto done;
    if (xnusu_encode_hide_procs(hprocs, &hpbuf, &hplen) != XNUSU_ERR_OK) goto done;
    if (xnusu_encode_hide_sysctls(hsys, &hsbuf, &hslen) != XNUSU_ERR_OK) goto done;
    if (xnusu_encode_hw_spoof(hw, &hwbuf, &hwlen) != XNUSU_ERR_OK) goto done;
    if (xnusu_encode_roothide(rh, &rhbuf, &rhlen) != XNUSU_ERR_OK) goto done;
    size_t klen = 0;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_ALLOWLIST, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != alen || memcmp(krx, abuf, alen) != 0) goto done;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_OVERLAYS, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != olen || memcmp(krx, obuf, olen) != 0) goto done;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_TWEAK_FILTERS, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != tlen || memcmp(krx, tbuf, tlen) != 0) goto done;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_PORTS, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != plen || memcmp(krx, pbuf, plen) != 0) goto done;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_HIDE_PROCS, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != hplen || memcmp(krx, hpbuf, hplen) != 0) goto done;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_HIDE_SYSCTL, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != hslen || memcmp(krx, hsbuf, hslen) != 0) goto done;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_HWSPOOF, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != hwlen || memcmp(krx, hwbuf, hwlen) != 0) goto done;
    if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_ROOTHIDE, NULL, 0, NULL, krx, XNUSU_MAX_PAYLOAD, &klen) != XNUSU_ERR_OK ||
        klen != rhlen || memcmp(krx, rhbuf, rhlen) != 0) goto done;
    ok = true;
done:
    free(abuf);
    free(obuf);
    free(tbuf);
    free(pbuf);
    free(hpbuf);
    free(hsbuf);
    free(hwbuf);
    free(rhbuf);
    free(krx);
    xnusu_kctl_close(&kc);
    return ok;
}

/* Restart SpringBoard at most once per boot if it launched before xnusud pushed
 * matching com.apple.springboard rules and tweak filters to the kernel. */
static void maybe_restart_springboard_once(
    const daemon_cfg_t *cfg,
    const xnusu_policy_table_t *allow,
    const xnusu_tweak_table_t *tweaks,
    bool safe_mode,
    bool preloaded_exact,
    const struct timeval *sync_tv) {
    if (cfg->once || safe_mode || !sync_tv) return;
    if (preloaded_exact) {
        dlog("xnusud: kernel preloaded exact rules/overlays/tweaks; skipping SpringBoard restart");
        return;
    }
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
    bool uninjected = false;
    {
        char diag[2048];
        size_t dlen = sizeof(diag) - 1u;
        memset(diag, 0, sizeof(diag));
        if (sysctlbyname("kern.unixnu_xnusu_diag", diag, &dlen, NULL, 0) == 0) {
            if (strstr(diag, "sb_exec=1/0 ") != NULL || strstr(diag, "injects=0 ") != NULL) {
                uninjected = true;
            }
        }
    }
    if (!started_early && !uninjected) return;

    char btext[32];
    int bn = snprintf(btext, sizeof(btext), "%lld\n", (long long)boottv.tv_sec);
    if (bn > 0) {
        /* Persist marker before signaling so SpringBoard can never restart-loop. */
        (void)xnusu_fs_write_atomic(marker, (const uint8_t *)btext, (size_t)bn, 0600);
    }
    if (kill(sb_pid, SIGTERM) == 0) {
        dlog("xnusud: restarted SpringBoard pid=%d once for boot=%lld (early=%d uninjected=%d)",
             (int)sb_pid, (long long)boottv.tv_sec, started_early ? 1 : 0, uninjected ? 1 : 0);
    } else {
        dlog("xnusud: failed to restart SpringBoard pid=%d errno=%d", (int)sb_pid, errno);
    }
}
#endif

#if defined(__APPLE__)
static void rpc_reply_complete(
    xnusu_kctl_t *kc,
    uint32_t req_id,
    int32_t err_code,
    int32_t exit_code,
    uint32_t dn_tid,
    const uint8_t *data,
    size_t data_len) {
    if (data_len > XNUSU_RPC_INLINE_MAX) data_len = XNUSU_RPC_INLINE_MAX;
    size_t total = sizeof(xnusu_rpc_resp_hdr_t) + data_len;
    uint8_t *tx = (uint8_t *)calloc(1, total);
    if (!tx) return;
    xnusu_rpc_resp_hdr_t rh;
    memset(&rh, 0, sizeof(rh));
    rh.req_id = req_id;
    rh.state = XNUSU_RPC_ST_DONE;
    rh.err_code = err_code;
    rh.exit_code = exit_code;
    rh.transfer_id = dn_tid;
    rh.data_len = (uint32_t)data_len;
    memcpy(tx, &rh, sizeof(rh));
    if (data_len > 0 && data) memcpy(tx + sizeof(rh), data, data_len);
    (void)xnusu_kctl_call(kc, XNUSU_CMD_RPC_COMPLETE, tx, total, NULL, NULL, 0, NULL);
    free(tx);
}

static void disable_all_modules(const daemon_cfg_t *cfg) {
    DIR *dp = opendir(cfg->modules_dir);
    if (!dp) return;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.' || !xnusu_module_id_valid(de->d_name)) continue;
        char flag[PATH_MAX];
        snprintf(flag, sizeof(flag), "%s/%s/disable", cfg->modules_dir, de->d_name);
        int fd = open(flag, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
        if (fd >= 0) close(fd);
    }
    closedir(dp);
    g_pending_restart = 1;
    g_reload = 1;
}

static uint32_t g_dn_tid_seq = 5000u;

static uint32_t next_dn_tid(void) {
    uint32_t id = ++g_dn_tid_seq;
    return id ? id : ++g_dn_tid_seq;
}

static void handle_one_rpc(
    xnusu_kctl_t *kc,
    const daemon_cfg_t *cfg,
    xnusu_policy_table_t *allow,
    const xnusu_overlay_table_t *overlays,
    const xnusu_tweak_table_t *tweaks,
    uint32_t *last_policy_dirty,
    const xnusu_rpc_req_hdr_t *req,
    const uint8_t *req_data,
    size_t req_len) {
    char resp_json[4096];
    resp_json[0] = '\0';

    if (req->op == XNUSU_RPC_MOD_INSTALL) {
        if (req->transfer_id == 0) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"缺少上传 transfer_id\"}");
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_INVALID, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        uint8_t *zbuf = NULL;
        size_t zlen = 0;
        int grc = xnusu_kctl_blob_get(kc, req->transfer_id, 0u, &zbuf, &zlen);
        if (grc != XNUSU_ERR_OK) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"读取安装包分片失败 (rc=%d)\"}", grc);
            rpc_reply_complete(kc, req->req_id, grc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        char mid[XNUSU_MOD_ID_MAX];
        bool is_upg = false;
        char msg[256], emsg[512];
        const bool strict_ios = true;
        int irc = xnusu_mod_pkg_install_zip(cfg->root, zbuf, zlen, strict_ios, mid, &is_upg, msg, sizeof(msg));
        free(zbuf);
        xnusu_json_escape(msg, emsg, sizeof(emsg));
        if (irc == XNUSU_ERR_OK) {
            g_pending_restart = 1;
            g_reload = 1;
            dlog("xnusud: rpc installed module %s (upgrade=%d): %s", mid, is_upg ? 1 : 0, msg);
            snprintf(resp_json, sizeof(resp_json),
                     "{\"ok\":true,\"id\":\"%s\",\"upgrade\":%s,\"message\":\"%s\"}",
                     mid, is_upg ? "true" : "false", emsg);
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)resp_json, strlen(resp_json));
        } else {
            dlog("xnusud: rpc install failed rc=%d: %s", irc, msg);
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"%s\"}", emsg);
            rpc_reply_complete(kc, req->req_id, irc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
        }
        return;
    }
    if (req->op == XNUSU_RPC_RESPRING) {
        int pid = -1;
        int rrc = xnusu_mod_pkg_respring(&pid);
        if (rrc == XNUSU_ERR_OK) {
            g_pending_restart = 0;
            dlog("xnusud: rpc respring sent SIGTERM to SpringBoard pid=%d", pid);
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":true,\"pid\":%d}", pid);
        } else {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"未找到 SpringBoard 或发信号失败 (rc=%d)\"}", rrc);
        }
        rpc_reply_complete(kc, req->req_id, rrc, rrc == 0 ? 0 : 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
        return;
    }
    if (req->op == XNUSU_RPC_REBOOT) {
        dlog("xnusud: rpc reboot requested by manager");
        snprintf(resp_json, sizeof(resp_json), "{\"ok\":true,\"message\":\"正在重启设备\"}");
        rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)resp_json, strlen(resp_json));
        usleep(500000);
        (void)xnusu_mod_pkg_reboot();
        return;
    }
    if (req->op == XNUSU_RPC_LIST_APPS) {
        uint8_t *jbuf = NULL;
        size_t jlen = 0;
        int arc = xnusu_scan_apps_json(&jbuf, &jlen);
        if (arc != XNUSU_ERR_OK || !jbuf) {
            dlog("xnusud: rpc list_apps failed rc=%d", arc);
            snprintf(resp_json, sizeof(resp_json), "[]");
            rpc_reply_complete(kc, req->req_id, arc ? arc : XNUSU_ERR_INTERNAL, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        dlog("xnusud: rpc list_apps ok bytes=%zu", jlen);
        if (jlen <= XNUSU_RPC_INLINE_MAX - 1u) {
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, jbuf, jlen);
        } else {
            uint32_t dtid = next_dn_tid();
            int prc = xnusu_kctl_blob_put(kc, dtid, 1u, jbuf, jlen);
            if (prc == XNUSU_ERR_OK) {
                snprintf(resp_json, sizeof(resp_json), "{\"blob\":true,\"size\":%zu}", jlen);
                rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, dtid, (const uint8_t *)resp_json, strlen(resp_json));
            } else {
                snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"应用列表上传失败 (rc=%d)\"}", prc);
                rpc_reply_complete(kc, req->req_id, prc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            }
        }
        free(jbuf);
        return;
    }
    if (req->op == XNUSU_RPC_GET_MOD_HEALTH) {
        rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0,
                           (const uint8_t *)g_health_json, g_health_len);
        return;
    }
    if (req->op == XNUSU_RPC_DISABLE_ALL_MODS) {
        disable_all_modules(cfg);
        dlog("xnusud: rpc disabled all modules");
        snprintf(resp_json, sizeof(resp_json), "{\"ok\":true,\"message\":\"已禁用全部模块，重启 SpringBoard 或设备生效\"}");
        rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)resp_json, strlen(resp_json));
        return;
    }
    if (req->op == XNUSU_RPC_GET_PROFILES) {
        uint8_t *pbuf = NULL;
        size_t plen = 0;
        if (xnusu_fs_read_file(cfg->profiles_file, 40u * 1024u, &pbuf, &plen) == XNUSU_ERR_OK && pbuf && plen > 0) {
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, pbuf, plen);
            free(pbuf);
        } else {
            free(pbuf);
            const char *empty = "[]";
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)empty, 2u);
        }
        return;
    }
    if (req->op == XNUSU_RPC_SET_PROFILES) {
        if (!req_data || req_len == 0 || req_len > 40u * 1024u || req_data[0] != '[' || req_data[req_len - 1u] != ']') {
            /* Trim trailing whitespace check for safety. */
            size_t s = 0, e = req_len;
            while (req_data && s < e && (req_data[s] == ' ' || req_data[s] == '\n' || req_data[s] == '\r' || req_data[s] == '\t')) s++;
            while (req_data && e > s && (req_data[e - 1u] == ' ' || req_data[e - 1u] == '\n' || req_data[e - 1u] == '\r' || req_data[e - 1u] == '\t')) e--;
            if (!req_data || req_len == 0 || req_len > 40u * 1024u || s >= e || req_data[s] != '[' || req_data[e - 1u] != ']') {
                snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"模板数据必须是 <=40 KiB 的 JSON 数组\"}");
                rpc_reply_complete(kc, req->req_id, XNUSU_ERR_INVALID, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
                return;
            }
        }
        int wrc = xnusu_fs_write_atomic(cfg->profiles_file, req_data, req_len, 0600);
        if (wrc == XNUSU_ERR_OK) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":true}");
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)resp_json, strlen(resp_json));
        } else {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"写入模板失败 (rc=%d)\"}", wrc);
            rpc_reply_complete(kc, req->req_id, wrc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
        }
        return;
    }
    if (req->op == XNUSU_RPC_MOD_ACTION) {
        if (!xnusu_module_id_valid(req->meta)) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"exit_code\":1,\"output\":\"非法模块 ID\"}");
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_INVALID, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        char mdir[PATH_MAX], data_dir[PATH_MAX];
        snprintf(mdir, sizeof(mdir), "%s/%s", cfg->modules_dir, req->meta);
        snprintf(data_dir, sizeof(data_dir), "%s/%s", cfg->moddata_dir, req->meta);
        struct stat st;
        if (lstat(mdir, &st) != 0 || !S_ISDIR(st.st_mode)) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"exit_code\":1,\"output\":\"模块不存在\"}");
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_NOT_FOUND, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        (void)xnusu_fs_mkdir_p(data_dir, 0700);
        char env_mdir[PATH_MAX + 32], env_mid[XNUSU_MOD_ID_MAX + 32], env_mdata[PATH_MAX + 32], env_build[48];
        snprintf(env_mdir, sizeof(env_mdir), "XNUSU_MOD_DIR=%s", mdir);
        snprintf(env_mid, sizeof(env_mid), "XNUSU_MOD_ID=%s", req->meta);
        snprintf(env_mdata, sizeof(env_mdata), "XNUSU_MOD_DATA_DIR=%s", data_dir);
        snprintf(env_build, sizeof(env_build), "XNUSU_OS_BUILD=24C101");
        const char *extra_env[] = { env_mdir, env_mid, env_mdata, env_build, NULL };

        char arg_buf[1024];
        const char *args[8];
        int argc = 0;
        if (req_data && req_len > 0) {
            size_t take = req_len < sizeof(arg_buf) - 1u ? req_len : sizeof(arg_buf) - 1u;
            memcpy(arg_buf, req_data, take);
            arg_buf[take] = '\0';
            char *p = arg_buf;
            while (argc < 8 && *p != '\0') {
                char *nl = strchr(p, '\n');
                if (nl) *nl = '\0';
                if (*p != '\0') args[argc++] = p;
                if (!nl) break;
                p = nl + 1;
            }
        }
        char out_raw[1800];
        char out_esc[3800];
        int exit_code = -1;
        int hrc = xnusu_mod_pkg_run_hook_capture(
            mdir, "action", req->meta, extra_env, argc > 0 ? args : NULL, argc, 15,
            out_raw, sizeof(out_raw), &exit_code);
        xnusu_json_escape(out_raw, out_esc, sizeof(out_esc));
        bool ok = (hrc == XNUSU_ERR_OK && exit_code == 0);
        dlog("xnusud: rpc action mod=%s rc=%d exit=%d", req->meta, hrc, exit_code);
        snprintf(resp_json, sizeof(resp_json),
                 "{\"ok\":%s,\"exit_code\":%d,\"output\":\"%s\"}",
                 ok ? "true" : "false", exit_code, out_esc);
        rpc_reply_complete(kc, req->req_id, hrc == XNUSU_ERR_OK ? XNUSU_ERR_OK : hrc, exit_code, 0,
                           (const uint8_t *)resp_json, strlen(resp_json));
        return;
    }
    if (req->op == XNUSU_RPC_MOD_CFG_GET) {
        if (!xnusu_module_id_valid(req->meta)) {
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_INVALID, 1, 0, (const uint8_t *)"{}", 2u);
            return;
        }
        char cpath[PATH_MAX];
        snprintf(cpath, sizeof(cpath), "%s/%s/config.json", cfg->moddata_dir, req->meta);
        uint8_t *cbuf = NULL;
        size_t clen = 0;
        if (xnusu_fs_read_file(cpath, 40u * 1024u, &cbuf, &clen) == XNUSU_ERR_OK && cbuf && clen > 0) {
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, cbuf, clen);
            free(cbuf);
        } else {
            free(cbuf);
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)"{}", 2u);
        }
        return;
    }
    if (req->op == XNUSU_RPC_MOD_CFG_SET) {
        if (!xnusu_module_id_valid(req->meta) || !req_data || req_len == 0 || req_len > 40u * 1024u) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"非法模块 ID 或配置超出 40 KiB\"}");
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_INVALID, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        size_t s = 0, e = req_len;
        while (s < e && (req_data[s] == ' ' || req_data[s] == '\n' || req_data[s] == '\r' || req_data[s] == '\t')) s++;
        while (e > s && (req_data[e - 1u] == ' ' || req_data[e - 1u] == '\n' || req_data[e - 1u] == '\r' || req_data[e - 1u] == '\t')) e--;
        if (s >= e || req_data[s] != '{' || req_data[e - 1u] != '}') {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"配置必须是 JSON 对象\"}");
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_INVALID, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        char ddir[PATH_MAX], cpath[PATH_MAX];
        snprintf(ddir, sizeof(ddir), "%s/%s", cfg->moddata_dir, req->meta);
        snprintf(cpath, sizeof(cpath), "%s/config.json", ddir);
        (void)xnusu_fs_mkdir_p(ddir, 0700);
        int wrc = xnusu_fs_write_atomic(cpath, req_data, req_len, 0600);
        if (wrc == XNUSU_ERR_OK) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":true}");
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)resp_json, strlen(resp_json));
        } else {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"保存配置失败 (rc=%d)\"}", wrc);
            rpc_reply_complete(kc, req->req_id, wrc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
        }
        return;
    }
    if (req->op == XNUSU_RPC_EXPORT_BACKUP) {
        uint8_t *bbuf = NULL;
        size_t blen = 0;
        int brc = xnusu_export_backup_json(cfg->root, allow, &bbuf, &blen);
        if (brc != XNUSU_ERR_OK || !bbuf) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"导出备份失败 (rc=%d)\"}", brc);
            rpc_reply_complete(kc, req->req_id, brc ? brc : XNUSU_ERR_INTERNAL, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        if (blen <= XNUSU_RPC_INLINE_MAX - 1u) {
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, bbuf, blen);
        } else {
            uint32_t dtid = next_dn_tid();
            int prc = xnusu_kctl_blob_put(kc, dtid, 1u, bbuf, blen);
            if (prc == XNUSU_ERR_OK) {
                snprintf(resp_json, sizeof(resp_json), "{\"blob\":true,\"size\":%zu}", blen);
                rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, dtid, (const uint8_t *)resp_json, strlen(resp_json));
            } else {
                snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"备份分片传输失败 (rc=%d)\"}", prc);
                rpc_reply_complete(kc, req->req_id, prc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            }
        }
        free(bbuf);
        return;
    }
    if (req->op == XNUSU_RPC_IMPORT_BACKUP) {
        uint8_t *blob = NULL;
        size_t blob_len = 0;
        const uint8_t *src = req_data;
        size_t slen = req_len;
        if (req->transfer_id != 0) {
            if (xnusu_kctl_blob_get(kc, req->transfer_id, 0u, &blob, &blob_len) == XNUSU_ERR_OK) {
                src = blob;
                slen = blob_len;
            } else {
                snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"读取备份上传分片失败\"}");
                rpc_reply_complete(kc, req->req_id, XNUSU_ERR_IO, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
                return;
            }
        }
        bool allow_changed = false;
        char msg[256], emsg[512];
        int irc = xnusu_import_backup_json(cfg->root, src, slen, allow, &allow_changed, msg, sizeof(msg));
        free(blob);
        if (irc == XNUSU_ERR_OK) {
            if (allow_changed) {
                uint8_t *abuf = NULL;
                size_t alen = 0;
                if (xnusu_encode_allowlist(allow, &abuf, &alen) == XNUSU_ERR_OK && alen <= XNUSU_MAX_PAYLOAD) {
                    (void)xnusu_fs_write_atomic(cfg->allow_file, abuf, alen, 0600);
                    (void)xnusu_kctl_call(kc, XNUSU_CMD_SET_ALLOWLIST, abuf, alen, NULL, NULL, 0, NULL);
                    xnusu_sync_state_resp_t ss2;
                    size_t sl2 = 0;
                    if (last_policy_dirty &&
                        xnusu_kctl_call(kc, XNUSU_CMD_GET_SYNC_STATE, NULL, 0, NULL, (uint8_t *)&ss2, sizeof(ss2), &sl2) == XNUSU_ERR_OK &&
                        sl2 == sizeof(ss2)) {
                        *last_policy_dirty = ss2.policy_dirty_seq;
                    }
                }
                free(abuf);
            }
            g_pending_restart = 1;
            g_reload = 1;
            xnusu_json_escape(msg, emsg, sizeof(emsg));
            dlog("xnusud: rpc restored backup: %s", msg);
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":true,\"message\":\"%s\"}", emsg);
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, 0, (const uint8_t *)resp_json, strlen(resp_json));
        } else {
            xnusu_json_escape(msg, emsg, sizeof(emsg));
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"%s\"}", emsg);
            rpc_reply_complete(kc, req->req_id, irc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
        }
        return;
    }
    if (req->op == XNUSU_RPC_EXPORT_BUGREPORT) {
        uint8_t *zbuf = NULL;
        size_t zlen = 0;
        int zrc = xnusu_build_bugreport_zip(cfg->root, allow, overlays, tweaks,
                                            g_health_json, g_health_len, &zbuf, &zlen);
        if (zrc != XNUSU_ERR_OK || !zbuf || zlen == 0) {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"生成诊断包失败 (rc=%d)\"}", zrc);
            rpc_reply_complete(kc, req->req_id, zrc ? zrc : XNUSU_ERR_INTERNAL, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
            return;
        }
        uint32_t dtid = next_dn_tid();
        int prc = xnusu_kctl_blob_put(kc, dtid, 1u, zbuf, zlen);
        if (prc == XNUSU_ERR_OK) {
            dlog("xnusud: rpc exported bugreport.zip (%zu bytes, tid=%u)", zlen, dtid);
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":true,\"size\":%zu}", zlen);
            rpc_reply_complete(kc, req->req_id, XNUSU_ERR_OK, 0, dtid, (const uint8_t *)resp_json, strlen(resp_json));
        } else {
            snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"诊断包上传内核槽失败 (rc=%d)\"}", prc);
            rpc_reply_complete(kc, req->req_id, prc, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
        }
        free(zbuf);
        return;
    }
    snprintf(resp_json, sizeof(resp_json), "{\"ok\":false,\"message\":\"不支持的 RPC 操作 (%u)\"}", req->op);
    rpc_reply_complete(kc, req->req_id, XNUSU_ERR_NOT_FOUND, 1, 0, (const uint8_t *)resp_json, strlen(resp_json));
}

static void poll_kernel_changes(
    const daemon_cfg_t *cfg,
    xnusu_policy_table_t *allow,
    const xnusu_overlay_table_t *overlays,
    const xnusu_tweak_table_t *tweaks,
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

        for (uint32_t i = 0; i < ss.pending_rpcs && i < XNUSU_RPC_QUEUE_CAP; i++) {
            size_t rx_cap = sizeof(xnusu_rpc_req_hdr_t) + XNUSU_RPC_INLINE_MAX;
            uint8_t *rx = (uint8_t *)malloc(rx_cap);
            if (!rx) break;
            size_t rlen = 0;
            int prc = xnusu_kctl_call(&kc, XNUSU_CMD_RPC_POP, NULL, 0, NULL, rx, rx_cap, &rlen);
            if (prc == XNUSU_ERR_OK && rlen >= sizeof(xnusu_rpc_req_hdr_t)) {
                xnusu_rpc_req_hdr_t rreq;
                memcpy(&rreq, rx, sizeof(rreq));
                rreq.meta[sizeof(rreq.meta) - 1u] = '\0';
                size_t dlen = 0;
                const uint8_t *dptr = NULL;
                if (rreq.data_len > 0 && rlen >= sizeof(rreq) + (size_t)rreq.data_len) {
                    dptr = rx + sizeof(rreq);
                    dlen = rreq.data_len;
                }
                if (rreq.req_id != 0) {
                    handle_one_rpc(&kc, cfg, allow, overlays, tweaks, last_policy_dirty, &rreq, dptr, dlen);
                }
            }
            free(rx);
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
    (void)xnusu_fs_mkdir_p(cfg.moddata_dir, 0700);
    (void)xnusu_fs_mkdir_p(cfg.staging_dir, 0700);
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
    xnusu_port_table_t ports;
    xnusu_hide_proc_table_t hprocs;
    xnusu_hide_sysctl_table_t hsys;
    xnusu_hw_spoof_cfg_t hw;
    xnusu_roothide_cfg_t rh;
    bool safe_mode = !xnusu_recovery_modules_allowed(&rstate);
    uint32_t mod_count = scan_modules(&cfg, safe_mode, mods, &overlays, &tweaks);
    load_stealth_tables(&cfg, mods, mod_count, safe_mode, &ports, &hprocs, &hsys, &hw, &rh);
    persist_overlay_snapshot(&cfg, &overlays);
    persist_tweak_snapshot(&cfg, &tweaks);
    persist_tweak_manifest(&cfg, mods, mod_count, safe_mode);
    dlog("xnusud: safe_mode=%d reason=%u attempts=%u rules=%u mods=%u overlays=%u tweak_filters=%u ports=%u hprocs=%u hsys=%u hw=%u rh=%u",
         safe_mode ? 1 : 0, rstate.safe_mode_reason, rstate.boot_attempts,
         allow.rule_count, mod_count, overlays.rule_count, tweaks.rule_count,
         ports.rule_count, hprocs.rule_count, hsys.rule_count, hw.enabled, rh.enabled);

    bool preloaded_exact = false;
#if defined(__APPLE__)
    preloaded_exact = kernel_matches_preloaded(&cfg, &allow, &overlays, &tweaks, &ports, &hprocs, &hsys, &hw, &rh, safe_mode);
#endif
    sync_kernel(&cfg, &allow, &overlays, &tweaks, &ports, &hprocs, &hsys, &hw, &rh, &rstate, false);
#if defined(__APPLE__)
    struct timeval sync_tv = { 0, 0 };
    (void)gettimeofday(&sync_tv, NULL);
#endif

    run_stage(&cfg, mods, mod_count, safe_mode, "post-fs-data", XNUSU_MOD_FLAG_POST_FS_DATA, true, kq);
    run_stage(&cfg, mods, mod_count, safe_mode, "service", XNUSU_MOD_FLAG_SERVICE, false, kq);
    run_stage(&cfg, mods, mod_count, safe_mode, "boot-completed", XNUSU_MOD_FLAG_BOOT_COMPLETE, true, kq);
    load_stealth_tables(&cfg, mods, mod_count, safe_mode, &ports, &hprocs, &hsys, &hw, &rh);

    if (cfg.mark_done) {
        xnusu_recovery_mark_boot_completed(&rstate);
        save_state(&cfg, &rstate);
        sync_kernel(&cfg, &allow, &overlays, &tweaks, &ports, &hprocs, &hsys, &hw, &rh, &rstate, true);
    }
#if defined(__APPLE__)
    maybe_restart_springboard_once(&cfg, &allow, &tweaks, safe_mode, preloaded_exact, &sync_tv);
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
            load_stealth_tables(&cfg, mods, mod_count, safe_mode, &ports, &hprocs, &hsys, &hw, &rh);
            persist_overlay_snapshot(&cfg, &overlays);
            persist_tweak_snapshot(&cfg, &tweaks);
            persist_tweak_manifest(&cfg, mods, mod_count, safe_mode);
            sync_kernel(&cfg, &allow, &overlays, &tweaks, &ports, &hprocs, &hsys, &hw, &rh, &rstate, false);
            dlog("xnusud: reloaded rules=%u mods=%u overlays=%u tweak_filters=%u ports=%u hprocs=%u hsys=%u hw=%u rh=%u safe=%d",
                 allow.rule_count, mod_count, overlays.rule_count, tweaks.rule_count,
                 ports.rule_count, hprocs.rule_count, hsys.rule_count, hw.enabled, rh.enabled, safe_mode ? 1 : 0);
            push_log_tail_to_kernel(&cfg);
        }
#if defined(__APPLE__)
        if (++poll_ticks >= 2u) {
            poll_ticks = 0;
            poll_kernel_changes(&cfg, &allow, &overlays, &tweaks, &rstate, &last_policy_dirty, &last_safe_dirty, &last_log_size);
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
