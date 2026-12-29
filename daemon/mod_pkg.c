/* SPDX-License-Identifier: MIT
 * Safe .zip module installer, bounded native/fallback hook runner, and SpringBoard/reboot helpers.
 */
#include "mod_pkg.h"

#include "kctl_client.h"
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <sys/sysctl.h>
#if __has_include(<sys/reboot.h>)
#include <sys/reboot.h>
#else
#ifndef RB_AUTOBOOT
#define RB_AUTOBOOT 0
#endif
extern int reboot(int howto);
#endif
#endif

extern char **environ;

static bool is_exec_file_local(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static bool is_exec_target_local(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static bool is_reg_file_local(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

const char *xnusu_mod_pkg_find_shell(void) {
    if (is_exec_target_local(XNUSU_SH_PATH)) return XNUSU_SH_PATH;
    if (is_exec_target_local(XNUSU_FALLBACK_SH)) return XNUSU_FALLBACK_SH;
    if (is_exec_target_local(XNUSU_FALLBACK_BASH)) return XNUSU_FALLBACK_BASH;
    return NULL;
}

void xnusu_json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2u < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 3u >= cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 3u >= cap) break;
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            if (j + 3u >= cap) break;
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            if (j + 3u >= cap) break;
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c < 0x20u) {
            if (j + 7u >= cap) break;
            j += (size_t)snprintf(dst + j, cap - j, "\\u%04x", (unsigned)c);
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static char **build_envp(const char *const *extra_env) {
    size_t base_n = 0;
    if (environ) {
        while (environ[base_n] != NULL) base_n++;
    }
    size_t extra_n = 0;
    if (extra_env) {
        while (extra_env[extra_n] != NULL) extra_n++;
    }
    char **envp = (char **)calloc(base_n + extra_n + 1u, sizeof(char *));
    if (!envp) return NULL;
    size_t out = 0;
    for (size_t i = 0; i < base_n; i++) {
        envp[out++] = environ[i];
    }
    for (size_t i = 0; i < extra_n; i++) {
        envp[out++] = (char *)(uintptr_t)extra_env[i];
    }
    envp[out] = NULL;
    return envp;
}

int xnusu_mod_pkg_run_hook_capture(
    const char *mdir,
    const char *stage_name,
    const char *module_id,
    const char *const *extra_env,
    const char *const *args,
    int arg_count,
    int timeout_s,
    char *out_buf,
    size_t out_cap,
    int *out_exit_code) {
    (void)module_id;
    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    if (out_exit_code) *out_exit_code = -1;
    if (!mdir || !stage_name) return XNUSU_ERR_INVALID;
    if (arg_count < 0 || arg_count > 16) return XNUSU_ERR_INVALID;
    if (timeout_s <= 0) timeout_s = 15;

    char native_path[PATH_MAX], script_path[PATH_MAX];
    snprintf(native_path, sizeof(native_path), "%s/%s", mdir, stage_name);
    snprintf(script_path, sizeof(script_path), "%s/%s.sh", mdir, stage_name);

    char *argv_buf[20];
    memset(argv_buf, 0, sizeof(argv_buf));
    const char *exec_path = NULL;
    int ai = 0;
    if (is_exec_file_local(native_path)) {
        exec_path = native_path;
        argv_buf[ai++] = native_path;
    } else if (is_reg_file_local(script_path)) {
        const char *sh = xnusu_mod_pkg_find_shell();
        if (!sh) {
            if (out_buf && out_cap > 0) {
                snprintf(out_buf, out_cap, "跳过 %s.sh（当前环境无可用的 shell）", stage_name);
            }
            return XNUSU_ERR_NOT_FOUND;
        }
        exec_path = sh;
        argv_buf[ai++] = (char *)(uintptr_t)sh;
        argv_buf[ai++] = script_path;
    } else {
        return XNUSU_ERR_NOT_FOUND;
    }
    for (int i = 0; i < arg_count && ai < 19; i++) {
        argv_buf[ai++] = (char *)(uintptr_t)args[i];
    }
    argv_buf[ai] = NULL;

    int pfds[2] = { -1, -1 };
    if (pipe(pfds) != 0) return XNUSU_ERR_IO;
    int fl = fcntl(pfds[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfds[0], F_SETFL, fl | O_NONBLOCK);

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addclose(&fa, pfds[0]);
    posix_spawn_file_actions_adddup2(&fa, pfds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, pfds[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, pfds[1]);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    (void)posix_spawnattr_setpgroup(&attr, 0);

    char **envp = build_envp(extra_env);
    pid_t pid = -1;
    int rc = posix_spawn(&pid, exec_path, &fa, &attr, argv_buf, envp ? envp : environ);
    free(envp);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&fa);
    close(pfds[1]);

    if (rc != 0 || pid <= 0) {
        close(pfds[0]);
        if (out_buf && out_cap > 0) {
            snprintf(out_buf, out_cap, "启动 %s 失败 (rc=%d)", stage_name, rc);
        }
        return XNUSU_ERR_IO;
    }

    size_t used = 0;
    int elapsed_ms = 0;
    int limit_ms = timeout_s * 1000;
    bool exited = false;
    int status = 0;
    bool timed_out = false;
    bool eof = false;

    while (!exited || !eof) {
        if (!eof) {
            struct pollfd pfd = { pfds[0], POLLIN, 0 };
            int pr = poll(&pfd, 1, 50);
            if (pr > 0) {
                char tmp[1024];
                for (;;) {
                    ssize_t r = read(pfds[0], tmp, sizeof(tmp));
                    if (r > 0) {
                        if (out_buf && out_cap > 1u && used < out_cap - 1u) {
                            size_t take = (size_t)r;
                            if (take > out_cap - 1u - used) take = out_cap - 1u - used;
                            memcpy(out_buf + used, tmp, take);
                            used += take;
                            out_buf[used] = '\0';
                        }
                    } else if (r == 0) {
                        eof = true;
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        eof = true;
                        break;
                    }
                }
            }
        } else {
            usleep(50000);
        }
        elapsed_ms += 50;

        if (!exited) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                exited = true;
            } else if (w < 0 && errno != EINTR) {
                exited = true;
                eof = true;
            } else if (elapsed_ms >= limit_ms) {
                timed_out = true;
                (void)kill(-pid, SIGTERM);
                usleep(200000);
                (void)kill(-pid, SIGKILL);
                (void)waitpid(pid, &status, 0);
                exited = true;
                eof = true;
            }
        } else if (elapsed_ms >= limit_ms + 500) {
            eof = true;
        }
    }
    close(pfds[0]);

    if (out_exit_code) {
        if (timed_out) *out_exit_code = -124;
        else if (WIFEXITED(status)) *out_exit_code = WEXITSTATUS(status);
        else if (WIFSIGNALED(status)) *out_exit_code = 128 + WTERMSIG(status);
        else *out_exit_code = -1;
    }
    return timed_out ? XNUSU_ERR_IO : XNUSU_ERR_OK;
}

typedef struct {
    bool found;
    char prop_buf[16384];
    size_t prop_len;
} prop_scan_ctx_t;

static int prop_scan_cb(
    const xnusu_zip_entry_info_t *info,
    const uint8_t *data,
    size_t data_len,
    void *ctx) {
    prop_scan_ctx_t *sc = (prop_scan_ctx_t *)ctx;
    if (strcmp(info->name, "module.prop") == 0) {
        if (data_len == 0 || data_len >= sizeof(sc->prop_buf)) return XNUSU_ERR_INVALID;
        memcpy(sc->prop_buf, data, data_len);
        sc->prop_buf[data_len] = '\0';
        sc->prop_len = data_len;
        sc->found = true;
    }
    return XNUSU_ERR_OK;
}

static bool is_native_hook_name(const char *rel) {
    return strcmp(rel, "post-fs-data") == 0 ||
           strcmp(rel, "service") == 0 ||
           strcmp(rel, "boot-completed") == 0 ||
           strcmp(rel, "customize") == 0 ||
           strcmp(rel, "uninstall") == 0 ||
           strcmp(rel, "action") == 0;
}

static bool is_tweak_dylib_path(const char *rel) {
    size_t n = strlen(rel);
    return strncmp(rel, "tweaks/", 7u) == 0 && n > 13u &&
           strcmp(rel + n - 6u, ".dylib") == 0 &&
           strchr(rel + 7u, '/') == NULL;
}

typedef struct {
    const char *dest_dir;
    bool strict_ios_macho;
    char err_msg[256];
} extract_ctx_t;

static int extract_entry_cb(
    const xnusu_zip_entry_info_t *info,
    const uint8_t *data,
    size_t data_len,
    void *ctx) {
    extract_ctx_t *ec = (extract_ctx_t *)ctx;
    if (is_tweak_dylib_path(info->name) || is_native_hook_name(info->name)) {
        if (ec->strict_ios_macho) {
            char merr[160];
            merr[0] = '\0';
            if (xnusu_macho_validate_tweak(data, data_len, true, merr, sizeof(merr)) != XNUSU_ERR_OK) {
                snprintf(ec->err_msg, sizeof(ec->err_msg), "%s 校验失败: %s", info->name, merr);
                return XNUSU_ERR_INVALID;
            }
        }
    }

    char out_path[PATH_MAX];
    int n = snprintf(out_path, sizeof(out_path), "%s/%s", ec->dest_dir, info->name);
    if (n <= 0 || (size_t)n >= sizeof(out_path)) {
        snprintf(ec->err_msg, sizeof(ec->err_msg), "路径过长: %s", info->name);
        return XNUSU_ERR_INVALID;
    }
    char parent[PATH_MAX];
    snprintf(parent, sizeof(parent), "%s", out_path);
    char *slash = strrchr(parent, '/');
    if (slash && slash != parent) {
        *slash = '\0';
        if (xnusu_fs_mkdir_p(parent, 0755) != XNUSU_ERR_OK) {
            snprintf(ec->err_msg, sizeof(ec->err_msg), "创建目录失败: %s", parent);
            return XNUSU_ERR_IO;
        }
    }

    uint32_t mode = 0644u;
    if (is_native_hook_name(info->name) || is_tweak_dylib_path(info->name) || (info->mode & 0100u) != 0u) {
        mode = 0755u;
    }
    int wrc = xnusu_fs_write_atomic(out_path, data, data_len, mode);
    if (wrc != XNUSU_ERR_OK) {
        snprintf(ec->err_msg, sizeof(ec->err_msg), "写入文件失败: %s (rc=%d)", info->name, wrc);
        return wrc;
    }
    return XNUSU_ERR_OK;
}

int xnusu_mod_pkg_install_zip(
    const char *root,
    const uint8_t *zip_data,
    size_t zip_len,
    bool strict_ios_macho,
    char out_mod_id[XNUSU_MOD_ID_MAX],
    bool *out_is_upgrade,
    char *out_msg,
    size_t out_msg_cap) {
    if (out_mod_id) out_mod_id[0] = '\0';
    if (out_is_upgrade) *out_is_upgrade = false;
    if (out_msg && out_msg_cap > 0) out_msg[0] = '\0';
    if (!root || !zip_data || zip_len == 0 || zip_len > XNUSU_MAX_ZIP_BYTES) {
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "安装包为空或超过 16 MiB 上限");
        return XNUSU_ERR_INVALID;
    }

    prop_scan_ctx_t psc;
    memset(&psc, 0, sizeof(psc));
    int rc = xnusu_zip_extract_cb(
        zip_data, zip_len,
        XNUSU_MAX_ZIP_ENTRIES, XNUSU_MAX_ZIP_SINGLE_FILE, XNUSU_MAX_ZIP_UNCOMPRESSED,
        prop_scan_cb, &psc);
    if (rc != XNUSU_ERR_OK) {
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "ZIP 结构/安全校验失败 (rc=%d)", rc);
        return rc;
    }
    if (!psc.found) {
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "ZIP 根目录缺少 module.prop");
        return XNUSU_ERR_NOT_FOUND;
    }

    xnusu_module_meta_t meta;
    rc = xnusu_module_parse_prop(psc.prop_buf, psc.prop_len, &meta);
    if (rc != XNUSU_ERR_OK) {
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "module.prop 解析失败或 id 非法");
        return rc;
    }

    char staging_root[PATH_MAX], new_dir[PATH_MAX], bak_dir[PATH_MAX], final_dir[PATH_MAX], data_dir[PATH_MAX];
    snprintf(staging_root, sizeof(staging_root), "%s/var/staging", root);
    snprintf(new_dir, sizeof(new_dir), "%s/%s.new", staging_root, meta.id);
    snprintf(bak_dir, sizeof(bak_dir), "%s/%s.bak", staging_root, meta.id);
    snprintf(final_dir, sizeof(final_dir), "%s/modules/%s", root, meta.id);
    snprintf(data_dir, sizeof(data_dir), "%s/moddata/%s", root, meta.id);

    (void)xnusu_fs_mkdir_p(staging_root, 0700);
    (void)xnusu_fs_mkdir_p(data_dir, 0700);
    (void)xnusu_fs_remove_tree(new_dir);
    (void)xnusu_fs_remove_tree(bak_dir);
    if (xnusu_fs_mkdir_p(new_dir, 0755) != XNUSU_ERR_OK) {
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "无法创建 staging 目录");
        return XNUSU_ERR_IO;
    }

    extract_ctx_t ec;
    memset(&ec, 0, sizeof(ec));
    ec.dest_dir = new_dir;
    ec.strict_ios_macho = strict_ios_macho;
    rc = xnusu_zip_extract_cb(
        zip_data, zip_len,
        XNUSU_MAX_ZIP_ENTRIES, XNUSU_MAX_ZIP_SINGLE_FILE, XNUSU_MAX_ZIP_UNCOMPRESSED,
        extract_entry_cb, &ec);
    if (rc != XNUSU_ERR_OK) {
        (void)xnusu_fs_remove_tree(new_dir);
        if (out_msg && out_msg_cap > 0) {
            snprintf(out_msg, out_msg_cap, "%s", ec.err_msg[0] ? ec.err_msg : "解压模块文件失败");
        }
        return rc;
    }

    struct stat fst;
    bool is_upgrade = (lstat(final_dir, &fst) == 0 && S_ISDIR(fst.st_mode));
    if (out_is_upgrade) *out_is_upgrade = is_upgrade;

    /* Execute optional customize / customize.sh hook inside staged dir before swapping live. */
    char env_mdir[PATH_MAX + 32], env_mid[XNUSU_MOD_ID_MAX + 32];
    char env_mdata[PATH_MAX + 32], env_upg[32], env_build[48];
    snprintf(env_mdir, sizeof(env_mdir), "XNUSU_MOD_DIR=%s", new_dir);
    snprintf(env_mid, sizeof(env_mid), "XNUSU_MOD_ID=%s", meta.id);
    snprintf(env_mdata, sizeof(env_mdata), "XNUSU_MOD_DATA_DIR=%s", data_dir);
    snprintf(env_upg, sizeof(env_upg), "XNUSU_IS_UPGRADE=%d", is_upgrade ? 1 : 0);
    snprintf(env_build, sizeof(env_build), "XNUSU_OS_BUILD=24C101");
    const char *extra_env[] = { env_mdir, env_mid, env_mdata, env_upg, env_build, NULL };

    char hook_out[1024];
    int hook_exit = 0;
    int hrc = xnusu_mod_pkg_run_hook_capture(
        new_dir, "customize", meta.id, extra_env, NULL, 0, 15,
        hook_out, sizeof(hook_out), &hook_exit);
    if (hrc == XNUSU_ERR_OK && hook_exit != 0) {
        (void)xnusu_fs_remove_tree(new_dir);
        if (out_msg && out_msg_cap > 0) {
            snprintf(out_msg, out_msg_cap, "customize 钩子返回非零 (%d): %.120s", hook_exit, hook_out);
        }
        return XNUSU_ERR_IO;
    }

    char mods_root[PATH_MAX];
    snprintf(mods_root, sizeof(mods_root), "%s/modules", root);
    (void)xnusu_fs_mkdir_p(mods_root, 0755);

    if (is_upgrade && rename(final_dir, bak_dir) != 0) {
        (void)xnusu_fs_remove_tree(new_dir);
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "备份旧版本目录失败");
        return XNUSU_ERR_IO;
    }
    if (rename(new_dir, final_dir) != 0) {
        if (is_upgrade) (void)rename(bak_dir, final_dir);
        (void)xnusu_fs_remove_tree(new_dir);
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "原子切换新模块目录失败");
        return XNUSU_ERR_IO;
    }
    if (is_upgrade) (void)xnusu_fs_remove_tree(bak_dir);

    if (out_mod_id) {
        snprintf(out_mod_id, XNUSU_MOD_ID_MAX, "%s", meta.id);
    }
    if (out_msg && out_msg_cap > 0) {
        snprintf(out_msg, out_msg_cap, "%s成功: %s v%s",
                 is_upgrade ? "升级" : "安装", meta.name, meta.version);
    }
    return XNUSU_ERR_OK;
}

void xnusu_mod_pkg_run_uninstall(
    const char *root,
    const char *module_id,
    char *out_log,
    size_t out_log_cap) {
    if (!root || !module_id || !xnusu_module_id_valid(module_id)) return;
    char mdir[PATH_MAX], data_dir[PATH_MAX];
    snprintf(mdir, sizeof(mdir), "%s/modules/%s", root, module_id);
    snprintf(data_dir, sizeof(data_dir), "%s/moddata/%s", root, module_id);

    char env_mdir[PATH_MAX + 32], env_mid[XNUSU_MOD_ID_MAX + 32], env_mdata[PATH_MAX + 32];
    snprintf(env_mdir, sizeof(env_mdir), "XNUSU_MOD_DIR=%s", mdir);
    snprintf(env_mid, sizeof(env_mid), "XNUSU_MOD_ID=%s", module_id);
    snprintf(env_mdata, sizeof(env_mdata), "XNUSU_MOD_DATA_DIR=%s", data_dir);
    const char *extra_env[] = { env_mdir, env_mid, env_mdata, NULL };

    int ec = 0;
    (void)xnusu_mod_pkg_run_hook_capture(
        mdir, "uninstall", module_id, extra_env, NULL, 0, 15, out_log, out_log_cap, &ec);
}

int xnusu_mod_pkg_respring(int *out_pid) {
    if (out_pid) *out_pid = -1;
#if defined(__APPLE__)
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t plen = 0;
    if (sysctl(mib, 4, NULL, &plen, NULL, 0) != 0 || plen == 0) return XNUSU_ERR_IO;
    size_t alloc_len = plen + 16u * sizeof(struct kinfo_proc);
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(alloc_len);
    if (!procs) return XNUSU_ERR_IO;
    plen = alloc_len;
    pid_t sb_pid = -1;
    if (sysctl(mib, 4, procs, &plen, NULL, 0) == 0) {
        size_t count = plen / sizeof(struct kinfo_proc);
        for (size_t i = 0; i < count; i++) {
            if (strcmp(procs[i].kp_proc.p_comm, "SpringBoard") == 0 && procs[i].kp_proc.p_pid > 1) {
                sb_pid = procs[i].kp_proc.p_pid;
                break;
            }
        }
    }
    free(procs);
    if (sb_pid <= 1) return XNUSU_ERR_NOT_FOUND;
    if (kill(sb_pid, SIGTERM) != 0) return XNUSU_ERR_IO;
    if (out_pid) *out_pid = (int)sb_pid;
    return XNUSU_ERR_OK;
#else
    return XNUSU_ERR_DISABLED;
#endif
}

int xnusu_mod_pkg_reboot(void) {
#if defined(__APPLE__) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
    sync();
    return reboot(RB_AUTOBOOT) == 0 ? XNUSU_ERR_OK : XNUSU_ERR_IO;
#elif defined(__APPLE__)
    /* Avoid rebooting developer macOS host during tests. */
    return XNUSU_ERR_DISABLED;
#else
    return XNUSU_ERR_DISABLED;
#endif
}
