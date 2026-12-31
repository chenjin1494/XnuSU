/* SPDX-License-Identifier: MIT
 * Portable Root-Hide configuration, validation, app matching, and default dangerous-process list
 * covering EnvCheck JB-01..JB-12 (excluding JB-08 handled independently by port-hide).
 */
#include "xnusu/core.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static const char *const kDefaultHideProcs[] = {
    "sshd",
    "frida",
    "cycript",
    "cydia",
    "sileo",
    "dropbear",
    "bootstrapd",
    "jailbreakd",
    "trollstore",
    "debugserver",
    "testmanagerd",
    "xnusud",
};

const char *const *xnusu_roothide_default_procs(size_t *out_count) {
    if (out_count) *out_count = sizeof(kDefaultHideProcs) / sizeof(kDefaultHideProcs[0]);
    return kDefaultHideProcs;
}

static bool ascii_str_ok(const char *s, size_t max_len, bool allow_empty) {
    if (!s) return false;
    size_t n = strnlen(s, max_len);
    if (n >= max_len) return false;
    if (n == 0) return allow_empty;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return false;
    }
    return true;
}

static bool app_token_valid(const char *s) {
    if (!ascii_str_ok(s, XNUSU_RH_APP_STR_MAX, false)) return false;
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_' || c == '*')) return false;
    }
    return true;
}

static bool custom_path_valid(const char *p) {
    if (!ascii_str_ok(p, XNUSU_RH_PATH_STR_MAX, false)) return false;
    if (p[0] != '/' || p[1] == '\0') return false;
    if (strstr(p, "/../") != NULL || strcmp(p, "/..") == 0) return false;
    size_t n = strlen(p);
    if (n >= 3 && strcmp(p + n - 3, "/..") == 0) return false;
    /* Never allow hiding root or critical system roots wholesale. */
    if (strcmp(p, "/System") == 0 || strcmp(p, "/usr") == 0 || strcmp(p, "/var") == 0 ||
        strcmp(p, "/private") == 0 || strcmp(p, "/private/var") == 0 ||
        strcmp(p, "/Applications") == 0 || strcmp(p, "/Library") == 0 || strcmp(p, "/dev") == 0) {
        return false;
    }
    return true;
}

void xnusu_roothide_init(xnusu_roothide_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = 0;
    cfg->app_mode = XNUSU_RH_APPMODE_ALL_THIRD_PARTY;
    cfg->flags = XNUSU_RH_F_DEFAULT_SAFE;
    snprintf(cfg->ssv_snapshot_from, sizeof(cfg->ssv_snapshot_from), "%s", XNUSU_RH_DEFAULT_SSV_FROM);
}

void xnusu_roothide_init_default(xnusu_roothide_cfg_t *cfg) {
    if (!cfg) return;
    xnusu_roothide_init(cfg);
    cfg->enabled = 1;
    cfg->app_mode = XNUSU_RH_APPMODE_ALL_THIRD_PARTY;
    cfg->flags = XNUSU_RH_F_DEFAULT_SAFE;
    snprintf(cfg->ssv_snapshot_from, sizeof(cfg->ssv_snapshot_from), "%s", XNUSU_RH_DEFAULT_SSV_FROM);
    snprintf(cfg->module_id, sizeof(cfg->module_id), "root-hide");
}

int xnusu_roothide_validate(const xnusu_roothide_cfg_t *cfg) {
    if (!cfg) return XNUSU_ERR_INVALID;
    if (cfg->enabled > 1u) return XNUSU_ERR_INVALID;
    if (cfg->app_mode > XNUSU_RH_APPMODE_DENYLIST_ONLY) return XNUSU_ERR_INVALID;
    if ((cfg->flags & ~XNUSU_RH_F_ALL_MASK) != 0u) return XNUSU_ERR_INVALID;
    if (cfg->app_count > XNUSU_RH_MAX_APPS) return XNUSU_ERR_INVALID;
    if (cfg->custom_path_count > XNUSU_RH_MAX_CUSTOM_PATHS) return XNUSU_ERR_INVALID;
    if (!ascii_str_ok(cfg->ssv_snapshot_from, XNUSU_RH_SSV_STR_MAX, true)) return XNUSU_ERR_INVALID;
    if (cfg->ssv_snapshot_from[0] != '\0' &&
        strncmp(cfg->ssv_snapshot_from, "com.apple.os.update-", 20u) != 0) {
        return XNUSU_ERR_INVALID;
    }
    if (cfg->module_id[0] != '\0' && !xnusu_module_id_valid(cfg->module_id)) {
        return XNUSU_ERR_INVALID;
    }
    for (uint8_t i = 0; i < cfg->app_count; i++) {
        if (!app_token_valid(cfg->app_list[i])) return XNUSU_ERR_INVALID;
    }
    for (uint8_t i = 0; i < cfg->custom_path_count; i++) {
        if (!custom_path_valid(cfg->custom_paths[i])) return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}

int xnusu_roothide_add_app(xnusu_roothide_cfg_t *cfg, const char *app_id) {
    if (!cfg || !app_token_valid(app_id)) return XNUSU_ERR_INVALID;
    for (uint8_t i = 0; i < cfg->app_count; i++) {
        if (strcmp(cfg->app_list[i], app_id) == 0) return XNUSU_ERR_OK;
    }
    if (cfg->app_count >= XNUSU_RH_MAX_APPS) return XNUSU_ERR_FULL;
    snprintf(cfg->app_list[cfg->app_count], XNUSU_RH_APP_STR_MAX, "%s", app_id);
    cfg->app_count++;
    cfg->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_roothide_del_app(xnusu_roothide_cfg_t *cfg, const char *app_id) {
    if (!cfg || !app_id || app_id[0] == '\0') return XNUSU_ERR_INVALID;
    for (uint8_t i = 0; i < cfg->app_count; i++) {
        if (strcmp(cfg->app_list[i], app_id) == 0) {
            for (uint8_t j = i; j + 1u < cfg->app_count; j++) {
                memcpy(cfg->app_list[j], cfg->app_list[j + 1u], XNUSU_RH_APP_STR_MAX);
            }
            cfg->app_count--;
            memset(cfg->app_list[cfg->app_count], 0, XNUSU_RH_APP_STR_MAX);
            cfg->generation++;
            return XNUSU_ERR_OK;
        }
    }
    return XNUSU_ERR_NOT_FOUND;
}

int xnusu_roothide_add_path(xnusu_roothide_cfg_t *cfg, const char *abs_path) {
    if (!cfg || !custom_path_valid(abs_path)) return XNUSU_ERR_INVALID;
    char norm[XNUSU_RH_PATH_STR_MAX];
    snprintf(norm, sizeof(norm), "%s", abs_path);
    size_t n = strlen(norm);
    while (n > 1 && norm[n - 1] == '/') {
        norm[--n] = '\0';
    }
    if (!custom_path_valid(norm)) return XNUSU_ERR_INVALID;
    for (uint8_t i = 0; i < cfg->custom_path_count; i++) {
        if (strcmp(cfg->custom_paths[i], norm) == 0) return XNUSU_ERR_OK;
    }
    if (cfg->custom_path_count >= XNUSU_RH_MAX_CUSTOM_PATHS) return XNUSU_ERR_FULL;
    snprintf(cfg->custom_paths[cfg->custom_path_count], XNUSU_RH_PATH_STR_MAX, "%s", norm);
    cfg->custom_path_count++;
    cfg->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_roothide_del_path(xnusu_roothide_cfg_t *cfg, const char *abs_path) {
    if (!cfg || !abs_path || abs_path[0] == '\0') return XNUSU_ERR_INVALID;
    for (uint8_t i = 0; i < cfg->custom_path_count; i++) {
        if (strcmp(cfg->custom_paths[i], abs_path) == 0) {
            for (uint8_t j = i; j + 1u < cfg->custom_path_count; j++) {
                memcpy(cfg->custom_paths[j], cfg->custom_paths[j + 1u], XNUSU_RH_PATH_STR_MAX);
            }
            cfg->custom_path_count--;
            memset(cfg->custom_paths[cfg->custom_path_count], 0, XNUSU_RH_PATH_STR_MAX);
            cfg->generation++;
            return XNUSU_ERR_OK;
        }
    }
    return XNUSU_ERR_NOT_FOUND;
}

static bool token_matches_entry(const char *pat, const char *bundle_or_sid,
                                const char *exec_path, const char *comm) {
    if (!pat || pat[0] == '\0') return false;
    size_t plen = strlen(pat);
    bool is_prefix = (plen > 1 && pat[plen - 1] == '*');
    size_t cmp_len = is_prefix ? plen - 1u : plen;
    if (bundle_or_sid && bundle_or_sid[0] != '\0') {
        if (is_prefix ? (strncmp(bundle_or_sid, pat, cmp_len) == 0)
                      : (strcmp(bundle_or_sid, pat) == 0)) {
            return true;
        }
    }
    if (comm && comm[0] != '\0') {
        if (is_prefix ? (strncmp(comm, pat, cmp_len) == 0)
                      : (strcmp(comm, pat) == 0)) {
            return true;
        }
    }
    if (exec_path && exec_path[0] != '\0') {
        const char *slash = strrchr(exec_path, '/');
        const char *base = slash ? slash + 1 : exec_path;
        if (is_prefix ? (strncmp(base, pat, cmp_len) == 0)
                      : (strcmp(base, pat) == 0)) {
            return true;
        }
    }
    return false;
}

bool xnusu_roothide_matches_app(const xnusu_roothide_cfg_t *cfg,
                                const char *bundle_or_sid,
                                const char *exec_path,
                                const char *comm) {
    if (!cfg || !cfg->enabled) return false;
    bool in_list = false;
    for (uint8_t i = 0; i < cfg->app_count && i < XNUSU_RH_MAX_APPS; i++) {
        if (token_matches_entry(cfg->app_list[i], bundle_or_sid, exec_path, comm)) {
            in_list = true;
            break;
        }
    }
    if (cfg->app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY) {
        return in_list;
    }
    /* ALL_THIRD_PARTY: app_list[] acts as an exclusion allowlist. */
    return !in_list;
}
