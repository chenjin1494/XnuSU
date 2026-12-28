/* SPDX-License-Identifier: MIT
 * Per-process kernel VFS virtual overlay matcher (zero extra bindfs mounts).
 *
 * Non-authorized third-party apps never enter the overlay view and always get ENOENT
 * for XnuSU's stealth directory.
 */
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <string.h>

static bool starts_with_path_prefix(const char *path, const char *prefix) {
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return false;
    return path[plen] == '\0' || path[plen] == '/';
}

void xnusu_overlay_init(xnusu_overlay_table_t *tbl) {
    memset(tbl, 0, sizeof(*tbl));
}

bool xnusu_overlay_is_hidden_path(const char *path) {
    if (!path || path[0] != '/') return false;
    return starts_with_path_prefix(path, XNUSU_ROOT) ||
           starts_with_path_prefix(path, XNUSU_ROOT_SHORT);
}

/* Compute 64-bit Bloom bit from up to first 2 path segments (e.g. "/private/var" or "/etc/hosts"). */
uint64_t xnusu_overlay_bloom_bit(const char *path) {
    if (!path || path[0] != '/') return 0u;
    uint32_t h = 2166136261u;
    int slashes = 0;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/') {
            slashes++;
            if (slashes >= 3) break;
        }
        h ^= (uint32_t)(unsigned char)*p;
        h *= 16777619u;
    }
    return 1ull << (h & 63u);
}

uint64_t xnusu_overlay_bloom_build(const xnusu_overlay_table_t *tbl) {
    if (!tbl) return 0u;
    uint64_t mask = 0u;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_overlay_rule_t *r = &tbl->rules[i];
        if (!r->enabled) continue;
        mask |= xnusu_overlay_bloom_bit(r->virtual_path);
    }
    return mask;
}

int xnusu_overlay_validate_rule(const xnusu_overlay_rule_t *rule) {
    if (!rule) return XNUSU_ERR_INVALID;
    if (!xnusu_module_id_valid(rule->module_id)) return XNUSU_ERR_INVALID;
    if (!xnusu_path_is_canonical_abs(rule->virtual_path)) return XNUSU_ERR_INVALID;
    if (strcmp(rule->virtual_path, "/") == 0) return XNUSU_ERR_INVALID;
    if (rule->scope > XNUSU_SCOPE_SYSTEM_PROCS) return XNUSU_ERR_INVALID;
    if (rule->scope == XNUSU_SCOPE_MATCHED_RULE && rule->target_rule_id == 0) {
        return XNUSU_ERR_INVALID;
    }
    if (!rule->is_whiteout) {
        if (!xnusu_path_is_canonical_abs(rule->real_path)) return XNUSU_ERR_INVALID;
        /* Backing files must reside inside the stealth XnuSU root to prevent symlink escape tricks. */
        if (!starts_with_path_prefix(rule->real_path, XNUSU_ROOT "/modules")) {
            return XNUSU_ERR_INVALID;
        }
    }
    /* Refuse overlaying directly onto XnuSU's own control directory. */
    if (xnusu_overlay_is_hidden_path(rule->virtual_path)) return XNUSU_ERR_INVALID;
    return XNUSU_ERR_OK;
}

int xnusu_overlay_add_rule(xnusu_overlay_table_t *tbl, const xnusu_overlay_rule_t *rule) {
    if (!tbl) return XNUSU_ERR_INVALID;
    int rc = xnusu_overlay_validate_rule(rule);
    if (rc != XNUSU_ERR_OK) return rc;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        xnusu_overlay_rule_t *cur = &tbl->rules[i];
        if (strcmp(cur->module_id, rule->module_id) == 0 &&
            strcmp(cur->virtual_path, rule->virtual_path) == 0 &&
            cur->scope == rule->scope &&
            cur->target_rule_id == rule->target_rule_id) {
            *cur = *rule;
            tbl->generation++;
            return XNUSU_ERR_OK;
        }
    }
    if (tbl->rule_count >= XNUSU_MAX_OVERLAYS) return XNUSU_ERR_FULL;
    tbl->rules[tbl->rule_count++] = *rule;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_overlay_remove_module(xnusu_overlay_table_t *tbl, const char *module_id) {
    if (!tbl || !xnusu_module_id_valid(module_id)) return XNUSU_ERR_INVALID;
    uint32_t w = 0;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        if (strcmp(tbl->rules[i].module_id, module_id) == 0) continue;
        if (w != i) tbl->rules[w] = tbl->rules[i];
        w++;
    }
    if (w == tbl->rule_count) return XNUSU_ERR_NOT_FOUND;
    for (uint32_t i = w; i < tbl->rule_count; i++) {
        memset(&tbl->rules[i], 0, sizeof(tbl->rules[i]));
    }
    tbl->rule_count = w;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

static bool scope_allows(
    const xnusu_overlay_rule_t *r,
    uint32_t caller_rule_id,
    uint32_t caller_profile,
    bool is_system_proc) {
    if ((caller_profile & XNUSU_PROF_MODULE_VIEW) == 0) return false;
    switch (r->scope) {
    case XNUSU_SCOPE_ALL_ALLOWED:
        return true;
    case XNUSU_SCOPE_MATCHED_RULE:
        return caller_rule_id != 0 && caller_rule_id == r->target_rule_id;
    case XNUSU_SCOPE_SYSTEM_PROCS:
        return is_system_proc;
    default:
        return false;
    }
}

bool xnusu_overlay_lookup(
    const xnusu_overlay_table_t *tbl,
    const char *virtual_path,
    uint32_t caller_rule_id,
    uint32_t caller_profile,
    bool is_system_proc,
    bool safe_mode,
    char out_real_path[XNUSU_PATH_MAX],
    bool *out_is_whiteout) {
    if (out_real_path) out_real_path[0] = '\0';
    if (out_is_whiteout) *out_is_whiteout = false;
    if (safe_mode || !tbl || tbl->rule_count == 0) return false;
    if ((caller_profile & XNUSU_PROF_MODULE_VIEW) == 0) return false;
    if (!xnusu_path_is_canonical_abs(virtual_path)) return false;

    const xnusu_overlay_rule_t *best = NULL;
    size_t best_prefix_len = 0;

    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_overlay_rule_t *r = &tbl->rules[i];
        if (!r->enabled) continue;
        if (!scope_allows(r, caller_rule_id, caller_profile, is_system_proc)) continue;

        size_t vlen = strlen(r->virtual_path);
        bool exact = (strcmp(virtual_path, r->virtual_path) == 0);
        bool under_dir = r->is_dir && !r->is_whiteout &&
                         strncmp(virtual_path, r->virtual_path, vlen) == 0 &&
                         virtual_path[vlen] == '/';
        if (!exact && !under_dir) continue;

        if (!best ||
            r->priority > best->priority ||
            (r->priority == best->priority && vlen > best_prefix_len)) {
            best = r;
            best_prefix_len = vlen;
        }
    }

    if (!best) return false;
    if (best->is_whiteout) {
        if (out_is_whiteout) *out_is_whiteout = true;
        return true;
    }

    size_t vlen = strlen(best->virtual_path);
    const char *suffix = virtual_path + vlen; /* "" for exact match or "/sub/file" for dir overlay */
    size_t rlen = strlen(best->real_path);
    size_t slen = strlen(suffix);
    if (rlen + slen >= XNUSU_PATH_MAX) return false;
    if (out_real_path) {
        memcpy(out_real_path, best->real_path, rlen);
        if (slen > 0) memcpy(out_real_path + rlen, suffix, slen);
        out_real_path[rlen + slen] = '\0';
        if (!xnusu_path_is_canonical_abs(out_real_path)) {
            out_real_path[0] = '\0';
            return false;
        }
    }
    return true;
}
