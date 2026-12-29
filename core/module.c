/* SPDX-License-Identifier: MIT
 * KernelSU-compatible module metadata parser, lifecycle flags, and tweak filter matcher.
 */
#include "xnusu/core.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

bool xnusu_module_id_valid(const char *id) {
    if (!id || id[0] == '\0') return false;
    size_t len = strlen(id);
    if (len >= XNUSU_MOD_ID_MAX) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    if (strcmp(id, ".") == 0 || strcmp(id, "..") == 0) return false;
    if (strstr(id, "..") != NULL) return false;
    return true;
}

static void copy_trimmed(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    while (src_len > 0 && isspace((unsigned char)*src)) {
        src++;
        src_len--;
    }
    while (src_len > 0 && isspace((unsigned char)src[src_len - 1])) {
        src_len--;
    }
    if (src_len >= dst_cap) src_len = dst_cap - 1u;
    memcpy(dst, src, src_len);
    dst[src_len] = '\0';
}

int xnusu_module_parse_prop(const char *text, size_t len, xnusu_module_meta_t *out) {
    if (!text || !out) return XNUSU_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    size_t pos = 0;
    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && text[pos] != '\n' && text[pos] != '\r') pos++;
        size_t line_len = pos - line_start;
        while (pos < len && (text[pos] == '\n' || text[pos] == '\r')) pos++;

        const char *line = text + line_start;
        while (line_len > 0 && (*line == ' ' || *line == '\t')) {
            line++;
            line_len--;
        }
        if (line_len == 0 || line[0] == '#') continue;

        const char *eq = memchr(line, '=', line_len);
        if (!eq) continue;
        char key[32];
        copy_trimmed(key, sizeof(key), line, (size_t)(eq - line));
        const char *val = eq + 1;
        size_t val_len = line_len - (size_t)(eq - line) - 1u;

        if (strcmp(key, "id") == 0) {
            copy_trimmed(out->id, sizeof(out->id), val, val_len);
        } else if (strcmp(key, "name") == 0) {
            copy_trimmed(out->name, sizeof(out->name), val, val_len);
        } else if (strcmp(key, "version") == 0) {
            copy_trimmed(out->version, sizeof(out->version), val, val_len);
        } else if (strcmp(key, "versionCode") == 0) {
            char num[32];
            copy_trimmed(num, sizeof(num), val, val_len);
            if (num[0] == '\0') return XNUSU_ERR_INVALID;
            char *endp = NULL;
            unsigned long v = strtoul(num, &endp, 10);
            if (!endp || *endp != '\0' || v > 0xfffffffful) return XNUSU_ERR_INVALID;
            out->version_code = (uint32_t)v;
        } else if (strcmp(key, "author") == 0) {
            copy_trimmed(out->author, sizeof(out->author), val, val_len);
        } else if (strcmp(key, "description") == 0) {
            copy_trimmed(out->description, sizeof(out->description), val, val_len);
        } else if (strcmp(key, "updateJson") == 0) {
            char url[XNUSU_PATH_MAX];
            copy_trimmed(url, sizeof(url), val, val_len);
            if (url[0] != '\0') {
                if (strncmp(url, "https://", 8) != 0) return XNUSU_ERR_INVALID;
                memcpy(out->update_json, url, strlen(url) + 1u);
            }
        }
    }
    if (!xnusu_module_id_valid(out->id)) return XNUSU_ERR_INVALID;
    if (out->name[0] == '\0') {
        size_t n = strlen(out->id);
        memcpy(out->name, out->id, n + 1u);
    }
    return XNUSU_ERR_OK;
}

bool xnusu_module_is_active(const xnusu_module_meta_t *meta, bool safe_mode) {
    if (!meta || safe_mode) return false;
    return (meta->flags & (XNUSU_MOD_FLAG_DISABLED | XNUSU_MOD_FLAG_REMOVE)) == 0;
}

void xnusu_module_plan_flags(xnusu_module_meta_t *meta, bool has_disable, bool has_remove, bool has_update) {
    if (!meta) return;
    meta->flags &= ~(XNUSU_MOD_FLAG_DISABLED | XNUSU_MOD_FLAG_REMOVE | XNUSU_MOD_FLAG_UPDATE);
    if (has_disable) meta->flags |= XNUSU_MOD_FLAG_DISABLED;
    if (has_remove)  meta->flags |= XNUSU_MOD_FLAG_REMOVE;
    if (has_update)  meta->flags |= XNUSU_MOD_FLAG_UPDATE;
}

bool xnusu_tweak_filter_matches(
    const xnusu_tweak_filter_t *filter,
    const char *bundle_id,
    const char *exec_name) {
    if (!filter) return false;
    bool has_criteria = false;
    bool any_match = false;
    bool all_match = true;

    if (filter->bundle_count > 0) {
        has_criteria = true;
        bool matched = false;
        if (bundle_id && bundle_id[0] != '\0') {
            for (uint32_t i = 0; i < filter->bundle_count && i < XNUSU_MAX_FILTER_ENTS; i++) {
                if (strcmp(filter->bundles[i], bundle_id) == 0) {
                    matched = true;
                    break;
                }
            }
        }
        any_match = any_match || matched;
        all_match = all_match && matched;
    }

    if (filter->exec_count > 0) {
        has_criteria = true;
        bool matched = false;
        if (exec_name && exec_name[0] != '\0') {
            for (uint32_t i = 0; i < filter->exec_count && i < XNUSU_MAX_FILTER_ENTS; i++) {
                if (strcmp(filter->execs[i], exec_name) == 0) {
                    matched = true;
                    break;
                }
            }
        }
        any_match = any_match || matched;
        all_match = all_match && matched;
    }

    if (!has_criteria) return false;
    return filter->require_all ? all_match : any_match;
}

/* Minimal comment-aware XML plist parser scoped strictly to top-level Filter <dict>. */
static const char *find_tag_str(const char *start, const char *end, const char *needle) {
    size_t nlen = strlen(needle);
    if ((size_t)(end - start) < nlen) return NULL;
    const char *p = start;
    while (p <= end - (ptrdiff_t)nlen) {
        if ((size_t)(end - p) >= 4u && memcmp(p, "<!--", 4) == 0) {
            const char *cend = NULL;
            for (const char *q = p + 4; q <= end - 3; q++) {
                if (memcmp(q, "-->", 3) == 0) { cend = q + 3; break; }
            }
            if (!cend) return NULL;
            p = cend;
            continue;
        }
        if (memcmp(p, needle, nlen) == 0) return p;
        p++;
    }
    return NULL;
}

static bool find_matching_dict(const char *start, const char *end, const char **out_open, const char **out_close) {
    const char *d0 = find_tag_str(start, end, "<dict>");
    if (!d0) return false;
    int depth = 1;
    const char *p = d0 + 6;
    while (p < end && depth > 0) {
        const char *next_open = find_tag_str(p, end, "<dict>");
        const char *next_close = find_tag_str(p, end, "</dict>");
        if (!next_close) return false;
        if (next_open && next_open < next_close) {
            depth++;
            p = next_open + 6;
        } else {
            depth--;
            if (depth == 0) {
                *out_open = d0 + 6;
                *out_close = next_close;
                return true;
            }
            p = next_close + 7;
        }
    }
    return false;
}

static const char *find_direct_key(const char *start, const char *end, const char *key_tag) {
    size_t klen = strlen(key_tag);
    int depth = 0;
    const char *p = start;
    while (p < end) {
        if ((size_t)(end - p) >= 4u && memcmp(p, "<!--", 4) == 0) {
            const char *cend = NULL;
            for (const char *q = p + 4; q <= end - 3; q++) {
                if (memcmp(q, "-->", 3) == 0) { cend = q + 3; break; }
            }
            if (!cend) return NULL;
            p = cend;
            continue;
        }
        if ((size_t)(end - p) >= 6u && memcmp(p, "<dict>", 6) == 0) { depth++; p += 6; continue; }
        if ((size_t)(end - p) >= 7u && memcmp(p, "</dict>", 7) == 0) { if (depth > 0) depth--; p += 7; continue; }
        if ((size_t)(end - p) >= 7u && memcmp(p, "<array>", 7) == 0) { depth++; p += 7; continue; }
        if ((size_t)(end - p) >= 8u && memcmp(p, "</array>", 8) == 0) { if (depth > 0) depth--; p += 8; continue; }
        if (depth == 0 && (size_t)(end - p) >= klen && memcmp(p, key_tag, klen) == 0) return p;
        p++;
    }
    return NULL;
}

static void parse_string_array(
    const char *start,
    const char *end,
    char out_arr[XNUSU_MAX_FILTER_ENTS][XNUSU_FILTER_STR_MAX],
    uint32_t *out_count) {
    const char *arr_open = find_tag_str(start, end, "<array>");
    if (!arr_open) return;
    const char *arr_close = find_tag_str(arr_open + 7, end, "</array>");
    if (!arr_close) return;
    const char *p = arr_open + 7;
    while (p < arr_close && *out_count < XNUSU_MAX_FILTER_ENTS) {
        const char *s0 = find_tag_str(p, arr_close, "<string>");
        if (!s0) break;
        s0 += 8;
        const char *s1 = find_tag_str(s0, arr_close, "</string>");
        if (!s1) break;
        copy_trimmed(out_arr[*out_count], XNUSU_FILTER_STR_MAX, s0, (size_t)(s1 - s0));
        if (out_arr[*out_count][0] != '\0') (*out_count)++;
        p = s1 + 9;
    }
}

int xnusu_tweak_filter_parse_simple(const char *plist_xml, size_t len, xnusu_tweak_filter_t *out) {
    if (!plist_xml || !out) return XNUSU_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    const char *end = plist_xml + len;
    const char *root_open = NULL, *root_close = NULL;
    if (!find_matching_dict(plist_xml, end, &root_open, &root_close)) return XNUSU_ERR_NOT_FOUND;
    const char *fkey = find_direct_key(root_open, root_close, "<key>Filter</key>");
    if (!fkey) return XNUSU_ERR_NOT_FOUND;
    const char *f_open = NULL, *f_close = NULL;
    if (!find_matching_dict(fkey + 17, root_close, &f_open, &f_close)) return XNUSU_ERR_NOT_FOUND;

    const char *bkey = find_direct_key(f_open, f_close, "<key>Bundles</key>");
    if (bkey) parse_string_array(bkey + 18, f_close, out->bundles, &out->bundle_count);
    const char *ekey = find_direct_key(f_open, f_close, "<key>Executables</key>");
    if (ekey) parse_string_array(ekey + 22, f_close, out->execs, &out->exec_count);
    const char *mkey = find_direct_key(f_open, f_close, "<key>Mode</key>");
    if (mkey) {
        const char *s0 = find_tag_str(mkey + 15, f_close, "<string>");
        if (s0) {
            s0 += 8;
            const char *s1 = find_tag_str(s0, f_close, "</string>");
            if (s1) {
                char mode[16];
                copy_trimmed(mode, sizeof(mode), s0, (size_t)(s1 - s0));
                if (strcmp(mode, "All") == 0 || strcmp(mode, "all") == 0) out->require_all = 1;
            }
        }
    }
    const char *ckey = find_direct_key(f_open, f_close, "<key>Classes</key>");
    if (ckey) out->has_classes = 1;
    return (out->bundle_count > 0 || out->exec_count > 0 || out->has_classes) ? XNUSU_ERR_OK : XNUSU_ERR_NOT_FOUND;
}

void xnusu_tweak_init(xnusu_tweak_table_t *tbl) {
    if (!tbl) return;
    memset(tbl, 0, sizeof(*tbl));
    tbl->generation = 1;
}

int xnusu_tweak_validate_rule(const xnusu_tweak_rule_t *r) {
    if (!r || !xnusu_module_id_valid(r->module_id)) return XNUSU_ERR_INVALID;
    if (r->bundle_count > XNUSU_MAX_K_FILTER || r->exec_count > XNUSU_MAX_K_FILTER) return XNUSU_ERR_INVALID;
    if (r->bundle_count == 0 && r->exec_count == 0 && !r->has_classes) return XNUSU_ERR_INVALID;
    for (uint32_t i = 0; i < r->bundle_count; i++) {
        if (r->bundles[i][0] == '\0' || memchr(r->bundles[i], '\0', XNUSU_K_FILTER_STR) == NULL) return XNUSU_ERR_INVALID;
    }
    for (uint32_t i = 0; i < r->exec_count; i++) {
        if (r->execs[i][0] == '\0' || memchr(r->execs[i], '\0', XNUSU_K_FILTER_STR) == NULL) return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}

int xnusu_tweak_add_rule(xnusu_tweak_table_t *tbl, const xnusu_tweak_rule_t *rule) {
    if (!tbl) return XNUSU_ERR_INVALID;
    int rc = xnusu_tweak_validate_rule(rule);
    if (rc != XNUSU_ERR_OK) return rc;
    if (tbl->rule_count >= XNUSU_MAX_TWEAK_RULES) return XNUSU_ERR_FULL;
    tbl->rules[tbl->rule_count++] = *rule;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_tweak_add_from_filter(xnusu_tweak_table_t *tbl, const char *module_id, const xnusu_tweak_filter_t *f) {
    if (!tbl || !f || !xnusu_module_id_valid(module_id)) return XNUSU_ERR_INVALID;
    if (f->bundle_count == 0 && f->exec_count == 0) {
        if (!f->has_classes) return XNUSU_ERR_NOT_FOUND;
        xnusu_tweak_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.has_classes = 1;
        memcpy(r.module_id, module_id, strlen(module_id) + 1u);
        return xnusu_tweak_add_rule(tbl, &r);
    }
    if (f->require_all) {
        if (f->bundle_count > XNUSU_MAX_K_FILTER || f->exec_count > XNUSU_MAX_K_FILTER) return XNUSU_ERR_FULL;
        xnusu_tweak_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.require_all = 1;
        r.has_classes = f->has_classes;
        r.bundle_count = f->bundle_count;
        r.exec_count = f->exec_count;
        memcpy(r.module_id, module_id, strlen(module_id) + 1u);
        for (uint32_t i = 0; i < f->bundle_count; i++) {
            size_t n = strlen(f->bundles[i]);
            if (n >= XNUSU_K_FILTER_STR) return XNUSU_ERR_INVALID;
            memcpy(r.bundles[i], f->bundles[i], n + 1u);
        }
        for (uint32_t i = 0; i < f->exec_count; i++) {
            size_t n = strlen(f->execs[i]);
            if (n >= XNUSU_K_FILTER_STR) return XNUSU_ERR_INVALID;
            memcpy(r.execs[i], f->execs[i], n + 1u);
        }
        return xnusu_tweak_add_rule(tbl, &r);
    }
    /* OR mode: split safely into <= XNUSU_MAX_K_FILTER-sized chunks so large plists never truncate. */
    uint32_t bi = 0, ei = 0;
    while (bi < f->bundle_count || ei < f->exec_count) {
        xnusu_tweak_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.has_classes = f->has_classes;
        memcpy(r.module_id, module_id, strlen(module_id) + 1u);
        while (bi < f->bundle_count && r.bundle_count < XNUSU_MAX_K_FILTER) {
            size_t n = strlen(f->bundles[bi]);
            if (n >= XNUSU_K_FILTER_STR) return XNUSU_ERR_INVALID;
            memcpy(r.bundles[r.bundle_count++], f->bundles[bi++], n + 1u);
        }
        while (ei < f->exec_count && r.exec_count < XNUSU_MAX_K_FILTER) {
            size_t n = strlen(f->execs[ei]);
            if (n >= XNUSU_K_FILTER_STR) return XNUSU_ERR_INVALID;
            memcpy(r.execs[r.exec_count++], f->execs[ei++], n + 1u);
        }
        int rc = xnusu_tweak_add_rule(tbl, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    return XNUSU_ERR_OK;
}

bool xnusu_tweak_table_matches(const xnusu_tweak_table_t *tbl, const char *bundle_or_sid, const char *exec_name) {
    if (!tbl || tbl->rule_count == 0) return false;
    for (uint32_t i = 0; i < tbl->rule_count && i < XNUSU_MAX_TWEAK_RULES; i++) {
        const xnusu_tweak_rule_t *r = &tbl->rules[i];
        if (!r->enabled) continue;
        if (r->bundle_count == 0 && r->exec_count == 0) {
            if (r->has_classes) return true;
            continue;
        }
        bool any_match = false;
        bool all_match = true;
        if (r->bundle_count > 0) {
            bool m = false;
            if (bundle_or_sid && bundle_or_sid[0] != '\0') {
                for (uint32_t j = 0; j < r->bundle_count && j < XNUSU_MAX_K_FILTER; j++) {
                    if (strcmp(r->bundles[j], bundle_or_sid) == 0) { m = true; break; }
                }
            }
            any_match = any_match || m;
            all_match = all_match && m;
        }
        if (r->exec_count > 0) {
            bool m = false;
            if (exec_name && exec_name[0] != '\0') {
                for (uint32_t j = 0; j < r->exec_count && j < XNUSU_MAX_K_FILTER; j++) {
                    if (strcmp(r->execs[j], exec_name) == 0) { m = true; break; }
                }
            }
            any_match = any_match || m;
            all_match = all_match && m;
        }
        /* Never degrade OR + Classes into a match-all wildcard when explicit targets exist. */
        if (r->require_all ? all_match : any_match) return true;
    }
    return false;
}
