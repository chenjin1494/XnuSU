/* SPDX-License-Identifier: MIT
 * Portable C11 stealth rule tables (ports, processes, sysctls) and port-hide JSON config parser.
 * Zero Darwin dependencies so host ASan/UBSan tests exercise the exact same validation & matching logic.
 */
#include "xnusu/core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool has_nul(const char *s, size_t cap) {
    return s != NULL && memchr(s, '\0', cap) != NULL;
}

static bool optional_mod_id_valid(const char *id) {
    return id != NULL && (id[0] == '\0' || xnusu_module_id_valid(id));
}

static bool scope_matches(
    uint8_t scope,
    uint32_t target_rule_id,
    bool caller_third_party,
    uint32_t caller_rule_id) {
    switch (scope) {
    case XNUSU_STEALTH_ALL_NON_EXEMPT:
        return true;
    case XNUSU_STEALTH_THIRD_PARTY:
        return caller_third_party;
    case XNUSU_STEALTH_MATCHED_RULE:
        return target_rule_id != 0 && caller_rule_id == target_rule_id;
    default:
        return false;
    }
}

bool xnusu_is_loopback_v4(const uint8_t ip[4]) {
    return ip != NULL && ip[0] == 127u;
}

bool xnusu_is_loopback_v6(const uint8_t ip[16]) {
    if (!ip) return false;
    static const uint8_t kLoop6[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    if (memcmp(ip, kLoop6, 16) == 0) return true;
    static const uint8_t kV4Map[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
    };
    if (memcmp(ip, kV4Map, 12) == 0 && ip[12] == 127u) return true;
    return false;
}

bool xnusu_is_third_party_app_path(const char *exec_path) {
    static const char kPrefix[] = "/private/var/containers/Bundle/Application/";
    return exec_path != NULL && strncmp(exec_path, kPrefix, sizeof(kPrefix) - 1u) == 0;
}

bool xnusu_sysctl_name_valid(const char *name) {
    if (!name || name[0] == '\0') return false;
    size_t len = strlen(name);
    if (len == 0 || len >= XNUSU_SYSCTL_NAME_MAX) return false;
    if (name[0] == '.' || name[len - 1] == '.') return false;
    bool prev_dot = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '.') {
            if (prev_dot) return false;
            prev_dot = true;
            continue;
        }
        prev_dot = false;
        if (!(isalnum(c) || c == '_' || c == '-')) return false;
    }
    return true;
}

/* --- Port rules --- */

void xnusu_port_init(xnusu_port_table_t *tbl) {
    memset(tbl, 0, sizeof(*tbl));
}

int xnusu_port_validate_rule(const xnusu_port_rule_t *rule) {
    if (!rule) return XNUSU_ERR_INVALID;
    if (rule->proto < XNUSU_PROTO_TCP || rule->proto > XNUSU_PROTO_BOTH) return XNUSU_ERR_INVALID;
    if (rule->addr_scope > XNUSU_ADDR_ANY) return XNUSU_ERR_INVALID;
    if (rule->scope > XNUSU_STEALTH_MATCHED_RULE) return XNUSU_ERR_INVALID;
    if (rule->scope == XNUSU_STEALTH_MATCHED_RULE && rule->target_rule_id == 0) return XNUSU_ERR_INVALID;
    if (rule->port_start == 0 || rule->port_end < rule->port_start) return XNUSU_ERR_INVALID;
    if (!has_nul(rule->module_id, sizeof(rule->module_id)) || !optional_mod_id_valid(rule->module_id)) {
        return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}

int xnusu_port_add_rule(xnusu_port_table_t *tbl, const xnusu_port_rule_t *rule) {
    if (!tbl) return XNUSU_ERR_INVALID;
    int rc = xnusu_port_validate_rule(rule);
    if (rc != XNUSU_ERR_OK) return rc;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        xnusu_port_rule_t *cur = &tbl->rules[i];
        if (cur->port_start == rule->port_start &&
            cur->port_end == rule->port_end &&
            cur->proto == rule->proto &&
            cur->addr_scope == rule->addr_scope &&
            cur->scope == rule->scope &&
            cur->target_rule_id == rule->target_rule_id &&
            strcmp(cur->module_id, rule->module_id) == 0) {
            *cur = *rule;
            tbl->generation++;
            return XNUSU_ERR_OK;
        }
    }
    if (tbl->rule_count >= XNUSU_MAX_PORT_RULES) return XNUSU_ERR_FULL;
    tbl->rules[tbl->rule_count++] = *rule;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_port_remove_index(xnusu_port_table_t *tbl, uint32_t idx) {
    if (!tbl || idx >= tbl->rule_count) return XNUSU_ERR_NOT_FOUND;
    if (idx + 1u < tbl->rule_count) {
        memmove(&tbl->rules[idx], &tbl->rules[idx + 1u],
                (size_t)(tbl->rule_count - idx - 1u) * sizeof(tbl->rules[0]));
    }
    tbl->rule_count--;
    memset(&tbl->rules[tbl->rule_count], 0, sizeof(tbl->rules[0]));
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_port_remove_module(xnusu_port_table_t *tbl, const char *module_id) {
    if (!tbl || !module_id || !xnusu_module_id_valid(module_id)) return XNUSU_ERR_INVALID;
    uint32_t w = 0;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        if (strcmp(tbl->rules[i].module_id, module_id) == 0) continue;
        if (w != i) tbl->rules[w] = tbl->rules[i];
        w++;
    }
    if (w == tbl->rule_count) return XNUSU_ERR_NOT_FOUND;
    for (uint32_t i = w; i < tbl->rule_count; i++) memset(&tbl->rules[i], 0, sizeof(tbl->rules[0]));
    tbl->rule_count = w;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

bool xnusu_port_table_matches(
    const xnusu_port_table_t *tbl,
    bool safe_mode,
    bool caller_exempt,
    bool caller_third_party,
    uint32_t caller_rule_id,
    uint8_t proto,
    uint16_t port_host,
    bool is_v6,
    const uint8_t addr_bytes[16]) {
    if (safe_mode || caller_exempt || !tbl || tbl->rule_count == 0 || port_host == 0) return false;
    bool is_lo = is_v6 ? xnusu_is_loopback_v6(addr_bytes) : xnusu_is_loopback_v4(addr_bytes);
    for (uint32_t i = 0; i < tbl->rule_count && i < XNUSU_MAX_PORT_RULES; i++) {
        const xnusu_port_rule_t *r = &tbl->rules[i];
        if (!r->enabled) continue;
        if ((r->proto & proto) == 0) continue;
        if (r->addr_scope == XNUSU_ADDR_LOOPBACK && !is_lo) continue;
        if (port_host < r->port_start || port_host > r->port_end) continue;
        if (!scope_matches(r->scope, r->target_rule_id, caller_third_party, caller_rule_id)) continue;
        return true;
    }
    return false;
}

/* --- Hide-process rules --- */

void xnusu_hide_proc_init(xnusu_hide_proc_table_t *tbl) {
    memset(tbl, 0, sizeof(*tbl));
}

int xnusu_hide_proc_validate_rule(const xnusu_hide_proc_rule_t *rule) {
    if (!rule) return XNUSU_ERR_INVALID;
    if (rule->match_pid > 1u) return XNUSU_ERR_INVALID;
    if (rule->scope > XNUSU_STEALTH_MATCHED_RULE) return XNUSU_ERR_INVALID;
    if (rule->scope == XNUSU_STEALTH_MATCHED_RULE && rule->target_rule_id == 0) return XNUSU_ERR_INVALID;
    if (!has_nul(rule->comm, sizeof(rule->comm)) ||
        !has_nul(rule->module_id, sizeof(rule->module_id)) ||
        !optional_mod_id_valid(rule->module_id)) {
        return XNUSU_ERR_INVALID;
    }
    if (rule->match_pid) {
        if (rule->pid == 0) return XNUSU_ERR_INVALID;
    } else {
        if (rule->comm[0] == '\0') return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}

int xnusu_hide_proc_add_rule(xnusu_hide_proc_table_t *tbl, const xnusu_hide_proc_rule_t *rule) {
    if (!tbl) return XNUSU_ERR_INVALID;
    int rc = xnusu_hide_proc_validate_rule(rule);
    if (rc != XNUSU_ERR_OK) return rc;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        xnusu_hide_proc_rule_t *cur = &tbl->rules[i];
        if (cur->match_pid == rule->match_pid &&
            cur->scope == rule->scope &&
            cur->target_rule_id == rule->target_rule_id &&
            strcmp(cur->module_id, rule->module_id) == 0 &&
            (rule->match_pid ? (cur->pid == rule->pid) : (strcmp(cur->comm, rule->comm) == 0))) {
            *cur = *rule;
            tbl->generation++;
            return XNUSU_ERR_OK;
        }
    }
    if (tbl->rule_count >= XNUSU_MAX_HIDE_PROCS) return XNUSU_ERR_FULL;
    tbl->rules[tbl->rule_count++] = *rule;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_hide_proc_remove_index(xnusu_hide_proc_table_t *tbl, uint32_t idx) {
    if (!tbl || idx >= tbl->rule_count) return XNUSU_ERR_NOT_FOUND;
    if (idx + 1u < tbl->rule_count) {
        memmove(&tbl->rules[idx], &tbl->rules[idx + 1u],
                (size_t)(tbl->rule_count - idx - 1u) * sizeof(tbl->rules[0]));
    }
    tbl->rule_count--;
    memset(&tbl->rules[tbl->rule_count], 0, sizeof(tbl->rules[0]));
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_hide_proc_remove_module(xnusu_hide_proc_table_t *tbl, const char *module_id) {
    if (!tbl || !module_id || !xnusu_module_id_valid(module_id)) return XNUSU_ERR_INVALID;
    uint32_t w = 0;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        if (strcmp(tbl->rules[i].module_id, module_id) == 0) continue;
        if (w != i) tbl->rules[w] = tbl->rules[i];
        w++;
    }
    if (w == tbl->rule_count) return XNUSU_ERR_NOT_FOUND;
    for (uint32_t i = w; i < tbl->rule_count; i++) memset(&tbl->rules[i], 0, sizeof(tbl->rules[0]));
    tbl->rule_count = w;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

bool xnusu_hide_proc_table_matches(
    const xnusu_hide_proc_table_t *tbl,
    bool safe_mode,
    bool caller_exempt,
    bool caller_third_party,
    uint32_t caller_rule_id,
    uint32_t target_pid,
    const char *target_comm) {
    if (safe_mode || caller_exempt || !tbl || tbl->rule_count == 0) return false;
    for (uint32_t i = 0; i < tbl->rule_count && i < XNUSU_MAX_HIDE_PROCS; i++) {
        const xnusu_hide_proc_rule_t *r = &tbl->rules[i];
        if (!r->enabled) continue;
        if (!scope_matches(r->scope, r->target_rule_id, caller_third_party, caller_rule_id)) continue;
        if (r->match_pid) {
            if (target_pid == r->pid) return true;
        } else if (target_comm && strcmp(target_comm, r->comm) == 0) {
            return true;
        }
    }
    return false;
}

/* --- Hide-sysctl rules --- */

void xnusu_hide_sysctl_init(xnusu_hide_sysctl_table_t *tbl) {
    memset(tbl, 0, sizeof(*tbl));
}

int xnusu_hide_sysctl_validate_rule(const xnusu_hide_sysctl_rule_t *rule) {
    if (!rule) return XNUSU_ERR_INVALID;
    if (rule->is_prefix > 1u) return XNUSU_ERR_INVALID;
    if (rule->scope > XNUSU_STEALTH_MATCHED_RULE) return XNUSU_ERR_INVALID;
    if (rule->scope == XNUSU_STEALTH_MATCHED_RULE && rule->target_rule_id == 0) return XNUSU_ERR_INVALID;
    if (!has_nul(rule->name, sizeof(rule->name)) || !xnusu_sysctl_name_valid(rule->name)) {
        return XNUSU_ERR_INVALID;
    }
    if (!has_nul(rule->module_id, sizeof(rule->module_id)) || !optional_mod_id_valid(rule->module_id)) {
        return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}

int xnusu_hide_sysctl_add_rule(xnusu_hide_sysctl_table_t *tbl, const xnusu_hide_sysctl_rule_t *rule) {
    if (!tbl) return XNUSU_ERR_INVALID;
    int rc = xnusu_hide_sysctl_validate_rule(rule);
    if (rc != XNUSU_ERR_OK) return rc;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        xnusu_hide_sysctl_rule_t *cur = &tbl->rules[i];
        if (cur->is_prefix == rule->is_prefix &&
            cur->scope == rule->scope &&
            cur->target_rule_id == rule->target_rule_id &&
            strcmp(cur->module_id, rule->module_id) == 0 &&
            strcmp(cur->name, rule->name) == 0) {
            *cur = *rule;
            tbl->generation++;
            return XNUSU_ERR_OK;
        }
    }
    if (tbl->rule_count >= XNUSU_MAX_HIDE_SYSCTLS) return XNUSU_ERR_FULL;
    tbl->rules[tbl->rule_count++] = *rule;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_hide_sysctl_remove_index(xnusu_hide_sysctl_table_t *tbl, uint32_t idx) {
    if (!tbl || idx >= tbl->rule_count) return XNUSU_ERR_NOT_FOUND;
    if (idx + 1u < tbl->rule_count) {
        memmove(&tbl->rules[idx], &tbl->rules[idx + 1u],
                (size_t)(tbl->rule_count - idx - 1u) * sizeof(tbl->rules[0]));
    }
    tbl->rule_count--;
    memset(&tbl->rules[tbl->rule_count], 0, sizeof(tbl->rules[0]));
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_hide_sysctl_remove_module(xnusu_hide_sysctl_table_t *tbl, const char *module_id) {
    if (!tbl || !module_id || !xnusu_module_id_valid(module_id)) return XNUSU_ERR_INVALID;
    uint32_t w = 0;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        if (strcmp(tbl->rules[i].module_id, module_id) == 0) continue;
        if (w != i) tbl->rules[w] = tbl->rules[i];
        w++;
    }
    if (w == tbl->rule_count) return XNUSU_ERR_NOT_FOUND;
    for (uint32_t i = w; i < tbl->rule_count; i++) memset(&tbl->rules[i], 0, sizeof(tbl->rules[0]));
    tbl->rule_count = w;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

bool xnusu_hide_sysctl_table_matches(
    const xnusu_hide_sysctl_table_t *tbl,
    bool safe_mode,
    bool caller_exempt,
    bool caller_third_party,
    uint32_t caller_rule_id,
    const char *sysctl_name) {
    if (safe_mode || caller_exempt || !tbl || tbl->rule_count == 0 || !sysctl_name || sysctl_name[0] == '\0') {
        return false;
    }
    for (uint32_t i = 0; i < tbl->rule_count && i < XNUSU_MAX_HIDE_SYSCTLS; i++) {
        const xnusu_hide_sysctl_rule_t *r = &tbl->rules[i];
        if (!r->enabled) continue;
        if (!scope_matches(r->scope, r->target_rule_id, caller_third_party, caller_rule_id)) continue;
        size_t rlen = strlen(r->name);
        if (r->is_prefix) {
            if (strncmp(sysctl_name, r->name, rlen) == 0 &&
                (sysctl_name[rlen] == '\0' || sysctl_name[rlen] == '.')) {
                return true;
            }
        } else if (strcmp(sysctl_name, r->name) == 0) {
            return true;
        }
    }
    return false;
}

/* --- Minimal portable JSON parser for moddata/port-hide/config.json --- */

static const char *skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static bool parse_json_string(const char **pp, const char *end, char *out, size_t cap) {
    const char *p = skip_ws(*pp, end);
    if (p >= end || *p != '"') return false;
    p++;
    size_t j = 0;
    while (p < end && *p != '"') {
        if (*p == '\\') {
            p++;
            if (p >= end) return false;
        }
        if (j + 1u >= cap) return false;
        out[j++] = *p++;
    }
    if (p >= end || *p != '"') return false;
    out[j] = '\0';
    *pp = p + 1;
    return true;
}

static bool parse_port_span(const char *s, uint16_t *out_start, uint16_t *out_end) {
    if (!s || s[0] == '\0') return false;
    char *ep = NULL;
    unsigned long a = strtoul(s, &ep, 10);
    if (ep == s || a == 0 || a > 65535ul) return false;
    if (*ep == '\0') {
        *out_start = (uint16_t)a;
        *out_end = (uint16_t)a;
        return true;
    }
    if (*ep == '-') {
        const char *q = ep + 1;
        unsigned long b = strtoul(q, &ep, 10);
        if (ep == q || *ep != '\0' || b < a || b > 65535ul) return false;
        *out_start = (uint16_t)a;
        *out_end = (uint16_t)b;
        return true;
    }
    return false;
}

static bool skip_json_value(const char **pp, const char *end) {
    const char *p = skip_ws(*pp, end);
    if (p >= end) return false;
    if (*p == '"') {
        char tmp[256];
        return parse_json_string(pp, end, tmp, sizeof(tmp));
    }
    if (*p == '{' || *p == '[') {
        int depth = 0;
        bool in_str = false;
        while (p < end) {
            if (in_str) {
                if (*p == '\\') p++;
                else if (*p == '"') in_str = false;
            } else {
                if (*p == '"') in_str = true;
                else if (*p == '{' || *p == '[') depth++;
                else if (*p == '}' || *p == ']') {
                    depth--;
                    if (depth == 0) { *pp = p + 1; return true; }
                }
            }
            p++;
        }
        return false;
    }
    while (p < end && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) p++;
    *pp = p;
    return true;
}

int xnusu_port_cfg_parse_json(
    const char *json,
    size_t len,
    const char *module_id,
    bool *out_enabled,
    xnusu_port_table_t *out_tbl) {
    if (!json || !out_tbl || !optional_mod_id_valid(module_id)) return XNUSU_ERR_INVALID;
    xnusu_port_init(out_tbl);
    bool enabled = true;
    uint8_t proto = XNUSU_PROTO_BOTH;
    uint8_t addr_scope = XNUSU_ADDR_LOOPBACK;
    uint8_t scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
    uint32_t target_rule_id = 0;

    uint16_t starts[XNUSU_MAX_PORT_RULES];
    uint16_t ends[XNUSU_MAX_PORT_RULES];
    uint32_t nports = 0;

    const char *p = skip_ws(json, json + len);
    const char *end = json + len;
    if (p >= end || *p != '{') return XNUSU_ERR_INVALID;
    p++;

    for (;;) {
        p = skip_ws(p, end);
        if (p >= end) return XNUSU_ERR_INVALID;
        if (*p == '}') { p++; break; }

        char key[64];
        if (!parse_json_string(&p, end, key, sizeof(key))) return XNUSU_ERR_INVALID;
        p = skip_ws(p, end);
        if (p >= end || *p != ':') return XNUSU_ERR_INVALID;
        p = skip_ws(p + 1, end);

        if (strcmp(key, "enabled") == 0) {
            if (p + 4 <= end && memcmp(p, "true", 4) == 0) { enabled = true; p += 4; }
            else if (p + 5 <= end && memcmp(p, "false", 5) == 0) { enabled = false; p += 5; }
            else return XNUSU_ERR_INVALID;
        } else if (strcmp(key, "proto") == 0) {
            char val[16];
            if (!parse_json_string(&p, end, val, sizeof(val))) return XNUSU_ERR_INVALID;
            if (strcmp(val, "tcp") == 0) proto = XNUSU_PROTO_TCP;
            else if (strcmp(val, "udp") == 0) proto = XNUSU_PROTO_UDP;
            else if (strcmp(val, "both") == 0) proto = XNUSU_PROTO_BOTH;
            else return XNUSU_ERR_INVALID;
        } else if (strcmp(key, "addr_scope") == 0) {
            char val[16];
            if (!parse_json_string(&p, end, val, sizeof(val))) return XNUSU_ERR_INVALID;
            if (strcmp(val, "loopback") == 0) addr_scope = XNUSU_ADDR_LOOPBACK;
            else if (strcmp(val, "any") == 0) addr_scope = XNUSU_ADDR_ANY;
            else return XNUSU_ERR_INVALID;
        } else if (strcmp(key, "scope") == 0) {
            char val[24];
            if (!parse_json_string(&p, end, val, sizeof(val))) return XNUSU_ERR_INVALID;
            if (strcmp(val, "all") == 0) scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
            else if (strcmp(val, "third-party") == 0) scope = XNUSU_STEALTH_THIRD_PARTY;
            else if (strcmp(val, "rule") == 0) scope = XNUSU_STEALTH_MATCHED_RULE;
            else return XNUSU_ERR_INVALID;
        } else if (strcmp(key, "target_rule_id") == 0) {
            char *ep = NULL;
            unsigned long v = strtoul(p, &ep, 10);
            if (ep == p || v > UINT32_MAX) return XNUSU_ERR_INVALID;
            target_rule_id = (uint32_t)v;
            p = ep;
        } else if (strcmp(key, "ports") == 0) {
            if (p >= end || *p != '[') return XNUSU_ERR_INVALID;
            p++;
            for (;;) {
                p = skip_ws(p, end);
                if (p >= end) return XNUSU_ERR_INVALID;
                if (*p == ']') { p++; break; }
                if (nports >= XNUSU_MAX_PORT_RULES) return XNUSU_ERR_FULL;
                uint16_t a = 0, b = 0;
                if (*p == '"') {
                    char span[32];
                    if (!parse_json_string(&p, end, span, sizeof(span))) return XNUSU_ERR_INVALID;
                    if (!parse_port_span(span, &a, &b)) return XNUSU_ERR_INVALID;
                } else if (isdigit((unsigned char)*p)) {
                    char num[16];
                    size_t ni = 0;
                    while (p < end && isdigit((unsigned char)*p)) {
                        if (ni + 1u >= sizeof(num)) return XNUSU_ERR_INVALID;
                        num[ni++] = *p++;
                    }
                    num[ni] = '\0';
                    if (!parse_port_span(num, &a, &b)) return XNUSU_ERR_INVALID;
                } else {
                    return XNUSU_ERR_INVALID;
                }
                starts[nports] = a;
                ends[nports] = b;
                nports++;
                p = skip_ws(p, end);
                if (p < end && *p == ',') { p++; continue; }
                if (p < end && *p == ']') { p++; break; }
                return XNUSU_ERR_INVALID;
            }
        } else {
            if (!skip_json_value(&p, end)) return XNUSU_ERR_INVALID;
        }

        p = skip_ws(p, end);
        if (p < end && *p == ',') { p++; continue; }
        if (p < end && *p == '}') { p++; break; }
        return XNUSU_ERR_INVALID;
    }

    if (out_enabled) *out_enabled = enabled;
    if (scope == XNUSU_STEALTH_MATCHED_RULE && target_rule_id == 0) return XNUSU_ERR_INVALID;
    if (!enabled) return XNUSU_ERR_OK;
    for (uint32_t i = 0; i < nports; i++) {
        xnusu_port_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.proto = proto;
        r.addr_scope = addr_scope;
        r.scope = scope;
        r.port_start = starts[i];
        r.port_end = ends[i];
        r.target_rule_id = target_rule_id;
        if (module_id && module_id[0] != '\0') {
            snprintf(r.module_id, sizeof(r.module_id), "%s", module_id);
        }
        int rc = xnusu_port_add_rule(out_tbl, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    return XNUSU_ERR_OK;
}
