/* SPDX-License-Identifier: MIT
 * Shared config load/save and kernel ports.bin sync helpers for modules/port-hide.
 */
#include "port_hide_sync.h"

#include "../../daemon/kctl_client.h"
#include "xnusu/paths.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *ph_default_json(void) {
    return
        "{\n"
        "  \"enabled\": true,\n"
        "  \"proto\": \"both\",\n"
        "  \"addr_scope\": \"loopback\",\n"
        "  \"scope\": \"all\",\n"
        "  \"ports\": [22, 44, 2222, 27042, 27043, 6666, 1234, 4444, 2345, 8100, 8200, 9100, 5900, 5901]\n"
        "}\n";
}

void ph_resolve_paths(ph_paths_t *out) {
    const char *env_root = getenv("XNUSU_ROOT_OVERRIDE");
    const char *env_data = getenv("XNUSU_MOD_DATA_DIR");
    const char *env_mod  = getenv("XNUSU_MOD_DIR");
    const char *env_id   = getenv("XNUSU_MOD_ID");

    snprintf(out->root, sizeof(out->root), "%s", (env_root && env_root[0]) ? env_root : XNUSU_ROOT);
    snprintf(out->mod_id, sizeof(out->mod_id), "%s", (env_id && env_id[0]) ? env_id : "port-hide");
    if (env_data && env_data[0]) {
        snprintf(out->data_dir, sizeof(out->data_dir), "%s", env_data);
    } else {
        snprintf(out->data_dir, sizeof(out->data_dir), "%s/moddata/%s", out->root, out->mod_id);
    }
    snprintf(out->config_path, sizeof(out->config_path), "%s/config.json", out->data_dir);
    if (env_mod && env_mod[0]) {
        snprintf(out->default_path, sizeof(out->default_path), "%s/default-config.json", env_mod);
    } else {
        snprintf(out->default_path, sizeof(out->default_path), "%s/modules/%s/default-config.json", out->root, out->mod_id);
    }
    snprintf(out->ports_bin, sizeof(out->ports_bin), "%s/ports.bin", out->root);
}

int ph_ensure_config(const ph_paths_t *p, char **out_json, size_t *out_len) {
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_fs_read_file(p->config_path, 65536u, &buf, &len);
    if (rc == XNUSU_ERR_OK && buf && len > 0) {
        *out_json = (char *)buf;
        *out_len = len;
        return XNUSU_ERR_OK;
    }
    free(buf);
    buf = NULL;
    len = 0;
    (void)xnusu_fs_mkdir_p(p->data_dir, 0700);
    if (xnusu_fs_read_file(p->default_path, 65536u, &buf, &len) != XNUSU_ERR_OK || !buf || len == 0) {
        free(buf);
        const char *def = ph_default_json();
        len = strlen(def);
        buf = (uint8_t *)malloc(len + 1u);
        if (!buf) return XNUSU_ERR_IO;
        memcpy(buf, def, len + 1u);
    }
    (void)xnusu_fs_write_atomic(p->config_path, buf, len, 0600);
    *out_json = (char *)buf;
    *out_len = len;
    return XNUSU_ERR_OK;
}

int ph_parse_span(const char *s, uint16_t *out_start, uint16_t *out_end) {
    if (!s || s[0] == '\0') return XNUSU_ERR_INVALID;
    char *ep = NULL;
    unsigned long a = strtoul(s, &ep, 10);
    if (ep == s || a == 0 || a > 65535ul) return XNUSU_ERR_INVALID;
    if (*ep == '\0') {
        *out_start = (uint16_t)a;
        *out_end = (uint16_t)a;
        return XNUSU_ERR_OK;
    }
    if (*ep == '-') {
        const char *q = ep + 1;
        unsigned long b = strtoul(q, &ep, 10);
        if (ep == q || *ep != '\0' || b < a || b > 65535ul) return XNUSU_ERR_INVALID;
        *out_start = (uint16_t)a;
        *out_end = (uint16_t)b;
        return XNUSU_ERR_OK;
    }
    return XNUSU_ERR_INVALID;
}

int ph_save_config_from_table(const ph_paths_t *p, bool enabled, const xnusu_port_table_t *mod_tbl) {
    uint8_t proto = XNUSU_PROTO_BOTH;
    uint8_t addr_scope = XNUSU_ADDR_LOOPBACK;
    uint8_t scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
    uint32_t target_rule_id = 0;
    if (mod_tbl && mod_tbl->rule_count > 0) {
        proto = mod_tbl->rules[0].proto;
        addr_scope = mod_tbl->rules[0].addr_scope;
        scope = mod_tbl->rules[0].scope;
        target_rule_id = mod_tbl->rules[0].target_rule_id;
    }
    const char *proto_s = (proto == XNUSU_PROTO_TCP) ? "tcp" : ((proto == XNUSU_PROTO_UDP) ? "udp" : "both");
    const char *addr_s = (addr_scope == XNUSU_ADDR_ANY) ? "any" : "loopback";
    const char *scope_s = (scope == XNUSU_STEALTH_THIRD_PARTY) ? "third-party" :
                          ((scope == XNUSU_STEALTH_MATCHED_RULE) ? "rule" : "all");

    char json[8192];
    int n = snprintf(json, sizeof(json),
        "{\n"
        "  \"enabled\": %s,\n"
        "  \"proto\": \"%s\",\n"
        "  \"addr_scope\": \"%s\",\n"
        "  \"scope\": \"%s\",\n"
        "  \"target_rule_id\": %u,\n"
        "  \"ports\": [",
        enabled ? "true" : "false", proto_s, addr_s, scope_s, target_rule_id);
    if (n <= 0 || (size_t)n >= sizeof(json)) return XNUSU_ERR_FULL;
    size_t off = (size_t)n;
    if (mod_tbl) {
        for (uint32_t i = 0; i < mod_tbl->rule_count; i++) {
            const xnusu_port_rule_t *r = &mod_tbl->rules[i];
            int w;
            if (r->port_start == r->port_end) {
                w = snprintf(json + off, sizeof(json) - off, "%s%u", i ? ", " : "", r->port_start);
            } else {
                w = snprintf(json + off, sizeof(json) - off, "%s\"%u-%u\"", i ? ", " : "", r->port_start, r->port_end);
            }
            if (w <= 0 || off + (size_t)w >= sizeof(json) - 16u) return XNUSU_ERR_FULL;
            off += (size_t)w;
        }
    }
    int tail = snprintf(json + off, sizeof(json) - off, "]\n}\n");
    if (tail <= 0 || off + (size_t)tail >= sizeof(json)) return XNUSU_ERR_FULL;
    off += (size_t)tail;
    (void)xnusu_fs_mkdir_p(p->data_dir, 0700);
    return xnusu_fs_write_atomic(p->config_path, (const uint8_t *)json, off, 0600);
}

int ph_sync_to_kernel(const ph_paths_t *p, bool *out_enabled, uint32_t *out_mod_rules, uint32_t *out_total_rules, int *out_kctl_rc) {
    if (out_kctl_rc) *out_kctl_rc = XNUSU_ERR_IO;
    char *cfg_json = NULL;
    size_t cfg_len = 0;
    int rc = ph_ensure_config(p, &cfg_json, &cfg_len);
    if (rc != XNUSU_ERR_OK) return rc;

    bool enabled = true;
    xnusu_port_table_t mod_tbl;
    rc = xnusu_port_cfg_parse_json(cfg_json, cfg_len, p->mod_id, &enabled, &mod_tbl);
    free(cfg_json);
    if (rc != XNUSU_ERR_OK) return rc;

    /* Preserve rules owned by other modules or CLI. */
    xnusu_port_table_t merged;
    xnusu_port_init(&merged);
    uint8_t *old_buf = NULL;
    size_t old_len = 0;
    if (xnusu_fs_read_file(p->ports_bin, XNUSU_MAX_PAYLOAD, &old_buf, &old_len) == XNUSU_ERR_OK) {
        if (xnusu_decode_ports(old_buf, old_len, &merged) == XNUSU_ERR_OK) {
            (void)xnusu_port_remove_module(&merged, p->mod_id);
        } else {
            xnusu_port_init(&merged);
        }
        free(old_buf);
    }
    if (enabled) {
        for (uint32_t i = 0; i < mod_tbl.rule_count; i++) {
            int arc = xnusu_port_add_rule(&merged, &mod_tbl.rules[i]);
            if (arc != XNUSU_ERR_OK) return arc;
        }
    }

    uint8_t *enc = NULL;
    size_t enc_len = 0;
    rc = xnusu_encode_ports(&merged, &enc, &enc_len);
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_fs_write_atomic(p->ports_bin, enc, enc_len, 0600);
    if (rc == XNUSU_ERR_OK && enc_len <= XNUSU_MAX_PAYLOAD) {
        xnusu_kctl_t kc;
        int orc = xnusu_kctl_open(&kc);
        if (orc == XNUSU_ERR_OK) {
            int krc = xnusu_kctl_call(&kc, XNUSU_CMD_SET_PORTS, enc, enc_len, NULL, NULL, 0, NULL);
            if (out_kctl_rc) *out_kctl_rc = krc;
            xnusu_kctl_close(&kc);
        } else if (out_kctl_rc) {
            *out_kctl_rc = orc;
        }
    }
    free(enc);
    if (out_enabled) *out_enabled = enabled;
    if (out_mod_rules) *out_mod_rules = enabled ? mod_tbl.rule_count : 0u;
    if (out_total_rules) *out_total_rules = merged.rule_count;
    return rc;
}
