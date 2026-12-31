/* SPDX-License-Identifier: MIT
 * Native arm64e action hook for modules/port-hide.
 * Commands: status | sync | toggle | reset | add <port|start-end> | del <port|start-end>
 */
#include "port_hide_sync.h"

#include "../../daemon/kctl_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int print_status(const ph_paths_t *paths) {
    char *json = NULL;
    size_t jlen = 0;
    int rc = ph_ensure_config(paths, &json, &jlen);
    if (rc != XNUSU_ERR_OK) return 1;
    bool enabled = true;
    xnusu_port_table_t tbl;
    rc = xnusu_port_cfg_parse_json(json, jlen, paths->mod_id, &enabled, &tbl);
    free(json);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "port-hide: config.json parse failed (%d)\n", rc);
        return 1;
    }
    printf("enabled=%s rules=%u\n", enabled ? "true" : "false", tbl.rule_count);
    for (uint32_t i = 0; i < tbl.rule_count; i++) {
        const xnusu_port_rule_t *r = &tbl.rules[i];
        if (r->port_start == r->port_end) printf("  - %u\n", r->port_start);
        else printf("  - %u-%u\n", r->port_start, r->port_end);
    }
    return 0;
}

int main(int argc, char **argv) {
    ph_paths_t paths;
    ph_resolve_paths(&paths);
    const char *cmd = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : "sync";

    if (strcmp(cmd, "status") == 0) {
        return print_status(&paths);
    }
    if (strcmp(cmd, "sync") == 0) {
        bool enabled = false;
        uint32_t mod_rules = 0, total_rules = 0;
        int krc = -1;
        int rc = ph_sync_to_kernel(&paths, &enabled, &mod_rules, &total_rules, &krc);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "port-hide: sync failed (rc=%d)\n", rc);
            return 1;
        }
        printf("已同步端口规则: enabled=%s mod_rules=%u total_rules=%u kctl_rc=%d\n",
               enabled ? "true" : "false", mod_rules, total_rules, krc);
        return 0;
    }
    if (strcmp(cmd, "reset") == 0) {
        const char *def = ph_default_json();
        (void)xnusu_fs_mkdir_p(paths.data_dir, 0700);
        int rc = xnusu_fs_write_atomic(paths.config_path, (const uint8_t *)def, strlen(def), 0600);
        if (rc != XNUSU_ERR_OK) return 1;
        bool enabled = false;
        uint32_t mod_rules = 0, total_rules = 0;
        int krc = -1;
        rc = ph_sync_to_kernel(&paths, &enabled, &mod_rules, &total_rules, &krc);
        if (rc != XNUSU_ERR_OK) return 1;
        printf("已恢复默认预设（排除 8099/19836），规则数=%u kctl_rc=%d\n", mod_rules, krc);
        return 0;
    }

    char *json = NULL;
    size_t jlen = 0;
    if (ph_ensure_config(&paths, &json, &jlen) != XNUSU_ERR_OK) return 1;
    bool enabled = true;
    xnusu_port_table_t tbl;
    /* Parse with enabled forced true so ports array survives toggle off->on. */
    int prc = xnusu_port_cfg_parse_json(json, jlen, paths.mod_id, &enabled, &tbl);
    if (prc != XNUSU_ERR_OK) {
        free(json);
        fprintf(stderr, "port-hide: invalid config.json (%d)\n", prc);
        return 1;
    }
    if (!enabled) {
        char *patched = (char *)malloc(jlen + 8u);
        if (patched) {
            memcpy(patched, json, jlen);
            patched[jlen] = '\0';
            char *f = strstr(patched, "false");
            if (f) {
                size_t prefix = (size_t)(f - patched);
                char rebuilt[8192];
                snprintf(rebuilt, sizeof(rebuilt), "%.*strue%s", (int)prefix, patched, f + 5);
                bool dummy = true;
                (void)xnusu_port_cfg_parse_json(rebuilt, strlen(rebuilt), paths.mod_id, &dummy, &tbl);
            }
            free(patched);
        }
    }
    free(json);

    if (strcmp(cmd, "toggle") == 0) {
        enabled = !enabled;
    } else if (strcmp(cmd, "add") == 0 && argc >= 3) {
        uint16_t a = 0, b = 0;
        if (ph_parse_span(argv[2], &a, &b) != XNUSU_ERR_OK) {
            fprintf(stderr, "port-hide: invalid port span %s\n", argv[2]);
            return 1;
        }
        xnusu_port_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled = 1;
        r.proto = (tbl.rule_count > 0) ? tbl.rules[0].proto : XNUSU_PROTO_BOTH;
        r.addr_scope = (tbl.rule_count > 0) ? tbl.rules[0].addr_scope : XNUSU_ADDR_LOOPBACK;
        r.scope = (tbl.rule_count > 0) ? tbl.rules[0].scope : XNUSU_STEALTH_ALL_NON_EXEMPT;
        r.target_rule_id = (tbl.rule_count > 0) ? tbl.rules[0].target_rule_id : 0;
        r.port_start = a;
        r.port_end = b;
        snprintf(r.module_id, sizeof(r.module_id), "%s", paths.mod_id);
        int arc = xnusu_port_add_rule(&tbl, &r);
        if (arc != XNUSU_ERR_OK) {
            fprintf(stderr, "port-hide: add failed (%d)\n", arc);
            return 1;
        }
    } else if (strcmp(cmd, "del") == 0 && argc >= 3) {
        uint16_t a = 0, b = 0;
        if (ph_parse_span(argv[2], &a, &b) != XNUSU_ERR_OK) {
            fprintf(stderr, "port-hide: invalid port span %s\n", argv[2]);
            return 1;
        }
        bool found = false;
        for (uint32_t i = 0; i < tbl.rule_count; i++) {
            if (tbl.rules[i].port_start == a && tbl.rules[i].port_end == b) {
                (void)xnusu_port_remove_index(&tbl, i);
                found = true;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "port-hide: port %s not found\n", argv[2]);
            return 1;
        }
    } else {
        fprintf(stderr, "Usage: action {status | sync | toggle | reset | add <port|start-end> | del <port|start-end>}\n");
        return 1;
    }

    if (ph_save_config_from_table(&paths, enabled, &tbl) != XNUSU_ERR_OK) {
        fprintf(stderr, "port-hide: failed to save config.json\n");
        return 1;
    }
    uint32_t mod_rules = 0, total_rules = 0;
    int krc = -1;
    if (ph_sync_to_kernel(&paths, &enabled, &mod_rules, &total_rules, &krc) != XNUSU_ERR_OK) {
        fprintf(stderr, "port-hide: failed to sync ports.bin\n");
        return 1;
    }
    printf("ok enabled=%s mod_rules=%u total_rules=%u kctl_rc=%d\n",
           enabled ? "true" : "false", mod_rules, total_rules, krc);
    return 0;
}
