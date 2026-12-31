/* SPDX-License-Identifier: MIT
 * Native arm64e action hook for modules/root-hide.
 * Commands: status | sync | toggle | reset | mode <all|denylist> |
 *           app-add <id> | app-del <id> | path-add <p> | path-del <p> |
 *           proc-add <name> | proc-del <name> | apps | diag
 */
#include "root_hide_sync.h"
#include "app_scan.h"
#include "kctl_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int print_status(const rh_paths_t *paths) {
    char *json = NULL;
    size_t jlen = 0;
    if (rh_ensure_config(paths, &json, &jlen) != XNUSU_ERR_OK) return 1;
    rh_mod_config_t mc;
    int rc = rh_parse_json(json, jlen, paths->mod_id, &mc);
    free(json);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "root-hide: config.json parse failed (%d)\n", rc);
        return 1;
    }
    printf("enabled=%s mode=%s flags=0x%x\n",
           mc.cfg.enabled ? "true" : "false",
           mc.cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY ? "denylist" : "all-third-party",
           mc.cfg.flags);
    printf("  paths=%s mounts=%s ssv=%s env=%s ls_guard=%s hosts=%s strict_proc=%s hide_procs=%s(%u)\n",
           (mc.cfg.flags & XNUSU_RH_F_HIDE_PATHS) ? "on" : "off",
           (mc.cfg.flags & XNUSU_RH_F_HIDE_MOUNTS) ? "on" : "off",
           (mc.cfg.flags & XNUSU_RH_F_SSV_SNAPSHOT) ? "on" : "off",
           (mc.cfg.flags & XNUSU_RH_F_CLEAN_ENVIRON) ? "on" : "off",
           (mc.cfg.flags & XNUSU_RH_F_LS_GUARD) ? "on" : "off",
           (mc.cfg.flags & XNUSU_RH_F_HIDE_HOSTS) ? "on" : "off",
           (mc.cfg.flags & XNUSU_RH_F_STRICT_PROC) ? "on" : "off",
           mc.hide_procs ? "on" : "off", mc.proc_count);
    printf("  ssv_from=%s\n", mc.cfg.ssv_snapshot_from);
    printf("  apps(%u):", mc.cfg.app_count);
    for (uint8_t i = 0; i < mc.cfg.app_count; i++) printf(" %s", mc.cfg.app_list[i]);
    printf("\n  custom_paths(%u):", mc.cfg.custom_path_count);
    for (uint8_t i = 0; i < mc.cfg.custom_path_count; i++) printf(" %s", mc.cfg.custom_paths[i]);
    printf("\n");

    xnusu_kctl_t kc;
    if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
        char diag[2048];
        size_t dlen = 0;
        memset(diag, 0, sizeof(diag));
        if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_DIAG, NULL, 0, NULL,
                            (uint8_t *)diag, sizeof(diag) - 1u, &dlen) == XNUSU_ERR_OK) {
            diag[dlen] = '\0';
            char *nl = strchr(diag, '\n');
            if (nl) *nl = '\0';
            const char *rh_p = strstr(diag, "rh=");
            if (rh_p) printf("  kernel %s\n", rh_p);
        }
        xnusu_kctl_close(&kc);
    }
    return 0;
}

static bool json_skip_str(const char *s, size_t len, size_t *pos) {
    if (*pos >= len || s[*pos] != '"') return false;
    size_t i = *pos + 1u;
    while (i < len) {
        if (s[i] == '\\' && i + 1u < len) { i += 2u; continue; }
        if (s[i] == '"') { *pos = i + 1u; return true; }
        i++;
    }
    return false;
}

static void json_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n')) (*pos)++;
}

static void emit_compact_third_party_apps(const char *raw, size_t len) {
    /* XNUSU_RPC_MOD_ACTION caps stdout at 4096 bytes; emit compact third-party
     * [{"bundle_id":"...","name":"..."}] JSON strictly within 3800 bytes. */
    char out[3900];
    size_t opos = 0;
    out[opos++] = '[';
    bool first = true;
    size_t i = 0;
    while (i < len) {
        while (i < len && raw[i] != '{') i++;
        if (i >= len) break;
        size_t obj_start = i++;
        int depth = 1;
        while (i < len && depth > 0) {
            if (raw[i] == '"') {
                if (!json_skip_str(raw, len, &i)) break;
                continue;
            }
            if (raw[i] == '{') depth++;
            else if (raw[i] == '}') depth--;
            i++;
        }
        size_t obj_end = i;
        if (depth != 0 || obj_end <= obj_start + 2u) break;

        const char *bid_tok = NULL, *name_tok = NULL;
        size_t bid_tlen = 0, name_tlen = 0;
        bool is_sys = false;
        size_t p = obj_start + 1u;
        while (p < obj_end - 1u) {
            json_skip_ws(raw, obj_end - 1u, &p);
            if (p < obj_end - 1u && raw[p] == ',') { p++; continue; }
            if (p >= obj_end - 1u || raw[p] != '"') break;
            size_t ks = p;
            if (!json_skip_str(raw, obj_end - 1u, &p)) break;
            size_t ke = p;
            json_skip_ws(raw, obj_end - 1u, &p);
            if (p >= obj_end - 1u || raw[p] != ':') break;
            p++;
            json_skip_ws(raw, obj_end - 1u, &p);
            size_t vs = p;
            if (p < obj_end - 1u && raw[p] == '"') {
                if (!json_skip_str(raw, obj_end - 1u, &p)) break;
            } else {
                while (p < obj_end - 1u && raw[p] != ',' && raw[p] != '}') p++;
            }
            size_t ve = p;
            while (ve > vs && (raw[ve - 1u] == ' ' || raw[ve - 1u] == '\t' || raw[ve - 1u] == '\r' || raw[ve - 1u] == '\n')) ve--;

            size_t klen = ke - ks;
            if (klen == 11u && memcmp(raw + ks, "\"bundle_id\"", 11u) == 0 && ve >= vs + 2u && raw[vs] == '"') {
                bid_tok = raw + vs;
                bid_tlen = ve - vs;
            } else if (klen == 6u && memcmp(raw + ks, "\"name\"", 6u) == 0 && ve >= vs + 2u && raw[vs] == '"') {
                name_tok = raw + vs;
                name_tlen = ve - vs;
            } else if (klen == 11u && memcmp(raw + ks, "\"is_system\"", 11u) == 0) {
                if ((ve - vs == 4u && memcmp(raw + vs, "true", 4u) == 0) ||
                    (ve - vs == 1u && raw[vs] == '1')) {
                    is_sys = true;
                }
            }
        }

        if (is_sys || !bid_tok || bid_tlen <= 2u) continue;
        if (bid_tlen >= 11u && memcmp(bid_tok, "\"com.apple.", 11u) == 0) continue;
        if (bid_tlen == 26u && memcmp(bid_tok, "\"org.unixnu.xnusu.manager\"", 26u) == 0) continue;
        if (!name_tok || name_tlen < 2u) { name_tok = "\"\""; name_tlen = 2u; }

        size_t need = (first ? 0u : 1u) + 13u + bid_tlen + 8u + name_tlen + 1u;
        if (opos + need + 2u >= sizeof(out)) break;
        if (!first) out[opos++] = ',';
        memcpy(out + opos, "{\"bundle_id\":", 13u); opos += 13u;
        memcpy(out + opos, bid_tok, bid_tlen); opos += bid_tlen;
        memcpy(out + opos, ",\"name\":", 8u); opos += 8u;
        memcpy(out + opos, name_tok, name_tlen); opos += name_tlen;
        out[opos++] = '}';
        first = false;
    }
    out[opos++] = ']';
    out[opos++] = '\n';
    fwrite(out, 1u, opos, stdout);
}

int main(int argc, char **argv) {
    rh_paths_t paths;
    rh_resolve_paths(&paths);
    const char *cmd = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : "sync";

    if (strcmp(cmd, "status") == 0) return print_status(&paths);
    if (strcmp(cmd, "apps") == 0) {
        uint8_t *jbuf = NULL;
        size_t jlen = 0;
        if (xnusu_scan_apps_json(&jbuf, &jlen) != XNUSU_ERR_OK || !jbuf) {
            puts("[]");
            return 0;
        }
        emit_compact_third_party_apps((const char *)jbuf, jlen);
        free(jbuf);
        return 0;
    }
    if (strcmp(cmd, "sync") == 0) {
        rh_mod_config_t mc;
        int rh_krc = -1, hp_krc = -1;
        uint32_t total_hp = 0;
        int rc = rh_sync_to_kernel(&paths, &mc, &rh_krc, &hp_krc, &total_hp);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "root-hide: sync failed (rc=%d)\n", rc);
            return 1;
        }
        printf("已同步 Root 隐藏配置: enabled=%s mode=%s flags=0x%x apps=%u paths=%u hprocs=%u rh_krc=%d hp_krc=%d\n",
               mc.cfg.enabled ? "true" : "false",
               mc.cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY ? "denylist" : "all-third-party",
               mc.cfg.flags, mc.cfg.app_count, mc.cfg.custom_path_count, total_hp, rh_krc, hp_krc);
        return 0;
    }
    if (strcmp(cmd, "reset") == 0) {
        const char *def = rh_default_json();
        (void)xnusu_fs_mkdir_p(paths.data_dir, 0700);
        if (xnusu_fs_write_atomic(paths.config_path, (const uint8_t *)def, strlen(def), 0600) != XNUSU_ERR_OK) {
            return 1;
        }
        rh_mod_config_t mc;
        int rh_krc = -1, hp_krc = -1;
        uint32_t total_hp = 0;
        if (rh_sync_to_kernel(&paths, &mc, &rh_krc, &hp_krc, &total_hp) != XNUSU_ERR_OK) return 1;
        printf("已恢复默认安全全开配置 (flags=0x%x, hprocs=%u)，rh_krc=%d hp_krc=%d\n",
               mc.cfg.flags, total_hp, rh_krc, hp_krc);
        return 0;
    }

    char *json = NULL;
    size_t jlen = 0;
    if (rh_ensure_config(&paths, &json, &jlen) != XNUSU_ERR_OK) return 1;
    rh_mod_config_t mc;
    int prc = rh_parse_json(json, jlen, paths.mod_id, &mc);
    free(json);
    if (prc != XNUSU_ERR_OK) {
        fprintf(stderr, "root-hide: invalid config.json (%d)\n", prc);
        return 1;
    }

    if (strcmp(cmd, "toggle") == 0) {
        mc.cfg.enabled = mc.cfg.enabled ? 0u : 1u;
    } else if (strcmp(cmd, "mode") == 0 && argc >= 3) {
        if (strcmp(argv[2], "denylist") == 0) mc.cfg.app_mode = XNUSU_RH_APPMODE_DENYLIST_ONLY;
        else if (strcmp(argv[2], "all") == 0 || strcmp(argv[2], "all-third-party") == 0) mc.cfg.app_mode = XNUSU_RH_APPMODE_ALL_THIRD_PARTY;
        else { fprintf(stderr, "root-hide: invalid mode %s\n", argv[2]); return 1; }
    } else if (strcmp(cmd, "app-add") == 0 && argc >= 3) {
        if (xnusu_roothide_add_app(&mc.cfg, argv[2]) != XNUSU_ERR_OK) {
            fprintf(stderr, "root-hide: app-add failed\n");
            return 1;
        }
    } else if (strcmp(cmd, "app-del") == 0 && argc >= 3) {
        (void)xnusu_roothide_del_app(&mc.cfg, argv[2]);
    } else if (strcmp(cmd, "path-add") == 0 && argc >= 3) {
        if (xnusu_roothide_add_path(&mc.cfg, argv[2]) != XNUSU_ERR_OK) {
            fprintf(stderr, "root-hide: path-add failed\n");
            return 1;
        }
    } else if (strcmp(cmd, "path-del") == 0 && argc >= 3) {
        (void)xnusu_roothide_del_path(&mc.cfg, argv[2]);
    } else if (strcmp(cmd, "proc-add") == 0 && argc >= 3) {
        if (mc.proc_count >= RH_MAX_PROC_NAMES) { fprintf(stderr, "root-hide: proc list full\n"); return 1; }
        bool dup = false;
        for (uint32_t i = 0; i < mc.proc_count; i++) if (strcmp(mc.proc_names[i], argv[2]) == 0) dup = true;
        if (!dup) {
            snprintf(mc.proc_names[mc.proc_count], XNUSU_PROC_COMM_MAX, "%s", argv[2]);
            mc.proc_count++;
        }
    } else if (strcmp(cmd, "proc-del") == 0 && argc >= 3) {
        for (uint32_t i = 0; i < mc.proc_count; i++) {
            if (strcmp(mc.proc_names[i], argv[2]) == 0) {
                for (uint32_t j = i; j + 1u < mc.proc_count; j++) {
                    memcpy(mc.proc_names[j], mc.proc_names[j + 1u], XNUSU_PROC_COMM_MAX);
                }
                mc.proc_count--;
                break;
            }
        }
    } else {
        fprintf(stderr, "Usage: action {status | sync | toggle | reset | mode <all|denylist> | app-add/del <id> | path-add/del <p> | proc-add/del <name> | apps}\n");
        return 1;
    }

    if (rh_save_config(&paths, &mc) != XNUSU_ERR_OK) {
        fprintf(stderr, "root-hide: failed to save config.json\n");
        return 1;
    }
    int rh_krc = -1, hp_krc = -1;
    uint32_t total_hp = 0;
    if (rh_sync_to_kernel(&paths, &mc, &rh_krc, &hp_krc, &total_hp) != XNUSU_ERR_OK) return 1;
    printf("ok enabled=%s mode=%s flags=0x%x apps=%u paths=%u hprocs=%u rh_krc=%d hp_krc=%d\n",
           mc.cfg.enabled ? "true" : "false",
           mc.cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY ? "denylist" : "all-third-party",
           mc.cfg.flags, mc.cfg.app_count, mc.cfg.custom_path_count, total_hp, rh_krc, hp_krc);
    return 0;
}
