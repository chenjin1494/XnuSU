/* SPDX-License-Identifier: MIT
 * Shared config load/save and kernel hwspoof.bin sync helpers for modules/hw-spoof.
 */
#include "hw_spoof_sync.h"

#include "../../daemon/kctl_client.h"
#include "xnusu/paths.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *hw_default_json(void) {
    return
        "{\n"
        "  \"enabled\": true,\n"
        "  \"preset\": \"ipad17_3_m5\",\n"
        "  \"scope\": \"third-party\",\n"
        "  \"target_rule_id\": 0,\n"
        "  \"spoof_identity\": true,\n"
        "  \"spoof_cpu_mem\": true,\n"
        "  \"spoof_cache\": true,\n"
        "  \"spoof_isa\": true,\n"
        "  \"spoof_darwin\": true,\n"
        "  \"spoof_iokit\": true,\n"
        "  \"spoof_storage\": false,\n"
        "  \"spoof_gpu_name\": true,\n"
        "  \"spoof_gpu_family\": false,\n"
        "  \"spoof_clock\": false,\n"
        "  \"gpu_family_apps\": []\n"
        "}\n";
}

void hw_resolve_paths(hw_paths_t *out) {
    const char *env_root = getenv("XNUSU_ROOT_OVERRIDE");
    const char *env_data = getenv("XNUSU_MOD_DATA_DIR");
    const char *env_mod  = getenv("XNUSU_MOD_DIR");
    const char *env_id   = getenv("XNUSU_MOD_ID");

    snprintf(out->root, sizeof(out->root), "%s", (env_root && env_root[0]) ? env_root : XNUSU_ROOT);
    snprintf(out->mod_id, sizeof(out->mod_id), "%s", (env_id && env_id[0]) ? env_id : "hw-spoof");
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
    snprintf(out->hwspoof_bin, sizeof(out->hwspoof_bin), "%s/hwspoof.bin", out->root);
}

int hw_ensure_config(const hw_paths_t *p, char **out_json, size_t *out_len) {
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
        const char *def = hw_default_json();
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

int hw_save_config(const hw_paths_t *p, const xnusu_hw_spoof_cfg_t *cfg) {
    char json[8192];
    int rc = xnusu_hw_spoof_format_json(cfg, json, sizeof(json));
    if (rc != XNUSU_ERR_OK) return rc;
    (void)xnusu_fs_mkdir_p(p->data_dir, 0700);
    return xnusu_fs_write_atomic(p->config_path, (const uint8_t *)json, strlen(json), 0600);
}

int hw_sync_to_kernel(const hw_paths_t *p, xnusu_hw_spoof_cfg_t *out_cfg, int *out_kctl_rc) {
    if (out_kctl_rc) *out_kctl_rc = XNUSU_ERR_IO;
    char *json = NULL;
    size_t jlen = 0;
    int rc = hw_ensure_config(p, &json, &jlen);
    if (rc != XNUSU_ERR_OK) return rc;

    xnusu_hw_spoof_cfg_t cfg;
    rc = xnusu_hw_spoof_parse_json(json, jlen, p->mod_id, &cfg);
    free(json);
    if (rc != XNUSU_ERR_OK) return rc;

    uint8_t *enc = NULL;
    size_t elen = 0;
    rc = xnusu_encode_hw_spoof(&cfg, &enc, &elen);
    if (rc != XNUSU_ERR_OK) return rc;

    rc = xnusu_fs_write_atomic(p->hwspoof_bin, enc, elen, 0600);
    if (rc == XNUSU_ERR_OK) {
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) == XNUSU_ERR_OK) {
            int krc = xnusu_kctl_call(&kc, XNUSU_CMD_SET_HWSPOOF, enc, elen, NULL, NULL, 0, NULL);
            if (out_kctl_rc) *out_kctl_rc = krc;
            xnusu_kctl_close(&kc);
        }
    }
    free(enc);
    if (out_cfg) *out_cfg = cfg;
    return rc;
}
