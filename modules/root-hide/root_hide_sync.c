/* SPDX-License-Identifier: MIT
 * Zero-dependency JSON config parser/formatter and kernel roothide.bin + hideprocs.bin sync.
 */
#include "root_hide_sync.h"

#include "../../daemon/kctl_client.h"
#include "xnusu/paths.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *rh_default_json(void) {
    return
        "{\n"
        "  \"enabled\": true,\n"
        "  \"app_mode\": \"all-third-party\",\n"
        "  \"hide_paths\": true,\n"
        "  \"hide_mounts\": true,\n"
        "  \"ssv_snapshot\": true,\n"
        "  \"clean_environ\": true,\n"
        "  \"ls_guard\": true,\n"
        "  \"hide_hosts\": false,\n"
        "  \"strict_proc\": false,\n"
        "  \"hide_procs\": true,\n"
        "  \"ssv_snapshot_from\": \"" XNUSU_RH_DEFAULT_SSV_FROM "\",\n"
        "  \"app_list\": [],\n"
        "  \"custom_paths\": [],\n"
        "  \"proc_names\": [\"sshd\",\"frida\",\"cycript\",\"cydia\",\"sileo\",\"dropbear\",\"bootstrapd\",\"jailbreakd\",\"trollstore\",\"debugserver\",\"testmanagerd\",\"xnusud\"]\n"
        "}\n";
}

void rh_resolve_paths(rh_paths_t *out) {
    const char *env_root = getenv("XNUSU_ROOT_OVERRIDE");
    const char *env_data = getenv("XNUSU_MOD_DATA_DIR");
    const char *env_mod  = getenv("XNUSU_MOD_DIR");
    const char *env_id   = getenv("XNUSU_MOD_ID");

    snprintf(out->root, sizeof(out->root), "%s", (env_root && env_root[0]) ? env_root : XNUSU_ROOT);
    snprintf(out->mod_id, sizeof(out->mod_id), "%s", (env_id && env_id[0]) ? env_id : "root-hide");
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
    snprintf(out->roothide_bin, sizeof(out->roothide_bin), "%s/roothide.bin", out->root);
    snprintf(out->hideprocs_bin, sizeof(out->hideprocs_bin), "%s/hideprocs.bin", out->root);
}

int rh_ensure_config(const rh_paths_t *p, char **out_json, size_t *out_len) {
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
        const char *def = rh_default_json();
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

static const char *find_json_key(const char *json, size_t len, const char *key) {
    char pat[96];
    int n = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pat)) return NULL;
    const char *end = json + len;
    const char *cur = json;
    while (cur < end) {
        const char *hit = strstr(cur, pat);
        if (!hit || hit >= end) return NULL;
        const char *q = hit + (size_t)n;
        while (q < end && isspace((unsigned char)*q)) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && isspace((unsigned char)*q)) q++;
            return q;
        }
        cur = hit + 1;
    }
    return NULL;
}

static bool parse_json_bool(const char *json, size_t len, const char *key, bool fallback) {
    const char *v = find_json_key(json, len, key);
    if (!v) return fallback;
    if (strncmp(v, "true", 4) == 0) return true;
    if (strncmp(v, "false", 5) == 0) return false;
    return fallback;
}

static bool parse_json_str(const char *json, size_t len, const char *key, char *out, size_t cap) {
    const char *v = find_json_key(json, len, key);
    if (!v || *v != '"') return false;
    v++;
    const char *end = json + len;
    size_t pos = 0;
    while (v < end && *v != '"') {
        if (*v == '\\' && v + 1 < end) v++;
        if (pos + 1 < cap) out[pos++] = *v;
        v++;
    }
    if (v >= end || *v != '"') return false;
    out[pos] = '\0';
    return true;
}

typedef void (*str_item_cb_t)(const char *val, void *ctx);

static bool parse_json_str_array(const char *json, size_t len, const char *key, str_item_cb_t cb, void *ctx) {
    const char *v = find_json_key(json, len, key);
    if (!v || *v != '[') return false;
    v++;
    const char *end = json + len;
    while (v < end) {
        while (v < end && (isspace((unsigned char)*v) || *v == ',')) v++;
        if (v >= end || *v == ']') break;
        if (*v != '"') {
            while (v < end && *v != ',' && *v != ']') v++;
            continue;
        }
        v++;
        char item[256];
        size_t pos = 0;
        while (v < end && *v != '"') {
            if (*v == '\\' && v + 1 < end) v++;
            if (pos + 1 < sizeof(item)) item[pos++] = *v;
            v++;
        }
        item[pos] = '\0';
        if (v < end && *v == '"') v++;
        if (pos > 0 && cb) cb(item, ctx);
    }
    return true;
}

static void cb_add_app(const char *val, void *ctx) {
    (void)xnusu_roothide_add_app((xnusu_roothide_cfg_t *)ctx, val);
}

static void cb_add_path(const char *val, void *ctx) {
    (void)xnusu_roothide_add_path((xnusu_roothide_cfg_t *)ctx, val);
}

static void cb_add_proc(const char *val, void *ctx) {
    rh_mod_config_t *mc = (rh_mod_config_t *)ctx;
    if (!val || val[0] == '\0' || mc->proc_count >= RH_MAX_PROC_NAMES) return;
    for (uint32_t i = 0; i < mc->proc_count; i++) {
        if (strcmp(mc->proc_names[i], val) == 0) return;
    }
    snprintf(mc->proc_names[mc->proc_count], XNUSU_PROC_COMM_MAX, "%s", val);
    mc->proc_count++;
}

int rh_parse_json(const char *json, size_t len, const char *mod_id, rh_mod_config_t *out) {
    if (!json || len == 0 || !out) return XNUSU_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    xnusu_roothide_init_default(&out->cfg);
    if (mod_id && mod_id[0]) {
        snprintf(out->cfg.module_id, sizeof(out->cfg.module_id), "%s", mod_id);
    }
    out->cfg.enabled = parse_json_bool(json, len, "enabled", true) ? 1u : 0u;
    char mode_s[32] = {0};
    if (parse_json_str(json, len, "app_mode", mode_s, sizeof(mode_s))) {
        if (strcmp(mode_s, "denylist") == 0) out->cfg.app_mode = XNUSU_RH_APPMODE_DENYLIST_ONLY;
        else out->cfg.app_mode = XNUSU_RH_APPMODE_ALL_THIRD_PARTY;
    }
    uint32_t f = 0;
    if (parse_json_bool(json, len, "hide_paths", true))     f |= XNUSU_RH_F_HIDE_PATHS;
    if (parse_json_bool(json, len, "hide_mounts", true))    f |= XNUSU_RH_F_HIDE_MOUNTS;
    if (parse_json_bool(json, len, "ssv_snapshot", true))   f |= XNUSU_RH_F_SSV_SNAPSHOT;
    if (parse_json_bool(json, len, "clean_environ", true))  f |= XNUSU_RH_F_CLEAN_ENVIRON;
    if (parse_json_bool(json, len, "ls_guard", true))       f |= XNUSU_RH_F_LS_GUARD;
    if (parse_json_bool(json, len, "hide_hosts", false))    f |= XNUSU_RH_F_HIDE_HOSTS;
    if (parse_json_bool(json, len, "strict_proc", false))   f |= XNUSU_RH_F_STRICT_PROC;
    out->cfg.flags = f;

    char ssv[XNUSU_RH_SSV_STR_MAX] = {0};
    if (parse_json_str(json, len, "ssv_snapshot_from", ssv, sizeof(ssv)) && ssv[0] != '\0') {
        snprintf(out->cfg.ssv_snapshot_from, sizeof(out->cfg.ssv_snapshot_from), "%s", ssv);
    }

    (void)parse_json_str_array(json, len, "app_list", cb_add_app, &out->cfg);
    (void)parse_json_str_array(json, len, "custom_paths", cb_add_path, &out->cfg);

    out->hide_procs = parse_json_bool(json, len, "hide_procs", true);
    if (!parse_json_str_array(json, len, "proc_names", cb_add_proc, out)) {
        size_t cnt = 0;
        const char *const *defs = xnusu_roothide_default_procs(&cnt);
        for (size_t i = 0; i < cnt && i < RH_MAX_PROC_NAMES; i++) {
            cb_add_proc(defs[i], out);
        }
    }
    return xnusu_roothide_validate(&out->cfg);
}

static void rh_json_escape(const char *s, char *out, size_t cap) {
    if (!out || cap == 0) return;
    size_t pos = 0;
    for (; s && *s && pos + 2 < cap; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            if (pos + 2 >= cap) break;
            out[pos++] = '\\';
            out[pos++] = (char)c;
        } else if (c >= 0x20u && c <= 0x7eu) {
            out[pos++] = (char)c;
        }
    }
    out[pos] = '\0';
}

static int append_str_array(char *out, size_t cap, size_t *pos, const char *const *items, size_t stride, size_t count) {
    if (*pos + 4 >= cap) return XNUSU_ERR_FULL;
    out[(*pos)++] = '[';
    for (size_t i = 0; i < count; i++) {
        const char *s = ((const char *)items) + i * stride;
        char esc[384];
        rh_json_escape(s, esc, sizeof(esc));
        int w = snprintf(out + *pos, cap - *pos, "%s\"%s\"", i ? ", " : "", esc);
        if (w < 0 || *pos + (size_t)w + 4 >= cap) return XNUSU_ERR_FULL;
        *pos += (size_t)w;
    }
    out[(*pos)++] = ']';
    out[*pos] = '\0';
    return XNUSU_ERR_OK;
}

int rh_format_json(const rh_mod_config_t *mc, char *out, size_t cap) {
    if (!mc || !out || cap < 512) return XNUSU_ERR_INVALID;
    char esc_ssv[320];
    rh_json_escape(mc->cfg.ssv_snapshot_from, esc_ssv, sizeof(esc_ssv));
    const char *mode_s = (mc->cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY) ? "denylist" : "all-third-party";
    int w = snprintf(out, cap,
        "{\n"
        "  \"enabled\": %s,\n"
        "  \"app_mode\": \"%s\",\n"
        "  \"hide_paths\": %s,\n"
        "  \"hide_mounts\": %s,\n"
        "  \"ssv_snapshot\": %s,\n"
        "  \"clean_environ\": %s,\n"
        "  \"ls_guard\": %s,\n"
        "  \"hide_hosts\": %s,\n"
        "  \"strict_proc\": %s,\n"
        "  \"hide_procs\": %s,\n"
        "  \"ssv_snapshot_from\": \"%s\",\n"
        "  \"app_list\": ",
        mc->cfg.enabled ? "true" : "false",
        mode_s,
        (mc->cfg.flags & XNUSU_RH_F_HIDE_PATHS) ? "true" : "false",
        (mc->cfg.flags & XNUSU_RH_F_HIDE_MOUNTS) ? "true" : "false",
        (mc->cfg.flags & XNUSU_RH_F_SSV_SNAPSHOT) ? "true" : "false",
        (mc->cfg.flags & XNUSU_RH_F_CLEAN_ENVIRON) ? "true" : "false",
        (mc->cfg.flags & XNUSU_RH_F_LS_GUARD) ? "true" : "false",
        (mc->cfg.flags & XNUSU_RH_F_HIDE_HOSTS) ? "true" : "false",
        (mc->cfg.flags & XNUSU_RH_F_STRICT_PROC) ? "true" : "false",
        mc->hide_procs ? "true" : "false",
        esc_ssv);
    if (w < 0 || (size_t)w >= cap) return XNUSU_ERR_FULL;
    size_t pos = (size_t)w;
    int rc = append_str_array(out, cap, &pos, (const char *const *)mc->cfg.app_list,
                              XNUSU_RH_APP_STR_MAX, mc->cfg.app_count);
    if (rc != XNUSU_ERR_OK) return rc;
    w = snprintf(out + pos, cap - pos, ",\n  \"custom_paths\": ");
    if (w < 0 || pos + (size_t)w >= cap) return XNUSU_ERR_FULL;
    pos += (size_t)w;
    rc = append_str_array(out, cap, &pos, (const char *const *)mc->cfg.custom_paths,
                          XNUSU_RH_PATH_STR_MAX, mc->cfg.custom_path_count);
    if (rc != XNUSU_ERR_OK) return rc;
    w = snprintf(out + pos, cap - pos, ",\n  \"proc_names\": ");
    if (w < 0 || pos + (size_t)w >= cap) return XNUSU_ERR_FULL;
    pos += (size_t)w;
    rc = append_str_array(out, cap, &pos, (const char *const *)mc->proc_names,
                          XNUSU_PROC_COMM_MAX, mc->proc_count);
    if (rc != XNUSU_ERR_OK) return rc;
    w = snprintf(out + pos, cap - pos, "\n}\n");
    if (w < 0 || pos + (size_t)w >= cap) return XNUSU_ERR_FULL;
    return XNUSU_ERR_OK;
}

int rh_save_config(const rh_paths_t *p, const rh_mod_config_t *mc) {
    char json[16384];
    int rc = rh_format_json(mc, json, sizeof(json));
    if (rc != XNUSU_ERR_OK) return rc;
    (void)xnusu_fs_mkdir_p(p->data_dir, 0700);
    return xnusu_fs_write_atomic(p->config_path, (const uint8_t *)json, strlen(json), 0600);
}

static int sync_hide_procs_for_mod(const rh_paths_t *p, const rh_mod_config_t *mc,
                                   xnusu_kctl_t *kc, bool kc_open,
                                   int *out_hp_krc, uint32_t *out_total) {
    xnusu_hide_proc_table_t tbl;
    xnusu_hide_proc_init(&tbl);
    uint8_t *buf = NULL;
    size_t len = 0;
    if (xnusu_fs_read_file(p->hideprocs_bin, XNUSU_MAX_PAYLOAD, &buf, &len) == XNUSU_ERR_OK) {
        (void)xnusu_decode_hide_procs(buf, len, &tbl);
        free(buf);
    }
    /* Replace ONLY entries belonging to this module so CLI/other modules stay untouched. */
    (void)xnusu_hide_proc_remove_module(&tbl, p->mod_id);
    if (mc->cfg.enabled && mc->hide_procs) {
        for (uint32_t i = 0; i < mc->proc_count && i < RH_MAX_PROC_NAMES; i++) {
            if (mc->proc_names[i][0] == '\0') continue;
            xnusu_hide_proc_rule_t r;
            memset(&r, 0, sizeof(r));
            r.enabled = 1;
            r.match_pid = 0;
            r.scope = XNUSU_STEALTH_THIRD_PARTY;
            snprintf(r.comm, sizeof(r.comm), "%s", mc->proc_names[i]);
            snprintf(r.module_id, sizeof(r.module_id), "%s", p->mod_id);
            (void)xnusu_hide_proc_add_rule(&tbl, &r);
        }
    }
    tbl.generation++;
    if (out_total) *out_total = tbl.rule_count;

    uint8_t *enc = NULL;
    size_t elen = 0;
    int rc = xnusu_encode_hide_procs(&tbl, &enc, &elen);
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_fs_write_atomic(p->hideprocs_bin, enc, elen, 0600);
    if (rc == XNUSU_ERR_OK && kc_open) {
        int krc = xnusu_kctl_call(kc, XNUSU_CMD_SET_HIDE_PROCS, enc, elen, NULL, NULL, 0, NULL);
        if (out_hp_krc) *out_hp_krc = krc;
    }
    free(enc);
    return rc;
}

int rh_sync_to_kernel(const rh_paths_t *p, rh_mod_config_t *out_mc,
                      int *out_rh_krc, int *out_hp_krc, uint32_t *out_total_hp) {
    if (out_rh_krc) *out_rh_krc = XNUSU_ERR_IO;
    if (out_hp_krc) *out_hp_krc = XNUSU_ERR_IO;
    char *json = NULL;
    size_t jlen = 0;
    int rc = rh_ensure_config(p, &json, &jlen);
    if (rc != XNUSU_ERR_OK) return rc;

    rh_mod_config_t mc;
    rc = rh_parse_json(json, jlen, p->mod_id, &mc);
    free(json);
    if (rc != XNUSU_ERR_OK) return rc;

    uint8_t *enc = NULL;
    size_t elen = 0;
    rc = xnusu_encode_roothide(&mc.cfg, &enc, &elen);
    if (rc != XNUSU_ERR_OK) return rc;

    rc = xnusu_fs_write_atomic(p->roothide_bin, enc, elen, 0600);
    xnusu_kctl_t kc;
    bool kc_open = (xnusu_kctl_open(&kc) == XNUSU_ERR_OK);
    if (rc == XNUSU_ERR_OK && kc_open) {
        int krc = xnusu_kctl_call(&kc, XNUSU_CMD_SET_ROOTHIDE, enc, elen, NULL, NULL, 0, NULL);
        if (out_rh_krc) *out_rh_krc = krc;
    }
    free(enc);
    if (rc == XNUSU_ERR_OK) {
        rc = sync_hide_procs_for_mod(p, &mc, &kc, kc_open, out_hp_krc, out_total_hp);
    }
    if (kc_open) xnusu_kctl_close(&kc);
    if (out_mc) *out_mc = mc;
    return rc;
}
