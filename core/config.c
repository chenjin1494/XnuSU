/* SPDX-License-Identifier: MIT
 * Little-endian persistent container serialization with SHA-256 integrity verification.
 * Header layout (48 bytes):
 *   [0..3]   magic (LE u32)
 *   [4..7]   version (LE u32)
 *   [8..11]  count (LE u32)
 *   [12..15] payload_len (LE u32)
 *   [16..47] sha256(payload) (32 bytes)
 */
#include "xnusu/core.h"

#include <stdlib.h>
#include <string.h>

static int wrap_container(uint32_t magic, uint32_t count, const uint8_t *payload, size_t payload_len,
                          uint8_t **out_buf, size_t *out_len) {
    if (!out_buf || !out_len || payload_len > XNUSU_MAX_PAYLOAD * 4u) return XNUSU_ERR_INVALID;
    size_t total = XNUSU_FILE_HDR_BYTES + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return XNUSU_ERR_IO;
    xnusu_put_u32_le(buf + 0, magic);
    xnusu_put_u32_le(buf + 4, XNUSU_FILE_VERSION);
    xnusu_put_u32_le(buf + 8, count);
    xnusu_put_u32_le(buf + 12, (uint32_t)payload_len);
    xnusu_sha256_bytes(payload, payload_len, buf + 16);
    if (payload_len > 0 && payload) {
        memcpy(buf + XNUSU_FILE_HDR_BYTES, payload, payload_len);
    }
    *out_buf = buf;
    *out_len = total;
    return XNUSU_ERR_OK;
}

static int unwrap_container(const uint8_t *buf, size_t len, uint32_t expected_magic,
                            uint32_t *out_count, const uint8_t **out_payload, size_t *out_payload_len) {
    if (!buf || len < XNUSU_FILE_HDR_BYTES) return XNUSU_ERR_INVALID;
    uint32_t magic = xnusu_get_u32_le(buf + 0);
    uint32_t ver   = xnusu_get_u32_le(buf + 4);
    uint32_t count = xnusu_get_u32_le(buf + 8);
    uint32_t plen  = xnusu_get_u32_le(buf + 12);
    if (magic != expected_magic) return XNUSU_ERR_INVALID;
    if (ver != XNUSU_FILE_VERSION) return XNUSU_ERR_BAD_VERSION;
    if (plen != len - XNUSU_FILE_HDR_BYTES) return XNUSU_ERR_INVALID;
    const uint8_t *payload = buf + XNUSU_FILE_HDR_BYTES;
    uint8_t digest[32];
    xnusu_sha256_bytes(payload, plen, digest);
    if (!xnusu_consttime_eq(digest, buf + 16, 32)) return XNUSU_ERR_INVALID;
    *out_count = count;
    *out_payload = payload;
    *out_payload_len = plen;
    return XNUSU_ERR_OK;
}

enum {
    ALLOW_REC_BYTES = 4 + 1 + 1 + 2 + 4 + XNUSU_CDHASH_LEN +
                      XNUSU_PATH_MAX + XNUSU_SIGNING_ID_MAX +
                      XNUSU_TEAM_ID_MAX + XNUSU_NOTE_MAX,
    OVERLAY_REC_BYTES = 6 * 4 + XNUSU_MOD_ID_MAX + XNUSU_PATH_MAX + XNUSU_PATH_MAX,
    TWEAK_REC_BYTES = 4 + 4 + 4 + XNUSU_MOD_ID_MAX +
                      XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR +
                      XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR,
    STATE_REC_BYTES = 4 + 4 + 4 + 4 + 4 + 4 + 8 + 8,
};

int xnusu_encode_allowlist(const xnusu_policy_table_t *tbl, uint8_t **out_buf, size_t *out_len) {
    if (!tbl || tbl->rule_count > XNUSU_MAX_RULES) return XNUSU_ERR_INVALID;
    size_t plen = 4u + (size_t)tbl->rule_count * ALLOW_REC_BYTES;
    uint8_t *p = (uint8_t *)calloc(1, plen);
    if (!p) return XNUSU_ERR_IO;
    xnusu_put_u32_le(p, tbl->generation);
    uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_allow_rule_t *r = &tbl->rules[i];
        int rc = xnusu_policy_validate_rule(r);
        if (rc != XNUSU_ERR_OK) { free(p); return rc; }
        xnusu_put_u32_le(cur + 0, r->rule_id);
        cur[4] = r->enabled;
        cur[5] = r->match_mode;
        xnusu_put_u16_le(cur + 6, 0);
        xnusu_put_u32_le(cur + 8, r->profile);
        memcpy(cur + 12, r->cdhash, XNUSU_CDHASH_LEN);
        cur += 12 + XNUSU_CDHASH_LEN;
        memcpy(cur, r->exec_path, XNUSU_PATH_MAX); cur += XNUSU_PATH_MAX;
        memcpy(cur, r->signing_id, XNUSU_SIGNING_ID_MAX); cur += XNUSU_SIGNING_ID_MAX;
        memcpy(cur, r->team_id, XNUSU_TEAM_ID_MAX); cur += XNUSU_TEAM_ID_MAX;
        memcpy(cur, r->note, XNUSU_NOTE_MAX); cur += XNUSU_NOTE_MAX;
    }
    int rc = wrap_container(XNUSU_FILE_MAGIC_ALLOWLIST, tbl->rule_count, p, plen, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_allowlist(const uint8_t *buf, size_t len, xnusu_policy_table_t *out_tbl) {
    if (!out_tbl) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_ALLOWLIST, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > XNUSU_MAX_RULES || plen != 4u + (size_t)count * ALLOW_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_policy_table_t tmp;
    xnusu_policy_init(&tmp);
    uint32_t gen = xnusu_get_u32_le(p);
    const uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < count; i++) {
        xnusu_allow_rule_t r;
        memset(&r, 0, sizeof(r));
        r.rule_id    = xnusu_get_u32_le(cur + 0);
        r.enabled    = cur[4];
        r.match_mode = cur[5];
        r.profile    = xnusu_get_u32_le(cur + 8);
        memcpy(r.cdhash, cur + 12, XNUSU_CDHASH_LEN);
        cur += 12 + XNUSU_CDHASH_LEN;
        memcpy(r.exec_path, cur, XNUSU_PATH_MAX); cur += XNUSU_PATH_MAX;
        memcpy(r.signing_id, cur, XNUSU_SIGNING_ID_MAX); cur += XNUSU_SIGNING_ID_MAX;
        memcpy(r.team_id, cur, XNUSU_TEAM_ID_MAX); cur += XNUSU_TEAM_ID_MAX;
        memcpy(r.note, cur, XNUSU_NOTE_MAX); cur += XNUSU_NOTE_MAX;
        rc = xnusu_policy_upsert_rule(&tmp, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    tmp.generation = gen;
    *out_tbl = tmp;
    return XNUSU_ERR_OK;
}

int xnusu_encode_overlays(const xnusu_overlay_table_t *tbl, uint8_t **out_buf, size_t *out_len) {
    if (!tbl || tbl->rule_count > XNUSU_MAX_OVERLAYS) return XNUSU_ERR_INVALID;
    size_t plen = 4u + (size_t)tbl->rule_count * OVERLAY_REC_BYTES;
    uint8_t *p = (uint8_t *)calloc(1, plen);
    if (!p) return XNUSU_ERR_IO;
    xnusu_put_u32_le(p, tbl->generation);
    uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_overlay_rule_t *r = &tbl->rules[i];
        int rc = xnusu_overlay_validate_rule(r);
        if (rc != XNUSU_ERR_OK) { free(p); return rc; }
        xnusu_put_u32_le(cur + 0, r->enabled);
        xnusu_put_u32_le(cur + 4, r->is_dir);
        xnusu_put_u32_le(cur + 8, r->is_whiteout);
        xnusu_put_u32_le(cur + 12, r->scope);
        xnusu_put_u32_le(cur + 16, r->target_rule_id);
        xnusu_put_u32_le(cur + 20, (uint32_t)r->priority);
        cur += 24;
        memcpy(cur, r->module_id, XNUSU_MOD_ID_MAX); cur += XNUSU_MOD_ID_MAX;
        memcpy(cur, r->virtual_path, XNUSU_PATH_MAX); cur += XNUSU_PATH_MAX;
        memcpy(cur, r->real_path, XNUSU_PATH_MAX); cur += XNUSU_PATH_MAX;
    }
    int rc = wrap_container(XNUSU_FILE_MAGIC_OVERLAY, tbl->rule_count, p, plen, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_overlays(const uint8_t *buf, size_t len, xnusu_overlay_table_t *out_tbl) {
    if (!out_tbl) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_OVERLAY, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > XNUSU_MAX_OVERLAYS || plen != 4u + (size_t)count * OVERLAY_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_overlay_table_t tmp;
    xnusu_overlay_init(&tmp);
    uint32_t gen = xnusu_get_u32_le(p);
    const uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < count; i++) {
        xnusu_overlay_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled        = xnusu_get_u32_le(cur + 0);
        r.is_dir         = xnusu_get_u32_le(cur + 4);
        r.is_whiteout    = xnusu_get_u32_le(cur + 8);
        r.scope          = xnusu_get_u32_le(cur + 12);
        r.target_rule_id = xnusu_get_u32_le(cur + 16);
        r.priority       = (int32_t)xnusu_get_u32_le(cur + 20);
        cur += 24;
        memcpy(r.module_id, cur, XNUSU_MOD_ID_MAX); cur += XNUSU_MOD_ID_MAX;
        memcpy(r.virtual_path, cur, XNUSU_PATH_MAX); cur += XNUSU_PATH_MAX;
        memcpy(r.real_path, cur, XNUSU_PATH_MAX); cur += XNUSU_PATH_MAX;
        rc = xnusu_overlay_add_rule(&tmp, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    tmp.generation = gen;
    *out_tbl = tmp;
    return XNUSU_ERR_OK;
}

int xnusu_encode_tweaks(const xnusu_tweak_table_t *tbl, uint8_t **out_buf, size_t *out_len) {
    if (!tbl || tbl->rule_count > XNUSU_MAX_TWEAK_RULES) return XNUSU_ERR_INVALID;
    size_t plen = 4u + (size_t)tbl->rule_count * TWEAK_REC_BYTES;
    uint8_t *p = (uint8_t *)calloc(1, plen);
    if (!p) return XNUSU_ERR_IO;
    xnusu_put_u32_le(p, tbl->generation);
    uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_tweak_rule_t *r = &tbl->rules[i];
        int rc = xnusu_tweak_validate_rule(r);
        if (rc != XNUSU_ERR_OK) { free(p); return rc; }
        cur[0] = r->enabled;
        cur[1] = r->require_all;
        cur[2] = r->has_classes;
        cur[3] = 0;
        xnusu_put_u32_le(cur + 4, r->bundle_count);
        xnusu_put_u32_le(cur + 8, r->exec_count);
        cur += 12;
        memcpy(cur, r->module_id, XNUSU_MOD_ID_MAX); cur += XNUSU_MOD_ID_MAX;
        memcpy(cur, r->bundles, XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR);
        cur += XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR;
        memcpy(cur, r->execs, XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR);
        cur += XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR;
    }
    int rc = wrap_container(XNUSU_FILE_MAGIC_TWEAKS, tbl->rule_count, p, plen, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_tweaks(const uint8_t *buf, size_t len, xnusu_tweak_table_t *out_tbl) {
    if (!out_tbl) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_TWEAKS, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > XNUSU_MAX_TWEAK_RULES || plen != 4u + (size_t)count * TWEAK_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_tweak_table_t tmp;
    xnusu_tweak_init(&tmp);
    uint32_t gen = xnusu_get_u32_le(p);
    const uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < count; i++) {
        xnusu_tweak_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled      = cur[0];
        r.require_all  = cur[1];
        r.has_classes  = cur[2];
        r.bundle_count = xnusu_get_u32_le(cur + 4);
        r.exec_count   = xnusu_get_u32_le(cur + 8);
        cur += 12;
        memcpy(r.module_id, cur, XNUSU_MOD_ID_MAX); cur += XNUSU_MOD_ID_MAX;
        r.module_id[XNUSU_MOD_ID_MAX - 1] = '\0';
        memcpy(r.bundles, cur, XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR);
        cur += XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR;
        memcpy(r.execs, cur, XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR);
        cur += XNUSU_MAX_K_FILTER * XNUSU_K_FILTER_STR;
        for (uint32_t j = 0; j < XNUSU_MAX_K_FILTER; j++) {
            r.bundles[j][XNUSU_K_FILTER_STR - 1] = '\0';
            r.execs[j][XNUSU_K_FILTER_STR - 1] = '\0';
        }
        rc = xnusu_tweak_add_rule(&tmp, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    tmp.generation = gen;
    *out_tbl = tmp;
    return XNUSU_ERR_OK;
}

int xnusu_encode_recovery_state(const xnusu_recovery_state_t *st, uint8_t **out_buf, size_t *out_len) {
    if (!st) return XNUSU_ERR_INVALID;
    uint8_t p[STATE_REC_BYTES];
    memset(p, 0, sizeof(p));
    xnusu_put_u32_le(p + 0, st->magic);
    xnusu_put_u32_le(p + 4, st->version);
    xnusu_put_u32_le(p + 8, st->boot_attempts);
    xnusu_put_u32_le(p + 12, st->safe_mode_active);
    xnusu_put_u32_le(p + 16, st->safe_mode_reason);
    xnusu_put_u32_le(p + 20, 0);
    xnusu_put_u64_le(p + 24, st->last_boot_completed_seq);
    xnusu_put_u64_le(p + 32, st->config_generation);
    return wrap_container(XNUSU_FILE_MAGIC_STATE, 1u, p, sizeof(p), out_buf, out_len);
}

int xnusu_decode_recovery_state(const uint8_t *buf, size_t len, xnusu_recovery_state_t *out_st) {
    if (!out_st) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_STATE, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count != 1u || plen != STATE_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_recovery_state_t st;
    st.magic                   = xnusu_get_u32_le(p + 0);
    st.version                 = xnusu_get_u32_le(p + 4);
    st.boot_attempts           = xnusu_get_u32_le(p + 8);
    st.safe_mode_active        = xnusu_get_u32_le(p + 12);
    st.safe_mode_reason        = xnusu_get_u32_le(p + 16);
    st.reserved                = 0;
    st.last_boot_completed_seq = xnusu_get_u64_le(p + 24);
    st.config_generation       = xnusu_get_u64_le(p + 32);
    if (st.magic != XNUSU_FILE_MAGIC_STATE || st.version != XNUSU_FILE_VERSION) {
        return XNUSU_ERR_BAD_VERSION;
    }
    *out_st = st;
    return XNUSU_ERR_OK;
}

#define PORT_REC_BYTES    (16u + XNUSU_MOD_ID_MAX)
#define HPROC_REC_BYTES   (12u + XNUSU_PROC_COMM_MAX + XNUSU_MOD_ID_MAX)
#define HSYS_REC_BYTES     (8u + XNUSU_SYSCTL_NAME_MAX + XNUSU_MOD_ID_MAX)
#define HWSPOOF_REC_BYTES  1688u
#define ROOTHIDE_REC_BYTES 6352u

int xnusu_encode_ports(const xnusu_port_table_t *tbl, uint8_t **out_buf, size_t *out_len) {
    if (!tbl || tbl->rule_count > XNUSU_MAX_PORT_RULES) return XNUSU_ERR_INVALID;
    size_t plen = 4u + (size_t)tbl->rule_count * PORT_REC_BYTES;
    uint8_t *p = (uint8_t *)calloc(1, plen);
    if (!p) return XNUSU_ERR_INTERNAL;
    xnusu_put_u32_le(p, tbl->generation);
    uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_port_rule_t *r = &tbl->rules[i];
        int rc = xnusu_port_validate_rule(r);
        if (rc != XNUSU_ERR_OK) { free(p); return rc; }
        cur[0] = r->enabled;
        cur[1] = r->proto;
        cur[2] = r->addr_scope;
        cur[3] = r->scope;
        xnusu_put_u16_le(cur + 4, r->port_start);
        xnusu_put_u16_le(cur + 6, r->port_end);
        xnusu_put_u32_le(cur + 8, r->target_rule_id);
        xnusu_put_u32_le(cur + 12, 0u);
        memcpy(cur + 16, r->module_id, XNUSU_MOD_ID_MAX);
        cur += PORT_REC_BYTES;
    }
    int rc = wrap_container(XNUSU_FILE_MAGIC_PORTS, tbl->rule_count, p, plen, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_ports(const uint8_t *buf, size_t len, xnusu_port_table_t *out_tbl) {
    if (!out_tbl) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_PORTS, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > XNUSU_MAX_PORT_RULES || plen != 4u + (size_t)count * PORT_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_port_table_t tmp;
    xnusu_port_init(&tmp);
    uint32_t gen = xnusu_get_u32_le(p);
    const uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < count; i++) {
        xnusu_port_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled        = cur[0];
        r.proto          = cur[1];
        r.addr_scope     = cur[2];
        r.scope          = cur[3];
        r.port_start     = xnusu_get_u16_le(cur + 4);
        r.port_end       = xnusu_get_u16_le(cur + 6);
        r.target_rule_id = xnusu_get_u32_le(cur + 8);
        memcpy(r.module_id, cur + 16, XNUSU_MOD_ID_MAX);
        r.module_id[XNUSU_MOD_ID_MAX - 1] = '\0';
        cur += PORT_REC_BYTES;
        rc = xnusu_port_add_rule(&tmp, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    tmp.generation = gen;
    *out_tbl = tmp;
    return XNUSU_ERR_OK;
}

int xnusu_encode_hide_procs(const xnusu_hide_proc_table_t *tbl, uint8_t **out_buf, size_t *out_len) {
    if (!tbl || tbl->rule_count > XNUSU_MAX_HIDE_PROCS) return XNUSU_ERR_INVALID;
    size_t plen = 4u + (size_t)tbl->rule_count * HPROC_REC_BYTES;
    uint8_t *p = (uint8_t *)calloc(1, plen);
    if (!p) return XNUSU_ERR_INTERNAL;
    xnusu_put_u32_le(p, tbl->generation);
    uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_hide_proc_rule_t *r = &tbl->rules[i];
        int rc = xnusu_hide_proc_validate_rule(r);
        if (rc != XNUSU_ERR_OK) { free(p); return rc; }
        cur[0] = r->enabled;
        cur[1] = r->match_pid;
        cur[2] = r->scope;
        cur[3] = 0;
        xnusu_put_u32_le(cur + 4, r->pid);
        xnusu_put_u32_le(cur + 8, r->target_rule_id);
        memcpy(cur + 12, r->comm, XNUSU_PROC_COMM_MAX);
        memcpy(cur + 12 + XNUSU_PROC_COMM_MAX, r->module_id, XNUSU_MOD_ID_MAX);
        cur += HPROC_REC_BYTES;
    }
    int rc = wrap_container(XNUSU_FILE_MAGIC_HIDEPROCS, tbl->rule_count, p, plen, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_hide_procs(const uint8_t *buf, size_t len, xnusu_hide_proc_table_t *out_tbl) {
    if (!out_tbl) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_HIDEPROCS, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > XNUSU_MAX_HIDE_PROCS || plen != 4u + (size_t)count * HPROC_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_hide_proc_table_t tmp;
    xnusu_hide_proc_init(&tmp);
    uint32_t gen = xnusu_get_u32_le(p);
    const uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < count; i++) {
        xnusu_hide_proc_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled        = cur[0];
        r.match_pid      = cur[1];
        r.scope          = cur[2];
        r.pid            = xnusu_get_u32_le(cur + 4);
        r.target_rule_id = xnusu_get_u32_le(cur + 8);
        memcpy(r.comm, cur + 12, XNUSU_PROC_COMM_MAX);
        r.comm[XNUSU_PROC_COMM_MAX - 1] = '\0';
        memcpy(r.module_id, cur + 12 + XNUSU_PROC_COMM_MAX, XNUSU_MOD_ID_MAX);
        r.module_id[XNUSU_MOD_ID_MAX - 1] = '\0';
        cur += HPROC_REC_BYTES;
        rc = xnusu_hide_proc_add_rule(&tmp, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    tmp.generation = gen;
    *out_tbl = tmp;
    return XNUSU_ERR_OK;
}

int xnusu_encode_hide_sysctls(const xnusu_hide_sysctl_table_t *tbl, uint8_t **out_buf, size_t *out_len) {
    if (!tbl || tbl->rule_count > XNUSU_MAX_HIDE_SYSCTLS) return XNUSU_ERR_INVALID;
    size_t plen = 4u + (size_t)tbl->rule_count * HSYS_REC_BYTES;
    uint8_t *p = (uint8_t *)calloc(1, plen);
    if (!p) return XNUSU_ERR_INTERNAL;
    xnusu_put_u32_le(p, tbl->generation);
    uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_hide_sysctl_rule_t *r = &tbl->rules[i];
        int rc = xnusu_hide_sysctl_validate_rule(r);
        if (rc != XNUSU_ERR_OK) { free(p); return rc; }
        cur[0] = r->enabled;
        cur[1] = r->is_prefix;
        cur[2] = r->scope;
        cur[3] = 0;
        xnusu_put_u32_le(cur + 4, r->target_rule_id);
        memcpy(cur + 8, r->name, XNUSU_SYSCTL_NAME_MAX);
        memcpy(cur + 8 + XNUSU_SYSCTL_NAME_MAX, r->module_id, XNUSU_MOD_ID_MAX);
        cur += HSYS_REC_BYTES;
    }
    int rc = wrap_container(XNUSU_FILE_MAGIC_HIDESYS, tbl->rule_count, p, plen, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_hide_sysctls(const uint8_t *buf, size_t len, xnusu_hide_sysctl_table_t *out_tbl) {
    if (!out_tbl) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_HIDESYS, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > XNUSU_MAX_HIDE_SYSCTLS || plen != 4u + (size_t)count * HSYS_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_hide_sysctl_table_t tmp;
    xnusu_hide_sysctl_init(&tmp);
    uint32_t gen = xnusu_get_u32_le(p);
    const uint8_t *cur = p + 4u;
    for (uint32_t i = 0; i < count; i++) {
        xnusu_hide_sysctl_rule_t r;
        memset(&r, 0, sizeof(r));
        r.enabled        = cur[0];
        r.is_prefix      = cur[1];
        r.scope          = cur[2];
        r.target_rule_id = xnusu_get_u32_le(cur + 4);
        memcpy(r.name, cur + 8, XNUSU_SYSCTL_NAME_MAX);
        r.name[XNUSU_SYSCTL_NAME_MAX - 1] = '\0';
        memcpy(r.module_id, cur + 8 + XNUSU_SYSCTL_NAME_MAX, XNUSU_MOD_ID_MAX);
        r.module_id[XNUSU_MOD_ID_MAX - 1] = '\0';
        cur += HSYS_REC_BYTES;
        rc = xnusu_hide_sysctl_add_rule(&tmp, &r);
        if (rc != XNUSU_ERR_OK) return rc;
    }
    tmp.generation = gen;
    *out_tbl = tmp;
    return XNUSU_ERR_OK;
}

int xnusu_encode_hw_spoof(const xnusu_hw_spoof_cfg_t *cfg, uint8_t **out_buf, size_t *out_len) {
    if (!cfg || !out_buf || !out_len) return XNUSU_ERR_INVALID;
    int rc = xnusu_hw_spoof_validate(cfg);
    if (rc != XNUSU_ERR_OK) return rc;
    uint8_t *p = (uint8_t *)calloc(1, HWSPOOF_REC_BYTES);
    if (!p) return XNUSU_ERR_INTERNAL;
    p[0] = cfg->enabled;
    p[1] = cfg->scope;
    xnusu_put_u32_le(p + 4, cfg->target_rule_id);
    xnusu_put_u32_le(p + 8, cfg->flags);
    xnusu_put_u32_le(p + 12, cfg->isa_mask);
    xnusu_put_u64_le(p + 16, cfg->memsize);
    xnusu_put_u32_le(p + 24, cfg->ncpu);
    xnusu_put_u32_le(p + 28, cfg->p_cores);
    xnusu_put_u32_le(p + 32, cfg->e_cores);
    xnusu_put_u32_le(p + 36, cfg->cacheline);
    xnusu_put_u32_le(p + 40, cfg->pagesize);
    xnusu_put_u32_le(p + 44, cfg->l1i_bytes);
    xnusu_put_u32_le(p + 48, cfg->l1d_bytes);
    xnusu_put_u32_le(p + 52, cfg->l2_bytes);
    xnusu_put_u32_le(p + 56, cfg->storage_tier_gb);
    xnusu_put_u32_le(p + 60, cfg->gpu_family);
    xnusu_put_u32_le(p + 64, cfg->gpu_family_app_count);
    xnusu_put_u32_le(p + 68, cfg->generation);
    memcpy(p + 72,  cfg->preset_id,    32u);
    memcpy(p + 104, cfg->hw_machine,   32u);
    memcpy(p + 136, cfg->hw_model,     32u);
    memcpy(p + 168, cfg->hw_platform,  16u);
    memcpy(p + 184, cfg->osrelease,    32u);
    memcpy(p + 216, cfg->osversion,    32u);
    memcpy(p + 248, cfg->kern_version, 192u);
    memcpy(p + 440, cfg->gpu_name,     64u);
    memcpy(p + 504, cfg->gpu_product,  64u);
    memcpy(p + 568, cfg->gpu_vendor,   32u);
    memcpy(p + 600, cfg->module_id,    XNUSU_MOD_ID_MAX);
    for (uint32_t i = 0; i < cfg->gpu_family_app_count && i < XNUSU_HW_MAX_GPU_FAM_APPS; i++) {
        memcpy(p + 664u + (size_t)i * XNUSU_HW_GPU_APP_STR_MAX,
               cfg->gpu_family_apps[i], XNUSU_HW_GPU_APP_STR_MAX);
    }
    rc = wrap_container(XNUSU_FILE_MAGIC_HWSPOOF, cfg->enabled ? 1u : 0u,
                        p, HWSPOOF_REC_BYTES, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_hw_spoof(const uint8_t *buf, size_t len, xnusu_hw_spoof_cfg_t *out_cfg) {
    if (!out_cfg) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_HWSPOOF, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > 1u || plen != HWSPOOF_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_hw_spoof_cfg_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.enabled              = p[0];
    tmp.scope                = p[1];
    tmp.target_rule_id       = xnusu_get_u32_le(p + 4);
    tmp.flags                = xnusu_get_u32_le(p + 8);
    tmp.isa_mask             = xnusu_get_u32_le(p + 12);
    tmp.memsize              = xnusu_get_u64_le(p + 16);
    tmp.ncpu                 = xnusu_get_u32_le(p + 24);
    tmp.p_cores              = xnusu_get_u32_le(p + 28);
    tmp.e_cores              = xnusu_get_u32_le(p + 32);
    tmp.cacheline            = xnusu_get_u32_le(p + 36);
    tmp.pagesize             = xnusu_get_u32_le(p + 40);
    tmp.l1i_bytes            = xnusu_get_u32_le(p + 44);
    tmp.l1d_bytes            = xnusu_get_u32_le(p + 48);
    tmp.l2_bytes             = xnusu_get_u32_le(p + 52);
    tmp.storage_tier_gb      = xnusu_get_u32_le(p + 56);
    tmp.gpu_family           = xnusu_get_u32_le(p + 60);
    tmp.gpu_family_app_count = xnusu_get_u32_le(p + 64);
    tmp.generation           = xnusu_get_u32_le(p + 68);
    memcpy(tmp.preset_id,    p + 72,  32u);  tmp.preset_id[31] = '\0';
    memcpy(tmp.hw_machine,   p + 104, 32u);  tmp.hw_machine[31] = '\0';
    memcpy(tmp.hw_model,     p + 136, 32u);  tmp.hw_model[31] = '\0';
    memcpy(tmp.hw_platform,  p + 168, 16u);  tmp.hw_platform[15] = '\0';
    memcpy(tmp.osrelease,    p + 184, 32u);  tmp.osrelease[31] = '\0';
    memcpy(tmp.osversion,    p + 216, 32u);  tmp.osversion[31] = '\0';
    memcpy(tmp.kern_version, p + 248, 192u); tmp.kern_version[191] = '\0';
    memcpy(tmp.gpu_name,     p + 440, 64u);  tmp.gpu_name[63] = '\0';
    memcpy(tmp.gpu_product,  p + 504, 64u);  tmp.gpu_product[63] = '\0';
    memcpy(tmp.gpu_vendor,   p + 568, 32u);  tmp.gpu_vendor[31] = '\0';
    memcpy(tmp.module_id,    p + 600, XNUSU_MOD_ID_MAX); tmp.module_id[XNUSU_MOD_ID_MAX - 1] = '\0';
    if (tmp.gpu_family_app_count > XNUSU_HW_MAX_GPU_FAM_APPS) return XNUSU_ERR_INVALID;
    for (uint32_t i = 0; i < tmp.gpu_family_app_count; i++) {
        memcpy(tmp.gpu_family_apps[i],
               p + 664u + (size_t)i * XNUSU_HW_GPU_APP_STR_MAX,
               XNUSU_HW_GPU_APP_STR_MAX);
        tmp.gpu_family_apps[i][XNUSU_HW_GPU_APP_STR_MAX - 1] = '\0';
    }
    rc = xnusu_hw_spoof_validate(&tmp);
    if (rc != XNUSU_ERR_OK) return rc;
    *out_cfg = tmp;
    return XNUSU_ERR_OK;
}

int xnusu_encode_roothide(const xnusu_roothide_cfg_t *cfg, uint8_t **out_buf, size_t *out_len) {
    if (!cfg || !out_buf || !out_len) return XNUSU_ERR_INVALID;
    int rc = xnusu_roothide_validate(cfg);
    if (rc != XNUSU_ERR_OK) return rc;
    uint8_t *p = (uint8_t *)calloc(1, ROOTHIDE_REC_BYTES);
    if (!p) return XNUSU_ERR_INTERNAL;
    p[0] = cfg->enabled;
    p[1] = cfg->app_mode;
    p[2] = cfg->app_count;
    p[3] = cfg->custom_path_count;
    xnusu_put_u32_le(p + 4, cfg->flags);
    xnusu_put_u32_le(p + 8, cfg->generation);
    xnusu_put_u32_le(p + 12, cfg->reserved);
    memcpy(p + 16, cfg->ssv_snapshot_from, XNUSU_RH_SSV_STR_MAX);
    memcpy(p + 144, cfg->module_id, XNUSU_MOD_ID_MAX);
    for (uint8_t i = 0; i < cfg->app_count && i < XNUSU_RH_MAX_APPS; i++) {
        memcpy(p + 208u + (size_t)i * XNUSU_RH_APP_STR_MAX,
               cfg->app_list[i], XNUSU_RH_APP_STR_MAX);
    }
    for (uint8_t i = 0; i < cfg->custom_path_count && i < XNUSU_RH_MAX_CUSTOM_PATHS; i++) {
        memcpy(p + 2256u + (size_t)i * XNUSU_RH_PATH_STR_MAX,
               cfg->custom_paths[i], XNUSU_RH_PATH_STR_MAX);
    }
    rc = wrap_container(XNUSU_FILE_MAGIC_ROOTHIDE, cfg->enabled ? 1u : 0u,
                        p, ROOTHIDE_REC_BYTES, out_buf, out_len);
    free(p);
    return rc;
}

int xnusu_decode_roothide(const uint8_t *buf, size_t len, xnusu_roothide_cfg_t *out_cfg) {
    if (!out_cfg) return XNUSU_ERR_INVALID;
    uint32_t count = 0;
    const uint8_t *p = NULL;
    size_t plen = 0;
    int rc = unwrap_container(buf, len, XNUSU_FILE_MAGIC_ROOTHIDE, &count, &p, &plen);
    if (rc != XNUSU_ERR_OK) return rc;
    if (count > 1u || plen != ROOTHIDE_REC_BYTES) return XNUSU_ERR_INVALID;
    xnusu_roothide_cfg_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.enabled           = p[0];
    tmp.app_mode          = p[1];
    tmp.app_count         = p[2];
    tmp.custom_path_count = p[3];
    tmp.flags             = xnusu_get_u32_le(p + 4);
    tmp.generation        = xnusu_get_u32_le(p + 8);
    tmp.reserved          = xnusu_get_u32_le(p + 12);
    memcpy(tmp.ssv_snapshot_from, p + 16, XNUSU_RH_SSV_STR_MAX);
    tmp.ssv_snapshot_from[XNUSU_RH_SSV_STR_MAX - 1] = '\0';
    memcpy(tmp.module_id, p + 144, XNUSU_MOD_ID_MAX);
    tmp.module_id[XNUSU_MOD_ID_MAX - 1] = '\0';
    if (tmp.app_count > XNUSU_RH_MAX_APPS || tmp.custom_path_count > XNUSU_RH_MAX_CUSTOM_PATHS) {
        return XNUSU_ERR_INVALID;
    }
    for (uint8_t i = 0; i < tmp.app_count; i++) {
        memcpy(tmp.app_list[i], p + 208u + (size_t)i * XNUSU_RH_APP_STR_MAX, XNUSU_RH_APP_STR_MAX);
        tmp.app_list[i][XNUSU_RH_APP_STR_MAX - 1] = '\0';
    }
    for (uint8_t i = 0; i < tmp.custom_path_count; i++) {
        memcpy(tmp.custom_paths[i], p + 2256u + (size_t)i * XNUSU_RH_PATH_STR_MAX, XNUSU_RH_PATH_STR_MAX);
        tmp.custom_paths[i][XNUSU_RH_PATH_STR_MAX - 1] = '\0';
    }
    rc = xnusu_roothide_validate(&tmp);
    if (rc != XNUSU_ERR_OK) return rc;
    *out_cfg = tmp;
    return XNUSU_ERR_OK;
}
