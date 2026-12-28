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
