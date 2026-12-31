/* SPDX-License-Identifier: MIT
 * Public API for XnuSU's portable C11 core library (zero Darwin dependencies).
 */
#ifndef XNUSU_CORE_H
#define XNUSU_CORE_H

#include "xnusu/protocol.h"
#include "xnusu/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- sha256.c --- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buf_len;
} xnusu_sha256_ctx_t;

void xnusu_sha256_init(xnusu_sha256_ctx_t *ctx);
void xnusu_sha256_update(xnusu_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void xnusu_sha256_final(xnusu_sha256_ctx_t *ctx, uint8_t digest[32]);
void xnusu_sha256_bytes(const uint8_t *data, size_t len, uint8_t digest[32]);
int  xnusu_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len);
void xnusu_bytes_to_hex(const uint8_t *in, size_t in_len, char *out);
bool xnusu_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len);

/* --- policy.c --- */
bool xnusu_path_is_canonical_abs(const char *path);
bool xnusu_rule_exec_path_valid(const char *path, uint8_t match_mode);
bool xnusu_path_matches_rule_exec(const char *rule_path, const char *caller_path, uint8_t match_mode);
void xnusu_policy_init(xnusu_policy_table_t *tbl);
void xnusu_sessions_init(xnusu_session_table_t *st);

int  xnusu_policy_validate_rule(const xnusu_allow_rule_t *rule);
int  xnusu_policy_upsert_rule(xnusu_policy_table_t *tbl, const xnusu_allow_rule_t *rule);
int  xnusu_policy_remove_rule(xnusu_policy_table_t *tbl, uint32_t rule_id);
const xnusu_allow_rule_t *xnusu_policy_match_caller(
    const xnusu_policy_table_t *tbl,
    const xnusu_caller_id_t *caller);

int  xnusu_policy_authorize_root(
    const xnusu_policy_table_t *tbl,
    xnusu_session_table_t *sessions,
    const xnusu_caller_id_t *caller,
    uint32_t requested_profile,
    bool safe_mode,
    xnusu_allow_rule_t *out_rule,
    uint32_t *out_granted_profile);

bool xnusu_policy_should_inject_loader(
    const xnusu_policy_table_t *tbl,
    const xnusu_caller_id_t *caller,
    bool safe_mode,
    bool has_matching_tweak,
    uint32_t *out_rule_id,
    uint32_t *out_profile);

const xnusu_session_t *xnusu_session_find(
    const xnusu_session_table_t *sessions,
    uint32_t pid,
    uint32_t pidversion);
int  xnusu_session_revoke(
    xnusu_session_table_t *sessions,
    uint32_t pid,
    uint32_t pidversion);
uint32_t xnusu_session_count_active(const xnusu_session_table_t *sessions);
bool xnusu_session_check_capability(
    const xnusu_session_table_t *sessions,
    uint32_t pid,
    uint32_t pidversion,
    uint32_t cap_flag);

/* --- overlay.c --- */
void xnusu_overlay_init(xnusu_overlay_table_t *tbl);
int  xnusu_overlay_validate_rule(const xnusu_overlay_rule_t *rule);
int  xnusu_overlay_add_rule(xnusu_overlay_table_t *tbl, const xnusu_overlay_rule_t *rule);
int  xnusu_overlay_remove_module(xnusu_overlay_table_t *tbl, const char *module_id);
bool xnusu_overlay_lookup(
    const xnusu_overlay_table_t *tbl,
    const char *virtual_path,
    uint32_t caller_rule_id,
    uint32_t caller_profile,
    bool is_system_proc,
    bool safe_mode,
    char out_real_path[XNUSU_PATH_MAX],
    bool *out_is_whiteout);
bool xnusu_overlay_is_hidden_path(const char *path);
uint64_t xnusu_overlay_bloom_bit(const char *path);
uint64_t xnusu_overlay_bloom_build(const xnusu_overlay_table_t *tbl);

/* --- module.c --- */
bool xnusu_module_id_valid(const char *id);
int  xnusu_module_parse_prop(const char *text, size_t len, xnusu_module_meta_t *out);
bool xnusu_module_is_active(const xnusu_module_meta_t *meta, bool safe_mode);
void xnusu_module_plan_flags(xnusu_module_meta_t *meta, bool has_disable, bool has_remove, bool has_update);
bool xnusu_tweak_filter_matches(
    const xnusu_tweak_filter_t *filter,
    const char *bundle_id,
    const char *exec_name);
int  xnusu_tweak_filter_parse_simple(const char *plist_xml, size_t len, xnusu_tweak_filter_t *out);
void xnusu_tweak_init(xnusu_tweak_table_t *tbl);
int  xnusu_tweak_validate_rule(const xnusu_tweak_rule_t *rule);
int  xnusu_tweak_add_rule(xnusu_tweak_table_t *tbl, const xnusu_tweak_rule_t *rule);
int  xnusu_tweak_add_from_filter(xnusu_tweak_table_t *tbl, const char *module_id, const xnusu_tweak_filter_t *filter);
bool xnusu_tweak_table_matches(const xnusu_tweak_table_t *tbl, const char *bundle_or_sid, const char *exec_name);

/* --- recovery.c --- */
void xnusu_recovery_init(xnusu_recovery_state_t *st);
void xnusu_recovery_begin_boot(xnusu_recovery_state_t *st, bool boot_arg_safe, bool manual_safe_file);
void xnusu_recovery_mark_boot_completed(xnusu_recovery_state_t *st);
void xnusu_recovery_set_manual_safe_mode(xnusu_recovery_state_t *st, bool enable, xnusu_safe_reason_t reason);
bool xnusu_recovery_modules_allowed(const xnusu_recovery_state_t *st);

/* --- config.c --- */
int xnusu_encode_allowlist(const xnusu_policy_table_t *tbl, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_allowlist(const uint8_t *buf, size_t len, xnusu_policy_table_t *out_tbl);

int xnusu_encode_overlays(const xnusu_overlay_table_t *tbl, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_overlays(const uint8_t *buf, size_t len, xnusu_overlay_table_t *out_tbl);

int xnusu_encode_tweaks(const xnusu_tweak_table_t *tbl, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_tweaks(const uint8_t *buf, size_t len, xnusu_tweak_table_t *out_tbl);

int xnusu_encode_recovery_state(const xnusu_recovery_state_t *st, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_recovery_state(const uint8_t *buf, size_t len, xnusu_recovery_state_t *out_st);

int xnusu_encode_ports(const xnusu_port_table_t *tbl, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_ports(const uint8_t *buf, size_t len, xnusu_port_table_t *out_tbl);

int xnusu_encode_hide_procs(const xnusu_hide_proc_table_t *tbl, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_hide_procs(const uint8_t *buf, size_t len, xnusu_hide_proc_table_t *out_tbl);

int xnusu_encode_hide_sysctls(const xnusu_hide_sysctl_table_t *tbl, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_hide_sysctls(const uint8_t *buf, size_t len, xnusu_hide_sysctl_table_t *out_tbl);
int xnusu_encode_hw_spoof(const xnusu_hw_spoof_cfg_t *cfg, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_hw_spoof(const uint8_t *buf, size_t len, xnusu_hw_spoof_cfg_t *out_cfg);
int xnusu_encode_roothide(const xnusu_roothide_cfg_t *cfg, uint8_t **out_buf, size_t *out_len);
int xnusu_decode_roothide(const uint8_t *buf, size_t len, xnusu_roothide_cfg_t *out_cfg);

/* --- stealth.c --- */
bool xnusu_is_loopback_v4(const uint8_t ip[4]);
bool xnusu_is_loopback_v6(const uint8_t ip[16]);
bool xnusu_sysctl_name_valid(const char *name);
bool xnusu_is_third_party_app_path(const char *exec_path);

void xnusu_port_init(xnusu_port_table_t *tbl);
int  xnusu_port_validate_rule(const xnusu_port_rule_t *rule);
int  xnusu_port_add_rule(xnusu_port_table_t *tbl, const xnusu_port_rule_t *rule);
int  xnusu_port_remove_index(xnusu_port_table_t *tbl, uint32_t idx);
int  xnusu_port_remove_module(xnusu_port_table_t *tbl, const char *module_id);
bool xnusu_port_table_matches(
    const xnusu_port_table_t *tbl,
    bool safe_mode,
    bool caller_exempt,
    bool caller_third_party,
    uint32_t caller_rule_id,
    uint8_t proto,
    uint16_t port_host,
    bool is_v6,
    const uint8_t addr_bytes[16]);

void xnusu_hide_proc_init(xnusu_hide_proc_table_t *tbl);
int  xnusu_hide_proc_validate_rule(const xnusu_hide_proc_rule_t *rule);
int  xnusu_hide_proc_add_rule(xnusu_hide_proc_table_t *tbl, const xnusu_hide_proc_rule_t *rule);
int  xnusu_hide_proc_remove_index(xnusu_hide_proc_table_t *tbl, uint32_t idx);
int  xnusu_hide_proc_remove_module(xnusu_hide_proc_table_t *tbl, const char *module_id);
bool xnusu_hide_proc_table_matches(
    const xnusu_hide_proc_table_t *tbl,
    bool safe_mode,
    bool caller_exempt,
    bool caller_third_party,
    uint32_t caller_rule_id,
    uint32_t target_pid,
    const char *target_comm);

void xnusu_hide_sysctl_init(xnusu_hide_sysctl_table_t *tbl);
int  xnusu_hide_sysctl_validate_rule(const xnusu_hide_sysctl_rule_t *rule);
int  xnusu_hide_sysctl_add_rule(xnusu_hide_sysctl_table_t *tbl, const xnusu_hide_sysctl_rule_t *rule);
int  xnusu_hide_sysctl_remove_index(xnusu_hide_sysctl_table_t *tbl, uint32_t idx);
int  xnusu_hide_sysctl_remove_module(xnusu_hide_sysctl_table_t *tbl, const char *module_id);
bool xnusu_hide_sysctl_table_matches(
    const xnusu_hide_sysctl_table_t *tbl,
    bool safe_mode,
    bool caller_exempt,
    bool caller_third_party,
    uint32_t caller_rule_id,
    const char *sysctl_name);

int xnusu_port_cfg_parse_json(
    const char *json,
    size_t len,
    const char *module_id,
    bool *out_enabled,
    xnusu_port_table_t *out_tbl);

/* --- hw_spoof.c --- */
void xnusu_hw_spoof_init(xnusu_hw_spoof_cfg_t *cfg);
size_t xnusu_hw_preset_count(void);
const xnusu_hw_preset_t *xnusu_hw_preset_at(size_t idx);
const xnusu_hw_preset_t *xnusu_hw_preset_find(const char *preset_id_or_machine);
int  xnusu_hw_spoof_apply_preset(xnusu_hw_spoof_cfg_t *cfg, const char *preset_id_or_machine);
int  xnusu_hw_spoof_validate(const xnusu_hw_spoof_cfg_t *cfg);
int  xnusu_hw_spoof_add_gpu_app(xnusu_hw_spoof_cfg_t *cfg, const char *app_id);
int  xnusu_hw_spoof_del_gpu_app(xnusu_hw_spoof_cfg_t *cfg, const char *app_id);
bool xnusu_hw_spoof_gpu_app_matches(const xnusu_hw_spoof_cfg_t *cfg, const char *signing_id, const char *comm);
int  xnusu_hw_spoof_parse_json(const char *json, size_t len, const char *module_id, xnusu_hw_spoof_cfg_t *out_cfg);
int  xnusu_hw_spoof_format_json(const xnusu_hw_spoof_cfg_t *cfg, char *out, size_t cap);

/* --- root_hide.c --- */
void xnusu_roothide_init(xnusu_roothide_cfg_t *cfg);
void xnusu_roothide_init_default(xnusu_roothide_cfg_t *cfg);
int  xnusu_roothide_validate(const xnusu_roothide_cfg_t *cfg);
int  xnusu_roothide_add_app(xnusu_roothide_cfg_t *cfg, const char *app_id);
int  xnusu_roothide_del_app(xnusu_roothide_cfg_t *cfg, const char *app_id);
int  xnusu_roothide_add_path(xnusu_roothide_cfg_t *cfg, const char *abs_path);
int  xnusu_roothide_del_path(xnusu_roothide_cfg_t *cfg, const char *abs_path);
bool xnusu_roothide_matches_app(const xnusu_roothide_cfg_t *cfg,
                                const char *bundle_or_sid,
                                const char *exec_path,
                                const char *comm);
const char *const *xnusu_roothide_default_procs(size_t *out_count);

/* --- zip.c --- */
typedef struct {
    char     name[XNUSU_PATH_MAX];
    uint32_t mode;        /* Unix mode bits (e.g. 0644 / 0755) */
    uint32_t uncomp_size;
    uint32_t crc32;
    uint16_t method;      /* 0 = stored, 8 = deflate */
} xnusu_zip_entry_info_t;

typedef int (*xnusu_zip_entry_cb_t)(
    const xnusu_zip_entry_info_t *info,
    const uint8_t *data,
    size_t data_len,
    void *ctx);

bool xnusu_zip_path_safe(const char *name);
int  xnusu_zip_extract_cb(
    const uint8_t *zip_data,
    size_t zip_len,
    uint32_t max_entries,
    uint64_t max_single,
    uint64_t max_total,
    xnusu_zip_entry_cb_t cb,
    void *ctx);

typedef struct {
    const char    *name;
    uint32_t       mode;
    const uint8_t *data;
    size_t         len;
} xnusu_zip_build_item_t;

int xnusu_zip_build(
    const xnusu_zip_build_item_t *items,
    size_t count,
    uint8_t **out_buf,
    size_t *out_len);

/* --- macho_info.c --- */
typedef struct {
    bool     has_arm64e;
    bool     has_arm64;
    bool     is_dylib;
    bool     is_executable;
    bool     is_signed;
    bool     min_segalign_16k;
    uint8_t  cs_page_log2; /* e.g. 14 = 16 KiB, 12 = 4 KiB */
    uint8_t  cdhash[XNUSU_CDHASH_LEN];
    char     signing_id[XNUSU_SIGNING_ID_MAX];
    char     team_id[XNUSU_TEAM_ID_MAX];
} xnusu_macho_info_t;

int xnusu_macho_inspect(const uint8_t *buf, size_t len, xnusu_macho_info_t *out);
int xnusu_macho_parse_cs_blob(const uint8_t *sb, size_t sb_len, xnusu_macho_info_t *out);
int xnusu_macho_validate_tweak(const uint8_t *buf, size_t len, bool require_arm64e, char *err_out, size_t err_cap);

/* Low-level LE serialization helpers */
void     xnusu_put_u16_le(uint8_t *p, uint16_t v);
void     xnusu_put_u32_le(uint8_t *p, uint32_t v);
void     xnusu_put_u64_le(uint8_t *p, uint64_t v);
uint16_t xnusu_get_u16_le(const uint8_t *p);
uint32_t xnusu_get_u32_le(const uint8_t *p);
uint64_t xnusu_get_u64_le(const uint8_t *p);

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_CORE_H */
