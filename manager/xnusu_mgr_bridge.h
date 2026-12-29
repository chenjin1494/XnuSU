/* SPDX-License-Identifier: MIT
 * Thin C bridge exposing XnuSU kernel control and read-only diagnostics to SwiftUI.
 * Reuses XnuSU/core and XnuSU/daemon/kctl_client.c directly with zero protocol duplication.
 */
#ifndef XNUSU_MGR_BRIDGE_H
#define XNUSU_MGR_BRIDGE_H

#include <stdint.h>
#include <stddef.h>
#include "xnusu/types.h"
#include "xnusu/protocol.h"
#include "xnusu/paths.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int32_t  rc;
    int32_t  os_errno;
    int32_t  open_stage;
    uint32_t proto_version;
    uint32_t enabled;
    uint32_t safe_mode_active;
    uint32_t safe_mode_reason;
    uint32_t boot_attempts;
    uint32_t rule_count;
    uint32_t overlay_count;
    uint32_t session_count;
    uint64_t grant_count;
    uint64_t deny_count;
    uint64_t inject_count;
    uint64_t overlay_hit_count;
} xnusu_mgr_status_t;

typedef struct {
    uint32_t rule_id;
    uint8_t  enabled;
    uint8_t  match_mode;
    uint32_t profile;
    char     cdhash_hex[XNUSU_CDHASH_LEN * 2 + 1];
    char     exec_path[XNUSU_PATH_MAX];
    char     signing_id[XNUSU_SIGNING_ID_MAX];
    char     team_id[XNUSU_TEAM_ID_MAX];
    char     note[XNUSU_NOTE_MAX];
} xnusu_mgr_rule_t;

typedef struct {
    uint32_t enabled;
    uint32_t is_dir;
    uint32_t is_whiteout;
    uint32_t scope;
    uint32_t target_rule_id;
    int32_t  priority;
    char     module_id[XNUSU_MOD_ID_MAX];
    char     virtual_path[XNUSU_PATH_MAX];
    char     real_path[XNUSU_PATH_MAX];
} xnusu_mgr_overlay_t;

typedef struct {
    uint8_t  enabled;
    uint8_t  require_all;
    uint8_t  has_classes;
    uint32_t bundle_count;
    uint32_t exec_count;
    char     module_id[XNUSU_MOD_ID_MAX];
    char     bundles[XNUSU_MAX_K_FILTER][XNUSU_K_FILTER_STR];
    char     execs[XNUSU_MAX_K_FILTER][XNUSU_K_FILTER_STR];
} xnusu_mgr_tweak_t;

typedef struct {
    char     id[XNUSU_MOD_ID_MAX];
    char     name[XNUSU_MOD_NAME_MAX];
    char     version[XNUSU_MOD_VER_MAX];
    uint32_t version_code;
    char     author[XNUSU_MOD_AUTHOR_MAX];
    char     description[XNUSU_MOD_DESC_MAX];
    char     update_json[XNUSU_PATH_MAX];
    uint32_t flags;
    uint8_t  disabled;
    uint8_t  remove_pending;
} xnusu_mgr_module_t;

typedef struct {
    xnusu_mgr_status_t  status;
    int32_t             allow_rc;
    uint32_t            rules_gen;
    uint32_t            rules_count;
    xnusu_mgr_rule_t    rules[XNUSU_MAX_RULES];
    int32_t             overlay_rc;
    uint32_t            overlays_gen;
    uint32_t            overlays_count;
    xnusu_mgr_overlay_t overlays[XNUSU_MAX_OVERLAYS];
    int32_t             tweak_rc;
    uint32_t            tweaks_gen;
    uint32_t            tweaks_count;
    xnusu_mgr_tweak_t   tweaks[XNUSU_MAX_TWEAK_RULES];
    int32_t             diag_rc;
    char                diag_text[2048];
    int32_t             klog_rc;
    char               *klog_text;
    size_t              klog_cap;
    int32_t             mods_rc;
    int32_t             mods_errno;
    uint32_t            mods_count;
    xnusu_mgr_module_t  mods[XNUSU_MAX_MODULES];
    int32_t             bootargs_rc;
    int32_t             bootargs_errno;
    char                bootargs_text[1024];
    int32_t             filelog_rc;
    int32_t             filelog_errno;
    char               *filelog_text;
    size_t              filelog_cap;
    char                self_exec[512];
    uint32_t            self_uid;
    uint32_t            self_gid;
    uint32_t            self_pid;
    uint32_t            pending_mod_actions;
} xnusu_mgr_snapshot_t;

/* Single-connection snapshot fetch (reuses one PF_SYSTEM socket per refresh). */
void    xnusu_mgr_fetch_all(xnusu_mgr_snapshot_t *snap);
int32_t xnusu_mgr_upsert_rule(const xnusu_mgr_rule_t *rule, int32_t *out_errno);
int32_t xnusu_mgr_delete_rule(uint32_t rule_id, int32_t *out_errno);
int32_t xnusu_mgr_set_safe_mode(int32_t enable, uint32_t reason, int32_t *out_errno);
int32_t xnusu_mgr_queue_mod_action(const char *module_id, uint32_t action, int32_t *out_errno);
int32_t xnusu_mgr_install_zip(
    const uint8_t *zip_data,
    size_t zip_len,
    char *out_json,
    size_t out_json_cap,
    int32_t *out_errno);
int32_t xnusu_mgr_rpc_exec(
    uint32_t op,
    const char *meta,
    const uint8_t *req_data,
    size_t req_len,
    int32_t timeout_ms,
    char *out_inline,
    size_t out_inline_cap,
    uint32_t *out_dn_tid,
    int32_t *out_exit_code,
    int32_t *out_err_code,
    int32_t *out_errno);
int32_t xnusu_mgr_blob_download(
    uint32_t transfer_id,
    uint8_t **out_data,
    size_t *out_len,
    int32_t *out_errno);
void xnusu_mgr_free_buf(uint8_t *ptr);

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_MGR_BRIDGE_H */
