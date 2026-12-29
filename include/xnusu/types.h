/* SPDX-License-Identifier: MIT
 * Shared portable data types for XnuSU core, daemon, CLI, loader, and kernel subsystem.
 */
#ifndef XNUSU_TYPES_H
#define XNUSU_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    XNUSU_MAX_RULES       = 64,
    XNUSU_MAX_OVERLAYS    = 128,
    XNUSU_MAX_SESSIONS    = 64,
    XNUSU_MAX_MODULES     = 64,
    XNUSU_MAX_TWEAKS      = 128,
    XNUSU_MAX_TWEAK_RULES = 64,
    XNUSU_MAX_K_FILTER    = 4,
    XNUSU_K_FILTER_STR    = 64,
    XNUSU_PATH_MAX        = 256,
    XNUSU_CDHASH_LEN      = 20,
    XNUSU_SIGNING_ID_MAX  = 96,
    XNUSU_TEAM_ID_MAX     = 16,
    XNUSU_NOTE_MAX        = 64,
    XNUSU_MOD_ID_MAX      = 64,
    XNUSU_MOD_NAME_MAX    = 96,
    XNUSU_MOD_VER_MAX     = 32,
    XNUSU_MOD_AUTHOR_MAX  = 64,
    XNUSU_MOD_DESC_MAX    = 160,
    XNUSU_MAX_FILTER_ENTS = 16,
    XNUSU_FILTER_STR_MAX  = 128,
};

typedef enum {
    XNUSU_MATCH_CDHASH     = 0, /* Strict default: CDHash (20 B) + exec_path */
    XNUSU_MATCH_SIGNING_ID = 1, /* Opt-in fallback: Signing ID + exec_path */
    XNUSU_MATCH_TEAM_ID    = 2, /* Opt-in fallback: Team ID + exec_path */
} xnusu_match_mode_t;

/* Granular capability flags granted by an allowlist rule. */
enum {
    XNUSU_PROF_ROOT         = (1u << 0), /* Switch kauth_cred uid/gid to 0 + access XNUSU_ROOT */
    XNUSU_PROF_MODULE_VIEW  = (1u << 1), /* Enable per-process VFS virtual overlay view */
    XNUSU_PROF_TWEAK_INJECT = (1u << 2), /* Allow DYLD_INSERT_LIBRARIES if module tweaks match */
    XNUSU_PROF_FULL_FS      = (1u << 3), /* Opt-in sandbox file access relaxation */
    XNUSU_PROF_NO_SANDBOX   = (1u << 4), /* Opt-in MACF sandbox exemption */
    XNUSU_PROF_PLATFORM_BIN = (1u << 5), /* Opt-in platform binary hint (use sparingly) */
    XNUSU_PROF_MANAGER      = (1u << 6), /* Authorized to manage rules/modules over kctl */
};

#define XNUSU_PROF_DEFAULT_ROOT (XNUSU_PROF_ROOT | XNUSU_PROF_MODULE_VIEW)
#define XNUSU_PROF_ALL_MASK     ((1u << 7) - 1u)

typedef enum {
    XNUSU_SCOPE_MATCHED_RULE = 0, /* Visible only to sessions matching target_rule_id */
    XNUSU_SCOPE_ALL_ALLOWED  = 1, /* Visible to any process with XNUSU_PROF_MODULE_VIEW */
    XNUSU_SCOPE_SYSTEM_PROCS = 2, /* Visible to allowlisted system daemons/apps (/System, /Applications) */
} xnusu_overlay_scope_t;

typedef enum {
    XNUSU_SAFE_NONE         = 0,
    XNUSU_SAFE_MANUAL_FILE  = 1,
    XNUSU_SAFE_BOOT_ARG     = 2,
    XNUSU_SAFE_BOOT_LOOP    = 3,
    XNUSU_SAFE_CORRUPT_DATA = 4,
} xnusu_safe_reason_t;

typedef struct {
    uint32_t rule_id;
    uint8_t  enabled;
    uint8_t  match_mode; /* xnusu_match_mode_t */
    uint16_t reserved;
    uint32_t profile;    /* XNUSU_PROF_* bitmask */
    uint8_t  cdhash[XNUSU_CDHASH_LEN];
    char     exec_path[XNUSU_PATH_MAX];
    char     signing_id[XNUSU_SIGNING_ID_MAX];
    char     team_id[XNUSU_TEAM_ID_MAX];
    char     note[XNUSU_NOTE_MAX];
} xnusu_allow_rule_t;

typedef struct {
    uint32_t pid;
    uint32_t pidversion;
    uint32_t uid;
    uint32_t gid;
    uint8_t  has_cdhash;
    uint8_t  cdhash[XNUSU_CDHASH_LEN];
    char     exec_path[XNUSU_PATH_MAX];
    char     signing_id[XNUSU_SIGNING_ID_MAX];
    char     team_id[XNUSU_TEAM_ID_MAX];
} xnusu_caller_id_t;

typedef struct {
    uint32_t enabled;
    uint32_t is_dir;
    uint32_t is_whiteout;
    uint32_t scope;          /* xnusu_overlay_scope_t */
    uint32_t target_rule_id; /* Used when scope == XNUSU_SCOPE_MATCHED_RULE */
    int32_t  priority;       /* Higher wins on identical virtual_path */
    char     module_id[XNUSU_MOD_ID_MAX];
    char     virtual_path[XNUSU_PATH_MAX];
    char     real_path[XNUSU_PATH_MAX];
} xnusu_overlay_rule_t;

typedef struct {
    uint8_t  active;
    uint8_t  root_active;
    uint16_t reserved;
    uint32_t pid;
    uint32_t pidversion;
    uint32_t rule_id;
    uint32_t granted_profile;
    uint64_t created_seq;
} xnusu_session_t;

typedef struct {
    uint32_t rule_count;
    uint32_t generation;
    xnusu_allow_rule_t rules[XNUSU_MAX_RULES];
} xnusu_policy_table_t;

typedef struct {
    uint32_t rule_count;
    uint32_t generation;
    xnusu_overlay_rule_t rules[XNUSU_MAX_OVERLAYS];
} xnusu_overlay_table_t;

typedef struct {
    uint64_t next_seq;
    xnusu_session_t slots[XNUSU_MAX_SESSIONS];
} xnusu_session_table_t;

enum {
    XNUSU_MOD_FLAG_DISABLED      = (1u << 0),
    XNUSU_MOD_FLAG_REMOVE        = (1u << 1),
    XNUSU_MOD_FLAG_UPDATE        = (1u << 2),
    XNUSU_MOD_FLAG_OVERLAY       = (1u << 3),
    XNUSU_MOD_FLAG_TWEAKS        = (1u << 4),
    XNUSU_MOD_FLAG_POST_FS_DATA  = (1u << 5),
    XNUSU_MOD_FLAG_SERVICE       = (1u << 6),
    XNUSU_MOD_FLAG_BOOT_COMPLETE = (1u << 7),
    XNUSU_MOD_FLAG_CUSTOMIZE     = (1u << 8),
    XNUSU_MOD_FLAG_UNINSTALL     = (1u << 9),
    XNUSU_MOD_FLAG_ACTION        = (1u << 10),
    XNUSU_MOD_FLAG_WEBROOT       = (1u << 11),
};

#define XNUSU_MAX_ZIP_BYTES        (16u * 1024u * 1024u)
#define XNUSU_MAX_ZIP_ENTRIES      512u
#define XNUSU_MAX_ZIP_SINGLE_FILE  (32u * 1024u * 1024u)
#define XNUSU_MAX_ZIP_UNCOMPRESSED (64u * 1024u * 1024u)
#define XNUSU_BLOB_CHUNK_MAX       (48u * 1024u)
#define XNUSU_RPC_META_MAX         128u
#define XNUSU_RPC_INLINE_MAX       (48u * 1024u)
#define XNUSU_RPC_QUEUE_CAP        8u

typedef struct {
    char     id[XNUSU_MOD_ID_MAX];
    char     name[XNUSU_MOD_NAME_MAX];
    char     version[XNUSU_MOD_VER_MAX];
    uint32_t version_code;
    char     author[XNUSU_MOD_AUTHOR_MAX];
    char     description[XNUSU_MOD_DESC_MAX];
    char     update_json[XNUSU_PATH_MAX];
    uint32_t flags; /* XNUSU_MOD_FLAG_* */
} xnusu_module_meta_t;

typedef struct {
    uint32_t bundle_count;
    uint32_t exec_count;
    uint8_t  require_all;
    uint8_t  has_classes;
    char     bundles[XNUSU_MAX_FILTER_ENTS][XNUSU_FILTER_STR_MAX];
    char     execs[XNUSU_MAX_FILTER_ENTS][XNUSU_FILTER_STR_MAX];
} xnusu_tweak_filter_t;

/* Compact kernel-pushed tweak filter rule (<= 588 B/record, 64 rules < 38 KiB). */
typedef struct {
    uint8_t  enabled;
    uint8_t  require_all;
    uint8_t  has_classes;
    uint8_t  reserved;
    uint32_t bundle_count;
    uint32_t exec_count;
    char     module_id[XNUSU_MOD_ID_MAX];
    char     bundles[XNUSU_MAX_K_FILTER][XNUSU_K_FILTER_STR];
    char     execs[XNUSU_MAX_K_FILTER][XNUSU_K_FILTER_STR];
} xnusu_tweak_rule_t;

typedef struct {
    uint32_t rule_count;
    uint32_t generation;
    xnusu_tweak_rule_t rules[XNUSU_MAX_TWEAK_RULES];
} xnusu_tweak_table_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t boot_attempts;
    uint32_t safe_mode_active;
    uint32_t safe_mode_reason; /* xnusu_safe_reason_t */
    uint32_t reserved;
    uint64_t last_boot_completed_seq;
    uint64_t config_generation;
} xnusu_recovery_state_t;

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_TYPES_H */
