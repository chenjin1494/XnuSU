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
    XNUSU_MAX_PORT_RULES  = 64,
    XNUSU_MAX_HIDE_PROCS  = 64,
    XNUSU_MAX_HIDE_SYSCTLS = 64,
    XNUSU_PROC_COMM_MAX   = 32,
    XNUSU_SYSCTL_NAME_MAX = 64,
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
    XNUSU_PROF_NET_EXEMPT   = (1u << 7), /* Exempt from kernel port/proc/sysctl stealth hiding */
};

#define XNUSU_PROF_DEFAULT_ROOT (XNUSU_PROF_ROOT | XNUSU_PROF_MODULE_VIEW)
#define XNUSU_PROF_ALL_MASK     ((1u << 8) - 1u)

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

typedef enum {
    XNUSU_STEALTH_ALL_NON_EXEMPT = 0, /* Apply to every process except uid=0 / NET_EXEMPT */
    XNUSU_STEALTH_THIRD_PARTY    = 1, /* Apply only to /private/var/containers/Bundle/Application/ */
    XNUSU_STEALTH_MATCHED_RULE   = 2, /* Apply only to sessions/callers matching target_rule_id */
} xnusu_stealth_scope_t;

typedef enum {
    XNUSU_PROTO_TCP  = 1,
    XNUSU_PROTO_UDP  = 2,
    XNUSU_PROTO_BOTH = 3,
} xnusu_port_proto_t;

typedef enum {
    XNUSU_ADDR_LOOPBACK = 0, /* 127.0.0.0/8, ::1, ::ffff:127.0.0.0/104 */
    XNUSU_ADDR_ANY      = 1, /* Any IPv4 / IPv6 destination address */
} xnusu_port_addr_scope_t;

typedef struct {
    uint8_t  enabled;
    uint8_t  proto;          /* xnusu_port_proto_t */
    uint8_t  addr_scope;     /* xnusu_port_addr_scope_t */
    uint8_t  scope;          /* xnusu_stealth_scope_t */
    uint16_t port_start;     /* Host byte order, 1..65535 */
    uint16_t port_end;       /* Host byte order, port_start..65535 */
    uint32_t target_rule_id; /* Used when scope == XNUSU_STEALTH_MATCHED_RULE */
    uint32_t reserved;
    char     module_id[XNUSU_MOD_ID_MAX]; /* Optional owning module id or "cli" */
} xnusu_port_rule_t;

typedef struct {
    uint32_t rule_count;
    uint32_t generation;
    xnusu_port_rule_t rules[XNUSU_MAX_PORT_RULES];
} xnusu_port_table_t;

typedef struct {
    uint8_t  enabled;
    uint8_t  match_pid;      /* 1 = match exact pid, 0 = match comm */
    uint8_t  scope;          /* xnusu_stealth_scope_t */
    uint8_t  reserved;
    uint32_t pid;
    uint32_t target_rule_id;
    char     comm[XNUSU_PROC_COMM_MAX];
    char     module_id[XNUSU_MOD_ID_MAX];
} xnusu_hide_proc_rule_t;

typedef struct {
    uint32_t rule_count;
    uint32_t generation;
    xnusu_hide_proc_rule_t rules[XNUSU_MAX_HIDE_PROCS];
} xnusu_hide_proc_table_t;

typedef struct {
    uint8_t  enabled;
    uint8_t  is_prefix;      /* 1 = match exact name or "name.*" subtree */
    uint8_t  scope;          /* xnusu_stealth_scope_t */
    uint8_t  reserved;
    uint32_t target_rule_id;
    char     name[XNUSU_SYSCTL_NAME_MAX];
    char     module_id[XNUSU_MOD_ID_MAX];
} xnusu_hide_sysctl_rule_t;

typedef struct {
    uint32_t rule_count;
    uint32_t generation;
    xnusu_hide_sysctl_rule_t rules[XNUSU_MAX_HIDE_SYSCTLS];
} xnusu_hide_sysctl_table_t;

/* Hardware spoofing feature flags (HW-01..HW-34 zero-injection layer + NativeMetal). */
enum {
    XNUSU_HW_F_IDENTITY     = (1u << 0), /* hw.machine, hw.model */
    XNUSU_HW_F_CPU_MEM      = (1u << 1), /* hw.memsize, ncpu, physicalcpu, logicalcpu, perflevel0/1 */
    XNUSU_HW_F_CACHE        = (1u << 2), /* hw.cachelinesize, l1i, l1d, l2, pagesize */
    XNUSU_HW_F_ISA          = (1u << 3), /* hw.optional.neon & hw.optional.arm.FEAT_* */
    XNUSU_HW_F_DARWIN_VER   = (1u << 4), /* kern.osrelease, kern.version, optional kern.osversion */
    XNUSU_HW_F_IOKIT        = (1u << 5), /* IOUserClient compatible/model/manufacturer/platform-name/boot-args */
    XNUSU_HW_F_STORAGE_TIER = (1u << 6), /* optional munge_statfs data volume capacity tier */
    XNUSU_HW_F_GPU_NAME     = (1u << 7), /* NativeMetal MTLDevice name/productName/vendorName */
    XNUSU_HW_F_GPU_FAMILY   = (1u << 8), /* NativeMetal supportsFamily: for gpu_family_apps allowlist */
    XNUSU_HW_F_CLOCK_SYNC   = (1u << 9), /* ARM64 per-proc CNTKCTL_EL1 trap + CNTFRQ/CNTVCT 24MHz sync (HW-04) */
    XNUSU_HW_F_ALL_MASK     = ((1u << 10) - 1u),
    XNUSU_HW_F_DEFAULT_SAFE = (XNUSU_HW_F_IDENTITY | XNUSU_HW_F_CPU_MEM | XNUSU_HW_F_CACHE |
                               XNUSU_HW_F_ISA | XNUSU_HW_F_DARWIN_VER | XNUSU_HW_F_IOKIT |
                               XNUSU_HW_F_GPU_NAME),
};

enum {
    XNUSU_ISA_NEON    = (1u << 0),
    XNUSU_ISA_AES     = (1u << 1),
    XNUSU_ISA_SHA1    = (1u << 2),
    XNUSU_ISA_SHA256  = (1u << 3),
    XNUSU_ISA_SHA3    = (1u << 4),
    XNUSU_ISA_FP16    = (1u << 5),
    XNUSU_ISA_BF16    = (1u << 6),
    XNUSU_ISA_DOTPROD = (1u << 7),
    XNUSU_ISA_CRC32   = (1u << 8),
    XNUSU_ISA_PAUTH   = (1u << 9),
    XNUSU_ISA_BTI     = (1u << 10),
    XNUSU_ISA_ALL     = ((1u << 11) - 1u),
};

#define XNUSU_HW_MAX_GPU_FAM_APPS 16u
#define XNUSU_HW_GPU_APP_STR_MAX  64u
#define XNUSU_HW_GPU_PROFILE_VER  1u

enum {
    XNUSU_HW_GPU_PROF_NAME   = (1u << 0),
    XNUSU_HW_GPU_PROF_FAMILY = (1u << 1),
};

typedef struct {
    uint8_t  enabled;
    uint8_t  scope;              /* xnusu_stealth_scope_t; default THIRD_PARTY */
    uint16_t reserved0;
    uint32_t target_rule_id;     /* used when scope == XNUSU_STEALTH_MATCHED_RULE */
    uint32_t flags;              /* XNUSU_HW_F_* */
    uint32_t isa_mask;           /* XNUSU_ISA_* */
    uint64_t memsize;            /* visible RAM bytes */
    uint32_t ncpu;
    uint32_t p_cores;
    uint32_t e_cores;
    uint32_t cacheline;
    uint32_t pagesize;
    uint32_t l1i_bytes;
    uint32_t l1d_bytes;
    uint32_t l2_bytes;
    uint32_t storage_tier_gb;    /* 0 = disabled, or 128/256/512/1024/2048 */
    uint32_t gpu_family;         /* 0 or 2..10 */
    uint32_t gpu_family_app_count;
    uint32_t generation;
    char     preset_id[32];
    char     hw_machine[32];
    char     hw_model[32];
    char     hw_platform[16];
    char     osrelease[32];
    char     osversion[32];
    char     kern_version[192];
    char     gpu_name[64];
    char     gpu_product[64];
    char     gpu_vendor[32];
    char     module_id[XNUSU_MOD_ID_MAX];
    char     gpu_family_apps[XNUSU_HW_MAX_GPU_FAM_APPS][XNUSU_HW_GPU_APP_STR_MAX];
} xnusu_hw_spoof_cfg_t;

typedef struct {
    uint32_t version;            /* XNUSU_HW_GPU_PROFILE_VER (1) */
    uint32_t flags;              /* XNUSU_HW_GPU_PROF_* */
    uint32_t max_apple_family;   /* 0 or 2..10 */
    uint32_t reserved;
    char     gpu_name[64];
    char     gpu_product[64];
    char     gpu_vendor[32];
} xnusu_hw_gpu_profile_t;

typedef struct {
    const char *preset_id;
    const char *marketing_name;
    const char *soc;
    const char *hw_machine;
    const char *hw_model;
    const char *hw_platform;
    const char *osrelease;
    const char *kern_version;
    uint64_t    memsize;
    uint32_t    ncpu;
    uint32_t    p_cores;
    uint32_t    e_cores;
    uint32_t    cacheline;
    uint32_t    pagesize;
    uint32_t    l1i_bytes;
    uint32_t    l1d_bytes;
    uint32_t    l2_bytes;
    uint32_t    isa_mask;
    uint32_t    default_storage_gb;
    uint32_t    gpu_family;
    const char *gpu_name;
    const char *gpu_product;
    const char *gpu_vendor;
} xnusu_hw_preset_t;

/* Root-hide feature flags (EnvCheck JB-01..JB-12 zero-injection layer; JB-08 handled by port-hide). */
enum {
    XNUSU_RH_F_HIDE_PATHS     = (1u << 0), /* JB-01..04 & JB-11 sshd_config (VFS ENOENT, svc-consistent) */
    XNUSU_RH_F_HIDE_MOUNTS    = (1u << 1), /* JB-05 getfsstat/statfs filter bindfs/unionfs/overlay/jb */
    XNUSU_RH_F_SSV_SNAPSHOT   = (1u << 2), /* JB-05 + OS-01 align '/' f_mntfromname to Apple SSV snapshot */
    XNUSU_RH_F_CLEAN_ENVIRON  = (1u << 3), /* JB-06 strip DYLD_/JB/SSH/THEOS/PROCURSUS env on exec */
    XNUSU_RH_F_LS_GUARD       = (1u << 4), /* JB-09 mask residual appsync CS_PLATFORM_BINARY -> lsd guard */
    XNUSU_RH_F_HIDE_HOSTS     = (1u << 5), /* JB-11 opt-in mask /etc/hosts with EACCES (default OFF) */
    XNUSU_RH_F_STRICT_PROC    = (1u << 6), /* JB-12 opt-in force KERN_PROC_ALL EPERM (default OFF) */
    XNUSU_RH_F_ALL_MASK       = ((1u << 7) - 1u),
    XNUSU_RH_F_DEFAULT_SAFE   = (XNUSU_RH_F_HIDE_PATHS | XNUSU_RH_F_HIDE_MOUNTS |
                                 XNUSU_RH_F_SSV_SNAPSHOT | XNUSU_RH_F_CLEAN_ENVIRON |
                                 XNUSU_RH_F_LS_GUARD),
};

typedef enum {
    XNUSU_RH_APPMODE_ALL_THIRD_PARTY = 0, /* All third-party apps except app_list[] exclusions */
    XNUSU_RH_APPMODE_DENYLIST_ONLY   = 1, /* Only third-party apps matching app_list[] (DenyList) */
} xnusu_roothide_app_mode_t;

#define XNUSU_RH_MAX_APPS          32u
#define XNUSU_RH_APP_STR_MAX       64u
#define XNUSU_RH_MAX_CUSTOM_PATHS  32u
#define XNUSU_RH_PATH_STR_MAX      128u
#define XNUSU_RH_SSV_STR_MAX       128u

#define XNUSU_RH_DEFAULT_SSV_FROM \
    "com.apple.os.update-6A8F4E2B19C0D73A5B2E8F1C4093A7D6E5C1B824F3A90D72C6E4B185A3F9D012@/dev/disk5s1"

typedef struct {
    uint8_t  enabled;
    uint8_t  app_mode;           /* xnusu_roothide_app_mode_t */
    uint8_t  app_count;          /* 0..XNUSU_RH_MAX_APPS */
    uint8_t  custom_path_count;  /* 0..XNUSU_RH_MAX_CUSTOM_PATHS */
    uint32_t flags;              /* XNUSU_RH_F_* */
    uint32_t generation;
    uint32_t reserved;
    char     ssv_snapshot_from[XNUSU_RH_SSV_STR_MAX];
    char     module_id[XNUSU_MOD_ID_MAX];
    char     app_list[XNUSU_RH_MAX_APPS][XNUSU_RH_APP_STR_MAX];
    char     custom_paths[XNUSU_RH_MAX_CUSTOM_PATHS][XNUSU_RH_PATH_STR_MAX];
} xnusu_roothide_cfg_t;

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_TYPES_H */
