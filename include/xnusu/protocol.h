/* SPDX-License-Identifier: MIT
 * Binary wire protocol for PF_SYSTEM (SYSPROTO_CONTROL) socket org.unixnu.xnusu.
 * All multi-byte integers are explicitly encoded/decoded as little-endian.
 */
#ifndef XNUSU_PROTOCOL_H
#define XNUSU_PROTOCOL_H

#include "xnusu/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define XNUSU_PROTO_MAGIC   0x58535531u /* "XSU1" */
#define XNUSU_PROTO_VERSION 1u
#define XNUSU_HDR_BYTES     24u
#define XNUSU_MAX_PAYLOAD   (64u * 1024u)

typedef enum {
    XNUSU_CMD_STATUS              = 1,
    XNUSU_CMD_GRANT_ROOT          = 2,
    XNUSU_CMD_REVOKE_ROOT         = 3,
    XNUSU_CMD_SET_ALLOWLIST       = 4,
    XNUSU_CMD_GET_ALLOWLIST       = 5,
    XNUSU_CMD_SET_OVERLAYS        = 6,
    XNUSU_CMD_GET_OVERLAYS        = 7,
    XNUSU_CMD_SET_SAFE_MODE       = 8,
    XNUSU_CMD_MARK_BOOT_COMPLETED = 9,
    XNUSU_CMD_QUERY_INJECT        = 10,
    XNUSU_CMD_SET_TWEAK_FILTERS   = 11,
    XNUSU_CMD_GET_TWEAK_FILTERS   = 12,
    XNUSU_CMD_GET_DIAG            = 13,
    XNUSU_CMD_GET_LOG             = 14,
    XNUSU_CMD_SET_LOG             = 15,
    XNUSU_CMD_QUEUE_MOD_ACTION    = 16,
    XNUSU_CMD_POP_MOD_ACTION      = 17,
    XNUSU_CMD_GET_SYNC_STATE      = 18,
    XNUSU_CMD_RPC_SUBMIT          = 19,
    XNUSU_CMD_RPC_POP             = 20,
    XNUSU_CMD_RPC_COMPLETE        = 21,
    XNUSU_CMD_RPC_FETCH           = 22,
    XNUSU_CMD_BLOB_PUT_CHUNK      = 23,
    XNUSU_CMD_BLOB_GET_CHUNK      = 24,
    XNUSU_CMD_SET_PORTS           = 25,
    XNUSU_CMD_GET_PORTS           = 26,
    XNUSU_CMD_SET_HIDE_PROCS      = 27,
    XNUSU_CMD_GET_HIDE_PROCS      = 28,
    XNUSU_CMD_SET_HIDE_SYSCTL     = 29,
    XNUSU_CMD_GET_HIDE_SYSCTL     = 30,
    XNUSU_CMD_SET_HWSPOOF         = 31,
    XNUSU_CMD_GET_HWSPOOF         = 32,
    XNUSU_CMD_SET_ROOTHIDE        = 33,
    XNUSU_CMD_GET_ROOTHIDE        = 34,
} xnusu_cmd_t;

typedef enum {
    XNUSU_ERR_OK            = 0,
    XNUSU_ERR_DENIED        = 1,
    XNUSU_ERR_INVALID       = 2,
    XNUSU_ERR_BAD_VERSION   = 3,
    XNUSU_ERR_NOT_FOUND     = 4,
    XNUSU_ERR_FULL          = 5,
    XNUSU_ERR_SAFE_MODE     = 6,
    XNUSU_ERR_STALE_SESSION = 7,
    XNUSU_ERR_DISABLED      = 8,
    XNUSU_ERR_IO            = 9,
    XNUSU_ERR_INTERNAL      = 10,
} xnusu_err_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint16_t cmd;
    uint16_t flags;       /* Response carries xnusu_err_t in flags */
    uint32_t seq;
    uint32_t payload_len;
    uint32_t crc32;       /* CRC-32 (IEEE) of payload bytes; 0 when payload_len == 0 */
} xnusu_msg_hdr_t;

typedef struct {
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
} xnusu_status_resp_t;

typedef struct {
    uint32_t target_uid;
    uint32_t target_gid;
    uint32_t requested_profile;
    uint32_t reserved;
} xnusu_grant_req_t;

typedef struct {
    uint32_t granted_profile;
    uint32_t rule_id;
    uint32_t pid;
    uint32_t pidversion;
} xnusu_grant_resp_t;

typedef struct {
    uint32_t enable; /* 0 = off, 1 = on */
    uint32_t reason; /* xnusu_safe_reason_t */
} xnusu_safe_mode_req_t;

typedef struct {
    uint32_t allow_inject;
    uint32_t matched_rule_id;
    uint32_t granted_profile;
    uint32_t reserved;
    char     loader_path[XNUSU_PATH_MAX];
} xnusu_inject_resp_t;

#define XNUSU_LOG_RING_BYTES   8192u

typedef enum {
    XNUSU_MOD_ACT_ENABLE  = 1,
    XNUSU_MOD_ACT_DISABLE = 2,
    XNUSU_MOD_ACT_REMOVE  = 3,
} xnusu_mod_action_t;

typedef struct {
    uint32_t action; /* xnusu_mod_action_t */
    char     module_id[XNUSU_MOD_ID_MAX];
} xnusu_mod_action_req_t;

typedef struct {
    uint32_t policy_dirty_seq;
    uint32_t safe_dirty_seq;
    uint32_t manual_safe_active;
    uint32_t manual_safe_reason;
    uint32_t pending_mod_actions;
    uint32_t pending_rpcs;
} xnusu_sync_state_resp_t;

typedef enum {
    XNUSU_RPC_MOD_INSTALL      = 1,
    XNUSU_RPC_RESPRING         = 2,
    XNUSU_RPC_REBOOT           = 3,
    XNUSU_RPC_LIST_APPS        = 4,
    XNUSU_RPC_GET_MOD_HEALTH   = 5,
    XNUSU_RPC_DISABLE_ALL_MODS = 6,
    XNUSU_RPC_GET_PROFILES     = 7,
    XNUSU_RPC_SET_PROFILES     = 8,
    XNUSU_RPC_MOD_ACTION       = 9,
    XNUSU_RPC_MOD_CFG_GET      = 10,
    XNUSU_RPC_MOD_CFG_SET      = 11,
    XNUSU_RPC_EXPORT_BACKUP    = 12,
    XNUSU_RPC_IMPORT_BACKUP    = 13,
    XNUSU_RPC_EXPORT_BUGREPORT = 14,
} xnusu_rpc_op_t;

typedef enum {
    XNUSU_RPC_ST_NONE    = 0,
    XNUSU_RPC_ST_PENDING = 1,
    XNUSU_RPC_ST_DONE    = 2,
} xnusu_rpc_state_t;

typedef struct {
    uint32_t req_id;       /* Assigned by kernel on submit; echoed on pop/complete/fetch */
    uint32_t op;           /* xnusu_rpc_op_t */
    uint32_t transfer_id;  /* Optional upload blob transfer_id (0 if none) */
    uint32_t data_len;     /* Inline request bytes following header (<= XNUSU_RPC_INLINE_MAX) */
    char     meta[XNUSU_RPC_META_MAX]; /* Short string arg (module_id / key) */
} xnusu_rpc_req_hdr_t;

typedef struct {
    uint32_t req_id;
    uint32_t state;        /* xnusu_rpc_state_t */
    int32_t  err_code;     /* xnusu_err_t */
    int32_t  exit_code;    /* Subprocess exit code or 0 */
    uint32_t transfer_id;  /* Optional download blob transfer_id (0 if inline only) */
    uint32_t data_len;     /* Inline response bytes following header (<= XNUSU_RPC_INLINE_MAX) */
} xnusu_rpc_resp_hdr_t;

/* Fixed-size request header for BLOB_PUT_CHUNK (dir=0 upload by manager, dir=1 download by uid=0). */
typedef struct {
    uint32_t transfer_id;
    uint32_t direction;    /* 0 = manager -> daemon upload, 1 = daemon -> manager download */
    uint32_t offset;
    uint32_t total_len;
    uint32_t chunk_len;
    uint32_t flags;        /* bit 0 = finalize & verify sha256 */
    uint8_t  sha256[32];   /* Expected SHA-256 of full blob when flags & 1 */
} xnusu_blob_put_hdr_t;

typedef struct {
    uint32_t transfer_id;
    uint32_t direction;    /* 0 = upload slot, 1 = download slot */
    uint32_t offset;
    uint32_t max_len;      /* <= XNUSU_BLOB_CHUNK_MAX */
} xnusu_blob_get_req_t;

typedef struct {
    uint32_t transfer_id;
    uint32_t offset;
    uint32_t total_len;
    uint32_t chunk_len;
} xnusu_blob_get_resp_hdr_t;

uint32_t xnusu_crc32(const uint8_t *data, size_t len);
void     xnusu_encode_hdr(uint8_t out[XNUSU_HDR_BYTES], const xnusu_msg_hdr_t *hdr);
int      xnusu_decode_hdr(const uint8_t in[XNUSU_HDR_BYTES], xnusu_msg_hdr_t *hdr);
int      xnusu_validate_hdr_and_payload(const xnusu_msg_hdr_t *hdr, const uint8_t *payload, size_t payload_len);

/* Persistent file container magic/version constants (used by core/config.c). */
#define XNUSU_FILE_MAGIC_ALLOWLIST 0x5853414Cu /* "XSAL" */
#define XNUSU_FILE_MAGIC_OVERLAY   0x58534F56u /* "XSOV" */
#define XNUSU_FILE_MAGIC_STATE     0x58535354u /* "XSST" */
#define XNUSU_FILE_MAGIC_TWEAKS    0x58535446u /* "XSTF" */
#define XNUSU_FILE_MAGIC_PORTS     0x58535048u /* "XSPH" */
#define XNUSU_FILE_MAGIC_HIDEPROCS 0x58534850u /* "XSHP" */
#define XNUSU_FILE_MAGIC_HIDESYS   0x58534853u /* "XSHS" */
#define XNUSU_FILE_MAGIC_HWSPOOF   0x58534857u /* "XSHW" */
#define XNUSU_FILE_MAGIC_ROOTHIDE  0x58535248u /* "XSRH" */
#define XNUSU_FILE_VERSION         1u
#define XNUSU_FILE_HDR_BYTES       48u /* magic(4)+ver(4)+count(4)+payload_len(4)+sha256(32) */

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_PROTOCOL_H */
