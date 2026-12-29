/* SPDX-License-Identifier: MIT
 * Shared userspace client for PF_SYSTEM (SYSPROTO_CONTROL) org.unixnu.xnusu socket.
 */
#ifndef XNUSU_KCTL_CLIENT_H
#define XNUSU_KCTL_CLIENT_H

#include "xnusu/protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int fd;
    uint32_t next_seq;
} xnusu_kctl_t;

int  xnusu_kctl_open(xnusu_kctl_t *c);
int  xnusu_kctl_open_diag(xnusu_kctl_t *c, int32_t *out_stage, int32_t *out_errno);
void xnusu_kctl_close(xnusu_kctl_t *c);
int  xnusu_kctl_call(
    xnusu_kctl_t *c,
    xnusu_cmd_t cmd,
    const uint8_t *req_payload,
    size_t req_len,
    uint16_t *out_err,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *out_resp_len);

/* Chunked blob & RPC helpers over org.unixnu.xnusu (cmds 19..24). */
int  xnusu_kctl_blob_put(
    xnusu_kctl_t *c,
    uint32_t transfer_id,
    uint32_t direction,
    const uint8_t *data,
    size_t total_len);
int  xnusu_kctl_blob_get(
    xnusu_kctl_t *c,
    uint32_t transfer_id,
    uint32_t direction,
    uint8_t **out_data,
    size_t *out_len);
int  xnusu_kctl_rpc_call(
    xnusu_kctl_t *c,
    uint32_t op,
    uint32_t upload_tid,
    const char *meta,
    const uint8_t *req_data,
    size_t req_len,
    int timeout_ms,
    xnusu_rpc_resp_hdr_t *out_resp,
    uint8_t *resp_inline,
    size_t resp_inline_cap);

/* Atomic file I/O helpers (O_NOFOLLOW, 0600, fsync + rename). */
int xnusu_fs_mkdir_p(const char *path, uint32_t mode);
int xnusu_fs_read_file(const char *path, size_t max_bytes, uint8_t **out_buf, size_t *out_len);
int xnusu_fs_write_atomic(const char *path, const uint8_t *data, size_t len, uint32_t mode);
int xnusu_fs_remove_tree(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_KCTL_CLIENT_H */
