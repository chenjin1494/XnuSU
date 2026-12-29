/* SPDX-License-Identifier: MIT
 * PF_SYSTEM kernel control client and atomic filesystem helpers.
 */
#include "kctl_client.h"
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__)
#if __has_include(<sys/kern_control.h>) && __has_include(<sys/sys_domain.h>)
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#else
/* Public iPhoneOS SDK omits these headers; values mirror MacOSX26.5.sdk Darwin ABI. */
#ifndef AF_SYSTEM
#define AF_SYSTEM 32
#endif
#ifndef PF_SYSTEM
#define PF_SYSTEM AF_SYSTEM
#endif
#ifndef SYSPROTO_CONTROL
#define SYSPROTO_CONTROL 2
#endif
#ifndef AF_SYS_CONTROL
#define AF_SYS_CONTROL 2
#endif
#ifndef MAX_KCTL_NAME
#define MAX_KCTL_NAME 96
#endif
struct ctl_info {
    uint32_t ctl_id;
    char     ctl_name[MAX_KCTL_NAME];
};
struct sockaddr_ctl {
    unsigned char sc_len;
    unsigned char sc_family;
    uint16_t      ss_sysaddr;
    uint32_t      sc_id;
    uint32_t      sc_unit;
    uint32_t      sc_reserved[5];
};
#ifndef CTLIOCGINFO
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)
#endif
#endif
_Static_assert(sizeof(struct ctl_info) == 100, "Darwin ctl_info ABI mismatch");
_Static_assert(sizeof(struct sockaddr_ctl) == 32, "Darwin sockaddr_ctl ABI mismatch");
#endif

int xnusu_kctl_open_diag(xnusu_kctl_t *c, int32_t *out_stage, int32_t *out_errno) {
    if (out_stage) *out_stage = 0;
    if (out_errno) *out_errno = 0;
    if (!c) return XNUSU_ERR_INVALID;
    c->fd = -1;
    c->next_seq = 1;
#if defined(__APPLE__)
    errno = 0;
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        if (out_stage) *out_stage = 1;
        if (out_errno) *out_errno = errno;
        return XNUSU_ERR_DISABLED;
    }

    struct ctl_info ci;
    memset(&ci, 0, sizeof(ci));
    if (strlcpy(ci.ctl_name, XNUSU_KCTL_NAME, sizeof(ci.ctl_name)) >= sizeof(ci.ctl_name)) {
        close(fd);
        if (out_stage) *out_stage = 2;
        if (out_errno) *out_errno = EINVAL;
        return XNUSU_ERR_INVALID;
    }
    errno = 0;
    if (ioctl(fd, CTLIOCGINFO, &ci) != 0) {
        int err = errno;
        close(fd);
        if (out_stage) *out_stage = 2;
        if (out_errno) *out_errno = err;
        return XNUSU_ERR_DISABLED;
    }

    struct sockaddr_ctl sc;
    memset(&sc, 0, sizeof(sc));
    sc.sc_len = (unsigned char)sizeof(sc);
    sc.sc_family = AF_SYSTEM;
    sc.ss_sysaddr = AF_SYS_CONTROL;
    sc.sc_id = ci.ctl_id;
    sc.sc_unit = 0;

    errno = 0;
    if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) != 0) {
        int err = errno;
        close(fd);
        if (out_stage) *out_stage = 3;
        if (out_errno) *out_errno = err;
        return (err == EPERM || err == EACCES) ? XNUSU_ERR_DENIED : XNUSU_ERR_DISABLED;
    }
    c->fd = fd;
    return XNUSU_ERR_OK;
#else
    if (out_stage) *out_stage = 1;
    if (out_errno) *out_errno = ENOTSUP;
    return XNUSU_ERR_DISABLED;
#endif
}

int xnusu_kctl_open(xnusu_kctl_t *c) {
    return xnusu_kctl_open_diag(c, NULL, NULL);
}

void xnusu_kctl_close(xnusu_kctl_t *c) {
    if (!c) return;
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static ssize_t send_all(int fd, const uint8_t *buf, size_t len) {
    ssize_t n;
    do {
        n = send(fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

static ssize_t recv_all(int fd, uint8_t *buf, size_t cap) {
    ssize_t n;
    do {
        n = recv(fd, buf, cap, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

int xnusu_kctl_call(
    xnusu_kctl_t *c,
    xnusu_cmd_t cmd,
    const uint8_t *req_payload,
    size_t req_len,
    uint16_t *out_err,
    uint8_t *resp_buf,
    size_t resp_cap,
    size_t *out_resp_len) {
    if (!c || c->fd < 0 || req_len > XNUSU_MAX_PAYLOAD) return XNUSU_ERR_INVALID;
    if (req_len > 0 && !req_payload) return XNUSU_ERR_INVALID;
    if (out_resp_len) *out_resp_len = 0;
    if (out_err) *out_err = XNUSU_ERR_INTERNAL;

    size_t tx_total = XNUSU_HDR_BYTES + req_len;
    uint8_t *tx = (uint8_t *)malloc(tx_total);
    if (!tx) return XNUSU_ERR_IO;

    xnusu_msg_hdr_t hdr;
    hdr.magic = XNUSU_PROTO_MAGIC;
    hdr.version = XNUSU_PROTO_VERSION;
    hdr.cmd = (uint16_t)cmd;
    hdr.flags = 0;
    hdr.seq = c->next_seq++;
    hdr.payload_len = (uint32_t)req_len;
    hdr.crc32 = req_len > 0 ? xnusu_crc32(req_payload, req_len) : 0u;
    xnusu_encode_hdr(tx, &hdr);
    if (req_len > 0) memcpy(tx + XNUSU_HDR_BYTES, req_payload, req_len);

    ssize_t sent = send_all(c->fd, tx, tx_total);
    free(tx);
    if (sent != (ssize_t)tx_total) return XNUSU_ERR_IO;

    size_t rx_cap = XNUSU_HDR_BYTES + XNUSU_MAX_PAYLOAD;
    uint8_t *rx = (uint8_t *)malloc(rx_cap);
    if (!rx) return XNUSU_ERR_IO;
    ssize_t got = recv_all(c->fd, rx, rx_cap);
    if (got < (ssize_t)XNUSU_HDR_BYTES) {
        free(rx);
        return XNUSU_ERR_IO;
    }

    xnusu_msg_hdr_t rhdr;
    int rc = xnusu_decode_hdr(rx, &rhdr);
    if (rc != XNUSU_ERR_OK) {
        free(rx);
        return rc;
    }
    size_t rplen = (size_t)got - XNUSU_HDR_BYTES;
    rc = xnusu_validate_hdr_and_payload(&rhdr, rplen > 0 ? rx + XNUSU_HDR_BYTES : NULL, rplen);
    if (rc != XNUSU_ERR_OK || rhdr.seq != hdr.seq) {
        free(rx);
        return XNUSU_ERR_INVALID;
    }
    if (out_err) *out_err = rhdr.flags;
    if (rplen > 0 && resp_buf && resp_cap >= rplen) {
        memcpy(resp_buf, rx + XNUSU_HDR_BYTES, rplen);
        if (out_resp_len) *out_resp_len = rplen;
    } else if (rplen > resp_cap) {
        free(rx);
        return XNUSU_ERR_FULL;
    }
    free(rx);
    return (int)rhdr.flags;
}

int xnusu_kctl_blob_put(
    xnusu_kctl_t *c,
    uint32_t transfer_id,
    uint32_t direction,
    const uint8_t *data,
    size_t total_len) {
    if (!c || c->fd < 0 || transfer_id == 0 || direction > 1u ||
        !data || total_len == 0 || total_len > XNUSU_MAX_ZIP_BYTES) {
        return XNUSU_ERR_INVALID;
    }
    uint8_t digest[32];
    xnusu_sha256_bytes(data, total_len, digest);

    uint8_t *tx = (uint8_t *)malloc(sizeof(xnusu_blob_put_hdr_t) + XNUSU_BLOB_CHUNK_MAX);
    if (!tx) return XNUSU_ERR_IO;

    size_t off = 0;
    int rc = XNUSU_ERR_OK;
    while (off < total_len) {
        size_t take = total_len - off;
        if (take > XNUSU_BLOB_CHUNK_MAX) take = XNUSU_BLOB_CHUNK_MAX;
        bool last = (off + take == total_len);
        xnusu_blob_put_hdr_t bh;
        memset(&bh, 0, sizeof(bh));
        bh.transfer_id = transfer_id;
        bh.direction = direction;
        bh.offset = (uint32_t)off;
        bh.total_len = (uint32_t)total_len;
        bh.chunk_len = (uint32_t)take;
        bh.flags = last ? 1u : 0u;
        if (last) memcpy(bh.sha256, digest, 32u);
        memcpy(tx, &bh, sizeof(bh));
        memcpy(tx + sizeof(bh), data + off, take);
        rc = xnusu_kctl_call(c, XNUSU_CMD_BLOB_PUT_CHUNK, tx, sizeof(bh) + take, NULL, NULL, 0, NULL);
        if (rc != XNUSU_ERR_OK) break;
        off += take;
    }
    free(tx);
    return rc;
}

int xnusu_kctl_blob_get(
    xnusu_kctl_t *c,
    uint32_t transfer_id,
    uint32_t direction,
    uint8_t **out_data,
    size_t *out_len) {
    if (!c || c->fd < 0 || transfer_id == 0 || direction > 1u || !out_data || !out_len) {
        return XNUSU_ERR_INVALID;
    }
    *out_data = NULL;
    *out_len = 0;

    size_t rx_cap = sizeof(xnusu_blob_get_resp_hdr_t) + XNUSU_BLOB_CHUNK_MAX;
    uint8_t *rx = (uint8_t *)malloc(rx_cap);
    if (!rx) return XNUSU_ERR_IO;

    uint8_t *full = NULL;
    size_t total = 0;
    size_t off = 0;
    int rc = XNUSU_ERR_OK;

    for (;;) {
        xnusu_blob_get_req_t gq;
        gq.transfer_id = transfer_id;
        gq.direction = direction;
        gq.offset = (uint32_t)off;
        gq.max_len = XNUSU_BLOB_CHUNK_MAX;
        size_t rlen = 0;
        rc = xnusu_kctl_call(c, XNUSU_CMD_BLOB_GET_CHUNK,
                             (const uint8_t *)&gq, sizeof(gq),
                             NULL, rx, rx_cap, &rlen);
        if (rc != XNUSU_ERR_OK) break;
        if (rlen < sizeof(xnusu_blob_get_resp_hdr_t)) { rc = XNUSU_ERR_INVALID; break; }
        xnusu_blob_get_resp_hdr_t rh;
        memcpy(&rh, rx, sizeof(rh));
        if (rh.transfer_id != transfer_id || rh.total_len == 0 ||
            rh.total_len > XNUSU_MAX_ZIP_BYTES ||
            rlen != sizeof(rh) + (size_t)rh.chunk_len ||
            rh.offset != off) {
            rc = XNUSU_ERR_INVALID;
            break;
        }
        if (!full) {
            total = rh.total_len;
            full = (uint8_t *)malloc(total);
            if (!full) { rc = XNUSU_ERR_IO; break; }
        } else if (rh.total_len != total) {
            rc = XNUSU_ERR_INVALID;
            break;
        }
        if (rh.chunk_len > total - off) { rc = XNUSU_ERR_INVALID; break; }
        if (rh.chunk_len > 0) memcpy(full + off, rx + sizeof(rh), rh.chunk_len);
        off += rh.chunk_len;
        if (off >= total || rh.chunk_len == 0) break;
    }

    free(rx);
    if (rc != XNUSU_ERR_OK || off != total) {
        free(full);
        return rc != XNUSU_ERR_OK ? rc : XNUSU_ERR_IO;
    }
    *out_data = full;
    *out_len = total;
    return XNUSU_ERR_OK;
}

int xnusu_kctl_rpc_call(
    xnusu_kctl_t *c,
    uint32_t op,
    uint32_t upload_tid,
    const char *meta,
    const uint8_t *req_data,
    size_t req_len,
    int timeout_ms,
    xnusu_rpc_resp_hdr_t *out_resp,
    uint8_t *resp_inline,
    size_t resp_inline_cap) {
    if (!c || c->fd < 0 || op == 0 || req_len > XNUSU_RPC_INLINE_MAX || !out_resp) {
        return XNUSU_ERR_INVALID;
    }
    if (req_len > 0 && !req_data) return XNUSU_ERR_INVALID;
    memset(out_resp, 0, sizeof(*out_resp));

    size_t tx_len = sizeof(xnusu_rpc_req_hdr_t) + req_len;
    uint8_t *tx = (uint8_t *)calloc(1, tx_len);
    if (!tx) return XNUSU_ERR_IO;
    xnusu_rpc_req_hdr_t rh;
    memset(&rh, 0, sizeof(rh));
    rh.op = op;
    rh.transfer_id = upload_tid;
    rh.data_len = (uint32_t)req_len;
    if (meta && meta[0] != '\0') {
        size_t mlen = strlen(meta);
        if (mlen >= sizeof(rh.meta)) mlen = sizeof(rh.meta) - 1u;
        memcpy(rh.meta, meta, mlen);
    }
    memcpy(tx, &rh, sizeof(rh));
    if (req_len > 0) memcpy(tx + sizeof(rh), req_data, req_len);

    xnusu_rpc_resp_hdr_t sub;
    size_t slen = 0;
    int rc = xnusu_kctl_call(c, XNUSU_CMD_RPC_SUBMIT, tx, tx_len, NULL,
                             (uint8_t *)&sub, sizeof(sub), &slen);
    free(tx);
    if (rc != XNUSU_ERR_OK || slen != sizeof(sub) || sub.req_id == 0) {
        return rc != XNUSU_ERR_OK ? rc : XNUSU_ERR_IO;
    }

    size_t rx_cap = sizeof(xnusu_rpc_resp_hdr_t) + XNUSU_RPC_INLINE_MAX;
    uint8_t *rx = (uint8_t *)malloc(rx_cap);
    if (!rx) return XNUSU_ERR_IO;

    int elapsed = 0;
    if (timeout_ms <= 0) timeout_ms = 20000;
    uint32_t req_id = sub.req_id;
    rc = XNUSU_ERR_IO;

    while (elapsed < timeout_ms) {
        size_t rlen = 0;
        int frc = xnusu_kctl_call(c, XNUSU_CMD_RPC_FETCH,
                                  (const uint8_t *)&req_id, sizeof(req_id),
                                  NULL, rx, rx_cap, &rlen);
        if (frc != XNUSU_ERR_OK || rlen < sizeof(xnusu_rpc_resp_hdr_t)) {
            rc = frc != XNUSU_ERR_OK ? frc : XNUSU_ERR_IO;
            break;
        }
        xnusu_rpc_resp_hdr_t fh;
        memcpy(&fh, rx, sizeof(fh));
        if (fh.state == XNUSU_RPC_ST_DONE) {
            if (rlen != sizeof(fh) + (size_t)fh.data_len) {
                rc = XNUSU_ERR_INVALID;
                break;
            }
            *out_resp = fh;
            if (fh.data_len > 0 && resp_inline && resp_inline_cap > 0) {
                size_t copy_n = fh.data_len < resp_inline_cap ? fh.data_len : resp_inline_cap;
                memcpy(resp_inline, rx + sizeof(fh), copy_n);
            }
            rc = XNUSU_ERR_OK;
            break;
        }
        if (fh.state == XNUSU_RPC_ST_NONE) {
            rc = XNUSU_ERR_NOT_FOUND;
            break;
        }
        usleep(100000);
        elapsed += 100;
    }
    free(rx);
    return rc;
}

int xnusu_fs_mkdir_p(const char *path, uint32_t mode) {
    if (!path || path[0] != '/') return XNUSU_ERR_INVALID;
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return XNUSU_ERR_INVALID;
    memcpy(tmp, path, len + 1u);
    struct stat st;
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (!(stat(tmp, &st) == 0 && S_ISDIR(st.st_mode))) {
                if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) return XNUSU_ERR_IO;
            }
            *p = '/';
        }
    }
    if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) return XNUSU_ERR_OK;
    if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) return XNUSU_ERR_IO;
    return XNUSU_ERR_OK;
}

int xnusu_fs_read_file(const char *path, size_t max_bytes, uint8_t **out_buf, size_t *out_len) {
    if (!path || !out_buf || !out_len) return XNUSU_ERR_INVALID;
    *out_buf = NULL;
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? XNUSU_ERR_NOT_FOUND : XNUSU_ERR_IO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > max_bytes) {
        close(fd);
        return XNUSU_ERR_INVALID;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz > 0 ? sz : 1u);
    if (!buf) {
        close(fd);
        return XNUSU_ERR_IO;
    }
    size_t off = 0;
    while (off < sz) {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            free(buf);
            close(fd);
            return XNUSU_ERR_IO;
        }
        off += (size_t)n;
    }
    close(fd);
    *out_buf = buf;
    *out_len = sz;
    return XNUSU_ERR_OK;
}

int xnusu_fs_write_atomic(const char *path, const uint8_t *data, size_t len, uint32_t mode) {
    if (!path || (!data && len > 0)) return XNUSU_ERR_INVALID;
    char tmp[PATH_MAX];
    char dir[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return XNUSU_ERR_INVALID;

    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) return XNUSU_ERR_INVALID;
    size_t dlen = (size_t)(slash - path);
    if (dlen >= sizeof(dir)) return XNUSU_ERR_INVALID;
    memcpy(dir, path, dlen);
    dir[dlen] = '\0';

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, (mode_t)mode);
    if (fd < 0) {
        (void)unlink(tmp);
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, (mode_t)mode);
        if (fd < 0) return XNUSU_ERR_IO;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            close(fd);
            (void)unlink(tmp);
            return XNUSU_ERR_IO;
        }
        off += (size_t)w;
    }
    (void)fchmod(fd, (mode_t)mode);
    if (fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp);
        return XNUSU_ERR_IO;
    }
    close(fd);
    if (rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return XNUSU_ERR_IO;
    }
    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return XNUSU_ERR_OK;
}

int xnusu_fs_remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? XNUSU_ERR_OK : XNUSU_ERR_IO;
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path) == 0 ? XNUSU_ERR_OK : XNUSU_ERR_IO;
    }
    DIR *dp = opendir(path);
    if (!dp) return XNUSU_ERR_IO;
    struct dirent *de;
    int rc = XNUSU_ERR_OK;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) { rc = XNUSU_ERR_INVALID; break; }
        rc = xnusu_fs_remove_tree(child);
        if (rc != XNUSU_ERR_OK) break;
    }
    closedir(dp);
    if (rc != XNUSU_ERR_OK) return rc;
    return rmdir(path) == 0 ? XNUSU_ERR_OK : XNUSU_ERR_IO;
}
