/* SPDX-License-Identifier: MIT
 * Minimal, strict, zlib-backed ZIP reader/writer for XnuSU module packages and bugreports.
 * Enforces anti-traversal, no-symlink, CRC-32, duplicate-entry, and decompression bomb caps.
 */
#include "xnusu/core.h"

#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define ZIP_SIG_LFH  0x04034b50u
#define ZIP_SIG_CDH  0x02014b50u
#define ZIP_SIG_EOCD 0x06054b50u

static uint16_t get16(const uint8_t *p) {
    return xnusu_get_u16_le(p);
}

static uint32_t get32(const uint8_t *p) {
    return xnusu_get_u32_le(p);
}

static void put16(uint8_t *p, uint16_t v) {
    xnusu_put_u16_le(p, v);
}

static void put32(uint8_t *p, uint32_t v) {
    xnusu_put_u32_le(p, v);
}

bool xnusu_zip_path_safe(const char *name) {
    if (!name || name[0] == '\0') return false;
    size_t len = strlen(name);
    if (len >= XNUSU_PATH_MAX) return false;
    if (name[0] == '/' || name[0] == '\\') return false;
    if (len >= 2 && name[1] == ':') return false; /* Reject drive prefixes. */

    size_t seg_start = 0;
    for (size_t i = 0; i <= len; i++) {
        char c = name[i];
        if (c == '\\') return false;
        if (c == '\0' || c == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 0) {
                /* Allow single trailing slash on directories, reject "//". */
                if (c == '\0' && i == len && i > 0) break;
                return false;
            }
            if (seg_len == 1 && name[seg_start] == '.') return false;
            if (seg_len == 2 && name[seg_start] == '.' && name[seg_start + 1] == '.') return false;
            seg_start = i + 1;
        } else if ((unsigned char)c < 0x20u || c == 0x7fu) {
            return false;
        }
    }
    return true;
}

static bool find_eocd(const uint8_t *data, size_t len, size_t *out_off) {
    if (len < 22u) return false;
    size_t min_off = len > (22u + 65535u) ? len - (22u + 65535u) : 0u;
    for (size_t i = len - 22u + 1u; i > min_off; i--) {
        size_t pos = i - 1u;
        if (get32(data + pos) == ZIP_SIG_EOCD) {
            uint16_t comment_len = get16(data + pos + 20u);
            if (pos + 22u + comment_len == len) {
                *out_off = pos;
                return true;
            }
        }
    }
    return false;
}

static int inflate_bounded(
    const uint8_t *src,
    size_t src_len,
    uint8_t *dst,
    size_t expected_len) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return XNUSU_ERR_INTERNAL;
    zs.next_in = (Bytef *)(uintptr_t)src;
    zs.avail_in = (uInt)src_len;
    zs.next_out = (Bytef *)dst;
    zs.avail_out = (uInt)expected_len;
    int zrc = inflate(&zs, Z_FINISH);
    size_t produced = (size_t)zs.total_out;
    inflateEnd(&zs);
    if (zrc != Z_STREAM_END || produced != expected_len) return XNUSU_ERR_INVALID;
    return XNUSU_ERR_OK;
}

int xnusu_zip_extract_cb(
    const uint8_t *zip_data,
    size_t zip_len,
    uint32_t max_entries,
    uint64_t max_single,
    uint64_t max_total,
    xnusu_zip_entry_cb_t cb,
    void *ctx) {
    if (!zip_data || zip_len < 22u || !cb) return XNUSU_ERR_INVALID;
    if (max_entries == 0 || max_entries > 4096u) return XNUSU_ERR_INVALID;

    size_t eocd_off = 0;
    if (!find_eocd(zip_data, zip_len, &eocd_off)) return XNUSU_ERR_INVALID;

    uint16_t disk_no = get16(zip_data + eocd_off + 4u);
    uint16_t cd_disk = get16(zip_data + eocd_off + 6u);
    uint16_t entries_disk = get16(zip_data + eocd_off + 8u);
    uint16_t total_entries = get16(zip_data + eocd_off + 10u);
    uint32_t cd_size = get32(zip_data + eocd_off + 12u);
    uint32_t cd_off = get32(zip_data + eocd_off + 16u);

    if (disk_no != 0 || cd_disk != 0 || entries_disk != total_entries) return XNUSU_ERR_INVALID;
    if (total_entries == 0 || total_entries > max_entries) return XNUSU_ERR_FULL;
    if ((uint64_t)cd_off + (uint64_t)cd_size > eocd_off) return XNUSU_ERR_INVALID;

    char (*seen)[XNUSU_PATH_MAX] = (char (*)[XNUSU_PATH_MAX])calloc(total_entries, XNUSU_PATH_MAX);
    if (!seen) return XNUSU_ERR_IO;
    size_t seen_count = 0;

    uint64_t total_uncomp = 0;
    size_t cur = cd_off;
    int ret = XNUSU_ERR_OK;

    for (uint16_t i = 0; i < total_entries; i++) {
        if (cur + 46u > (size_t)cd_off + (size_t)cd_size) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        const uint8_t *cd = zip_data + cur;
        if (get32(cd) != ZIP_SIG_CDH) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        uint16_t ver_made = get16(cd + 4u);
        uint16_t gp_flags = get16(cd + 8u);
        uint16_t method = get16(cd + 10u);
        uint32_t crc = get32(cd + 16u);
        uint32_t comp_size = get32(cd + 20u);
        uint32_t uncomp_size = get32(cd + 24u);
        uint16_t name_len = get16(cd + 28u);
        uint16_t extra_len = get16(cd + 30u);
        uint16_t comment_len = get16(cd + 32u);
        uint32_t ext_attr = get32(cd + 38u);
        uint32_t lfh_off = get32(cd + 42u);

        if (cur + 46u + name_len + extra_len + comment_len > (size_t)cd_off + (size_t)cd_size) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        if (gp_flags & 0x1u) { /* Encrypted entry not supported. */
            ret = XNUSU_ERR_INVALID;
            break;
        }
        if (method != 0u && method != 8u) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        if (name_len == 0 || name_len >= XNUSU_PATH_MAX) {
            ret = XNUSU_ERR_INVALID;
            break;
        }

        char name[XNUSU_PATH_MAX];
        memcpy(name, cd + 46u, name_len);
        name[name_len] = '\0';
        if (memchr(name, '\0', name_len) != NULL || !xnusu_zip_path_safe(name)) {
            ret = XNUSU_ERR_INVALID;
            break;
        }

        /* Reject Unix symlinks and special device/FIFO/socket nodes. */
        uint32_t unix_mode = (ver_made >> 8) == 3u ? (ext_attr >> 16) : 0u;
        uint32_t ftype = unix_mode & 0170000u;
        if (ftype == 0120000u || ftype == 0020000u || ftype == 0060000u ||
            ftype == 0010000u || ftype == 0140000u) {
            ret = XNUSU_ERR_INVALID;
            break;
        }

        /* Strip trailing '/' for duplicate comparison. */
        char norm[XNUSU_PATH_MAX];
        memcpy(norm, name, name_len + 1u);
        size_t nlen = name_len;
        bool is_dir = (norm[nlen - 1u] == '/') || (ftype == 0040000u);
        if (norm[nlen - 1u] == '/') norm[nlen - 1u] = '\0';

        bool dup = false;
        for (size_t k = 0; k < seen_count; k++) {
            if (strcmp(seen[k], norm) == 0) { dup = true; break; }
        }
        if (dup) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        memcpy(seen[seen_count++], norm, strlen(norm) + 1u);

        cur += 46u + name_len + extra_len + comment_len;
        if (is_dir) continue;

        if ((uint64_t)uncomp_size > max_single || total_uncomp + (uint64_t)uncomp_size > max_total) {
            ret = XNUSU_ERR_FULL;
            break;
        }
        total_uncomp += (uint64_t)uncomp_size;

        if ((uint64_t)lfh_off + 30u > eocd_off) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        const uint8_t *lfh = zip_data + lfh_off;
        if (get32(lfh) != ZIP_SIG_LFH) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        uint16_t l_name_len = get16(lfh + 26u);
        uint16_t l_extra_len = get16(lfh + 28u);
        uint64_t data_off = (uint64_t)lfh_off + 30u + l_name_len + l_extra_len;
        if (data_off + (uint64_t)comp_size > eocd_off) {
            ret = XNUSU_ERR_INVALID;
            break;
        }
        if (l_name_len != name_len || memcmp(lfh + 30u, name, name_len) != 0) {
            ret = XNUSU_ERR_INVALID;
            break;
        }

        const uint8_t *payload = zip_data + data_off;
        uint8_t *uncomp = NULL;
        const uint8_t *out_ptr = NULL;

        if (method == 0u) {
            if (comp_size != uncomp_size) {
                ret = XNUSU_ERR_INVALID;
                break;
            }
            out_ptr = payload;
        } else {
            uncomp = (uint8_t *)malloc(uncomp_size > 0u ? uncomp_size : 1u);
            if (!uncomp) {
                ret = XNUSU_ERR_IO;
                break;
            }
            if (inflate_bounded(payload, comp_size, uncomp, uncomp_size) != XNUSU_ERR_OK) {
                free(uncomp);
                ret = XNUSU_ERR_INVALID;
                break;
            }
            out_ptr = uncomp;
        }

        uint32_t actual_crc = uncomp_size > 0u ? xnusu_crc32(out_ptr, uncomp_size) : 0u;
        if (actual_crc != crc) {
            free(uncomp);
            ret = XNUSU_ERR_INVALID;
            break;
        }

        xnusu_zip_entry_info_t info;
        memset(&info, 0, sizeof(info));
        memcpy(info.name, name, name_len + 1u);
        info.mode = unix_mode != 0u ? (unix_mode & 0777u) : 0644u;
        info.uncomp_size = uncomp_size;
        info.crc32 = crc;
        info.method = method;

        int cb_rc = cb(&info, out_ptr, uncomp_size, ctx);
        free(uncomp);
        if (cb_rc != XNUSU_ERR_OK) {
            ret = cb_rc;
            break;
        }
    }

    free(seen);
    return ret;
}

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} zbuf_t;

static bool zbuf_reserve(zbuf_t *b, size_t extra) {
    if (b->len + extra <= b->cap) return true;
    size_t ncap = b->cap ? b->cap * 2u : 4096u;
    while (ncap < b->len + extra) {
        if (ncap > (256u * 1024u * 1024u)) return false;
        ncap *= 2u;
    }
    uint8_t *nb = (uint8_t *)realloc(b->buf, ncap);
    if (!nb) return false;
    b->buf = nb;
    b->cap = ncap;
    return true;
}

static bool zbuf_append(zbuf_t *b, const void *src, size_t n) {
    if (n == 0) return true;
    if (!zbuf_reserve(b, n)) return false;
    memcpy(b->buf + b->len, src, n);
    b->len += n;
    return true;
}

static int deflate_raw(const uint8_t *src, size_t src_len, uint8_t **out_buf, size_t *out_len) {
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return XNUSU_ERR_INTERNAL;
    }
    uLong bound = deflateBound(&zs, (uLong)src_len) + 16u;
    uint8_t *dst = (uint8_t *)malloc(bound);
    if (!dst) {
        deflateEnd(&zs);
        return XNUSU_ERR_IO;
    }
    zs.next_in = (Bytef *)(uintptr_t)src;
    zs.avail_in = (uInt)src_len;
    zs.next_out = (Bytef *)dst;
    zs.avail_out = (uInt)bound;
    int zrc = deflate(&zs, Z_FINISH);
    size_t used = (size_t)zs.total_out;
    deflateEnd(&zs);
    if (zrc != Z_STREAM_END) {
        free(dst);
        return XNUSU_ERR_INTERNAL;
    }
    *out_buf = dst;
    *out_len = used;
    return XNUSU_ERR_OK;
}

int xnusu_zip_build(
    const xnusu_zip_build_item_t *items,
    size_t count,
    uint8_t **out_buf,
    size_t *out_len) {
    if (!out_buf || !out_len) return XNUSU_ERR_INVALID;
    *out_buf = NULL;
    *out_len = 0;
    if (count == 0 || count > 4096u || !items) return XNUSU_ERR_INVALID;

    zbuf_t out = { NULL, 0, 0 };
    zbuf_t cd = { NULL, 0, 0 };
    int ret = XNUSU_ERR_OK;

    for (size_t i = 0; i < count; i++) {
        const xnusu_zip_build_item_t *it = &items[i];
        if (!it->name || !xnusu_zip_path_safe(it->name)) {
            ret = XNUSU_ERR_INVALID;
            goto fail;
        }
        if (it->len > 0 && !it->data) {
            ret = XNUSU_ERR_INVALID;
            goto fail;
        }
        size_t nlen = strlen(it->name);
        uint32_t crc = it->len > 0 ? xnusu_crc32(it->data, it->len) : 0u;
        uint32_t lfh_off = (uint32_t)out.len;

        uint8_t *comp = NULL;
        size_t comp_len = 0;
        uint16_t method = 0u;
        const uint8_t *pay = it->data;
        size_t pay_len = it->len;

        if (it->len >= 64u) {
            if (deflate_raw(it->data, it->len, &comp, &comp_len) == XNUSU_ERR_OK && comp_len < it->len) {
                method = 8u;
                pay = comp;
                pay_len = comp_len;
            } else {
                free(comp);
                comp = NULL;
            }
        }

        uint8_t lfh[30];
        memset(lfh, 0, sizeof(lfh));
        put32(lfh + 0u, ZIP_SIG_LFH);
        put16(lfh + 4u, 20u);
        put16(lfh + 8u, method);
        put32(lfh + 14u, crc);
        put32(lfh + 18u, (uint32_t)pay_len);
        put32(lfh + 22u, (uint32_t)it->len);
        put16(lfh + 26u, (uint16_t)nlen);

        if (!zbuf_append(&out, lfh, sizeof(lfh)) ||
            !zbuf_append(&out, it->name, nlen) ||
            !zbuf_append(&out, pay, pay_len)) {
            free(comp);
            ret = XNUSU_ERR_IO;
            goto fail;
        }
        free(comp);

        uint32_t unix_mode = (0100000u | (it->mode ? (it->mode & 0777u) : 0644u)) << 16;
        uint8_t cdh[46];
        memset(cdh, 0, sizeof(cdh));
        put32(cdh + 0u, ZIP_SIG_CDH);
        put16(cdh + 4u, (3u << 8) | 20u); /* Unix creator */
        put16(cdh + 6u, 20u);
        put16(cdh + 10u, method);
        put32(cdh + 16u, crc);
        put32(cdh + 20u, (uint32_t)pay_len);
        put32(cdh + 24u, (uint32_t)it->len);
        put16(cdh + 28u, (uint16_t)nlen);
        put32(cdh + 38u, unix_mode);
        put32(cdh + 42u, lfh_off);

        if (!zbuf_append(&cd, cdh, sizeof(cdh)) ||
            !zbuf_append(&cd, it->name, nlen)) {
            ret = XNUSU_ERR_IO;
            goto fail;
        }
    }

    uint32_t cd_off = (uint32_t)out.len;
    uint32_t cd_size = (uint32_t)cd.len;
    uint8_t eocd[22];
    memset(eocd, 0, sizeof(eocd));
    put32(eocd + 0u, ZIP_SIG_EOCD);
    put16(eocd + 8u, (uint16_t)count);
    put16(eocd + 10u, (uint16_t)count);
    put32(eocd + 12u, cd_size);
    put32(eocd + 16u, cd_off);

    if (!zbuf_append(&out, cd.buf, cd.len) ||
        !zbuf_append(&out, eocd, sizeof(eocd))) {
        ret = XNUSU_ERR_IO;
        goto fail;
    }
    free(cd.buf);
    *out_buf = out.buf;
    *out_len = out.len;
    return XNUSU_ERR_OK;

fail:
    free(cd.buf);
    free(out.buf);
    return ret;
}
