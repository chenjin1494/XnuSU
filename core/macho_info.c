/* SPDX-License-Identifier: MIT
 * Portable C11 Mach-O & LC_CODE_SIGNATURE inspector (zero Darwin header dependencies).
 * Extracts arch slices, segment alignment, pageSize, CDHash (20 B), Signing ID, and Team ID.
 */
#include "xnusu/core.h"

#include <stdio.h>
#include <string.h>

#define MH_MAGIC_64          0xfeedfacfu
#define FAT_MAGIC            0xcafebabeu
#define FAT_MAGIC_64         0xcafebabfu
#define CPU_TYPE_ARM64       0x0100000cu
#define CPU_SUBTYPE_ARM64E   2u
#define CPU_SUBTYPE_MASK     0x00ffffffu
#define MH_EXECUTE           2u
#define MH_DYLIB             6u
#define LC_SEGMENT_64        0x19u
#define LC_CODE_SIGNATURE    0x1du
#define CSMAGIC_EMBEDDED_SIG 0xfade0cc0u
#define CSMAGIC_CODEDIRECT   0xfade0c02u
#define CSSLOT_CODEDIRECTORY 0u
#define CSSLOT_ALT_START     0x1000u
#define CSSLOT_ALT_END       0x1005u
#define CS_HASHTYPE_SHA1     1u
#define CS_HASHTYPE_SHA256   2u
#define CS_HASHTYPE_SHA256T  3u
#define CS_HASHTYPE_SHA384   4u

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t get_be64(const uint8_t *p) {
    return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4u);
}

static uint32_t hash_rank(uint8_t ht) {
    switch (ht) {
    case CS_HASHTYPE_SHA256:  return 4u;
    case CS_HASHTYPE_SHA384:  return 3u;
    case CS_HASHTYPE_SHA256T: return 2u;
    case CS_HASHTYPE_SHA1:    return 1u;
    default:                  return 0u;
    }
}

static void copy_cstr_bounded(const uint8_t *base, size_t limit, uint32_t off, char *dst, size_t cap) {
    if (!off || off >= limit || cap == 0) return;
    size_t max_n = limit - off;
    if (max_n >= cap) max_n = cap - 1u;
    size_t i = 0;
    while (i < max_n && base[off + i] != '\0') {
        dst[i] = (char)base[off + i];
        i++;
    }
    dst[i] = '\0';
}

static bool sha256_cdhash(const uint8_t *cd, size_t cd_len, uint8_t out[XNUSU_CDHASH_LEN]) {
    uint8_t full[32];
    xnusu_sha256_bytes(cd, cd_len, full);
    memcpy(out, full, XNUSU_CDHASH_LEN);
    return true;
}

static void parse_superblob(const uint8_t *sb, size_t sb_len, xnusu_macho_info_t *out) {
    if (sb_len < 12u || get_be32(sb) != CSMAGIC_EMBEDDED_SIG) return;
    uint32_t total_len = get_be32(sb + 4u);
    uint32_t count = get_be32(sb + 8u);
    if (total_len > sb_len) total_len = (uint32_t)sb_len;
    if (count > 64u || 12u + (size_t)count * 8u > total_len) return;

    const uint8_t *best_cd = NULL;
    size_t best_len = 0;
    uint32_t best_rank = 0;
    uint8_t best_ht = 0;

    for (uint32_t i = 0; i < count; i++) {
        uint32_t slot = get_be32(sb + 12u + (size_t)i * 8u);
        uint32_t off = get_be32(sb + 16u + (size_t)i * 8u);
        if (slot != CSSLOT_CODEDIRECTORY && (slot < CSSLOT_ALT_START || slot >= CSSLOT_ALT_END)) {
            continue;
        }
        if (off + 44u > total_len) continue;
        const uint8_t *cd = sb + off;
        if (get_be32(cd) != CSMAGIC_CODEDIRECT) continue;
        uint32_t cd_len = get_be32(cd + 4u);
        if (cd_len < 44u || off + cd_len > total_len) continue;
        uint8_t ht = cd[37u];
        uint32_t rank = hash_rank(ht);
        if (rank >= best_rank) {
            best_rank = rank;
            best_cd = cd;
            best_len = cd_len;
            best_ht = ht;
        }
    }

    if (!best_cd) return;
    uint32_t version = get_be32(best_cd + 8u);
    uint32_t ident_off = get_be32(best_cd + 20u);
    uint8_t page_log2 = best_cd[39u];
    out->is_signed = true;
    out->cs_page_log2 = page_log2;
    copy_cstr_bounded(best_cd, best_len, ident_off, out->signing_id, sizeof(out->signing_id));
    if (version >= 0x20200u && best_len >= 52u) {
        uint32_t team_off = get_be32(best_cd + 48u);
        copy_cstr_bounded(best_cd, best_len, team_off, out->team_id, sizeof(out->team_id));
    }
    if (best_ht == CS_HASHTYPE_SHA256 || best_ht == CS_HASHTYPE_SHA256T || best_ht == CS_HASHTYPE_SHA384) {
        (void)sha256_cdhash(best_cd, best_len, out->cdhash);
    }
}

static bool inspect_thin64(const uint8_t *buf, size_t len, bool prefer_fill, xnusu_macho_info_t *out) {
    if (len < 32u || xnusu_get_u32_le(buf) != MH_MAGIC_64) return false;
    uint32_t cputype = xnusu_get_u32_le(buf + 4u);
    uint32_t cpusub = xnusu_get_u32_le(buf + 8u) & CPU_SUBTYPE_MASK;
    uint32_t filetype = xnusu_get_u32_le(buf + 12u);
    uint32_t ncmds = xnusu_get_u32_le(buf + 16u);
    uint32_t sizeofcmds = xnusu_get_u32_le(buf + 20u);

    if (cputype != CPU_TYPE_ARM64) return false;
    if (32u + (uint64_t)sizeofcmds > len) return false;

    bool is_arm64e = (cpusub == CPU_SUBTYPE_ARM64E);
    if (is_arm64e) out->has_arm64e = true;
    else out->has_arm64 = true;
    if (filetype == MH_DYLIB) out->is_dylib = true;
    if (filetype == MH_EXECUTE) out->is_executable = true;

    bool seg_ok = true;
    bool saw_seg = false;
    uint32_t cs_off = 0, cs_size = 0;

    size_t off = 32u;
    size_t cmds_end = 32u + sizeofcmds;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (off + 8u > cmds_end) return false;
        uint32_t cmd = xnusu_get_u32_le(buf + off);
        uint32_t cmdsize = xnusu_get_u32_le(buf + off + 4u);
        if (cmdsize < 8u || off + cmdsize > cmds_end) return false;
        if (cmd == LC_SEGMENT_64 && cmdsize >= 72u) {
            uint64_t vmaddr = xnusu_get_u64_le(buf + off + 24u);
            uint64_t fileoff = xnusu_get_u64_le(buf + off + 40u);
            uint64_t filesize = xnusu_get_u64_le(buf + off + 48u);
            char segname[17];
            memcpy(segname, buf + off + 8u, 16u);
            segname[16] = '\0';
            if (strcmp(segname, "__PAGEZERO") != 0 && filesize > 0u) {
                saw_seg = true;
                if ((vmaddr & 0x3fffu) != 0u || (fileoff & 0x3fffu) != 0u) {
                    seg_ok = false;
                }
            }
        } else if (cmd == LC_CODE_SIGNATURE && cmdsize >= 16u) {
            cs_off = xnusu_get_u32_le(buf + off + 8u);
            cs_size = xnusu_get_u32_le(buf + off + 12u);
        }
        off += cmdsize;
    }

    if (prefer_fill || !out->is_signed) {
        if (saw_seg) out->min_segalign_16k = seg_ok;
        if (cs_off > 0u && cs_size > 0u && (uint64_t)cs_off + (uint64_t)cs_size <= len) {
            parse_superblob(buf + cs_off, cs_size, out);
        }
    }
    return true;
}

int xnusu_macho_inspect(const uint8_t *buf, size_t len, xnusu_macho_info_t *out) {
    if (!buf || len < 32u || !out) return XNUSU_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    out->min_segalign_16k = true;

    uint32_t magic_be = get_be32(buf);
    if (magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64) {
        uint32_t nfat = get_be32(buf + 4u);
        if (nfat == 0 || nfat > 16u) return XNUSU_ERR_INVALID;
        size_t entry_sz = (magic_be == FAT_MAGIC_64) ? 32u : 20u;
        if (8u + (size_t)nfat * entry_sz > len) return XNUSU_ERR_INVALID;
        bool any = false;
        for (uint32_t i = 0; i < nfat; i++) {
            const uint8_t *e = buf + 8u + (size_t)i * entry_sz;
            uint32_t cputype = get_be32(e);
            uint32_t cpusub = get_be32(e + 4u) & CPU_SUBTYPE_MASK;
            uint64_t slice_off = (magic_be == FAT_MAGIC_64) ? get_be64(e + 8u) : (uint64_t)get_be32(e + 8u);
            uint64_t slice_sz = (magic_be == FAT_MAGIC_64) ? get_be64(e + 16u) : (uint64_t)get_be32(e + 12u);
            if (cputype != CPU_TYPE_ARM64 || slice_sz < 32u || slice_off + slice_sz > len) continue;
            bool prefer = (cpusub == CPU_SUBTYPE_ARM64E);
            if (inspect_thin64(buf + slice_off, (size_t)slice_sz, prefer, out)) {
                any = true;
            }
        }
        return any ? XNUSU_ERR_OK : XNUSU_ERR_INVALID;
    }

    return inspect_thin64(buf, len, true, out) ? XNUSU_ERR_OK : XNUSU_ERR_INVALID;
}

int xnusu_macho_parse_cs_blob(const uint8_t *sb, size_t sb_len, xnusu_macho_info_t *out) {
    if (!sb || sb_len < 12u || !out) return XNUSU_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    out->min_segalign_16k = true;
    parse_superblob(sb, sb_len, out);
    return out->is_signed ? XNUSU_ERR_OK : XNUSU_ERR_NOT_FOUND;
}

int xnusu_macho_validate_tweak(
    const uint8_t *buf,
    size_t len,
    bool require_arm64e,
    char *err_out,
    size_t err_cap) {
    xnusu_macho_info_t info;
    if (xnusu_macho_inspect(buf, len, &info) != XNUSU_ERR_OK) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "不是有效的 ARM64 Mach-O 二进制");
        return XNUSU_ERR_INVALID;
    }
    if (require_arm64e && !info.has_arm64e) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "缺少 arm64e 架构切片");
        return XNUSU_ERR_INVALID;
    }
    if (!info.min_segalign_16k) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "段对齐小于 16 KiB (-Wl,-segalign,0x4000)");
        return XNUSU_ERR_INVALID;
    }
    if (!info.is_signed) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "缺少代码签名 (LC_CODE_SIGNATURE)");
        return XNUSU_ERR_INVALID;
    }
    if (info.cs_page_log2 < 14u) {
        if (err_out && err_cap) {
            snprintf(err_out, err_cap, "签名页大小不足 16 KiB (pageSize=2^%u，需 --pagesize 16384)",
                     (unsigned)info.cs_page_log2);
        }
        return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}
