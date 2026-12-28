/* SPDX-License-Identifier: MIT
 * Freestanding FIPS 180-4 SHA-256 and IEEE CRC-32 helpers for XnuSU.
 */
#include "xnusu/core.h"

#include <string.h>

static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(xnusu_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (size_t i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (size_t i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + kSha256K[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void xnusu_sha256_init(xnusu_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buf_len = 0;
}

void xnusu_sha256_update(xnusu_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->buf[ctx->buf_len++] = data[i];
        if (ctx->buf_len == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512;
            ctx->buf_len = 0;
        }
    }
}

void xnusu_sha256_final(xnusu_sha256_ctx_t *ctx, uint8_t digest[32]) {
    size_t i = ctx->buf_len;
    ctx->bitlen += (uint64_t)ctx->buf_len * 8u;
    ctx->buf[i++] = 0x80u;
    if (i > 56) {
        while (i < 64) ctx->buf[i++] = 0;
        sha256_transform(ctx, ctx->buf);
        i = 0;
    }
    while (i < 56) ctx->buf[i++] = 0;
    for (int j = 7; j >= 0; j--) {
        ctx->buf[56 + (7 - j)] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffu);
    }
    sha256_transform(ctx, ctx->buf);
    for (size_t s = 0; s < 8; s++) {
        digest[s * 4]     = (uint8_t)((ctx->state[s] >> 24) & 0xffu);
        digest[s * 4 + 1] = (uint8_t)((ctx->state[s] >> 16) & 0xffu);
        digest[s * 4 + 2] = (uint8_t)((ctx->state[s] >> 8) & 0xffu);
        digest[s * 4 + 3] = (uint8_t)(ctx->state[s] & 0xffu);
    }
    memset(ctx, 0, sizeof(*ctx));
}

void xnusu_sha256_bytes(const uint8_t *data, size_t len, uint8_t digest[32]) {
    xnusu_sha256_ctx_t ctx;
    xnusu_sha256_init(&ctx);
    if (len > 0) xnusu_sha256_update(&ctx, data, len);
    xnusu_sha256_final(&ctx, digest);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int xnusu_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || !out) return -1;
    size_t hlen = strlen(hex);
    if (hlen != out_len * 2u) return -1;
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

void xnusu_bytes_to_hex(const uint8_t *in, size_t in_len, char *out) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < in_len; i++) {
        out[i * 2]     = kHex[(in[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = kHex[in[i] & 0x0fu];
    }
    out[in_len * 2] = '\0';
}

bool xnusu_consttime_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

uint32_t xnusu_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xedb88320u & mask);
        }
    }
    return ~crc;
}

void xnusu_put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

void xnusu_put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

void xnusu_put_u64_le(uint8_t *p, uint64_t v) {
    xnusu_put_u32_le(p, (uint32_t)(v & 0xffffffffu));
    xnusu_put_u32_le(p + 4, (uint32_t)(v >> 32));
}

uint16_t xnusu_get_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

uint32_t xnusu_get_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t xnusu_get_u64_le(const uint8_t *p) {
    return (uint64_t)xnusu_get_u32_le(p) | ((uint64_t)xnusu_get_u32_le(p + 4) << 32);
}

void xnusu_encode_hdr(uint8_t out[XNUSU_HDR_BYTES], const xnusu_msg_hdr_t *hdr) {
    xnusu_put_u32_le(out + 0, hdr->magic);
    xnusu_put_u32_le(out + 4, hdr->version);
    xnusu_put_u16_le(out + 8, hdr->cmd);
    xnusu_put_u16_le(out + 10, hdr->flags);
    xnusu_put_u32_le(out + 12, hdr->seq);
    xnusu_put_u32_le(out + 16, hdr->payload_len);
    xnusu_put_u32_le(out + 20, hdr->crc32);
}

int xnusu_decode_hdr(const uint8_t in[XNUSU_HDR_BYTES], xnusu_msg_hdr_t *hdr) {
    if (!in || !hdr) return XNUSU_ERR_INVALID;
    hdr->magic       = xnusu_get_u32_le(in + 0);
    hdr->version     = xnusu_get_u32_le(in + 4);
    hdr->cmd         = xnusu_get_u16_le(in + 8);
    hdr->flags       = xnusu_get_u16_le(in + 10);
    hdr->seq         = xnusu_get_u32_le(in + 12);
    hdr->payload_len = xnusu_get_u32_le(in + 16);
    hdr->crc32       = xnusu_get_u32_le(in + 20);
    return XNUSU_ERR_OK;
}

int xnusu_validate_hdr_and_payload(const xnusu_msg_hdr_t *hdr, const uint8_t *payload, size_t payload_len) {
    if (!hdr) return XNUSU_ERR_INVALID;
    if (hdr->magic != XNUSU_PROTO_MAGIC) return XNUSU_ERR_INVALID;
    if (hdr->version != XNUSU_PROTO_VERSION) return XNUSU_ERR_BAD_VERSION;
    if (hdr->payload_len > XNUSU_MAX_PAYLOAD || hdr->payload_len != payload_len) return XNUSU_ERR_INVALID;
    if (payload_len == 0) {
        return hdr->crc32 == 0 ? XNUSU_ERR_OK : XNUSU_ERR_INVALID;
    }
    if (!payload) return XNUSU_ERR_INVALID;
    return xnusu_crc32(payload, payload_len) == hdr->crc32 ? XNUSU_ERR_OK : XNUSU_ERR_INVALID;
}
