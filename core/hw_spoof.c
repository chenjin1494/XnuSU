/* SPDX-License-Identifier: MIT
 * Portable hardware spoofing presets, validation, matching, and config.json codec.
 * Zero Darwin/Foundation dependencies; compiled on host (ASan/UBSan) and iOS arm64e.
 */
#include "xnusu/core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HW_STD_ISA_APPLE (XNUSU_ISA_NEON | XNUSU_ISA_AES | XNUSU_ISA_SHA1 | \
                          XNUSU_ISA_SHA256 | XNUSU_ISA_SHA3 | XNUSU_ISA_FP16 | \
                          XNUSU_ISA_BF16 | XNUSU_ISA_DOTPROD | XNUSU_ISA_CRC32 | \
                          XNUSU_ISA_PAUTH | XNUSU_ISA_BTI)

static const xnusu_hw_preset_t kHwPresets[] = {
    {
        .preset_id          = "ipad17_3_m5",
        .marketing_name     = "iPad Pro 13-inch Wi-Fi (M5)",
        .soc                = "M5",
        .hw_machine         = "iPad17,3",
        .hw_model           = "J820AP",
        .hw_platform        = "t8142",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8142",
        .memsize            = 11993694208ULL, /* 11.17 GiB visible (12 GB SKU) */
        .ncpu               = 9u,
        .p_cores            = 3u,
        .e_cores            = 6u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,  /* 128 KiB */
        .l1d_bytes          = 65536u,   /* 64 KiB */
        .l2_bytes           = 6291456u, /* 6144 KiB */
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 10u,
        .gpu_name           = "Apple M5 GPU",
        .gpu_product        = "Apple M5 GPU",
        .gpu_vendor         = "Apple",
    },
    {
        .preset_id          = "ipad17_1_m5",
        .marketing_name     = "iPad Pro 11-inch Wi-Fi (M5)",
        .soc                = "M5",
        .hw_machine         = "iPad17,1",
        .hw_model           = "J817AP",
        .hw_platform        = "t8142",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8142",
        .memsize            = 12079595520ULL, /* 11.25 GiB visible (12 GB SKU) */
        .ncpu               = 9u,
        .p_cores            = 3u,
        .e_cores            = 6u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,
        .l1d_bytes          = 65536u,
        .l2_bytes           = 6291456u,
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 10u,
        .gpu_name           = "Apple M5 GPU",
        .gpu_product        = "Apple M5 GPU",
        .gpu_vendor         = "Apple",
    },
    {
        .preset_id          = "ipad16_5_m4",
        .marketing_name     = "iPad Pro 13-inch (M4) Wi-Fi",
        .soc                = "M4",
        .hw_machine         = "iPad16,5",
        .hw_model           = "J720AP",
        .hw_platform        = "t8132",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8132",
        .memsize            = 7892002816ULL, /* 7.35 GiB visible (8 GB SKU) */
        .ncpu               = 9u,
        .p_cores            = 3u,
        .e_cores            = 6u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,
        .l1d_bytes          = 65536u,
        .l2_bytes           = 4194304u, /* 4096 KiB */
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 9u,
        .gpu_name           = "Apple M4 GPU",
        .gpu_product        = "Apple M4 GPU",
        .gpu_vendor         = "Apple",
    },
    {
        .preset_id          = "ipad16_3_m4",
        .marketing_name     = "iPad Pro 11-inch (M4) Wi-Fi",
        .soc                = "M4",
        .hw_machine         = "iPad16,3",
        .hw_model           = "J717AP",
        .hw_platform        = "t8132",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8132",
        .memsize            = 7827578880ULL, /* 7.29 GiB visible (8 GB SKU) */
        .ncpu               = 9u,
        .p_cores            = 3u,
        .e_cores            = 6u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,
        .l1d_bytes          = 65536u,
        .l2_bytes           = 4194304u,
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 9u,
        .gpu_name           = "Apple M4 GPU",
        .gpu_product        = "Apple M4 GPU",
        .gpu_vendor         = "Apple",
    },
    {
        .preset_id          = "ipad14_5_m2",
        .marketing_name     = "iPad Pro 12.9-inch (M2) Wi-Fi",
        .soc                = "M2",
        .hw_machine         = "iPad14,5",
        .hw_model           = "J620AP",
        .hw_platform        = "t8112",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8112",
        .memsize            = 7881265152ULL, /* 7.34 GiB visible (8 GB SKU) */
        .ncpu               = 8u,
        .p_cores            = 4u,
        .e_cores            = 4u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,
        .l1d_bytes          = 65536u,
        .l2_bytes           = 4194304u,
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 8u,
        .gpu_name           = "Apple M2 GPU",
        .gpu_product        = "Apple M2 GPU",
        .gpu_vendor         = "Apple",
    },
    {
        .preset_id          = "ipad14_3_m2",
        .marketing_name     = "iPad Pro 11-inch (M2) Wi-Fi",
        .soc                = "M2",
        .hw_machine         = "iPad14,3",
        .hw_model           = "J617AP",
        .hw_platform        = "t8112",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8112",
        .memsize            = 7902740480ULL, /* 7.36 GiB visible (8 GB SKU) */
        .ncpu               = 8u,
        .p_cores            = 4u,
        .e_cores            = 4u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,
        .l1d_bytes          = 65536u,
        .l2_bytes           = 4194304u,
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 8u,
        .gpu_name           = "Apple M2 GPU",
        .gpu_product        = "Apple M2 GPU",
        .gpu_vendor         = "Apple",
    },
    {
        .preset_id          = "iphone17_1_a18p",
        .marketing_name     = "iPhone 16 Pro",
        .soc                = "A18 Pro",
        .hw_machine         = "iPhone17,1",
        .hw_model           = "D93AP",
        .hw_platform        = "t8140",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8140",
        .memsize            = 8042323968ULL, /* 7.49 GiB visible (8 GB SKU) */
        .ncpu               = 6u,
        .p_cores            = 2u,
        .e_cores            = 4u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,
        .l1d_bytes          = 65536u,
        .l2_bytes           = 4194304u,
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 9u,
        .gpu_name           = "Apple A18 Pro GPU",
        .gpu_product        = "Apple A18 Pro GPU",
        .gpu_vendor         = "Apple",
    },
    {
        .preset_id          = "iphone17_2_a18p",
        .marketing_name     = "iPhone 16 Pro Max",
        .soc                = "A18 Pro",
        .hw_machine         = "iPhone17,2",
        .hw_model           = "D94AP",
        .hw_platform        = "t8140",
        .osrelease          = "26.3.0",
        .kern_version       = "Darwin Kernel Version 26.3.0: Tue Dec  9 02:14:22 PST 2026; root:xnu-12377.61.1~1/RELEASE_ARM64_T8140",
        .memsize            = 7988637696ULL, /* 7.44 GiB visible (8 GB SKU) */
        .ncpu               = 6u,
        .p_cores            = 2u,
        .e_cores            = 4u,
        .cacheline          = 128u,
        .pagesize           = 16384u,
        .l1i_bytes          = 131072u,
        .l1d_bytes          = 65536u,
        .l2_bytes           = 4194304u,
        .isa_mask           = HW_STD_ISA_APPLE,
        .default_storage_gb = 256u,
        .gpu_family         = 9u,
        .gpu_name           = "Apple A18 Pro GPU",
        .gpu_product        = "Apple A18 Pro GPU",
        .gpu_vendor         = "Apple",
    },
};

static bool safe_ascii_str(const char *s, size_t max_len, bool allow_empty) {
    if (!s) return false;
    size_t len = strnlen(s, max_len);
    if (len == max_len) return false;
    if (len == 0) return allow_empty;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c >= 0x7fu) return false;
    }
    return true;
}

static bool valid_storage_tier(uint32_t gb) {
    return gb == 0u || gb == 64u || gb == 128u || gb == 256u ||
           gb == 512u || gb == 1024u || gb == 2048u;
}

void xnusu_hw_spoof_init(xnusu_hw_spoof_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = 0;
    cfg->scope = XNUSU_STEALTH_THIRD_PARTY;
    cfg->flags = XNUSU_HW_F_DEFAULT_SAFE;
    cfg->pagesize = 16384u;
    cfg->cacheline = 128u;
    snprintf(cfg->module_id, sizeof(cfg->module_id), "hw-spoof");
}

size_t xnusu_hw_preset_count(void) {
    return sizeof(kHwPresets) / sizeof(kHwPresets[0]);
}

const xnusu_hw_preset_t *xnusu_hw_preset_at(size_t idx) {
    if (idx >= xnusu_hw_preset_count()) return NULL;
    return &kHwPresets[idx];
}

const xnusu_hw_preset_t *xnusu_hw_preset_find(const char *key) {
    if (!key || !key[0]) return NULL;
    for (size_t i = 0; i < xnusu_hw_preset_count(); i++) {
        if (strcmp(kHwPresets[i].preset_id, key) == 0 ||
            strcmp(kHwPresets[i].hw_machine, key) == 0) {
            return &kHwPresets[i];
        }
    }
    return NULL;
}

int xnusu_hw_spoof_apply_preset(xnusu_hw_spoof_cfg_t *cfg, const char *key) {
    if (!cfg || !key) return XNUSU_ERR_INVALID;
    const xnusu_hw_preset_t *p = xnusu_hw_preset_find(key);
    if (!p) return XNUSU_ERR_NOT_FOUND;
    snprintf(cfg->preset_id, sizeof(cfg->preset_id), "%s", p->preset_id);
    snprintf(cfg->hw_machine, sizeof(cfg->hw_machine), "%s", p->hw_machine);
    snprintf(cfg->hw_model, sizeof(cfg->hw_model), "%s", p->hw_model);
    snprintf(cfg->hw_platform, sizeof(cfg->hw_platform), "%s", p->hw_platform);
    snprintf(cfg->osrelease, sizeof(cfg->osrelease), "%s", p->osrelease);
    cfg->osversion[0] = '\0';
    snprintf(cfg->kern_version, sizeof(cfg->kern_version), "%s", p->kern_version);
    cfg->memsize         = p->memsize;
    cfg->ncpu            = p->ncpu;
    cfg->p_cores         = p->p_cores;
    cfg->e_cores         = p->e_cores;
    cfg->cacheline       = p->cacheline;
    cfg->pagesize        = p->pagesize;
    cfg->l1i_bytes       = p->l1i_bytes;
    cfg->l1d_bytes       = p->l1d_bytes;
    cfg->l2_bytes        = p->l2_bytes;
    cfg->isa_mask        = p->isa_mask;
    cfg->storage_tier_gb = p->default_storage_gb;
    cfg->gpu_family      = p->gpu_family;
    snprintf(cfg->gpu_name, sizeof(cfg->gpu_name), "%s", p->gpu_name);
    snprintf(cfg->gpu_product, sizeof(cfg->gpu_product), "%s", p->gpu_product);
    snprintf(cfg->gpu_vendor, sizeof(cfg->gpu_vendor), "%s", p->gpu_vendor);
    return XNUSU_ERR_OK;
}

int xnusu_hw_spoof_validate(const xnusu_hw_spoof_cfg_t *cfg) {
    if (!cfg) return XNUSU_ERR_INVALID;
    if (cfg->enabled > 1u) return XNUSU_ERR_INVALID;
    if (cfg->scope > XNUSU_STEALTH_MATCHED_RULE) return XNUSU_ERR_INVALID;
    if (cfg->scope == XNUSU_STEALTH_MATCHED_RULE && cfg->enabled && cfg->target_rule_id == 0u) {
        return XNUSU_ERR_INVALID;
    }
    if ((cfg->flags & ~XNUSU_HW_F_ALL_MASK) != 0u) return XNUSU_ERR_INVALID;
    if ((cfg->isa_mask & ~XNUSU_ISA_ALL) != 0u) return XNUSU_ERR_INVALID;
    if (cfg->gpu_family_app_count > XNUSU_HW_MAX_GPU_FAM_APPS) return XNUSU_ERR_INVALID;
    if (!safe_ascii_str(cfg->preset_id, sizeof(cfg->preset_id), true)) return XNUSU_ERR_INVALID;
    if (!safe_ascii_str(cfg->module_id, sizeof(cfg->module_id), true)) return XNUSU_ERR_INVALID;
    if (cfg->module_id[0] && !xnusu_module_id_valid(cfg->module_id)) return XNUSU_ERR_INVALID;

    for (uint32_t i = 0; i < cfg->gpu_family_app_count; i++) {
        if (!safe_ascii_str(cfg->gpu_family_apps[i], XNUSU_HW_GPU_APP_STR_MAX, false)) {
            return XNUSU_ERR_INVALID;
        }
    }
    if (!cfg->enabled) return XNUSU_ERR_OK;

    if ((cfg->flags & XNUSU_HW_F_IDENTITY) != 0u) {
        if (!safe_ascii_str(cfg->hw_machine, sizeof(cfg->hw_machine), false)) return XNUSU_ERR_INVALID;
        if (!safe_ascii_str(cfg->hw_model, sizeof(cfg->hw_model), false)) return XNUSU_ERR_INVALID;
    }
    if ((cfg->flags & XNUSU_HW_F_IOKIT) != 0u) {
        if (!safe_ascii_str(cfg->hw_platform, sizeof(cfg->hw_platform), true)) return XNUSU_ERR_INVALID;
    }
    if ((cfg->flags & XNUSU_HW_F_CPU_MEM) != 0u) {
        if (cfg->memsize < (512ULL * 1024ULL * 1024ULL) ||
            cfg->memsize > (256ULL * 1024ULL * 1024ULL * 1024ULL)) {
            return XNUSU_ERR_INVALID;
        }
        if (cfg->ncpu == 0u || cfg->ncpu > 64u) return XNUSU_ERR_INVALID;
        if ((cfg->p_cores != 0u || cfg->e_cores != 0u) &&
            (cfg->p_cores + cfg->e_cores != cfg->ncpu)) {
            return XNUSU_ERR_INVALID;
        }
    }
    if ((cfg->flags & XNUSU_HW_F_CACHE) != 0u) {
        if (cfg->pagesize != 16384u && cfg->pagesize != 4096u) return XNUSU_ERR_INVALID;
        if (cfg->cacheline != 64u && cfg->cacheline != 128u) return XNUSU_ERR_INVALID;
        if (cfg->l1i_bytes == 0u || (cfg->l1i_bytes % 1024u) != 0u ||
            cfg->l1d_bytes == 0u || (cfg->l1d_bytes % 1024u) != 0u ||
            cfg->l2_bytes == 0u || (cfg->l2_bytes % 1024u) != 0u) {
            return XNUSU_ERR_INVALID;
        }
        uint32_t max_l1 = cfg->l1i_bytes > cfg->l1d_bytes ? cfg->l1i_bytes : cfg->l1d_bytes;
        if (cfg->l2_bytes < max_l1) return XNUSU_ERR_INVALID;
    }
    if ((cfg->flags & XNUSU_HW_F_DARWIN_VER) != 0u) {
        if (!safe_ascii_str(cfg->osrelease, sizeof(cfg->osrelease), false)) return XNUSU_ERR_INVALID;
        if (!safe_ascii_str(cfg->osversion, sizeof(cfg->osversion), true)) return XNUSU_ERR_INVALID;
        if (!safe_ascii_str(cfg->kern_version, sizeof(cfg->kern_version), false)) return XNUSU_ERR_INVALID;
    }
    if (!valid_storage_tier(cfg->storage_tier_gb)) return XNUSU_ERR_INVALID;
    if ((cfg->flags & XNUSU_HW_F_GPU_NAME) != 0u) {
        if (!safe_ascii_str(cfg->gpu_name, sizeof(cfg->gpu_name), false)) return XNUSU_ERR_INVALID;
        if (!safe_ascii_str(cfg->gpu_product, sizeof(cfg->gpu_product), false)) return XNUSU_ERR_INVALID;
        if (!safe_ascii_str(cfg->gpu_vendor, sizeof(cfg->gpu_vendor), false)) return XNUSU_ERR_INVALID;
    }
    if ((cfg->flags & XNUSU_HW_F_GPU_FAMILY) != 0u) {
        if (cfg->gpu_family < 2u || cfg->gpu_family > 10u) return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}

int xnusu_hw_spoof_add_gpu_app(xnusu_hw_spoof_cfg_t *cfg, const char *app_id) {
    if (!cfg || !safe_ascii_str(app_id, XNUSU_HW_GPU_APP_STR_MAX, false)) return XNUSU_ERR_INVALID;
    for (uint32_t i = 0; i < cfg->gpu_family_app_count; i++) {
        if (strcmp(cfg->gpu_family_apps[i], app_id) == 0) return XNUSU_ERR_OK;
    }
    if (cfg->gpu_family_app_count >= XNUSU_HW_MAX_GPU_FAM_APPS) return XNUSU_ERR_FULL;
    snprintf(cfg->gpu_family_apps[cfg->gpu_family_app_count], XNUSU_HW_GPU_APP_STR_MAX, "%s", app_id);
    cfg->gpu_family_app_count++;
    return XNUSU_ERR_OK;
}

int xnusu_hw_spoof_del_gpu_app(xnusu_hw_spoof_cfg_t *cfg, const char *app_id) {
    if (!cfg || !app_id || !app_id[0]) return XNUSU_ERR_INVALID;
    for (uint32_t i = 0; i < cfg->gpu_family_app_count; i++) {
        if (strcmp(cfg->gpu_family_apps[i], app_id) == 0) {
            for (uint32_t j = i + 1u; j < cfg->gpu_family_app_count; j++) {
                memcpy(cfg->gpu_family_apps[j - 1u], cfg->gpu_family_apps[j], XNUSU_HW_GPU_APP_STR_MAX);
            }
            memset(cfg->gpu_family_apps[cfg->gpu_family_app_count - 1u], 0, XNUSU_HW_GPU_APP_STR_MAX);
            cfg->gpu_family_app_count--;
            return XNUSU_ERR_OK;
        }
    }
    return XNUSU_ERR_NOT_FOUND;
}

bool xnusu_hw_spoof_gpu_app_matches(const xnusu_hw_spoof_cfg_t *cfg, const char *signing_id, const char *comm) {
    if (!cfg || !cfg->enabled || (cfg->flags & XNUSU_HW_F_GPU_FAMILY) == 0u) return false;
    for (uint32_t i = 0; i < cfg->gpu_family_app_count && i < XNUSU_HW_MAX_GPU_FAM_APPS; i++) {
        const char *pat = cfg->gpu_family_apps[i];
        if (!pat[0]) continue;
        if (strcmp(pat, "*") == 0) return true;
        if (signing_id && signing_id[0] && strcmp(pat, signing_id) == 0) return true;
        if (comm && comm[0] && strcmp(pat, comm) == 0) return true;
    }
    return false;
}

/* --- Minimal zero-dependency JSON parser/formatter for moddata/hw-spoof/config.json --- */

static const char *skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *find_json_value(const char *json, size_t len, const char *key) {
    if (!json || !key) return NULL;
    const char *end = json + len;
    char needle[96];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 2 || (size_t)nlen >= sizeof(needle)) return NULL;
    const char *p = json;
    while (p < end) {
        const char *hit = strstr(p, needle);
        if (!hit || hit >= end) return NULL;
        const char *q = skip_ws(hit + nlen, end);
        if (q < end && *q == ':') {
            return skip_ws(q + 1, end);
        }
        p = hit + nlen;
    }
    return NULL;
}

static bool parse_json_bool(const char *json, size_t len, const char *key, bool *out) {
    const char *v = find_json_value(json, len, key);
    if (!v) return false;
    if (strncmp(v, "true", 4) == 0) { *out = true; return true; }
    if (strncmp(v, "false", 5) == 0) { *out = false; return true; }
    return false;
}

static bool parse_json_u64(const char *json, size_t len, const char *key, uint64_t *out) {
    const char *v = find_json_value(json, len, key);
    if (!v || !isdigit((unsigned char)*v)) return false;
    char *ep = NULL;
    unsigned long long val = strtoull(v, &ep, 10);
    if (ep == v) return false;
    *out = (uint64_t)val;
    return true;
}

static bool parse_json_str(const char *json, size_t len, const char *key, char *out, size_t cap) {
    const char *v = find_json_value(json, len, key);
    if (!v || *v != '"') return false;
    const char *end = json + len;
    v++;
    size_t j = 0;
    while (v < end && *v != '"') {
        char c = *v++;
        if (c == '\\' && v < end) {
            c = *v++;
            if (c == 'n') c = '\n';
            else if (c == 'r') c = '\r';
            else if (c == 't') c = '\t';
        }
        if (j + 1u < cap) out[j++] = c;
    }
    if (v >= end || *v != '"') return false;
    out[j] = '\0';
    return true;
}

static void set_flag_opt(const char *json, size_t len, const char *key, uint32_t bit, uint32_t *flags) {
    bool b = false;
    if (parse_json_bool(json, len, key, &b)) {
        if (b) *flags |= bit;
        else *flags &= ~bit;
    }
}

int xnusu_hw_spoof_parse_json(const char *json, size_t len, const char *module_id, xnusu_hw_spoof_cfg_t *out_cfg) {
    if (!json || !out_cfg) return XNUSU_ERR_INVALID;
    /* Make a NUL-terminated copy so strstr stays strictly bounded. */
    char *buf = (char *)malloc(len + 1u);
    if (!buf) return XNUSU_ERR_INTERNAL;
    memcpy(buf, json, len);
    buf[len] = '\0';

    xnusu_hw_spoof_cfg_t cfg;
    xnusu_hw_spoof_init(&cfg);
    if (module_id && module_id[0]) {
        snprintf(cfg.module_id, sizeof(cfg.module_id), "%s", module_id);
    }

    /* Apply preset first (defaults to ipad17_3_m5 if unspecified). */
    char preset[32] = "ipad17_3_m5";
    (void)parse_json_str(buf, len, "preset", preset, sizeof(preset));
    if (strcmp(preset, "custom") == 0) {
        (void)xnusu_hw_spoof_apply_preset(&cfg, "ipad17_3_m5");
        snprintf(cfg.preset_id, sizeof(cfg.preset_id), "custom");
    } else if (xnusu_hw_spoof_apply_preset(&cfg, preset) != XNUSU_ERR_OK) {
        free(buf);
        return XNUSU_ERR_INVALID;
    }

    bool b = true;
    if (parse_json_bool(buf, len, "enabled", &b)) cfg.enabled = b ? 1u : 0u;
    else cfg.enabled = 1u;

    char scope_s[32] = {0};
    if (parse_json_str(buf, len, "scope", scope_s, sizeof(scope_s))) {
        if (strcmp(scope_s, "all") == 0) cfg.scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
        else if (strcmp(scope_s, "third-party") == 0) cfg.scope = XNUSU_STEALTH_THIRD_PARTY;
        else if (strcmp(scope_s, "rule") == 0) cfg.scope = XNUSU_STEALTH_MATCHED_RULE;
        else { free(buf); return XNUSU_ERR_INVALID; }
    }

    uint64_t u64 = 0;
    if (parse_json_u64(buf, len, "target_rule_id", &u64)) cfg.target_rule_id = (uint32_t)u64;

    set_flag_opt(buf, len, "spoof_identity", XNUSU_HW_F_IDENTITY, &cfg.flags);
    set_flag_opt(buf, len, "spoof_cpu_mem", XNUSU_HW_F_CPU_MEM, &cfg.flags);
    set_flag_opt(buf, len, "spoof_cache", XNUSU_HW_F_CACHE, &cfg.flags);
    set_flag_opt(buf, len, "spoof_isa", XNUSU_HW_F_ISA, &cfg.flags);
    set_flag_opt(buf, len, "spoof_darwin", XNUSU_HW_F_DARWIN_VER, &cfg.flags);
    set_flag_opt(buf, len, "spoof_iokit", XNUSU_HW_F_IOKIT, &cfg.flags);
    set_flag_opt(buf, len, "spoof_storage", XNUSU_HW_F_STORAGE_TIER, &cfg.flags);
    set_flag_opt(buf, len, "spoof_gpu_name", XNUSU_HW_F_GPU_NAME, &cfg.flags);
    set_flag_opt(buf, len, "spoof_gpu_family", XNUSU_HW_F_GPU_FAMILY, &cfg.flags);
    set_flag_opt(buf, len, "spoof_clock", XNUSU_HW_F_CLOCK_SYNC, &cfg.flags);

    /* Optional field-level overrides */
    (void)parse_json_str(buf, len, "hw_machine", cfg.hw_machine, sizeof(cfg.hw_machine));
    (void)parse_json_str(buf, len, "hw_model", cfg.hw_model, sizeof(cfg.hw_model));
    (void)parse_json_str(buf, len, "hw_platform", cfg.hw_platform, sizeof(cfg.hw_platform));
    (void)parse_json_str(buf, len, "osrelease", cfg.osrelease, sizeof(cfg.osrelease));
    (void)parse_json_str(buf, len, "osversion", cfg.osversion, sizeof(cfg.osversion));
    (void)parse_json_str(buf, len, "kern_version", cfg.kern_version, sizeof(cfg.kern_version));
    (void)parse_json_str(buf, len, "gpu_name", cfg.gpu_name, sizeof(cfg.gpu_name));
    (void)parse_json_str(buf, len, "gpu_product", cfg.gpu_product, sizeof(cfg.gpu_product));
    (void)parse_json_str(buf, len, "gpu_vendor", cfg.gpu_vendor, sizeof(cfg.gpu_vendor));

    if (parse_json_u64(buf, len, "memsize", &u64)) cfg.memsize = u64;
    if (parse_json_u64(buf, len, "ncpu", &u64)) cfg.ncpu = (uint32_t)u64;
    if (parse_json_u64(buf, len, "p_cores", &u64)) cfg.p_cores = (uint32_t)u64;
    if (parse_json_u64(buf, len, "e_cores", &u64)) cfg.e_cores = (uint32_t)u64;
    if (parse_json_u64(buf, len, "cacheline", &u64)) cfg.cacheline = (uint32_t)u64;
    if (parse_json_u64(buf, len, "pagesize", &u64)) cfg.pagesize = (uint32_t)u64;
    if (parse_json_u64(buf, len, "l1i_bytes", &u64)) cfg.l1i_bytes = (uint32_t)u64;
    if (parse_json_u64(buf, len, "l1d_bytes", &u64)) cfg.l1d_bytes = (uint32_t)u64;
    if (parse_json_u64(buf, len, "l2_bytes", &u64)) cfg.l2_bytes = (uint32_t)u64;
    if (parse_json_u64(buf, len, "isa_mask", &u64)) cfg.isa_mask = (uint32_t)u64;
    if (parse_json_u64(buf, len, "storage_tier_gb", &u64)) cfg.storage_tier_gb = (uint32_t)u64;
    if (parse_json_u64(buf, len, "gpu_family", &u64)) cfg.gpu_family = (uint32_t)u64;

    /* Parse optional gpu_family_apps: ["com.unixnu.iOSEnvCheck", ...] */
    const char *arr = find_json_value(buf, len, "gpu_family_apps");
    if (arr && *arr == '[') {
        const char *p = arr + 1;
        const char *end = buf + len;
        while (p < end) {
            p = skip_ws(p, end);
            if (p >= end || *p == ']') break;
            if (*p == ',') { p++; continue; }
            if (*p != '"') { free(buf); return XNUSU_ERR_INVALID; }
            p++;
            char item[XNUSU_HW_GPU_APP_STR_MAX];
            size_t j = 0;
            while (p < end && *p != '"') {
                char c = *p++;
                if (c == '\\' && p < end) c = *p++;
                if (j + 1u < sizeof(item)) item[j++] = c;
            }
            if (p >= end || *p != '"') { free(buf); return XNUSU_ERR_INVALID; }
            p++;
            item[j] = '\0';
            if (item[0]) {
                int rc = xnusu_hw_spoof_add_gpu_app(&cfg, item);
                if (rc != XNUSU_ERR_OK) { free(buf); return rc; }
            }
        }
    }

    free(buf);
    int vrc = xnusu_hw_spoof_validate(&cfg);
    if (vrc != XNUSU_ERR_OK) return vrc;
    *out_cfg = cfg;
    return XNUSU_ERR_OK;
}

static void json_escape_append(char *out, size_t cap, size_t *pos, const char *s) {
    if (*pos < cap) out[(*pos)++] = '"';
    for (size_t i = 0; s && s[i]; i++) {
        char c = s[i];
        if ((c == '"' || c == '\\') && *pos + 2u < cap) {
            out[(*pos)++] = '\\';
            out[(*pos)++] = c;
        } else if ((unsigned char)c >= 0x20u && *pos + 1u < cap) {
            out[(*pos)++] = c;
        }
    }
    if (*pos < cap) out[(*pos)++] = '"';
}

int xnusu_hw_spoof_format_json(const xnusu_hw_spoof_cfg_t *cfg, char *out, size_t cap) {
    if (!cfg || !out || cap < 256u) return XNUSU_ERR_INVALID;
    const char *scope_s = (cfg->scope == XNUSU_STEALTH_ALL_NON_EXEMPT) ? "all"
                        : (cfg->scope == XNUSU_STEALTH_MATCHED_RULE) ? "rule" : "third-party";
    size_t pos = 0;
    int n = snprintf(
        out, cap,
        "{\n"
        "  \"enabled\": %s,\n"
        "  \"preset\": \"%s\",\n"
        "  \"scope\": \"%s\",\n"
        "  \"target_rule_id\": %u,\n"
        "  \"spoof_identity\": %s,\n"
        "  \"spoof_cpu_mem\": %s,\n"
        "  \"spoof_cache\": %s,\n"
        "  \"spoof_isa\": %s,\n"
        "  \"spoof_darwin\": %s,\n"
        "  \"spoof_iokit\": %s,\n"
        "  \"spoof_storage\": %s,\n"
        "  \"spoof_gpu_name\": %s,\n"
        "  \"spoof_gpu_family\": %s,\n"
        "  \"spoof_clock\": %s,\n"
        "  \"hw_machine\": \"%s\",\n"
        "  \"hw_model\": \"%s\",\n"
        "  \"hw_platform\": \"%s\",\n"
        "  \"osrelease\": \"%s\",\n"
        "  \"osversion\": \"%s\",\n"
        "  \"kern_version\": ",
        cfg->enabled ? "true" : "false",
        cfg->preset_id[0] ? cfg->preset_id : "ipad17_3_m5",
        scope_s,
        cfg->target_rule_id,
        (cfg->flags & XNUSU_HW_F_IDENTITY) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_CPU_MEM) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_CACHE) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_ISA) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_DARWIN_VER) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_IOKIT) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_STORAGE_TIER) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_GPU_NAME) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_GPU_FAMILY) ? "true" : "false",
        (cfg->flags & XNUSU_HW_F_CLOCK_SYNC) ? "true" : "false",
        cfg->hw_machine,
        cfg->hw_model,
        cfg->hw_platform,
        cfg->osrelease,
        cfg->osversion);
    if (n < 0 || (size_t)n >= cap) return XNUSU_ERR_FULL;
    pos = (size_t)n;
    json_escape_append(out, cap, &pos, cfg->kern_version);
    n = snprintf(
        out + pos, cap - pos,
        ",\n"
        "  \"memsize\": %llu,\n"
        "  \"ncpu\": %u,\n"
        "  \"p_cores\": %u,\n"
        "  \"e_cores\": %u,\n"
        "  \"cacheline\": %u,\n"
        "  \"pagesize\": %u,\n"
        "  \"l1i_bytes\": %u,\n"
        "  \"l1d_bytes\": %u,\n"
        "  \"l2_bytes\": %u,\n"
        "  \"isa_mask\": %u,\n"
        "  \"storage_tier_gb\": %u,\n"
        "  \"gpu_family\": %u,\n"
        "  \"gpu_name\": \"%s\",\n"
        "  \"gpu_product\": \"%s\",\n"
        "  \"gpu_vendor\": \"%s\",\n"
        "  \"gpu_family_apps\": [",
        (unsigned long long)cfg->memsize,
        cfg->ncpu, cfg->p_cores, cfg->e_cores,
        cfg->cacheline, cfg->pagesize,
        cfg->l1i_bytes, cfg->l1d_bytes, cfg->l2_bytes,
        cfg->isa_mask, cfg->storage_tier_gb, cfg->gpu_family,
        cfg->gpu_name, cfg->gpu_product, cfg->gpu_vendor);
    if (n < 0 || pos + (size_t)n >= cap) return XNUSU_ERR_FULL;
    pos += (size_t)n;
    for (uint32_t i = 0; i < cfg->gpu_family_app_count; i++) {
        if (i > 0 && pos + 2u < cap) { out[pos++] = ','; out[pos++] = ' '; }
        json_escape_append(out, cap, &pos, cfg->gpu_family_apps[i]);
    }
    n = snprintf(out + pos, cap - pos, "]\n}\n");
    if (n < 0 || pos + (size_t)n >= cap) return XNUSU_ERR_FULL;
    return XNUSU_ERR_OK;
}
