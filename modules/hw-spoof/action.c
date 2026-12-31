/* SPDX-License-Identifier: MIT
 * Native arm64e action hook for modules/hw-spoof.
 * Commands: status | sync | toggle | reset | presets | preset <id> | gpu-fam-add <app> | gpu-fam-del <app>
 */
#include "hw_spoof_sync.h"
#include "kctl_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int print_status(const hw_paths_t *paths) {
    char *json = NULL;
    size_t jlen = 0;
    if (hw_ensure_config(paths, &json, &jlen) != XNUSU_ERR_OK) return 1;
    xnusu_hw_spoof_cfg_t cfg;
    int rc = xnusu_hw_spoof_parse_json(json, jlen, paths->mod_id, &cfg);
    free(json);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "hw-spoof: config.json parse failed (%d)\n", rc);
        return 1;
    }
    const char *scope_s = (cfg.scope == XNUSU_STEALTH_ALL_NON_EXEMPT) ? "all"
                        : (cfg.scope == XNUSU_STEALTH_MATCHED_RULE) ? "rule" : "third-party";
    printf("enabled=%s preset=%s scope=%s flags=0x%x\n",
           cfg.enabled ? "true" : "false", cfg.preset_id, scope_s, cfg.flags);
    printf("  identity: %s / %s / %s\n", cfg.hw_machine, cfg.hw_model, cfg.hw_platform);
    printf("  cpu/mem:  %uC (%uP+%uE), mem=%llu B, cache=%u/%u/%u KiB\n",
           cfg.ncpu, cfg.p_cores, cfg.e_cores, (unsigned long long)cfg.memsize,
           cfg.l1i_bytes / 1024u, cfg.l1d_bytes / 1024u, cfg.l2_bytes / 1024u);
    printf("  darwin:   %s\n", cfg.osrelease);
    printf("  gpu:      %s (Apple%u, family_spoof=%s, apps=%u)\n",
           cfg.gpu_name, cfg.gpu_family,
           (cfg.flags & XNUSU_HW_F_GPU_FAMILY) ? "on" : "off",
           cfg.gpu_family_app_count);
    for (uint32_t i = 0; i < cfg.gpu_family_app_count; i++) {
        printf("    - %s\n", cfg.gpu_family_apps[i]);
    }
    printf("  storage:  %s (%u GB)\n",
           (cfg.flags & XNUSU_HW_F_STORAGE_TIER) ? "on" : "off", cfg.storage_tier_gb);
    return 0;
}

int main(int argc, char **argv) {
    hw_paths_t paths;
    hw_resolve_paths(&paths);
    const char *cmd = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : "sync";

    if (strcmp(cmd, "status") == 0) return print_status(&paths);
    if (strcmp(cmd, "presets") == 0) {
        for (size_t i = 0; i < xnusu_hw_preset_count(); i++) {
            const xnusu_hw_preset_t *p = xnusu_hw_preset_at(i);
            printf("%s  %s  %s  %uC(%uP+%uE)  Apple%u  %s\n",
                   p->preset_id, p->hw_machine, p->hw_model,
                   p->ncpu, p->p_cores, p->e_cores, p->gpu_family, p->marketing_name);
        }
        return 0;
    }
    if (strcmp(cmd, "sync") == 0) {
        xnusu_hw_spoof_cfg_t cfg;
        int krc = -1;
        int rc = hw_sync_to_kernel(&paths, &cfg, &krc);
        if (rc != XNUSU_ERR_OK) {
            fprintf(stderr, "hw-spoof: sync failed (rc=%d)\n", rc);
            return 1;
        }
        printf("已同步硬件伪装配置: enabled=%s preset=%s machine=%s ncpu=%u gpu=%s kctl_rc=%d\n",
               cfg.enabled ? "true" : "false", cfg.preset_id, cfg.hw_machine, cfg.ncpu, cfg.gpu_name, krc);
        return 0;
    }
    if (strcmp(cmd, "reset") == 0) {
        const char *def = hw_default_json();
        (void)xnusu_fs_mkdir_p(paths.data_dir, 0700);
        if (xnusu_fs_write_atomic(paths.config_path, (const uint8_t *)def, strlen(def), 0600) != XNUSU_ERR_OK) return 1;
        xnusu_hw_spoof_cfg_t cfg;
        int krc = -1;
        if (hw_sync_to_kernel(&paths, &cfg, &krc) != XNUSU_ERR_OK) return 1;
        printf("已恢复默认预设 (%s, %s)，kctl_rc=%d\n", cfg.preset_id, cfg.hw_machine, krc);
        return 0;
    }

    char *json = NULL;
    size_t jlen = 0;
    if (hw_ensure_config(&paths, &json, &jlen) != XNUSU_ERR_OK) return 1;
    xnusu_hw_spoof_cfg_t cfg;
    int prc = xnusu_hw_spoof_parse_json(json, jlen, paths.mod_id, &cfg);
    free(json);
    if (prc != XNUSU_ERR_OK) {
        fprintf(stderr, "hw-spoof: invalid config.json (%d)\n", prc);
        return 1;
    }

    if (strcmp(cmd, "toggle") == 0) {
        cfg.enabled = cfg.enabled ? 0u : 1u;
    } else if (strcmp(cmd, "preset") == 0 && argc >= 3) {
        if (xnusu_hw_spoof_apply_preset(&cfg, argv[2]) != XNUSU_ERR_OK) {
            fprintf(stderr, "hw-spoof: unknown preset %s\n", argv[2]);
            return 1;
        }
        cfg.enabled = 1u;
    } else if (strcmp(cmd, "gpu-fam-add") == 0 && argc >= 3) {
        if (xnusu_hw_spoof_add_gpu_app(&cfg, argv[2]) != XNUSU_ERR_OK) {
            fprintf(stderr, "hw-spoof: gpu-fam-add failed\n");
            return 1;
        }
        cfg.flags |= XNUSU_HW_F_GPU_FAMILY;
    } else if (strcmp(cmd, "gpu-fam-del") == 0 && argc >= 3) {
        if (xnusu_hw_spoof_del_gpu_app(&cfg, argv[2]) != XNUSU_ERR_OK) {
            fprintf(stderr, "hw-spoof: app %s not found\n", argv[2]);
            return 1;
        }
    } else {
        fprintf(stderr, "Usage: action {status | sync | toggle | reset | presets | preset <id> | gpu-fam-add <app> | gpu-fam-del <app>}\n");
        return 1;
    }

    if (hw_save_config(&paths, &cfg) != XNUSU_ERR_OK) {
        fprintf(stderr, "hw-spoof: failed to save config.json\n");
        return 1;
    }
    int krc = -1;
    if (hw_sync_to_kernel(&paths, &cfg, &krc) != XNUSU_ERR_OK) {
        fprintf(stderr, "hw-spoof: failed to sync hwspoof.bin\n");
        return 1;
    }
    printf("ok enabled=%s preset=%s machine=%s flags=0x%x kctl_rc=%d\n",
           cfg.enabled ? "true" : "false", cfg.preset_id, cfg.hw_machine, cfg.flags, krc);
    return 0;
}
