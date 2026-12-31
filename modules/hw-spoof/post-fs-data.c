/* SPDX-License-Identifier: MIT
 * Native arm64e post-fs-data hook for modules/hw-spoof.
 * Initializes moddata/hw-spoof/config.json if absent, writes hwspoof.bin, and pushes kctl 31.
 */
#include "hw_spoof_sync.h"

#include <stdio.h>

int main(void) {
    hw_paths_t paths;
    hw_resolve_paths(&paths);
    xnusu_hw_spoof_cfg_t cfg;
    int krc = -1;
    int rc = hw_sync_to_kernel(&paths, &cfg, &krc);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "hw-spoof: post-fs-data sync failed (rc=%d)\n", rc);
        return 1;
    }
    printf("hw-spoof: enabled=%u preset=%s machine=%s ncpu=%u gpu=%s kctl_rc=%d\n",
           cfg.enabled, cfg.preset_id, cfg.hw_machine, cfg.ncpu, cfg.gpu_name, krc);
    return 0;
}
