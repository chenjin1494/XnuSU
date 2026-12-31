/* SPDX-License-Identifier: MIT
 * Native arm64e post-fs-data hook for modules/root-hide.
 */
#include "root_hide_sync.h"

#include <stdio.h>

int main(void) {
    rh_paths_t paths;
    rh_resolve_paths(&paths);
    rh_mod_config_t mc;
    int rh_krc = -1, hp_krc = -1;
    uint32_t total_hp = 0;
    int rc = rh_sync_to_kernel(&paths, &mc, &rh_krc, &hp_krc, &total_hp);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "root-hide: post-fs-data sync failed (rc=%d)\n", rc);
        return 1;
    }
    printf("root-hide: enabled=%u mode=%s flags=0x%x apps=%u paths=%u hprocs=%u rh_krc=%d hp_krc=%d\n",
           mc.cfg.enabled,
           mc.cfg.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY ? "denylist" : "all-third-party",
           mc.cfg.flags, mc.cfg.app_count, mc.cfg.custom_path_count, total_hp, rh_krc, hp_krc);
    return 0;
}
