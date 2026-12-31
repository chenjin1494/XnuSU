/* SPDX-License-Identifier: MIT
 * Native arm64e post-fs-data hook for modules/port-hide.
 * Initializes moddata/port-hide/config.json if absent, merges into ports.bin, and pushes kctl 25.
 */
#include "port_hide_sync.h"

#include <stdio.h>

int main(void) {
    ph_paths_t paths;
    ph_resolve_paths(&paths);
    bool enabled = false;
    uint32_t mod_rules = 0, total_rules = 0;
    int krc = -1;
    int rc = ph_sync_to_kernel(&paths, &enabled, &mod_rules, &total_rules, &krc);
    if (rc != XNUSU_ERR_OK) {
        fprintf(stderr, "port-hide: post-fs-data sync failed (rc=%d)\n", rc);
        return 1;
    }
    printf("port-hide: enabled=%d mod_rules=%u total_rules=%u kctl_rc=%d\n",
           enabled ? 1 : 0, mod_rules, total_rules, krc);
    return 0;
}
