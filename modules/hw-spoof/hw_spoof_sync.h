/* SPDX-License-Identifier: MIT
 * Shared config load/save and kernel hwspoof.bin sync helpers for modules/hw-spoof.
 */
#ifndef HW_SPOOF_SYNC_H
#define HW_SPOOF_SYNC_H

#include "xnusu/core.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct {
    char root[PATH_MAX];
    char mod_id[XNUSU_MOD_ID_MAX];
    char data_dir[PATH_MAX];
    char config_path[PATH_MAX];
    char default_path[PATH_MAX];
    char hwspoof_bin[PATH_MAX];
} hw_paths_t;

void hw_resolve_paths(hw_paths_t *out);
const char *hw_default_json(void);
int hw_ensure_config(const hw_paths_t *p, char **out_json, size_t *out_len);
int hw_save_config(const hw_paths_t *p, const xnusu_hw_spoof_cfg_t *cfg);
int hw_sync_to_kernel(const hw_paths_t *p, xnusu_hw_spoof_cfg_t *out_cfg, int *out_kctl_rc);

#endif /* HW_SPOOF_SYNC_H */
