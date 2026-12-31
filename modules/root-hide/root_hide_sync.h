/* SPDX-License-Identifier: MIT
 * Shared config/JSON/kernel sync helpers for modules/root-hide.
 */
#ifndef XNUSU_ROOT_HIDE_SYNC_H
#define XNUSU_ROOT_HIDE_SYNC_H

#include "xnusu/core.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

#define RH_MAX_PROC_NAMES 32u

typedef struct {
    char root[PATH_MAX];
    char mod_id[XNUSU_MOD_ID_MAX];
    char data_dir[PATH_MAX];
    char config_path[PATH_MAX];
    char default_path[PATH_MAX];
    char roothide_bin[PATH_MAX];
    char hideprocs_bin[PATH_MAX];
} rh_paths_t;

typedef struct {
    xnusu_roothide_cfg_t cfg;
    bool                 hide_procs;
    uint32_t             proc_count;
    char                 proc_names[RH_MAX_PROC_NAMES][XNUSU_PROC_COMM_MAX];
} rh_mod_config_t;

const char *rh_default_json(void);
void rh_resolve_paths(rh_paths_t *out);
int  rh_ensure_config(const rh_paths_t *p, char **out_json, size_t *out_len);
int  rh_parse_json(const char *json, size_t len, const char *mod_id, rh_mod_config_t *out);
int  rh_format_json(const rh_mod_config_t *mc, char *out, size_t cap);
int  rh_save_config(const rh_paths_t *p, const rh_mod_config_t *mc);
int  rh_sync_to_kernel(const rh_paths_t *p, rh_mod_config_t *out_mc, int *out_rh_krc, int *out_hp_krc, uint32_t *out_total_hp);

#endif /* XNUSU_ROOT_HIDE_SYNC_H */
