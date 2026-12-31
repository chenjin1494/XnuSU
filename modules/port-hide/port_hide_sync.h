/* SPDX-License-Identifier: MIT */
#ifndef XNUSU_PORT_HIDE_SYNC_H
#define XNUSU_PORT_HIDE_SYNC_H

#include "xnusu/core.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char root[PATH_MAX];
    char mod_id[XNUSU_MOD_ID_MAX];
    char data_dir[PATH_MAX];
    char config_path[PATH_MAX];
    char default_path[PATH_MAX];
    char ports_bin[PATH_MAX];
} ph_paths_t;

const char *ph_default_json(void);
void ph_resolve_paths(ph_paths_t *out);
int  ph_ensure_config(const ph_paths_t *p, char **out_json, size_t *out_len);
int  ph_parse_span(const char *s, uint16_t *out_start, uint16_t *out_end);
int  ph_save_config_from_table(const ph_paths_t *p, bool enabled, const xnusu_port_table_t *mod_tbl);
int  ph_sync_to_kernel(const ph_paths_t *p, bool *out_enabled, uint32_t *out_mod_rules, uint32_t *out_total_rules, int *out_kctl_rc);

#endif /* XNUSU_PORT_HIDE_SYNC_H */
