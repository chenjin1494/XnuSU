/* SPDX-License-Identifier: MIT
 * Shared backup/restore (JSON) and bugreport.zip builders for xnusud and xnusu.
 */
#ifndef XNUSU_BACKUP_DIAG_H
#define XNUSU_BACKUP_DIAG_H

#include "xnusu/types.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int xnusu_export_backup_json(
    const char *root,
    const xnusu_policy_table_t *allow,
    uint8_t **out_json,
    size_t *out_len);

int xnusu_import_backup_json(
    const char *root,
    const uint8_t *json,
    size_t len,
    xnusu_policy_table_t *out_allow,
    bool *out_allow_changed,
    char *out_msg,
    size_t out_msg_cap);

int xnusu_build_bugreport_zip(
    const char *root,
    const xnusu_policy_table_t *allow,
    const xnusu_overlay_table_t *overlays,
    const xnusu_tweak_table_t *tweaks,
    const char *health_json,
    size_t health_len,
    uint8_t **out_zip,
    size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_BACKUP_DIAG_H */
