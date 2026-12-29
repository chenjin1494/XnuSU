/* SPDX-License-Identifier: MIT
 * Shared module package installer, bounded hook runner, and process helpers for xnusud / xnusu.
 */
#ifndef XNUSU_MOD_PKG_H
#define XNUSU_MOD_PKG_H

#include "xnusu/types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

const char *xnusu_mod_pkg_find_shell(void);
void        xnusu_json_escape(const char *src, char *dst, size_t cap);

int xnusu_mod_pkg_run_hook_capture(
    const char *mdir,
    const char *stage_name,
    const char *module_id,
    const char *const *extra_env,
    const char *const *args,
    int arg_count,
    int timeout_s,
    char *out_buf,
    size_t out_cap,
    int *out_exit_code);

int xnusu_mod_pkg_install_zip(
    const char *root,
    const uint8_t *zip_data,
    size_t zip_len,
    bool strict_ios_macho,
    char out_mod_id[XNUSU_MOD_ID_MAX],
    bool *out_is_upgrade,
    char *out_msg,
    size_t out_msg_cap);

void xnusu_mod_pkg_run_uninstall(
    const char *root,
    const char *module_id,
    char *out_log,
    size_t out_log_cap);

int xnusu_mod_pkg_respring(int *out_pid);
int xnusu_mod_pkg_reboot(void);

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_MOD_PKG_H */
