/* SPDX-License-Identifier: MIT
 * Installed app & common system service scanner for XnuSU Stage 3B.
 */
#ifndef XNUSU_APP_SCAN_H
#define XNUSU_APP_SCAN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int xnusu_scan_apps_json(uint8_t **out_json, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* XNUSU_APP_SCAN_H */
