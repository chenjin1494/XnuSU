/* SPDX-License-Identifier: MIT
 * Boot-loop counter and automatic Safe Mode recovery state machine.
 * Enters Safe Mode automatically after XNUSU_MAX_BOOT_FAILURES (2) consecutive boots
 * fail to reach boot-completed.
 */
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <string.h>

void xnusu_recovery_init(xnusu_recovery_state_t *st) {
    memset(st, 0, sizeof(*st));
    st->magic = XNUSU_FILE_MAGIC_STATE;
    st->version = XNUSU_FILE_VERSION;
}

void xnusu_recovery_begin_boot(xnusu_recovery_state_t *st, bool boot_arg_safe, bool manual_safe_file) {
    if (!st) return;
    if (st->magic != XNUSU_FILE_MAGIC_STATE || st->version != XNUSU_FILE_VERSION) {
        xnusu_recovery_init(st);
        st->safe_mode_active = 1;
        st->safe_mode_reason = XNUSU_SAFE_CORRUPT_DATA;
        return;
    }
    if (boot_arg_safe) {
        st->safe_mode_active = 1;
        st->safe_mode_reason = XNUSU_SAFE_BOOT_ARG;
        return;
    }
    if (manual_safe_file) {
        st->safe_mode_active = 1;
        st->safe_mode_reason = XNUSU_SAFE_MANUAL_FILE;
        return;
    }
    if (st->boot_attempts < 0xffffffffu) {
        st->boot_attempts++;
    }
    if (st->boot_attempts >= XNUSU_MAX_BOOT_FAILURES) {
        st->safe_mode_active = 1;
        st->safe_mode_reason = XNUSU_SAFE_BOOT_LOOP;
    }
}

void xnusu_recovery_mark_boot_completed(xnusu_recovery_state_t *st) {
    if (!st) return;
    st->boot_attempts = 0;
    st->last_boot_completed_seq++;
    /* Clearing boot-loop Safe Mode requires explicit operator action so users can inspect failures. */
}

void xnusu_recovery_set_manual_safe_mode(xnusu_recovery_state_t *st, bool enable, xnusu_safe_reason_t reason) {
    if (!st) return;
    if (enable) {
        st->safe_mode_active = 1;
        st->safe_mode_reason = (uint32_t)(reason == XNUSU_SAFE_NONE ? XNUSU_SAFE_MANUAL_FILE : reason);
    } else {
        st->safe_mode_active = 0;
        st->safe_mode_reason = XNUSU_SAFE_NONE;
        st->boot_attempts = 0;
    }
    st->config_generation++;
}

bool xnusu_recovery_modules_allowed(const xnusu_recovery_state_t *st) {
    return st != NULL && st->safe_mode_active == 0;
}
