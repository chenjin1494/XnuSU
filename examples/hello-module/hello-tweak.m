/* SPDX-License-Identifier: MIT
 * Minimal opt-in tweak dylib for XnuSULoader.dylib Stage 2A live verification.
 * Sets XNUSU_HELLO_TWEAK_LOADED=1 in the matched process environment only.
 */
#include <stdlib.h>

__attribute__((constructor))
static void xnusu_hello_tweak_init(void) {
    setenv("XNUSU_HELLO_TWEAK_LOADED", "1", 1);
}
