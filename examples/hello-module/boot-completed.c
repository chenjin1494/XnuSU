/* SPDX-License-Identifier: MIT
 * Minimal native boot-completed hook for XnuSU Stage 2A lifecycle verification.
 */
#include <stdio.h>

int main(void) {
    puts("hello-xnusu: boot-completed executed natively");
    return 0;
}
