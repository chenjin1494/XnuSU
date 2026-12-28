/* SPDX-License-Identifier: MIT
 * Native post-fs-data hook for hello-xnusu (no /bin/sh required on stripped iPadOS).
 */
#include <stdio.h>

int main(void) {
    puts("hello-xnusu: post-fs-data executed natively");
    return 0;
}
