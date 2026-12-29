/* SPDX-License-Identifier: MIT
 * Sample native action hook for hello-xnusu (invoked by `xnusu module action` or Manager).
 */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    const char *mod_id = getenv("XNUSU_MOD_ID");
    const char *data_dir = getenv("XNUSU_MOD_DATA_DIR");
    printf("hello-xnusu: action executed (id=%s data=%s argc=%d)\n",
           mod_id ? mod_id : "?", data_dir ? data_dir : "?", argc - 1);
    for (int i = 1; i < argc; i++) {
        printf("arg[%d]=%s\n", i, argv[i]);
    }
    return 0;
}
