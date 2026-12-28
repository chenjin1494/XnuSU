/* SPDX-License-Identifier: MIT
 * Minimal native service hook for XnuSU Stage 2A lifecycle verification.
 */
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_term(int sig) { (void)sig; g_stop = 1; }

int main(void) {
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    printf("hello-xnusu: service started pid=%d\n", (int)getpid());
    fflush(stdout);
    while (!g_stop) {
        sleep(1);
    }
    printf("hello-xnusu: service stopped cleanly\n");
    fflush(stdout);
    return 0;
}
