/* SPDX-License-Identifier: MIT
 * su - Kernel-authenticated privilege transition helper for XnuSU.
 * Prefers standalone XNUSU_SH_PATH under jb=0, falling back to Procursus sh/bash.
 */
#include "../daemon/kctl_client.h"
#include "xnusu/paths.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static const char *find_shell(int *out_errno) {
    static const char *const kCandidates[] = {
        XNUSU_SH_PATH,
        XNUSU_FALLBACK_SH,
        XNUSU_FALLBACK_BASH,
    };
    int last_err = ENOENT;
    for (size_t i = 0; i < sizeof(kCandidates) / sizeof(kCandidates[0]); i++) {
        if (access(kCandidates[i], X_OK) == 0) {
            if (out_errno) *out_errno = 0;
            return kCandidates[i];
        }
        last_err = errno;
    }
    if (out_errno) *out_errno = last_err;
    return NULL;
}

static int run_child_and_revoke(xnusu_kctl_t *kc, const char *exec_path, char *const argv[], bool use_execvp, bool verbose) {
    pid_t child = fork();
    if (child == 0) {
        if (use_execvp) {
            execvp(exec_path, argv);
        } else {
            execve(exec_path, argv, environ);
        }
        if (verbose) fprintf(stderr, "su: exec %s failed (errno=%d: %s)\n", exec_path, errno, strerror(errno));
        _exit(127);
    }
    int exit_code = 1;
    if (child > 0) {
        int st = 0;
        (void)waitpid(child, &st, 0);
        exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    }
    (void)xnusu_kctl_call(kc, XNUSU_CMD_REVOKE_ROOT, NULL, 0, NULL, NULL, 0, NULL);
    xnusu_kctl_close(kc);
    return exit_code;
}

int main(int argc, char **argv) {
    bool verbose = false;
    bool preserve_env = false;
    const char *command = NULL;
    uint32_t req_profile = XNUSU_PROF_DEFAULT_ROOT;
    int i = 1;

    while (i < argc) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
            i++;
        } else if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--preserve-env") == 0) {
            preserve_env = true;
            i++;
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            command = argv[++i];
            i++;
        } else if (strcmp(argv[i], "--full-fs") == 0) {
            req_profile |= XNUSU_PROF_FULL_FS;
            i++;
        } else if (strcmp(argv[i], "--no-sandbox") == 0) {
            req_profile |= XNUSU_PROF_NO_SANDBOX;
            i++;
        } else if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        } else {
            break;
        }
    }

    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open(&kc);
    if (rc != XNUSU_ERR_OK) {
        if (verbose) fprintf(stderr, "su: control channel unavailable (%d)\n", rc);
        return 1;
    }

    xnusu_grant_req_t req;
    memset(&req, 0, sizeof(req));
    req.target_uid = 0;
    req.target_gid = 0;
    req.requested_profile = req_profile;

    xnusu_grant_resp_t resp;
    size_t rlen = 0;
    memset(&resp, 0, sizeof(resp));
    rc = xnusu_kctl_call(&kc, XNUSU_CMD_GRANT_ROOT, (const uint8_t *)&req, sizeof(req),
                         NULL, (uint8_t *)&resp, sizeof(resp), &rlen);
    if (rc != XNUSU_ERR_OK || rlen != sizeof(resp)) {
        if (verbose) fprintf(stderr, "su: denied (%d)\n", rc);
        xnusu_kctl_close(&kc);
        return 1;
    }

    if (!preserve_env) {
        static const char *const kCleanPath =
            XNUSU_BIN_DIR ":/usr/bin:/bin:/usr/sbin:/sbin:/private/var/db/.sysdata.9c4e7a2b/usr/bin:/private/var/db/.sysdata.9c4e7a2b/bin";
        setenv("PATH", kCleanPath, 1);
        setenv("USER", "root", 1);
        setenv("LOGNAME", "root", 1);
        setenv("HOME", "/private/var/root", 1);
    }

    if (command != NULL) {
        int sh_err = 0;
        const char *sh = find_shell(&sh_err);
        if (!sh) {
            if (verbose) fprintf(stderr, "su: no shell available for -c (errno=%d: %s)\n", sh_err, strerror(sh_err));
            (void)xnusu_kctl_call(&kc, XNUSU_CMD_REVOKE_ROOT, NULL, 0, NULL, NULL, 0, NULL);
            xnusu_kctl_close(&kc);
            return 127;
        }
        char *sh_argv[] = { (char *)sh, (char *)"-c", (char *)command, NULL };
        return run_child_and_revoke(&kc, sh, sh_argv, false, verbose);
    }

    if (i < argc) {
        return run_child_and_revoke(&kc, argv[i], &argv[i], true, verbose);
    }

    const char *sh = find_shell(NULL);
    if (!sh) {
        printf("uid=%u gid=%u rule=%u profile=0x%x\n",
               (unsigned)getuid(), (unsigned)getgid(), resp.rule_id, resp.granted_profile);
        (void)xnusu_kctl_call(&kc, XNUSU_CMD_REVOKE_ROOT, NULL, 0, NULL, NULL, 0, NULL);
        xnusu_kctl_close(&kc);
        return 0;
    }
    char *sh_argv[] = { (char *)sh, NULL };
    return run_child_and_revoke(&kc, sh, sh_argv, false, verbose);
}
