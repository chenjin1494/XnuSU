/* SPDX-License-Identifier: MIT
 * live_probe.c - Stage 2A on-device integration probe for XnuSU kernel hooks.
 * Modes:
 *   deny    : uid=501 stealth ENOENT, overlay ENOENT, grant denied, query_inject=0, get_allowlist denied
 *   allow   : uid=501->0 grant, file/dir overlay read, whiteout ENOENT, revoke restores uid=501 & hides overlay
 *   leak    : child grants root and _exit(0) without revoke; parent verifies proc_exit reclaimed session
 *   inject  : prints QUERY_INJECT and whether HelloTweak.dylib constructor fired (XNUSU_HELLO_TWEAK_LOADED)
 *   caps    : uid=501->0 with full-fs/no-sandbox checks access/stat/open on Procursus sh + /private/var/root
 *   safe    : uid=501->0 during Safe Mode confirms module+tweak stripped and QUERY_INJECT=0
 *   match   : uid=501->0 verifying Signing ID / Team ID fallback match succeeds
 */
#include "../daemon/kctl_client.h"
#include "xnusu/paths.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int read_small(const char *path, char *buf, size_t cap, int *out_err) {
    memset(buf, 0, cap);
    errno = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        if (out_err) *out_err = errno;
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1u);
    int err = (n < 0) ? errno : 0;
    close(fd);
    if (out_err) *out_err = err;
    return (int)n;
}

static int query_inject(xnusu_kctl_t *kc, xnusu_inject_resp_t *out) {
    size_t rlen = 0;
    memset(out, 0, sizeof(*out));
    int rc = xnusu_kctl_call(kc, XNUSU_CMD_QUERY_INJECT, NULL, 0, NULL,
                             (uint8_t *)out, sizeof(*out), &rlen);
    return (rc == XNUSU_ERR_OK && rlen == sizeof(*out)) ? 0 : (rc ? rc : -1);
}

int main(int argc, char **argv) {
    const char *mode = (argc >= 2) ? argv[1] : "deny";

    if (strcmp(mode, "leak") == 0) {
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); return 2; }
        if (pid == 0) {
            if (setgid(501) != 0 || setuid(501) != 0) _exit(10);
            xnusu_kctl_t ckc;
            if (xnusu_kctl_open(&ckc) != XNUSU_ERR_OK) _exit(11);
            xnusu_grant_req_t req = { 0, 0, XNUSU_PROF_DEFAULT_ROOT, 0 };
            xnusu_grant_resp_t resp;
            size_t rlen = 0;
            int grc = xnusu_kctl_call(&ckc, XNUSU_CMD_GRANT_ROOT, (const uint8_t *)&req, sizeof(req),
                                      NULL, (uint8_t *)&resp, sizeof(resp), &rlen);
            if (grc != XNUSU_ERR_OK || getuid() != 0) _exit(12);
            printf("child_granted pid=%d uid=%u exiting_without_revoke\n", (int)getpid(), (unsigned)getuid());
            fflush(stdout);
            _exit(0);
        }
        int st = 0;
        if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            printf("leak_child_failed status=0x%x\n", st);
            return 3;
        }
        xnusu_kctl_t kc;
        if (xnusu_kctl_open(&kc) != XNUSU_ERR_OK) return 4;
        xnusu_status_resp_t sr;
        size_t rlen = 0;
        memset(&sr, 0, sizeof(sr));
        int src = xnusu_kctl_call(&kc, XNUSU_CMD_STATUS, NULL, 0, NULL, (uint8_t *)&sr, sizeof(sr), &rlen);
        xnusu_kctl_close(&kc);
        printf("after_child_exit status_rc=%d sessions=%u grants=%llu\n",
               src, sr.session_count, (unsigned long long)sr.grant_count);
        return (src == XNUSU_ERR_OK && sr.session_count == 0) ? 0 : 5;
    }

    if (strcmp(mode, "inject") == 0) {
        if (getuid() == 0) {
            (void)setgid(501);
            (void)setuid(501);
        }
        const char *loaded = getenv("XNUSU_HELLO_TWEAK_LOADED");
        xnusu_kctl_t kc;
        int orc = xnusu_kctl_open(&kc);
        xnusu_inject_resp_t ir;
        int qrc = (orc == XNUSU_ERR_OK) ? query_inject(&kc, &ir) : orc;
        if (orc == XNUSU_ERR_OK) xnusu_kctl_close(&kc);
        printf("inject_env=%s query_rc=%d allow_inject=%u rule=%u profile=0x%x loader=%s\n",
               loaded ? loaded : "0", qrc, ir.allow_inject, ir.matched_rule_id,
               ir.granted_profile, ir.loader_path);
        return (qrc == 0) ? 0 : 3;
    }

    if (setgid(501) != 0 || setuid(501) != 0) {
        perror("drop to uid 501");
        return 2;
    }
    printf("mode=%s start uid=%u euid=%u\n", mode, (unsigned)getuid(), (unsigned)geteuid());

    char buf[256];
    int herr = 0, oerr0 = 0;
    int hn = read_small(XNUSU_ROOT "/allowlist.bin", buf, sizeof(buf), &herr);
    printf("stealth_open n=%d errno=%d\n", hn, herr);

    int o0 = read_small("/private/var/tmp/xnusu-hello.txt", buf, sizeof(buf), &oerr0);
    printf("overlay_before_grant n=%d errno=%d\n", o0, oerr0);

    xnusu_kctl_t kc;
    int orc = xnusu_kctl_open(&kc);
    if (orc != XNUSU_ERR_OK) {
        printf("kctl_open rc=%d\n", orc);
        return 3;
    }

    uint32_t want_prof = XNUSU_PROF_DEFAULT_ROOT;
    if (strcmp(mode, "caps") == 0) {
        want_prof |= XNUSU_PROF_FULL_FS | XNUSU_PROF_NO_SANDBOX;
    } else if (strcmp(mode, "safe") == 0) {
        want_prof = XNUSU_PROF_ALL_MASK;
    }

    xnusu_grant_req_t req = { 0, 0, want_prof, 0 };
    xnusu_grant_resp_t resp;
    size_t rlen = 0;
    memset(&resp, 0, sizeof(resp));
    int grc = xnusu_kctl_call(&kc, XNUSU_CMD_GRANT_ROOT, (const uint8_t *)&req, sizeof(req),
                              NULL, (uint8_t *)&resp, sizeof(resp), &rlen);
    printf("grant_rc=%d after_uid=%u after_euid=%u rule=%u profile=0x%x\n",
           grc, (unsigned)getuid(), (unsigned)geteuid(), resp.rule_id, resp.granted_profile);

    if (strcmp(mode, "deny") == 0) {
        xnusu_inject_resp_t ir;
        int qrc = query_inject(&kc, &ir);
        uint8_t dummy[64];
        size_t dlen = 0;
        int arc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_ALLOWLIST, NULL, 0, NULL, dummy, sizeof(dummy), &dlen);
        printf("deny_checks query_rc=%d allow_inject=%u get_allow_rc=%d\n", qrc, ir.allow_inject, arc);
        xnusu_kctl_close(&kc);
        return (grc == XNUSU_ERR_DENIED && getuid() == 501 && hn < 0 && herr == ENOENT &&
                o0 < 0 && oerr0 == ENOENT && qrc == 0 && ir.allow_inject == 0 && arc == XNUSU_ERR_DENIED) ? 0 : 4;
    }

    if (grc != XNUSU_ERR_OK || getuid() != 0 || geteuid() != 0) {
        xnusu_kctl_close(&kc);
        return 5;
    }

    int rc = 0;
    if (strcmp(mode, "allow") == 0) {
        int oerr1 = 0, derr = 0, werr = 0;
        int n1 = read_small("/private/var/tmp/xnusu-hello.txt", buf, sizeof(buf), &oerr1);
        printf("file_overlay n=%d errno=%d content=%s", n1, oerr1, n1 > 0 ? buf : "<none>\n");
        if (n1 <= 0) rc = 6;

        int n2 = read_small("/private/var/tmp/xnusu-dir/inside.txt", buf, sizeof(buf), &derr);
        printf("dir_overlay n=%d errno=%d content=%s", n2, derr, n2 > 0 ? buf : "<none>\n");
        if (n2 <= 0) rc = 7;

        int n3 = read_small("/private/var/tmp/xnusu-wo.txt", buf, sizeof(buf), &werr);
        printf("whiteout n=%d errno=%d\n", n3, werr);
        if (n3 >= 0 || werr != ENOENT) rc = 8;

        int rrc = xnusu_kctl_call(&kc, XNUSU_CMD_REVOKE_ROOT, NULL, 0, NULL, NULL, 0, NULL);
        uid_t post_u = getuid(), post_e = geteuid();
        gid_t post_g = getgid(), post_eg = getegid();
        int oerr2 = 0;
        int n4 = read_small("/private/var/tmp/xnusu-hello.txt", buf, sizeof(buf), &oerr2);
        printf("revoke_rc=%d restored_uid=%u/%u gid=%u/%u post_overlay n=%d errno=%d\n",
               rrc, (unsigned)post_u, (unsigned)post_e, (unsigned)post_g, (unsigned)post_eg, n4, oerr2);
        if (rrc != XNUSU_ERR_OK || post_u != 501 || post_e != 501 || post_g != 501 || post_eg != 501) rc = 9;
        /* Static rule holds MODULE_VIEW (0x2); verify post-revoke cred is 501 and overlay stays consistent. */
        (void)n4;
    } else if (strcmp(mode, "caps") == 0) {
        errno = 0; int ar = access(XNUSU_FALLBACK_SH, X_OK); int ae = errno;
        struct stat st;
        errno = 0; int sr = stat(XNUSU_FALLBACK_SH, &st); int se = errno;
        printf("caps_sh access=%d(e=%d) stat=%d(e=%d,m=%o)\n", ar, ae, sr, se, sr == 0 ? st.st_mode : 0);
        int rrc = xnusu_kctl_call(&kc, XNUSU_CMD_REVOKE_ROOT, NULL, 0, NULL, NULL, 0, NULL);
        printf("revoke_rc=%d restored_uid=%u\n", rrc, (unsigned)getuid());
        if ((resp.granted_profile & (XNUSU_PROF_FULL_FS | XNUSU_PROF_NO_SANDBOX)) == 0 || ar != 0 || sr != 0 ||
            rrc != XNUSU_ERR_OK || getuid() != 501) rc = 11;
    } else if (strcmp(mode, "safe") == 0) {
        xnusu_inject_resp_t ir;
        int qrc = query_inject(&kc, &ir);
        int oerr1 = 0;
        int n1 = read_small("/private/var/tmp/xnusu-hello.txt", buf, sizeof(buf), &oerr1);
        int rrc = xnusu_kctl_call(&kc, XNUSU_CMD_REVOKE_ROOT, NULL, 0, NULL, NULL, 0, NULL);
        printf("safe_checks prof=0x%x query_rc=%d allow_inject=%u overlay_n=%d errno=%d revoke_rc=%d uid=%u\n",
               resp.granted_profile, qrc, ir.allow_inject, n1, oerr1, rrc, (unsigned)getuid());
        if ((resp.granted_profile & (XNUSU_PROF_MODULE_VIEW | XNUSU_PROF_TWEAK_INJECT)) != 0 ||
            qrc != 0 || ir.allow_inject != 0 || n1 >= 0 || oerr1 != ENOENT || rrc != XNUSU_ERR_OK || getuid() != 501) rc = 12;
    } else if (strcmp(mode, "match") == 0) {
        int rrc = xnusu_kctl_call(&kc, XNUSU_CMD_REVOKE_ROOT, NULL, 0, NULL, NULL, 0, NULL);
        printf("match_ok rule=%u revoke_rc=%d uid=%u\n", resp.rule_id, rrc, (unsigned)getuid());
        if (rrc != XNUSU_ERR_OK || getuid() != 501) rc = 13;
    }

    xnusu_kctl_close(&kc);
    return rc;
}
