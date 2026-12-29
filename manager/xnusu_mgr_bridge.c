/* SPDX-License-Identifier: MIT
 * C bridge implementation for XnuSUManager SwiftUI app (single-socket snapshot fetch).
 */
#include "xnusu_mgr_bridge.h"

#include "../daemon/kctl_client.h"
#include "xnusu/core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

static int fetch_policy_table(xnusu_kctl_t *kc, xnusu_policy_table_t *tbl) {
    uint8_t *buf = (uint8_t *)malloc(XNUSU_MAX_PAYLOAD);
    if (!buf) return XNUSU_ERR_IO;
    size_t rlen = 0;
    int rc = xnusu_kctl_call(kc, XNUSU_CMD_GET_ALLOWLIST, NULL, 0, NULL,
                             buf, XNUSU_MAX_PAYLOAD, &rlen);
    if (rc == XNUSU_ERR_OK) {
        rc = xnusu_decode_allowlist(buf, rlen, tbl);
    }
    free(buf);
    return rc;
}

static int push_policy_table(xnusu_kctl_t *kc, const xnusu_policy_table_t *tbl) {
    uint8_t *buf = NULL;
    size_t len = 0;
    int rc = xnusu_encode_allowlist(tbl, &buf, &len);
    if (rc != XNUSU_ERR_OK) return rc;
    if (len > XNUSU_MAX_PAYLOAD) {
        free(buf);
        return XNUSU_ERR_FULL;
    }
    rc = xnusu_kctl_call(kc, XNUSU_CMD_SET_ALLOWLIST, buf, len, NULL, NULL, 0, NULL);
    free(buf);
    return rc;
}

static void fill_self_info(xnusu_mgr_snapshot_t *snap) {
    snap->self_uid = (uint32_t)getuid();
    snap->self_gid = (uint32_t)getgid();
    snap->self_pid = (uint32_t)getpid();
#if defined(__APPLE__)
    uint32_t sz = (uint32_t)sizeof(snap->self_exec);
    if (_NSGetExecutablePath(snap->self_exec, &sz) == 0) {
        char resolved[PATH_MAX];
        if (realpath(snap->self_exec, resolved) != NULL) {
            strlcpy(snap->self_exec, resolved, sizeof(snap->self_exec));
        }
    }
#endif
}

static void scan_modules_into(xnusu_mgr_snapshot_t *snap) {
    errno = 0;
    DIR *dp = opendir(XNUSU_MODULES_DIR);
    if (!dp) {
        snap->mods_rc = XNUSU_ERR_IO;
        snap->mods_errno = errno;
        return;
    }
    uint32_t n = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL && n < XNUSU_MAX_MODULES) {
        if (de->d_name[0] == '.' || !xnusu_module_id_valid(de->d_name)) continue;
        char prop[PATH_MAX], dis[PATH_MAX], rm[PATH_MAX];
        snprintf(prop, sizeof(prop), "%s/%s/module.prop", XNUSU_MODULES_DIR, de->d_name);
        snprintf(dis, sizeof(dis), "%s/%s/disable", XNUSU_MODULES_DIR, de->d_name);
        snprintf(rm, sizeof(rm), "%s/%s/remove", XNUSU_MODULES_DIR, de->d_name);
        uint8_t *buf = NULL;
        size_t len = 0;
        if (xnusu_fs_read_file(prop, 16384, &buf, &len) != XNUSU_ERR_OK) continue;
        xnusu_module_meta_t meta;
        if (xnusu_module_parse_prop((const char *)buf, len, &meta) == XNUSU_ERR_OK) {
            xnusu_mgr_module_t *dst = &snap->mods[n++];
            strlcpy(dst->id, meta.id, sizeof(dst->id));
            strlcpy(dst->name, meta.name, sizeof(dst->name));
            strlcpy(dst->version, meta.version, sizeof(dst->version));
            dst->version_code = meta.version_code;
            strlcpy(dst->author, meta.author, sizeof(dst->author));
            strlcpy(dst->description, meta.description, sizeof(dst->description));
            strlcpy(dst->update_json, meta.update_json, sizeof(dst->update_json));
            uint32_t mflags = meta.flags;
            char ck[PATH_MAX];
            snprintf(ck, sizeof(ck), "%s/%s/overlay", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_OVERLAY;
            snprintf(ck, sizeof(ck), "%s/%s/tweaks", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_TWEAKS;
            snprintf(ck, sizeof(ck), "%s/%s/post-fs-data", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, X_OK) == 0) mflags |= XNUSU_MOD_FLAG_POST_FS_DATA;
            snprintf(ck, sizeof(ck), "%s/%s/post-fs-data.sh", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_POST_FS_DATA;
            snprintf(ck, sizeof(ck), "%s/%s/service", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, X_OK) == 0) mflags |= XNUSU_MOD_FLAG_SERVICE;
            snprintf(ck, sizeof(ck), "%s/%s/service.sh", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_SERVICE;
            snprintf(ck, sizeof(ck), "%s/%s/boot-completed", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, X_OK) == 0) mflags |= XNUSU_MOD_FLAG_BOOT_COMPLETE;
            snprintf(ck, sizeof(ck), "%s/%s/boot-completed.sh", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_BOOT_COMPLETE;
            snprintf(ck, sizeof(ck), "%s/%s/customize", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, X_OK) == 0) mflags |= XNUSU_MOD_FLAG_CUSTOMIZE;
            snprintf(ck, sizeof(ck), "%s/%s/customize.sh", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_CUSTOMIZE;
            snprintf(ck, sizeof(ck), "%s/%s/uninstall", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, X_OK) == 0) mflags |= XNUSU_MOD_FLAG_UNINSTALL;
            snprintf(ck, sizeof(ck), "%s/%s/uninstall.sh", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_UNINSTALL;
            snprintf(ck, sizeof(ck), "%s/%s/action", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, X_OK) == 0) mflags |= XNUSU_MOD_FLAG_ACTION;
            snprintf(ck, sizeof(ck), "%s/%s/action.sh", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_ACTION;
            snprintf(ck, sizeof(ck), "%s/%s/webroot/index.html", XNUSU_MODULES_DIR, de->d_name);
            if (access(ck, F_OK) == 0) mflags |= XNUSU_MOD_FLAG_WEBROOT;
            dst->flags = mflags;
            dst->disabled = access(dis, F_OK) == 0 ? 1u : 0u;
            dst->remove_pending = access(rm, F_OK) == 0 ? 1u : 0u;
        }
        free(buf);
    }
    closedir(dp);
    snap->mods_count = n;
    snap->mods_rc = XNUSU_ERR_OK;
}

static void read_file_log_into(xnusu_mgr_snapshot_t *snap) {
    if (!snap->filelog_text || snap->filelog_cap < 2u) {
        snap->filelog_rc = XNUSU_ERR_INVALID;
        return;
    }
    snap->filelog_text[0] = '\0';
    errno = 0;
    int fd = open(XNUSU_LOG_FILE, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        snap->filelog_errno = errno;
        snap->filelog_rc = errno == ENOENT ? XNUSU_ERR_NOT_FOUND : XNUSU_ERR_DENIED;
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        snap->filelog_errno = errno;
        snap->filelog_rc = XNUSU_ERR_IO;
        close(fd);
        return;
    }
    size_t want = snap->filelog_cap - 1u;
    if ((uint64_t)st.st_size > want) {
        (void)lseek(fd, st.st_size - (off_t)want, SEEK_SET);
    }
    size_t total = 0;
    while (total < want) {
        ssize_t r = read(fd, snap->filelog_text + total, want - total);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    snap->filelog_text[total] = '\0';
    snap->filelog_rc = XNUSU_ERR_OK;
}

static void read_sysctls_into(xnusu_mgr_snapshot_t *snap) {
#if defined(__APPLE__)
    size_t bsz = sizeof(snap->bootargs_text) - 1u;
    errno = 0;
    if (sysctlbyname("kern.bootargs", snap->bootargs_text, &bsz, NULL, 0) == 0) {
        snap->bootargs_text[bsz < sizeof(snap->bootargs_text) ? bsz : sizeof(snap->bootargs_text) - 1u] = '\0';
        snap->bootargs_rc = XNUSU_ERR_OK;
    } else {
        snap->bootargs_rc = XNUSU_ERR_IO;
        snap->bootargs_errno = errno;
    }
    if (snap->diag_rc != XNUSU_ERR_OK) {
        size_t dsz = sizeof(snap->diag_text) - 1u;
        errno = 0;
        if (sysctlbyname("kern.unixnu_xnusu_diag", snap->diag_text, &dsz, NULL, 0) == 0) {
            snap->diag_text[dsz < sizeof(snap->diag_text) ? dsz : sizeof(snap->diag_text) - 1u] = '\0';
            snap->diag_rc = XNUSU_ERR_OK;
        }
    }
#else
    snap->bootargs_rc = XNUSU_ERR_DISABLED;
#endif
}

void xnusu_mgr_fetch_all(xnusu_mgr_snapshot_t *snap) {
    if (!snap) return;
    char *saved_klog = snap->klog_text;
    size_t saved_klog_cap = snap->klog_cap;
    char *saved_flog = snap->filelog_text;
    size_t saved_flog_cap = snap->filelog_cap;
    memset(snap, 0, sizeof(*snap));
    snap->klog_text = saved_klog;
    snap->klog_cap = saved_klog_cap;
    snap->filelog_text = saved_flog;
    snap->filelog_cap = saved_flog_cap;
    if (snap->klog_text && snap->klog_cap > 0) snap->klog_text[0] = '\0';
    if (snap->filelog_text && snap->filelog_cap > 0) snap->filelog_text[0] = '\0';
    snap->allow_rc = XNUSU_ERR_DISABLED;
    snap->overlay_rc = XNUSU_ERR_DISABLED;
    snap->tweak_rc = XNUSU_ERR_DISABLED;
    snap->diag_rc = XNUSU_ERR_DISABLED;
    snap->klog_rc = XNUSU_ERR_DISABLED;
    fill_self_info(snap);

    xnusu_kctl_t kc;
    int32_t stage = 0, err = 0;
    int rc = xnusu_kctl_open_diag(&kc, &stage, &err);
    snap->status.open_stage = stage;
    snap->status.os_errno = err;
    snap->status.rc = rc;

    if (rc == XNUSU_ERR_OK) {
        xnusu_status_resp_t st;
        size_t rlen = 0;
        memset(&st, 0, sizeof(st));
        int src = xnusu_kctl_call(&kc, XNUSU_CMD_STATUS, NULL, 0, NULL,
                                  (uint8_t *)&st, sizeof(st), &rlen);
        snap->status.rc = (src == XNUSU_ERR_OK && rlen == sizeof(st)) ? XNUSU_ERR_OK : (src ? src : XNUSU_ERR_INVALID);
        if (snap->status.rc == XNUSU_ERR_OK) {
            snap->status.proto_version = st.proto_version;
            snap->status.enabled = st.enabled;
            snap->status.safe_mode_active = st.safe_mode_active;
            snap->status.safe_mode_reason = st.safe_mode_reason;
            snap->status.boot_attempts = st.boot_attempts;
            snap->status.rule_count = st.rule_count;
            snap->status.overlay_count = st.overlay_count;
            snap->status.session_count = st.session_count;
            snap->status.grant_count = st.grant_count;
            snap->status.deny_count = st.deny_count;
            snap->status.inject_count = st.inject_count;
            snap->status.overlay_hit_count = st.overlay_hit_count;
        }

        xnusu_policy_table_t *pt = (xnusu_policy_table_t *)malloc(sizeof(*pt));
        if (pt) {
            int arc = fetch_policy_table(&kc, pt);
            snap->allow_rc = arc;
            if (arc == XNUSU_ERR_OK) {
                snap->rules_gen = pt->generation;
                snap->rules_count = pt->rule_count <= XNUSU_MAX_RULES ? pt->rule_count : XNUSU_MAX_RULES;
                for (uint32_t i = 0; i < snap->rules_count; i++) {
                    const xnusu_allow_rule_t *s = &pt->rules[i];
                    xnusu_mgr_rule_t *d = &snap->rules[i];
                    d->rule_id = s->rule_id;
                    d->enabled = s->enabled;
                    d->match_mode = s->match_mode;
                    d->profile = s->profile;
                    xnusu_bytes_to_hex(s->cdhash, XNUSU_CDHASH_LEN, d->cdhash_hex);
                    strlcpy(d->exec_path, s->exec_path, sizeof(d->exec_path));
                    strlcpy(d->signing_id, s->signing_id, sizeof(d->signing_id));
                    strlcpy(d->team_id, s->team_id, sizeof(d->team_id));
                    strlcpy(d->note, s->note, sizeof(d->note));
                }
            }
            free(pt);
        }

        uint8_t *raw = (uint8_t *)malloc(XNUSU_MAX_PAYLOAD);
        if (raw) {
            size_t olen = 0;
            int orc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_OVERLAYS, NULL, 0, NULL, raw, XNUSU_MAX_PAYLOAD, &olen);
            if (orc == XNUSU_ERR_OK) {
                xnusu_overlay_table_t *ot = (xnusu_overlay_table_t *)malloc(sizeof(*ot));
                if (ot) {
                    orc = xnusu_decode_overlays(raw, olen, ot);
                    if (orc == XNUSU_ERR_OK) {
                        snap->overlays_gen = ot->generation;
                        snap->overlays_count = ot->rule_count <= XNUSU_MAX_OVERLAYS ? ot->rule_count : XNUSU_MAX_OVERLAYS;
                        for (uint32_t i = 0; i < snap->overlays_count; i++) {
                            const xnusu_overlay_rule_t *s = &ot->rules[i];
                            xnusu_mgr_overlay_t *d = &snap->overlays[i];
                            d->enabled = s->enabled;
                            d->is_dir = s->is_dir;
                            d->is_whiteout = s->is_whiteout;
                            d->scope = s->scope;
                            d->target_rule_id = s->target_rule_id;
                            d->priority = s->priority;
                            strlcpy(d->module_id, s->module_id, sizeof(d->module_id));
                            strlcpy(d->virtual_path, s->virtual_path, sizeof(d->virtual_path));
                            strlcpy(d->real_path, s->real_path, sizeof(d->real_path));
                        }
                    }
                    free(ot);
                }
            }
            snap->overlay_rc = orc;

            size_t tlen = 0;
            int trc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_TWEAK_FILTERS, NULL, 0, NULL, raw, XNUSU_MAX_PAYLOAD, &tlen);
            if (trc == XNUSU_ERR_OK) {
                xnusu_tweak_table_t *tt = (xnusu_tweak_table_t *)malloc(sizeof(*tt));
                if (tt) {
                    trc = xnusu_decode_tweaks(raw, tlen, tt);
                    if (trc == XNUSU_ERR_OK) {
                        snap->tweaks_gen = tt->generation;
                        snap->tweaks_count = tt->rule_count <= XNUSU_MAX_TWEAK_RULES ? tt->rule_count : XNUSU_MAX_TWEAK_RULES;
                        for (uint32_t i = 0; i < snap->tweaks_count; i++) {
                            const xnusu_tweak_rule_t *s = &tt->rules[i];
                            xnusu_mgr_tweak_t *d = &snap->tweaks[i];
                            d->enabled = s->enabled;
                            d->require_all = s->require_all;
                            d->has_classes = s->has_classes;
                            d->bundle_count = s->bundle_count <= XNUSU_MAX_K_FILTER ? s->bundle_count : XNUSU_MAX_K_FILTER;
                            d->exec_count = s->exec_count <= XNUSU_MAX_K_FILTER ? s->exec_count : XNUSU_MAX_K_FILTER;
                            strlcpy(d->module_id, s->module_id, sizeof(d->module_id));
                            for (uint32_t j = 0; j < d->bundle_count; j++) strlcpy(d->bundles[j], s->bundles[j], sizeof(d->bundles[j]));
                            for (uint32_t j = 0; j < d->exec_count; j++) strlcpy(d->execs[j], s->execs[j], sizeof(d->execs[j]));
                        }
                    }
                    free(tt);
                }
            }
            snap->tweak_rc = trc;
            free(raw);
        }

        size_t dlen = 0;
        int drc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_DIAG, NULL, 0, NULL,
                                  (uint8_t *)snap->diag_text, sizeof(snap->diag_text) - 1u, &dlen);
        snap->diag_rc = drc;
        if (drc == XNUSU_ERR_OK) {
            snap->diag_text[dlen < sizeof(snap->diag_text) ? dlen : sizeof(snap->diag_text) - 1u] = '\0';
        }

        if (snap->klog_text && snap->klog_cap >= 2u) {
            size_t llen = 0;
            int lrc = xnusu_kctl_call(&kc, XNUSU_CMD_GET_LOG, NULL, 0, NULL,
                                      (uint8_t *)snap->klog_text, snap->klog_cap - 1u, &llen);
            snap->klog_rc = lrc;
            if (lrc == XNUSU_ERR_OK) {
                snap->klog_text[llen < snap->klog_cap ? llen : snap->klog_cap - 1u] = '\0';
            }
        }

        xnusu_sync_state_resp_t ss;
        size_t sslen = 0;
        memset(&ss, 0, sizeof(ss));
        if (xnusu_kctl_call(&kc, XNUSU_CMD_GET_SYNC_STATE, NULL, 0, NULL,
                            (uint8_t *)&ss, sizeof(ss), &sslen) == XNUSU_ERR_OK &&
            sslen == sizeof(ss)) {
            snap->pending_mod_actions = ss.pending_mod_actions;
        }
        xnusu_kctl_close(&kc);
    }

    scan_modules_into(snap);
    read_sysctls_into(snap);
    read_file_log_into(snap);
}

int32_t xnusu_mgr_upsert_rule(const xnusu_mgr_rule_t *rule, int32_t *out_errno) {
    if (out_errno) *out_errno = 0;
    if (!rule) return XNUSU_ERR_INVALID;

    xnusu_allow_rule_t native;
    memset(&native, 0, sizeof(native));
    native.rule_id = rule->rule_id;
    native.enabled = rule->enabled ? 1u : 0u;
    native.match_mode = rule->match_mode;
    native.profile = rule->profile;
    strlcpy(native.exec_path, rule->exec_path, sizeof(native.exec_path));
    strlcpy(native.signing_id, rule->signing_id, sizeof(native.signing_id));
    strlcpy(native.team_id, rule->team_id, sizeof(native.team_id));
    strlcpy(native.note, rule->note, sizeof(native.note));
    if (rule->cdhash_hex[0] != '\0') {
        if (xnusu_hex_to_bytes(rule->cdhash_hex, native.cdhash, XNUSU_CDHASH_LEN) != 0) {
            return XNUSU_ERR_INVALID;
        }
    }
    int vrc = xnusu_policy_validate_rule(&native);
    if (vrc != XNUSU_ERR_OK) return vrc;

    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open_diag(&kc, NULL, out_errno);
    if (rc != XNUSU_ERR_OK) return rc;

    xnusu_policy_table_t *tbl = (xnusu_policy_table_t *)malloc(sizeof(*tbl));
    if (!tbl) {
        xnusu_kctl_close(&kc);
        return XNUSU_ERR_IO;
    }
    rc = fetch_policy_table(&kc, tbl);
    if (rc == XNUSU_ERR_OK) rc = xnusu_policy_upsert_rule(tbl, &native);
    if (rc == XNUSU_ERR_OK) rc = push_policy_table(&kc, tbl);
    free(tbl);
    xnusu_kctl_close(&kc);
    return rc;
}

int32_t xnusu_mgr_delete_rule(uint32_t rule_id, int32_t *out_errno) {
    if (out_errno) *out_errno = 0;
    if (rule_id == 0) return XNUSU_ERR_INVALID;
    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open_diag(&kc, NULL, out_errno);
    if (rc != XNUSU_ERR_OK) return rc;
    xnusu_policy_table_t *tbl = (xnusu_policy_table_t *)malloc(sizeof(*tbl));
    if (!tbl) { xnusu_kctl_close(&kc); return XNUSU_ERR_IO; }
    rc = fetch_policy_table(&kc, tbl);
    if (rc == XNUSU_ERR_OK) rc = xnusu_policy_remove_rule(tbl, rule_id);
    if (rc == XNUSU_ERR_OK) rc = push_policy_table(&kc, tbl);
    free(tbl);
    xnusu_kctl_close(&kc);
    return rc;
}

int32_t xnusu_mgr_set_safe_mode(int32_t enable, uint32_t reason, int32_t *out_errno) {
    if (out_errno) *out_errno = 0;
    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open_diag(&kc, NULL, out_errno);
    if (rc != XNUSU_ERR_OK) return rc;
    xnusu_safe_mode_req_t req;
    req.enable = enable ? 1u : 0u;
    req.reason = enable ? (reason ? reason : XNUSU_SAFE_MANUAL_FILE) : 0u;
    rc = xnusu_kctl_call(&kc, XNUSU_CMD_SET_SAFE_MODE,
                         (const uint8_t *)&req, sizeof(req), NULL, NULL, 0, NULL);
    xnusu_kctl_close(&kc);
    return rc;
}

int32_t xnusu_mgr_queue_mod_action(const char *module_id, uint32_t action, int32_t *out_errno) {
    if (out_errno) *out_errno = 0;
    if (!module_id || !xnusu_module_id_valid(module_id) || action < 1u || action > 3u) {
        return XNUSU_ERR_INVALID;
    }
    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open_diag(&kc, NULL, out_errno);
    if (rc != XNUSU_ERR_OK) return rc;
    xnusu_mod_action_req_t req;
    memset(&req, 0, sizeof(req));
    req.action = action;
    strlcpy(req.module_id, module_id, sizeof(req.module_id));
    rc = xnusu_kctl_call(&kc, XNUSU_CMD_QUEUE_MOD_ACTION,
                         (const uint8_t *)&req, sizeof(req), NULL, NULL, 0, NULL);
    xnusu_kctl_close(&kc);
    return rc;
}

static volatile uint32_t g_mgr_tid_seq = 100u;

static uint32_t next_transfer_id(void) {
    uint32_t id = __atomic_fetch_add(&g_mgr_tid_seq, 1u, __ATOMIC_RELAXED);
    return id ? id : __atomic_fetch_add(&g_mgr_tid_seq, 1u, __ATOMIC_RELAXED);
}

int32_t xnusu_mgr_install_zip(
    const uint8_t *zip_data,
    size_t zip_len,
    char *out_json,
    size_t out_json_cap,
    int32_t *out_errno) {
    if (out_errno) *out_errno = 0;
    if (out_json && out_json_cap > 0) out_json[0] = '\0';
    if (!zip_data || zip_len == 0 || zip_len > XNUSU_MAX_ZIP_BYTES) {
        return XNUSU_ERR_INVALID;
    }
    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open_diag(&kc, NULL, out_errno);
    if (rc != XNUSU_ERR_OK) return rc;

    uint32_t tid = next_transfer_id();
    rc = xnusu_kctl_blob_put(&kc, tid, 0u, zip_data, zip_len);
    if (rc != XNUSU_ERR_OK) {
        xnusu_kctl_close(&kc);
        return rc;
    }

    xnusu_rpc_resp_hdr_t resp;
    memset(&resp, 0, sizeof(resp));
    rc = xnusu_kctl_rpc_call(
        &kc, XNUSU_RPC_MOD_INSTALL, tid, NULL, NULL, 0, 30000,
        &resp, (uint8_t *)out_json, out_json_cap > 0 ? out_json_cap - 1u : 0u);
    xnusu_kctl_close(&kc);
    if (rc == XNUSU_ERR_OK && out_json && out_json_cap > 0) {
        size_t n = resp.data_len < out_json_cap - 1u ? resp.data_len : out_json_cap - 1u;
        out_json[n] = '\0';
        return resp.err_code;
    }
    return rc;
}

int32_t xnusu_mgr_rpc_exec(
    uint32_t op,
    const char *meta,
    const uint8_t *req_data,
    size_t req_len,
    int32_t timeout_ms,
    char *out_inline,
    size_t out_inline_cap,
    uint32_t *out_dn_tid,
    int32_t *out_exit_code,
    int32_t *out_err_code,
    int32_t *out_errno) {
    if (out_errno) *out_errno = 0;
    if (out_dn_tid) *out_dn_tid = 0;
    if (out_exit_code) *out_exit_code = 0;
    if (out_err_code) *out_err_code = 0;
    if (out_inline && out_inline_cap > 0) out_inline[0] = '\0';

    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open_diag(&kc, NULL, out_errno);
    if (rc != XNUSU_ERR_OK) return rc;

    xnusu_rpc_resp_hdr_t resp;
    memset(&resp, 0, sizeof(resp));
    rc = xnusu_kctl_rpc_call(
        &kc, op, 0u, meta, req_data, req_len, timeout_ms > 0 ? timeout_ms : 20000,
        &resp, (uint8_t *)out_inline, out_inline_cap > 0 ? out_inline_cap - 1u : 0u);
    xnusu_kctl_close(&kc);
    if (rc == XNUSU_ERR_OK) {
        if (out_dn_tid) *out_dn_tid = resp.transfer_id;
        if (out_exit_code) *out_exit_code = resp.exit_code;
        if (out_err_code) *out_err_code = resp.err_code;
        if (out_inline && out_inline_cap > 0) {
            size_t n = resp.data_len < out_inline_cap - 1u ? resp.data_len : out_inline_cap - 1u;
            out_inline[n] = '\0';
        }
    }
    return rc;
}

int32_t xnusu_mgr_blob_download(
    uint32_t transfer_id,
    uint8_t **out_data,
    size_t *out_len,
    int32_t *out_errno) {
    if (out_errno) *out_errno = 0;
    xnusu_kctl_t kc;
    int rc = xnusu_kctl_open_diag(&kc, NULL, out_errno);
    if (rc != XNUSU_ERR_OK) return rc;
    rc = xnusu_kctl_blob_get(&kc, transfer_id, 1u, out_data, out_len);
    xnusu_kctl_close(&kc);
    return rc;
}

void xnusu_mgr_free_buf(uint8_t *ptr) {
    free(ptr);
}
