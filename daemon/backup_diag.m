/* SPDX-License-Identifier: MIT
 * Foundation-backed JSON backup/restore and zlib bugreport.zip generator.
 */
#import "backup_diag.h"

#import "kctl_client.h"
#import "xnusu/core.h"

#import <Foundation/Foundation.h>
#import <dirent.h>
#import <fcntl.h>
#import <limits.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

#if defined(__APPLE__)
#import <sys/sysctl.h>
#endif

static NSArray *encode_rules_array(const xnusu_policy_table_t *allow) {
    NSMutableArray *arr = [NSMutableArray array];
    if (!allow) return arr;
    for (uint32_t i = 0; i < allow->rule_count; i++) {
        const xnusu_allow_rule_t *r = &allow->rules[i];
        char cdhex[XNUSU_CDHASH_LEN * 2 + 1];
        xnusu_bytes_to_hex(r->cdhash, XNUSU_CDHASH_LEN, cdhex);
        [arr addObject:@{
            @"rule_id": @(r->rule_id),
            @"enabled": @(r->enabled != 0),
            @"match_mode": @(r->match_mode),
            @"profile": @(r->profile),
            @"cdhash": [NSString stringWithUTF8String:cdhex],
            @"exec_path": [NSString stringWithUTF8String:r->exec_path] ?: @"",
            @"signing_id": [NSString stringWithUTF8String:r->signing_id] ?: @"",
            @"team_id": [NSString stringWithUTF8String:r->team_id] ?: @"",
            @"note": [NSString stringWithUTF8String:r->note] ?: @"",
        }];
    }
    return arr;
}

int xnusu_export_backup_json(
    const char *root,
    const xnusu_policy_table_t *allow,
    uint8_t **out_json,
    size_t *out_len) {
    if (!root || !out_json || !out_len) return XNUSU_ERR_INVALID;
    *out_json = NULL;
    *out_len = 0;

    @autoreleasepool {
        NSMutableDictionary *disabledMods = [NSMutableDictionary dictionary];
        NSString *mroot = [[NSString stringWithUTF8String:root] stringByAppendingPathComponent:@"modules"];
        NSFileManager *fm = [NSFileManager defaultManager];
        for (NSString *entry in [fm contentsOfDirectoryAtPath:mroot error:nil]) {
            if ([entry hasPrefix:@"."]) continue;
            NSString *mdir = [mroot stringByAppendingPathComponent:entry];
            if (![fm fileExistsAtPath:[mdir stringByAppendingPathComponent:@"module.prop"]]) continue;
            BOOL dis = [fm fileExistsAtPath:[mdir stringByAppendingPathComponent:@"disable"]];
            disabledMods[entry] = @(dis);
        }

        id profiles = @[];
        NSString *ppath = [[NSString stringWithUTF8String:root] stringByAppendingPathComponent:@"profiles.json"];
        NSData *pdata = [NSData dataWithContentsOfFile:ppath];
        if (pdata) {
            id parsed = [NSJSONSerialization JSONObjectWithData:pdata options:0 error:nil];
            if (parsed) profiles = parsed;
        }

        NSDictionary *obj = @{
            @"version": @1,
            @"rules": encode_rules_array(allow),
            @"module_disabled": disabledMods,
            @"profiles": profiles,
        };
        NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:NSJSONWritingPrettyPrinted error:nil];
        if (!data) return XNUSU_ERR_INTERNAL;
        uint8_t *buf = (uint8_t *)malloc(data.length + 1u);
        if (!buf) return XNUSU_ERR_IO;
        memcpy(buf, data.bytes, data.length);
        buf[data.length] = '\0';
        *out_json = buf;
        *out_len = data.length;
        return XNUSU_ERR_OK;
    }
}

int xnusu_import_backup_json(
    const char *root,
    const uint8_t *json,
    size_t len,
    xnusu_policy_table_t *out_allow,
    bool *out_allow_changed,
    char *out_msg,
    size_t out_msg_cap) {
    if (out_allow_changed) *out_allow_changed = false;
    if (out_msg && out_msg_cap > 0) out_msg[0] = '\0';
    if (!root || !json || len == 0 || len > 512u * 1024u) {
        if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "备份数据为空或过大");
        return XNUSU_ERR_INVALID;
    }

    @autoreleasepool {
        NSData *data = [NSData dataWithBytes:json length:len];
        NSError *err = nil;
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
        if (![parsed isKindOfClass:[NSDictionary class]] || err) {
            if (out_msg && out_msg_cap > 0) snprintf(out_msg, out_msg_cap, "备份 JSON 格式无效");
            return XNUSU_ERR_INVALID;
        }
        NSDictionary *dict = (NSDictionary *)parsed;
        uint32_t imported_rules = 0, imported_mods = 0;

        NSArray *rulesArr = dict[@"rules"];
        if ([rulesArr isKindOfClass:[NSArray class]] && out_allow) {
            xnusu_policy_table_t tmp;
            xnusu_policy_init(&tmp);
            for (id item in rulesArr) {
                if (![item isKindOfClass:[NSDictionary class]]) continue;
                NSDictionary *rd = (NSDictionary *)item;
                xnusu_allow_rule_t r;
                memset(&r, 0, sizeof(r));
                r.rule_id = (uint32_t)[rd[@"rule_id"] unsignedIntValue];
                r.enabled = [rd[@"enabled"] boolValue] ? 1u : 0u;
                r.match_mode = (uint8_t)[rd[@"match_mode"] unsignedIntValue];
                r.profile = (uint32_t)[rd[@"profile"] unsignedIntValue];
                NSString *ep = [rd[@"exec_path"] isKindOfClass:[NSString class]] ? rd[@"exec_path"] : @"";
                NSString *sid = [rd[@"signing_id"] isKindOfClass:[NSString class]] ? rd[@"signing_id"] : @"";
                NSString *tid = [rd[@"team_id"] isKindOfClass:[NSString class]] ? rd[@"team_id"] : @"";
                NSString *note = [rd[@"note"] isKindOfClass:[NSString class]] ? rd[@"note"] : @"";
                NSString *cdh = [rd[@"cdhash"] isKindOfClass:[NSString class]] ? rd[@"cdhash"] : @"";
                strlcpy(r.exec_path, ep.UTF8String ?: "", sizeof(r.exec_path));
                strlcpy(r.signing_id, sid.UTF8String ?: "", sizeof(r.signing_id));
                strlcpy(r.team_id, tid.UTF8String ?: "", sizeof(r.team_id));
                strlcpy(r.note, note.UTF8String ?: "", sizeof(r.note));
                if (cdh.length > 0 && xnusu_hex_to_bytes(cdh.UTF8String, r.cdhash, XNUSU_CDHASH_LEN) != 0) {
                    continue;
                }
                if (xnusu_policy_upsert_rule(&tmp, &r) == XNUSU_ERR_OK) {
                    imported_rules++;
                }
            }
            if (imported_rules > 0) {
                /* Preserve existing manager rule if backup omitted it so Manager cannot lock itself out. */
                for (uint32_t i = 0; i < out_allow->rule_count; i++) {
                    const xnusu_allow_rule_t *er = &out_allow->rules[i];
                    if ((er->profile & XNUSU_PROF_MANAGER) != 0) {
                        bool has_mgr = false;
                        for (uint32_t j = 0; j < tmp.rule_count; j++) {
                            if ((tmp.rules[j].profile & XNUSU_PROF_MANAGER) != 0) {
                                has_mgr = true;
                                break;
                            }
                        }
                        if (!has_mgr) (void)xnusu_policy_upsert_rule(&tmp, er);
                        break;
                    }
                }
                *out_allow = tmp;
                if (out_allow_changed) *out_allow_changed = true;
            }
        }

        NSDictionary *disMap = dict[@"module_disabled"];
        if ([disMap isKindOfClass:[NSDictionary class]]) {
            NSString *mroot = [[NSString stringWithUTF8String:root] stringByAppendingPathComponent:@"modules"];
            for (NSString *mid in disMap) {
                if (!xnusu_module_id_valid(mid.UTF8String ?: "")) continue;
                NSString *mdir = [mroot stringByAppendingPathComponent:mid];
                struct stat st;
                if (lstat(mdir.UTF8String, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
                NSString *flag = [mdir stringByAppendingPathComponent:@"disable"];
                if ([disMap[mid] boolValue]) {
                    int fd = open(flag.UTF8String, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
                    if (fd >= 0) close(fd);
                } else {
                    (void)unlink(flag.UTF8String);
                }
                imported_mods++;
            }
        }

        id profiles = dict[@"profiles"];
        if ([profiles isKindOfClass:[NSArray class]]) {
            NSData *pdata = [NSJSONSerialization dataWithJSONObject:profiles options:NSJSONWritingPrettyPrinted error:nil];
            if (pdata && pdata.length <= 40u * 1024u) {
                char ppath[PATH_MAX];
                snprintf(ppath, sizeof(ppath), "%s/profiles.json", root);
                (void)xnusu_fs_write_atomic(ppath, pdata.bytes, pdata.length, 0600);
            }
        }

        if (out_msg && out_msg_cap > 0) {
            snprintf(out_msg, out_msg_cap, "已恢复 %u 条规则、%u 个模块状态", imported_rules, imported_mods);
        }
        return XNUSU_ERR_OK;
    }
}

int xnusu_build_bugreport_zip(
    const char *root,
    const xnusu_policy_table_t *allow,
    const xnusu_overlay_table_t *overlays,
    const xnusu_tweak_table_t *tweaks,
    const char *health_json,
    size_t health_len,
    uint8_t **out_zip,
    size_t *out_len) {
    if (!root || !out_zip || !out_len) return XNUSU_ERR_INVALID;
    *out_zip = NULL;
    *out_len = 0;

    @autoreleasepool {
        char diag_buf[2048];
        memset(diag_buf, 0, sizeof(diag_buf));
#if defined(__APPLE__)
        size_t dlen = sizeof(diag_buf) - 1u;
        if (sysctlbyname("kern.unixnu_xnusu_diag", diag_buf, &dlen, NULL, 0) != 0) {
            snprintf(diag_buf, sizeof(diag_buf), "kern.unixnu_xnusu_diag unavailable\n");
        }
#else
        snprintf(diag_buf, sizeof(diag_buf), "host test mode\n");
#endif

        char log_path[PATH_MAX];
        snprintf(log_path, sizeof(log_path), "%s/var/log/xnusud.log", root);
        uint8_t *log_buf = NULL;
        size_t log_len = 0;
        int fd = open(log_path, O_RDONLY | O_NOFOLLOW);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
                size_t want = st.st_size > 65536 ? 65536u : (size_t)st.st_size;
                if (st.st_size > 65536) (void)lseek(fd, st.st_size - 65536, SEEK_SET);
                log_buf = (uint8_t *)malloc(want);
                if (log_buf) {
                    ssize_t r = read(fd, log_buf, want);
                    if (r > 0) log_len = (size_t)r;
                }
            }
            close(fd);
        }

        uint8_t *backup_buf = NULL;
        size_t backup_len = 0;
        (void)xnusu_export_backup_json(root, allow, &backup_buf, &backup_len);

        char summary[512];
        int sn = snprintf(summary, sizeof(summary),
            "{\"rules\":%u,\"overlays\":%u,\"tweaks\":%u}\n",
            allow ? allow->rule_count : 0u,
            overlays ? overlays->rule_count : 0u,
            tweaks ? tweaks->rule_count : 0u);

        const char *hptr = (health_json && health_len > 0) ? health_json : "{\"pending_restart\":0,\"warnings\":[]}\n";
        size_t hlen = (health_json && health_len > 0) ? health_len : strlen(hptr);

        xnusu_zip_build_item_t items[5];
        size_t n = 0;
        items[n++] = (xnusu_zip_build_item_t){ "diag.txt", 0644u, (const uint8_t *)diag_buf, strlen(diag_buf) };
        items[n++] = (xnusu_zip_build_item_t){ "summary.json", 0644u, (const uint8_t *)summary, sn > 0 ? (size_t)sn : 0u };
        items[n++] = (xnusu_zip_build_item_t){ "mod-health.json", 0644u, (const uint8_t *)hptr, hlen };
        if (backup_buf && backup_len > 0) {
            items[n++] = (xnusu_zip_build_item_t){ "backup.json", 0644u, backup_buf, backup_len };
        }
        if (log_buf && log_len > 0) {
            items[n++] = (xnusu_zip_build_item_t){ "xnusud.log", 0644u, log_buf, log_len };
        }

        int rc = xnusu_zip_build(items, n, out_zip, out_len);
        free(backup_buf);
        free(log_buf);
        return rc;
    }
}
