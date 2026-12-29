/* SPDX-License-Identifier: MIT
 * Enumerates user apps (/private/var/containers/Bundle/Application/<UUID>/<Name>.app),
 * /Applications/<Name>.app, and key system services with real Mach-O CDHash / Signing ID / Team ID.
 */
#import "app_scan.h"

#import "kctl_client.h"
#import "xnusu/core.h"

#import <Foundation/Foundation.h>
#import <errno.h>
#import <fcntl.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

static uint32_t read_be32_s(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t read_be64_s(const uint8_t *p) {
    return ((uint64_t)read_be32_s(p) << 32) | (uint64_t)read_be32_s(p + 4u);
}

static bool pread_exact(int fd, void *buf, size_t len, off_t off) {
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = pread(fd, dst + got, len - got, off + (off_t)got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

/* Stream only Mach-O header + load commands + LC_CODE_SIGNATURE blob via pread()
 * so scanning huge apps (WeChat, Bilibili, Chrome) never triggers daemon Jetsam. */
static int inspect_macho_file_streaming(const char *path, xnusu_macho_info_t *out) {
    memset(out, 0, sizeof(*out));
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return XNUSU_ERR_NOT_FOUND;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32) {
        close(fd);
        return XNUSU_ERR_INVALID;
    }
    uint64_t file_sz = (uint64_t)st.st_size;
    uint8_t head[8];
    if (!pread_exact(fd, head, 8u, 0)) {
        close(fd);
        return XNUSU_ERR_IO;
    }
    uint64_t slice_off = 0, slice_sz = file_sz;
    uint32_t magic_be = read_be32_s(head);
    if (magic_be == 0xcafebabeu || magic_be == 0xcafebabfu) {
        uint32_t nfat = read_be32_s(head + 4u);
        if (nfat == 0 || nfat > 16u) { close(fd); return XNUSU_ERR_INVALID; }
        size_t esz = (magic_be == 0xcafebabfu) ? 32u : 20u;
        uint8_t fbuf[16u * 32u];
        if ((size_t)nfat * esz > sizeof(fbuf) || !pread_exact(fd, fbuf, (size_t)nfat * esz, 8)) {
            close(fd);
            return XNUSU_ERR_INVALID;
        }
        bool found = false;
        bool found_arm64e = false;
        for (uint32_t i = 0; i < nfat; i++) {
            const uint8_t *e = fbuf + (size_t)i * esz;
            uint32_t ct = read_be32_s(e);
            uint32_t cs = read_be32_s(e + 4u) & 0x00ffffffu;
            uint64_t off = (magic_be == 0xcafebabfu) ? read_be64_s(e + 8u) : (uint64_t)read_be32_s(e + 8u);
            uint64_t sz = (magic_be == 0xcafebabfu) ? read_be64_s(e + 16u) : (uint64_t)read_be32_s(e + 12u);
            if (ct != 0x0100000cu || sz < 32u || off + sz > file_sz) continue;
            if (!found || (cs == 2u && !found_arm64e)) {
                slice_off = off;
                slice_sz = sz;
                found = true;
                if (cs == 2u) found_arm64e = true;
            }
        }
        if (!found) { close(fd); return XNUSU_ERR_INVALID; }
    }

    uint8_t mh[32];
    if (!pread_exact(fd, mh, sizeof(mh), (off_t)slice_off) || xnusu_get_u32_le(mh) != 0xfeedfacfu) {
        close(fd);
        return XNUSU_ERR_INVALID;
    }
    uint32_t ncmds = xnusu_get_u32_le(mh + 16u);
    uint32_t sizeofcmds = xnusu_get_u32_le(mh + 20u);
    if (sizeofcmds == 0 || sizeofcmds > 256u * 1024u || 32u + (uint64_t)sizeofcmds > slice_sz) {
        close(fd);
        return XNUSU_ERR_INVALID;
    }
    uint8_t *cmds = (uint8_t *)malloc(sizeofcmds);
    if (!cmds) { close(fd); return XNUSU_ERR_IO; }
    if (!pread_exact(fd, cmds, sizeofcmds, (off_t)(slice_off + 32u))) {
        free(cmds);
        close(fd);
        return XNUSU_ERR_IO;
    }
    uint32_t cs_off = 0, cs_size = 0;
    size_t off = 0;
    for (uint32_t i = 0; i < ncmds && off + 8u <= sizeofcmds; i++) {
        uint32_t cmd = xnusu_get_u32_le(cmds + off);
        uint32_t cmdsize = xnusu_get_u32_le(cmds + off + 4u);
        if (cmdsize < 8u || off + cmdsize > sizeofcmds) break;
        if (cmd == 0x1du && cmdsize >= 16u) {
            cs_off = xnusu_get_u32_le(cmds + off + 8u);
            cs_size = xnusu_get_u32_le(cmds + off + 12u);
            break;
        }
        off += cmdsize;
    }
    free(cmds);

    if (cs_off == 0 || cs_size < 12u || cs_size > 64u * 1024u * 1024u ||
        (uint64_t)cs_off + (uint64_t)cs_size > slice_sz) {
        close(fd);
        return XNUSU_ERR_NOT_FOUND;
    }

    /* Stream SuperBlob index and best CodeDirectory via pread() + incremental SHA-256
     * so huge signatures (e.g. WeChat > 4 MiB) never spike daemon heap usage. */
    uint8_t sbh[12];
    if (!pread_exact(fd, sbh, sizeof(sbh), (off_t)(slice_off + cs_off)) ||
        read_be32_s(sbh) != 0xfade0cc0u) {
        close(fd);
        return XNUSU_ERR_NOT_FOUND;
    }
    uint32_t sb_total = read_be32_s(sbh + 4u);
    uint32_t sb_count = read_be32_s(sbh + 8u);
    if (sb_total > cs_size) sb_total = cs_size;
    if (sb_count == 0 || sb_count > 64u || 12u + (size_t)sb_count * 8u > sb_total) {
        close(fd);
        return XNUSU_ERR_NOT_FOUND;
    }
    uint8_t idx[64u * 8u];
    if (!pread_exact(fd, idx, (size_t)sb_count * 8u, (off_t)(slice_off + cs_off + 12u))) {
        close(fd);
        return XNUSU_ERR_IO;
    }

    uint32_t best_rank = 0, best_off = 0, best_len = 0, best_ver = 0, best_ident_off = 0, best_team_off = 0;
    uint8_t best_ht = 0, best_page_log2 = 0;
    for (uint32_t i = 0; i < sb_count; i++) {
        uint32_t slot = read_be32_s(idx + (size_t)i * 8u);
        uint32_t rel = read_be32_s(idx + (size_t)i * 8u + 4u);
        if (slot != 0u && (slot < 0x1000u || slot >= 0x1005u)) continue;
        if (rel + 52u > sb_total) continue;
        uint8_t cdh[52];
        if (!pread_exact(fd, cdh, sizeof(cdh), (off_t)(slice_off + cs_off + rel))) continue;
        if (read_be32_s(cdh) != 0xfade0c02u) continue;
        uint32_t cd_len = read_be32_s(cdh + 4u);
        if (cd_len < 44u || rel + cd_len > sb_total) continue;
        uint8_t ht = cdh[37u];
        uint32_t rank = (ht == 2u) ? 4u : (ht == 4u ? 3u : (ht == 3u ? 2u : (ht == 1u ? 1u : 0u)));
        if (rank >= best_rank) {
            best_rank = rank;
            best_off = rel;
            best_len = cd_len;
            best_ver = read_be32_s(cdh + 8u);
            best_ident_off = read_be32_s(cdh + 20u);
            best_page_log2 = cdh[39u];
            best_ht = ht;
            best_team_off = (best_ver >= 0x20200u && cd_len >= 52u) ? read_be32_s(cdh + 48u) : 0u;
        }
    }
    if (best_len == 0) {
        close(fd);
        return XNUSU_ERR_NOT_FOUND;
    }

    out->is_signed = true;
    out->cs_page_log2 = best_page_log2;
    off_t cd_abs = (off_t)(slice_off + cs_off + best_off);
    if (best_ident_off > 0 && best_ident_off < best_len) {
        size_t want = best_len - best_ident_off;
        if (want >= sizeof(out->signing_id)) want = sizeof(out->signing_id) - 1u;
        char tmp[XNUSU_SIGNING_ID_MAX];
        if (pread_exact(fd, tmp, want, cd_abs + (off_t)best_ident_off)) {
            tmp[want] = '\0';
            strlcpy(out->signing_id, tmp, sizeof(out->signing_id));
        }
    }
    if (best_team_off > 0 && best_team_off < best_len) {
        size_t want = best_len - best_team_off;
        if (want >= sizeof(out->team_id)) want = sizeof(out->team_id) - 1u;
        char tmp[XNUSU_TEAM_ID_MAX];
        if (pread_exact(fd, tmp, want, cd_abs + (off_t)best_team_off)) {
            tmp[want] = '\0';
            strlcpy(out->team_id, tmp, sizeof(out->team_id));
        }
    }
    if (best_ht == 2u || best_ht == 3u || best_ht == 4u) {
        uint8_t *chunk = (uint8_t *)malloc(65536u);
        if (chunk) {
            xnusu_sha256_ctx_t sctx;
            xnusu_sha256_init(&sctx);
            uint32_t done = 0;
            bool ok = true;
            while (done < best_len) {
                size_t take = best_len - done;
                if (take > 65536u) take = 65536u;
                if (!pread_exact(fd, chunk, take, cd_abs + (off_t)done)) { ok = false; break; }
                xnusu_sha256_update(&sctx, chunk, take);
                done += (uint32_t)take;
            }
            free(chunk);
            if (ok) {
                uint8_t full[32];
                xnusu_sha256_final(&sctx, full);
                memcpy(out->cdhash, full, XNUSU_CDHASH_LEN);
            }
        }
    }
    close(fd);
    return XNUSU_ERR_OK;
}

static NSDictionary *inspect_entry(
    NSString *displayName,
    NSString *bundleId,
    NSString *realPath,
    NSString *rulePath,
    BOOL isSystem) {
    if (realPath.length == 0) return nil;
    xnusu_macho_info_t info;
    int mrc = inspect_macho_file_streaming([realPath fileSystemRepresentation], &info);
    if (mrc == XNUSU_ERR_NOT_FOUND && access([realPath fileSystemRepresentation], R_OK) != 0) {
        return @{
            @"name": displayName ?: realPath.lastPathComponent,
            @"bundle_id": bundleId ?: @"",
            @"exec_path": rulePath ?: realPath,
            @"real_path": realPath,
            @"cdhash": @"",
            @"signing_id": bundleId ?: @"",
            @"team_id": @"",
            @"is_system": @(isSystem),
            @"readable": @NO,
        };
    }

    char cdhex[XNUSU_CDHASH_LEN * 2 + 1];
    cdhex[0] = '\0';
    if (mrc == XNUSU_ERR_OK && info.is_signed) {
        xnusu_bytes_to_hex(info.cdhash, XNUSU_CDHASH_LEN, cdhex);
    }
    NSString *sid = (mrc == XNUSU_ERR_OK && info.signing_id[0])
        ? [NSString stringWithUTF8String:info.signing_id]
        : (bundleId ?: @"");
    NSString *tid = (mrc == XNUSU_ERR_OK && info.team_id[0])
        ? [NSString stringWithUTF8String:info.team_id]
        : @"";

    return @{
        @"name": displayName ?: realPath.lastPathComponent,
        @"bundle_id": bundleId ?: @"",
        @"exec_path": rulePath ?: realPath,
        @"real_path": realPath,
        @"cdhash": [NSString stringWithUTF8String:cdhex],
        @"signing_id": sid ?: @"",
        @"team_id": tid ?: @"",
        @"is_system": @(isSystem),
        @"readable": @YES,
    };
}

static void scan_app_bundle(
    NSString *appDir,
    NSString *rulePrefix,
    BOOL isSystem,
    NSMutableArray *outArr,
    NSMutableSet *seen) {
    NSString *infoPath = [appDir stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:infoPath];
    if (![plist isKindOfClass:[NSDictionary class]]) return;
    NSString *exe = plist[@"CFBundleExecutable"];
    if (![exe isKindOfClass:[NSString class]] || exe.length == 0) return;
    NSString *realPath = [appDir stringByAppendingPathComponent:exe];
    NSString *rulePath = rulePrefix ? [rulePrefix stringByAppendingPathComponent:exe] : realPath;
    if ([seen containsObject:rulePath]) return;
    [seen addObject:rulePath];

    NSString *name = plist[@"CFBundleDisplayName"];
    if (![name isKindOfClass:[NSString class]] || name.length == 0) name = plist[@"CFBundleName"];
    if (![name isKindOfClass:[NSString class]] || name.length == 0) name = exe;
    NSString *bid = [plist[@"CFBundleIdentifier"] isKindOfClass:[NSString class]] ? plist[@"CFBundleIdentifier"] : @"";

    NSDictionary *item = inspect_entry(name, bid, realPath, rulePath, isSystem);
    if (item) [outArr addObject:item];
}

int xnusu_scan_apps_json(uint8_t **out_json, size_t *out_len) {
    if (!out_json || !out_len) return XNUSU_ERR_INVALID;
    *out_json = NULL;
    *out_len = 0;

    @autoreleasepool {
        NSFileManager *fm = [NSFileManager defaultManager];
        NSMutableArray *items = [NSMutableArray array];
        NSMutableSet *seen = [NSMutableSet set];

        /* 1. User apps under Bundle/Application/<UUID>/<Name>.app -> wildcard rule path. */
        NSString *userRoot = @"/private/var/containers/Bundle/Application";
        NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:userRoot error:nil];
        for (NSString *u in uuids) {
            if ([u hasPrefix:@"."]) continue;
            NSString *udir = [userRoot stringByAppendingPathComponent:u];
            NSArray<NSString *> *sub = [fm contentsOfDirectoryAtPath:udir error:nil];
            for (NSString *entry in sub) {
                if (![entry hasSuffix:@".app"]) continue;
                NSString *appDir = [udir stringByAppendingPathComponent:entry];
                NSString *rulePrefix = [NSString stringWithFormat:@"/private/var/containers/Bundle/Application/*/%@", entry];
                scan_app_bundle(appDir, rulePrefix, NO, items, seen);
            }
        }

        /* 2. System apps under /Applications/<Name>.app. */
        NSString *sysRoot = @"/Applications";
        for (NSString *entry in [fm contentsOfDirectoryAtPath:sysRoot error:nil]) {
            if (![entry hasSuffix:@".app"]) continue;
            NSString *appDir = [sysRoot stringByAppendingPathComponent:entry];
            scan_app_bundle(appDir, appDir, YES, items, seen);
        }

        /* 3. Curated core system services. */
        NSArray<NSArray<NSString *> *> *coreServices = @[
            @[@"SpringBoard", @"com.apple.springboard", @"/System/Library/CoreServices/SpringBoard.app/SpringBoard"],
            @[@"backboardd", @"com.apple.backboardd", @"/usr/libexec/backboardd"],
            @[@"installd", @"com.apple.installd", @"/usr/libexec/installd"],
        ];
        for (NSArray<NSString *> *row in coreServices) {
            NSString *path = row[2];
            if ([fm fileExistsAtPath:path] && ![seen containsObject:path]) {
                [seen addObject:path];
                NSDictionary *it = inspect_entry(row[0], row[1], path, path, YES);
                if (it) [items addObject:it];
            }
        }

        [items sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
            BOOL sa = [a[@"is_system"] boolValue];
            BOOL sb = [b[@"is_system"] boolValue];
            if (sa != sb) return sa ? NSOrderedDescending : NSOrderedAscending;
            return [(NSString *)a[@"name"] localizedCaseInsensitiveCompare:(NSString *)b[@"name"]];
        }];

        NSError *err = nil;
        NSData *json = [NSJSONSerialization dataWithJSONObject:items options:0 error:&err];
        if (!json || err) return XNUSU_ERR_INTERNAL;
        uint8_t *buf = (uint8_t *)malloc(json.length + 1u);
        if (!buf) return XNUSU_ERR_IO;
        memcpy(buf, json.bytes, json.length);
        buf[json.length] = '\0';
        *out_json = buf;
        *out_len = json.length;
        return XNUSU_ERR_OK;
    }
}
