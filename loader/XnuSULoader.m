/* SPDX-License-Identifier: MIT
 * XnuSULoader.m - Opt-in FAT (arm64 + arm64e) module tweak loader.
 *
 * Inserted strictly when the kernel allows XNUSU_PROF_TWEAK_INJECT AND at least one active
 * module declares a matching tweak filter. Unauthorized third-party apps never load this dylib.
 * Zero file logging.
 */
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

#import "xnusu/paths.h"

static atomic_flag g_loader_ran = ATOMIC_FLAG_INIT;

static bool is_never_inject_exec(const char *name) {
    if (!name || name[0] == '\0') return true;
    static const char *const kDeny[] = {
        "launchd", "amfid", "trustd", "securityd", "xnusud", "xnusu", "su",
        "ReportCrash", "osanalyticshelper", "xpcproxy", "reboot-fastboot",
    };
    for (size_t i = 0; i < sizeof(kDeny) / sizeof(kDeny[0]); i++) {
        if (strcmp(name, kDeny[i]) == 0) return true;
    }
    return false;
}

static bool filter_matches(NSDictionary *filter, NSString *bundleID, NSString *execName) {
    if (![filter isKindOfClass:[NSDictionary class]]) return false;

    NSArray *cfVer = filter[@"CoreFoundationVersion"];
    if ([cfVer isKindOfClass:[NSArray class]] && cfVer.count >= 1) {
        double minV = [cfVer[0] doubleValue];
        if (kCFCoreFoundationVersionNumber < minV) return false;
        if (cfVer.count >= 2) {
            double maxV = [cfVer[1] doubleValue];
            if (maxV > 0 && kCFCoreFoundationVersionNumber >= maxV) return false;
        }
    }

    NSString *mode = filter[@"Mode"];
    bool requireAll = ([mode isKindOfClass:[NSString class]] &&
                       [mode caseInsensitiveCompare:@"All"] == NSOrderedSame);
    bool hasCriteria = false;
    bool anyMatch = false;
    bool allMatch = true;

    NSArray *bundles = filter[@"Bundles"];
    if ([bundles isKindOfClass:[NSArray class]] && bundles.count > 0) {
        hasCriteria = true;
        bool matched = false;
        for (id item in bundles) {
            if ([item isKindOfClass:[NSString class]] && bundleID && [(NSString *)item isEqualToString:bundleID]) {
                matched = true;
                break;
            }
        }
        anyMatch = anyMatch || matched;
        allMatch = allMatch && matched;
    }

    NSArray *execs = filter[@"Executables"];
    if ([execs isKindOfClass:[NSArray class]] && execs.count > 0) {
        hasCriteria = true;
        bool matched = false;
        for (id item in execs) {
            if ([item isKindOfClass:[NSString class]] && execName && [(NSString *)item isEqualToString:execName]) {
                matched = true;
                break;
            }
        }
        anyMatch = anyMatch || matched;
        allMatch = allMatch && matched;
    }

    NSArray *classes = filter[@"Classes"];
    if ([classes isKindOfClass:[NSArray class]] && classes.count > 0) {
        hasCriteria = true;
        bool matched = false;
        for (id item in classes) {
            if ([item isKindOfClass:[NSString class]] && NSClassFromString((NSString *)item) != Nil) {
                matched = true;
                break;
            }
        }
        anyMatch = anyMatch || matched;
        allMatch = allMatch && matched;
    }

    if (!hasCriteria) return false;
    return requireAll ? allMatch : anyMatch;
}

static atomic_int g_loader_dlopen_failures = 0;

static void try_load_entry(NSString *dylibPath, NSString *plistPath, NSString *bundleID, NSString *execName, bool dbg) {
    NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (![plist isKindOfClass:[NSDictionary class]]) return;
    if (!filter_matches(plist[@"Filter"], bundleID, execName)) return;
    void *h = dlopen([dylibPath fileSystemRepresentation], RTLD_LAZY | RTLD_GLOBAL);
    if (!h) {
        atomic_fetch_add_explicit(&g_loader_dlopen_failures, 1, memory_order_relaxed);
        if (dbg) {
            const char *err = dlerror();
            fprintf(stderr, "[XnuSULoader] dlopen failed %s: %s\n",
                    [dylibPath fileSystemRepresentation], err ? err : "unknown");
        }
    }
}

__attribute__((constructor))
static void xnusu_loader_init(void) {
    if (atomic_flag_test_and_set(&g_loader_ran)) return;
    if (access(XNUSU_SAFE_MODE_FILE, F_OK) == 0 || getenv("DISABLE_XNUSU_TWEAKS") != NULL) {
        return;
    }

    char pathBuf[4096];
    uint32_t pathSize = sizeof(pathBuf);
    if (_NSGetExecutablePath(pathBuf, &pathSize) != 0) return;
    const char *slash = strrchr(pathBuf, '/');
    const char *base = slash ? slash + 1 : pathBuf;
    if (is_never_inject_exec(base)) return;
    bool dbg = (getenv("XNUSU_LOADER_DEBUG") != NULL);

    @autoreleasepool {
        NSString *execName = [NSString stringWithUTF8String:base];
        NSString *bundleID = [[NSBundle mainBundle] bundleIdentifier];

        /* Fast path: read precompiled tweak manifest emitted by xnusud. */
        NSArray *manifest = [NSArray arrayWithContentsOfFile:@XNUSU_TWEAK_MANIFEST];
        if ([manifest isKindOfClass:[NSArray class]]) {
            for (id item in manifest) {
                if (![item isKindOfClass:[NSDictionary class]]) continue;
                NSString *dylibPath = item[@"dylib"];
                NSString *plistPath = item[@"plist"];
                if (![dylibPath isKindOfClass:[NSString class]] || ![plistPath isKindOfClass:[NSString class]]) continue;
                if (![dylibPath hasPrefix:@XNUSU_MODULES_DIR "/"] || ![plistPath hasPrefix:@XNUSU_MODULES_DIR "/"]) continue;
                try_load_entry(dylibPath, plistPath, bundleID, execName, dbg);
            }
            return;
        }

        /* Fallback: scan modules directory when manifest is absent. */
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *modsDir = @XNUSU_MODULES_DIR;
        NSArray<NSString *> *mods = [[fm contentsOfDirectoryAtPath:modsDir error:nil]
            sortedArrayUsingSelector:@selector(localizedStandardCompare:)];
        for (NSString *mod in mods) {
            if ([mod hasPrefix:@"."]) continue;
            NSString *mdir = [modsDir stringByAppendingPathComponent:mod];
            if ([fm fileExistsAtPath:[mdir stringByAppendingPathComponent:@"disable"]] ||
                [fm fileExistsAtPath:[mdir stringByAppendingPathComponent:@"remove"]]) {
                continue;
            }
            NSString *tdir = [mdir stringByAppendingPathComponent:@"tweaks"];
            BOOL isDir = NO;
            if (![fm fileExistsAtPath:tdir isDirectory:&isDir] || !isDir) continue;
            NSArray<NSString *> *files = [[fm contentsOfDirectoryAtPath:tdir error:nil]
                sortedArrayUsingSelector:@selector(localizedStandardCompare:)];
            for (NSString *entry in files) {
                if ([entry hasPrefix:@"."] || ![entry hasSuffix:@".dylib"]) continue;
                NSString *dylibPath = [tdir stringByAppendingPathComponent:entry];
                NSString *plistPath = [[dylibPath stringByDeletingPathExtension] stringByAppendingPathExtension:@"plist"];
                try_load_entry(dylibPath, plistPath, bundleID, execName, dbg);
            }
        }
    }
}
