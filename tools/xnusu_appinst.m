// SPDX-License-Identifier: MIT
// Native iPadOS 27.3.1 IPA installer & launcher using InstallCoordination + FrontBoardServices.
// Replaces legacy LSApplicationWorkspace installApplication: (returns NSOSStatusErrorDomain -4 on 24C101).
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>

@interface NSObject (XnuSUAppInst)
+ (void)installApplication:(NSURL *)url
             consumeSource:(BOOL)consume
                   options:(id)options
                completion:(void (^)(id record, NSError *error))completion;
- (void)setInstallTargetType:(uint64_t)t;
- (void)setLsInstallType:(uint64_t)t;
- (void)setDeveloperModeAllowed:(BOOL)b;
- (void)setAllowLocalProvisioned:(BOOL)b;
+ (id)serviceWithDefaultShellEndpoint;
- (void)openApplication:(NSString *)bundleID
            withOptions:(id)options
             completion:(void (^)(id process, NSError *error))completion;
+ (id)optionsWithDictionary:(NSDictionary *)dict;
@end

int main(int argc, const char **argv) {
    @autoreleasepool {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s {--install FILE.ipa | --open BUNDLE_ID}\n", argv[0]);
            return 2;
        }
        dlopen("/System/Library/PrivateFrameworks/InstalledContentLibrary.framework/InstalledContentLibrary", RTLD_NOW);
        dlopen("/System/Library/PrivateFrameworks/InstallCoordination.framework/InstallCoordination", RTLD_NOW);
        dlopen("/System/Library/PrivateFrameworks/FrontBoardServices.framework/FrontBoardServices", RTLD_NOW);
        dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW);

        if (strcmp(argv[1], "--install") == 0) {
            Class ix = objc_getClass("IXAppInstallCoordinator");
            Class optCls = objc_getClass("MIInstallOptions");
            if (!ix || !optCls) {
                fprintf(stderr, "xnusu-appinst: missing InstallCoordination/MIInstallOptions\n");
                return 3;
            }
            id opts = [[optCls alloc] init];
            if ([opts respondsToSelector:@selector(setInstallTargetType:)]) [opts setInstallTargetType:1];
            if ([opts respondsToSelector:@selector(setLsInstallType:)]) [opts setLsInstallType:1];
            if ([opts respondsToSelector:@selector(setDeveloperModeAllowed:)]) [opts setDeveloperModeAllowed:YES];
            if ([opts respondsToSelector:@selector(setAllowLocalProvisioned:)]) [opts setAllowLocalProvisioned:YES];
            NSURL *url = [NSURL fileURLWithPath:@(argv[2])];
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block int rc = 1;
            [ix installApplication:url consumeSource:NO options:opts completion:^(id record, NSError *err) {
                printf("install: record=%s err=%s\n",
                       record ? [[record description] UTF8String] : "(nil)",
                       err ? [[err description] UTF8String] : "(nil)");
                rc = (err == nil) ? 0 : 1;
                dispatch_semaphore_signal(sem);
            }];
            long w = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 45 * NSEC_PER_SEC));
            if (w != 0) {
                fprintf(stderr, "xnusu-appinst: install timed out (ensure target app is closed)\n");
                return 1;
            }
            return rc;
        }
        if (strcmp(argv[1], "--open") == 0) {
            Class svcCls = objc_getClass("FBSOpenApplicationService");
            Class optCls = objc_getClass("FBSOpenApplicationOptions");
            if (!svcCls || !optCls) {
                fprintf(stderr, "xnusu-appinst: missing FrontBoardServices\n");
                return 3;
            }
            id svc = [svcCls serviceWithDefaultShellEndpoint];
            id opts = [optCls optionsWithDictionary:@{@"__UnlockDevice": @YES, @"__ActivateSuspended": @NO}];
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block int rc = 1;
            [svc openApplication:@(argv[2]) withOptions:opts completion:^(id proc, NSError *err) {
                printf("open %s: proc=%s err=%s\n", argv[2],
                       proc ? [[proc description] UTF8String] : "(nil)",
                       err ? [[err description] UTF8String] : "(nil)");
                rc = (err == nil) ? 0 : 1;
                dispatch_semaphore_signal(sem);
            }];
            long w = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC));
            if (w != 0) {
                fprintf(stderr, "xnusu-appinst: open timed out\n");
                return 1;
            }
            return rc;
        }
        fprintf(stderr, "xnusu-appinst: unknown flag %s\n", argv[1]);
        return 2;
    }
}
