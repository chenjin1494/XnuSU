/* SPDX-License-Identifier: MIT
 * Single source of truth for XnuSU stealth paths, boot-args, and control socket identifiers.
 * Independent from legacy jb=1 (/private/var/db/.sysdata.9c4e7a2b) so both can coexist safely.
 */
#ifndef XNUSU_PATHS_H
#define XNUSU_PATHS_H

#ifndef XNUSU_ROOT
#define XNUSU_ROOT              "/private/var/db/.xnusu.4b8f1d7c"
#endif
#ifndef XNUSU_ROOT_SHORT
#define XNUSU_ROOT_SHORT        "/var/db/.xnusu.4b8f1d7c"
#endif
#define XNUSU_DIR_NAME          ".xnusu.4b8f1d7c"

#define XNUSU_BOOT_ARG          "xnusu"
#define XNUSU_BOOT_ARG_SAFE     "xnusu-safe"
#define XNUSU_KCTL_NAME         "org.unixnu.xnusu"

#define XNUSU_SAFE_MODE_FILE    XNUSU_ROOT "/.safe_mode"
#define XNUSU_STATE_FILE        XNUSU_ROOT "/state.bin"
#define XNUSU_ALLOWLIST_FILE    XNUSU_ROOT "/allowlist.bin"
#define XNUSU_OVERLAY_FILE      XNUSU_ROOT "/overlays.bin"
#define XNUSU_TWEAKS_FILE       XNUSU_ROOT "/tweaks.bin"
#define XNUSU_PORTS_FILE        XNUSU_ROOT "/ports.bin"
#define XNUSU_HIDEPROCS_FILE    XNUSU_ROOT "/hideprocs.bin"
#define XNUSU_HIDESYSCTL_FILE   XNUSU_ROOT "/hidesysctl.bin"
#define XNUSU_HWSPOOF_FILE      XNUSU_ROOT "/hwspoof.bin"
#define XNUSU_ROOTHIDE_FILE     XNUSU_ROOT "/roothide.bin"
#define XNUSU_MODULES_DIR       XNUSU_ROOT "/modules"
#define XNUSU_MODDATA_DIR       XNUSU_ROOT "/moddata"
#define XNUSU_PROFILES_FILE     XNUSU_ROOT "/profiles.json"
#define XNUSU_STAGING_DIR       XNUSU_ROOT "/var/staging"
#define XNUSU_LOG_DIR           XNUSU_ROOT "/var/log"
#define XNUSU_LOG_FILE          XNUSU_LOG_DIR "/xnusud.log"
#define XNUSU_RUN_DIR           XNUSU_ROOT "/var/run"
#define XNUSU_PID_FILE          XNUSU_RUN_DIR "/xnusud.pid"
#define XNUSU_MOD_HEALTH_FILE   XNUSU_RUN_DIR "/mod-health.json"

#define XNUSU_BIN_DIR           XNUSU_ROOT "/usr/bin"
#define XNUSU_LIB_DIR           XNUSU_ROOT "/usr/lib"
#define XNUSU_LIBEXEC_DIR       XNUSU_ROOT "/usr/libexec"
#define XNUSU_LOADER_PATH       XNUSU_LIB_DIR "/XnuSULoader.dylib"
#define XNUSU_SU_PATH           XNUSU_BIN_DIR "/su"
#define XNUSU_SH_PATH           XNUSU_BIN_DIR "/sh"
#define XNUSU_CLI_PATH          XNUSU_BIN_DIR "/xnusu"
#define XNUSU_DAEMON_PATH       XNUSU_LIBEXEC_DIR "/xnusud"
#define XNUSU_TWEAK_MANIFEST    XNUSU_MODULES_DIR "/.tweak-manifest.plist"

/* Optional fallback shells from the coexisting Procursus prefix for legacy .sh hooks. */
#define XNUSU_FALLBACK_SH       "/private/var/db/.sysdata.9c4e7a2b/bin/sh"
#define XNUSU_FALLBACK_BASH     "/private/var/db/.sysdata.9c4e7a2b/usr/bin/bash"

#define XNUSU_MAX_BOOT_FAILURES 2u

#endif /* XNUSU_PATHS_H */
