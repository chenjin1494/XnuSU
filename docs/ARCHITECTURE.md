# XnuSU Architecture

## 1. Threat & Compatibility Model

Unlike Android (one Linux UID per installed app), all third-party iOS/iPadOS apps share `uid = 501` (`mobile`). Allowing `su` solely by UID would expose root to every app on the device. XnuSU enforces:

1. **Identity binding**: every allowlist entry binds an `exec_path` plus a strict `CDHash` (20 bytes, constant-time compare) by default, or an explicit opt-in `Signing ID` / `Team ID`.
2. **Session anti-reuse**: granted root sessions are keyed by `(pid, pidversion)` rather than bare `pid`.
3. **Scoped escalation**: `XNUSU_PROF_ROOT` swaps immutable `ZONE_ID_PROC_RO` credentials via `kauth_cred_proc_update()` / `kauth_cred_model_setuidgid()`, saves the caller's original `uid/gid`, restores them on `REVOKE_ROOT`, and reclaims stale sessions automatically in `proc_exit()`. Sandbox bypass (`no-sandbox`, `full-fs`) and `platform_binary` stay off unless explicitly configured on the rule.
4. **Stealth & zero default injection**: unauthorized apps receive `ENOENT` for `/private/var/db/.xnusu.4b8f1d7c` and never receive `DYLD_INSERT_LIBRARIES`.

## 2. Boot Flow & Auto Safe Mode

```text
boot (xnusu=1)
  └─ xnusud starts
       ├─ verify state.bin & allowlist.bin (SHA-256 container; corruption -> Safe Mode)
       ├─ recovery_begin_boot():
       │    ├─ xnusu-safe=1        -> Safe Mode (reason=2)
       │    ├─ .safe_mode present  -> Safe Mode (reason=1)
       │    └─ boot_attempts >= 2  -> Safe Mode (reason=3)
       ├─ scan modules/ (handle remove/disable/update, collect overlay/ & tweaks/)
       ├─ push safe mode, allowlist, overlays -> kernel kctl org.unixnu.xnusu
       ├─ if not Safe Mode:
       │    ├─ post-fs-data (native Mach-O preferred, 15s timeout)
       │    ├─ service      (async, tracked via kqueue EVFILT_PROC NOTE_EXIT)
       │    └─ boot-completed (native Mach-O preferred, 15s timeout)
       └─ mark boot completed (resets boot_attempts=0; keeps boot-loop Safe Mode until operator clears it)
```

## 3. Coexistence & Migration from `jb=1`

- `jb=1` continues using `/private/var/db/.sysdata.9c4e7a2b` untouched.
- `xnusu=1` uses `/private/var/db/.xnusu.4b8f1d7c` and `org.unixnu.xnusu`.
- Once verified on hardware via `boot_b`, `jb=1` can be turned off and SpringBoard tweaks (`ShengFullScreenFix`, `ShengOrientationFix`) migrated into XnuSU modules with `XNUSU_PROF_TWEAK_INJECT` scoped strictly to `com.apple.springboard`.

## 4. Known Boundaries

- XnuSU manages privilege authorization, module loading, and userspace stealth (`JB-01`/`JB-06` style surfaces).
- It does not alter hardware identity differences (`HW-03/04/07/10/19`) or missing Apple SEP (`HW-02`/`SELF-03`).
- `overlay/` VFS redirection applies to standalone paths/assets/tools; it does not replace binaries mapped from the dyld shared cache.
- Kernel subsystem (`kernel/xnusu_kernel.inc`) is generated into `UniXNU-sheng/patches/xnu-12377/sheng-xnusu.patch` via `scripts/sync-kernel-patch.py` and wired into `UniXNU-sheng/patches/xnu-12377/series` (gated by `xnusu=1`).
- `XNUSU_PROF_PLATFORM_BIN` (`1<<5`) is reserved in the protocol and not yet consumed in-kernel.
- In-kernel `tweaks/*.plist` filter push-down is planned for Stage 2B.
