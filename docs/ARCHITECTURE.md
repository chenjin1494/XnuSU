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
       ├─ emit modules/.tweak-manifest.plist (fast path for XnuSULoader.dylib)
       ├─ push safe mode, allowlist, overlays, tweak_filters -> kernel kctl org.unixnu.xnusu
       ├─ if not Safe Mode:
       │    ├─ post-fs-data (native Mach-O preferred, 15s timeout)
       │    ├─ service      (async, tracked via kqueue EVFILT_PROC NOTE_EXIT)
       │    └─ boot-completed (native Mach-O preferred, 15s timeout)
       └─ mark boot completed (resets boot_attempts=0; keeps boot-loop Safe Mode until operator clears it)
```

Before `launchd` executes, `xnusu_boot_preload_from_disk()` also preloads persisted `allowlist.bin`, `overlays.bin`, and `tweaks.bin` (skipped when `.safe_mode` exists or `boot_attempts >= 2`, reported as `pre=1` in `kern.unixnu_xnusu_diag`). On cold boot, `xnusud` checks `sb_exec=1/0` / `injects=0` and performs a one-shot `SpringBoard` restart if the initial exec hit `csvnode_get_blob()==NULL` (even when `SpringBoard` launched after `sync_tv`, still bounded to once per boot via `var/run/sb-restarted`).

## 3. Coexistence & Migration from `jb=1`

- `jb=1` continues using `/private/var/db/.sysdata.9c4e7a2b` untouched.
- `xnusu=1` uses `/private/var/db/.xnusu.4b8f1d7c` and `org.unixnu.xnusu`.
- Standalone `jb=0 xnusu=1` takeover is live-verified: `modules/sheng-display-fixes/` packages `ShengFullScreenFix.dylib` and `ShengOrientationFix.dylib` under zero-root `SpringBoard` rule `id=2` (`mode=signing-id`, `sid=com.apple.springboard`, `profile=0x6`).

## 4. Known Boundaries

- XnuSU manages privilege authorization, module loading, userspace stealth (`JB-01`/`JB-06` style surfaces), and opt-in kernel-level hardware profile spoofing (`hwspoof.bin` / `XSHW` / kctl `31..32`, `modules/hw-spoof/`) covering `sysctl` CPU/RAM/cache/ISA/Darwin/model (`HW-03/10/15/16/17/18/19`), per-process `CNTKCTL_EL1` EL0 timer trap + `ESR_EC_MSR_TRAP` emulation aligning `CNTFRQ_EL0` to 24 MHz while passing raw `CNTVCT_EL0`/`CNTPCT_EL0` through so libsystem's 5/4 timebase fixup never double-scales (`HW-04` + `OS-07` clean, lock-free PID bitmap with zero ABI change), optional `IOUserClient` property sanitization (`HW-06`), optional `/private/var` `statfs64` storage tier (`HW-14`), and zero-injection `NativeAdrenoMetalV2` GPU name/family reporting via `kern.unixnu_hw_gpu_profile` (`HW-07/20/21`).
- Missing Apple SEP (`HW-02`/`SELF-03`), physical camera/sensor hardware, and `MobileGestalt` internal cache entries (when cross-preset `hw.machine`/`hw.model` diverges from the booted IPSW) remain outside kernel `sysctl` scope; the default `ipad17_3_m5` preset keeps native `iPad17,3`/`J820AP` to avoid `MobileGestalt` cross-check conflicts.
- `overlay/` VFS redirection applies to standalone paths/assets/tools; it does not replace binaries mapped from the dyld shared cache.
- Kernel subsystem (`kernel/xnusu_kernel.inc`) is generated into `UniXNU-sheng/patches/xnu-12377/sheng-xnusu.patch` via `scripts/sync-kernel-patch.py` and wired into `UniXNU-sheng/patches/xnu-12377/series` (gated by `xnusu=1`).
- `XNUSU_PROF_PLATFORM_BIN` (`1<<5`) is active and strictly restricted to `XNUSU_MATCH_CDHASH` rules; it ORs `CS_PLATFORM_BINARY` in `csops(CS_OPS_STATUS)` (queried outside `proc_lock`).
- `XNUSU_PROF_NET_EXEMPT` (`1<<7`) exempts non-root processes from dynamic kernel stealth tables (`ports.bin`, `hideprocs.bin`, `hidesysctl.bin`, `hwspoof.bin`, `roothide.bin`, kctl `25..34`), guarded by leaf lock `g_xnusu_stealth_rw` (strictly ordered after `g_xnusu_rw`; caller exemption computed outside `proc_list_lock`, `pcbinfo->ipi_lock`, `socket_lock`, and `sysctl_geometry_lock`, and `g_xnusu_stealth_rw` is always dropped before `SYSCTL_OUT` / `copyout`).
- Zero-injection Root Hide (`roothide.bin` / `XSRH` / kctl `33..34`, `modules/root-hide/`, decoupled from `port-hide`) runs strictly in kernel space with zero target-app dylib injection: `vfs_lookup.c` (`xnusu_vfs_rewrite_pnbuf_err`) returns `ENOENT` for built-in/custom jailbreak paths (`JB-01..04/11`) and optional `EACCES` for `/etc/hosts`; `vfs_syscalls.c` filters `bindfs`/`unionfs`/`overlay`/jb mounts from `getfsstat`/`getfsstat64` and aligns `/` `f_mntfromname` to `com.apple.os.update-...` (`JB-05` + `OS-01`); `kern_exec.c` scrubs sensitive env vars in-place (`JB-06`); `kern_proc.c` + lock-free PID bitmap in `kern_cs.c` (`csproc_get_platform_binary`) mask residual `appsync` `CS_PLATFORM_BINARY` for scoped third-party apps so `lsd` blocks `allInstalledApplications` (`JB-09`) with zero `proc_lock` contention; `kern_sysctl.c` adds optional strict `KERN_PROC_ALL` `EPERM` alongside `hideprocs.bin` (`JB-12`).
- `xnusu_k_tweak_allow_hidden_path()` grants read-only access to canonical `/moddata/<id>/config.json` (while `mac_vfs.c` keeps writes restricted to `uid=0`), and `xnusu_k_manager_allow_hidden_path()` now shares `xnusu_k_rel_path_safe()` to reject traversal segments.
- `RPC_COMPLETE` eviction of `done[8]` now also frees any matching `g_xnusu_blob_dn` download slot.
- In-kernel `tweaks/*.plist` filter push-down (`XSTF` / `SET_TWEAK_FILTERS` / `GET_TWEAK_FILTERS`) and `.tweak-manifest.plist` are implemented and live-verified. See [MODULE_DEV.md](MODULE_DEV.md) for the module development guide.

## 5. Stage 3 Data Layout & Security Boundaries

- **Persistent directories under `<XNUSU_ROOT>`**:
  - `moddata/<id>/` (`0700` / `config.json` `0600`): isolated per-module persistent data preserved across `.zip` upgrades.
  - `var/staging/` (`0700`): temporary extraction directory (`<id>.new` / `<id>.bak`) for atomic install/upgrade swaps.
  - `var/run/mod-health.json` (`0600`): daemon scan warnings (`pending_restart`, `warnings[]`).
  - `profiles.json` (`0600`): custom Manager capability templates (`<= 40 KiB`).
- **Zero-root Manager preserved**: `XnuSUManager` holds only `application-identifier` and communicates solely over `org.unixnu.xnusu` kctl (`1..24`). `xnusu_k_manager_allow_hidden_path()` remains restricted to `/modules/*` (read-only); `moddata/`, `var/log/`, `allowlist.bin`, and `profiles.json` stay hidden from the Manager sandbox.
- **Offline module WebUI**: `ModuleWebUIView` serves `<root>/modules/<id>/webroot/` via `xnusu-mod://<id>/` with `realpath` prefix confinement, `HTTPURLResponse`, visible error fallback, and `http/https` blocking. Its `window.xnusu` JS Bridge exposes only `getEnv`, `getConfig`, `setConfig`, `runAction`, and `requestRespring` (confirmed) — never arbitrary `ksu.exec` shell access.
- **Low-memory app scan**: `daemon/app_scan.m` streams Mach-O headers, `SuperBlob` index, and best `CodeDirectory` in `64 KiB` `pread()` chunks with incremental SHA-256 (supporting signatures up to `64 MiB` at `< 100 KiB` peak RAM, covering WeChat and Bilibili HD).
