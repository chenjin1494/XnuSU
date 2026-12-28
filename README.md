# XnuSU

KernelSU-inspired scoped root authorization and stealth modular runtime for **UniXNU iOS / iPadOS** (`sheng`, `iPadOS 27.3.1` / `24C101`, `xnu-12377`, `arm64e`, `16 KiB` CPU pages).

> Note: This project requires a self-built XNU kernel (e.g. UniXNU). The live kernel patch is generated from `kernel/xnusu_kernel.inc` via `scripts/sync-kernel-patch.py` into `UniXNU-sheng/patches/xnu-12377/sheng-xnusu.patch` and enabled in `series` (gated by `xnusu=1`).

## Key Design Points

- **Independent from legacy `jb=1`**: uses `xnusu=1` (and `xnusu-safe=1`) and stealth root `/private/var/db/.xnusu.4b8f1d7c` (`include/xnusu/paths.h`).
- **iOS multi-app identity**: matches `CDHash + exec_path` by default (with explicit `Signing ID` or `Team ID` fallback) instead of Linux per-app UIDs, and binds runtime sessions to `(pid, pidversion)`.
- **Scoped capabilities**: root rules default to `uid/gid=0` + module view; `full-fs`, `no-sandbox`, `platform-binary`, `tweak-inject`, and `manager` are explicit opt-in bits.
- **Zero extra `bindfs` mounts**: per-process VFS virtual overlay table (`core/overlay.c` + `kernel/xnusu_kernel.inc`, synced to `UniXNU-sheng/patches/xnu-12377/sheng-xnusu.patch`).
- **Default zero injection**: `XnuSULoader.dylib` is only inserted when a process grants `XNUSU_PROF_TWEAK_INJECT` and matches an active `XSTF` tweak filter pushed to the kernel (`SET_TWEAK_FILTERS` / `GET_TWEAK_FILTERS`, `xnusu tweak list` / `xnusu kernel tweaks`).
- **LaunchDaemon persistence (Stage 2B, live-verified)**: `org.unixnu.xnusud.plist` is merged into signed `xpc/launchd.plist` via `board.toml` `extra_daemons` alongside `xnusu=1` in `kernel_args` (`boot-12gb-a9d1e6e8.img` `a9d1e6e8...`, `kernel.macho` `3705c02b...`, `kqueue EVFILT_PROC NOTE_EXIT` child reaping verified live).
- **Standalone `jb=0 xnusu=1` takeover (Stage 2C, live-verified)**: `modules/sheng-display-fixes/` packages `ShengFullScreenFix.dylib` and `ShengOrientationFix.dylib` (reusing `UniXNU-sheng/tools/rootless-jb/src` without duplication) under zero-root `SpringBoard` rule `id=2` (`mode=signing-id`, `sid=com.apple.springboard`, `profile=0x6`); `boot-12gb-fbe05320.img` (`fbe05320...`, `kernel.macho` `f7a1722d...`) live-maps `XnuSULoader.dylib`, `ShengOrientationFix.dylib`, and `ShengFullScreenFix.dylib` into `SpringBoard` PID `233` (`kern.unixnu_xnusu_diag`: `injects=1 exec=897/1 v=1 add=1 out=0xff hdeny=0`), with `/private/var/jb` absent and legacy `.sysdata.9c4e7a2b` isolated under `jb=0`. `XNUSU_PROF_PLATFORM_BIN` remains reserved/unconsumed.
- **SwiftUI Manager App (Stage 2D, live-verified)**: `manager/` builds `XnuSUManager.app` / `XnuSUManager.ipa` (`arm64e`, `16 KiB` pages, only standard `application-identifier`, zero `root`/`no-sandbox`), reusing `core/*.c` and `daemon/kctl_client.c`. On `boot-12gb-95795ea7.img` (`95795ea7...`, `kernel.macho` `3af1b1d7...`), `mac_socket.c`/`kern_control.c` allow `connect/send/receive/received` solely for `XNUSU_K_PROF_MANAGER (0x40)` callers targeting `org.unixnu.xnusu`; `XNUSU_CMD_GET_DIAG (13)` serves diagnostic text inside the sandbox; `xnusud` polls every 3 s to persist kernel allowlist/safe-mode edits to `allowlist.bin`/`.safe_mode`/`state.bin`. All 4 Chinese tabs and Safe Mode ON/OFF persistence verified live via `1524x1016` HD KVM (`denies=0`).
- **Hardening & optimization batch (`FIX-40`, offline-built, pending `boot_b` flash after charging)**: `boot-12gb-6a2b933e.img` (`6a2b933e...`, `kernel.macho` `a02aa0e5...`, `sheng-xnusu.patch` `94972 B`) implements 12 audited improvements across `core/`, `kernel/`, `daemon/`, `cli/`, `loader/`, `manager/`, and `tools/`: strict `<key>Filter</key><dict>` XML parsing + `OR+Classes` fix, kctl cmds `14..18` (`GET_LOG`/`SET_LOG`/`QUEUE_MOD_ACTION`/`POP_MOD_ACTION`/`GET_SYNC_STATE`) with 2 s dirty-seq polling (never persisting `xnusu-safe=1`), 64-bit FNV-1a Bloom overlay fast-path with fail-closed `kalloc`, narrowed `manager` stealth scope + self-lockout guard + `2048 B` rwlock diag, `tests/test_kernel_compat.c`, standalone `sh` (`XNUSU_SH_PATH`, reusing `unixnu_sh.c`), single-socket background Manager refresh with module actions and 8 KiB kernel log ring, `CDHash`-only container UUID `*` wildcard, `.tweak-manifest.plist` loader fast-path, 12-entry kernel event ring, `tools/xnusu_appinst.m`, and `xnusu kernel {diag,log,sync}`. All host ASan/UBSan/E2E/iOS/kernel builds PASS; live deploy held while tablet battery is `9%`.
- **Kernel Control socket**: `PF_SYSTEM` (`SYSPROTO_CONTROL`) `org.unixnu.xnusu` — no `/dev/*` node.
- **Auto Safe Mode**: enters Safe Mode after 2 consecutive incomplete boots; also supports `.safe_mode` and `xnusu-safe=1`.
- **Native `arm64e` tooling**: `xnusud`, `xnusu`, `su`, and `examples/hello-module/post-fs-data` work without `/bin/sh`, while falling back to Procursus `sh`/`bash` for `.sh` hooks when installed.

## Build & Verify

```sh
python3 XnuSU/scripts/build.py --host-only   # ASan/UBSan core + E2E daemon/CLI test
python3 XnuSU/scripts/build.py               # Host tests + arm64e/FAT iOS artifacts (16 KiB pages)
```

## Layout

- `include/xnusu/` — single-source-of-truth paths, types, protocol, core API.
- `core/` — portable C11 library (SHA-256, CRC-32, policy, overlay, module, recovery, config).
- `daemon/` — `xnusud` and shared `PF_SYSTEM` kctl client + atomic filesystem helpers.
- `cli/` — `xnusu` management CLI and kernel-authenticated `su`.
- `loader/` — opt-in FAT `arm64`+`arm64e` `XnuSULoader.dylib`.
- `kernel/` — `xnusu_kernel.inc` freestanding subsystem synced into `UniXNU-sheng/patches/xnu-12377/sheng-xnusu.patch` by `scripts/sync-kernel-patch.py`.
- `examples/hello-module/` — end-to-end native module example.
- `manager/` — zero-root SwiftUI iPadOS Manager App (`org.unixnu.xnusu.manager`) and C bridge + `build_manager.py`.
- `modules/` — native XnuSU modules (e.g. `sheng-display-fixes/`).
- `tools/` — `xnusu_appinst.m` (`IXAppInstallCoordinator` + `MIInstallOptions` installer for iPadOS 27).
- `tests/` — ASan/UBSan unit and kernel-compat contract tests.
- `docs/` — [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [PROTOCOL.md](docs/PROTOCOL.md).
