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
- **Hardening & optimization batch (`FIX-40`, live-verified)**: implemented 12 audited improvements across `core/`, `kernel/`, `daemon/`, `cli/`, `loader/`, `manager/`, and `tools/` (kctl `14..18`, 64-bit Bloom overlay fast-path, `CDHash`-only container `*` wildcard, `.tweak-manifest.plist`, `xnusu-appinst`, `xnusu kernel {diag,log,sync}`).
- **Stage 3A/3B/3C functional parity (`FIX-45`, `boot-12gb-7de920ba.img`, live-verified)**:
  - **kctl `19..24` RPC mailbox & chunked blob transport**: `RPC_{SUBMIT,POP,COMPLETE,FETCH}` (`19..22`, ops `1..14`, inline `<= 48 KiB`, 60 s TTL) and `BLOB_{PUT_CHUNK,GET_CHUNK}` (`23..24`, single bounded `up`/`dn` slots `<= 16 MiB`, SHA-256 verified, `Z_WAITOK` outside locks).
  - **Safe `.zip` install/upgrade & lifecycle hooks**: `core/zip.c`, `core/macho_info.c` (portable FAT/thin Mach-O + `LC_CODE_SIGNATURE` + streaming `xnusu_macho_parse_cs_blob()`), `daemon/mod_pkg.c` (anti-traversal/no-symlink/CRC/bomb/`arm64e`/16 KiB checks, atomic swap preserving `<root>/moddata/<id>/`, `customize`/`uninstall`/`action` hooks with pipe+`poll()`+process-group timeout, `Respring`/reboot).
  - **Low-memory app scanner, templates & diagnostics**: `daemon/app_scan.m` (`64 KiB` chunked `pread()` + streaming SHA-256 `CDHash` scan up to `64 MiB` `LC_CODE_SIGNATURE`, `< 100 KiB` peak RAM; 63 apps live incl. WeChat `f62f222e...` and Bilibili HD `a47b158f...`), `daemon/backup_diag.m` (JSON backup/restore preserving `manager` rule + `bugreport.zip` export), `mod-health.json`, `profiles.json`.
  - **Manager App (zero-root / zero-`no-sandbox` preserved)**: `.zip` `fileImporter`, `Respring`/reboot, `AppPickerSheet` (system toggle), 4 built-in + custom capability templates, module search & health warnings, safe-mode recovery guide (`reason=3/4`), `Action` output sheet, offline `ModuleWebUIView` (`WKWebView` + `xnusu-mod://<id>/` `HTTPURLResponse` + `realpath` confinement + visible error fallback + controlled `window.xnusu` without arbitrary `ksu.exec`), manual `https://` `updateJson` check, log keyword filter, JSON backup/restore & `bugreport.zip` share sheet.
  - **Fixes found during live verification**: `xnusu_fs_mkdir_p()` checks `stat()` before `mkdir()` on read-only APFS root (`/private`), `app_scan.m` streams `CodeDirectory` via incremental SHA-256 (avoiding `ProcessType=Adaptive` restarts and covering huge apps like WeChat), and `XnuSUModels.swift` / `cli/xnusu.c` allocate `XNUSU_LOG_RING_BYTES + 1` (`8193 B`) so `GET_LOG` no longer returns `FULL`.
  - **Live verified**: all CLI commands, all kctl `19..24` RPC ops (`rc=0`, `xnusud` steady, `bugreport.zip` `PK\x03\x04`), all 8 user-app `CDHash`es (incl. WeChat `f62f222e...`), `ModuleWebUIView` offline HTML + `window.xnusu.getEnv()/getConfig()`, `Action` output sheet (`exit=0`), `AppPickerSheet`, and 8 KiB kernel log ring rendering (`XnuSUManager.ipa` `6b21140d...`, `CDHash=a337f365...`).
- **Kernel Control socket**: `PF_SYSTEM` (`SYSPROTO_CONTROL`) `org.unixnu.xnusu` — no `/dev/*` node.
- **Auto Safe Mode**: enters Safe Mode after 2 consecutive incomplete boots; also supports `.safe_mode` and `xnusu-safe=1`.
- **Native `arm64e` tooling**: `xnusud`, `xnusu`, `su`, and `examples/hello-module/post-fs-data` work without `/bin/sh`, while falling back to Procursus `sh`/`bash` for `.sh` hooks when installed.

## Build & Verify

```sh
python3 XnuSU/scripts/build.py --host-only   # ASan/UBSan core + E2E daemon/CLI test
python3 XnuSU/scripts/build.py               # Host tests + arm64e/FAT iOS artifacts (16 KiB pages)
```

### XnuSUManager

Run `python3 manager/build_manager.py` from the repository root on macOS with Xcode to create `out/XnuSUManager.ipa`. The script uses `sips` to resize [the 1024 px icon](manager/Resources/AppIcon.png) for iPad and registers the PNGs in both icon dictionaries before signing. `ManagerMark` loads `AppIcon76x76@2x~ipad.png` via `Bundle.main` + `UIImage(contentsOfFile:)` (falling back to `AppIcon76x76~ipad.png` / `Image("AppIcon76x76")`) so the in-app mark renders on device without an asset catalog.

[ManagerStyle.swift](manager/App/ManagerStyle.swift) defines the light and dark palettes and shared SwiftUI components; `managerCard()` attaches its shadow strictly to the background shape (avoiding offscreen text/symbol rasterization artifacts on `sheng`), and the restart button pairs in `StatusView.swift` / `ModulesView.swift` use `ViewThatFits(in: .horizontal)` with `.fixedSize()` text labels so button text renders reliably on device (`XnuSUManager.ipa` `b6089709...`, `591729 B`, `CDHash=ec4ddf9b6e70ae63bb3eb21dd3e706ff774f512e`, verified live via `1524x1016` HD KVM). The four tabs support the iPad sidebar. The overview adapts its columns to window width and text size, and authorization tags and module actions wrap in narrower windows.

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
- `docs/` — [MODULE_DEV.md](docs/MODULE_DEV.md) (中文插件制作指南), [ARCHITECTURE.md](docs/ARCHITECTURE.md), and [PROTOCOL.md](docs/PROTOCOL.md).
- Pre-`launchd` boot preload (`FIX-43`): `xnusu_boot_preload_from_disk()` loads persisted `allowlist.bin`/`overlays.bin`/`tweaks.bin` before `launchd` exec (skipped on `.safe_mode` or `boot_attempts >= 2`, reported as `pre=1` in `kern.unixnu_xnusu_diag`); `xnusud` (`5b9a815a...`) skips the one-shot `SpringBoard` `SIGTERM` only when preloaded rules match disk and `sb_exec=1/0` / `injects=0` did not occur.

## Documentation Rule

修改 XnuSU 代码时，必须同步编写或更新对应文档（`README.md`、`docs/MODULE_DEV.md`、`docs/ARCHITECTURE.md`、`docs/PROTOCOL.md` 中受影响的部分），确保模块格式、过滤规则、协议命令、CLI 参数、诊断字段与实现保持一致。
