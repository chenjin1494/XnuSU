#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build XnuSU iPadOS artifacts (arm64e + FAT loader, 16 KiB pages) and run host tests.

Usage:
  python3 XnuSU/scripts/build.py            # Run host tests + build iOS artifacts
  python3 XnuSU/scripts/build.py --host-only
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
INC = ROOT / "include"
CORE_SRCS = [
    ROOT / "core/sha256.c",
    ROOT / "core/policy.c",
    ROOT / "core/overlay.c",
    ROOT / "core/module.c",
    ROOT / "core/recovery.c",
    ROOT / "core/config.c",
    ROOT / "core/stealth.c",
    ROOT / "core/hw_spoof.c",
    ROOT / "core/root_hide.c",
    ROOT / "core/zip.c",
    ROOT / "core/macho_info.c",
]
OUT = ROOT / "out"
PAGESIZE = 16384

DAEMON_ENTS: dict[str, object] = {
    "platform-application": True,
    "com.apple.private.security.no-container": True,
    "com.apple.private.security.no-sandbox": True,
}


APPINST_ENTS: dict[str, object] = {
    "platform-application": True,
    "com.apple.private.security.no-container": True,
    "com.apple.private.security.no-sandbox": True,
    "com.apple.private.mobileinstall.allowedSPI": [
        "Install",
        "InstallForLaunchServices",
        "InstallForInstallCoordination",
        "RegisterContentsForDiskImage",
        "UnregisterContentsForDiskImage",
        "Lookup",
        "Uninstall",
        "UninstallForLaunchServices",
        "CopyInstalledDeveloperAppsForLaunchServices",
        "UpdateSystemAppState",
    ],
    "com.apple.private.InstallCoordination.allowed": True,
    "com.apple.private.InstallCoordination.diskImageContentRegistration": True,
    "com.apple.private.InstallCoordination.DarwinupRootOperations": True,
    "com.apple.private.InstallCoordination.OSModuleOperations": True,
    "com.apple.private.coreservices.canmaplsdatabase": True,
    "com.apple.lsapplicationworkspace.rebuildappdatabases": True,
    "com.apple.private.appinstall.allowed": True,
    "com.apple.private.coreservices.canopenactivity": True,
    "com.apple.frontboard.launchapplications": True,
    "com.apple.springboard.launchapplications": True,
}

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def codesign_and_hash(
    binary: Path,
    identifier: str,
    pagesize: int,
    entitlements: dict[str, object] | None = None,
) -> str:
    cmd = [
        "codesign", "--force", "--sign", "-",
        "--pagesize", str(pagesize),
        "--identifier", identifier,
    ]
    ent_path: Path | None = None
    try:
        if entitlements:
            tf = tempfile.NamedTemporaryFile(suffix=".plist", delete=False)
            tf.write(plistlib.dumps(entitlements, fmt=plistlib.FMT_XML))
            tf.close()
            ent_path = Path(tf.name)
            cmd.extend(["--entitlements", str(ent_path)])
        cmd.append(str(binary))
        subprocess.run(cmd, check=True)
        subprocess.run(["codesign", "--verify", "--strict", str(binary)], check=True)
    finally:
        if ent_path is not None:
            ent_path.unlink(missing_ok=True)
    detail = subprocess.run(
        ["codesign", "--display", "--verbose=4", str(binary)],
        check=True, capture_output=True, text=True,
    ).stderr
    m = re.search(r"^CDHash=([0-9a-f]{40})$", detail, re.M)
    return m[1] if m else ""


def run_host_tests() -> None:
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        test_bin = tdir / "test_xnusu_core"
        subprocess.run([
            "clang", "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-I", str(INC),
            *map(str, CORE_SRCS),
            str(ROOT / "tests/test_xnusu_core.c"),
            "-lz",
            "-o", str(test_bin),
        ], check=True)
        subprocess.run([str(test_bin)], check=True)

        compat_bin = tdir / "test_kernel_compat"
        subprocess.run([
            "clang", "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-I", str(INC),
            *map(str, CORE_SRCS),
            str(ROOT / "tests/test_kernel_compat.c"),
            "-lz",
            "-o", str(compat_bin),
        ], check=True)
        subprocess.run([str(compat_bin), str(ROOT / "kernel/xnusu_kernel.inc")], check=True)

        # Build host xnusud + xnusu + example post-fs-data for end-to-end sandbox workflow test.
        host_daemon = tdir / "xnusud"
        host_cli = tdir / "xnusu"
        host_hook = tdir / "post-fs-data"
        sroot = tdir / "sandbox_root"
        mod = sroot / "modules/hello-xnusu"
        (mod / "overlay/private/var/tmp").mkdir(parents=True)

        common = [
            "clang", "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f'-DXNUSU_ROOT="{sroot}"',
            f'-DXNUSU_ROOT_SHORT="{sroot}"',
            "-I", str(INC),
            *map(str, CORE_SRCS),
            str(ROOT / "daemon/kctl_client.c"),
        ]
        objc_objs: list[Path] = []
        for msrc in (ROOT / "daemon/app_scan.m", ROOT / "daemon/backup_diag.m"):
            mobj = tdir / f"{msrc.stem}.o"
            subprocess.run([
                "clang", "-fobjc-arc", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror",
                "-I", str(INC), "-I", str(ROOT / "daemon"),
                "-c", str(msrc), "-o", str(mobj),
            ], check=True)
            objc_objs.append(mobj)
        subprocess.run([*common, str(ROOT / "daemon/mod_pkg.c"), *map(str, objc_objs), str(ROOT / "daemon/xnusud.c"), "-framework", "Foundation", "-lz", "-o", str(host_daemon)], check=True)
        subprocess.run([*common, str(ROOT / "daemon/mod_pkg.c"), *map(str, objc_objs), str(ROOT / "cli/xnusu.c"), "-framework", "Foundation", "-lz", "-o", str(host_cli)], check=True)
        host_action = tdir / "action"
        subprocess.run([
            "clang", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
            str(ROOT / "examples/hello-module/action.c"),
            "-o", str(host_action),
        ], check=True)
        subprocess.run([
            "clang", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
            str(ROOT / "examples/hello-module/post-fs-data.c"),
            "-o", str(host_hook),
        ], check=True)

        (mod / "module.prop").write_text(
            (ROOT / "examples/hello-module/module.prop").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (mod / "overlay/private/var/tmp/xnusu-hello.txt").write_text("hello-overlay\n", encoding="utf-8")
        (mod / "tweaks").mkdir(parents=True, exist_ok=True)
        (mod / "tweaks/HelloTweak.plist").write_text(
            (ROOT / "examples/hello-module/hello-tweak.plist").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (mod / "post-fs-data").write_bytes(host_hook.read_bytes())
        (mod / "post-fs-data").chmod(0o755)
        (mod / "action").write_bytes(host_action.read_bytes())
        (mod / "action").chmod(0o755)

        cdh = "0123456789abcdef0123456789abcdef01234567"
        subprocess.run([
            str(host_cli), "--root", str(sroot),
            "allow", "add", "--id", "1",
            "--path", "/private/var/containers/Bundle/Application/TEST/App.app/App",
            "--cdhash", cdh, "--profile", "root,module",
        ], check=True)
        subprocess.run([str(host_daemon), "--root", str(sroot), "--once", "--no-kctl"], check=True)

        log_txt = (sroot / "var/log/xnusud.log").read_text(encoding="utf-8")
        assert "hello-xnusu: post-fs-data executed natively" in log_txt, log_txt
        assert "overlays=1" in log_txt, log_txt
        assert "tweak_filters=1" in log_txt, log_txt
        tw_list = subprocess.check_output([str(host_cli), "--root", str(sroot), "tweak", "list"], text=True)
        assert "xnusu-live-probe" in tw_list, tw_list

        # Verify 2 consecutive incomplete boots trigger automatic Safe Mode.
        subprocess.run([str(host_daemon), "--root", str(sroot), "--once", "--no-kctl", "--no-boot-done"], check=True)
        subprocess.run([str(host_daemon), "--root", str(sroot), "--once", "--no-kctl", "--no-boot-done"], check=True)
        st_out = subprocess.check_output([str(host_cli), "--root", str(sroot), "safemode", "status"], text=True)
        assert "safe_mode=ON reason=3" in st_out, st_out

        # Clearing safe mode restores normal operation.
        subprocess.run([str(host_cli), "--root", str(sroot), "safemode", "off"], check=True)
        st_out2 = subprocess.check_output([str(host_cli), "--root", str(sroot), "safemode", "status"], text=True)
        assert "safe_mode=OFF" in st_out2, st_out2

        # Verify module action hook, health JSON, backup/restore, and bugreport.zip end-to-end.
        act_out = subprocess.check_output([str(host_cli), "--root", str(sroot), "module", "action", "hello-xnusu", "ping"], text=True)
        assert "hello-xnusu: action" in act_out and "ping" in act_out, act_out
        health_out = subprocess.check_output([str(host_cli), "--root", str(sroot), "module", "health"], text=True)
        assert "pending_restart" in health_out, health_out
        bak_path = tdir / "backup.json"
        subprocess.run([str(host_cli), "--root", str(sroot), "backup", str(bak_path)], check=True)
        bak_obj = json.loads(bak_path.read_text(encoding="utf-8"))
        assert bak_obj["version"] == 1 and len(bak_obj["rules"]) == 1, bak_obj
        subprocess.run([str(host_cli), "--root", str(sroot), "restore", str(bak_path)], check=True)
        bug_path = tdir / "bugreport.zip"
        subprocess.run([str(host_cli), "--root", str(sroot), "bugreport", str(bug_path)], check=True)
        import zipfile
        with zipfile.ZipFile(bug_path) as zf:
            names = set(zf.namelist())
            assert {"diag.txt", "summary.json", "mod-health.json", "backup.json"}.issubset(names), names

        # Verify module disable/remove markers work end-to-end.
        subprocess.run([str(host_cli), "--root", str(sroot), "module", "disable", "hello-xnusu"], check=True)
        mod_list = subprocess.check_output([str(host_cli), "--root", str(sroot), "module", "list"], text=True)
        assert "state=disabled" in mod_list, mod_list
        subprocess.run([str(host_cli), "--root", str(sroot), "module", "remove", "hello-xnusu"], check=True)
        subprocess.run([str(host_daemon), "--root", str(sroot), "--once", "--no-kctl"], check=True)
        assert not mod.exists(), "module should be deleted after remove marker"

        # Verify stealth CLI commands & port-hide native hooks end-to-end inside sandbox.
        import os
        subprocess.run([str(host_cli), "--root", str(sroot), "port", "add", "--start", "2222", "--end", "2224", "--proto", "both"], check=True)
        assert "2222-2224" in subprocess.check_output([str(host_cli), "--root", str(sroot), "port", "list"], text=True)
        subprocess.run([str(host_cli), "--root", str(sroot), "proc", "add", "--comm", "unixnu-dropbear", "--scope", "third-party"], check=True)
        assert "unixnu-dropbear" in subprocess.check_output([str(host_cli), "--root", str(sroot), "proc", "list"], text=True)
        subprocess.run([str(host_cli), "--root", str(sroot), "sysctl", "add", "--name", "kern.unixnu", "--prefix"], check=True)
        assert "kern.unixnu.*" in subprocess.check_output([str(host_cli), "--root", str(sroot), "sysctl", "list"], text=True)
        assert "ports=1 hprocs=1 hsys=1" in subprocess.check_output([str(host_cli), "--root", str(sroot), "stealth", "status"], text=True)

        ph_dir = sroot / "modules/port-hide"
        ph_dir.mkdir(parents=True, exist_ok=True)
        ph_src = ROOT / "modules/port-hide"
        (ph_dir / "module.prop").write_bytes((ph_src / "module.prop").read_bytes())
        (ph_dir / "default-config.json").write_bytes((ph_src / "default-config.json").read_bytes())
        ph_post = tdir / "ph_post"
        ph_act = tdir / "ph_act"
        ph_common = [
            "clang", "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-I", str(INC), "-I", str(ROOT / "daemon"), "-I", str(ph_src),
            *map(str, CORE_SRCS), str(ROOT / "daemon/kctl_client.c"), str(ph_src / "port_hide_sync.c"),
        ]
        subprocess.run([*ph_common, str(ph_src / "post-fs-data.c"), "-lz", "-o", str(ph_post)], check=True)
        subprocess.run([*ph_common, str(ph_src / "action.c"), "-lz", "-o", str(ph_act)], check=True)
        ph_env = {
            **os.environ,
            "XNUSU_ROOT_OVERRIDE": str(sroot),
            "XNUSU_MOD_DIR": str(ph_dir),
            "XNUSU_MOD_ID": "port-hide",
            "XNUSU_MOD_DATA_DIR": str(sroot / "moddata/port-hide"),
        }
        subprocess.run([str(ph_post)], env=ph_env, check=True)
        assert "total_rules=15" in subprocess.check_output([str(ph_act), "status"], env=ph_env, text=True) or \
               "rules=14" in subprocess.check_output([str(ph_act), "status"], env=ph_env, text=True)
        assert "8099" not in subprocess.check_output([str(ph_act), "status"], env=ph_env, text=True)
        assert "19836" not in subprocess.check_output([str(ph_act), "status"], env=ph_env, text=True)
        subprocess.run([str(ph_act), "add", "9000-9005"], env=ph_env, check=True)
        assert "9000-9005" in subprocess.check_output([str(ph_act), "status"], env=ph_env, text=True)
        subprocess.run([str(ph_act), "del", "9000-9005"], env=ph_env, check=True)
        subprocess.run([str(ph_act), "toggle"], env=ph_env, check=True)
        assert "enabled=false" in subprocess.check_output([str(ph_act), "status"], env=ph_env, text=True)
        subprocess.run([str(ph_act), "toggle"], env=ph_env, check=True)
        assert "enabled=true" in subprocess.check_output([str(ph_act), "status"], env=ph_env, text=True)
        assert "2222-2224" in subprocess.check_output([str(host_cli), "--root", str(sroot), "port", "list"], text=True)

        # Verify hw-spoof CLI & native module hooks end-to-end inside sandbox.
        presets_out = subprocess.check_output([str(host_cli), "--root", str(sroot), "hw", "list-presets"], text=True)
        assert "ipad17_3_m5" in presets_out and "iphone17_1_a18p" in presets_out, presets_out
        subprocess.run([str(host_cli), "--root", str(sroot), "hw", "preset", "ipad17_3_m5"], check=True)
        hw_st = subprocess.check_output([str(host_cli), "--root", str(sroot), "hw", "status"], text=True)
        assert "enabled=1" in hw_st and "preset=ipad17_3_m5" in hw_st and "ncpu=9" in hw_st and "osrel=26.3.0" in hw_st, hw_st
        assert "hw=1" in subprocess.check_output([str(host_cli), "--root", str(sroot), "stealth", "status"], text=True)

        hw_dir = sroot / "modules/hw-spoof"
        hw_dir.mkdir(parents=True, exist_ok=True)
        hw_src = ROOT / "modules/hw-spoof"
        (hw_dir / "module.prop").write_bytes((hw_src / "module.prop").read_bytes())
        (hw_dir / "default-config.json").write_bytes((hw_src / "default-config.json").read_bytes())
        hw_post = tdir / "hw_post"
        hw_act = tdir / "hw_act"
        hw_common = [
            "clang", "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-I", str(INC), "-I", str(ROOT / "daemon"), "-I", str(hw_src),
            *map(str, CORE_SRCS), str(ROOT / "daemon/kctl_client.c"), str(hw_src / "hw_spoof_sync.c"),
        ]
        subprocess.run([*hw_common, str(hw_src / "post-fs-data.c"), "-lz", "-o", str(hw_post)], check=True)
        subprocess.run([*hw_common, str(hw_src / "action.c"), "-lz", "-o", str(hw_act)], check=True)
        hw_env = {
            **os.environ,
            "XNUSU_ROOT_OVERRIDE": str(sroot),
            "XNUSU_MOD_DIR": str(hw_dir),
            "XNUSU_MOD_ID": "hw-spoof",
            "XNUSU_MOD_DATA_DIR": str(sroot / "moddata/hw-spoof"),
        }
        subprocess.run([str(hw_post)], env=hw_env, check=True)
        hw_act_st = subprocess.check_output([str(hw_act), "status"], env=hw_env, text=True)
        assert "preset=ipad17_3_m5" in hw_act_st and "enabled=true" in hw_act_st and "Apple M5 GPU" in hw_act_st, hw_act_st
        subprocess.run([str(hw_act), "preset", "ipad16_5_m4"], env=hw_env, check=True)
        hw_act_st2 = subprocess.check_output([str(hw_act), "status"], env=hw_env, text=True)
        assert "preset=ipad16_5_m4" in hw_act_st2 and "Apple M4 GPU" in hw_act_st2, hw_act_st2
        subprocess.run([str(hw_act), "gpu-fam-add", "com.unixnu.iOSEnvCheck"], env=hw_env, check=True)
        assert "com.unixnu.iOSEnvCheck" in subprocess.check_output([str(hw_act), "status"], env=hw_env, text=True)
        subprocess.run([str(hw_act), "gpu-fam-del", "com.unixnu.iOSEnvCheck"], env=hw_env, check=True)
        subprocess.run([str(hw_act), "toggle"], env=hw_env, check=True)
        assert "enabled=false" in subprocess.check_output([str(hw_act), "status"], env=hw_env, text=True)
        subprocess.run([str(hw_act), "toggle"], env=hw_env, check=True)
        assert "enabled=true" in subprocess.check_output([str(hw_act), "status"], env=hw_env, text=True)
        subprocess.run([str(host_cli), "--root", str(sroot), "hw", "clear"], check=True)
        assert "enabled=0" in subprocess.check_output([str(host_cli), "--root", str(sroot), "hw", "status"], text=True)

        # Verify CLI roothide + modules/root-hide hooks (decoupled from port-hide & CLI hideprocs)
        rh_dir = sroot / "modules/root-hide"
        rh_dir.mkdir(parents=True, exist_ok=True)
        rh_src = ROOT / "modules/root-hide"
        (rh_dir / "module.prop").write_bytes((rh_src / "module.prop").read_bytes())
        (rh_dir / "default-config.json").write_bytes((rh_src / "default-config.json").read_bytes())
        rh_post = tdir / "rh_post"
        rh_act = tdir / "rh_act"
        rh_common = [
            "clang", "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-I", str(INC), "-I", str(ROOT / "daemon"), "-I", str(rh_src),
            *map(str, CORE_SRCS), str(ROOT / "daemon/kctl_client.c"),
            str(rh_src / "root_hide_sync.c"),
        ]
        subprocess.run([*rh_common, str(rh_src / "post-fs-data.c"), "-lz", "-o", str(rh_post)], check=True)
        subprocess.run([*rh_common, str(objc_objs[0]), str(rh_src / "action.c"), "-framework", "Foundation", "-lz", "-o", str(rh_act)], check=True)
        rh_env = {
            **os.environ,
            "XNUSU_ROOT_OVERRIDE": str(sroot),
            "XNUSU_MOD_DIR": str(rh_dir),
            "XNUSU_MOD_ID": "root-hide",
            "XNUSU_MOD_DATA_DIR": str(sroot / "moddata/root-hide"),
        }
        subprocess.run([str(rh_post)], env=rh_env, check=True)
        rh_st = subprocess.check_output([str(rh_act), "status"], env=rh_env, text=True)
        assert "enabled=true" in rh_st and "mode=all-third-party" in rh_st and "flags=0x1f" in rh_st, rh_st
        # CLI manual hideproc rule (1) + root-hide default 12 = 13 total, port-hide untouched!
        hplist = subprocess.check_output([str(host_cli), "--root", str(sroot), "proc", "list"], text=True)
        assert "mod=root-hide" in hplist and hplist.count("enabled=1") >= 13, hplist
        subprocess.run([str(rh_act), "mode", "denylist"], env=rh_env, check=True)
        subprocess.run([str(rh_act), "app-add", "com.unixnu.iOSEnvCheck"], env=rh_env, check=True)
        subprocess.run([str(rh_act), "path-add", "/private/var/mobile/secret"], env=rh_env, check=True)
        rh_st2 = subprocess.check_output([str(rh_act), "status"], env=rh_env, text=True)
        assert "mode=denylist" in rh_st2 and "com.unixnu.iOSEnvCheck" in rh_st2 and "/private/var/mobile/secret" in rh_st2, rh_st2
        subprocess.run([str(rh_act), "toggle"], env=rh_env, check=True)
        assert "enabled=false" in subprocess.check_output([str(rh_act), "status"], env=rh_env, text=True)
        subprocess.run([str(rh_act), "reset"], env=rh_env, check=True)
        subprocess.run([str(host_cli), "--root", str(sroot), "roothide", "clear"], check=True)
        assert "enabled=0" in subprocess.check_output([str(host_cli), "--root", str(sroot), "roothide", "status"], text=True)
        print("E2E HOST WORKFLOW: PASS")


def build_ios_artifacts(pagesize: int) -> dict[str, object]:
    OUT.mkdir(parents=True, exist_ok=True)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    artifacts: dict[str, object] = {}

    def build_bin(name: str, src: Path, extra_srcs: list[Path], ident: str,
                  ents: dict[str, object] | None, extra_objs: list[Path] | None = None,
                  extra_frameworks: list[str] | None = None) -> None:
        out = OUT / name
        fw_flags: list[str] = []
        for fw in (extra_frameworks or []):
            fw_flags.extend(["-framework", fw])
        subprocess.run([
            "xcrun", "--sdk", "iphoneos", "clang",
            "-target", "arm64e-apple-ios27.0", "-isysroot", sdk,
            "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            "-I", str(INC),
            "-Wl,-segalign,0x4000",
            *map(str, extra_srcs),
            *map(str, extra_objs or []),
            str(src),
            *fw_flags,
            "-lz",
            "-o", str(out),
        ], check=True)
        out.chmod(0o755)
        cdh = codesign_and_hash(out, ident, pagesize, ents)
        artifacts[name] = {"size": out.stat().st_size, "sha256": sha256_file(out), "cdhash": cdh}

    shared = [*CORE_SRCS, ROOT / "daemon/kctl_client.c"]
    daemon_shared = [*shared, ROOT / "daemon/mod_pkg.c"]
    with tempfile.TemporaryDirectory() as otd:
        ios_objc_objs: list[Path] = []
        for msrc in (ROOT / "daemon/app_scan.m", ROOT / "daemon/backup_diag.m"):
            mobj = Path(otd) / f"{msrc.stem}.o"
            subprocess.run([
                "xcrun", "--sdk", "iphoneos", "clang",
                "-target", "arm64e-apple-ios27.0", "-isysroot", sdk,
                "-fobjc-arc", "-Os", "-Wall", "-Wextra", "-Werror",
                "-I", str(INC), "-I", str(ROOT / "daemon"),
                "-c", str(msrc), "-o", str(mobj),
            ], check=True)
            ios_objc_objs.append(mobj)
        build_bin("xnusud", ROOT / "daemon/xnusud.c", daemon_shared, "org.unixnu.xnusud", DAEMON_ENTS, ios_objc_objs, ["Foundation"])
        build_bin("xnusu", ROOT / "cli/xnusu.c", daemon_shared, "org.unixnu.xnusu.cli", DAEMON_ENTS, ios_objc_objs, ["Foundation"])
    build_bin("su", ROOT / "cli/su.c", shared, "org.unixnu.xnusu.su", None)
    build_bin("xnusu-live-probe", ROOT / "tests/live_probe.c", shared, "org.unixnu.xnusu.probe", None)
    build_bin("hello-post-fs-data", ROOT / "examples/hello-module/post-fs-data.c", [], "org.unixnu.xnusu.hello", None)
    build_bin("hello-service", ROOT / "examples/hello-module/service.c", [], "org.unixnu.xnusu.hello.svc", None)
    build_bin("hello-boot-completed", ROOT / "examples/hello-module/boot-completed.c", [], "org.unixnu.xnusu.hello.boot", None)
    build_bin("hello-action", ROOT / "examples/hello-module/action.c", [], "org.unixnu.xnusu.hello.action", None)

    # Reuse UniXNU/scripts/ssh-debug/unixnu_sh.c so su -c and .sh hooks work under jb=0.
    unixnu_sh_src = ROOT.parent / "UniXNU/scripts/ssh-debug/unixnu_sh.c"
    if unixnu_sh_src.is_file():
        sh_out = OUT / "sh"
        subprocess.run([
            "xcrun", "--sdk", "iphoneos", "clang",
            "-target", "arm64e-apple-ios27.0", "-isysroot", sdk,
            "-std=c11", "-Os", "-Wall", "-Wextra",
            "-Wl,-segalign,0x4000",
            str(unixnu_sh_src),
            "-o", str(sh_out),
        ], check=True)
        sh_out.chmod(0o755)
        scdh = codesign_and_hash(sh_out, "org.unixnu.xnusu.sh", pagesize, None)
        artifacts["sh"] = {"size": sh_out.stat().st_size, "sha256": sha256_file(sh_out), "cdhash": scdh}

    # Build native iPadOS 27.3.1 IXAppInstallCoordinator installer helper.
    appinst_out = OUT / "xnusu-appinst"
    subprocess.run([
        "xcrun", "--sdk", "iphoneos", "clang",
        "-target", "arm64e-apple-ios27.0", "-isysroot", sdk,
        "-fobjc-arc", "-Os", "-Wall", "-Wextra", "-Werror",
        "-Wl,-segalign,0x4000",
        "-framework", "Foundation",
        str(ROOT / "tools/xnusu_appinst.m"),
        "-o", str(appinst_out),
    ], check=True)
    appinst_out.chmod(0o755)
    acdh = codesign_and_hash(appinst_out, "org.unixnu.xnusu.appinst", pagesize, APPINST_ENTS)
    artifacts["xnusu-appinst"] = {"size": appinst_out.stat().st_size, "sha256": sha256_file(appinst_out), "cdhash": acdh}

    tweak_out = OUT / "HelloTweak.dylib"
    subprocess.run([
        "xcrun", "--sdk", "iphoneos", "clang",
        "-target", "arm64e-apple-ios27.0", "-isysroot", sdk,
        "-dynamiclib", "-Os", "-Wall", "-Wextra", "-Werror",
        "-install_name", "/private/var/db/.xnusu.4b8f1d7c/modules/hello-xnusu/tweaks/HelloTweak.dylib",
        "-Wl,-segalign,0x4000",
        str(ROOT / "examples/hello-module/hello-tweak.m"),
        "-o", str(tweak_out),
    ], check=True)
    tweak_out.chmod(0o755)
    tcdh = codesign_and_hash(tweak_out, "org.unixnu.xnusu.hello.tweak", pagesize, None)
    artifacts[tweak_out.name] = {"size": tweak_out.stat().st_size, "sha256": sha256_file(tweak_out), "cdhash": tcdh}

    loader_out = OUT / "XnuSULoader.dylib"
    with tempfile.TemporaryDirectory() as td:
        slices = []
        for arch, triple in (("arm64", "arm64-apple-ios17.0"), ("arm64e", "arm64e-apple-ios27.0")):
            sl = Path(td) / f"XnuSULoader.{arch}.dylib"
            subprocess.run([
                "xcrun", "--sdk", "iphoneos", "clang",
                "-target", triple, "-isysroot", sdk,
                "-dynamiclib", "-fobjc-arc", "-Os",
                "-Wall", "-Wextra", "-Werror",
                "-I", str(INC),
                "-install_name", "/private/var/db/.xnusu.4b8f1d7c/usr/lib/XnuSULoader.dylib",
                "-Wl,-segalign,0x4000",
                "-framework", "Foundation",
                "-framework", "CoreFoundation",
                str(ROOT / "loader/XnuSULoader.m"),
                "-o", str(sl),
            ], check=True)
            slices.append(sl)
        subprocess.run(["lipo", "-create", *map(str, slices), "-output", str(loader_out)], check=True)
    loader_out.chmod(0o755)
    cdh = codesign_and_hash(loader_out, "org.unixnu.xnusu.loader", pagesize, None)
    artifacts[loader_out.name] = {"size": loader_out.stat().st_size, "sha256": sha256_file(loader_out), "cdhash": cdh}

    report = {"page_size": pagesize, "sdk": sdk, "artifacts": artifacts}
    (OUT / "build-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pagesize", type=int, default=PAGESIZE)
    ap.add_argument("--host-only", action="store_true")
    args = ap.parse_args()

    run_host_tests()
    if not args.host_only:
        report = build_ios_artifacts(args.pagesize)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
