#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and package XnuSUManager.app / XnuSUManager.ipa (arm64e, 16 KiB pages, ad-hoc).

Zero root / no-sandbox entitlements are embedded; runtime privilege comes strictly
from the kernel allowlist rule carrying XNUSU_PROF_MANAGER (0x40).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile
import zipfile

MGR_DIR = Path(__file__).resolve().parent
XNUSU_ROOT = MGR_DIR.parent
OUT_DIR = XNUSU_ROOT / "out"
INC_DIR = XNUSU_ROOT / "include"
BUNDLE_ID = "org.unixnu.xnusu.manager"
APP_NAME = "XnuSUManager"
PAGESIZE = 16384
TARGET = "arm64e-apple-ios27.0"
MIN_OS = "27.0"

C_SRCS = [
    XNUSU_ROOT / "core/sha256.c",
    XNUSU_ROOT / "core/policy.c",
    XNUSU_ROOT / "core/overlay.c",
    XNUSU_ROOT / "core/module.c",
    XNUSU_ROOT / "core/recovery.c",
    XNUSU_ROOT / "core/config.c",
    XNUSU_ROOT / "core/stealth.c",
    XNUSU_ROOT / "core/hw_spoof.c",
    XNUSU_ROOT / "core/zip.c",
    XNUSU_ROOT / "core/macho_info.c",
    XNUSU_ROOT / "daemon/kctl_client.c",
    MGR_DIR / "xnusu_mgr_bridge.c",
]

SWIFT_SRCS = sorted((MGR_DIR / "App").glob("*.swift"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def package_icons(app_dir: Path) -> list[str]:
    """Build iPad PNG resources without requiring a simulator for actool."""
    source = MGR_DIR / "Resources" / "AppIcon.png"
    names = []
    for points in (20, 29, 40, 76, 83.5):
        name = f"AppIcon{points}x{points}"
        names.append(name)
        for scale in ((2,) if points == 83.5 else (1, 2)):
            suffix = "@2x" if scale == 2 else ""
            subprocess.run([
                "sips", "--resampleWidth", str(int(points * scale)), str(source),
                "--out", str(app_dir / f"{name}{suffix}~ipad.png"),
            ], stdout=subprocess.DEVNULL, check=True)
    return names


def build() -> dict[str, object]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sdk = subprocess.check_output(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True
    ).strip()

    app_dir = OUT_DIR / f"{APP_NAME}.app"
    if app_dir.exists():
        shutil.rmtree(app_dir)
    app_dir.mkdir(parents=True)
    exe_path = app_dir / APP_NAME

    with tempfile.TemporaryDirectory() as td:
        obj_dir = Path(td)
        objs: list[Path] = []
        for src in C_SRCS:
            obj = obj_dir / f"{src.stem}.o"
            subprocess.run([
                "xcrun", "--sdk", "iphoneos", "clang",
                "-target", TARGET,
                "-isysroot", sdk,
                "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
                "-I", str(INC_DIR),
                "-I", str(XNUSU_ROOT / "daemon"),
                "-I", str(MGR_DIR),
                "-c", str(src),
                "-o", str(obj),
            ], check=True)
            objs.append(obj)

        subprocess.run([
            "xcrun", "--sdk", "iphoneos", "swiftc",
            "-target", TARGET,
            "-sdk", sdk,
            "-O",
            "-import-objc-header", str(MGR_DIR / "XnuSUManager-Bridging-Header.h"),
            "-I", str(INC_DIR),
            "-I", str(MGR_DIR),
            "-framework", "SwiftUI",
            "-framework", "UIKit",
            "-framework", "Foundation",
            "-framework", "UniformTypeIdentifiers",
            "-framework", "WebKit",
            "-lz",
            "-Xlinker", "-segalign", "-Xlinker", "0x4000",
            *map(str, SWIFT_SRCS),
            *map(str, objs),
            "-o", str(exe_path),
        ], check=True)

    exe_path.chmod(0o755)

    icons = {"CFBundlePrimaryIcon": {"CFBundleIconFiles": package_icons(app_dir)}}
    info_plist: dict[str, object] = {
        "CFBundleIcons": icons,
        "CFBundleIcons~ipad": icons,
        "CFBundleDevelopmentRegion": "zh_CN",
        "CFBundleDisplayName": "XnuSU",
        "CFBundleExecutable": APP_NAME,
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "XnuSU",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "1",
        "LSRequiresIPhoneOS": True,
        "MinimumOSVersion": MIN_OS,
        "UIDeviceFamily": [2],
        "UILaunchScreen": {},
        "UIRequiredDeviceCapabilities": ["arm64"],
        "UISupportedInterfaceOrientations~ipad": [
            "UIInterfaceOrientationPortrait",
            "UIInterfaceOrientationPortraitUpsideDown",
            "UIInterfaceOrientationLandscapeLeft",
            "UIInterfaceOrientationLandscapeRight",
        ],
    }
    (app_dir / "Info.plist").write_bytes(plistlib.dumps(info_plist, fmt=plistlib.FMT_XML))

    # Sign ad-hoc with 16 KiB pages and only the standard application-identifier entitlement
    # required by InstallCoordination (zero root / no-sandbox / platform entitlements).
    ent_plist = {
        "application-identifier": BUNDLE_ID,
    }
    with tempfile.NamedTemporaryFile(suffix=".plist", delete=False) as tf:
        tf.write(plistlib.dumps(ent_plist, fmt=plistlib.FMT_XML))
        ent_path = Path(tf.name)
    try:
        subprocess.run([
            "codesign", "--force", "--sign", "-",
            "--pagesize", str(PAGESIZE),
            "--identifier", BUNDLE_ID,
            "--entitlements", str(ent_path),
            str(app_dir),
        ], check=True)
        subprocess.run(["codesign", "--verify", "--strict", str(app_dir)], check=True)
    finally:
        ent_path.unlink(missing_ok=True)

    detail = subprocess.run(
        ["codesign", "--display", "--verbose=4", str(exe_path)],
        check=True, capture_output=True, text=True,
    ).stderr
    m = re.search(r"^CDHash=([0-9a-f]{40})$", detail, re.M)
    cdhash = m[1] if m else ""

    ipa_path = OUT_DIR / f"{APP_NAME}.ipa"
    if ipa_path.exists():
        ipa_path.unlink()
    with zipfile.ZipFile(ipa_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(app_dir.rglob("*")):
            arcname = Path("Payload") / f"{APP_NAME}.app" / p.relative_to(app_dir)
            if p.is_file():
                zf.write(p, arcname.as_posix())

    report = {
        "bundle_id": BUNDLE_ID,
        "target": TARGET,
        "page_size": PAGESIZE,
        "sdk": sdk,
        "executable": str(exe_path),
        "executable_size": exe_path.stat().st_size,
        "executable_sha256": sha256_file(exe_path),
        "cdhash": cdhash,
        "ipa": str(ipa_path),
        "ipa_size": ipa_path.stat().st_size,
        "ipa_sha256": sha256_file(ipa_path),
    }
    (OUT_DIR / "manager-build-report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    return report


if __name__ == "__main__":
    print(json.dumps(build(), indent=2))
