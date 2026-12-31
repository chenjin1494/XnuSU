#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and package XnuSU/modules/root-hide into XnuSU/out/root-hide-1.0.0.zip (arm64e, 16 KiB pages)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

MOD_DIR = Path(__file__).resolve().parent
XNUSU_ROOT = MOD_DIR.parents[1]
OUT_DIR = XNUSU_ROOT / "out"
STAGE_DIR = OUT_DIR / "modules/root-hide"
ZIP_PATH = OUT_DIR / "root-hide-1.0.0.zip"
PAGESIZE = 16384
TARGET = "arm64e-apple-ios27.0"

SHARED_SRCS = [
    XNUSU_ROOT / "core/sha256.c",
    XNUSU_ROOT / "core/policy.c",
    XNUSU_ROOT / "core/overlay.c",
    XNUSU_ROOT / "core/module.c",
    XNUSU_ROOT / "core/recovery.c",
    XNUSU_ROOT / "core/config.c",
    XNUSU_ROOT / "core/stealth.c",
    XNUSU_ROOT / "core/hw_spoof.c",
    XNUSU_ROOT / "core/root_hide.c",
    XNUSU_ROOT / "core/zip.c",
    XNUSU_ROOT / "core/macho_info.c",
    XNUSU_ROOT / "daemon/kctl_client.c",
    MOD_DIR / "root_hide_sync.c",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compile_and_sign(sdk: str, src: Path, out: Path, ident: str, extra_objs: list[Path] | None = None,
                     extra_fw: list[str] | None = None) -> str:
    fw_flags: list[str] = []
    for fw in (extra_fw or []):
        fw_flags.extend(["-framework", fw])
    subprocess.run([
        "xcrun", "--sdk", "iphoneos", "clang",
        "-target", TARGET,
        "-isysroot", sdk,
        "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
        "-I", str(XNUSU_ROOT / "include"),
        "-I", str(XNUSU_ROOT / "daemon"),
        "-I", str(MOD_DIR),
        "-Wl,-segalign,0x4000",
        *map(str, SHARED_SRCS),
        *map(str, extra_objs or []),
        str(src),
        *fw_flags,
        "-lz",
        "-o", str(out),
    ], check=True)
    out.chmod(0o755)
    subprocess.run([
        "codesign", "--force", "--sign", "-",
        "--pagesize", str(PAGESIZE),
        "--identifier", ident,
        str(out),
    ], check=True)
    subprocess.run(["codesign", "--verify", "--strict", str(out)], check=True)
    detail = subprocess.run(
        ["codesign", "--display", "--verbose=4", str(out)],
        check=True, capture_output=True, text=True,
    ).stderr
    m = re.search(r"^CDHash=([0-9a-f]{40})$", detail, re.M)
    return m[1] if m else ""


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    (STAGE_DIR / "webroot").mkdir(parents=True, exist_ok=True)

    shutil.copy2(MOD_DIR / "module.prop", STAGE_DIR / "module.prop")
    shutil.copy2(MOD_DIR / "default-config.json", STAGE_DIR / "default-config.json")
    shutil.copy2(MOD_DIR / "webroot/index.html", STAGE_DIR / "webroot/index.html")

    sdk = subprocess.check_output(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True
    ).strip()
    app_scan_obj = STAGE_DIR / "app_scan.o"
    subprocess.run([
        "xcrun", "--sdk", "iphoneos", "clang",
        "-target", TARGET, "-isysroot", sdk,
        "-fobjc-arc", "-Os", "-Wall", "-Wextra", "-Werror",
        "-I", str(XNUSU_ROOT / "include"), "-I", str(XNUSU_ROOT / "daemon"),
        "-c", str(XNUSU_ROOT / "daemon/app_scan.m"), "-o", str(app_scan_obj),
    ], check=True)
    hooks = {
        "post-fs-data": compile_and_sign(sdk, MOD_DIR / "post-fs-data.c", STAGE_DIR / "post-fs-data", "org.unixnu.roothide.postfs"),
        "action": compile_and_sign(sdk, MOD_DIR / "action.c", STAGE_DIR / "action", "org.unixnu.roothide.action",
                                   extra_objs=[app_scan_obj], extra_fw=["Foundation"]),
    }
    app_scan_obj.unlink()

    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(STAGE_DIR.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(STAGE_DIR).as_posix()
            zi = zipfile.ZipInfo(rel)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if rel in ("post-fs-data", "action") else 0o644
            zi.external_attr = (0o100000 | mode) << 16
            zf.writestr(zi, p.read_bytes())

    report = {
        "id": "root-hide",
        "version": "1.0.0",
        "zip": str(ZIP_PATH),
        "zip_size": ZIP_PATH.stat().st_size,
        "zip_sha256": sha256_file(ZIP_PATH),
        "hooks_cdhash": hooks,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
