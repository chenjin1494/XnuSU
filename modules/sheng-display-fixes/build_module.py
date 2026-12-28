#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build the native XnuSU module 'sheng-display-fixes' by reusing UniXNU-sheng's
canonical ShengFullScreenFix and ShengOrientationFix sources (zero duplication).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

MOD_DIR = Path(__file__).resolve().parent
ROOT = MOD_DIR.parents[2]
JB_SCRIPTS = ROOT / "UniXNU-sheng/tools/rootless-jb/scripts"
OUT_MOD = ROOT / "XnuSU/out/modules/sheng-display-fixes"
TWEAKS_DIR = OUT_MOD / "tweaks"


def main() -> None:
    if OUT_MOD.exists():
        shutil.rmtree(OUT_MOD)
    TWEAKS_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(MOD_DIR / "module.prop", OUT_MOD / "module.prop")

    for script in ("build_fullscreen_fix.py", "build_orientation_fix.py"):
        subprocess.run(
            [sys.executable, str(JB_SCRIPTS / script), "--out-dir", str(TWEAKS_DIR)],
            check=True,
        )

    print(f"Packaged XnuSU module at {OUT_MOD}")
    for p in sorted(TWEAKS_DIR.iterdir()):
        print(f"  {p.name} ({p.stat().st_size} B)")


if __name__ == "__main__":
    main()
