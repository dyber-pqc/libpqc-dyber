#!/usr/bin/env python3
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Copy the C library into bindings/rust/libpqc for `cargo package`.

crates.io only receives files inside the crate directory, so the published
crate carries its own copy of the library sources; build.rs builds that
copy. Run from anywhere before packaging; the release workflow does:

    python bindings/rust/vendor_libpqc.py
    cargo publish --manifest-path bindings/rust/Cargo.toml --allow-dirty

It also checks that Cargo.toml's version equals the library's VERSION.
"""

import re
import shutil
from pathlib import Path

CRATE = Path(__file__).resolve().parent
ROOT = CRATE.parent.parent
DEST = CRATE / "libpqc"
ITEMS = ["CMakeLists.txt", "VERSION", "LICENSE-APACHE", "LICENSE-MIT",
         "cmake", "include", "src"]


def main():
    version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
    cargo = (CRATE / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
    if not m or m.group(1) != version:
        raise SystemExit("Cargo.toml version %s != VERSION %s"
                         % (m.group(1) if m else "?", version))
    # Remove the previous copy's files (not its directories: sync clients
    # such as OneDrive can hold directory handles open), then copy afresh.
    if DEST.exists():
        for f in sorted(DEST.rglob("*"), reverse=True):
            if f.is_file() or f.is_symlink():
                f.unlink()
    DEST.mkdir(exist_ok=True)
    for item in ITEMS:
        src = ROOT / item
        if not src.exists():
            continue
        if src.is_dir():
            shutil.copytree(src, DEST / item, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__", "*.py"))
        else:
            shutil.copy2(src, DEST / item)
    print("vendored libpqc %s into %s" % (version, DEST))


if __name__ == "__main__":
    main()
