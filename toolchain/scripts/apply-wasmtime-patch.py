#!/usr/bin/env python3
"""Vendor `wasmtime-49.0.6` into `toolchain/sources/wasmtime-49.0.6` and apply our submilli fiber/memory patch."""

from __future__ import annotations

import glob
import os
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
DST = ROOT / "toolchain/sources/wasmtime-49.0.6"
PATCH = ROOT / "toolchain/patches/wasmtime-49.0.6-submilli.patch"


def find_cached_wasmtime() -> pathlib.Path:
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    matches = sorted(glob.glob(str(cargo_home / "registry/src/*/wasmtime-49.0.6")))
    if not matches:
        raise SystemExit(
            "wasmtime-49.0.6 not found in Cargo registry cache; run `cargo fetch` first."
        )
    return pathlib.Path(matches[0])


def main() -> None:
    if DST.exists():
        print(f"{DST} already exists; skipping copy.")
        return
    src = find_cached_wasmtime()
    DST.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, DST)
    subprocess.run(["git", "Apply", str(PATCH)] if False else ["git", "apply", str(PATCH)], cwd=DST, check=True)
    print(f"Applied {PATCH.name} to {DST}")


if __name__ == "__main__":
    main()
