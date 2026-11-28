#!/usr/bin/env python3
"""Vendor `wasmtime-49.0.6` and `wasmtime-internal-cranelift-49.0.6` into `vendor/` and apply submilli patches."""

from __future__ import annotations

import glob
import os
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]

CRATES = [
    ("wasmtime-49.0.6", "patches/wasmtime-49.0.6-submilli.patch"),
    (
        "wasmtime-internal-cranelift-49.0.6",
        "patches/wasmtime-internal-cranelift-49.0.6-submilli.patch",
    ),
]


def find_cached_crate(crate_dir: str) -> pathlib.Path:
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    matches = sorted(glob.glob(str(cargo_home / f"registry/src/*/{crate_dir}")))
    if not matches:
        raise SystemExit(
            f"{crate_dir} not found in Cargo registry cache; run `cargo fetch` first."
        )
    return pathlib.Path(matches[0])


def main() -> None:
    for crate_dir, patch_rel in CRATES:
        dst = ROOT / "vendor" / crate_dir
        patch = ROOT / patch_rel
        if dst.exists():
            print(f"{dst} already exists; skipping copy.")
            continue
        src = find_cached_crate(crate_dir)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst)
        subprocess.run(["git", "apply", str(patch)], cwd=dst, check=True)
        print(f"Applied {patch.name} to {dst}")


if __name__ == "__main__":
    main()
