#!/usr/bin/env python3
"""Install pinned Sail (`sail_riscv_sim`) and Spike (`spike`) reference models for M4-13.

Used by the `rv64-models` job in `.github/workflows/ci.yml` and for local runs of:
  cargo test -p wasmos-vm --test rv64_differential generated_programs_match_sail_and_spike -- --ignored

Both models are pinned and verified:
- Sail (`riscv/sail-riscv` release `0.16`): prebuilt binary archive verified by SHA-256.
- Spike (`riscv-software-src/riscv-isa-sim`): pinned commit `1d1fdefd17e5fae0f399c2f6ab716cd8c9bb92d8`
  with `berkeley-softfloat-3` pinned at `afdc157e71f0d97508301ac0965defead49c679b`, built as a
  self-contained `spike` executable (`--without-boost` and `DTC=/bin/true`).

If `--install-dir` already holds a matching stamp and binaries (e.g., restored by `actions/cache`),
this script finishes immediately without network or C++ compilation.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import pathlib
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

SAIL_VERSION = "0.16"
SAIL_ASSETS: dict[tuple[str, str], tuple[str, str]] = {
    (
        "Linux",
        "x86_64",
    ): (
        "sail-riscv-Linux-x86_64.tar.gz",
        "f9bb8a32b8f3eddbdf69b3a29d96dff4ba1e77f45877165e0478418367da6bee",
    ),
    (
        "Linux",
        "aarch64",
    ): (
        "sail-riscv-Linux-aarch64.tar.gz",
        "92163c1b02b416ae6a031283e0b2085674daed5dfa2d79b1c929ef23da51da73",
    ),
    (
        "Darwin",
        "arm64",
    ): (
        "sail-riscv-Mac-arm64.tar.gz",
        "4684b20d263785ce9cbb4956d526c559582958ea3f14fb73e76a8ac2d6f82eaf",
    ),
}

SPIKE_REPO = "https://github.com/riscv-software-src/riscv-isa-sim.git"
SPIKE_COMMIT = "1d1fdefd17e5fae0f399c2f6ab716cd8c9bb92d8"
SOFTFLOAT_COMMIT = "afdc157e71f0d97508301ac0965defead49c679b"

STAMP = f"sail={SAIL_VERSION}\nspike={SPIKE_COMMIT}\nsoftfloat={SOFTFLOAT_COMMIT}\n"


def normalize_machine(machine: str) -> str:
    lowered = machine.lower()
    if lowered in ("amd64", "x86_64"):
        return "x86_64"
    if lowered in ("arm64", "aarch64"):
        return "arm64" if platform.system() == "Darwin" else "aarch64"
    return machine


def install_sail(dest: pathlib.Path) -> None:
    key = (platform.system(), normalize_machine(platform.machine()))
    if key not in SAIL_ASSETS:
        raise RuntimeError(f"unsupported host for prebuilt sail-riscv {SAIL_VERSION}: {key}")
    asset_name, expected_sha256 = SAIL_ASSETS[key]
    url = f"https://github.com/riscv/sail-riscv/releases/download/{SAIL_VERSION}/{asset_name}"
    print(f"Downloading {url} ...", flush=True)
    with urllib.request.urlopen(url, timeout=120) as resp:
        payload = resp.read()
    actual = hashlib.sha256(payload).hexdigest()
    if actual != expected_sha256:
        raise RuntimeError(
            f"SHA-256 mismatch for {asset_name}: expected {expected_sha256}, got {actual}"
        )

    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tf:
        for member in tf.getmembers():
            parts = pathlib.PurePosixPath(member.name).parts
            if len(parts) <= 1:
                continue
            rel = pathlib.Path(*parts[1:])
            if ".." in rel.parts:
                raise RuntimeError(f"unsafe archive member path: {member.name}")
            target = dest / rel
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                target.write_bytes(extracted.read())
                if member.mode & 0o111:
                    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def run_checked(cmd: list[str], cwd: pathlib.Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=cwd, check=True, text=True, capture_output=True)
    return proc.stdout.strip()


def build_spike(dest_bin: pathlib.Path) -> None:
    true_bin = shutil.which("true") or "/bin/true"
    jobs = str(os.cpu_count() or 4)
    with tempfile.TemporaryDirectory(prefix="wasmos-spike-build-") as tmp:
        tmp_dir = pathlib.Path(tmp)
        src_dir = tmp_dir / "riscv-isa-sim"
        build_dir = tmp_dir / "build"
        src_dir.mkdir()
        build_dir.mkdir()

        print(f"Fetching Spike {SPIKE_COMMIT} ...", flush=True)
        run_checked(["git", "init"], cwd=src_dir)
        run_checked(["git", "remote", "add", "origin", SPIKE_REPO], cwd=src_dir)
        run_checked(["git", "fetch", "--depth", "1", "origin", SPIKE_COMMIT], cwd=src_dir)
        run_checked(["git", "checkout", "FETCH_HEAD"], cwd=src_dir)
        head = run_checked(["git", "rev-parse", "HEAD"], cwd=src_dir)
        if head != SPIKE_COMMIT:
            raise RuntimeError(f"Spike HEAD mismatch: expected {SPIKE_COMMIT}, got {head}")

        run_checked(
            ["git", "submodule", "update", "--init", "--depth", "1", "berkeley-softfloat-3"],
            cwd=src_dir,
        )
        sf_head = run_checked(["git", "rev-parse", "HEAD"], cwd=src_dir / "berkeley-softfloat-3")
        if sf_head != SOFTFLOAT_COMMIT:
            raise RuntimeError(
                f"berkeley-softfloat-3 HEAD mismatch: expected {SOFTFLOAT_COMMIT}, got {sf_head}"
            )

        print("Configuring and building Spike ...", flush=True)
        subprocess.run(
            [
                str(src_dir / "configure"),
                "--without-boost",
                "--without-boost-asio",
                "--without-boost-regex",
                f"DTC={true_bin}",
            ],
            cwd=build_dir,
            check=True,
        )
        subprocess.run(["make", f"-j{jobs}", "spike"], cwd=build_dir, check=True)

        built = build_dir / "spike"
        if not built.is_file():
            raise RuntimeError("Spike build succeeded without producing `spike` binary")
        dest_bin.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(built, dest_bin)
        dest_bin.chmod(dest_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--install-dir",
        type=pathlib.Path,
        required=True,
        help="Directory where `sail-riscv/` and `spike/bin/spike` will be installed",
    )
    args = parser.parse_args()

    install_dir: pathlib.Path = args.install_dir.resolve()
    sail_dir = install_dir / "sail-riscv"
    sail_bin = sail_dir / "bin" / "sail_riscv_sim"
    sail_cfg = sail_dir / "share" / "sail-riscv" / "config" / "rv64d_v128_e64.json"
    spike_bin = install_dir / "spike" / "bin" / "spike"
    stamp_file = install_dir / "stamp.txt"

    if (
        stamp_file.is_file()
        and stamp_file.read_text() == STAMP
        and sail_bin.is_file()
        and sail_cfg.is_file()
        and spike_bin.is_file()
    ):
        print(f"Sail {SAIL_VERSION} and Spike {SPIKE_COMMIT[:12]} already cached in {install_dir}")
        return 0

    install_dir.mkdir(parents=True, exist_ok=True)
    if not (sail_bin.is_file() and sail_cfg.is_file() and stamp_file.is_file() and stamp_file.read_text() == STAMP):
        install_sail(sail_dir)
    if not (spike_bin.is_file() and stamp_file.is_file() and stamp_file.read_text() == STAMP):
        build_spike(spike_bin)

    stamp_file.write_text(STAMP)
    print(f"Installed Sail -> {sail_bin} and Spike -> {spike_bin}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
