#!/usr/bin/env python3
"""Vendor the Wasmtime 49.0.6 crates the fork changes into `vendor/` and apply the submilli patches.

The crates are `wasmtime`, `wasmtime-internal-cranelift` and `wasmtime-environ`. Each one is
listed in `[patch.crates-io]` of the workspace `Cargo.toml`.

Works both locally (reusing `$CARGO_HOME/registry`) and on a clean CI checkout
(downloading `.crate` tarballs from crates.io and verifying SHA-256 against the
crates.io sparse index).
"""

from __future__ import annotations

import glob
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]

CRATES = [
    ("wasmtime", "49.0.6", "patches/wasmtime-49.0.6-submilli.patch"),
    (
        "wasmtime-internal-cranelift",
        "49.0.6",
        "patches/wasmtime-internal-cranelift-49.0.6-submilli.patch",
    ),
    ("wasmtime-environ", "49.0.6", "patches/wasmtime-environ-49.0.6-submilli.patch"),
]


def find_cached_crate_dir(crate_dir: str) -> pathlib.Path | None:
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    matches = sorted(glob.glob(str(cargo_home / f"registry/src/*/{crate_dir}")))
    return pathlib.Path(matches[0]) if matches else None


def find_cached_crate_archive(crate_dir: str) -> pathlib.Path | None:
    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    matches = sorted(glob.glob(str(cargo_home / f"registry/cache/*/{crate_dir}.crate")))
    return pathlib.Path(matches[0]) if matches else None


def sparse_index_url(name: str) -> str:
    lower = name.lower()
    if len(lower) == 1:
        prefix = "1"
    elif len(lower) == 2:
        prefix = "2"
    elif len(lower) == 3:
        prefix = f"3/{lower[0]}"
    else:
        prefix = f"{lower[0:2]}/{lower[2:4]}"
    return f"https://index.crates.io/{prefix}/{lower}"


def fetch_expected_sha256(name: str, version: str) -> str:
    req = urllib.request.Request(
        sparse_index_url(name),
        headers={"User-Agent": "wasmos-apply-wasmtime-patch/1.0"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = resp.read().decode("utf-8")
    for line in body.splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if entry.get("vers") == version:
            cksum = entry.get("cksum")
            if isinstance(cksum, str) and len(cksum) == 64:
                return cksum
    raise SystemExit(f"Could not find crates.io checksum for {name} {version}")


def download_and_verify_crate(name: str, version: str) -> bytes:
    expected = fetch_expected_sha256(name, version)
    url = f"https://static.crates.io/crates/{name}/{version}/download"
    print(f"Downloading {name} {version} from {url} ...")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "wasmos-apply-wasmtime-patch/1.0"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise SystemExit(
            f"SHA-256 mismatch for {name}-{version}.crate: expected {expected}, got {actual}"
        )
    return data


def safe_extract_crate(archive_bytes: bytes, crate_dir: str, dst: pathlib.Path) -> None:
    prefix = f"{crate_dir}/"
    dst.mkdir(parents=True, exist_ok=True)
    dst_resolved = dst.resolve()
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.name.startswith(prefix):
                continue
            rel = member.name[len(prefix) :]
            if not rel:
                continue
            target = (dst / rel).resolve()
            if not str(target).startswith(str(dst_resolved) + os.sep) and target != dst_resolved:
                raise SystemExit(f"Unsafe path in crate archive: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f is not None:
                    with src_f, open(target, "wb") as out_f:
                        shutil.copyfileobj(src_f, out_f)
                    os.chmod(target, member.mode & 0o777)


def main() -> None:
    for name, version, patch_rel in CRATES:
        crate_dir = f"{name}-{version}"
        dst = ROOT / "vendor" / crate_dir
        patch = ROOT / patch_rel
        if dst.exists():
            # A tree vendored before the patch last changed still builds, but without the
            # newer fork changes. Refuse it instead of leaving that to a test failure.
            env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(dst.parent))
            current = subprocess.run(
                ["git", "apply", "--reverse", "--check", str(patch)],
                cwd=dst,
                env=env,
                capture_output=True,
            )
            if current.returncode != 0:
                raise SystemExit(
                    f"{dst} does not match {patch_rel} (the patch changed since it was vendored).\n"
                    f"Delete {dst} and run this script again."
                )
            print(f"{dst} already exists and matches {patch.name}; skipping copy.")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        src_dir = find_cached_crate_dir(crate_dir)
        if src_dir is not None:
            shutil.copytree(src_dir, dst)
        else:
            archive_path = find_cached_crate_archive(crate_dir)
            if archive_path is not None:
                archive_bytes = archive_path.read_bytes()
            else:
                archive_bytes = download_and_verify_crate(name, version)
            safe_extract_crate(archive_bytes, crate_dir, dst)
        # `dst` is inside this repository. There `git apply` reads the patch's paths relative
        # to the repository's top and skips them all without an error, so stop it from
        # finding the repository, then check that the patch is really in.
        env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(dst.parent))
        subprocess.run(["git", "apply", str(patch)], cwd=dst, env=env, check=True)
        subprocess.run(
            ["git", "apply", "--reverse", "--check", str(patch)], cwd=dst, env=env, check=True
        )
        print(f"Applied {patch.name} to {dst}")


if __name__ == "__main__":
    main()
