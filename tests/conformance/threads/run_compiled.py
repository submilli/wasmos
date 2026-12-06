#!/usr/bin/env python3
"""Compile and run the C11 atomics stress test and Rust thread tests inside WasmOS (M5-08).

Uses the digest-pinned self-hosted ABI v2 `clang` and `rustc` OCI packages from
`ghcr.io/wasmos-pkgs/*`, mounted read-only at `/usr` over a minimal `musl` + `busybox`
rootfs so guest tmpfs stays small, then runs both compiled binaries under 4 vCPUs.
"""

from __future__ import annotations

import argparse
import io
import json
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
CONF_DIR = HERE.parent
ROOT = CONF_DIR.parent.parent
sys.path.insert(0, str(CONF_DIR))
import oci_overlay  # noqa: E402
import runner  # noqa: E402

TOOLCHAIN_OVERLAYS = [
    {
        "name": "musl",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/musl@sha256:73ca89d7c2ce026c8c16448a34e1e6bf59af27cfdcccc3345450b1ad0748e0e2",
    },
    {
        "name": "musl-dev",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/musl-dev@sha256:5ea66dbf43638a199ee3754dbfdac0453354d39f26050600aa3ede1638a5d93f",
    },
    {
        "name": "libcxx-dev",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/libcxx-dev@sha256:928e5a7a81d9adf14c14a7a11faa641ec4a3b75f74a3f30a5889cc4a726684cf",
    },
    {
        "name": "postlink",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/postlink@sha256:e314480c52bb5e632ece6b09b544d3d15758ee1ed5d08b7de75e414843a86957",
    },
    {
        "name": "clang",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/clang@sha256:a16fabb1c25bf3506e93308456348df1ed1c2e258ebbc7c30a44a73a35f8539f",
    },
    {
        "name": "rustc",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/rustc@sha256:fadde9ffd55e86f480c65a4e97157c1f690a4056150da7c5a9fc620922efce46",
    },
]


def _extract_tar_to_dir(tar_path: pathlib.Path, dest: pathlib.Path) -> None:
    with tarfile.open(tar_path, "r:gz") as tf:
        for m in tf.getmembers():
            rel = m.name.lstrip("./").lstrip("/")
            if not rel:
                continue
            target = dest / rel
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                target.symlink_to(m.linkname)
            elif m.islnk():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                src = dest / m.linkname.lstrip("./").lstrip("/")
                shutil.copy2(src, target)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                f = tf.extractfile(m)
                target.write_bytes(f.read() if f is not None else b"")
                target.chmod(m.mode & 0o777)


def _build_minimal_rootfs(musl_tar: pathlib.Path, out_tgz: pathlib.Path) -> None:
    busybox_path = ROOT / "crates/kernel/tests/fixtures/dyncall/busybox-v2.wasm"
    busybox_bytes = busybox_path.read_bytes()
    with tarfile.open(out_tgz, "w:gz") as out:
        for d in ["bin", "etc", "lib", "tmp", "usr", "work"]:
            ti = tarfile.TarInfo(d)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            out.addfile(ti)
        with tarfile.open(musl_tar, "r:gz") as tf:
            for m in tf.getmembers():
                rel = m.name.lstrip("./").lstrip("/")
                if not rel or rel.startswith("usr/"):
                    continue
                f = tf.extractfile(m) if m.isfile() else None
                out.addfile(m, f)
        bb = tarfile.TarInfo("bin/busybox")
        bb.size = len(busybox_bytes)
        bb.mode = 0o755
        out.addfile(bb, io.BytesIO(busybox_bytes))
        for applet in ["sh", "echo", "true"]:
            sym = tarfile.TarInfo(f"bin/{applet}")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/bin/busybox"
            sym.mode = 0o777
            out.addfile(sym)


def _run_step(
    label: str,
    wasmos_bin: pathlib.Path,
    store_dir: pathlib.Path,
    wasmos_cache_dir: pathlib.Path,
    rootfs_tgz: pathlib.Path,
    host_usr: pathlib.Path,
    work_dir: pathlib.Path,
    argv: list[str],
    *,
    memory: str,
    cpus: int,
    timeout: float,
) -> dict:
    cmd = [
        str(wasmos_bin),
        "--store-dir",
        str(store_dir),
        "run",
        "--network",
        "none",
        "-m",
        memory,
        "--cpus",
        str(cpus),
        "--cache-dir",
        str(wasmos_cache_dir),
        "-v",
        f"{host_usr}:/usr:ro",
        "-v",
        f"{work_dir}:/work",
        "-w",
        "/work",
        "-e",
        "PATH=/usr/bin:/bin",
        "-e",
        "HOME=/tmp",
        "-e",
        "TMPDIR=/tmp",
        str(rootfs_tgz),
        *argv,
    ]
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    dur = time.monotonic() - t0
    ok = proc.returncode == 0
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag:5s}] {label:44s} {dur:6.2f}s (exit={proc.returncode})", flush=True)
    if proc.stdout.strip():
        for line in proc.stdout.strip().splitlines():
            print(f"    {line}")
    if not ok and proc.stderr.strip():
        for line in proc.stderr.strip().splitlines()[:25]:
            print(f"  stderr: {line}", file=sys.stderr)
    return {
        "id": label,
        "outcome": tag,
        "duration_s": round(dur, 4),
        "exit_code": proc.returncode,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wasmos", type=pathlib.Path, default=None)
    parser.add_argument(
        "--cache-dir",
        type=pathlib.Path,
        default=ROOT / "target/conformance-cache",
        help="OCI overlay download cache directory.",
    )
    parser.add_argument(
        "--wasmos-cache-dir",
        type=pathlib.Path,
        default=ROOT / "target/threads-wasmos-cache",
        help="Persistent Wasmtime compiled-module cache directory.",
    )
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--json-report", type=pathlib.Path, default=None)
    args = parser.parse_args()

    wasmos_bin = runner.resolve_wasmos_binary(args.wasmos)
    overlay_cache = args.cache_dir.resolve()
    wasmos_cache = args.wasmos_cache_dir.resolve()
    wasmos_cache.mkdir(parents=True, exist_ok=True)

    resolved: dict[str, tuple[pathlib.Path, str]] = {}
    for spec in TOOLCHAIN_OVERLAYS:
        path, digest = oci_overlay.resolve_overlay(spec, {}, overlay_cache)
        resolved[spec["name"]] = (path, digest)

    results: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="wasmos-threads-compiled-") as tmp:
        tmp_p = pathlib.Path(tmp)
        sysroot = tmp_p / "sysroot"
        work = tmp_p / "work"
        store_dir = tmp_p / "store"
        work.mkdir()
        store_dir.mkdir()

        for spec in TOOLCHAIN_OVERLAYS:
            _extract_tar_to_dir(resolved[spec["name"]][0], sysroot)

        rootfs_tgz = tmp_p / "rootfs.tar.gz"
        _build_minimal_rootfs(resolved["musl"][0], rootfs_tgz)

        shutil.copy2(HERE / "atomics_stress.c", work / "atomics_stress.c")
        shutil.copy2(HERE / "rust_threads.rs", work / "rust_threads.rs")

        print(f"Compiled thread conformance (cpus={args.cpus})")
        print(f"CLI binary: {wasmos_bin}")
        for spec in TOOLCHAIN_OVERLAYS:
            print(f"Overlay:    {spec['name']}={resolved[spec['name']][1]}")
        print()

        r1 = _run_step(
            "build/atomics_stress",
            wasmos_bin,
            store_dir,
            wasmos_cache,
            rootfs_tgz,
            sysroot / "usr",
            work,
            [
                "/usr/bin/clang",
                "-static",
                "-O2",
                "-pthread",
                "-Wall",
                "-Wextra",
                "-Werror",
                "/work/atomics_stress.c",
                "-o",
                "/work/atomics_stress",
            ],
            memory="2g",
            cpus=args.cpus,
            timeout=240,
        )
        results.append(r1)
        if r1["outcome"] == "PASS":
            results.append(
                _run_step(
                    "atomics-stress/c11_multi_thread",
                    wasmos_bin,
                    store_dir,
                    wasmos_cache,
                    rootfs_tgz,
                    sysroot / "usr",
                    work,
                    ["/work/atomics_stress"],
                    memory="512m",
                    cpus=args.cpus,
                    timeout=120,
                )
            )

        r3 = _run_step(
            "build/rust_threads",
            wasmos_bin,
            store_dir,
            wasmos_cache,
            rootfs_tgz,
            sysroot / "usr",
            work,
            [
                "/usr/bin/rustc",
                "--test",
                "-C",
                "debuginfo=0",
                "/work/rust_threads.rs",
                "-o",
                "/work/rust_threads",
            ],
            memory="4g",
            cpus=args.cpus,
            timeout=300,
        )
        results.append(r3)
        if r3["outcome"] == "PASS":
            results.append(
                _run_step(
                    "rust-threads/std_thread_and_sync",
                    wasmos_bin,
                    store_dir,
                    wasmos_cache,
                    rootfs_tgz,
                    sysroot / "usr",
                    work,
                    ["/work/rust_threads", "--test-threads=4"],
                    memory="1g",
                    cpus=args.cpus,
                    timeout=180,
                )
            )

    failed = [r for r in results if r["outcome"] != "PASS"]
    print(f"\nSummary: {len(results) - len(failed)} passed, {len(failed)} failed")
    if args.json_report is not None:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(
            json.dumps(
                {
                    "suite": "wasmos-conformance-threads-compiled",
                    "wasmos_binary": str(wasmos_bin),
                    "cpus": args.cpus,
                    "results": results,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
