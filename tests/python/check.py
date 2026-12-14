#!/usr/bin/env python3
"""End-to-end Python ecosystem & native extension verification under WasmOS (SUB-2571).

Pulls `ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13` (unless `--no-pull`) and digest-pinned
self-hosted ABI v2 toolchain/library overlays from `ghcr.io/wasmos-pkgs/*`, then verifies:

  1. Web, CLI, stdlib concurrency & SQLite3 stack (`test_ecosystem.py`):
     - `pip install pytest requests httpx fastapi uvicorn pydantic cryptography`
       (pure-Python from PyPI + prebuilt `linux_wasm64` Rust PyO3 `pydantic-core` and
       OpenSSL `cryptography` wheels from `wasmos-pkgs/wheels`).
     - `os.memfd_create`, `multiprocessing.shared_memory` across `fork`/`spawn`/`forkserver`,
       `ProcessPoolExecutor`, `sqlite3` WAL + FTS5 + JSON1 + concurrent multi-process writes,
       `pydantic` validation, `cryptography`, and a live `fastapi` + `uvicorn` HTTP server
       exercised by `requests` and sync/async `httpx`.
  2. Native C & C++ extensions built from source inside WasmOS (`test_native_ext.py`):
     - Builds `cffi` from PyPI sdist (`--no-binary cffi`) with self-hosted `clang` + `libffi`
       and tests ABI mode, multi-threaded AArch64 `libffi` callback closures, and API-mode
       out-of-line `ffi.compile()` -> `dlopen`.
     - Builds `native_tls_ext` (C++17 + `std::vector` + 64B & 4096B aligned `thread_local`)
       with self-hosted `clang++` + `setuptools`, `dlopen`s it after 8 worker threads are
       already live (verifying M5-01 dynamic DTV growth), and stress-tests TLS isolation
       and numeric compute under 4 vCPUs.
  3. Optional `--with-numpy` (`test_numpy.py`):
     - Builds `numpy` from PyPI sdist natively inside WasmOS with `meson-python` + `meson` +
       `ninja` + `cython` + `clang`/`clang++` (`-Dallow-noblas=true`) and verifies core
       arrays, `linalg`, `fft`, `random`, and an 8-thread concurrent stress test.

Usage:
    python3 tests/python/check.py --wasmos target/release/wasmos \\
        --cache-dir target/python-wasmos-cache
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CONF_DIR = ROOT / "tests/conformance"
sys.path.insert(0, str(CONF_DIR))
import oci_overlay  # noqa: E402
import runner  # noqa: E402

DEFAULT_IMAGE = "ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13"

DEV_OVERLAYS = [
    {
        "name": "musl",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/musl@sha256:73ca89d7c2ce026c8c16448a34e1e6bf59af27cfdcccc3345450b1ad0748e0e2",
    },
    {
        "name": "zlib",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/zlib@sha256:c90de41666767e9814ff1d489a8fc0322da475985f429eb08abaa10a145e8465",
    },
    {
        "name": "bzip2",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/bzip2@sha256:f95848047ab9232d2049d588befd6e3af3b172fa85b06839d43a61b765dad4b5",
    },
    {
        "name": "xz",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/xz@sha256:0cf5f86738b638d1ced1becb7128e6cfcf0e6efc817e87ca62ba0480b03925ec",
    },
    {
        "name": "sqlite",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/sqlite@sha256:353832b32a56074dc6ebba278b4346cd09073856b574ab33f6aaebff41635b52",
    },
    {
        "name": "openssl",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/openssl@sha256:5b5c210c2771ade300aef131a053ec14363e07493a5a5deeba9a74278dabea90",
    },
    {
        "name": "ncurses",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/ncurses@sha256:7fbc0727d8cd09c914976d743c9c6f691c072765ee2212ce642411219e63e8ba",
    },
    {
        "name": "libffi",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/libffi@sha256:a78d7dfa061ded97321e205250b31d3981d1c4992c06a24f3302998e4d55ac17",
    },
    {
        "name": "python",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/python@sha256:70b7ab005dfae1ea3e197015e4e780beb0302d1cb69440710494e66cba0bf3c7",
    },
    {
        "name": "pip",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/pip@sha256:a2338c20ba1583544666b66edf193583fccb1c3062f5bbfc2a0193ff0f6a7c86",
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
        "name": "pkgconf",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/pkgconf@sha256:ab3f3fe168487af2f983781e6efa686b5c447e8b59543601e070d420717eec5b",
    },
]

NUMPY_OVERLAYS = [
    {
        "name": "ninja",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/ninja@sha256:32836d1f217446038737b26b978a403e9d346fd9927a730b810a078f6429197e",
    },
    {
        "name": "meson",
        "abi": 2,
        "reference": "ghcr.io/wasmos-pkgs/meson@sha256:4cb4472d67a3b9d08371ea39f198acceb68651d9ae0d86950ef7fca54fcf2b63",
    },
]

BUILD_ENV = [
    "CC=clang",
    "CXX=clang++",
    "LDSHARED=clang -shared",
    "LDCXXSHARED=clang++ -shared",
    "CFLAGS=-O2 -fPIC -I/usr/include/python3.13 -I/usr/include",
    "CXXFLAGS=-O2 -fPIC -fwasm-exceptions -isystem/usr/include/c++/v1 -I/usr/include/python3.13 -I/usr/include",
    "LDFLAGS=-L/usr/lib",
]


def _extract_tar_to_dir(tar_path: pathlib.Path, dest: pathlib.Path) -> None:
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            rel = member.name.lstrip("./").lstrip("/")
            if not rel:
                continue
            target = dest / rel
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.issym():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                target.symlink_to(member.linkname)
            elif member.islnk():
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                src = dest / member.linkname.lstrip("./").lstrip("/")
                shutil.copy2(src, target)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                fh = tf.extractfile(member)
                target.write_bytes(fh.read() if fh is not None else b"")
                target.chmod(member.mode & 0o777)


def _materialize_bind_usr_libc(sysroot: pathlib.Path) -> None:
    """Copy `/lib/libc.so` onto `/usr/lib/libc.so` inside the extracted host sysroot.

    The `musl` package links `/usr/lib/libc.so -> /lib/libc.so`. When `/usr` is mounted from
    the host via `-v`, an absolute host symlink fails with `EACCES` (SUB-2674), causing
    `wasm-ld` to fall back to static `libc.a` when linking shared extensions. Materializing
    the file keeps shared extensions linked dynamically against `libc.so`.
    """
    src_libc = sysroot / "lib/libc.so"
    dst_libc = sysroot / "usr/lib/libc.so"
    if src_libc.is_file() and (dst_libc.is_symlink() or dst_libc.exists()):
        dst_libc.unlink()
        shutil.copy2(src_libc, dst_libc)


def _run_step(
    label: str,
    cmd: list[str],
    *,
    timeout: float,
) -> dict:
    print(f"=== {label}", flush=True)
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    dur = time.monotonic() - t0
    ok = proc.returncode == 0
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag:4s}] {label:46s} {dur:6.2f}s (exit={proc.returncode})", flush=True)
    if proc.stdout.strip():
        lines = proc.stdout.strip().splitlines()
        shown = lines[-20:] if ok and len(lines) > 20 else lines[-40:]
        for line in shown:
            print(f"    {line}", flush=True)
    if not ok and proc.stderr.strip():
        for line in proc.stderr.strip().splitlines()[-40:]:
            print(f"  stderr: {line}", file=sys.stderr, flush=True)
    return {
        "id": label,
        "outcome": tag,
        "duration_s": round(dur, 4),
        "exit_code": proc.returncode,
    }


def _wasmos_run_cmd(
    wasmos_bin: pathlib.Path,
    store_dir: pathlib.Path | None,
    cache_dir: pathlib.Path,
    image: str,
    work_dir: pathlib.Path,
    argv: list[str],
    *,
    host_usr: pathlib.Path | None = None,
    network: str = "none",
    memory: str = "2g",
    cpus: int = 4,
    tmpdir: str = "/work/tmp",
    envs: list[str] | None = None,
) -> list[str]:
    cmd = [str(wasmos_bin)]
    if store_dir is not None:
        cmd += ["--store-dir", str(store_dir)]
    cmd += [
        "run",
        "--rm",
        "--network",
        network,
        "-m",
        memory,
        "--cpus",
        str(cpus),
        "--cache-dir",
        str(cache_dir),
    ]
    if host_usr is not None:
        cmd += ["-v", f"{host_usr}:/usr:ro"]
    cmd += [
        "-v",
        f"{work_dir}:/work",
        "-w",
        "/work",
        "-e",
        "HOME=/work",
        "-e",
        f"TMPDIR={tmpdir}",
        "-e",
        "PIP_CACHE_DIR=/work/pip-cache",
    ]
    for env_entry in envs or []:
        cmd += ["-e", env_entry]
    cmd.append(image)
    cmd.extend(argv)
    return cmd


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wasmos", type=pathlib.Path, default=None)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--no-pull", action="store_true", help="image is already in the store")
    parser.add_argument("--store-dir", type=pathlib.Path, default=None)
    parser.add_argument(
        "--overlay-cache-dir",
        type=pathlib.Path,
        default=ROOT / "target/conformance-cache",
        help="OCI package overlay download cache directory.",
    )
    parser.add_argument(
        "--cache-dir",
        type=pathlib.Path,
        default=ROOT / "target/python-wasmos-cache",
        help="Persistent Wasmtime compiled-module cache directory.",
    )
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument(
        "--with-numpy",
        action="store_true",
        help="Also build numpy from sdist inside WasmOS and run NumPy tests (~6-8 min).",
    )
    parser.add_argument("--json-report", type=pathlib.Path, default=None)
    args = parser.parse_args()

    wasmos_bin = runner.resolve_wasmos_binary(args.wasmos)
    store_dir = args.store_dir.resolve() if args.store_dir else None
    overlay_cache = args.overlay_cache_dir.resolve()
    wasmos_cache = args.cache_dir.resolve()
    wasmos_cache.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []

    if not args.no_pull:
        pull_cmd = [str(wasmos_bin)]
        if store_dir is not None:
            pull_cmd += ["--store-dir", str(store_dir)]
        pull_cmd += ["pull", args.image]
        r_pull = _run_step("wasmos pull image", pull_cmd, timeout=300)
        results.append(r_pull)
        if r_pull["outcome"] != "PASS":
            return _finish(results, args, wasmos_bin)

    overlays = list(DEV_OVERLAYS)
    if args.with_numpy:
        overlays.extend(NUMPY_OVERLAYS)

    resolved: dict[str, tuple[pathlib.Path, str]] = {}
    for spec in overlays:
        path, digest = oci_overlay.resolve_overlay(spec, {}, overlay_cache)
        resolved[spec["name"]] = (path, digest)

    with tempfile.TemporaryDirectory(prefix="wasmos-python-eco-") as tmp:
        tmp_p = pathlib.Path(tmp)
        sysroot = tmp_p / "sysroot"
        work = tmp_p / "work"
        (work / "tmp").mkdir(parents=True)

        for spec in overlays:
            _extract_tar_to_dir(resolved[spec["name"]][0], sysroot)
        _materialize_bind_usr_libc(sysroot)

        shutil.copy2(HERE / "test_ecosystem.py", work / "test_ecosystem.py")
        shutil.copy2(HERE / "test_native_ext.py", work / "test_native_ext.py")
        shutil.copy2(HERE / "test_numpy.py", work / "test_numpy.py")
        shutil.copytree(HERE / "native_tls_ext", work / "native_tls_ext")

        host_usr = sysroot / "usr"

        # Phase 1: Install real-world web/CLI/Rust-PyO3 stack via pip (PyPI + wasmos-pkgs/wheels).
        r_pip = _run_step(
            "pip install web & pydantic/cryptography stack",
            _wasmos_run_cmd(
                wasmos_bin,
                store_dir,
                wasmos_cache,
                args.image,
                work,
                [
                    "/usr/bin/python3",
                    "-m",
                    "pip",
                    "install",
                    "--target",
                    "/work/site-packages",
                    "pytest",
                    "requests",
                    "httpx",
                    "fastapi",
                    "uvicorn",
                    "pydantic",
                    "cryptography",
                ],
                network="host",
                memory="2g",
                cpus=args.cpus,
            ),
            timeout=300,
        )
        results.append(r_pip)

        if r_pip["outcome"] == "PASS":
            results.append(
                _run_step(
                    "pytest ecosystem (shm/sqlite/web/pydantic/crypto)",
                    _wasmos_run_cmd(
                        wasmos_bin,
                        store_dir,
                        wasmos_cache,
                        args.image,
                        work,
                        ["/usr/bin/python3", "-m", "pytest", "-v", "/work/test_ecosystem.py"],
                        network="none",
                        memory="2g",
                        cpus=args.cpus,
                        tmpdir="/tmp",
                        envs=["PYTHONPATH=/work/site-packages"],
                    ),
                    timeout=300,
                )
            )

        # Phase 2: Build cffi from sdist and C++ native_tls_ext inside WasmOS with self-hosted clang.
        r_cffi = _run_step(
            "build cffi from sdist inside WasmOS",
            _wasmos_run_cmd(
                wasmos_bin,
                store_dir,
                wasmos_cache,
                args.image,
                work,
                [
                    "/usr/bin/python3",
                    "-m",
                    "pip",
                    "install",
                    "--no-build-isolation",
                    "--no-binary",
                    "cffi",
                    "--target",
                    "/work/native-site",
                    "cffi",
                    "pycparser",
                ],
                host_usr=host_usr,
                network="host",
                memory="4g",
                cpus=args.cpus,
                envs=["PATH=/usr/bin:/bin", *BUILD_ENV],
            ),
            timeout=420,
        )
        results.append(r_cffi)

        r_tls_ext = _run_step(
            "build C++ native_tls_ext inside WasmOS",
            _wasmos_run_cmd(
                wasmos_bin,
                store_dir,
                wasmos_cache,
                args.image,
                work,
                [
                    "/usr/bin/python3",
                    "-m",
                    "pip",
                    "install",
                    "--no-build-isolation",
                    "--no-deps",
                    "--target",
                    "/work/native-site",
                    "/work/native_tls_ext",
                ],
                host_usr=host_usr,
                network="none",
                memory="4g",
                cpus=args.cpus,
                envs=["PATH=/usr/bin:/bin", *BUILD_ENV],
            ),
            timeout=300,
        )
        results.append(r_tls_ext)

        if (
            r_pip["outcome"] == "PASS"
            and r_cffi["outcome"] == "PASS"
            and r_tls_ext["outcome"] == "PASS"
        ):
            results.append(
                _run_step(
                    "pytest native C/C++ extensions & dynamic TLS",
                    _wasmos_run_cmd(
                        wasmos_bin,
                        store_dir,
                        wasmos_cache,
                        args.image,
                        work,
                        ["/usr/bin/python3", "-m", "pytest", "-v", "/work/test_native_ext.py"],
                        host_usr=host_usr,
                        network="none",
                        memory="2g",
                        cpus=args.cpus,
                        envs=[
                            "PATH=/usr/bin:/bin",
                            "PYTHONPATH=/work/native-site:/work/site-packages",
                            *BUILD_ENV,
                        ],
                    ),
                    timeout=300,
                )
            )

        # Phase 3 (optional): Build NumPy from sdist natively inside WasmOS and test it.
        if args.with_numpy:
            r_np_deps = _run_step(
                "pip install numpy build deps (meson-python/cython)",
                _wasmos_run_cmd(
                    wasmos_bin,
                    store_dir,
                    wasmos_cache,
                    args.image,
                    work,
                    [
                        "/usr/bin/python3",
                        "-m",
                        "pip",
                        "install",
                        "--target",
                        "/work/np-build-deps",
                        "meson-python",
                        "pyproject-metadata",
                        "cython",
                    ],
                    host_usr=host_usr,
                    network="host",
                    memory="2g",
                    cpus=args.cpus,
                ),
                timeout=300,
            )
            results.append(r_np_deps)

            if r_np_deps["outcome"] == "PASS":
                r_np_build = _run_step(
                    "build numpy from sdist inside WasmOS",
                    _wasmos_run_cmd(
                        wasmos_bin,
                        store_dir,
                        wasmos_cache,
                        args.image,
                        work,
                        [
                            "/usr/bin/python3",
                            "-m",
                            "pip",
                            "install",
                            "--no-build-isolation",
                            "--target",
                            "/work/numpy-site",
                            "-C",
                            "setup-args=-Dallow-noblas=true",
                            "numpy",
                        ],
                        host_usr=host_usr,
                        network="host",
                        memory="4g",
                        cpus=args.cpus,
                        envs=[
                            "PATH=/work/np-build-deps/bin:/usr/bin:/bin",
                            "PYTHONPATH=/work/np-build-deps",
                            *BUILD_ENV,
                        ],
                    ),
                    timeout=900,
                )
                results.append(r_np_build)

                if r_np_build["outcome"] == "PASS" and r_pip["outcome"] == "PASS":
                    results.append(
                        _run_step(
                            "pytest numpy core/linalg/fft & 8-thread stress",
                            _wasmos_run_cmd(
                                wasmos_bin,
                                store_dir,
                                wasmos_cache,
                                args.image,
                                work,
                                ["/usr/bin/python3", "-m", "pytest", "-v", "/work/test_numpy.py"],
                                network="none",
                                memory="2g",
                                cpus=args.cpus,
                                envs=["PYTHONPATH=/work/numpy-site:/work/site-packages"],
                            ),
                            timeout=300,
                        )
                    )

    return _finish(results, args, wasmos_bin)


def _finish(results: list[dict], args: argparse.Namespace, wasmos_bin: pathlib.Path) -> int:
    failed = [r for r in results if r["outcome"] != "PASS"]
    print(f"\nSummary: {len(results) - len(failed)} passed, {len(failed)} failed", flush=True)
    if args.json_report is not None:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(
            json.dumps(
                {
                    "suite": "wasmos-python-ecosystem",
                    "wasmos_binary": str(wasmos_bin),
                    "image": args.image,
                    "cpus": args.cpus,
                    "with_numpy": args.with_numpy,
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
