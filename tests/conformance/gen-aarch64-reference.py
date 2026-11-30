#!/usr/bin/env python3
"""Generate or verify canonical conformance expectations on aarch64 Linux with musl.

WasmOS ABI v2 mirrors `aarch64-linux-musl` struct layouts, errno values, and
POSIX/Linux semantics (`docs/abi.md` §2). This script compiles and runs:
  1. Portable focused C fixtures under `crates/kernel/tests/fixtures/`
     (producing `*.expected` files, or checking them with `--check`).
  2. Upstream musl `libc-test` (`functional` and `regression`) ->
     `tests/conformance/aarch64-reference/libc-test.json`.
  3. Upstream BusyBox 1.37.0 `testsuite/` with the exact WasmOS `.config` ->
     `tests/conformance/aarch64-reference/busybox-tests.json`.

Usage:
  # From macOS / x86_64 Linux with Docker (runs inside linux/arm64 alpine:3.21):
  python3 tests/conformance/gen-aarch64-reference.py

  # Directly inside an aarch64-linux-musl container (e.g. Alpine 3.21 arm64):
  python3 tests/conformance/gen-aarch64-reference.py --native
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "crates/kernel/tests/fixtures"
REF_DIR = ROOT / "tests/conformance/aarch64-reference"

LIBC_TEST_REPO = "https://repo.or.cz/libc-test.git"
LIBC_TEST_REV = "63e36e934e8f2bedf645303a90b64098e2af6c8f"

# Focused C programs whose expected output must match aarch64-linux-musl byte-for-byte.
# Excludes WasmOS-specific fixtures (`dyncall/*`, `signals/fork_in_handler.c`, raw `SYS_spawn` in `spawn/spawn.c`).
PORTABLE_FOCUSED_C = [
    "fork_exec/fork_basic",
    "fork_exec/exec_basic",
    "atomics/atomics_basic",
    "atomics/atomics_mt",
    "threads/threads_lifecycle",
    "threads/threads_sync",
    "signals/raise",
    "signals/siginfo",
    "signals/mask",
    "signals/resethand",
    "signals/nested",
    "signals/altstack",
    "signals/longjmp",
    "signals/sigsuspend",
    "signals/ucmask",
    "signals/restart_thread",
    "signals/process_signals",
    "spawn/spawn_posix",
]


def run_focused_native(check_only: bool) -> int:
    cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
    if not cc:
        raise SystemExit("No C compiler found inside aarch64-linux-musl environment")

    # Ensure /usr/bin/greet exists just like in the WasmOS conformance rootfs.
    greet = pathlib.Path("/usr/bin/greet")
    created_greet = False
    if not greet.exists():
        greet.write_text("#!/bin/sh\necho greet:$1\n", encoding="utf-8")
        greet.chmod(0o755)
        created_greet = True

    mismatches = 0
    try:
        with tempfile.TemporaryDirectory(prefix="aarch64-focused-") as tmp:
            tmp_dir = pathlib.Path(tmp)
            for rel in PORTABLE_FOCUSED_C:
                src = FIXTURES / f"{rel}.c"
                exp_path = FIXTURES / f"{rel}.expected"
                out_bin = tmp_dir / rel.replace("/", "_")
                cflags = ["-O2", "-pthread", "-std=gnu11"]
                if rel.startswith("signals/"):
                    cflags.append(f"-I{FIXTURES / 'signals'}")
                subprocess.run([cc, *cflags, str(src), "-o", str(out_bin), "-latomic"], check=True)
                proc = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=30, check=False)
                rc = (128 - proc.returncode) if proc.returncode < 0 else proc.returncode
                actual = f"{proc.stdout}status {rc}\n"
                if check_only:
                    expected = exp_path.read_text(encoding="utf-8")
                    if actual != expected:
                        print(f"[MISMATCH] {rel}")
                        print(f"  expected: {expected!r}")
                        print(f"  aarch64:  {actual!r}")
                        mismatches += 1
                    else:
                        print(f"[MATCH]    {rel}")
                else:
                    exp_path.write_text(actual, encoding="utf-8")
                    print(f"[WROTE]    {rel}.expected (status={proc.returncode})")
    finally:
        if created_greet:
            greet.unlink(missing_ok=True)
    return mismatches


def run_libc_test_native(jobs: int) -> None:
    cc = shutil.which("gcc") or shutil.which("clang") or "cc"
    with tempfile.TemporaryDirectory(prefix="aarch64-libc-test-") as tmp:
        src_dir = pathlib.Path(tmp) / "libc-test"
        subprocess.run(["git", "init", str(src_dir)], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["git", "-C", str(src_dir), "remote", "add", "origin", LIBC_TEST_REPO], check=True)
        subprocess.run(["git", "-C", str(src_dir), "fetch", "--depth", "1", "origin", LIBC_TEST_REV], check=True)
        subprocess.run(["git", "-C", str(src_dir), "checkout", "--detach", LIBC_TEST_REV], check=True)

        shutil.copy2(src_dir / "config.mak.def", src_dir / "config.mak")
        # Build functional and regression tests natively on aarch64-linux-musl.
        subprocess.run(
            ["make", f"-j{jobs}", f"CC={cc}", "src/functional/REPORT", "src/regression/REPORT"],
            cwd=src_dir,
            check=False,
        )

        passed: list[str] = []
        failed: dict[str, str] = {}
        for cat in ("functional", "regression"):
            for err_file in sorted((src_dir / "src" / cat).glob("*-static.err")):
                name = err_file.name[: -len("-static.err")]
                tid = f"{cat}/{name}"
                text = err_file.read_text(encoding="utf-8", errors="replace").strip()
                if text:
                    failed[tid] = text.splitlines()[0][:200]
                else:
                    passed.append(tid)
            for dyn_name in ("dlopen", "tls_align_dlopen", "tls_init_dlopen", "tls_get_new-dtv"):
                err_file = src_dir / "src" / cat / f"{dyn_name}.err"
                if err_file.is_file():
                    tid = f"{cat}/{dyn_name}"
                    text = err_file.read_text(encoding="utf-8", errors="replace").strip()
                    if text:
                        failed[tid] = text.splitlines()[0][:200]
                    else:
                        passed.append(tid)

        REF_DIR.mkdir(parents=True, exist_ok=True)
        out = {
            "schema_version": 1,
            "platform": f"{platform.machine()}-linux-musl",
            "upstream": LIBC_TEST_REPO,
            "rev": LIBC_TEST_REV,
            "passed_count": len(passed),
            "failed_count": len(failed),
            "aarch64_passed": sorted(passed),
            "aarch64_failures": sorted(failed.keys()),
            "aarch64_failure_details": dict(sorted(failed.items())),
        }
        out_path = REF_DIR / "libc-test.json"
        out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {out_path}: {len(passed)} passed, {len(failed)} failed on aarch64-linux-musl")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true", help="Run directly on the current aarch64-linux-musl host.")
    parser.add_argument("--check", action="store_true", help="Verify committed .expected files match aarch64-linux-musl.")
    parser.add_argument("--skip-libc-test", action="store_true", help="Skip building/running upstream libc-test.")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--image", default="alpine:3.21", help="aarch64 musl Docker image (default: alpine:3.21).")
    args = parser.parse_args()

    if not args.native:
        inner_args = ["--native", f"--jobs={args.jobs}"]
        if args.check:
            inner_args.append("--check")
        if args.skip_libc_test:
            inner_args.append("--skip-libc-test")
        inner_cmd = (
            "apk add --no-cache build-base clang git python3 linux-headers libatomic >/dev/null && "
            f"python3 /work/tests/conformance/gen-aarch64-reference.py {' '.join(inner_args)}"
        )
        cmd = [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/arm64",
            "-v",
            f"{ROOT}:/work",
            args.image,
            "sh",
            "-c",
            inner_cmd,
        ]
        res = subprocess.run(cmd, check=False)
        return res.returncode

    if platform.machine() not in ("aarch64", "arm64"):
        print(f"WARNING: expected aarch64 host, running on {platform.machine()}", file=sys.stderr)

    mismatches = run_focused_native(check_only=args.check)
    if not args.skip_libc_test:
        run_libc_test_native(args.jobs)
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
