#!/usr/bin/env python3
"""OpenJDK (HotSpot Server JIT on AArch64->Cranelift tier) under the kernel (SUB-2575, SUB-2717).

Pulls the image with `wasmos pull` (unless `--no-pull`), runs `java -version`, compiles `Demo.java`
with `/usr/bin/javac` inside WasmOS (for a JDK image, or with `--compiler-image` when testing a JRE
image), and runs `/usr/bin/java Demo`, exercising host file I/O, C1/C2 implicit null-check SIGSEGV
recovery, worker threads, a child JVM process, and HTTP over loopback.

    python3 tests/java/check.py --wasmos target/release/wasmos --image ghcr.io/wasmos-pkgs/wasmos-java:v2-lts-jdk
    python3 tests/java/check.py --wasmos target/release/wasmos --image ghcr.io/wasmos-pkgs/wasmos-java:v2-lts-jre \\
        --compiler-image ghcr.io/wasmos-pkgs/wasmos-java:v2-lts-jdk
"""

from __future__ import annotations

import argparse
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent

INPUT = "read from the host\n"
DEMO_OUTPUT = (
    'file: "read from the host\\n"\n'
    "implicit npe: caught 10\n"
    "threads: [25000, 50000, 75000, 100000]\n"
    'child process: "child ok"\n'
    'http: 200 "hello GET /ping"\n'
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wasmos", type=pathlib.Path, required=True)
    parser.add_argument("--image", required=True, help="an image with OpenJDK at /usr/bin/java")
    parser.add_argument(
        "--compiler-image",
        help="optional JDK image used to compile Demo.java when --image is a JRE-only image",
    )
    parser.add_argument("--expect-version", default="", help="optional version prefix (e.g. '25.' or '27.')")
    parser.add_argument("--no-pull", action="store_true", help="the image is already in the store")
    parser.add_argument("--store-dir", type=pathlib.Path)
    parser.add_argument("--cache-dir", type=pathlib.Path)
    parser.add_argument("--memory", default="4g")
    args = parser.parse_args()

    wasmos = [str(args.wasmos.resolve())]
    if args.store_dir:
        wasmos += ["--store-dir", str(args.store_dir.resolve())]
    if not args.no_pull:
        step("wasmos pull", wasmos + ["pull", args.image], None)
        if args.compiler_image and args.compiler_image != args.image:
            step("wasmos pull compiler", wasmos + ["pull", args.compiler_image], None)

    work = pathlib.Path(tempfile.mkdtemp(prefix="wasmos-java-"))
    try:
        shutil.copy(HERE / "Demo.java", work / "Demo.java")
        (work / "input.txt").write_text(INPUT, encoding="utf-8")

        def run_prefix(img: str) -> list[str]:
            cmd = wasmos + [
                "run", "--rm", "--network", "none", "-m", args.memory,
                "-v", f"{work}:/work", "-w", "/work",
            ]
            if args.cache_dir:
                cmd += ["--cache-dir", str(args.cache_dir.resolve())]
            cmd.append(img)
            return cmd

        failed = 0
        failed += step_version(
            "java -version",
            run_prefix(args.image) + ["/usr/bin/java", "-version"],
            args.expect_version,
        )
        javac_img = args.compiler_image or args.image
        failed += step("javac Demo.java", run_prefix(javac_img) + ["/usr/bin/javac", "Demo.java"], "")
        failed += step(
            "file, implicit NPE, threads, child process and HTTP",
            run_prefix(args.image) + ["/usr/bin/java", "Demo"],
            DEMO_OUTPUT,
        )
        return 1 if failed else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def step_version(name: str, argv: list[str], expect_prefix: str) -> int:
    print(f"=== {name}", flush=True)
    start = time.monotonic()
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    took = time.monotonic() - start
    combined = proc.stderr + proc.stdout
    ok = (
        proc.returncode == 0
        and "OpenJDK 64-Bit Server VM" in combined
        and (not expect_prefix or f'openjdk version "{expect_prefix}' in combined)
    )
    print(f"{'PASS' if ok else 'FAIL'} {name} ({took:.1f}s, status {proc.returncode})", flush=True)
    if not ok:
        print(f"--- output\n{combined}", flush=True)
    return 0 if ok else 1


def step(name: str, argv: list[str], expected: str | None) -> int:
    print(f"=== {name}", flush=True)
    start = time.monotonic()
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    took = time.monotonic() - start
    ok = proc.returncode == 0 and (expected is None or proc.stdout == expected)
    print(f"{'PASS' if ok else 'FAIL'} {name} ({took:.1f}s, status {proc.returncode})", flush=True)
    if not ok:
        print(f"--- stdout\n{proc.stdout}--- expected\n{expected}--- stderr\n{proc.stderr}", flush=True)
        if expected is None:
            raise SystemExit(1)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
