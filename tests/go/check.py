#!/usr/bin/env python3
"""The Go toolchain package under the kernel (`docs/arch-plan.md` M4-25).

Pulls the package with `wasmos pull`, then runs `go version`, `gofmt` on a badly formatted
file, and `go build` of `demo/` (goroutines and a child process), and finally runs the
program it built, in an OS of 3 vCPUs named `go-box`, whose CPU count and host name the Go
runtime must see. Each step compares the output with what Linux prints.

    python3 tests/go/check.py --wasmos target/release/wasmos --image ghcr.io/wasmos-pkgs/go@sha256:...

`--image` may also name an image already in the store (`wasmos import` of a locally built
package), with `--no-pull`. Compiled code is cached in `--cache-dir`: a cold run translates
and compiles every Go tool, which takes a few minutes and up to about 3 GiB.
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
GO_VERSION = "go1.27.4"

UGLY = "package main\nfunc  main( ) {\nprintln( \"x\" )}\n"
PRETTY = 'package main\n\nfunc main() {\n\tprintln("x")\n}\n'
DEMO_OUTPUT = (
    "goroutines [50000 99999 150000 200000]\n"
    'child process: "child ok\\n" <nil>\n'
    "cpus 3 GOMAXPROCS 3 hostname go-box <nil>\n"
)
# The OS the built program runs in (`docs/arch-plan.md` M7-09).
LIMITS = ["--cpus", "3", "--hostname", "go-box"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wasmos", type=pathlib.Path, required=True)
    parser.add_argument("--image", required=True, help="the Go package's image reference")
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

    work = pathlib.Path(tempfile.mkdtemp(prefix="wasmos-go-"))
    try:
        shutil.copytree(HERE / "demo", work / "demo")
        (work / "ugly.go").write_text(UGLY, encoding="utf-8")
        (work / "tmp").mkdir()
        common = ["-m", args.memory, "-v", f"{work}:/work", "-w", "/work"]
        if args.cache_dir:
            common += ["--cache-dir", str(args.cache_dir.resolve())]
        for env in ("HOME=/work", "TMPDIR=/work/tmp", "GOCACHE=/work/gocache", "GOPATH=/work/gopath",
                    "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod", "PATH=/usr/local/go/bin:/usr/bin:/bin"):
            common += ["-e", env]
        common.append(args.image)
        run = wasmos + ["run", "--rm", "--network", "none"] + common
        limited = wasmos + ["run", "--rm", "--network", "none"] + LIMITS + common

        failed = 0
        failed += step("go version", run + ["/usr/bin/go", "version"], f"go version {GO_VERSION} linux/riscv64\n")
        failed += step("gofmt", run + ["/usr/bin/gofmt", "ugly.go"], PRETTY)
        failed += step("go build", run + ["/usr/bin/go", "-C", "demo", "build", "-o", "demo", "."], "")
        failed += step("the built program", limited + ["/work/demo/demo"], DEMO_OUTPUT)
        return 1 if failed else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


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
