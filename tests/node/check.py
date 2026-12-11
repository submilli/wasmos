#!/usr/bin/env python3
"""Node.js under the kernel (`docs/arch-plan.md` M4-17).

Pulls the image with `wasmos pull`, then runs `node --version` and `demo.mjs`, which reads a
file from the host, starts a child process and makes an HTTP request over loopback with
`fetch()` (whose HTTP parser is WebAssembly). Each step compares the output with what Linux
prints. Last, `limits.mjs` runs in an OS of 3 vCPUs and 2 GiB named `node-box`, and must see
those, as Node in a container sees its cgroup's (`docs/arch-plan.md` M7-09).

    python3 tests/node/check.py --wasmos target/release/wasmos --image ghcr.io/wasmos-pkgs/wasmos-node:v2-26.14.0

`--image` may also name an image already in the store, with `--no-pull`. Compiled code is
cached in `--cache-dir`: a cold run compiles `node`, about two minutes of CPU.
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
NODE_VERSION = "v26.14.0"

INPUT = "read from the host\n"
DEMO_OUTPUT = (
    'file: "read from the host\\n"\n'
    'child process: "child ok"\n'
    'http: 200 "hello GET /ping"\n'
)

# What Node reads from the OS's cgroup and `/proc` (libuv: `uv_available_parallelism`,
# `uv_get_constrained_memory`, `uv_get_total_memory`), under `LIMITS`.
LIMITS = ["--cpus", "3", "-m", "2g", "--hostname", "node-box"]
LIMITS_OUTPUT = (
    "availableParallelism 3\n"
    "cpus 3\n"
    "constrainedMemory 2147483648\n"
    "totalmem 2147483648\n"
    "hostname node-box\n"
    "heap within the limit true\n"
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wasmos", type=pathlib.Path, required=True)
    parser.add_argument("--image", required=True, help="an image with Node.js at /usr/bin/node")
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

    work = pathlib.Path(tempfile.mkdtemp(prefix="wasmos-node-"))
    try:
        shutil.copy(HERE / "demo.mjs", work / "demo.mjs")
        shutil.copy(HERE / "limits.mjs", work / "limits.mjs")
        (work / "input.txt").write_text(INPUT, encoding="utf-8")
        common = ["-v", f"{work}:/work", "-w", "/work"]
        if args.cache_dir:
            common += ["--cache-dir", str(args.cache_dir.resolve())]
        common.append(args.image)
        run = wasmos + ["run", "--rm", "--network", "none", "-m", args.memory] + common
        limited = wasmos + ["run", "--rm", "--network", "none"] + LIMITS + common

        failed = 0
        failed += step("node --version", run + ["/usr/bin/node", "--version"], f"{NODE_VERSION}\n")
        failed += step("file, child process and HTTP", run + ["/usr/bin/node", "demo.mjs"], DEMO_OUTPUT)
        failed += step("the configured limits", limited + ["/usr/bin/node", "limits.mjs"], LIMITS_OUTPUT)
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
