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
import json
import os
import pathlib
import platform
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
        failed += step("go version", run + ["/usr/bin/go", "version"], f"go version {GO_VERSION} linux/arm64\n")
        failed += step("gofmt", run + ["/usr/bin/gofmt", "ugly.go"], PRETTY)
        native_log = work / "a64-native.log"
        failed += step(
            "go build",
            run + ["/usr/bin/go", "-C", "demo", "build", "-o", "demo", "."],
            "",
            env={"WASMOS_A64_NATIVE_LOG": str(native_log)},
        )
        failed += step("the built program", limited + ["/work/demo/demo"], DEMO_OUTPUT)
        failed += check_own_code(wasmos, args.image, args.cache_dir, run, work / "demo/demo", native_log)
        return 1 if failed else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def check_own_code(
    wasmos: list[str],
    image: str,
    cache_dir: pathlib.Path | None,
    run: list[str],
    built_demo: pathlib.Path,
    native_log: pathlib.Path,
) -> int:
    """Verifies that `go`, `compile`, `link` and the built `demo` binary build arm64 own code
    and pass the verifier (`SUB-2739`), and checks the runtime `WASMOS_A64_NATIVE_LOG`."""
    print("=== check own code (go, compile, link, demo)", flush=True)
    proc = subprocess.run(run + ["/usr/bin/go", "env", "GOTOOLDIR"], capture_output=True, text=True, check=False)
    tooldir = proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "/usr/local/go/pkg/tool/linux_arm64"
    env = dict(os.environ)
    if cache_dir:
        env["WASMOS_CACHE_DIR"] = str(cache_dir.resolve())

    failed = 0
    on_arm64 = platform.machine() in ("aarch64", "arm64")
    targets: list[tuple[str, list[str]]] = [
        ("/usr/bin/go", wasmos + ["inspect", image, "--exe", "/usr/bin/go"]),
        (f"{tooldir}/compile", wasmos + ["inspect", image, "--exe", f"{tooldir}/compile"]),
        (f"{tooldir}/link", wasmos + ["inspect", image, "--exe", f"{tooldir}/link"]),
    ]
    if built_demo.is_file():
        targets.append((str(built_demo), wasmos + ["inspect", str(built_demo)]))

    for label, cmd in targets:
        res = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
        if res.returncode != 0:
            print(f"FAIL inspect {label} (status {res.returncode}):\n{res.stderr}", flush=True)
            failed += 1
            continue
        doc = json.loads(res.stdout)
        native = doc.get("aarch64_native")
        if not isinstance(native, dict):
            print(f"FAIL inspect {label}: missing aarch64_native in output", flush=True)
            failed += 1
            continue
        built = native.get("built") is True
        blocks_built = int(native.get("blocks_built", 0))
        blocks_left = int(native.get("blocks_left", 0))
        total = blocks_built + blocks_left
        mode = native.get("mode")
        ok = built and blocks_built > 0 and blocks_left * 100 < total and (not on_arm64 or mode == "own")
        status = "PASS" if ok else "FAIL"
        print(
            f"{status} own-code {label}: mode={mode} built={built} reason={native.get('reason')} "
            f"blocks={blocks_built}/{total} left={blocks_left} "
            f"functions={native.get('functions')} compiled={native.get('own_compiled_functions')} "
            f"skips={native.get('skip_reasons')}",
            flush=True,
        )
        if not ok:
            failed += 1

    log_lines = native_log.read_text(encoding="utf-8").splitlines() if native_log.is_file() else []
    for tool in ("/go:", "/compile:", "/link:"):
        matching = [line for line in log_lines if tool in line]
        if not matching:
            print(f"FAIL runtime log missing entry matching `{tool}` in {native_log}", flush=True)
            failed += 1
        elif on_arm64 and not all(": own " in line for line in matching):
            print(f"FAIL runtime log on arm64 did not use own code for `{tool}`: {matching}", flush=True)
            failed += 1
    return 1 if failed else 0


def step(name: str, argv: list[str], expected: str | None, env: dict[str, str] | None = None) -> int:
    print(f"=== {name}", flush=True)
    start = time.monotonic()
    run_env = {**os.environ, **env} if env else None
    proc = subprocess.run(argv, capture_output=True, text=True, env=run_env, check=False)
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
