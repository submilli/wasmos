#!/usr/bin/env python3
"""End-to-end self-hosted Rust toolchain verification under WasmOS (SUB-2570).

Pulls `ghcr.io/wasmos-pkgs/wasmos-rust:v2` (unless `--no-pull`), then verifies:

  1. Toolchain & developer tooling (`rustc`, `cargo`, `cargo clippy`, `rustfmt`).
  2. Custom proc-macro `.so` compilation and `dlopen` loading inside self-hosted `rustc`
     and `clippy-driver` (`proc_macro_demo`):
     - `#[proc_macro]`, `#[proc_macro_attribute]`, `#[proc_macro_derive]`, plus
       `thread_local!` inside the proc-macro `.so` (M5-01 post-`dlopen` dynamic TLS).
     - `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo run`.
  3. Real-world crates.io stack (`ecosystem_app`) built and tested natively inside WasmOS
     with zero manual crate patches (via preconfigured `/.cargo/config.toml`):
     - `serde` + `serde_derive` + `serde_json`
     - `thiserror`
     - `clap` + `clap_derive`
     - `tokio` (`macros`, `rt-multi-thread`, `net`, `time`, `sync`) + `mio` + `socket2`
     - `axum` live loopback HTTP server + JSON extractor
     - `getrandom`, `rustix`, and `cc` compiling C code with self-hosted `clang`
     - `cargo fmt --check`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo run`.
  4. Optional `--with-fd`: clones upstream `sharkdp/fd`, runs `cargo build` and `cargo test`
     natively inside WasmOS, and runs the built `fd` CLI binary.

Usage:
    python3 tests/rust/check.py --wasmos target/release/wasmos \\
        --cache-dir target/rust-wasmos-cache
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
CONF_DIR = ROOT / "tests/conformance"
sys.path.insert(0, str(CONF_DIR))
import runner  # noqa: E402

DEFAULT_IMAGE = "ghcr.io/wasmos-pkgs/wasmos-rust:v2"


def _run_step(
    label: str,
    cmd: list[str],
    *,
    timeout: float,
    expect_substr: str | None = None,
) -> dict:
    print(f"=== {label}", flush=True)
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    dur = time.monotonic() - t0
    ok = proc.returncode == 0 and (expect_substr is None or expect_substr in proc.stdout)
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag:4s}] {label:50s} {dur:6.2f}s (exit={proc.returncode})", flush=True)
    if proc.stdout.strip():
        lines = proc.stdout.strip().splitlines()
        shown = lines[-20:] if ok and len(lines) > 20 else lines[-40:]
        for line in shown:
            print(f"    {line}", flush=True)
    if not ok and proc.stderr.strip():
        for line in proc.stderr.strip().splitlines()[-40:]:
            print(f"  stderr: {line}", file=sys.stderr, flush=True)
    if not ok and expect_substr is not None and expect_substr not in proc.stdout:
        print(f"  expected substring not found: {expect_substr!r}", file=sys.stderr, flush=True)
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
    workdir_guest: str,
    argv: list[str],
    *,
    network: str = "none",
    memory: str = "4g",
    cpus: int = 4,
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
        "-v",
        f"{work_dir}:/work",
        "-w",
        workdir_guest,
        "-e",
        "HOME=/work/home",
        "-e",
        "CARGO_HOME=/work/cargo-home",
        "-e",
        "TMPDIR=/tmp",
        "-e",
        "PATH=/usr/bin:/bin",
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
        "--cache-dir",
        type=pathlib.Path,
        default=ROOT / "target/rust-wasmos-cache",
        help="Persistent Wasmtime compiled-module cache directory.",
    )
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--memory", default="4g")
    parser.add_argument(
        "--with-fd",
        action="store_true",
        help="Also clone, build, and test upstream sharkdp/fd natively inside WasmOS.",
    )
    parser.add_argument("--json-report", type=pathlib.Path, default=None)
    args = parser.parse_args()

    wasmos_bin = runner.resolve_wasmos_binary(args.wasmos)
    store_dir = args.store_dir.resolve() if args.store_dir else None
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

    with tempfile.TemporaryDirectory(prefix="wasmos-rust-eco-") as tmp:
        work = pathlib.Path(tmp)
        (work / "home").mkdir(parents=True)
        (work / "cargo-home").mkdir(parents=True)
        (work / "tmp").mkdir(parents=True)
        shutil.copytree(HERE / "proc_macro_demo", work / "proc_macro_demo")
        shutil.copytree(HERE / "ecosystem_app", work / "ecosystem_app")

        def run_in(
            label: str,
            workdir_guest: str,
            argv: list[str],
            *,
            network: str = "none",
            timeout: float = 420,
            expect_substr: str | None = None,
            envs: list[str] | None = None,
        ) -> dict:
            res = _run_step(
                label,
                _wasmos_run_cmd(
                    wasmos_bin,
                    store_dir,
                    wasmos_cache,
                    args.image,
                    work,
                    workdir_guest,
                    argv,
                    network=network,
                    memory=args.memory,
                    cpus=args.cpus,
                    envs=envs,
                ),
                timeout=timeout,
                expect_substr=expect_substr,
            )
            results.append(res)
            return res

        # Phase 0: Toolchain version smoke checks.
        run_in("rustc --version", "/work", ["/usr/bin/rustc", "--version"], expect_substr="rustc 1.99")
        run_in("cargo --version", "/work", ["/usr/bin/cargo", "--version"], expect_substr="cargo 1.99")
        run_in("cargo clippy --version", "/work", ["/usr/bin/cargo", "clippy", "--version"], expect_substr="clippy")
        run_in("rustfmt --version", "/work", ["/usr/bin/rustfmt", "--version"], expect_substr="rustfmt")

        # Phase 1: Offline custom proc-macro workspace (dlopen .so + dynamic TLS + clippy + fmt).
        run_in(
            "proc_macro_demo: cargo fmt --check",
            "/work/proc_macro_demo",
            ["/usr/bin/cargo", "fmt", "--all", "--", "--check"],
        )
        r_pm_test = run_in(
            "proc_macro_demo: cargo test",
            "/work/proc_macro_demo",
            ["/usr/bin/cargo", "test", "--offline", "--lib", "--bins", "--tests"],
            expect_substr="3 passed; 0 failed",
        )
        if r_pm_test["outcome"] == "PASS":
            run_in(
                "proc_macro_demo: cargo run",
                "/work/proc_macro_demo",
                ["/usr/bin/cargo", "run", "--offline", "-p", "app"],
                expect_substr="proc-macro ok: answer=42 doubled=42 describe=Widget:seq=",
            )
            run_in(
                "proc_macro_demo: cargo clippy -D warnings",
                "/work/proc_macro_demo",
                ["/usr/bin/cargo", "clippy", "--offline", "--all-targets", "--", "-D", "warnings"],
            )

        # Phase 2: Real-world crates.io stack (serde, clap, thiserror, tokio, axum, cc, rustix, getrandom, socket2).
        run_in(
            "ecosystem_app: cargo fmt --check",
            "/work/ecosystem_app",
            ["/usr/bin/cargo", "fmt", "--", "--check"],
        )
        r_eco_test = run_in(
            "ecosystem_app: cargo test (crates.io + proc-macros)",
            "/work/ecosystem_app",
            ["/usr/bin/cargo", "test", "--bins", "--tests", "-j", str(args.cpus)],
            network="host",
            timeout=900,
            expect_substr="6 passed; 0 failed",
        )
        if r_eco_test["outcome"] == "PASS":
            run_in(
                "ecosystem_app: cargo run (axum + clap + cc)",
                "/work/ecosystem_app",
                ["/usr/bin/cargo", "run", "--offline", "--", "--count", "4", "--label", "wasmos"],
                expect_substr="ecosystem ok: label=wasmos value=42",
            )
            run_in(
                "ecosystem_app: cargo clippy -D warnings",
                "/work/ecosystem_app",
                [
                    "/usr/bin/cargo",
                    "clippy",
                    "--offline",
                    "--no-deps",
                    "--all-targets",
                    "-j",
                    str(args.cpus),
                    "--",
                    "-D",
                    "warnings",
                ],
                timeout=900,
            )

        # Phase 3 (optional): Clone, build, and test upstream `sharkdp/fd` natively inside WasmOS.
        if args.with_fd:
            r_clone = run_in(
                "fd: git clone v10.5.2",
                "/work",
                [
                    "/usr/bin/git",
                    "clone",
                    "--depth",
                    "1",
                    "--branch",
                    "v10.5.2",
                    "https://github.com/sharkdp/fd.git",
                    "/work/fd",
                ],
                network="host",
                timeout=180,
            )
            if r_clone["outcome"] == "PASS":
                r_fd_build = run_in(
                    "fd: cargo build (native inside WasmOS)",
                    "/work/fd",
                    [
                        "/usr/bin/cargo",
                        "build",
                        "--no-default-features",
                        "--features",
                        "completions",
                        "-j",
                        str(args.cpus),
                    ],
                    network="host",
                    timeout=900,
                )
                if r_fd_build["outcome"] == "PASS":
                    # WasmOS VFS enforces UTF-8 pathnames, so skip fd's invalid-UTF-8 filename tests.
                    run_in(
                        "fd: cargo test (native inside WasmOS)",
                        "/work/fd",
                        [
                            "/usr/bin/cargo",
                            "test",
                            "--no-default-features",
                            "--features",
                            "completions",
                            "--bins",
                            "--tests",
                            "-j",
                            str(args.cpus),
                            "--",
                            "--skip",
                            "invalid_utf8",
                            "--skip",
                            "non_utf8",
                        ],
                        network="host",
                        timeout=600,
                    )
                    run_in(
                        "fd: run built binary",
                        "/work/fd",
                        ["/work/fd/target/debug/fd", "--version"],
                        expect_substr="fd 10.5.2",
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
                    "suite": "wasmos-rust-ecosystem",
                    "wasmos_binary": str(wasmos_bin),
                    "image": args.image,
                    "cpus": args.cpus,
                    "with_fd": args.with_fd,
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
