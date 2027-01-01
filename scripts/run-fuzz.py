#!/usr/bin/env python3
"""Build and run the coverage-guided `libFuzzer` targets of `fuzz/`.

Compiles `fuzz/Cargo.toml` on nightly Rust with LLVM SanitizerCoverage and runs each target
for `--seconds`:

- `a64_decode`, `a64_execute`: the `wasmos-aarch64` decoder and executor (`docs/arch.md`
  section 8.15), with AddressSanitizer.
- `wasm_diff`: the Wasm engine against upstream Wasmtime (`docs/wasm-engine.md` section
  9.2), without AddressSanitizer. Both engines run machine code they generated, and ours
  runs it on stacks of its own, which the sanitizer knows nothing of.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FUZZ_MANIFEST = ROOT / "fuzz" / "Cargo.toml"
ASAN_TARGETS = ("a64_decode", "a64_execute")
PLAIN_TARGETS = ("wasm_diff",)
TARGETS = ASAN_TARGETS + PLAIN_TARGETS

SANCOV_FLAGS = [
    "--cfg fuzzing",
    "-Cpasses=sancov-module",
    "-Cllvm-args=-sanitizer-coverage-level=4",
    "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
    "-Cllvm-args=-sanitizer-coverage-pc-table",
    "-Cllvm-args=-sanitizer-coverage-trace-compares",
    "-Cdebug-assertions",
]
SANCOV_RUSTFLAGS = " ".join(SANCOV_FLAGS + ["-Zsanitizer=address"])
PLAIN_RUSTFLAGS = " ".join(SANCOV_FLAGS)


def detect_host_triple(toolchain: str) -> str:
    out = subprocess.check_output(["rustc", f"+{toolchain}", "-vV"], text=True)
    for line in out.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError(f"failed to parse host triple from `rustc +{toolchain} -vV`")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--seconds",
        type=int,
        default=20,
        help="Fuzzing duration in seconds per target (default: 20)",
    )
    parser.add_argument(
        "--toolchain",
        default="nightly",
        help="Rustup nightly toolchain name (default: nightly)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Pass --offline to cargo",
    )
    parser.add_argument(
        "--targets",
        nargs="+",
        choices=TARGETS,
        default=list(TARGETS),
        help="Subset of fuzz targets to run (default: all)",
    )
    args = parser.parse_args()

    triple = detect_host_triple(args.toolchain)
    env = os.environ.copy()
    # LeakSanitizer on Linux can clash with libFuzzer's signal/allocator setup under ptrace-less
    # containers; keep ASan memory/bounds checks strict (`halt_on_error=1`) with `detect_leaks=0`.
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:halt_on_error=1:abort_on_error=1")

    # One build per set of flags, each in a target directory of its own so that neither
    # rebuilds what the other built.
    builds = (
        (ASAN_TARGETS, SANCOV_RUSTFLAGS, ROOT / "fuzz" / "target"),
        (PLAIN_TARGETS, PLAIN_RUSTFLAGS, ROOT / "fuzz" / "target" / "plain"),
    )
    with tempfile.TemporaryDirectory(prefix="wasmos-fuzz-") as tmp:
        tmp_root = pathlib.Path(tmp)
        for targets, rustflags, target_dir in builds:
            targets = [target for target in targets if target in args.targets]
            if not targets:
                continue
            env["RUSTFLAGS"] = rustflags
            build_cmd = [
                "cargo",
                f"+{args.toolchain}",
                "build",
                "--release",
                "--locked",
                "--manifest-path",
                str(FUZZ_MANIFEST),
                "--target",
                triple,
                "--target-dir",
                str(target_dir),
            ]
            for target in targets:
                build_cmd += ["--bin", target]
            if args.offline:
                build_cmd.append("--offline")

            print(f"Building {', '.join(targets)} for {triple} ...", flush=True)
            subprocess.run(build_cmd, cwd=ROOT, env=env, check=True)

            bin_dir = target_dir / triple / "release"
            for target in targets:
                corpus_dir = tmp_root / f"corpus-{target}"
                artifacts_dir = tmp_root / f"artifacts-{target}"
                corpus_dir.mkdir(parents=True, exist_ok=True)
                artifacts_dir.mkdir(parents=True, exist_ok=True)
                exe = bin_dir / target
                print(f"\n=== Fuzzing `{target}` for {args.seconds}s ===", flush=True)
                subprocess.run(
                    [
                        str(exe),
                        str(corpus_dir),
                        f"-artifact_prefix={artifacts_dir}/",
                        f"-max_total_time={args.seconds}",
                        "-print_final_stats=1",
                    ],
                    cwd=ROOT,
                    env=env,
                    check=True,
                )

    return 0


if __name__ == "__main__":
    sys.exit(main())
