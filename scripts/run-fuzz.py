#!/usr/bin/env python3
"""Build and run the coverage-guided `libFuzzer` targets of `wasmos-rv64` (`arch-plan.md`
M4-13) and `wasmos-aarch64` (`docs/arch.md` section 8.15).

Compiles `fuzz/Cargo.toml` on nightly Rust with LLVM SanitizerCoverage + AddressSanitizer
and runs each target (`decode`, `execute`, `run_vs_cached`, `a64_decode`, `a64_execute`) for
`--seconds` per target.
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
TARGETS = ("decode", "execute", "run_vs_cached", "a64_decode", "a64_execute")

SANCOV_RUSTFLAGS = " ".join(
    [
        "--cfg fuzzing",
        "-Cpasses=sancov-module",
        "-Cllvm-args=-sanitizer-coverage-level=4",
        "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
        "-Cllvm-args=-sanitizer-coverage-pc-table",
        "-Cllvm-args=-sanitizer-coverage-trace-compares",
        "-Cdebug-assertions",
        "-Zsanitizer=address",
    ]
)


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
    env["RUSTFLAGS"] = SANCOV_RUSTFLAGS
    # LeakSanitizer on Linux can clash with libFuzzer's signal/allocator setup under ptrace-less
    # containers; keep ASan memory/bounds checks strict (`halt_on_error=1`) with `detect_leaks=0`.
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:halt_on_error=1:abort_on_error=1")

    build_cmd = [
        "cargo",
        f"+{args.toolchain}",
        "build",
        "--release",
        "--locked",
        "--manifest-path",
        str(FUZZ_MANIFEST),
        "--bins",
        "--target",
        triple,
    ]
    if args.offline:
        build_cmd.append("--offline")

    print(f"Building fuzz targets for {triple} ...", flush=True)
    subprocess.run(build_cmd, cwd=ROOT, env=env, check=True)

    bin_dir = ROOT / "fuzz" / "target" / triple / "release"
    with tempfile.TemporaryDirectory(prefix="wasmos-rv64-fuzz-") as tmp:
        tmp_root = pathlib.Path(tmp)
        for target in args.targets:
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
