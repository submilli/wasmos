#!/usr/bin/env python3
"""Build the committed RV64GC user-mode `riscv-tests` binaries (`arch-plan.md` M4-05).

Requires Zig 0.16.0 (whose bundled clang and lld are the whole toolchain) and a checkout of
https://github.com/riscv-software-src/riscv-tests at `UPSTREAM_COMMIT`.

All six suites (rv64ui, rv64um, rv64ua, rv64uf, rv64ud, rv64uc) are assembled with
`-mcpu=baseline_rv64-c` (`rv64g`, matching upstream `isa/Makefile` so 32-bit instructions are
not silently compressed; `rv64uc/rvc.S` enables `.option rvc` explicitly). The four `fflags`
comparisons in `test_macros.h` are stripped because WasmOS uses WebAssembly's floating-point
model with canonical NaNs and no accrued exception flags (`docs/arch.md` §8.4, M4-03).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile

UPSTREAM_REPO = "https://github.com/riscv-software-src/riscv-tests"
UPSTREAM_COMMIT = "fbf2e99730936310d54ed356467d2178d05d3328"
SUITES = ("rv64ui", "rv64um", "rv64ua", "rv64uf", "rv64ud", "rv64uc")
EXPECTED_FFLAGS_CHECKS = 4

HERE = pathlib.Path(__file__).resolve().parent
ENV_DIR = HERE / "env"
MANIFEST_PATH = HERE / "manifest.json"


def check_tools(src: pathlib.Path, allow_dirty_commit: bool) -> str:
    zig_ver = subprocess.check_output(["zig", "version"], text=True).strip()
    head = subprocess.check_output(
        ["git", "-C", str(src), "rev-parse", "HEAD"], text=True
    ).strip()
    if not allow_dirty_commit and head != UPSTREAM_COMMIT:
        raise SystemExit(
            f"{src} is at {head}, expected {UPSTREAM_COMMIT} "
            "(pass --allow-other-commit to override)"
        )
    return zig_ver


def patch_test_macros(src: pathlib.Path, tmp_inc: pathlib.Path) -> None:
    macros_src = src / "isa/macros/scalar/test_macros.h"
    text = macros_src.read_text(encoding="utf-8")
    needle = "  bne a1, a2, fail; \\\n"
    count = text.count(needle)
    if count != EXPECTED_FFLAGS_CHECKS:
        raise SystemExit(
            f"expected {EXPECTED_FFLAGS_CHECKS} fflags checks in {macros_src}, found {count}"
        )
    (tmp_inc / "test_macros.h").write_text(text.replace(needle, ""), encoding="utf-8")


def build_one(
    suite: str,
    src_file: pathlib.Path,
    out_file: pathlib.Path,
    tmp_inc: pathlib.Path,
    macros_dir: pathlib.Path,
) -> tuple[str, int, str]:
    cmd = [
        "zig",
        "cc",
        "-target",
        "riscv64-freestanding",
        "-mcpu=baseline_rv64-c",
        "-static",
        "-nostdlib",
        "-nostartfiles",
        f"-Wl,-T,{ENV_DIR / 'link.ld'}",
        "-Wl,--build-id=none",
        "-s",
        f"-I{ENV_DIR}",
        f"-I{tmp_inc}",
        f"-I{macros_dir}",
        "-o",
        str(out_file),
        str(src_file),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"failed to build {suite}/{src_file.name}:\n{proc.stderr}")
    data = out_file.read_bytes()
    rel = f"{suite}/{out_file.name}"
    return rel, len(data), hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "riscv_tests_dir",
        type=pathlib.Path,
        help="Path to an upstream riscv-tests checkout",
    )
    parser.add_argument(
        "--allow-other-commit",
        action="store_true",
        help="Allow building from a commit other than UPSTREAM_COMMIT",
    )
    args = parser.parse_args()

    src = args.riscv_tests_dir.resolve()
    zig_ver = check_tools(src, args.allow_other_commit)
    macros_dir = src / "isa/macros/scalar"

    with tempfile.TemporaryDirectory(prefix="wasmos-riscv-tests-") as tmp:
        tmp_inc = pathlib.Path(tmp)
        patch_test_macros(src, tmp_inc)

        jobs: list[tuple[str, pathlib.Path, pathlib.Path]] = []
        for suite in SUITES:
            suite_dir = HERE / suite
            if suite_dir.exists():
                shutil.rmtree(suite_dir)
            suite_dir.mkdir(parents=True)
            for s_file in sorted((src / "isa" / suite).glob("*.S")):
                jobs.append((suite, s_file, suite_dir / f"{s_file.stem}.elf"))

        results: list[tuple[str, int, str]] = []
        with concurrent.futures.ThreadPoolExecutor() as pool:
            futs = [
                pool.submit(build_one, suite, s_file, out_file, tmp_inc, macros_dir)
                for suite, s_file, out_file in jobs
            ]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())

    results.sort(key=lambda item: item[0])
    manifest = {
        "upstream_repo": UPSTREAM_REPO,
        "upstream_commit": UPSTREAM_COMMIT,
        "zig_version": zig_ver,
        "flags": "-target riscv64-freestanding -mcpu=baseline_rv64-c -static -nostdlib -nostartfiles",
        "fflags_checks_stripped": EXPECTED_FFLAGS_CHECKS,
        "suites": list(SUITES),
        "tests": [
            {"path": rel, "size": size, "sha256": sha}
            for rel, size, sha in results
        ],
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    total_bytes = sum(size for _, size, _ in results)
    print(
        f"Built {len(results)} riscv-tests ELFs ({total_bytes / 1024:.1f} KiB) "
        f"with Zig {zig_ver} -> {MANIFEST_PATH.relative_to(HERE.parents[3])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
