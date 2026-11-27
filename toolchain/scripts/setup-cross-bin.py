#!/usr/bin/env python3
"""Create `toolchain/bin/wasm64-submilli-linux-musl-*` cross-compilation wrappers."""

from __future__ import annotations

import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
LLVM_BIN = ROOT / "toolchain/build/llvm/bin"
SYSROOT = ROOT / "toolchain/sysroot"
CROSS_BIN = ROOT / "toolchain/bin"
TRIPLE = "wasm64-submilli-linux-musl"


def write_exec(path: pathlib.Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def symlink_force(target: pathlib.Path, link: pathlib.Path) -> None:
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink(target, link)


def main() -> None:
    CROSS_BIN.mkdir(parents=True, exist_ok=True)

    # Ensure `wasm-ld` exists in `LLVM_BIN` (symlink to `lld`).
    wasm_ld = LLVM_BIN / "wasm-ld"
    if not wasm_ld.exists():
        symlink_force(LLVM_BIN / "lld", wasm_ld)

    cc_script = f"""#!/bin/sh
exec "{LLVM_BIN / 'clang'}" --target={TRIPLE} --sysroot="{SYSROOT}" "$@"
"""
    cxx_script = f"""#!/bin/sh
exec "{LLVM_BIN / 'clang++'}" --target={TRIPLE} --sysroot="{SYSROOT}" "$@"
"""
    cpp_script = f"""#!/bin/sh
exec "{LLVM_BIN / 'clang'}" --target={TRIPLE} --sysroot="{SYSROOT}" -E "$@"
"""

    for name in ("clang", "gcc", "cc"):
        write_exec(CROSS_BIN / f"{TRIPLE}-{name}", cc_script)
    for name in ("clang++", "g++", "c++"):
        write_exec(CROSS_BIN / f"{TRIPLE}-{name}", cxx_script)
    write_exec(CROSS_BIN / f"{TRIPLE}-cpp", cpp_script)

    tool_map = {
        "ar": "llvm-ar",
        "ranlib": "llvm-ranlib",
        "nm": "llvm-nm",
        "strip": "llvm-strip",
        "objcopy": "llvm-objcopy",
        "objdump": "llvm-objdump",
        "ld": "wasm-ld",
    }
    for short, llvm_tool in tool_map.items():
        symlink_force(LLVM_BIN / llvm_tool, CROSS_BIN / f"{TRIPLE}-{short}")

    print(f"Created cross-toolchain wrappers in {CROSS_BIN}")


if __name__ == "__main__":
    main()
