#!/usr/bin/env python3
"""Sync `toolchain/musl-arch/` into `toolchain/sources/musl/` idempotently."""

from __future__ import annotations

import pathlib
import shutil

ROOT = pathlib.Path(__file__).resolve().parents[2]
MUSL = ROOT / "toolchain/sources/musl"
ARCH_SRC = ROOT / "toolchain/musl-arch/wasm64"
OVERRIDES_SRC = ROOT / "toolchain/musl-arch/overrides"
AARCH64_BITS = MUSL / "arch/aarch64/bits"


def copy_tree(src: pathlib.Path, dst: pathlib.Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for item in sorted(src.rglob("*")):
        if item.is_dir():
            continue
        target = dst / item.relative_to(src)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, target)


def patch_once(path: pathlib.Path, marker: str, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if marker in text:
        return
    if old not in text:
        raise RuntimeError(f"Expected snippet not found in {path}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main() -> None:
    # 1. Seed identical LP64 `bits/*` files from `arch/aarch64/bits` unless overridden in `wasm64/bits`.
    dst_arch = MUSL / "arch/wasm64"
    dst_bits = dst_arch / "bits"
    dst_bits.mkdir(parents=True, exist_ok=True)
    for bit_file in sorted(AARCH64_BITS.glob("*")):
        if bit_file.is_file():
            shutil.copy2(bit_file, dst_bits / bit_file.name)

    # 2. Copy our wasm64 arch headers (`arch/wasm64/*` and `arch/wasm64/bits/*`) and `src/*/wasm64/*` overrides.
    copy_tree(ARCH_SRC, dst_arch)
    copy_tree(OVERRIDES_SRC, MUSL)

    # 3. Teach `musl/configure` to recognize `wasm64*`.
    patch_once(
        MUSL / "configure",
        "wasm64*) ARCH=wasm64 ;;",
        "s390x*) ARCH=s390x ;;",
        "s390x*) ARCH=s390x ;;\nwasm64*) ARCH=wasm64 ;;",
    )

    # 4. Ensure `sigsetjmp`, `_setjmp`, and `_longjmp` lower cleanly with LLVM Wasm 3.0 SjLj.
    patch_once(
        MUSL / "include/setjmp.h",
        "__sigsetjmp_save",
        "#define setjmp setjmp",
        "#define setjmp setjmp\n"
        "#ifdef __wasm__\n"
        "#define _setjmp setjmp\n"
        "#define _longjmp longjmp\n"
        "#if defined(_POSIX_SOURCE) || defined(_POSIX_C_SOURCE) \\\n"
        " || defined(_XOPEN_SOURCE) || defined(_GNU_SOURCE) || defined(_BSD_SOURCE)\n"
        "int __sigsetjmp_save(sigjmp_buf, int);\n"
        "#define sigsetjmp(buf, save) (__sigsetjmp_save((buf), (save)), setjmp(buf))\n"
        "#endif\n"
        "#endif",
    )

    # 5. Keep cancellation-point syscalls (`read`, `write`, `openat`, `close`, `wait4`, ...)
    #    on typed `wali.SYS_*` imports instead of funneling through untyped `__syscall_cp`.
    patch_once(
        MUSL / "src/internal/syscall.h",
        "__wasm_cp_check",
        "#define __syscall_cp0(n) (__syscall_cp)(n,0,0,0,0,0,0)\n"
        "#define __syscall_cp1(n,a) (__syscall_cp)(n,__scc(a),0,0,0,0,0)\n"
        "#define __syscall_cp2(n,a,b) (__syscall_cp)(n,__scc(a),__scc(b),0,0,0,0)\n"
        "#define __syscall_cp3(n,a,b,c) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),0,0,0)\n"
        "#define __syscall_cp4(n,a,b,c,d) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),__scc(d),0,0)\n"
        "#define __syscall_cp5(n,a,b,c,d,e) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),__scc(d),__scc(e),0)\n"
        "#define __syscall_cp6(n,a,b,c,d,e,f) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),__scc(d),__scc(e),__scc(f))",
        "#ifdef __wasm__\n"
        "hidden void __wasm_cp_check(void);\n"
        "hidden long __wasm_cp_finish(long);\n"
        "#define __syscall_cp0(n) (__wasm_cp_check(), __wasm_cp_finish(__syscall0(n)))\n"
        "#define __syscall_cp1(n,a) (__wasm_cp_check(), __wasm_cp_finish(__syscall1(n,a)))\n"
        "#define __syscall_cp2(n,a,b) (__wasm_cp_check(), __wasm_cp_finish(__syscall2(n,a,b)))\n"
        "#define __syscall_cp3(n,a,b,c) (__wasm_cp_check(), __wasm_cp_finish(__syscall3(n,a,b,c)))\n"
        "#define __syscall_cp4(n,a,b,c,d) (__wasm_cp_check(), __wasm_cp_finish(__syscall4(n,a,b,c,d)))\n"
        "#define __syscall_cp5(n,a,b,c,d,e) (__wasm_cp_check(), __wasm_cp_finish(__syscall5(n,a,b,c,d,e)))\n"
        "#define __syscall_cp6(n,a,b,c,d,e,f) (__wasm_cp_check(), __wasm_cp_finish(__syscall6(n,a,b,c,d,e,f)))\n"
        "#else\n"
        "#define __syscall_cp0(n) (__syscall_cp)(n,0,0,0,0,0,0)\n"
        "#define __syscall_cp1(n,a) (__syscall_cp)(n,__scc(a),0,0,0,0,0)\n"
        "#define __syscall_cp2(n,a,b) (__syscall_cp)(n,__scc(a),__scc(b),0,0,0,0)\n"
        "#define __syscall_cp3(n,a,b,c) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),0,0,0)\n"
        "#define __syscall_cp4(n,a,b,c,d) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),__scc(d),0,0)\n"
        "#define __syscall_cp5(n,a,b,c,d,e) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),__scc(d),__scc(e),0)\n"
        "#define __syscall_cp6(n,a,b,c,d,e,f) (__syscall_cp)(n,__scc(a),__scc(b),__scc(c),__scc(d),__scc(e),__scc(f))\n"
        "#endif",
    )


if __name__ == "__main__":
    main()
