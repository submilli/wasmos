#!/usr/bin/env python3
"""Build `compiler-rt` builtins for `wasm64-submilli-linux-musl` in parallel."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
LLVM_BIN = ROOT / "toolchain/build/llvm/bin"
CLANG = LLVM_BIN / "clang"
LLVM_AR = LLVM_BIN / "llvm-ar"
LLVM_RANLIB = LLVM_BIN / "llvm-ranlib"
SYSROOT = ROOT / "toolchain/sysroot"
BUILTINS_DIR = ROOT / "toolchain/sources/llvm-project/compiler-rt/lib/builtins"
BUILD_DIR = ROOT / "toolchain/build/compiler-rt"

SOURCES = [
    # GENERIC_SOURCES (excluding apple_versioning.c, os_version_check.c, trampoline_setup.c, enable_execute_stack.c, emutls.c)
    "absvdi2.c", "absvsi2.c", "absvti2.c",
    "adddf3.c", "addsf3.c", "addvdi3.c", "addvsi3.c", "addvti3.c",
    "ashldi3.c", "ashlti3.c", "ashrdi3.c", "ashrti3.c",
    "bswapdi2.c", "bswapsi2.c",
    "clzdi2.c", "clzsi2.c", "clzti2.c",
    "cmpdi2.c", "cmpti2.c", "comparedf2.c", "comparesf2.c",
    "ctzdi2.c", "ctzsi2.c", "ctzti2.c",
    "divdc3.c", "divdf3.c", "divdi3.c", "divmoddi4.c", "divmodsi4.c", "divmodti4.c",
    "divsc3.c", "divsf3.c", "divsi3.c", "divti3.c",
    "extendsfdf2.c", "extendhfsf2.c", "extendhfdf2.c",
    "ffsdi2.c", "ffssi2.c", "ffsti2.c",
    "fixdfdi.c", "fixdfsi.c", "fixdfti.c", "fixsfdi.c", "fixsfsi.c", "fixsfti.c",
    "fixunsdfdi.c", "fixunsdfsi.c", "fixunsdfti.c", "fixunssfdi.c", "fixunssfsi.c", "fixunssfti.c",
    "floatdidf.c", "floatdisf.c", "floatsidf.c", "floatsisf.c", "floattidf.c", "floattisf.c",
    "floatundidf.c", "floatundisf.c", "floatunsidf.c", "floatunsisf.c", "floatuntidf.c", "floatuntisf.c",
    "fp_mode.c", "int_util.c",
    "lshrdi3.c", "lshrti3.c",
    "moddi3.c", "modsi3.c", "modti3.c",
    "muldc3.c", "muldf3.c", "muldi3.c", "mulodi4.c", "mulosi4.c", "muloti4.c",
    "mulsc3.c", "mulsf3.c", "multi3.c", "mulvdi3.c", "mulvsi3.c", "mulvti3.c",
    "negdf2.c", "negdi2.c", "negsf2.c", "negti2.c", "negvdi2.c", "negvsi2.c", "negvti2.c",
    "paritydi2.c", "paritysi2.c", "parityti2.c",
    "popcountdi2.c", "popcountsi2.c", "popcountti2.c",
    "powidf2.c", "powisf2.c",
    "subdf3.c", "subsf3.c", "subvdi3.c", "subvsi3.c", "subvti3.c",
    "truncdfhf2.c", "truncdfsf2.c", "truncsfhf2.c",
    "ucmpdi2.c", "ucmpti2.c",
    "udivdi3.c", "udivmoddi4.c", "udivmodsi4.c", "udivmodti4.c", "udivsi3.c", "udivti3.c",
    "umoddi3.c", "umodsi3.c", "umodti3.c",
    # GENERIC_TF_SOURCES (128-bit IEEE quad `long double` runtime support)
    "addtf3.c", "comparetf2.c", "divtc3.c", "divtf3.c",
    "extenddftf2.c", "extendhftf2.c", "extendsftf2.c",
    "fixtfdi.c", "fixtfsi.c", "fixtfti.c",
    "fixunstfdi.c", "fixunstfsi.c", "fixunstfti.c",
    "floatditf.c", "floatsitf.c", "floattitf.c",
    "floatunditf.c", "floatunsitf.c", "floatuntitf.c",
    "multc3.c", "multf3.c", "powitf2.c", "subtf3.c",
    "trunctfdf2.c", "trunctfhf2.c", "trunctfsf2.c",
]


def compile_one(src_name: str) -> pathlib.Path:
    src = BUILTINS_DIR / src_name
    obj = BUILD_DIR / f"{src.stem}.o"
    cmd = [
        str(CLANG),
        "--target=wasm64-submilli-linux-musl",
        f"--sysroot={SYSROOT}",
        "-O2",
        "-std=c11",
        "-fno-builtin",
        "-fvisibility=hidden",
        "-fomit-frame-pointer",
        "-mno-exception-handling",
        "-DVISIBILITY_HIDDEN",
        f"-I{BUILTINS_DIR}",
        "-c",
        str(src),
        "-o",
        str(obj),
    ]
    subprocess.run(cmd, check=True)
    return obj


def main() -> None:
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    with ThreadPoolExecutor(max_workers=14) as pool:
        objs = list(pool.map(compile_one, SOURCES))

    resource_dir = subprocess.check_output(
        [str(CLANG), "--target=wasm64-submilli-linux-musl", "-print-resource-dir"],
        text=True,
    ).strip()

    out_paths = [
        pathlib.Path(resource_dir) / "lib/linux/libclang_rt.builtins-wasm64.a",
        pathlib.Path(resource_dir) / "lib/wasm64-unknown-linux-musl/libclang_rt.builtins.a",
        SYSROOT / "lib/libclang_rt.builtins.a",
        SYSROOT / "lib/libclang_rt.builtins-wasm64.a",
    ]

    archive = BUILD_DIR / "libclang_rt.builtins-wasm64.a"
    subprocess.run([str(LLVM_AR), "rcs", str(archive), *(str(o) for o in objs)], check=True)
    subprocess.run([str(LLVM_RANLIB), str(archive)], check=True)

    for dst in out_paths:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(archive, dst)

    print(f"Built compiler-rt ({len(objs)} objects) -> {out_paths[0]}")


if __name__ == "__main__":
    main()
