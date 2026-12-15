#!/bin/sh
# Rebuilds the binaries of the AArch64 benchmark (`tests/bench/aarch64_exe.py`): static
# `linux/aarch64` executables with Zig 0.16.0 (as the fixtures in
# crates/kernel/tests/fixtures/aarch64 are), a dynamically linked one for generated code, and
# `bench.c` for wasm64, as the compiler builds it and without vectorisation, with the WasmOS
# toolchain (release 0.2.12, llvm-21.1.8-abi2-r0 and musl-1.2.5-abi2-r0). Point WASM_CC at its
# `wasm64-submilli-linux-musl-cc`.
#
# No fused multiply-add, so that the floating-point results, and `check=`, agree with the
# other builds of `bench.c`. The Go program is built by the script that runs the benchmark.
set -eu
cd "$(dirname "$0")"
: "${WASM_CC:=$HOME/git/wasmos-packages/build/toolchain/bin/wasm64-submilli-linux-musl-cc}"
COMMON="-O2 -ffp-contract=off -s -w"
NOVEC="-fno-vectorize -fno-slp-vectorize"
ZIG="zig cc -target aarch64-linux-musl $COMMON -fno-sanitize=undefined"
$ZIG -static -o bench.elf bench.c
$ZIG -static $NOVEC -o bench-novec.elf bench.c
$ZIG -static -o extra.elf extra.c
# Position-independent and dynamically linked: a translated process runs generated code only
# when it has a dynamic linker (`docs/arch.md` section 8.16).
$ZIG -fPIE -pie -dynamic -o jit.elf jit.c
"$WASM_CC" $COMMON -static -o bench.wasm bench.c
"$WASM_CC" $COMMON -static $NOVEC -o bench-novec.wasm bench.c
