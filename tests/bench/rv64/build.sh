#!/bin/sh
# Rebuilds the two binaries of the M4-21 benchmark from bench.c: a static `linux/riscv64`
# executable with Zig 0.16.0 (as the fixtures in crates/kernel/tests/fixtures/rv64 are) and a
# wasm64 module with the WasmOS toolchain (release 0.2.12, llvm-21.1.8-abi2-r0 and
# musl-1.2.5-abi2-r0). Point WASM_CC at its `wasm64-submilli-linux-musl-cc`.
#
# No fused multiply-add in either, so that the floating-point results, and `check=`, agree.
set -eu
cd "$(dirname "$0")"
: "${WASM_CC:=$HOME/git/wasmos-packages/build/toolchain/bin/wasm64-submilli-linux-musl-cc}"
COMMON="-O2 -ffp-contract=off -s -w -static"
zig cc -target riscv64-linux-musl $COMMON -fno-sanitize=undefined -o bench.elf bench.c
"$WASM_CC" $COMMON -o bench.wasm bench.c
