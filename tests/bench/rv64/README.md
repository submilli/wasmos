# RISC-V executables: benchmark program

The program behind `docs/arch-plan.md` M4-21, run by `tests/bench/rv64_exe.py` and by the
`bench-rv64` workflow (`.github/workflows/bench-rv64.yml`, started by hand).

| File | What it is |
| --- | --- |
| `bench.c` | three modes: `compute` (`sha256`, `nbody`, `matmul`: loops with no calls), `calls` (`fib`: direct recursive calls; `indirect`: calls through a table of pointers; `sort`: a heap sort calling its comparison through a pointer, in the program because Zig's libc and musl sort differently) and `threads` (2,000 threads created and joined one at a time). Each case times itself and prints `case=... ns=... check=...` |
| `bench.elf` | static `linux/riscv64` executable, Zig 0.16.0, translated ahead of time by the kernel |
| `bench.wasm` | wasm64 module, WasmOS toolchain release 0.2.12 (`llvm-21.1.8-abi2-r0`, `musl-1.2.5-abi2-r0`) |

Both are built with `-O2 -ffp-contract=off -s` by `./build.sh` (set `WASM_CC` to the
toolchain's `wasm64-submilli-linux-musl-cc`). No fused multiply-add, so `check=` is the same in
every build, native included. The binaries are committed so that the workflow needs neither
compiler; they are not test fixtures and are not in `crates/kernel/tests/fixtures/manifest.json`.

The script builds the same source natively with the host's `cc` for reference.
