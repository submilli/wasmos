# AArch64 executables: benchmark programs

The programs behind the measurement of SUB-2734, run by `tests/bench/aarch64_exe.py` and by
the `bench-aarch64` workflow (`.github/workflows/bench-aarch64.yml`, started by hand).

| File | What it is |
| --- | --- |
| `bench.c` | three modes, each case timing itself and printing `case=... ns=... check=...`: `compute` (`sha256`, `nbody`, `matmul`: loops with no calls), `calls` (`fib`: direct recursive calls; `indirect`: calls through a table of pointers; `sort`: a heap sort calling its comparison through a pointer) and `threads` (2,000 threads created and joined one at a time). It was the RISC-V benchmark's (M4-21) until RV64 was removed (SUB-2718) |
| `bench.elf` | `bench.c` as a static `linux/aarch64` executable, Zig 0.16.0, `-O2`. The compiler vectorises its loops, so `sha256`, `nbody` and `matmul` run Advanced SIMD instructions |
| `bench-novec.elf`, `bench-novec.wasm` | the same program with `-fno-vectorize -fno-slp-vectorize`, for AArch64 and for wasm64: with the native build of it, three ways to run the same scalar code |
| `bench.wasm` | `bench.c` for wasm64 as the compiler builds it, vectorised |
| `extra.c`, `extra.elf` | what `bench.c` lacks. `simd`: vector instructions written as such, on registers (`simd-int`), over bytes (`simd-bytes`) and over floats (`simd-float`). `dispatch`: a bytecode interpreter as threaded code, a `br` per operation to an address the translator cannot know (`dispatch-goto`), and as a `switch`, a `br` through a jump table it reads (`dispatch-switch`) |
| `jit.c`, `jit.elf` | code generated at run time, by a dynamically linked program. `publish`: 200 different loops of each of four lengths, each run until the host has translated it, and again in a child process, for which the host has the compiled regions already. `steady`: one loop for 400 million instructions. `branches`: a call with `bl`, with `blr`, with `blr` to code far away, and a jump with `br`, 20 million of each |
| `gobench/` | a Go program: calls (direct, through an interface, through a closure in `sort.Slice`), the runtime (allocation and collection, a map, two goroutines and a channel) and the library (`encoding/json`, searching bytes). Not committed as a binary: the script builds it for `linux/arm64` with `--go` |

The C programs are built by `./build.sh`, with `-O2 -ffp-contract=off -s`, and are committed so
that the workflow needs no C compiler; they are not test fixtures and are not in
`crates/kernel/tests/fixtures/manifest.json`. `jit.elf` runs with the dynamic linker of the
fixtures (`crates/kernel/tests/fixtures/aarch64/alpine/ld-musl-aarch64.elf`), under the kernel
and natively.

Native code is the same ELF file on Linux arm64. Elsewhere the script builds the sources for
the host, and the generated-code program has no native column.

On an arm64 host the kernel runs a statically linked AArch64 program as machine code made of
the program's own instructions (`docs/arch.md` §8.17). The script reports that as "own code",
beside the native run and the compiled code, which it gets with `WASMOS_A64_NATIVE=0`. The
table "Getting machine code" is of what the host does by default: own code there.
