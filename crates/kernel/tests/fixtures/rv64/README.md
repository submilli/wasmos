# `linux/riscv64` fixtures

Statically linked RISC-V executables, built against stock musl. The kernel runs them as they
are: it translates each one ahead of time into an ABI v2 module (`docs/abi.md` section 16,
`docs/arch.md` section 8.12). `crates/vm/tests/rv64_elf.rs` and
`crates/rv64-aot/tests/translate.rs` use them.

| Binary | Source | What it covers |
| --- | --- | --- |
| `torture.elf` | `torture.c` | integer and floating-point arithmetic, jump tables, calls through pointers, `setjmp`/`longjmp`, the heap, atomics, thread-local storage |
| `exceptions.elf` | `exceptions.cpp` | C++ exceptions: the unwinder returns to addresses the caller did not expect |
| `process.elf` | `process.c` | `fork`, `clone` through `syscall()`, `posix_spawn`/`system`/`popen`, `execv`, a stack overflow; static-PIE |
| `crash.elf` | `crash.c` | a wild store, for the crash report |

`torture.expected` and `exceptions.expected` are the output of a native build of the same
source (`cc -O2 torture.c -lm`, run as `RV64_MODE=fixture ./a.out one two`; `c++ -std=c++17 -O2
exceptions.cpp`). `process.expected` was checked by hand against the source; it ends with the exit status.

## Rebuilding

`./build.sh` needs only Zig 0.16.0. All four binaries are stripped, and a rebuild with the same
Zig reproduces them bit for bit. After a rebuild, update `sha256` and `size` for each binary in
`../manifest.json` and run `python3 scripts/check-fixtures.py`.
`scripts/rebuild-fixtures.py` rebuilds the WebAssembly fixtures only and leaves these alone.
