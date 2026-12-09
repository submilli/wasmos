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
| `signals.elf` | `signals.c` | signal handlers: the `siginfo` and `ucontext` arguments, masks, nesting, `sigaltstack`, `siglongjmp`; a handler that interrupts a sleep, a blocked `read` (with and without `SA_RESTART`), a loop and a chain of tail calls; `fork` in a handler; a handler that rewrites `pc` and other registers in its `ucontext` |
| `threads.elf` | `threads.c` | threads: `pthread_create`/`join`, a mutex, a condition variable, thread-local storage and thread-specific keys, the atomic instructions between threads that preempt each other, an `lr`/`sc` pair with another thread's store in between, `pthread_kill`, `fork` from a thread, 6,000 threads one after another, threads made with a raw `clone` and the Go runtime's flags (no `CLONE_SETTLS`, arguments kept below the new stack pointer), a thread with a null stack, and a `fork` by a third thread before a new one has run |
| `vector.elf` | `vector.c` | the vector extension, built with `-mcpu=baseline_rv64+v`: loops the compiler vectorizes (musl's included), intrinsics for reductions, masks, permutations, strided, indexed and segment accesses, widening, narrowing and conversions, the vector CSRs, the vector context of a signal frame, vector state across a handler, a `fork` and threads |
| `crash.elf` | `crash.c` | a wild store, for the crash report |
| `openflags.elf` | `openflags.c` | the open flags riscv64 numbers differently from the ABI: an open through a symlink (with musl's `O_LARGEFILE`), `O_DIRECTORY` on a file, `O_NOFOLLOW` on a symlink, `O_DIRECT`, the same through `openat2`, and `F_GETFL`/`F_SETFL` |
| `tables.elf`, `tablesfar.elf` | `tables.c` | the function tables (`docs/arch.md` section 8.12): calls and jumps through pointers to functions of four bytes that share a table slot, and to an address in the last bytes of a function whose slot holds the next one; a `longjmp`; the return from a signal handler; with the argument `wild`, a call of an address in no table. `tablesfar.elf` is the same program linked with `tables-far.ld`, which puts part of its code 64 MiB above the rest: more than code could span before, and a second table. Both print `tables.expected` |
| `goruntime.elf` | `goruntime.c` | what the Go runtime needs (M4-25): the counter CSRs, a null load or store raised as a `SIGSEGV` a handler takes, with the registers of the faulting instruction (also in a function large enough that the translator stores registers on the normal path), a return to the instruction after a leading `nop`, an epoll registration that outlives a forked child, `fallocate` |

`torture.expected` and `exceptions.expected` are the output of a native build of the same
source (`cc -O2 torture.c -lm`, run as `RV64_MODE=fixture ./a.out one two`; `c++ -std=c++17 -O2
exceptions.cpp`). `process.expected`, `signals.expected`, `threads.expected`, `goruntime.expected`, `vector.expected`, `openflags.expected` and `tables.expected` were checked by
hand against the source; the first ends with the exit status. `signals.c` reads registers from
the riscv64 `ucontext` and `threads.c` makes threads with RISC-V assembly, so neither has a
native build on another architecture.

## Dynamically linked programs

`dyn/` and `alpine/` are for programs with a dynamic linker (`docs/abi.md` section 16.10,
`docs/arch.md` section 8.14). `crates/vm/tests/rv64_dynamic.rs` and
`crates/rv64-aot/tests/dynamic.rs` use them.

| Binary | Source | What it covers |
| --- | --- | --- |
| `dyn/dynamic.elf` | `dyn/dynamic.c` | a position-independent program linked against `libgreet.so` and libc: calls into a library and back through pointers, with integer and floating-point arguments; a library's data and its thread-local storage; a symbol of the program a library refers to; `qsort` calling back from libc; a `longjmp` through a library's frame; a signal handler in a library; `dl_iterate_phdr`; four threads, one of which is the first to `dlopen` a library; `dlsym`, `dladdr`, a library that is not there; `fork`, with every library in the child; `execl` of itself; constructors and destructors in order |
| `dyn/dynamicfixed.elf` | `dyn/dynamic.c` | the same program linked for a fixed address (`ET_EXEC`), with copy relocations for the library's data |
| `dyn/libgreet.elf` | `dyn/libgreet.c` | the library both are linked against; installed as `libgreet.so` |
| `dyn/plugin.elf` | `dyn/plugin.c` | the library they open, itself linked against `libgreet.so`; installed as `plugin.so` |
| `alpine/ld-musl-riscv64.elf`, `alpine/busybox.elf` | | the dynamic linker and a program of Alpine Linux 3.22.0, as shipped (`alpine/README.md`) |

Both programs print `dyn/dynamic.expected`, which was checked by hand against the source.
The two shared objects are marked `"object": true` in `../manifest.json`: they are not
programs, so the manifest test does not compile them as one. `dyn/build.sh` rebuilds the four
binaries of `dyn/`, with the same Zig and as reproducibly as the ones above.

## Rebuilding

`./build.sh` needs only Zig 0.16.0. All eleven binaries are stripped, and a rebuild with the same
Zig reproduces them bit for bit. After a rebuild, update `sha256` and `size` for each binary in
`../manifest.json` and run `python3 scripts/check-fixtures.py`.
`scripts/rebuild-fixtures.py` rebuilds the WebAssembly fixtures only and leaves these alone.
