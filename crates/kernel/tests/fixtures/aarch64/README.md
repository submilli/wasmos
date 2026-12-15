# `linux/aarch64` fixtures

Statically linked AArch64 executables, built against stock musl. The kernel runs them as they
are: it translates each one ahead of time into an ABI v2 module (`docs/abi.md` section 18,
`docs/arch.md` section 8.15). `crates/vm/tests/aarch64_elf.rs` uses them.

| Binary | Source | What it covers |
| --- | --- | --- |
| `torture.elf` | `torture.c` | integer and floating-point arithmetic, jump tables, calls through pointers, `setjmp`/`longjmp`, the heap, atomics, thread-local storage |
| `exceptions.elf` | `exceptions.cpp` | C++ exceptions: the unwinder returns to addresses the caller did not expect |
| `process.elf` | `process.c` | `fork`, `clone` through `syscall()`, `clone3` from an `svc` of its own, `posix_spawn`/`system`/`popen`, `execv`, a stack overflow; static-PIE |
| `signals.elf` | `signals.c` | signal handlers: the `siginfo` and `ucontext` arguments, the frame record above the signal frame, the `fpsimd_context` record; the SIMD registers, `fpsr`, `fpcr` and the flags as a handler finds them in its `ucontext` and as it leaves them there; a handler that is only the `rt_sigreturn` system call; masks, nesting, `sigaltstack`, `siglongjmp`; a handler that interrupts a sleep, a blocked `read` (with and without `SA_RESTART`), a loop and a chain of tail calls; `fork` in a handler; a handler that has the interrupted loop call a function that returns to it with every register as it was (the Go runtime's `asyncPreempt`); a handler that rewrites `pc` and other registers in its `ucontext` for good |
| `traps.elf` | `traps.c` | `brk`, `__builtin_trap()`, `udf` and another undefined word, with and without handlers: default action (`SIGTRAP` / `SIGILL`), blocked and ignored, `SA_RESETHAND`, `siginfo` (`TRAP_BRKPT`, `ILL_ILLOPC`, `si_addr`), `ucontext` (`pc` and registers), `siglongjmp`, redirecting `pc` to a function start, and advancing `pc` past the instruction |
| `threads.elf` | `threads.c` | threads: `pthread_create`/`join`, a mutex, a condition variable, thread-local storage and thread-specific keys, the atomic instructions between threads that preempt each other, once as exclusive pairs (`ldaxr`/`stlxr`) and once as the LSE instructions (`ldadd`, `cas`, `swp`) where `AT_HWCAP` has them, an `ldxr`/`stxr` pair with another thread's store in between and one with a system call in between, `pthread_kill`, `fork` from a thread, 6,000 threads one after another, threads made with a raw `clone` and the Go runtime's flags (no `CLONE_SETTLS`, arguments kept below the new stack pointer), a thread with a null stack, and a `fork` by a third thread before a new one has run |
| `simd.elf` | `simd.c` | Advanced SIMD, built with `-mcpu=generic+crc`: the intrinsics of `<arm_neon.h>` for integer and floating-point lane arithmetic, reductions, compares and bit selects, table lookups and permutations, shifts, widening and narrowing, saturating arithmetic, conversions, bit counts, and loads and stores (`ld2`..`ld4`, `st2`..`st4`, one lane, replicated); the CRC32 instructions against a bit-at-a-time loop; loops the compiler vectorizes (musl's included); the vector registers across a signal handler, a `fork` and threads that preempt each other |
| `crash.elf` | `crash.c` | a wild store, for the crash report |
| `tables.elf`, `tablesfar.elf` | `tables.c` | the function tables (`docs/arch.md` section 8.12): calls and jumps through pointers to functions of one instruction, four of which share a table slot, and of two, and to an address in the last bytes of a function whose slot holds the next one; a `longjmp`; the return from a signal handler; with the argument `wild`, a call of an address in no table. `tablesfar.elf` is the same program linked with `tables-far.ld`, which puts part of its code 64 MiB above the rest: a second table. Both print `tables.expected` |
| `records.elf` | `records.c` | chains of 64 calls made and returned from 400,000 times, directly and through a pointer, and left a thousand times each by `longjmp` and by a signal handler's `siglongjmp`: what a call keeps on the host's stack is taken off (`docs/arch.md` section 8.17) |
| `goruntime.elf` | `goruntime.c` | what the Go runtime needs: the system counter (`cntvct_el0`, `cntfrq_el0`) against the clock, a null load or store raised as a `SIGSEGV` a handler takes, with the registers of the faulting instruction and `fault_address` (also in a function large enough that the translator stores registers on the normal path), a handler on the alternate stack that returns with the faulting code made to call a function (Go's `sigpanic`), a return to the instruction after a leading `nop`, an epoll registration that outlives a forked child, `fallocate`. With the argument `skip`, a handler that returns to the instruction after the one that faulted, which a translated program cannot do: that ends the process |

`torture.expected` and `exceptions.expected` are the output of a native build of the same
source (`cc -O2 torture.c -lm`, run as `A64_MODE=fixture ./a.out one two`; `c++ -std=c++17 -O2
exceptions.cpp`). `simd.expected` is too: `cc -O2 -march=armv8-a+crc simd.c` on an arm64 host,
where the same instructions run on a processor. The source has one part for Linux only, the
`fork` from a raw `clone` with the vector registers loaded; elsewhere a `fork()` stands in for
it and prints the same two lines.

`process.expected` and `tables.expected` are those of `../rv64/`: the programs print nothing
that depends on the architecture. `signals.expected`, `threads.expected` and
`goruntime.expected` started from the RISC-V ones and were checked by hand against the source
where it differs (the registers' names, the frame's records, the two families of atomic
instructions, the counter). `process.expected` ends with the exit status. `signals.c` reads
registers from the arm64 `ucontext`, and it, `threads.c` and `goruntime.c` have AArch64
assembly and Linux system calls in it, so none of them has a native build on another system.

## Dynamically linked programs

`dyn/` and `alpine/` are for programs with a dynamic linker (`docs/abi.md` section 18.10,
`docs/arch.md` sections 8.14 and 8.15). `crates/vm/tests/aarch64_dynamic.rs` and
`crates/aarch64-aot/tests/dynamic.rs` use them.

| Binary | Source | What it covers |
| --- | --- | --- |
| `dyn/dynamic.elf` | `dyn/dynamic.c` | a position-independent program linked against `libgreet.so` and libc: calls into a library and back through pointers, with integer and floating-point arguments; a library's data and its thread-local storage; a symbol of the program a library refers to; `qsort` calling back from libc; a `longjmp` through a library's frame; a signal handler in a library; `dl_iterate_phdr`; four threads, one of which is the first to `dlopen` a library; `dlsym`, `dladdr`, a library that is not there; `fork`, with every library in the child; `execl` of itself; constructors and destructors in order |
| `dyn/dynamicfixed.elf` | `dyn/dynamic.c` | the same program linked for a fixed address (`ET_EXEC`), with copy relocations for the library's data |
| `dyn/libgreet.elf` | `dyn/libgreet.c` | the library both are linked against; installed as `libgreet.so` |
| `dyn/plugin.elf` | `dyn/plugin.c` | the library they open, itself linked against `libgreet.so`; installed as `plugin.so` |
| `alpine/ld-musl-aarch64.elf`, `alpine/busybox.elf` | | the dynamic linker and a program of Alpine Linux 3.22.0, as shipped (`alpine/README.md`) |

Both programs print `dyn/dynamic.expected`, which is that of `../rv64/dyn/`: the sources are
the same. The two shared objects are marked `"object": true` in `../manifest.json`: they are
not programs, so the manifest test does not compile them as one. `dyn/build.sh` rebuilds the
four binaries of `dyn/`, with the same Zig and as reproducibly as the ones above.

## Rebuilding

`./build.sh` (run it with `sh`) needs only Zig 0.16.0. All ten binaries are stripped, and a
rebuild with the same Zig reproduces them bit for bit. After a rebuild, update `sha256` and
`size` for each binary in `../manifest.json` and run `python3 scripts/check-fixtures.py`.
`scripts/rebuild-fixtures.py` rebuilds the WebAssembly fixtures only and leaves these alone.
