# `SYS_spawn` fixture

`spawn.c` exercises `SYS_spawn` (`docs/abi.md` section 9) through libc: `posix_spawn` with
each kind of file action, `posix_spawnp`'s `PATH` search, `system`, `popen` in both directions,
the attributes (`SETSIGDEF`, `SETSIGMASK`, `SETPGROUP`, `SETSID`), close-on-exec, and errors that
must come back synchronously without creating a process. Its last part calls the
`linux.SYS_spawn` import directly to check argument handling libc never triggers: short and long
`submilli_spawn_args`, reserved fields, unknown actions and the size limits.

`tests/spawn.rs` runs it with busybox (`../dyncall/busybox-v2.wasm`) as `/bin/sh` and its
applets, and compares its output with `spawn.expected`. The same test checks that the module has
no `FORK_INSTRUMENTED` flag and does not import `SYS_fork`: a program that only spawns needs no
fork instrumentation. The conformance suite runs it too (`spawn/posix_spawn_system_popen`).

## Where the binary comes from

Built on 2026-11-29, **statically** (`-static`), with:

- libc and postlink: toolchain commit `e36fee1` (plan issue M0-14: `posix_spawn` and
  `posix_spawnp` on `SYS_spawn`, and `system` and `popen` off postlink's fork list);
- compiler and linker: a local build of LLVM 21.1.8 with the M0-05 compiler, which writes a
  version 2 target header, because no such toolchain has been released yet.

It must be static. A dynamic executable imports `__libc_start_main`, which postlink assumes can
reach `fork`, so its start-up path is always instrumented.

This is a stand-in. When the pipeline can build fixtures (plan issue M0-19) it should be rebuilt
there (`scripts/rebuild-fixtures.py` passes `-static` for this directory) and this note replaced
by the toolchain digest.
