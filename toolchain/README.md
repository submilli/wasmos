# `wasm64-submilli-linux-musl` Toolchain

This directory builds our forked LLVM/Clang/LLD toolchain (`clang --target=wasm64-submilli-linux-musl`), `compiler-rt` builtins, and `musl` sysroot.

See [docs/abi.md](../docs/abi.md) for the complete target ABI.

## Layout

- `sources/` (gitignored) — Checked-out source trees (`llvm-project`, `musl`, Linux kernel headers).
- `patches/` or forked submodule — `wasm64-submilli-linux-musl` triple, Linux LP64 target info, `wasm-ld` Linux sysroot driver, and call-graph-scoped `SYS_fork` unwind/rewind pass.
- `syscalls/` — Canonical Linux `asm-generic` (`aarch64`) syscall table and code generator producing `<bits/wali_syscalls.h>` (`wali.SYS_*` typed imports) and async Rust kernel linker bindings.
- `musl-arch/wasm64/` — Architecture port files overlaid onto upstream `musl` (`bits/`, `syscall_arch.h`, `crt_arch.h`, `pthread_arch.h`, `atomic_arch.h`, signal trampoline).
- `scripts/` — Reproducible fetch & build scripts producing `toolchain/build/` and `toolchain/sysroot/`.
