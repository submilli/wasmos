# wasmos

**A native 64-bit WebAssembly Linux OS (`wasm64-submilli-linux-musl`), built from scratch with zero-panic safety and `1 OS = 1 Store` isolation.**

`wasmos` compiles unmodified Linux C, C++, and Rust software directly to 64-bit WebAssembly (`memory64`) and runs it on a hardened, fallible, `async` Rust Linux application kernel hosted by [Wasmtime](https://wasmtime.dev).

## Architecture

```text
  Toolchain (toolchain/)
    ├─ Forked LLVM / Clang / wasm-ld (native wasm64-submilli-linux-musl triple + fork pass)
    └─ Linux arm64/asm-generic UAPI headers + musl (arch/wasm64) + compiler-rt

  Userland & Package Registry (userland/ + ghcr.io/wasmos-pkgs/*)
    ├─ Base OCI rootfs — GNU Bash 5.3, curl 8.12 + OpenSSL 3.4, BusyBox
    └─ Package registry — https://github.com/wasmos-pkgs/packages (CPython 3.13, SQLite, OpenSSL, zlib, xz, bzip2, ncurses, …)

  Hardened Async OS Kernel & CLI (crates/)
    ├─ abi      — Checked GuestAddr, Linux Errno, submilli.target & canonical wali.SYS_* ABI
    ├─ postlink — Call-graph-scoped fork() unwind/rewind post-linker (Wasm 3.0 + exnref SjLj)
    ├─ kernel   — 1 OS = 1 vCPU = 1 wasmtime::Store cooperative fiber scheduler, recycled Memory
    │             slot pool, unified MemoryBudget, #![forbid(unsafe_code)], CoW VFS, PTY/TTY,
    │             WaitQueue + O(1) epoll/eventfd, in-Store AF_UNIX/loopback & readiness-only TCP/UDP
    └─ cli      — Docker-style `wasmos` CLI (`pull`, `run -it`, `load`, `tag`, `images`, `inspect`)
```

## Quick Start

```bash
# Pull the official linux/wasm64 base image from GHCR (OCI v1.1)
./target/release/wasmos pull ghcr.io/submilli/wasm-os:latest

# Launch an interactive TTY shell inside a 1-Store Linux/wasm64 VM!
./target/release/wasmos run -it --rm -v "$PWD:/work" -w /work --memory 512m ghcr.io/submilli/wasm-os:latest /bin/bash

# Outbound HTTPS/DNS, port publishing (-p), and isolated loopback (--network none)
./target/release/wasmos run --rm ghcr.io/submilli/wasm-os:latest curl -fsSLI https://example.com
./target/release/wasmos run --rm -p 18080:8000 ghcr.io/submilli/wasm-os:latest /usr/sbin/httpd -f -p 8000 -h /root
./target/release/wasmos run --rm --network none ghcr.io/submilli/wasm-os:latest /bin/bash -c 'ip addr'

# List local OCI images and inspect image manifests
./target/release/wasmos images
./target/release/wasmos inspect ghcr.io/submilli/wasm-os:latest
```

### Building Derived `linux/wasm64` Images with Docker

`ghcr.io/submilli/wasm-os:latest` is a standard `linux/wasm64` OCI image, so you can layer application files, pre-compiled `.wasm` binaries, environment variables, and entrypoints using standard `docker build` and push/pull via any OCI registry:

```dockerfile
FROM ghcr.io/submilli/wasm-os:latest
COPY app /app
WORKDIR /app
ENV APP_ENV=production
CMD ["/bin/bash"]
```

```bash
docker build --platform linux/wasm64 -t ghcr.io/my-org/my-wasm-app:latest .
docker push ghcr.io/my-org/my-wasm-app:latest
./target/release/wasmos run -it --rm ghcr.io/my-org/my-wasm-app:latest
```

## Core Principles

- **100% 64-bit musl Linux Compatibility:** True LP64 data model (`void*`, `size_t`, `long` = 8 bytes) with `__linux__` / `__unix__` defines, matching `aarch64-linux-musl` (`asm-generic`) struct layouts and syscall numbers byte-for-byte.
- **Typed `wali.SYS_*` Imports:** Modules import only the typed Linux syscalls they actually call (`wali.SYS_read`, `wali.SYS_openat`, `wali.SYS_fork`, …), scoping `fork()` stack-unwinding strictly to the `SYS_fork` call graph.
- **`1 OS = 1 Store` Isolation & Unified Memory Accounting:** Every process `memory64`, thread instance, and kernel-side allocation (`tmpfs`, pipes, queues, metadata) belongs to one `wasmtime::Store` and one fallible `MemoryBudget`.
- **Zero-Panic, Memory-Safe Kernel:** Enforces `#![forbid(unsafe_code)]` and denies `unwrap`, `expect`, `panic!`, unchecked indexing, and unchecked arithmetic across the workspace.

## Documentation

| Topic | Where |
|---|---|
| **`wasm64-submilli-linux-musl` target ABI** | [docs/abi.md](docs/abi.md) |
| **Kernel architecture, `1 OS = 1 Store`, memory budget & security** | [docs/security-and-kernel.md](docs/security-and-kernel.md) |
| Toolchain & `musl` sysroot layout | [toolchain/README.md](toolchain/README.md) |
| Linux userland build layout | [userland/README.md](userland/README.md) |

## License

Apache License 2.0. See [LICENSE](LICENSE).
