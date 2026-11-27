# `wasmos` Linux Userland

Build recipes and rootfs assembly for cross-compiling a Linux userland with `wasm64-submilli-linux-musl-clang` into a bootable rootfs and `linux/wasm64` OCI container image.

## Built Packages & Package Registry

Base rootfs build scripts live in `userland/scripts/`, and standalone `linux/wasm64` OCI packages are built and published in [`wasmos-pkgs/packages`](https://github.com/wasmos-pkgs/packages) (`ghcr.io/wasmos-pkgs/*`):

1. **Core userland (`busybox`, `bash`):** BusyBox 1.37 (`ash` + 120+ UNIX/networking applets) and GNU Bash 5.3 + Readline 8.3 + `ncursesw` 6.5.
2. **Networking & TLS (`zlib`, `openssl`, `curl`):** Static `zlib` 1.3.1, `OpenSSL` 3.4.1 (`no-asm`, TLS 1.3), and `curl` 8.12.1 with Mozilla CA bundle.
3. **Compression & Databases (`bzip2`, `xz`, `sqlite`):** Static `libbz2` 1.0.8, `liblzma` 5.6.4, and `SQLite` 3.49.1 (FTS5, JSON1, RTREE).
4. **Language runtimes (`python`):** Static **CPython 3.13.2** (`wasm64-submilli-linux-musl`) with `ssl`, `hashlib`, `sqlite3`, `zlib`/`bz2`/`lzma`, `pyexpat`, `_decimal`, `curses`, `os.fork()`, `select.epoll`, and `asyncio`.
