# `wasmos` Linux Userland

Build recipes and rootfs assembly for cross-compiling a Linux userland with `wasm64-submilli-linux-musl-clang` into a bootable rootfs and `linux/wasm64` OCI container image.

## Planned Packages (Phase 1)

1. **Conformance & smoke tests:** `fixtures/c/*.c` and `libc-test`.
2. **Core userland (`busybox`):** Interactive `ash` shell and ~300 standard UNIX utilities (`ls`, `cp`, `mv`, `rm`, `grep`, `sed`, `awk`, `find`, `tar`, `gzip`, `ps`, `kill`, `vi`, `wget`).
3. **Foundational libraries & tools:** `zlib`, `zstd`, `openssl` (`no-asm`) / `libretls`, `apk-tools` (static), `make`, `bash`, `curl`, `git`, `sqlite3`.
4. **Language runtimes:** CPython 3.14 (bytecode interpreter + stdlib).
