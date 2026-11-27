# `wasmos` Base Image & Conformance Fixtures

The `wasm64-submilli-linux-musl` cross-compilation toolchain and all userland packages (`busybox`, `bash`, `curl`, `python`, `openssl`, `sqlite`, `zlib`, `xz`, `bzip2`, `ncurses`, …) are built and published in [`wasmos-pkgs/packages`](https://github.com/wasmos-pkgs/packages) (`ghcr.io/wasmos-pkgs/*`).

This directory contains only:

- **`scripts/build-base-image.py`** — Pulls prebuilt `busybox`, `bash`, and `curl` packages directly from `ghcr.io/wasmos-pkgs/*` (plus Mozilla's CA bundle) and assembles the official `ghcr.io/submilli/wasm-os:{latest,base}` OCI image (`userland/images/wasmos-base-image.tar` and `userland/images/wasmos-base.tar.gz`).
- **`tests/{hello.c,smoke.c}`** — Minimal C conformance fixtures exercising non-forking startup (`hello.c`) and TLS, `.init_array` constructors, `setjmp`/`longjmp`, and single-`Store` `fork()` (`smoke.c`).
