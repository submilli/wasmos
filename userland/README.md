# `wasmos` Base Image & Conformance Fixtures

The `wasm64-submilli-linux-musl` cross-compilation toolchain and all userland packages (`busybox`, `bash`, `curl`, `python`, `openssl`, `sqlite`, `zlib`, `xz`, `bzip2`, `ncurses`, …) are built and published in [`wasmos-pkgs/packages`](https://github.com/wasmos-pkgs/packages) (`ghcr.io/wasmos-pkgs/*`).

This directory contains:

- **`wpkg/`** — Native Rust package manager for WasmOS (`wasm64-submilli-linux-musl` + host `--root` mode). Pulls the catalog and verified `linux/wasm64` OCI packages from `ghcr.io/wasmos-pkgs/*` over pure-Rust TLS (`ureq` + `rustls` + `rustls-rustcrypto`), resolves `runtime_deps`, tracks installed files in `/var/lib/wpkg/`, and supports `update`, `search`, `info`, `install`, `upgrade`, `remove`, `list`, and `files`.
- **`scripts/build-base-image.py`** — Pulls prebuilt `busybox`, `bash`, `curl`, and `wpkg` packages directly from `ghcr.io/wasmos-pkgs/*` (plus Mozilla's CA bundle) and assembles the official `ghcr.io/submilli/wasm-os:{latest,base}` OCI image (`userland/images/wasmos-base-image.tar` and `userland/images/wasmos-base.tar.gz`).
- **`scripts/build-python-image.py`** — Pulls prebuilt `python`, `pip`, `wpkg`, `openssl`, `sqlite`, `curl`, `bash`, and BusyBox packages from `ghcr.io/wasmos-pkgs/*` (preconfigured via `/etc/pip.conf` against the [`wasmos-pkgs/wheels`](https://github.com/wasmos-pkgs/wheels) PEP 503 index) and assembles `ghcr.io/submilli/wasm-os:{python,python-3.13}` / `wasmos-python:latest`.
- **`scripts/build-hermes-image.py`** — Assembles the NousResearch Hermes Agent `linux/wasm64` rootfs (`userland/images/wasmos-hermes.tar.gz`).
- **`tests/{hello.c,smoke.c}`** — Minimal C conformance fixtures exercising non-forking startup (`hello.c`) and TLS, `.init_array` constructors, `setjmp`/`longjmp`, and single-`Store` `fork()` (`smoke.c`).
