# Self-Hosted Rust Toolchain & Ecosystem Verification (SUB-2570)

End-to-end verification of the self-hosted Rust toolchain (`ghcr.io/wasmos-pkgs/wasmos-rust:v2`) running natively inside WasmOS:

- **Self-hosted toolchain & developer tools (`rustc 1.99.1`, `cargo 1.99.0`, `clippy`, `rustfmt`):**
  - `rustc` and `clippy-driver` are linked as dynamically-linked PIEs (`dylink.0` against `libc.so`, with `--no-export-dynamic`) so they can `dlopen()` proc-macro `.so` crates in-process, while regular guest binaries remain statically linked (`crt_static_default = true`).
  - `libstd.rlib`, `libproc_macro.rlib`, and `llvm-dev` are compiled with `-fPIC` so `proc-macro` and `cdylib` `.so` crates link cleanly.
- **Custom proc-macro `.so` & dynamic TLS verification (`proc_macro_demo/`):**
  - Compiles `macro_crate` (`--crate-type=proc-macro`) into a `dylink.0` `.so` containing a `.rustc` custom metadata section and `__rustc_proc_macro_decls_*` export.
  - Exercises `#[proc_macro]`, `#[proc_macro_attribute]`, `#[proc_macro_derive]`, and `thread_local!` inside the `dlopen`ed `.so` under both `rustc` and `clippy-driver`, plus `cargo fmt --check`, `cargo test`, `cargo run`, and `cargo clippy --all-targets -- -D warnings`.
- **Real-world crates.io stack (`ecosystem_app/`):**
  - Resolves and builds 73 crates from `crates.io` natively inside WasmOS with zero per-project patches (via preconfigured `/.cargo/config.toml` and `/usr/share/wasmos/crates/`):
    - `serde` + `serde_derive` + `serde_json`
    - `thiserror` + `thiserror-impl`
    - `clap` + `clap_derive`
    - `tokio` (`macros`, `rt-multi-thread`, `net`, `time`, `sync`) + `mio` + `socket2`
    - `axum` live loopback HTTP server + JSON extractor
    - `getrandom`, `rustix`, and `cc` compiling C code (`csrc/helper.c`) with self-hosted `clang`
  - Runs `cargo fmt --check`, `cargo test` (all 6 integration/unit tests), `cargo run`, and `cargo clippy --all-targets -- -D warnings`.
- **Full upstream CLI project (`--with-fd`):**
  - Clones upstream `sharkdp/fd` (`v10.5.2`), compiles `fd` and runs its test suite natively inside WasmOS.

## Running locally

Fast suite (proc-macros + real-world crates.io stack + clippy + rustfmt):

```sh
cargo build --release -p wasmos-cli --bin wasmos
python3 tests/rust/check.py \
  --wasmos target/release/wasmos \
  --cache-dir target/rust-wasmos-cache
```

Include cloning, building, and testing upstream `sharkdp/fd` inside WasmOS:

```sh
python3 tests/rust/check.py \
  --wasmos target/release/wasmos \
  --cache-dir target/rust-wasmos-cache \
  --with-fd
```

## Foundational Crate Compatibility Audit (`wasm64-submilli-linux-musl`)

| Crate | Upstream Status | Notes / Preconfigured Patch in `/usr/share/wasmos/crates/` |
| --- | --- | --- |
| `mio` (`1.2.5`) | Works out of the box | Checks `target_family = "wasm"` (false; target has `families = ["unix"]`). |
| `socket2` (`0.6.5`) | Works out of the box | Uses `#[cfg(unix)]` + `target_os = "linux"` + `libc`. |
| `getrandom` (`0.2`–`0.4`) | Works out of the box | Matches `target_os = "linux"` + `target_env = "musl"` before OS-less wasm checks. |
| `libc` (`0.2.191`) | Patched | Adds `wasm64` Linux/musl ABI v2 definitions (`b64`, `mcontext_t`, `MINSIGSTKSZ`/`SIGSTKSZ`, `epoll_event`/`semid_ds` alignment). |
| `linux-raw-sys` (`0.4`, `0.11`, `0.12`) | Patched | Maps `target_arch = "wasm64"` to identical LP64 `asm-generic` (`aarch64`) Linux UAPI layouts. |
| `rustix` (`0.38`, `1.1`) | Patched | Adds `target_arch = "wasm64"` to Linux `ioctl` direction constants, `libc` backend selection in `build.rs`, and `statx_flags` guard. |
| `cc` (`1.13.0`) | Patched | Keeps `-fPIC` enabled on `wasm64` when `target_os == "linux"` and registers `wasm64-submilli-linux-musl` in `src/target/generated.rs`. |

## Runtime Fixes Uncovered During Verification

1. **Per-DSO `RTLD_LOCAL` GOT isolation (`crates/vm/src/dylink/{batch,reloc,fork,fork_snap}.rs`):**
   `dlopen(..., RTLD_LOCAL)` previously shared the process-wide `got_mem`/`got_func` maps; loading multiple proc-macro `.so`s that statically linked the same crates (e.g., `clap_derive` and `thiserror-impl` both defining `syn` symbols) overwrote earlier libraries' `GOT.func` entries. `RTLD_LOCAL` DSOs now own isolated per-DSO `local_got_mem`/`local_got_func` maps across `dlopen` and `fork`, covered by `crates/vm/tests/dylink_rtld_local_got.rs`.
2. **Single-flight `ModuleCache` coalescing & 2 GiB default budget (`crates/vm/src/module_cache.rs`, `crates/cli/src/commands.rs`):**
   Concurrent `-j N` spawns of heavy toolchain binaries (`rustc` + `clang` + `wasm-ld` + `cargo` > 1 GiB) previously thrashed the 1 GiB cache and deserialized duplicate copies simultaneously. `DEFAULT_MODULE_CACHE_BYTES` is now `2 GiB`, concurrent misses on the same key coalesce via a condvar, evicted modules drop outside the cache mutex, and one-shot `wasmos run` skips dropping the in-memory `ModuleCache` right before process exit to avoid macOS `libunwind` O(N²) teardown delays.
3. **Host TCP `EPOLLET` short-read re-arming (`crates/kernel/src/net/host_tcp.rs`, `crates/kernel/src/syscall/poll.rs`):**
   Tokio's `EPOLLET` short-read optimization treats `read() < buf.len()` as buffer-drained and returns to `epoll_wait` without a follow-up `EAGAIN` read. `HostTcpSocket::try_read()` now probes a 1-byte peek after non-peek reads to clear stale host Tokio readiness and re-arm `ARM_READ` (or notify immediately on EOF/new bytes), and `sys_epoll_pwait` always re-arms unsatisfied socket directions. Covered by `crates/vm/src/host_net/tests.rs::host_tcp_short_read_rearms_read_interest_for_subsequent_peer_eof`.
4. **Cargo HTTP/1.1 default (`/.cargo/config.toml`):**
   Guest `libcurl` is built with OpenSSL + zlib and `--without-nghttp2`, so `/.cargo/config.toml` sets `[http] multiplexing = false` for out-of-the-box `crates.io` downloads.
