# WasmOS Conformance Runner

This directory holds the guest conformance runner, suite definitions, tracked known failures, and aarch64-linux-musl reference generator (plan issues M0-16 and M0-17).

## Suites

1. **Core offline suite (`suite.json`)** — committed ABI v2 fixtures under `crates/kernel/tests/fixtures/` (zero network required):
   - BusyBox shell, VFS, shebang, CPU/memory visibility, and `uname` smoke tests (`busybox/*`)
   - Dynamic-call gate and indirect fork tests (`dyncall/*`)
   - Focused `fork`/`vfork`/`clone`/`clone3`/`execve`/`execvp`/CLOEXEC/signal-disposition tests (`fork_exec/*`)
   - Focused C11 atomics (1/2/4/8/16/24-byte + multi-threaded contention) tests (`atomics/*`)
   - Focused pthreads lifecycle, TLS, destructors, mutex/condvar/rwlock/barrier/semaphore tests (`threads/*`)
   - Signals v2 single-process and multi-process delivery tests (`signals/*`)
   - `SYS_spawn` / `posix_spawn` / `system` / `popen` tests (`spawn/*`)
   - All 14 `postlink` unwind/rewind protocol fixtures (`protocol/*`), mirroring `postlink/0.1.0/src/crates/postlink/tests/protocol.rs` in `wasmos-pkgs/toolchain` as real ABI v2 executables under the kernel

2. **Full suite (`suite-full.json`)** — extends `suite.json` with digest-pinned ABI v2 OCI package overlays from `ghcr.io/wasmos-pkgs/*` (built with toolchain 0.2.11) and pinned upstream test archives:
   - `musl` (dynamic loader / `libc.so` for `dlopen` and dynamic PIE tests)
   - `ncurses` and `bash` (dynamically linked GNU Bash 5.3)
   - `busybox` (matching `.config` for `busybox-tests`)
   - `libc-test` (upstream musl `libc-test` functional + regression suites)
   - `busybox-tests` (upstream BusyBox 1.37.0 applet test suite across all 71 enabled applets)
   - `bash-tests` (20-suite subset of upstream GNU Bash 5.3 `tests/` covering pipelines, subshells, command substitution, coprocesses, process substitution, variable FD redirections, traps, and functions)

## Running locally

Core offline suite:

```sh
cargo build -p wasmos-cli --bin wasmos
python3 tests/conformance/runner.py --wasmos target/debug/wasmos
```

Full M0-17 suite (pulls digest-pinned OCI overlays into `target/conformance-cache`):

```sh
python3 tests/conformance/runner.py \
  --wasmos target/debug/wasmos \
  --suite tests/conformance/suite-full.json
```

Useful options:

- `--filter 'protocol/*'`, `--filter 'libc-test/*'`, `--filter 'busybox-suite/*'` — run a subset by glob.
- `--overlay libc-test=/path/to/libc-test.tar.gz` — override a pinned OCI overlay with a local package tarball.
- `--skip-overlays` — run only the static fixture tests in a suite without pulling OCI overlays.
- `--json-report target/conformance-report.json` — write machine-readable results.
- `--strict-xpass` — fail when a test listed in `known-failures.json` unexpectedly passes.
- `--quiet-pass` — print only FAIL/XFAIL/XPASS lines plus area breakdown.

## Generating / verifying `aarch64-linux-musl` reference expectations

WasmOS ABI v2 mirrors `aarch64-linux-musl` (`docs/abi.md` §2). Regenerate or check portable focused `.expected` files and the `libc-test` baseline inside an `alpine:3.21` (`linux/arm64`) container:

```sh
python3 tests/conformance/gen-aarch64-reference.py --check
```

In GitHub Actions, `.github/workflows/aarch64-reference.yml` runs this natively on `ubuntu-24.04-arm` (`alpine:3.21`).

## Files

- [`runner.py`](runner.py) — builds the deterministic pinned test rootfs (with optional OCI package overlays), runs guest tests in parallel, compares stdout/exit codes, tracks `XFAIL`/`XPASS`, and emits JSON reports.
- [`oci_overlay.py`](oci_overlay.py) — digest-verified OCI v1.1 overlay fetcher and disk cache.
- [`suite.json`](suite.json) — offline core + focused + postlink protocol suite.
- [`suite-full.json`](suite-full.json) — full M0-17 suite extending `suite.json` with `musl`, `busybox`, `libc-test`, and `busybox-tests`.
- [`known-failures.json`](known-failures.json) — tracked list of expected failures (`XFAIL`) with root cause and milestone reference.
- [`gen-aarch64-reference.py`](gen-aarch64-reference.py) — generates/verifies canonical `aarch64-linux-musl` expectations.
