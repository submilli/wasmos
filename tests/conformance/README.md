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

2. **Full suite (`suite-full.json`)** — extends `suite.json` with digest-pinned ABI v2 OCI package overlays from `ghcr.io/wasmos-pkgs/*` (built with toolchain 0.2.14) and pinned upstream test archives:
   - `musl` (dynamic loader / `libc.so` for `dlopen` and dynamic PIE tests)
   - `ncurses` and `bash` (dynamically linked GNU Bash 5.3)
   - `busybox` (matching `.config` for `busybox-tests`)
   - `libc-test` (upstream musl `libc-test` functional + regression suites)
   - `busybox-tests` (upstream BusyBox 1.37.0 applet test suite across all 71 enabled applets)
   - `bash-tests` (20-suite subset of upstream GNU Bash 5.3 `tests/` covering pipelines, subshells, command substitution, coprocesses, process substitution, variable FD redirections, traps, and functions)

3. **Python `ctypes` suite (`suite-ctypes.json`)** — CPython's `test_ctypes`, one case per test module (`ctypes/*`), on a root built only from packages: `musl`, the libraries CPython links, `libffi`, `python`, and `python-ctypes-tests` (the tests, `_ctypes_test`, a runner, and the list of tests left out with their reasons). Every call through `ctypes` and every callback runs RV64 code under the kernel's interpreter (`docs/abi.md` §12, plan issue M4-14). It has its own CI job, `python-ctypes`, on a release build.

   An overlay with `"allow_tag": true` may name a package version by tag (`ghcr.io/wasmos-pkgs/libffi:v2-3.8.2-r1`). The runner asks the registry for its digest, verifies the download against it, and prints it. This is for a version a suite names before it is published; replace the tag with the printed digest afterwards. No committed suite uses it.

4. **PCRE2 JIT suite (`suite-pcre2.json`)** — PCRE2 10.49 with its JIT, whose code is RV64 that the kernel interprets (plan issue M4-15), on a root of `musl`, `busybox` (with links for the applets the test scripts use), `pcre2` and `pcre2-tests`. One case per test of upstream's `RunTest`, each run with and without the JIT in 8-, 16- and 32-bit mode (`pcre2/runtest/*`), `RunGrepTest`, `pcre2_jit_test`, and `bench-smoke`: three reps of every case of `pcre2-bench`, which fails if the JIT and the interpreter find different matches. CI job `pcre2-jit`, on a release build. The benchmark itself is `tests/bench/pcre2_jit.py`, run by hand.

5. **Thread conformance suite (`suite-threads.json` + `threads/run_compiled.py`)** — full multi-vCPU (`--cpus 4`) thread conformance (plan issue M5-08):
   - All 25 pthread/TLS/semaphore cases from `libc-test` (`functional/pthread_*`, `functional/sem_init`, `functional/tls_*`, `regression/pthread*`, `regression/tls_*`) plus the core `atomics/*` and `threads/*` fixtures.
   - 11 upstream CPython 3.13.2 threading test modules (`test_thread`, `test_threading`, `test_threading_local`, `test_threadsignals`, `test_queue`, `test_sched`, `test_threadedtempfile`, and `test_concurrent_futures` thread-pool/future/wait/shutdown suites), pulled from the digest-pinned upstream `Python-3.13.2.tgz` tarball and run through `threads/py_thread_runner.py` with stale-checked skips in `threads/py_thread_manifest.json`.
   - `threads/run_compiled.py` compiles and runs `threads/atomics_stress.c` (high-contention C11 RMW/CAS, Treiber stack, Vyukov MPMC ring, SeqLock, ticket lock + 16-byte atomics, token ring, and `SIGUSR1` preemption) and `threads/rust_threads.rs` (15 `std::thread` / `std::sync` tests run under `--test-threads=4`) using the digest-pinned self-hosted `clang` and `rustc` ABI v2 overlays.
   - Runs in CI under the `thread-conformance` job on a release build, alongside `crates/vm/tests/atomics_stress.rs` in `kernel` and `tsan`.

6. **Shared-memory conformance suite (`suite-shm.json` + `shm/run_compiled.py`)** — multi-vCPU (`--cpus 4`) shared-memory and cross-process synchronization conformance (plan issues M6-08, M6-10):
   - `libc-test` shared/semaphore/PI/robust cases (`functional/pthread_mutex_pi`, `functional/pthread_robust`, `functional/sem_init`, `functional/sem_open`, `regression/sem_close-unmap`).
   - Upstream CPython 3.13.2 `multiprocessing`, `multiprocessing.shared_memory`, and `concurrent.futures.ProcessPoolExecutor` suites across `fork`, `spawn`, and `forkserver` (`WithProcessesTestSharedMemory`, `test_processes`, `test_misc`, `test_threads`, `test_manager`, `test_multiprocessing_main_handling`, and `test_concurrent_futures.test_process_pool`), run through `shm/py_shm_runner.py` with stale-checked skips in `shm/py_shm_manifest.json` (skipping only `test_large_pool` and `fork`/`forkserver` `test_many_processes`, which assume copy-on-write fork for 100–200 simultaneous children).
   - `shm/run_compiled.py` compiles and runs `shm/pshared_sync.c` both statically and dynamically inside WasmOS with self-hosted `clang`, covering `PTHREAD_PROCESS_SHARED` mutexes (normal, recursive, errorcheck, robust `_exit`/`SIGKILL` recovery, priority-inheritance, `timedlock`), condition variables (`signal`, `broadcast`, `CLOCK_REALTIME`/`CLOCK_MONOTONIC` `timedwait`), unnamed (`sem_init(pshared=1)` over `memfd_create`) and named (`sem_open`/`sem_unlink` across `execv`) POSIX semaphores, process-shared rwlocks and barriers, and cross-`execv` `shm_open` offset-aliasing + `pread`/`pwrite` coherence.
   - System V IPC (M6-10): `libc-test` `functional/ipc_{msg,sem,shm}`, and Perl 5.40.1's `cpan/IPC-SysV/t/{ipcsysv,msg,sem,shm}.t` and `t/io/{msg,sem,semctl,shm}.t` from the pinned upstream source, run through `shm/perl_ipc_runner.pl`, which fails a file on any `not ok` or skipped test so a missing system call cannot pass as a skip.
   - Runs in CI under the `shm-conformance` job on a release build.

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

The `ctypes` suite, on a release build (a debug build works but is several times slower):

```sh
cargo build --release -p wasmos-cli --bin wasmos
python3 tests/conformance/runner.py \
  --wasmos target/release/wasmos \
  --suite tests/conformance/suite-ctypes.json
```

To run it against packages built locally in the packages repository, give each one with `--overlay`: `--overlay libffi=.../libffi-v2-3.8.2-r1.tar.gz --overlay python=... --overlay python-ctypes-tests=...`.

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
- [`suite-ctypes.json`](suite-ctypes.json) — CPython `test_ctypes` over `libffi`'s RV64 code, from packages only.
- [`suite-threads.json`](suite-threads.json) — M5-08 multi-vCPU thread conformance (`libc-test` pthreads/TLS + CPython 3.13.2 threading subset), paired with [`threads/run_compiled.py`](threads/run_compiled.py) for the C11 atomics stress and Rust `std::thread`/`std::sync` suites.
- [`suite-shm.json`](suite-shm.json) — M6-08 multi-vCPU shared-memory conformance (`libc-test` shared/semaphore/PI/robust and System V IPC, Perl `IPC::SysV`, CPython 3.13.2 `multiprocessing` / `multiprocessing.shared_memory` / `ProcessPoolExecutor` suites), paired with [`shm/run_compiled.py`](shm/run_compiled.py) for static and dynamic `pshared_sync.c`.
- [`known-failures.json`](known-failures.json) — tracked list of expected failures (`XFAIL`) with root cause and milestone reference.
- [`gen-aarch64-reference.py`](gen-aarch64-reference.py) — generates/verifies canonical `aarch64-linux-musl` expectations.
