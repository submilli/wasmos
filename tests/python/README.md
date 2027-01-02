# Python Ecosystem & Native Extension Verification (SUB-2571)

End-to-end verification of the Python 3.13 ecosystem under WasmOS (post-M5/M6):

- **Stdlib concurrency, shared memory & SQLite3** (`test_ecosystem.py`, complementing `tests/conformance/suite-shm.json` and `tests/conformance/suite-threads.json`):
  - `os.memfd_create` without `config.site` overrides
  - `multiprocessing.shared_memory.SharedMemory` across `fork`, `spawn`, and `forkserver`
  - `concurrent.futures.ProcessPoolExecutor`
  - `sqlite3` (WAL mode across concurrent multi-process writers, FTS5, JSON1)
- **Real-world web & CLI stack** (`test_ecosystem.py`):
  - `pip install pytest requests httpx fastapi uvicorn pydantic cryptography` against PyPI + the preconfigured WasmOS ABI v2 wheel index (`https://wasmos-pkgs.github.io/wheels/v2/simple/`)
  - `pydantic` + `pydantic-core` (prebuilt Rust PyO3 `linux_wasm64` wheel)
  - `cryptography` (`Fernet`, `AESGCM`, `AES-CBC`, `HKDF`)
  - Live `fastapi` + `uvicorn` HTTP server on loopback tested by `requests` (`Session`, headers, JSON, streaming, error codes) and `httpx` (sync `Client` + concurrent `asyncio` `AsyncClient`)
- **Native C & C++ extensions built from source inside WasmOS** (`test_native_ext.py`, `native_tls_ext/`):
  - Builds `cffi` (`--no-binary cffi`) from PyPI sdist using self-hosted `clang` + `libffi`, exercising ABI mode (`ffi.dlopen(None)`), multi-threaded AArch64 `libffi` callback closures (`@ffi.callback` in `qsort`), and API-mode out-of-line compilation (`ffi.compile()` -> `dlopen`)
  - Builds `native_tls_ext` (C++17 with `std::vector`, 64-byte and 4096-byte aligned `thread_local` storage) via `setuptools` + self-hosted `clang++`, `dlopen`s it after 8 worker threads are already running (verifying M5-01 lazy post-`dlopen` DTV growth), and stress-tests TLS isolation and numeric compute across 4 vCPUs
- **NumPy from sdist (`--with-numpy`, `test_numpy.py`)**:
  - Builds upstream `numpy` from PyPI sdist natively inside WasmOS using `meson-python` + `meson` + `ninja` + `cython` + self-hosted `clang`/`clang++` (`-Dallow-noblas=true`) and runs core array, `linalg`, `fft`, `random`, and 8-thread stress tests

## Running locally

Fast suite (~1–2 min with a warm cache of compiled modules):

```sh
cargo build --release -p wasmos-cli --bin wasmos
python3 tests/python/check.py \
  --wasmos target/release/wasmos \
  --cache-dir target/python-wasmos-cache
```

Include full in-guest NumPy build from sdist (~6–8 min):

```sh
python3 tests/python/check.py \
  --wasmos target/release/wasmos \
  --cache-dir target/python-wasmos-cache \
  --with-numpy
```

## Verification Findings & Follow-up Items

1. **`_sysconfigdata` host paths in `wasmos-pkgs/packages` (`python`, `python3.12`, `python3.14`):**
   `_sysconfigdata__linux_wasm64-linux-musl.py` currently retains cross-build host paths (`/tmp/wasmos-toolchain/bin/wasm64-submilli-linux-musl-clang`, `-I/tmp/wasmos-toolchain/sysroot/include`, `-L/tmp/wasmos-toolchain/sysroot/lib`). `check.py` passes `CC`/`CXX`/`LDSHARED`/`CFLAGS`/`CXXFLAGS`/`LDFLAGS` until the `python*` package recipes sanitize `_sysconfigdata` for in-guest builds.
2. **Self-hosted Rust PyO3 extensions (`pydantic-core`, `cryptography`, `maturin`):**
   Prebuilt Rust PyO3 wheels from `wasmos-pkgs/wheels` (`pydantic-core`, `orjson`, `tiktoken`, `watchfiles`, `cbor2`, `rpds-py`, `rtoml`, etc.) install via `pip` and run natively inside WasmOS. Building Rust `cdylib` / PyO3 extensions *inside* WasmOS is currently gated on two toolchain prerequisites:
   - `wasm64-submilli-linux-musl` in `rustc` sets `dynamic_linking: false` / `RelocModel::Static` and ships non-PIC `libstd.rlib`, so `rustc --crate-type cdylib` drops `cdylib` and linking `libstd` into a `.so` fails with `R_WASM_MEMORY_ADDR_SLEB64`.
   - Proc-macro `.so` compilation and loading in self-hosted `rustc` (`pyo3-macros`, `serde_derive`) is tracked in `SUB-2570`.
3. **Prebuilt wheel index (`wasmos-pkgs/wheels`):**
   `https://wasmos-pkgs.github.io/wheels/v2/simple/` already serves 54 prebuilt `linux_wasm64` wheels and is preconfigured in `/etc/pip.conf` on `wasmos-python:v2-*`. Both `cffi` and `numpy` build cleanly for `wasm64-submilli-linux-musl` and are straightforward additions to `wheels.toml`.
4. **`uv` packaging evaluation:**
   Upstream `uv` (`uv-riscv64gc-unknown-linux-musl`) executes cleanly under WasmOS's RV64 AOT translator (`uv --version` succeeds out of the box), but cannot yet inspect or target `/usr/bin/python3` because `uv-python` parses ELF `PT_INTERP` to detect glibc/musl (failing on Wasm `\0asm` binaries) and `uv-platform-tags` does not yet define a `wasm64` (`linux_wasm64`) architecture tag. Packaging `uv` for WasmOS requires patching those two checks in a downstream `uv` build.
