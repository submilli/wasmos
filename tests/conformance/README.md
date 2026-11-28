# WasmOS Conformance Runner

This directory holds the guest conformance runner and suite definitions (plan issues M0-16 and M0-17).

## Running locally

```sh
cargo build -p wasmos-cli --bin wasmos
python3 tests/conformance/runner.py --wasmos target/debug/wasmos
```

Useful options:

- `--filter 'signals/*'` — run a subset of tests by glob.
- `--image ghcr.io/wasmos-pkgs/wasmos@sha256:...` or `--image path/to/rootfs.tar.gz` — override the pinned test image.
- `--json-report target/conformance-report.json` — write machine-readable results.
- `--strict-xpass` — fail when a test listed in `known-failures.json` unexpectedly passes.

## Files

- [`runner.py`](runner.py) — boots the pinned test image under the `wasmos` CLI binary, executes each test case, and compares stdout and exit code with expectations.
- [`suite.json`](suite.json) — pins the test image (`fixture-rootfs` built deterministically from SHA-256-verified ABI v2 binaries in `crates/kernel/tests/fixtures/manifest.json`, or a digest-pinned OCI image `@sha256:...`) and lists test cases.
- [`known-failures.json`](known-failures.json) — tracked list of expected failures (`XFAIL`) with reason and issue reference, used as M0-17 expands coverage to musl `libc-test` and the BusyBox test suite.

## Fixture provenance

Every committed `.wasm` / `.so` fixture under `crates/kernel/tests/fixtures/` is recorded in `crates/kernel/tests/fixtures/manifest.json` with its SHA-256, ABI major version, and toolchain digest. CI verifies this via `python3 scripts/check-fixtures.py`, and fixtures are rebuilt through `scripts/rebuild-fixtures.py` (or the `Rebuild Fixtures` GitHub Actions workflow).
