# WasmOS Python & TypeScript SDKs

Embed WasmOS directly inside Python and Node.js / TypeScript applications (`mode="embedded"`, the default) or connect to a shared local `wasmosd` daemon (`mode="daemon"`).

 Both SDKs share one Rust C/Node-API dynamic library (`crates/ffi` -> `libwasmos.{so,dylib}` / `wasmos.dll`) with zero external runtime dependencies.

---

## Package Topology

| Ecosystem | Client-only package (0 native bytes) | Full embedded + daemon SDK (default) |
|---|---|---|
| **Python** (`sdk/python/`) | `wasmos-client` (`py3-none-any.whl`, ~13 KB): shared types, error hierarchy, pure-`asyncio` Unix-socket `DaemonHost` | `wasmos` (`py3-none-<platform>.whl`, ~7.9 MB): re-exports `wasmos-client` + bundles `libwasmos` via stdlib `ctypes` (`EmbeddedHost`, `WasmOS`) |
| **TypeScript / Node.js** (`sdk/typescript/`) | `@submilli/wasmos-client` (~12 KB `.tgz`, zero deps): shared types, error hierarchy, pure-Node `node:net` `DaemonHost` | `@submilli/wasmos` (~8 KB `.tgz`) + `@submilli/wasmos-<platform>-<arch>` (~8.5 MB `.tgz`): re-exports `@submilli/wasmos-client` + loads `libwasmos` via Node-API `process.dlopen` (`EmbeddedHost`, `WasmOS`) |

---

## Supported Platforms

| Platform | Architecture | Embedded Mode (`WasmOS.connect()`) | Daemon Mode (`WasmOS.daemon()`) |
|---|---|---|---|
| **Linux** | `x86_64`, `aarch64` (`glibc >= 2.28`) | Supported | Supported (Unix domain socket) |
| **macOS** | `arm64` (Apple Silicon) | Supported* | Supported (Unix domain socket) |
| **Windows** | `x86_64` | Supported | Not supported (`wasmosd` uses Unix sockets + `flock`) |

*\*On macOS, run Python via a standard interpreter (`uv`, Homebrew, `pyenv`, or `python.org`, Python 3.9+); Apple's platform-signed `/usr/bin/python3` enforces Apple-only library signature validation on third-party `dlopen` libraries. Node.js 18–26+ is supported.*

---

## Isolation & Trust Guidance (`docs/arch.md` §13.2)

- **One `Host` process is one trust domain.** All OSes running inside one `EmbeddedHost` (or one `wasmosd` process) share a single host address space. They are isolated from each other by Wasmtime's sandbox, enforced 64 KiB page-permission tables (`wasmos-hostmem`), independent VFS namespaces, independent network namespaces and `NetPolicy` rules, and per-OS `MemoryBudget` / `pids_max` limits.
- **Same tenant:** Reuse one `Host` and one `PreparedImage` across many concurrent OSes so compiled modules (`ModuleCache`) and unpacked rootfs entries (`Arc<[u8]>`) are shared in memory.
- **Mutually untrusting tenants:** Run one host process per tenant, because there is no hardware/OS process boundary between OSes inside the same host address space and Wasmtime's Spectre mitigations do not claim to separate mutually hostile tenants.

---

## Quickstart

### Python

```python
import asyncio
from wasmos import MemoryAdmission, NetPolicy, WasmOS

async def main() -> None:
    # Default mode="embedded" runs in-process without a daemon, Docker, or remote service.
    # Pass mode="daemon" (or WasmOS.daemon()) to use a shared local wasmosd instead.
    async with await WasmOS.connect(memory_admission=MemoryAdmission.host_share(80)) as host:
        async with await host.prepare_image("ghcr.io/wasmos-pkgs/wasmos:v2") as image:
            res = await host.run(
                image=image,
                argv=["/bin/sh", "-c", "tr a-z A-Z < /in/msg.txt"],
                env={"LANG": "C"},
                files={"/in/msg.txt": b"hello wasmos\n"},
                memory_max=128 << 20,
                net=NetPolicy.deny_all(),
                timeout=5.0,
            )
            res.check(check_exit_code=True)
            print(res.stdout_text)  # HELLO WASMOS

asyncio.run(main())
```

### TypeScript / Node.js

```ts
import { MemoryAdmission, NetPolicy, WasmOS } from "@submilli/wasmos";

await using host = await WasmOS.connect({
  memoryAdmission: MemoryAdmission.hostShare(80), // default mode: "embedded"
});
await using image = await host.prepareImage("ghcr.io/wasmos-pkgs/wasmos:v2");

const res = await host.run({
  image,
  argv: ["/bin/sh", "-c", "tr a-z A-Z < /in/msg.txt"],
  env: { LANG: "C" },
  files: { "/in/msg.txt": "hello wasmos\n" },
  memoryMax: 128 * 1024 * 1024,
  net: NetPolicy.denyAll(),
  signal: AbortSignal.timeout(5_000),
});
res.check({ checkExitCode: true });
console.log(res.stdoutText); // HELLO WASMOS
```

---

## Distinguishing Guest Exits, Resource Limits, and Host Failures

| Condition | Outcome / Exception | Inspection Helpers |
|---|---|---|
| **Guest process exit / signal** | `RunResult` with `outcome.kind == "exited"` / `"signaled"` / `"deadlocked"` (`GuestExitError` when `check(check_exit_code=True)` is called) | `res.ok`, `res.exit_code`, `res.is_guest_exit` / `res.isGuestExit` |
| **Per-OS memory limit (`memory_max`)** | `RunResult` with `outcome.kind == "oom_killed"`, `exit_code == 137` (`OomKilledError` on `res.check()`); boot-time OOM raises `ResourceLimitError` | `res.is_resource_limit` / `res.isResourceLimit`, `res.oom_count` |
| **Host memory admission exceeded** | Raises `OversubscribedError` (subclass of `ResourceLimitError`) before booting | `err.category == "resource_limit"`, `err.code == "oversubscribed"` |
| **Timeout / cancellation** | Raises `CancelledError` after tearing down the OS and reclaiming `MemoryAdmission` and `hostmem` reservations | `err.category == "cancelled"` |
| **Invalid config / bad image** | Raises `InvalidConfigError` or `ImageBootError` | `err.category == "invalid_config"` / `"guest_or_image"` |
| **Host / engine / kernel fault** | Raises `HostFaultError` (or `outcome.kind == "faulted"` raised as `HostFaultError` by `res.check()`) | `res.is_host_fault` / `res.isHostFault` |

---

## Runnable Examples

- **Shell pipelines (concurrent batch processing + cancellation):**
  - Python: `sdk/python/examples/shell_pipeline.py`
  - TypeScript: `sdk/typescript/examples/shell_pipeline.mjs`
- **Guest language script sandboxes (`init=True`, JSON input files, denied network):**
  - Python guest inside Python host: `sdk/python/examples/run_python_script.py`
  - Node.js guest inside Node.js host: `sdk/typescript/examples/run_node_script.mjs`

---

## Warm SDK Overhead vs Native Rust API

Measured on `darwin-arm64` across 50 warm iterations (after 8 warmup runs) using the same local `.tar.gz` image, seeding `/in.txt`, booting `/bin/sh -c "tr a-z A-Z < /in.txt"` (2 guest processes), capturing `stdout`, and tearing down the OS (`python3 tests/bench/sdk_warm_overhead.py --warmup 8 --iters 50`):

| Runtime | min (ms) | p50 (ms) | mean (ms) | p95 (ms) | p50 delta vs Rust |
|---|---:|---:|---:|---:|---:|
| **Rust (`wasmos-vm`)** | 1.105 | 2.755 | 2.514 | 3.819 | baseline |
| **TypeScript SDK (`@submilli/wasmos`)** | 1.225 | 3.347 | 3.578 | 5.077 | +0.59 ms (+592 µs) |
| **Python SDK (`wasmos`)** | 1.201 | 4.155 | 4.627 | 7.989 | +1.40 ms (+1,400 µs) |

---

## Clean-Install Build & Verification

```sh
# 1. Build libwasmos (and optionally the wasmos CLI for daemon-mode tests)
cargo build --release -p wasmos-ffi -p wasmos-cli

# 2. Build, clean-install outside the repo, type-check, and run embedded + daemon test suites
python3 scripts/verify-sdks.py --wasmos target/release/wasmos

# Or build wheels & npm tarballs individually:
uv build --wheel --no-build-isolation sdk/python/wasmos-client --out-dir /tmp/wasmos-wheels
uv build --wheel --no-build-isolation sdk/python/wasmos --out-dir /tmp/wasmos-wheels
node sdk/typescript/scripts/build-and-pack.mjs --out-dir /tmp/wasmos-npm
tsc -p sdk/typescript/tests/tsconfig.json
```
