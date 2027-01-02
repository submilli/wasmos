# wasmos (Python SDK)

Embed WasmOS directly inside Python applications via `libwasmos` (`ctypes` FFI, default) or connect to an external `wasmosd` daemon (`wasmos-client`).

## Supported Platforms & Trust Model

- **Embedded mode (`WasmOS.connect()` / `WasmOS.embedded()`):** Linux (`x86_64`, `aarch64`), macOS (`arm64`), and Windows (`x86_64`).
- **Daemon mode (`WasmOS.daemon()`):** Linux and macOS (Unix domain socket `wasmosd.sock`).
- **One trust domain per Host:** All OSes inside a single `Host` share one host address space separated by the Wasm engine's sandbox and per-OS kernel budgets (`docs/arch.md` §13.2). Run OSes for the same tenant on one `Host`; for mutually untrusting tenants, run one host process per tenant.
