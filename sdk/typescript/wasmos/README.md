# @submilli/wasmos

Embed WasmOS directly inside Node.js / TypeScript applications via `libwasmos` (`mode: "embedded"`, default) or connect to an external `wasmosd` daemon (`@submilli/wasmos-client`).

## Supported Platforms & Trust Model

- **Embedded mode (`WasmOS.connect()` / `WasmOS.embedded()`):** Linux (`x64`, `arm64`), macOS (`arm64`), and Windows (`x64`) on Node.js 18–26+.
- **Daemon mode (`WasmOS.daemon()` / `@submilli/wasmos-client`):** Linux and macOS (Unix domain socket `wasmosd.sock`).
- **One trust domain per Host:** All OSes inside a single `Host` share one host address space separated by the Wasm engine's sandbox and per-OS kernel budgets (`docs/arch.md` §13.2). Run OSes for the same tenant on one `Host`; for mutually untrusting tenants, run one host process per tenant.
