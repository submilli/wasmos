# AGENTS.md

Guidelines for keeping `wasmos` modular, SOLID, and within strict crate boundaries.

## Crate Boundaries

Dependency flow: `wasmos-abi` -> `wasmos-kernel` -> `{wasmos-vm, wasmos-oci}` -> `wasmos-cli`. `wasmos-hostmem` and `wasmos-cwasm` are leaves that only `wasmos-vm` depends on.

- `crates/abi` (`wasmos-abi`): ABI v2 constants, `Errno`, wire codecs (`wire.rs`), and generated `syscalls.rs`. Zero runtime dependencies.
- `crates/kernel` (`wasmos-kernel`): **100% engine-free** Linux-compatible kernel (`vfs/`, `net/`, `fd/`, `tty/`, `signal/`, `mm.rs`, `sync.rs`, `syscall/`). **Never** add `wasmtime`, HTTP (`ureq`), or archive (`tar`, `flate2`, `zstd`) dependencies here.
- `crates/vm` (`wasmos-vm`): The Wasmtime execution layer (`os.rs`, `scheduler.rs`, `loader.rs`, `linker.rs`, `memory.rs`, `guest_mem.rs`, `dylink/`, `lifecycle/`). Adapts Wasmtime onto `wasmos-kernel` via `CallerSyscallEnv`. Only `wasmos-vm`, `wasmos-cwasm` and `wasmos-hostmem` may depend on `wasmtime`. A process memory has pages host code cannot touch, so guest memory is read and written **only** through `ProcMem` / `GuestView` in `guest_mem.rs`, which ask the permission table first. **Never** call `Memory::data`, `data_mut`, `read` or `write` anywhere else: a miss is a host crash, not an error.
- `crates/hostmem` (`wasmos-hostmem`): The **one** crate where `unsafe` is allowed. Host address-space reservations, page commit/protect/decommit, and the per-page permission table (`reservation.rs`, `layout.rs`, `backing.rs`, `sys/`), plus the Wasmtime `MemoryCreator` behind the optional `wasmtime` feature (`creator.rs`). No kernel policy, no dependency on other workspace crates. **Never** make `wasmos-kernel` depend on it.
- `crates/oci` (`wasmos-oci`): OCI image store, layer whiteouts, and registry client (`RegistryTransport`).
- `crates/cli` (`wasmos-cli`): Thin `wasmos` CLI (`main.rs`, `args.rs`, `commands.rs`, `terminal.rs`). Keep runtime, kernel, and OCI internals out of the CLI.
- `crates/wpkg` (standalone crate, excluded from workspace): Package manager (`model.rs`, `db.rs`, `archive.rs`, `oci.rs`, `transport.rs`, `ops.rs`).

## Structure & SOLID Rules

1. **File size cap**: Keep every hand-written `.rs` file (`src/` and `tests/`) **under 500 LOC**. CI enforces a hard `<= 550` LOC limit (excluding generated `crates/abi/src/syscalls.rs`) in `crates/vm/tests/architecture_guards.rs`. Split growing files by responsibility instead of accumulating god-files.
2. **Invert host dependencies**: Access guest memory, clocks, randomness, host filesystems, host sockets, and registries through traits (`GuestMemory`, `SyscallEnv`, `Clock`, `Entropy`, `HostFs`, `HostNetProvider`, `RegistryTransport`) so unit tests run deterministically in-memory without host network sockets.
3. **Extend cleanly**:
   - File-descriptor readiness/stat/close behavior belongs in `FdOps` (`crates/kernel/src/fd/ops.rs`).
   - Anything that maps, unmaps or reprotects guest memory carries the change into page protection through `GuestMem::protect_pages` / `discard_pages`, or `AddressSpace::mirror_range` (`crates/kernel/src/mm/mirror.rs`). A page under no VMA holds nothing; do not zero ranges by hand.
   - Syscalls belong in domain modules under `crates/kernel/src/syscall/` over `&mut dyn SyscallEnv`, dispatched via `wasmos_abi::syscalls::nr::*` constants (never raw syscall numbers) and `wasmos_abi::wire` (`AbiEncode` / `AbiDecode`).
4. **Safety & lints (`Cargo.toml`)**: `#![forbid(unsafe_code)]` everywhere except `wasmos-hostmem`, which follows the `unsafe` policy at the top of `crates/hostmem/src/lib.rs`: `unsafe` only in the modules listed there (the list is mirrored in `crates/vm/tests/architecture_guards_hostmem.rs`), a `// SAFETY:` comment on every block, one unsafe operation per block, and a safe public API that validates every range. Do not use `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`, slice indexing (`buf[i]` -> `.get()`), or unchecked arithmetic (`+`/`-`/`*` -> `checked_*` / `saturating_*`).

## Testing & Verification

- Prefer fast, engine-free unit tests in `wasmos-kernel` (`VecGuestMem`, `TestSyscallEnv`, `FakeClock`, `MockTransport`).
- Put end-to-end Wasm execution tests in `crates/vm/tests/`. Keep committed binary fixtures in `crates/kernel/tests/fixtures/`.
- Run all CI checks locally before finishing:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path crates/wpkg/Cargo.toml --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo test --manifest-path crates/wpkg/Cargo.toml --all-targets
python3 scripts/check-fixtures.py
cargo build --workspace --bins
python3 tests/conformance/runner.py --wasmos target/debug/wasmos
```

## Reference Docs

- `docs/abi.md` — `wasm64-submilli-linux-musl` ABI v2 specification
- `docs/arch.md` — Kernel, VM, VFS, memory, networking, and security architecture
- `docs/arch-plan.md` — Milestone roadmap and engineering rules
