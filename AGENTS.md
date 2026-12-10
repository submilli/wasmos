# AGENTS.md

Guidelines for keeping `wasmos` modular, SOLID, and within strict crate boundaries.

## Crate Boundaries

Dependency flow: `wasmos-abi` -> `wasmos-kernel` -> `{wasmos-vm, wasmos-oci}` -> `wasmos-cli`. `wasmos-hostmem`, `wasmos-cwasm` and `wasmos-rv64-aot` are leaves that only `wasmos-vm` depends on (`wasmos-rv64-aot` itself depends on `wasmos-abi` and `wasmos-rv64`). `wasmos-rv64` depends on nothing; `wasmos-vm` depends on it for the interpreter and `wasmos-rv64-aot` for the decoder.

- `crates/abi` (`wasmos-abi`): ABI v2 constants, `Errno`, wire codecs (`wire.rs`), and generated `syscalls.rs`. Zero runtime dependencies.
- `crates/kernel` (`wasmos-kernel`): **100% engine-free** Linux-compatible kernel (`vfs/`, `net/`, `fd/`, `tty/`, `signal/`, `ipc/`, `mm.rs`, `sync.rs`, `syscall/`). **Never** add `wasmtime`, HTTP (`ureq`), or archive (`tar`, `flate2`, `zstd`) dependencies here.
- `crates/vm` (`wasmos-vm`): The Wasmtime execution layer and the embedder's API (`Host::create_os(OsConfig)` -> `Os::start()` -> `OsHandle::wait()`: `os.rs`, `os_config.rs`, `os_handle.rs`; then `scheduler.rs`, `loader.rs`, `linker.rs`, `memory.rs`, `guest_mem.rs`, `dylink/`, `lifecycle/`, `dyncall/`). Adapts Wasmtime onto `wasmos-kernel` via `CallerSyscallEnv`. Only `wasmos-vm`, `wasmos-cwasm` and `wasmos-hostmem` may depend on `wasmtime`; `wasmos-rv64-aot` may depend on the compiler-side crates `wasmtime-environ` and `wasmtime-internal-cranelift` only. A process memory has pages host code cannot touch, so guest memory is read and written **only** through `ProcMem` / `GuestView` in `guest_mem.rs`, which ask the permission table first. **Never** call `Memory::data`, `data_mut`, `read` or `write` anywhere else: a miss is a host crash, not an error.
- `crates/hostmem` (`wasmos-hostmem`): The **one** crate where `unsafe` is allowed. Host address-space reservations, page commit/protect/decommit, and the per-page permission table (`reservation.rs`, `layout.rs`, `backing.rs`, `sys/`), plus the Wasmtime `MemoryCreator` behind the optional `wasmtime` feature (`creator.rs`). A shared object can be a host file (`SharedObject::from_file`), whose pages can end under a mapping: the crate's own accesses survive that through a `SIGBUS` handler (`sys/fault.rs`, `heal.rs`; `docs/arch.md` §11.5), so take `lock_data()` in every new data access, and answer the engine through `Reservation::host_may_touch`. No kernel policy, no dependency on other workspace crates. **Never** make `wasmos-kernel` depend on it.
- `crates/rv64` (`wasmos-rv64`): The RISC-V instruction set, once: the RV64GC decoder (`decode/`) and the interpreter for code a guest writes into executable memory (`cpu.rs`, `bus.rs`, `interp/`; `docs/arch.md` §8.4). No dependencies; no engine, no kernel. The translator and the interpreter execute the same instructions: add one to `decode::Op` and give it a meaning in both `interp::execute` and `Lower::inst` (`crates/rv64-aot/src/lower/ops.rs`). Those two matches on `Op` have no wildcard arm, so leaving an instruction out of either does not compile. **Never** add a `_ =>` arm to them. The interpreter reaches guest memory only through the `Bus` trait and never calls back into its caller: it returns an `Event`. What binds it to a process is `crates/vm/src/dyncall/` (`docs/abi.md` §12): the bridge convention between Wasm signatures and registers (`bridge.rs`, engine-free), the `Bus` over `ProcMem` (`bus.rs`), calls from RV64 code to function-table entries (`callout.rs`), signal handlers for the code (`signals.rs`), what a frame saves to the fork frame buffer and takes back when its thread unwinds and rewinds (`record.rs`, engine-free; `fork.rs`), and the loop that handles each `Event`, `ecall` included (`mod.rs`). Anything that needs the engine, the kernel or the scheduler goes there, not into `wasmos-rv64`. Code the interpreter ran for long is translated (`docs/arch.md` §8.13): the interpreter counts (`interp/heat.rs`) and returns `Event::Hot`, `wasmos-rv64-aot` finds and lowers the region (`region.rs`, `lower/region.rs`), and `crates/vm/src/dyncall/tier.rs` with `crates/vm/src/rv64_tier.rs` compiles it, keeps the process's table of regions and runs it. A region is called with the host address of a `Cpu`, which the engine does not check: **never** put a region's function where guest code can call it, and change `Cpu`'s fields only together with `Cpu::LAYOUT`.
- `crates/rv64-aot` (`wasmos-rv64-aot`): Ahead-of-time translator from `linux/riscv64` ELF files to Cranelift IR (`elf.rs`, `elf/`, `program.rs`, `jumptable.rs`, `flow.rs`, `tables.rs`, `lower/`, `envelope.rs`, `link.rs`, `compile.rs`; `docs/arch.md` §8.12 and §8.14, `docs/abi.md` §16). `translate()` takes an executable and `translate_object()` a file a dynamic linker maps (a shared library, the linker itself); each returns a module description plus a source of function bodies, and `crates/vm/src/rv64.rs` hands both to the engine. The translator links nothing: the program's own dynamic linker does, and `crates/vm/src/rv64_link.rs` binds the modules of a process by the names in `link.rs`. An object runs at any address, so every address its code derives from its own position goes through `Lower::addr`. The input file is untrusted: bound every size taken from it and return `Error`, never panic. It never runs code, so **never** add the `wasmtime` runtime crate, and keep RISC-V knowledge out of the Wasmtime patches (`patches/`): the fork only gets generic hooks. It also translates regions of code a guest generated, for the tier of §8.13 (`region.rs`, `lower/region.rs`): the same lowering, with the registers in a hart instead of globals. It decodes with `wasmos_rv64::decode`. Anything that changes the generated code, the decoder included, is picked up by the cache fingerprint in `build.rs` automatically.
- `crates/oci` (`wasmos-oci`): OCI image store, layer whiteouts, and registry client (`RegistryTransport`).
- `crates/cli` (`wasmos-cli`): Thin `wasmos` CLI (`main.rs`, `args.rs`, `commands.rs`, `terminal.rs`). Keep runtime, kernel, and OCI internals out of the CLI.
- `crates/wpkg` (standalone crate, excluded from workspace): Package manager (`model.rs`, `db.rs`, `archive.rs`, `oci.rs`, `transport.rs`, `ops.rs`).

## Structure & SOLID Rules

1. **File size cap**: Keep every hand-written `.rs` file (`src/` and `tests/`) **under 500 LOC**. CI enforces a hard `<= 550` LOC limit (excluding generated `crates/abi/src/syscalls.rs`) in `crates/vm/tests/architecture_guards.rs`. Split growing files by responsibility instead of accumulating god-files.
2. **Invert host dependencies**: Access guest memory, clocks, randomness, host filesystems, host sockets, and registries through traits (`GuestMemory`, `SyscallEnv`, `Clock`, `Entropy`, `HostFs`, `HostNetProvider`, `RegistryTransport`) so unit tests run deterministically in-memory without host network sockets.
3. **Extend cleanly**:
   - File-descriptor readiness/stat/close behavior belongs in `FdOps` (`crates/kernel/src/fd/ops.rs`).
   - Anything that makes a host file shorter goes through `StdHostFs` (`crates/kernel/src/vfs/host_fs_map.rs`), which refuses while the file is mapped (`ETXTBSY`): a shrinking mapped file is a host fault, and on macOS can hang the process. **Never** truncate a bind-mounted file any other way.
   - Anything that maps, unmaps or reprotects guest memory carries the change into page protection through `GuestMem::protect_pages` / `discard_pages`, or `AddressSpace::mirror_range` (`crates/kernel/src/mm/mirror.rs`). A page under no VMA holds nothing; do not zero ranges by hand.
   - A mapping call (`mmap`, `munmap`, `mprotect`, `madvise`, `mremap`, `msync`) is dispatched through `crates/kernel/src/syscall/small_pages.rs`, which serves a process with 4 KiB pages (a dynamically linked RISC-V program, `docs/arch.md` §6.6) in whole kernel pages and passes any other process straight to `syscall/mm.rs`. Everything below it works in 64 KiB pages; do not teach `mm/` a second page size.
   - Time and random bytes a guest sees come from `KernelState::clock` and `KernelState::entropy` (`docs/arch.md` §5.4), never from `Instant::now`, `SystemTime::now` or `getrandom`. The host's providers are `HostClock` and `HostEntropy` in `crates/vm/src/host_caps.rs`; `crates/vm/tests/architecture_guards_caps.rs` lists the few VM files that read host time for their own bookkeeping.
   - Syscalls belong in domain modules under `crates/kernel/src/syscall/` over `&mut dyn SyscallEnv`, dispatched via `wasmos_abi::syscalls::nr::*` constants (never raw syscall numbers) and `wasmos_abi::wire` (`AbiEncode` / `AbiDecode`).
4. **Safety & lints (`Cargo.toml`)**: `#![forbid(unsafe_code)]` everywhere except `wasmos-hostmem`, which follows the `unsafe` policy at the top of `crates/hostmem/src/lib.rs`: `unsafe` only in the modules listed there (the list is mirrored in `crates/vm/tests/architecture_guards_hostmem.rs`), a `// SAFETY:` comment on every block, one unsafe operation per block, and a safe public API that validates every range. Do not use `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`, slice indexing (`buf[i]` -> `.get()`), or unchecked arithmetic (`+`/`-`/`*` -> `checked_*` / `saturating_*`).

## Testing & Verification

- Prefer fast, engine-free unit tests in `wasmos-kernel` (`VecGuestMem`, `TestSyscallEnv`, `FakeClock`, `MockTransport`).
- Put end-to-end Wasm execution tests in `crates/vm/tests/`. Keep committed binary fixtures in `crates/kernel/tests/fixtures/`, each recorded in `manifest.json` (`.wasm`/`.so` are rebuilt by `scripts/rebuild-fixtures.py`, the RISC-V `rv64/*.elf` by `rv64/build.sh`).
- `dev` and `test` builds carry no debug info (`[profile.dev] debug = false` in both `Cargo.toml`s): it made up most of a `target/` directory that grew past 100 GB. Leave it off. When a specific problem needs line numbers or a debugger, set `CARGO_PROFILE_DEV_DEBUG=line-tables-only` (or `true`) for that run instead of changing the profile, and `cargo clean` afterwards.
- Run all CI checks locally before finishing:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path crates/wpkg/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo test --manifest-path crates/wpkg/Cargo.toml --all-targets
cargo test --manifest-path fuzz/Cargo.toml --lib
python3 scripts/check-fixtures.py
cargo build --workspace --bins
python3 tests/conformance/runner.py --wasmos target/debug/wasmos
```

## Reference Docs

- `docs/abi.md` — `wasm64-submilli-linux-musl` ABI v2 specification
- `docs/arch.md` — Kernel, VM, VFS, memory, networking, and security architecture
- `docs/arch-plan.md` — Milestone roadmap and engineering rules
