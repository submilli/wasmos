# Kernel Architecture, Memory Accounting & Security Invariants

`wasmos` runs its Linux application kernel natively in **`async` Rust** on the host side of the Wasmtime boundary. Moving the kernel out of `wasm32` removes double-sandboxing overhead and lets `wali.SYS_*` syscalls `.await` directly on async Rust primitives, **which raises the bar on memory accounting, isolation, and panic-freedom**.

Every crate in `wasmos` must uphold the invariants below from day one.

---

## 1. One OS = One `wasmtime::Store`

A running `wasmos` container/OS instance maps 1-to-1 to a single `wasmtime::Store<KernelState>`:

- **Process Address Spaces stay inside Wasmtime:** Every guest process's address space is a safe `wasmtime::Memory` (`memory64`) owned by the OS's single `Store`. We do not rely on `unsafe` host `mmap(MAP_FIXED)` tricks over raw pointers.
- **Threads Share Process Memory Natively:** Because all threads of all processes in an OS live inside the same `Store`, `clone(CLONE_VM)` pthreads simply instantiate the module against the process's existing `wasmtime::Memory` and `wasmtime::Table`.
- **Async Fiber Execution in One `Store`:** Core Wasm `wali.SYS_*` imports use async host fibers (`Config::async_support(true)` + epoch interruption). To multiplex multiple concurrent suspended guest fibers inside one `Store` cleanly (just as Wasmtime's internal `component-model-async` fiber scheduler already does), we will either adapt/fork Wasmtime to expose Core Wasm concurrent fiber calls on a single `Store` or schedule fiber turns cooperatively at the `Store` boundary.
- **Atomic Teardown:** Dropping the `Store` reclaims every guest memory, table, module instance, fiber stack, and kernel state for that OS instance at once.

---

## 2. Unified Memory Accounting & Resource Limits

When a kernel runs in native Rust, limiting Wasm linear memory alone is not enough—untrusted guests can also cause kernel-side Rust allocations (`tmpfs` files, pipe ring buffers, queued real-time signals, `argv`/`envp` vectors, VMA region maps, `epoll` interest sets, directory snapshots).

`wasmos` enforces a **unified per-OS `MemoryBudget`**:

1. **Wasmtime `ResourceLimiterAsync`:** Attached to the OS `Store` (`store.limiter_async(...)`), bounding total linear memory bytes across all live/pooled process `memory64` slots, function table elements, and instance counts.
2. **Kernel Heap Accounting (`BudgetGuard`):** Every guest-driven kernel allocation (buffers, `tmpfs` pages, pipes, IPC queues, process/fd metadata) reserves bytes from the same OS `MemoryBudget` **before** allocating, using fallible `try_reserve` APIs.
3. **Graceful Failure (`ENOMEM`), Never Host OOM:** Exceeding either a per-process `rlimit` or the OS `MemoryBudget` returns `Err(Errno::ENOMEM)` (or triggers an in-OS OOM termination of the offending guest process)—never aborting the host Rust process.

---

## 3. Zero-Panic & Memory-Safety Rules

A panic or memory-safety bug in the native Rust kernel is a host denial-of-service or sandbox escape vector.

### Mandatory Compiler & Clippy Lints (Workspace-Wide)
- **`#![forbid(unsafe_code)]`** in `wasmos-abi`, `wasmos-kernel`, and `wasmos-vfs`. Any unavoidable FFI (if ever required outside Wasmtime's safe API) must live in a tiny, isolated, explicitly reviewed crate.
- **No panicking primitives (`deny`):**
  - `clippy::unwrap_used`
  - `clippy::expect_used`
  - `clippy::panic`
  - `clippy::todo`
  - `clippy::unimplemented`
  - `clippy::unreachable`
  - `clippy::indexing_slicing` (use `.get()` / `.get_mut()` returning `Option` -> `Result<_, Errno>`)
  - `clippy::arithmetic_side_effects` (use `checked_add`, `checked_sub`, `checked_mul`, or `saturating_*` on all guest-supplied sizes, offsets, and addresses)
- **Fallible Guest Memory Access (`GuestPtr`):**
  - Guest `u64` pointers are never cast to host pointers or Rust references.
  - All guest memory transfers go through checked `wasmtime::Memory::read` / `Memory::write` helpers that validate address arithmetic overflow, VMA permissions, and bounds, returning `Err(Errno::EFAULT)` on failure.

---

## 4. Capability-Based Host Isolation

The OS kernel has **zero ambient host authority**:
- Host filesystems are inaccessible unless explicitly mounted through a capability-confined handle (`cap-std`), with chroot-style symlink containment inside the guest VFS.
- Host networking (`AF_INET` / `AF_INET6`) is disabled by default (`EACCES`) unless explicitly granted by an embedder policy; in-OS `AF_UNIX` sockets and loopback stay strictly inside the `Store`.
- Clocks and entropy pass through explicit trait providers so tests can run deterministically and bound host calls.
