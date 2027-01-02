# WasmOS architecture

Status: target architecture, written 2026-11-28. It is not implemented yet; [`arch-plan.md`](arch-plan.md) lists the work that gets there. Where this document disagrees with `abi.md`, this document wins until it is rewritten (plan item M0-01).

Claims marked **[E*n*]** were checked by experiment and are listed in [Appendix A](#appendix-a-evidence). WasmOS was designed and first built on a patched Wasmtime 49.0.6, and the experiments were run on it. Since SUB-2938 everything runs on our own engine (`crates/wasm-compile`, `crates/wasm-engine`; [`wasm-engine.md`](wasm-engine.md)), which is built to keep what those experiments showed the design needs ([section 15](#15-the-engine)). Where this document says "the engine" it means that one.

| Topic | Section |
|---|---|
| One Store per process | [3](#3-one-store-per-process) |
| vCPUs and scheduling | [4](#4-vcpus-and-scheduling) |
| Kernel structure and the syscall path | [5](#5-kernel-structure-and-the-syscall-path) |
| Memory model and the memory limit | [6](#6-memory) |
| Fork, exec and spawn | [7](#7-fork-exec-and-spawn) |
| Dynamic code, RISC-V, fork under JIT frames | [8](#8-dynamic-code-rv64) |
| `linux/riscv64` executables, translated ahead of time | [8.12](#812-whole-risc-v-executables-translated-ahead-of-time) |
| Dynamically linked `linux/riscv64` executables | [8.14](#814-dynamically-linked-risc-v-executables) |
| Threads, futex, atomics | [9](#9-threads) |
| Signals | [10](#10-signals) |
| Shared memory | [11](#11-shared-memory) |
| The OS | [12](#12-the-os) |
| Daemon and multiple OSes | [13](#13-the-host-daemon-and-multiple-oses) |
| Images: store, pulls, limits | [13.6](#136-the-image-store) |
| ABI v2 | [14](#14-abi-v2) |

---

## 1. The model in one page

```
Host (one host process, e.g. the daemon)
├─ Engine            compiled modules, epoch ticker; shared by every OS
├─ worker pool       host threads; shared by every OS
├─ OS #1             kernel state behind one lock, memory budget, N vCPUs
│  ├─ process 1      one Store of the engine: linear memory, instances, table
│  │  ├─ thread 1    a thread of the engine inside that Store
│  │  └─ thread 7    a thread of the engine inside that Store
│  └─ process 12     another Store
└─ OS #2 …
```

| Term | Meaning |
|---|---|
| **Host** | The embedding runtime object. One per host process. Owns the `Engine`, the epoch ticker, the module cache and the worker pool. |
| **OS** | One guest operating system instance: a kernel state object, a memory budget, a vCPU count, a set of host capabilities, and the Stores of its processes. It is a Rust object, not an engine and not a host process. |
| **Process** | A guest process. Kernel side: pid, address-space description, file descriptors, signal dispositions. VM side: exactly one `Store` of the engine holding its linear memory and instances. |
| **Thread** | A guest thread. Kernel side: tid, signal mask, wait state. VM side: a `Thread` of the engine in its process's Store, with a stack of its own that suspends and resumes on any host thread. This document also calls it a fiber. |
| **vCPU** | A scheduling slot owned by an OS. An OS with N vCPUs runs at most N of its processes at the same instant. |
| **Process VM** | The VM-side half of a process: the Store and everything in it. It is the unit the scheduler parks, queues and hands to a vCPU. |

The decisions the rest of the document elaborates:

1. **One Store per process.** A Store is the engine's unit of ownership and reclamation (it frees nothing while it lives, and everything when it is dropped), so it maps to the thing whose death must free memory.
2. **Kernel state lives outside every Store**, in the OS object, behind one lock per OS.
3. **A vCPU is the right to execute.** The kernel owns scheduling completely; the engine has no scheduler and no host threads of its own.
4. **Threads of one process do not run in parallel.** They are preemptively scheduled fibers in one Store. Processes run in parallel.
5. **The kernel owns each process's address space**: sparse, page-protected, charged to the OS budget when mapped.
6. **An OS that exceeds its memory limit is ended as a whole.** There is no init inside it to supervise a partial kill. The host and other OSes are never affected.
7. **`fork` is stack unwind/rewind plus a copy into a new Store.** `posix_spawn` is a direct syscall with no unwinding.
8. **Dynamic code is RV64GCV, executed by a memory-safe interpreter**, entered through a gate on indirect calls. A whole statically linked `linux/riscv64` executable is not interpreted: it is translated ahead of time into a module and runs as compiled code.
9. **Signal handlers run purely inside Wasm.** The kernel never calls a guest handler from host code.
10. **Shared memory is host page aliasing** between process memories, through one small `unsafe` crate.
11. **ABI v2** carries the guest-visible parts of the above, and has one source of truth in this repository.

## 2. Invariants

Reviewers should be able to check a change against these.

| # | Invariant |
|---|---|
| I1 | **No guest action crashes, aborts or hangs the host process.** That includes host stack overflow, host page faults, panics and unbounded host allocation. |
| I2 | **A failure in one OS does not affect another OS** in the same host process. |
| I3 | **A fault in one process does not end its OS.** A trap becomes a signal for that process. |
| I4 | **The kernel crate depends on neither the engine nor host I/O.** Engine access goes through the VM layer; host access goes through capability traits. |
| I5 | **The kernel lock is never held while guest code runs or across a suspension.** |
| I6 | **Kernel code never holds a reference into guest memory.** It copies in and copies out through `GuestMem`. |
| I7 | **Everything a guest can make the host allocate is charged to the OS budget or bounded by a fixed limit.** |
| I8 | **Host memory does not grow with the number of processes an OS has ever run.** Process exit and exec return everything. |
| I9 | **`unsafe` exists only in the `hostmem` crate, in the engine's three modules for it (`sys/`, `stack/` and `entry.rs` of `crates/wasm-engine`; [`wasm-engine.md`](wasm-engine.md) §8) and at the foreign boundary of `libwasmos` (`crates/ffi/src/c_api.rs`, `napi_api.rs`).** No dependency is patched. |
| I10 | **Host objects that back guest mappings never shrink while mapped.** A host fault in host code is fatal, so it must be unreachable. A mapped host file is the one such object the kernel does not own: the kernel never makes it shorter, and `hostmem` survives the fault if something else does ([11.5](#115-files)). |
| I11 | **The ABI has one source of truth**: the `abi` crate in this repository. |
| I12 | **Time and entropy come from providers** chosen by the embedder, never from ambient host calls in the kernel. |

## 3. One Store per process

### 3.1 Why

A Store frees nothing while it lives: not an instance, not a table, not a memory ([`wasm-engine.md`](wasm-engine.md) §4.3). That is what makes the addresses in compiled code valid, and it was as true of Wasmtime, on which this was first built. Before this architecture every process of an OS shared one Store, so each fork and exec left instances behind. The OS died after about 3,300 commands when it reached Wasmtime's default cap of 10,000 instances, and host memory grew by roughly 100 KB per command outside the budget until then.

With a Store per process, exit and exec drop the Store and everything in it:

- Creating a Store and a memory, instantiating static busybox, and dropping it all cost about 45 µs **[E6]**.
- Host memory stayed flat over 20,000 such cycles **[E6]**.
- The same work in one Store grew 11–18 KiB per instance and returned nothing until the Store dropped **[E6]**.

These three were measured on Wasmtime ([Appendix A](#appendix-a-evidence)), at its API. On the engine the cycle is measured as a guest makes it, which is more than those three steps: the leak gate (`crates/vm/tests/leak_gate.rs`, a release build on Apple silicon) runs 100,000 cycles of `fork`, `exec` of a static program, exit and `wait` in 14.5 to 16.8 s, about 150 µs each with the kernel's part, where the last build on Wasmtime took 16.5 s; host memory grew by 0.7 to 1.2 MiB over them, against a limit of 8. An engine Store frees nothing while it lives, by design ([`wasm-engine.md`](wasm-engine.md) §4.3), so the third holds as it did.

Alternatives considered and rejected:

| Alternative | Why not |
|---|---|
| One Store per OS (today) | No reclamation, no parallelism. |
| One Store per vCPU | Stores live as long as the OS, so nothing is reclaimed. Instances and suspended stacks cannot move between Stores, so load cannot be rebalanced. |
| One Store per thread | Needs Wasm `shared` memories for every process. See [Appendix B](#appendix-b-parallel-threads-are-not-part-of-this-architecture). |

### 3.2 What lives where

| Object | Owns | Lives from → to |
|---|---|---|
| Host | `Engine`, epoch ticker, module cache, worker pool, OS registry | host process start → exit |
| OS | kernel state and its lock, memory budget, run queue, vCPU loops, host capabilities | create → shutdown |
| Process (kernel) | pid, address-space description, signal dispositions, cwd, thread list | fork or spawn → reaped |
| Process VM | `Store`, linear memory, module instances, function table, the engine's threads, what is kept of generated code | spawn, fork or exec → exec or exit |
| Thread (kernel) | tid, fd table (shared under `CLONE_FILES`), signal mask and pending set, wait registration, robust list | clone → exit |

What the VM keeps with a Store (`StoreData`, which the engine holds as the Store's `data` and hands back to every host function) is small: a handle to the OS, the pid, the currently running tid, the Store's resource limiter, the process memory with its reservation, and what is kept of the code the process generated. No kernel state is stored in a Store. The Store also has one thread that is no guest's, made when it is first needed (`proc_store.rs`): instantiation runs on it, and so does every call the kernel makes in a process that no guest thread makes, with the globals copied to or from a guest thread where the call is for one (`Store::call_for`, `copy_own_globals_to`). When the image is loaded that thread becomes the process's first thread (`Store::first_thread`), with the globals loading left it: a process that never asks for a thread of the Store's own again has one stack and one block of thread-scoped globals, and the Store makes itself another only when something does ask, which after a process has started is always a call that gives it a guest thread's globals first.

### 3.3 Process VM lifecycle

- **Spawn and exec** build a new process VM: a new Store, a new linear memory, and the image instantiated into it.
- **Exec** builds the new VM completely before it tears down the old one. Any failure (bad binary, argument list too long, out of memory) is returned to the caller as an errno and the old image keeps running. After the swap, the old VM is dropped.
- **Fork** builds the child's VM from the parent's memory ([section 7](#7-fork-exec-and-spawn)).
- **Exit** of the last thread drops the VM. The kernel-side process stays as a zombie until reaped.

### 3.4 Instantiation

- `Engine` and `Module` are `Send + Sync`. The host functions behind the `linux.SYS_*` imports are made once for the Host's engine (`Linker` in `crates/vm/src/linker.rs`, each a `SharedFunc`) and shared by every process of every OS: a Store that uses one gets a handle to it and nothing else. A host function is handed the thread that called it (`Caller`), and finds its process through the Store's data.
- A process's memory is Store-owned: the engine asks the Store's memory provider for it (`ProcessMemories` in `proc_store.rs`, over `hostmem`; [6.2](#62-page-protection)). Imports are resolved per instantiation into an explicit list, in the module's order: host functions from the `Linker`, the memory from the process VM.
- Compiled modules are cached at the Host, keyed by content hash and engine configuration, so a binary compiles once for all OSes. The cache has a byte budget and evicts least recently used entries. An executable that is translated before it is compiled ([8.12](#812-whole-risc-v-executables-translated-ahead-of-time)) has the translator's fingerprint in its key as well.
- Compiled code is also kept on disk, as the engine's artifacts (`crates/vm/src/disk_store.rs`: `Module::save_to` writes one and `Module::load` maps its code without compiling, [`wasm-engine.md`](wasm-engine.md) §5.4), keyed by content hash and by `compute_engine_config_hash` (`crates/vm/src/host.rs`): a name no cache written on Wasmtime has, the version of `wasmos` and of the ABI, the task size, the engine's fingerprint (its build and every setting that changes compiled code) and what the kernel asks of the engine in every module it compiles (`validate::module_options`). A translated executable's key also has the translator's fingerprint (`wasmos_aarch64_aot::FINGERPRINT`, which `crates/aarch64-aot/build.rs` makes of that crate's sources, `wasmos-aarch64`'s and `wasmos-abi`'s). The directory of this format is `cwasm-v2`; nothing loads what Wasmtime compiled into `cwasm-v1`, and a file of another engine would be a miss in any case. A translated executable's names and debugging sections are kept beside its artifact ([13.9](#139-module-symbols)). The engine's trampolines are one more file of that directory (`trampolines.bin`, `crates/vm/src/disk_store.rs`; [`wasm-engine.md`](wasm-engine.md) §5.4): a Host loads it before it registers the kernel's 320 host functions and writes it again when the engine has compiled a trampoline the file does not have, which is after an OS loaded its first program and after one ended, so that the next Host of that cache compiles none. That directory holds native code the host loads as is, so it is trusted input: only the host may write it, no guest mount may ever expose it, and the daemon enforces its ownership, permissions, and size limit at start-up ([13.5](#135-the-daemon)).

### 3.5 The fault boundary

Two kinds of failure must never be confused:

| Kind | Examples | Result |
|---|---|---|
| **Guest fault** | a Wasm trap, a bad binary, an oversized argument list, a failed allocation | a signal or an errno for that process |
| **Kernel bug or host failure** | a broken kernel invariant, a panic, the engine returning an internal error | the OS ends with outcome `Faulted`; other OSes continue ([13.3](#133-failure-containment)) |

A Wasm trap terminates the faulting process with a signal. The Wasm stack is gone after a trap, so a handler for that signal cannot run; the default action always applies.

| Trap | Signal |
|---|---|
| memory out of bounds or protection fault, table out of bounds, null or mistyped indirect call, stack exhausted | `SIGSEGV` |
| `unreachable` | `SIGILL` |
| integer divide by zero, integer overflow, invalid float-to-int conversion | `SIGFPE` |
| misaligned atomic access | `SIGBUS` |
| `memory.atomic.wait` | `SIGILL` |
| uncaught Wasm exception | `SIGABRT` |

### 3.6 Bounded host stack

A guest must not be able to overflow the host stack its fiber runs on (I1).

Upstream Wasmtime gave each nested entry into Wasm from a host function on a fiber a fresh Wasm stack budget, measured from where the entry was made. With a budget of 128 MiB on a 256 MiB fiber stack, Wasm → host → Wasm recursion three entries deep could run off the end of the fiber stack, and Wasmtime aborted the process for that **[E9]**. A dynamically linked guest could drive it: a call across libraries through a function slot that is resolved late is such an entry.

The engine is built so that this cannot happen ([`wasm-engine.md`](wasm-engine.md) §6.2, §6.6):

- A thread has one stack limit, an address on its stack, and every entry into compiled code on the thread, however nested, is under it. The prologue of every compiled function compares with it and traps. The VM sets the limit so that compiled code and the host frames between its entries share half the stack (`Config::host_stack`, from `max_wasm_stack_for_fiber`).
- Host-to-Wasm nesting has a fixed depth cap, 128 (`Config::entry_depth`, `MAX_HOST_TO_WASM_ENTRY_DEPTH`). Exceeding it terminates the process with `SIGSEGV`, as running out of the shared budget does: both are the engine's trap `StackExhausted`.
- The other half of the stack is left for the host frames under the deepest compiled frame: one host call, which no guest can nest, and the engine's fault handler.

`crates/vm/tests/fault_boundary_lifecycle.rs` runs the recursion from a guest binary, with frames small enough to reach the depth cap and with frames deep enough to exhaust the budget first, and `crates/vm/tests/engine_safepoint_c.rs` shows the cap on an engine made with a depth of one. Each ends with `SIGSEGV` or the trap it is made from.

Remaining host-to-Wasm entries after this architecture: dynamic-link stubs, and an interpreter of generated code calling out to compiled code. Signal handlers no longer use one ([section 10](#10-signals)).

### 3.7 Per-Store limits

- Instance, table and memory count limits are set explicitly per process VM (`StoreResourceLimits`): the Store's limiter counts instances and tables (`StoreBudgetLimiter`, the engine's `Limiter`), and its memory provider refuses a memory past the limit.
- A thread costs its process no instance. All threads of a process run in the same instances, and what differs between them (the stack pointer, the TLS base, the kernel block, a translated program's register file) is in globals that have a value for each thread ([9.2](#92-thread-context)). A long-lived process that creates and destroys threads accumulates nothing (`crates/vm/tests/static_threads_churn.rs`).
- After fork, the parent re-enters its existing instance. Nothing is re-instantiated in the parent.
- Libraries loaded with `dlopen` stay until exec or exit. `dlclose` does not unload.
- So does the module of each file a RISC-V dynamic linker maps ([8.14](#814-dynamically-linked-risc-v-executables)): one instance and at least one table per file, out of the 1,024 of each that a process may hold.
- A translated region of generated code ([8.13](#813-generated-code-translated-when-hot), [8.16](#816-generated-aarch64-code)) is an instance too, and a Store never gives one back. Regions have a limit of their own, 4,096 for a process, which is only ever spent; past it, code stays on the interpreter.

## 4. vCPUs and scheduling

### 4.1 Definition

A vCPU is a loop owned by an OS. An OS with N vCPUs has exactly N such loops, so at most N of its process VMs execute at any instant. Everything else waits in the OS's run queue, using no host thread and no CPU.

The engine does not schedule anything. A Store executes only while kernel code is calling into it, and the epoch tick forces the guest to return control. The kernel therefore decides who runs, where, and for how long.

### 4.2 The loop

```rust
// One of these per vCPU. An OS with 2 vCPUs spawns exactly two.
async fn vcpu_loop(os: Arc<Os>) {
    loop {
        let mut vm = os.sched.next().await;        // a queued process VM; parks this vCPU if none
        let tid = vm.pick_thread();                // round robin over the process's runnable threads
        vm.store.set_epoch_deadline(os.slice_ticks);
        let step = vm.step(tid).await;             // runs until the thread blocks, exits, or the slice ends
        os.after_step(vm, tid, step);              // requeue, park, exit, or perform fork/exec/clone
    }
}
```

- The vCPU loops are tasks on the Host's worker pool. A process VM is `Send` and may run its next slice on a different host thread **[E5]**.
- A process VM is in exactly one of three states: **parked** (no runnable thread), **queued**, or **running** on one vCPU.
- Because a process VM is held by one vCPU at a time, the threads of one process never run in parallel.

### 4.3 Blocking and waking

A thread is `Running`, `Runnable`, `Blocked` on a wait queue, `Stopped`, or `Dead`.

1. A syscall that must wait registers the thread on a wait queue and marks it `Blocked`, under the kernel lock.
2. The handler returns, the lock is released, and the fiber suspends. The step returns to the vCPU loop.
3. A wake (from another vCPU, a timer, or a host event) takes the lock, marks the thread `Runnable`, and queues the process VM if it is parked. If the VM is currently running, it is flagged so the vCPU that holds it requeues it after the step.
4. When the thread next runs, the handler is called again from the start and re-evaluates. Handlers are restartable by construction.

This ordering leaves no window for a lost wakeup: registration happens under the lock before the thread can be observed as blocked, and a wake that arrives while the VM is still running is recorded, not dropped.

Wait queues are per object (pipe, socket, futex key, child-exit, timer). There is no global scan of all threads.

### 4.4 The kernel lock

Each OS has one lock around its kernel state.

- A syscall handler is a plain synchronous function that receives the locked kernel. It cannot suspend, so it cannot hold the lock across a suspension (I5).
- Guest code runs outside the lock.
- Operations that can block the host thread, such as file I/O on a host mount, run outside the lock: the handler resolves a handle under the lock, the I/O happens after release, and the result is committed under the lock.
- One lock per OS means OSes never contend with each other.

The kernel is therefore exactly as single-threaded as it is today: one syscall section runs at a time per OS, and sections interleave at the same points where fibers suspend today. Finer-grained locking is a later optimisation driven by measurement.

### 4.5 Time slices and preemption

- One ticker thread per Host increments the engine epoch at a fixed tick (1–2 ms).
- Before each step the vCPU gives the thread a deadline of the slice length (`Thread::yield_after`). Compiled code has a safepoint at function entries and loop headers, where it compares the engine's clock with a word of its thread ([`wasm-engine.md`](wasm-engine.md) §3.7), and the thread yields at the first one after the deadline has passed.
- Host code that runs for long on behalf of a guest must cooperate. The RV64 interpreter counts instructions and yields on the same schedule ([section 8.6](#86-preemption-signals-and-blocking)).
- Epoch-preempted guests resume correctly on other host threads: a compute loop ran as 435 slices on 435 different host threads **[E5]**.

### 4.6 Timers and host events

- Each OS has a timer heap. One task sleeps until the earliest deadline and wakes the affected threads.
- Host events (console input, window size, socket readiness, signals from the embedder) take the kernel lock briefly, update state and wake waiters. Console input and output are bounded streams whose embedder ends wake the guests through the OS's wake queue ([5.5](#55-terminals)); window size and signals are events that do not wait behind them.

### 4.7 Fairness

The first policy is round robin over queued processes, and round robin over runnable threads inside a process. A process with many runnable threads gets the same share as a single-threaded one, which is consistent with its threads not running in parallel. Priorities, weights and a CPU quota per OS can be added in the scheduler without touching anything else.

### 4.8 Idle and deadlock

- A vCPU with nothing to run parks until the run queue is notified.
- If every thread is blocked, no timer is armed, and no host event source is attached, the OS can never make progress. It ends with outcome `Deadlocked`. It does not report success.

### 4.9 What the guest sees

The vCPU count is reported consistently in `sched_getaffinity`, `nproc`, `/proc/cpuinfo`, `/proc/stat` and the cgroup-style `cpu.max` file.

## 5. Kernel structure and the syscall path

### 5.1 Crates

```
crates/
  abi/       ABI v2 source of truth: syscall table and its generator, errno, flags,
             struct layouts, kernel block, target header
  kernel/    the OS kernel. No dependency on the engine, no host I/O.
             task/ sched/ mm/ fs/ net/ signal/ futex/ tty/ time/ budget/ syscall/
  vm/        the layer on the engine: Host, process VMs, loader, fork/exec, dynamic-link
             runtime, vCPU loops, the GuestMem implementation, the AArch64 glue, and the
             host's side of the kernel's capabilities (host_caps.rs, host_fs/, host_net/)
  wasm-compile/  the engine's compile half: module model, validation, translation to
             Cranelift IR, compilation, linking (15). No unsafe; never runs what it makes.
  wasm-engine/   the engine's runtime half: stores, threads, the fault handler, the code
             cache (15). Depends on wasm-compile and on nothing else of the workspace.
  aarch64/   the A64 decoder, the Advanced SIMD unit and the executor (8.15), which is also
             the interpreter of generated AArch64 code, with its decode cache and heat
             counters (8.16). Pure; no engine, no kernel, no dependencies.
  aarch64-aot/  ahead-of-time translator for linux/aarch64 executables and the objects
             their dynamic linker maps (8.15), and of hot regions of generated AArch64
             code (8.16). Depends on abi, aarch64 and the engine's compile half only.
  hostmem/   the kernel's side's only unsafe crate: address-space reservations, page
             protection, shared mappings, race-tolerant copies, and the engine's memory
             provider (feature engine)
  oci/       image store and registry client: layer unpacking, archives, HTTP (13.6).
             The only crate with HTTP, tar or compression dependencies.
  daemon/    wasmosd
  cli/
tests/conformance/
```

`kernel` not depending on the engine is enforced by Cargo, and who may depend on whom by `crates/vm/tests/architecture_guards_deps.rs` on the resolved dependency graph: no crate of the workspace depends on a `wasmtime*` crate, and nothing is patched or vendored. `kernel` not touching the host is enforced by clippy: `crates/kernel/clippy.toml` bans every way to reach the host's files by name (`std::path`, `std::fs` but the `File` a shared mapping is handed), its sockets (`std::net`'s sockets and name lookup, Unix sockets), its processes (`std::process`), its environment (`std::env`), its time (`Instant::now`, `SystemTime::now`) and its standard streams (`std::io::stdin`/`stdout`/`stderr`, `println!` and the rest). `crates/kernel/src/lib.rs` denies those lints outside tests and CI runs clippy with `-D warnings`, so a kernel that reaches the host does not pass CI; a test may make a host file to map or time itself. The one exception in the kernel's code says why where it is (`FakeClock`'s anchor), and `crates/vm/tests/architecture_guards_authority.rs` keeps the configuration, the denial and the CI step in place. What a lint cannot see, a dependency or a Tokio feature, the guards of [5.4](#54-host-capabilities) check.

### 5.2 A syscall

```
guest calls linux.SYS_read
  → vm: host import on the guest thread's fiber
      loop {
        outcome = { lock kernel; handler(&mut kernel, ctx); unlock }
        Done(v)       → return v to the guest
        Block         → suspend the fiber; when resumed, loop
        Control(req)  → suspend; the vCPU loop performs req (fork, exec, clone, exit, dlopen)
      }
```

- A handler receives a `SyscallCtx`: the locked kernel, the calling thread's identity, and a `GuestMem` for the caller's address space.
- A handler returns `Done`, `Block`, or a `Control` request. Operations that need the engine (creating a Store, instantiating, switching images) are `Control` requests carried out by the VM layer.
- Handlers have no type of the engine's in their signatures, so they can be called in unit tests with a byte-vector memory.

### 5.3 `GuestMem`

The only way kernel code touches guest memory.

- It offers bounded copy-in and copy-out, typed reads and writes of ABI structs, bounded C-string reads, and atomic 32-bit load and compare-exchange for futex.
- It never hands out a slice or reference into guest memory (I6).
- Every access is checked against the address space's page permissions first. An unmapped or protected address yields `EFAULT`, never a host fault. The check is made against the permission table of the process memory ([6.2](#62-page-protection)), which is what the host really grants.
- An address in the null page is `EFAULT` for the kernel, whatever a guest load may read there.
- The kernel's own work on a mapping does not depend on the protection the guest gave it: writing a shared file mapping back, moving a mapping in `mremap`, and copying it in `fork` all work on `PROT_NONE` pages.
- Sizes read from the guest are capped before any allocation.

### 5.4 Host capabilities

The kernel reaches the host only through traits the embedder supplies when it creates an OS:

| Capability | Provides | Default |
|---|---|---|
| `HostDir`, `HostFile` | the open directory a mount is rooted at, and the open files and directories under it | none; mounts are explicit, each an open directory |
| `HostNet` + `NetPolicy` | outbound and inbound sockets, decided per destination | deny all |
| `Clock` | monotonic and wall time | host clock |
| `Entropy` | random bytes | host CSPRNG |
| `Console` | bounded stdin, stdout and stderr streams, window size | none |

Time and entropy are `OsConfig::clock` and `OsConfig::entropy`. Every time a guest sees comes from the clock: `clock_gettime` and `gettimeofday`, sleeps, timeouts and timers, file times on the overlay, `/proc/uptime` and `btime`, process start times, CPU time, and `rdtime` in RV64 code. Every random byte comes from the entropy source: `getrandom`, `/dev/urandom` and `/dev/random`, and `AT_RANDOM` of every process loaded. The kernel crate has the traits and the deterministic providers, `FakeClock` (time moves only when a test advances it) and `DeterministicEntropy` (a seeded stream), and reads neither the host's clocks nor its random numbers; the host's are `HostClock` and `HostEntropy` (`crates/vm/src/host_caps.rs`), the defaults. A VFS outside an OS has a stopped clock until the OS gives it its own. Deadlines are host `Instant`s from `Clock::now_instant`: a clock either moves with the host's, so the timer task sleeps until the deadline, or wakes the timer task through `Clock::advance_notify` when it moves, as `FakeClock` does. A `HostClock` counts monotonic time from when it was made, so each OS needs its own. `crates/vm/tests/architecture_guards_caps.rs` keeps host time and randomness out of the kernel, and out of the VM layer except the providers and the host's own bookkeeping (lock and compile timings, the epoch ticker, the age of cached modules), none of which a guest sees.

Host files are `OsConfig::mounts` ([12.5](#125-the-filesystem-namespace)). The kernel crate has the traits `HostDir` and `HostFile` and an in-memory filesystem for tests (`MemHostFs`, and `HostProbe`, which records what is asked of it and can hold an operation up or fail it); it has no host path type and opens nothing. The host's implementation is `crates/vm/src/host_fs/`. The same guard keeps host paths and `std::fs` out of the kernel, but for the `File` a shared mapping maps, which it is handed ([11.5](#115-files)).

Host sockets are `OsConfig::host_net`, and what the OS may do with them is `OsConfig::net` ([12.6](#126-the-network-namespace)). The kernel crate has the traits (`HostNet`, which gives a `HostTcpStream`, a `HostTcpListener`, a `HostUdpSocket` or a `HostEchoSocket`; `crates/kernel/src/net/host_net.rs`), the policy (`NetPolicy`, `net/policy.rs`), a provider with no network at all (`NoHostNet`, what an OS built without one has) and an in-memory network for tests (`MemHostNet`, which records every address it is asked for and plays the peers). It names no socket type of `std` or Tokio, and its Tokio is built without them. The host's implementation is `TokioHostNet` (`crates/vm/src/host_net/`), the default. An OS on a virtual network is given a port of the network's switch instead ([12.8](#128-virtual-networks)). The same guard keeps host sockets out of the kernel.

### 5.5 Terminals

There are two kinds of terminal, and both run the one line discipline in `crates/kernel/src/tty/mod.rs` (`Tty`: termios, canonical editing, echo, `ISIG`, `ICRNL`, `OPOST`/`ONLCR`, window size, session and foreground group).

- **The console** is the OS's `Console` capability (`OsConfig::console`; `crates/kernel/src/console/`). With `Console::tty` it is one terminal, `/dev/console`, `/dev/pts/0`, and `/dev/tty` for a session without a pseudo-terminal, and descriptors 0, 1 and 2 of the main process are all of it; without, they are a pipe holding `Console::stdin` and two captures, which `RunOutput` returns when the OS ends.
  - Each of input, output and error can instead be a **stream** between the OS and its embedder: `console_input()` gives a `ConsoleWriter` the embedder keeps and a `ConsoleInput` for `Console::input`, `console_output()` a `ConsoleOutput` for `Console::stdout` or `Console::stderr` and a `ConsoleReader` the embedder keeps. Output and error are separate streams; a terminal has no error of its own, so its output, echo included, is `stdout`. Input is `Console::stdin` first, then the stream; closing or dropping the writer is end of file.
  - A stream holds at most `CONSOLE_STREAM_CAPACITY` (64 KiB), charged to the OS memory budget from `create_os` (a limit too small for them is `InvalidConfig`) until the OS ends. A guest writing to a full output waits, or gets `EAGAIN`, and `poll` reports it writable only when there is room, as for a pipe; a signal ends the wait, never a write that has room. The embedder's writer waits (`write_all`) while the input is full. A terminal's line discipline holds 4 KiB of input, as a pty slave's does; the rest waits in the stream, and a read of the terminal takes more in. So a fast writer against a slow reader, either way, holds bounded memory.
  - The embedder's ends never take the kernel lock: they wake the guests waiting on a stream through the OS's `NetWakeQueue`, as a host socket does. Bytes for a terminal go through its line discipline (echo, `ISIG` keys) as they come, in a console input task (`crates/vm/src/events.rs`), so `^C` reaches the foreground group whether or not anything reads.
  - A dropped reader drops what the guest writes from then on: the guest never waits on a reader that is gone. When the OS ends, a reader gets what is left and then the end, and the writer an error (`ConsoleClosed`). An OS is not deadlocked while its writer is held, or while a reader may still take output a guest waits to add to.
  - Window size and host signals are not in the streams: they are events the embedder sends the OS (`Os::resize_console`, `Os::send_signal`, `Os::send_event` with `VmInputEvent`), and never wait behind input.
- **Pseudo-terminal pairs** are Linux's Unix98 ptys (`tty/pty.rs`, `tty/pty_kernel.rs`). Opening `/dev/ptmx` creates a pair and returns its master. Pairs are numbered from 1, at the lowest free index, so `/dev/pts/0` stays the console; at most 4096 are open. `/dev/pts/<n>` exists from the open of `/dev/ptmx` until the master closes, and the slave is locked until `TIOCSPTLCK` 0. Opening a locked slave, or one whose master closed, is `EIO`. `TIOCGPTN`, `TIOCSPTLCK`, `TIOCGPTLCK` and `TIOCGPTPEER` work on the master, so musl's `posix_openpt`, `grantpt`, `unlockpt`, `ptsname` and `openpty` work unchanged. The request of `ioctl` is an `unsigned int`, so a sign-extended `TIOCGPTN` from libc's `int` parameter is the same request.
  - The slave side is a `Tty`. Bytes written to the master are its input; its output after `OPOST` processing, and its echo, are what the master reads. Termios and window-size requests on either side act on the slave, and a new size sends `SIGWINCH` to the foreground group. `TCFLSH` drops a side's unread input or output (the master's input is the slave's output); `TCSBRK` and `TCXONC` succeed and do nothing.
  - Buffers are bounded and charged to the OS memory budget when the pair is created: 4 KiB of slave input (Linux's `N_TTY_BUF_SIZE`; in canonical mode an ordinary byte past it is dropped so the line's newline still fits) and 64 KiB of output. A writer blocks, or gets `EAGAIN`, when its peer's buffer is full; readiness for `poll` and `epoll` follows the buffers, and each side's wait queue is woken as the other reads or writes.
  - Writing to the master while no description of the slave is open is `EIO`. When the slave's last description closes, master reads return what is left and then `EIO`, and `poll` reports `POLLHUP`. When the master's last description closes, the slave is hung up: its input is dropped, reads return 0, writes and most `ioctl`s fail with `EIO`, `poll` reports `POLLIN | POLLOUT | POLLERR | POLLHUP`, its session loses it, and the session leader gets `SIGHUP` and `SIGCONT`. The pair goes away when neither side has a description open.
  - Pty descriptors are ordinary open file descriptions: `dup`, `fork`, `posix_spawn` file actions and `O_CLOEXEC` treat them like any other, and a side counts as open while any description of it is.
- **The controlling terminal** belongs to a session. A session leader without one that opens a slave without `O_NOCTTY` (with `open`, `TIOCGPTPEER`, or a `posix_spawn` open action of a child made with `POSIX_SPAWN_SETSID`) gets it, with its group in the foreground. `TIOCSCTTY` makes it so for a session leader without one; a pty another session has is taken only with argument 1. `TIOCGPGRP` and `TIOCGSID` work on the master and on the caller's own controlling terminal, `TIOCSPGRP` only on the latter and only to a group of the session. `TIOCNOTTY` by the session leader, and the leader's exit, give the foreground group `SIGHUP` (and `SIGCONT` for `TIOCNOTTY`) and leave the session without one. `/dev/tty` opens the session's pty slave, or the console when it has none (Linux would fail with `ENXIO`).
- **Differences from Linux.** The controlling terminal is recorded per session, not per process, so `TIOCNOTTY` by a process that does not lead its session does nothing. Reads of the slave honour neither `VMIN`/`VTIME` nor job control (`SIGTTIN`/`SIGTTOU` for background groups), as on the console. Packet mode (`TIOCPKT`) is not implemented.

## 6. Memory

### 6.1 Address space

- Each process has one linear memory: a `memory64`, unshared.
- **Guest page size is 64 KiB.** It equals the Wasm page and is a multiple of every host page size in use (4, 16 and 64 KiB), which matters for [shared memory](#11-shared-memory). The one kind of process that is told another size is a dynamically linked RISC-V program ([6.6](#66-4-kib-pages-for-programs-linked-for-them)).
- **Address-space size (`TASK_SIZE`) is a power-of-two Host setting**, 32 GiB by default (`--task-size`). It is reserved as virtual address space only, plus two 32 MiB guards and a per-page permission table (one byte per 64 KiB page: 512 KiB at 32 GiB). 32 GiB clears BusyBox (1.25 MiB), Python 3.13 (17 MiB), Go `linux/aarch64` (1.2 GiB), OpenJDK (1.8 GiB), plain Node.js (756 MiB), and Node.js with up to three simultaneous 8 GiB V8 WebAssembly guard cages (~25 GiB), while admitting ~3,600 guest processes per host process on 47-bit hosts (macOS arm64, Linux x86-64, Windows: 128 TiB user VA, 90% admitted) and ~7,300 on 48-bit Linux arm64 (256 TiB). Pass a larger power of two (`--task-size 64g` or `256g`) for workloads that reserve more virtual space, or a smaller one (`--task-size 4g` or `8g`) for higher single-process density.
- The kernel describes the address space as a tree of **VMAs**: start, length, protection, flags and backing (anonymous, file copy, shared object).
- Layout:

| Range | Use |
|---|---|
| `[0, 64 KiB)` | the null page: never mapped. Both loads and stores fault with `SIGSEGV` ([6.2](#62-page-protection)) |
| from 64 KiB | program image, main stack, then `brk` heap growing up |
| from `DYN_BASE` (16 MiB) or the end of the heap, whichever is higher | `mmap` region |

- Guest `memory.grow` is not part of the ABI and always fails. Only the kernel changes the address space, through `brk`, `mmap`, `munmap`, `mprotect` and `mremap`.

### 6.2 Page protection

The kernel owns the host mapping behind each linear memory, through `hostmem`. The whole `TASK_SIZE` range is reserved; a guest page is accessible on the host only while a VMA maps it with access.

- A plain Wasm load or store on a protected page is a clean trap, and the Store stays usable **[E2]**. The engine relies on this mechanism itself for the range between the current size and the reservation, and for the guard after it.
- So `PROT_NONE`, read-only mappings, guard pages and the null page are enforced for Wasm code. A stray access becomes `SIGSEGV` for that process.
- A sparse layout costs nothing, because unmapped ranges cannot be touched.

The reservation has a guard before the memory as well as after it (`ProcessMemories` in `crates/vm/src/proc_store.rs` asks `hostmem` for it, and `memory.rs` refuses a memory without one): nothing of the host's is mapped just below a process memory, and the host page there is the one own code reads at its safepoints ([8.17](#817-aarch64-code-reused-on-arm64-hosts)). A process that ends leaves its reservation, with nothing committed and every page without access again, in the Host's pool for the next process ([13.1](#131-sharing)): a Store lets go of what the embedder gave it before it frees its memories, and a `ProcessVm` of what else holds the reservation before its Store, so that the memory is the last to hold it (`crates/vm/tests/hostmem_address_space.rs`).

The engine commits nothing in a process memory. Its size is only the bound compiled code checks an address against; below it, the kernel mirrors the VMA tree into the pages:

| Address space | Pages |
|---|---|
| no VMA | reserved: they hold nothing and cannot be touched |
| VMA with `PROT_NONE` | no access. They keep what they hold; a mapping that was never given access holds nothing and costs nothing |
| VMA with read or execute access | committed, read-only |
| VMA with write access | committed, read-write |
| the null page | reserved: never mapped; both loads and stores fault with `SIGSEGV` |

- Every syscall that changes the address space carries the change into the pages: `mmap` and `brk` back a range with fresh pages, `mprotect` changes their access, and `munmap`, a shrinking `brk` and `MADV_DONTNEED` give them back to the host. A page under no VMA holds nothing, so a new mapping is zero-filled by the host and never by the kernel.
- A new image, a forked child, and the end of an operation that another one may have overtaken (a `munmap` that had to write a file back first) derive the pages from the tree instead, so the two cannot drift apart.
- If the host refuses a change, the syscall fails with `ENOMEM` and the pages are left with no more access than the VMA allows.
- **Guard pages.** The main stack of a static image starts at 64 KiB and overflows into the null page. A dynamic image has one unmapped page below its main stack. Thread stacks get their guard from libc, as a `PROT_NONE` mapping.
- **Page 0 is never mapped.** Neither loads nor stores can touch `[0, 64 KiB)`, so null-pointer dereferences and static main-stack overflows end the process with `SIGSEGV` without committing a host page. (Until M3-10 / ABI 2.1, page 0 was kept committed read-only for WebAssembly programs because empty variadic calls passed a null `va_list` that libc read in `fcntl`/`ioctl`/etc.; the toolchain now passes a zeroed stack slot.)
- **Host mappings are a limited resource.** Each run of guest pages with one protection is a host mapping, and Linux caps them per process (`vm.max_map_count`, 65,530 by default). The VMA tree merges neighbours with equal protection, and so does the host. A guest that alternates protection page by page still needs one mapping per page, so the CLI warns at start when the host limit is below one mapping per 64 KiB of the OS memory limit, and a request the host refuses fails with `ENOMEM`. While accounting is by extent (below), the memory limit bounds the mappings an OS can create.

`hostmem` records the state of every guest page in a **permission table**: one byte per 64 KiB page, kept in the same host mapping as the address space, below a guard.

| Page state | Meaning |
|---|---|
| reserved | address space only: no content, no access |
| committed, no access | holds content; a touch faults |
| committed, read / read-write | usable |
| committed, read / read-write, executable | usable, and RV64 code may run from it |

- `commit` turns reserved pages into zero-filled committed pages. `protect` changes the access of committed pages and keeps their content. `decommit` discards the content and returns the pages to the host.
- **The table never records more access than the host grants.** Access is granted on the host first and recorded second, and taken away in the opposite order. A check against the table followed by a copy therefore cannot fault, provided the address space is not changed in between.
- **Execute is a bit of the table, not a host protection.** A page of a `PROT_EXEC` mapping is marked executable: the interpreter may fetch RV64 instructions from it ([8.1](#81-model)), and `GuestMem::check_exec` is the check before a fetch. The host never maps guest memory executable, so nothing backs the bit but read access, which it requires. It is kept while a page stays readable and cleared when the page loses all access or is decommitted; the mapping's protection sets it again on every `mprotect`, `mremap` and `fork`, through the same mirroring as the rest.

Two things are needed to make this safe:

1. **Bulk memory instructions are fault-safe.** In upstream Wasmtime `memory.copy`, `memory.fill` and `memory.init` were host calls or unchecked inline copies, and over a protected page they killed the host process **[E2]**. In the engine they are calls to its runtime, which never touches a provider's memory itself ([section 15](#15-the-engine), [`wasm-engine.md`](wasm-engine.md) §4.6):
   - Each asks the memory to do it: `LinearMemory::read`, `write`, `fill` and `copy_within`, which `hostmem`'s `ReservedMemory` (`crates/hostmem/src/provider.rs`) answers from the permission table, a fill and a copy with one look at the table for the whole range, under the lock they then write under (`Reservation::fill_with` and `move_within` in `copy.rs`). A refused operation traps before a byte is moved.
   - The engine applies an active data segment the same way, so that path is covered too. The loader nevertheless refuses a module that has one ([`abi.md`](abi.md) section 2.2): a module is instantiated into memory that is in use, again in a forked child, and an active segment would overwrite live data each time.
2. **No other host code may touch a protected page.** The kernel's `GuestMem` checks permissions before copying. With Wasmtime a host read through the engine's own accessors on a protected page also killed the process **[E2]**. The engine hands out no slice of a memory, and its `Memory::read` and `write` go through the provider and are refused instead; they know nothing of the kernel's rules (page 0), so kernel code still never uses them directly: in the VM layer guest memory is reached in one file, behind the check.

The engine also allocates its own storage, the GC heap of a Store, through the memory-creator hook, and touches it from host code without asking. That is a 32-bit memory no guest address reaches, and `hostmem` commits it for the engine. Only `memory64` memories, which are the process memories, are kernel-managed.

Protection changes are safe from races because only the owning process can change its own address space, and it does so while its VM is held by one vCPU.

Process memories run in **sparse mode** with **commit accounting** ([6.3](#63-what-is-charged)): a process linear memory's Wasm size is `TASK_SIZE` (an address-space bound only, uncharged), non-fixed mappings are placed at or above `DYN_BASE`, `PROT_EXEC` mappings are permitted at or above `DYN_BASE`, and committed pages are charged on map and released immediately on unmap or `MADV_DONTNEED` of `PROT_NONE` pages. Each OS also charges VMA metadata (`VMA_METADATA_BYTES`) and enforces a per-OS VMA cap (`DEFAULT_MAX_VMAS_PER_OS = 16_384`, set per run with the CLI's `--max-vmas`, returning `ENOMEM` at the cap) so free `PROT_NONE` reservations cannot exhaust host mappings (`vm.max_map_count`, Appendix D risk 8).

### 6.3 What is charged

The OS budget is charged for everything a guest can make the host hold (I7):

| Charged | When |
|---|---|
| Private mappings with any access (anonymous, file copies, stack, heap, image) | when mapped or made accessible; released on `munmap`, when the host pages are returned. Pages set to `PROT_NONE` keep what they hold, as on Linux, so they stay charged until they are unmapped or dropped with `MADV_DONTNEED` |
| Shared objects (`shm`, shared anonymous memory, mapped tmpfs files, System V segments) | once, to the object, at creation or growth. A System V segment is charged as stored data: a budget that cannot take it fails `shmget` with `ENOMEM` and never ends the OS |
| System V messages and semaphore sets | a message while it is queued, a set while it exists (`abi.md` 17.1) |
| Shared mappings of host files | their VMA and nothing else: the pages are the host's page cache of a file the host owns, as a bind-mounted file's content is charged to no one ([11.5](#115-files)) |
| tmpfs file content, pipe and socket buffers | as they grow; buffers are bounded per object |
| Kernel objects | a fixed estimate per object, from when it is made until it is gone (the table below) |
| Per-thread fiber stack and per-process VM overhead | a fixed estimate per thread and process |

**Kernel objects.** A guest can make the kernel hold any number of these, so each takes an estimate of the host memory behind it, rounded up, and whatever it holds beyond its own size by length (`crates/kernel/src/charge.rs`). The charge is a `BudgetGuard` the object owns: dropping the object gives the memory back, and no path has to remember to. A guard is resizable (`try_grow`, `shrink`, `try_resize`), so an object whose size changes holds one reservation and moves it, where earlier code took a new guard for every append.

| Object | Charge | Refused with |
|---|---|---|
| Process | 8 KiB, plus its arguments and environment by length, from `fork`, `execve` or `posix_spawn` until it is reaped. `execve` charges the new image's before anything is loaded and gives back the old | `ENOMEM` |
| Thread | 1 KiB for its kernel entry, admitted together with the check of `pids.max` and `RLIMIT_NPROC` | `ENOMEM` (`EAGAIN` for the limits) |
| Open file description | 512 bytes, plus the path it was opened by | `ENOMEM` |
| Descriptor | 64 bytes for each reference to a description: a slot in a descriptor table (`dup` and `fork` each add one) or a descriptor in flight in a `SCM_RIGHTS` message, which becomes the receiver's slot or is dropped with the socket | `ENOMEM` |
| Directory stream | 16 KiB the first time a directory is listed, for the names it remembers to answer `telldir`: at most 128 of them and 8 KiB | `ENOMEM` |
| Pipe, FIFO | 512 bytes beside the buffer | `ENOMEM` |
| `eventfd`, `signalfd` | 256 bytes | `ENOMEM` |
| `epoll` instance | 512 bytes, and 256 for each registration. Its ready list holds each registration at most once, so it needs no bound of its own | `ENOMEM` |
| Socket | 1 KiB, for every kind; a connection waiting in an accept queue is already a socket. A host socket reserves 4 KiB more ([12.6](#126-the-network-namespace)) | `ENOBUFS` |
| Netlink reply | its bytes plus 64, while queued | `ENOBUFS` |
| Inode of the in-memory filesystem | 256 bytes, plus a symbolic link's target | `ENOSPC` |
| Directory entry | 128 bytes plus twice its name (the entry and the directory's index both hold it). A rename pays for a longer name | `ENOSPC` |
| Record lock | 64 bytes for each range held; unlocking the middle of a range makes two | `ENOLCK` |
| Timer, queued signal, `inotify` instance and watch, System V object, VMA | a fixed estimate each, beside their code | as their call documents |

Two things are not charged. What the image brought into the filesystem is the embedder's and exists before any guest runs; only inodes and entries the guest makes are charged, and removing an image's file gives back nothing. The reference a thread holds on a description across a host filesystem operation is one a thread, so it is bounded by the threads. The descriptors, process and thread the OS starts with are charged like any other, so an OS whose limit cannot hold them does not start.

A refusal changes nothing: the object is not made, and what was made on the way to it (the pipe behind a description that did not fit, the file an `open` found) is released before the call returns. `crates/kernel/src/charge_*_tests.rs` has a test for each row that shows the charge, its release, and the refusal leaving the budget where it was.

A `PROT_NONE` mapping that never had access holds no page and is free. This is commit accounting: memory is charged when the guest gains the ability to use it, not when it first touches it. Touch-time accounting would need the host to report page faults inside a linear memory, which it does not.

### 6.4 The memory limit

Each OS has a hard limit, `memory.max`. What happens at the limit is a policy:

| `oom_policy` | At the limit | Matches |
|---|---|---|
| `KillOs` (default) | The whole OS is terminated with outcome `OomKilled`. | Kubernetes' group kill; gVisor |
| `Fail` | The request fails with `ENOMEM`. Nothing is killed. | Linux strict commit accounting |

Why the whole OS: a WasmOS instance has no supervisor. PID 1 is the workload itself, or with `--init` a built-in init that only reaps orphans and forwards signals ([12.4](#124-pid-1)), so nothing inside the OS would supervise or restart a process that was killed for memory. An OS that has lost an arbitrary process is harder to reason about than one that has ended, and the embedder already knows how to start a new one.

How `KillOs` works:

- A charge that would take the OS over its limit ends the OS. Every process is killed, every Store is dropped, and the OS ends with outcome `OomKilled`, which the CLI maps to exit code 137.
- The outcome records what crossed the limit (the process, the syscall and the size requested) and the largest consumers at that moment. The OS is gone by the time anyone looks, so this is the only diagnosis there is.
- A single request that could not fit even in an empty OS fails with `ENOMEM` and does not end the OS. Linux refuses obvious overcommit in the same way, and programs probe with such requests.
- Growth of stored data (tmpfs files, pipe and socket buffers) does not end the OS. It fails with `ENOSPC`, or blocks or returns `EAGAIN` for bounded buffers.

One difference from Linux remains. Linux charges memory at first touch, so it acts when memory is really used. WasmOS charges when memory is mapped ([6.3](#63-what-is-charged)), so it acts when the OS *commits* more than its limit. For software that touches what it maps, the two coincide. Software that reserves large `PROT_NONE` regions and commits later is unaffected, because those reservations are free.

Rules that hold under every policy:

- **The host process is never affected**, and neither is any other OS.
- A charge that has no error path ends the OS.
- The `oom` counter (a charge hit the limit) is available to the embedder and visible to the guest.

What comparable systems do:

| System | What the application sees first | Who is killed |
|---|---|---|
| Firecracker, Kata | the guest kernel's own OOM killer | a guest process; the whole VM only if the host limit is breached |
| Linux cgroup v2, Docker | allocations succeed; `SIGKILL` at page-fault time | the highest-badness process in the container; the container ends only if that is PID 1 |
| Kubernetes ≥ 1.28 on cgroup v2 | the same | the whole container (`memory.oom.group`); one process with `singleProcessOOMKill` |
| gVisor | nothing; no in-sandbox enforcement | the whole sandbox, by the host cgroup |
| Linux `vm.overcommit_memory=2` | `ENOMEM` from `mmap`, `brk`, `fork` | nobody |

Two things are left out of the first design. A process-level OOM killer, which would end one process and keep the OS, only makes sense once an OS runs something that supervises its children. A `commit_ratio` above 1 would allow overcommit by sampling resident memory and acting reactively.

### 6.5 Other limits and what the guest sees

- Per process: every resource limit (`crates/kernel/src/rlimit.rs`). All sixteen round-trip through `getrlimit`, `setrlimit` and `prlimit64`, a forked, cloned or spawned child takes its parent's and `execve` keeps them; any hard limit may be raised, since the guest is root. Seven are enforced:

  | Limit | Where | At the limit |
  |---|---|---|
  | `RLIMIT_NOFILE` | descriptor allocation | `EMFILE` |
  | `RLIMIT_NPROC` | `fork`, `clone`, `posix_spawn` | `EAGAIN` |
  | `RLIMIT_SIGPENDING` | queued signals | `EAGAIN` |
  | `RLIMIT_CPU` | when a thread leaves a vCPU, on the process's CPU time (`rlimit_enforce.rs`) | `SIGXCPU` at the soft limit and each second after it (the soft limit moves up a second, as Linux's does), `SIGKILL` at the hard limit |
  | `RLIMIT_FSIZE` | every write to a regular file, of the overlay or bind-mounted (`write`, `pwrite`, the vector forms, `sendfile`, `copy_file_range`), and `truncate`, `ftruncate`, `fallocate` | a write that crosses the limit is cut at it; one that starts at or past it is `EFBIG` and `SIGXFSZ`, sent when the call returns |
  | `RLIMIT_AS` | `mmap`, `mremap`, `brk`, on everything mapped, reservations included (`syscall/mm_limits.rs`) | `ENOMEM`; `brk` returns the old break |
  | `RLIMIT_DATA` | the same calls, on private writable memory: the heap and anonymous or file-private mappings | `ENOMEM` |

  A `MAP_FIXED` mapping is charged against `RLIMIT_AS` and `RLIMIT_DATA` for what it adds, not for what it replaces. An appending write to a bind-mounted file is measured from where the description last wrote, which is the end of the file unless something outside the OS grew it since.

  The other nine are only kept, each for a reason. `RLIMIT_CORE`: there are no core dumps. `RLIMIT_RSS` and `RLIMIT_LOCKS`: Linux does not act on them either, and record locks are charged to the budget ([6.3](#63-what-is-charged)). `RLIMIT_MEMLOCK`, `RLIMIT_NICE` and `RLIMIT_RTPRIO`: every process is root, which they do not bind, and memory is never swapped. `RLIMIT_RTTIME`: there is no real-time scheduling class. `RLIMIT_MSGQUEUE`: there are no POSIX message queues. `RLIMIT_STACK` reads 8 MiB soft and 16 MiB hard and is not acted on: a thread's stack is laid out by the image or allocated by its creator, and does not grow on a fault.

  `RLIMIT_AS` and `RLIMIT_DATA` start unlimited, as in a Linux container: the OS limit is on committed memory (`memory.max`), not on address space, and runtimes size their reservations by `RLIMIT_AS` (V8 reserves guard regions for WebAssembly memories only when it allows 16 GiB).
- `RLIMIT_NOFILE` starts at 1024 soft and 524,288 hard, systemd's default: `select()` users stay within `FD_SETSIZE`, and programs that need more raise the soft limit (Node.js does at start-up, and each of its worker threads holds several descriptors). A descriptor table holds at most 1,048,576 entries, Linux's default `fs.nr_open`; a larger hard limit is `EPERM`. Each open descriptor is charged ([6.3](#63-what-is-charged)).
- Per OS: `pids.max` (threads count). Open file descriptions, sockets, inodes and the other kernel objects have no count of their own: each is charged ([6.3](#63-what-is-charged)), so `memory.max` bounds them all.
- `/proc/meminfo` and `sysinfo` report the OS limit as total memory, and `/sys/fs/cgroup` shows the limits as a cgroup v2 for runtimes that size themselves from them ([12.7](#127-system-information)).

### 6.6 4 KiB pages for programs linked for them

A `linux/riscv64` program from a distribution is linked for 4 KiB pages. Its dynamic linker maps each segment of a library at the 4 KiB boundary the file gives it, so the end of the code and the start of the data, with different contents and different protection, lie in one 64 KiB page of the kernel. Told that pages are 64 KiB, the linker either refuses the file or maps one segment over the other.

So such a process ([8.14](#814-dynamically-linked-risc-v-executables)) is told `AT_PAGESZ` 4096, and its mapping calls accept any multiple of 4 KiB. Nothing below the system calls changes: VMAs, page protection, commit accounting and `fork` still work in 64 KiB pages.

- **A layer in front of the handlers** (`syscall/small_pages.rs`) turns each call into calls for whole kernel pages. A process without small pages passes straight through.
- **What is kept** is one 16-bit mask for each kernel page that is only partly in use (`mm/small.rs`): which of its sixteen 4 KiB pages have been mapped and not unmapped. A page in use whole has no entry.
- **A mapping at a fixed address** replaces the kernel pages it touches. Where its first or last kernel page holds a neighbour (the previous segment of the same library), the neighbour's bytes are read before and written back after, and the page gets the access of both.
- **Unmapping** frees a kernel page when its mask becomes empty.
- **Protection** of part of a kernel page can only be widened: the page has the union of what its parts were given.

**What this does not give.** Access is per kernel page, so a 4 KiB page that was unmapped or made `PROT_NONE` can still be read and written while a neighbour in the same kernel page is in use. The case that matters is a guard page: a thread stack's 4 KiB guard does not stop an overflow. A mapping also costs up to 60 KiB more than it asked for. Both are stated in [`abi.md` 16.10](abi.md#1610-dynamically-linked-executables), with the calls that are refused (`mremap` of a mapping not on a kernel page, a shared mapping not aligned to one).

**Why not real 4 KiB pages.** The page size is the Wasm page size, the unit of the permission table and of every host mapping ([6.2](#62-page-protection)); on a host with 16 KiB or 64 KiB pages a 4 KiB protection change is not possible at all. The emulation is correct for what a dynamic linker does and for what `malloc` does, which is what these programs need from it.

## 7. Fork, exec and spawn

### 7.1 Fork

`fork` cannot copy a Wasm stack, so the toolchain makes the stack reconstructible. The `postlink` tool instruments every function on a call path that can reach `fork`:

1. **Unwind.** `fork` sets the thread's kernel-block state to unwinding and returns. Each instrumented frame saves its locals and its call-site id into the thread's frame buffer in linear memory and returns, until the thread's entry function returns to the kernel.
2. **Clone.** The vCPU that ran the parent still holds the parent's VM. It creates a new Store and memory for the child, copies every private mapping, re-maps shared objects at the same addresses, and instantiates the image in the child.
3. **Rewind.** Parent and child both re-enter the entry function in rewinding state. Each instrumented frame restores its locals and re-issues its call, down to `fork`, which returns the child pid in the parent and 0 in the child. The arguments of a re-issued call are not preserved: a callee restores its own parameters from its frame.

Properties:

- **The snapshot is consistent without stopping anything.** Sibling threads are fibers in the VM the vCPU holds, so nothing in the process runs during the copy.
- **Only the calling thread exists in the child**, as POSIX requires.
- **The child is an independent process VM** and can run on another vCPU immediately.
- **The copy is by VMA**, charged to the budget before it starts. If the charge or the copy fails (under `OomPolicy::Fail`, at the per-OS VMA cap, or on a host/Store refusal), the parent is rewound with `fork` returning the errno and the OS continues; under `OomPolicy::KillOs`, crossing `memory.max` ends the OS as `OomKilled` ([section 6.4](#64-the-memory-limit)).
- **The frame buffer is allocated at the first fork**, not per thread up front.
- **The copy is eager.** Copy-on-write is possible later, because the kernel owns the mappings, but it is not part of this design.

### 7.2 When fork is refused

Unwinding only works if every frame on the stack is instrumented. The kernel refuses `fork` with `ENOSYS` when it knows that is not the case:

- inside a signal handler;
- when interpreter frames are on the stack of generated code that a module linked without `--dyncall-may-fork` called ([section 8.7](#87-fork-under-interpreter-frames)).

### 7.3 Exec

Covered in [3.3](#33-process-vm-lifecycle). Additionally:

- The signal mask and pending signals are preserved; caught handlers are reset.
- Close-on-exec descriptors are closed and the other threads are terminated.
- `ARG_MAX` is 2 MiB and a single argument may be up to 128 KiB, as on Linux.

### 7.4 Spawn

`posix_spawn` maps to one syscall, `SYS_spawn`, that creates a new process directly from an executable, applying file actions and attributes in the kernel. There is no unwind, no memory copy and no instrumentation involved. `system` and `popen` use it through `posix_spawn`.

This is the common process-creation path for language runtimes, and it works under any stack, including RV64 frames.

`vfork` is defined as `fork`. A borrowed-address-space `vfork` is an open optimisation ([Appendix D](#appendix-d-open-questions)).

## 8. Dynamic code

### 8.1 Model

Wasm modules cannot be modified at run time, but Linux programs emit machine code: libffi closures, JIT compilers, PCRE2, `tcc -run`. WasmOS defines one machine-code ISA for memory mapped `PROT_EXEC`: **AArch64 (A64)**, little-endian (see [8.16](#816-generated-aarch64-code)). A memory-safe interpreter and hot-region translating tier in the host execute it against the process's linear memory.

*(Historical note: WasmOS originally also supported RV64GCV dynamic code and `linux/riscv64` AOT translation via `wasmos-rv64` and `wasmos-rv64-aot`; RV64 support was removed in favour of AArch64 in SUB-2718. Sections 8.1–8.14 retain their numbering for reference alongside the AArch64 sections 8.15–8.17.)*

- No host executable pages are created for interpreted/Cranelift-compiled code. The Wasm sandbox boundary is unchanged.
- AArch64 Linux uses the same generic syscall numbers and struct layouts the kernel already implements, so `svc` maps straight onto the syscall dispatcher.

### 8.2 Function pointers and the gate

A function pointer is one of two things, distinguished by value:

| Value | Meaning |
|---|---|
| `< DYN_BASE` (`0x0100_0000`) | an index into the Wasm function table |
| `>= DYN_BASE` | the address of RV64 code in linear memory |

- `PROT_EXEC` mappings can only exist at or above `DYN_BASE`. The `mmap` region starts there, and the function table is capped below it.
- `postlink` rewrites every `call_indirect` into a call to a per-signature **gate**: if the pointer is below `DYN_BASE` it tail-calls through the function table as the original call did, otherwise it tail-calls the host import `submilli.dyncall_<signature>` with the arguments and the target address.
- The cost is one compare and one extra direct call per indirect call. **Measured: about 25 instructions and 3 CPU cycles per call**, on a call that costs 28 instructions and 4 cycles without the gate **[P2]**. Over whole programs that was 1–2% **[P1]**.
- libc is gated like everything else, so a callback handed to `qsort`, `pthread_create` or `sigaction` may be RV64 code.

### 8.3 Calling convention across the boundary

The bridge is defined on **Wasm signatures**, in both directions:

- Integer and pointer parameters go to `a0`–`a7` in order; 32-bit values are sign-extended.
- Floating-point parameters go to `fa0`–`fa7` in order; `f32` values are NaN-boxed. Once those are used, a floating-point parameter is passed as an integer would be, in the next of `a0`–`a7`, which is what LP64D does.
- Parameters that find no register go on the stack in 8-byte slots, the first at `sp`.
- The first integer result is `a0`, the first floating-point result `fa0`.
- `sp` is the thread's `__stack_pointer`; RV64 code and Wasm code share one C stack. It is 16-byte aligned at every boundary.
- On entry, `ra` holds the **return sentinel**, table slot 1. Returning to it returns to the Wasm caller.
- A `jalr` to a value below `DYN_BASE` calls that Wasm table entry, marshalled by the entry's signature.
- RISC-V clears the low bit of every `jalr` target. The interpreter does that only for targets at or above `DYN_BASE`. Below it the value is a table index or the sentinel and is used as computed; otherwise odd indices could not be called and the sentinel would become 0.

For scalar prototypes this is exactly the RISC-V LP64D calling convention, so standard riscv64 code generators work unchanged. Aggregates passed by value and variadic calls follow the Wasm C ABI instead (by pointer, and through an argument buffer). Ports of code generators must account for that.

**The binding** is `crates/vm/src/dyncall/`. The kernel resolves each `submilli.dyncall_<signature>` import to a host function made for the import's type. A call builds a hart: the arguments in their registers, the stack parameters written below the caller's `__stack_pointer`, `ra` the sentinel, everything else zero. It then calls the interpreter's `run` in a loop until the code jumps to the sentinel, and returns `a0` or `fa0`. Where each parameter goes is decided once per import, by a function that knows nothing of the engine; calls out ([8.5](#85-calls-out-and-syscalls)) use the same one in the other direction.

- Each activation is counted on the thread in the kernel, which is how `fork` knows interpreter frames are on the stack ([8.7](#87-fork-under-interpreter-frames)). More than the nesting cap of [3.6](#36-bounded-host-stack) is `SIGSEGV`.
- What ends the process: an illegal instruction (`SIGILL`), a fetch, load or store the page protection refuses (`SIGSEGV`), a misaligned atomic (`SIGBUS`), `ebreak` (`SIGTRAP`), a jump to 0 (`SIGSEGV`). The crash report says what the code did and at which `pc`, and carries the address of a refused access.

### 8.4 The interpreter

A separate crate, `rv64` (`wasmos-rv64`), with `#![forbid(unsafe_code)]` and no dependencies: nothing of Wasmtime or the kernel.

- **ISA:** RV64IMAFDCV, Zicsr restricted to the floating-point, counter and vector CSRs, Zifencei. Everything else is an illegal instruction (`SIGILL`).
- **Vectors** (`vector/`): V 1.0 with VLEN 128, for V8's WebAssembly SIMD on RISC-V and for compilers that vectorize loops. The vector unit is a type of its own, `Vregs`: the 32 registers and the vector CSRs, and `execute(inst, scalars, bus)`, which takes the scalar registers an instruction reads and returns the one it writes. The hart holds one, and a translated executable calls the same code through an import ([8.12](#812-whole-risc-v-executables-translated-ahead-of-time)), so the two cannot differ. The OP-V and vector load and store encodings decode to ten operations that say only which scalar registers an instruction uses; the instruction word stays in the decoded instruction, and the unit decodes the rest (`decode/vector.rs`). The choices the specification leaves open are in [`abi.md` 12.5](abi.md#125-what-rv64-code-sees): agnostic elements are left undisturbed, floating point follows the scalar model, and a load writes its registers only once every element is read.
- **One instruction set.** The decoder is a module of this crate, and the ahead-of-time translator ([8.12](#812-whole-risc-v-executables-translated-ahead-of-time)) decodes with the same one. Code a program generates at run time and a whole RISC-V executable therefore accept exactly the same instructions. Each side dispatches on the decoded operation in a match with no default case, so an extension is added to both or the build fails; `riscv_hwprobe` and `AT_HWCAP` ([8.9](#89-what-the-guest-sees)) then have one answer that is true for both.
- **Shape:** a resumable state machine. `run(cpu, bus, budget)` executes until an event and returns it: `ecall`, `ebreak`, budget exhausted, a fault, or control leaving RISC-V code. The last is a jump to an address below `DYN_BASE`, which the hart is told at creation: the VM layer tells a return to the Wasm caller (the return sentinel) from a call out to a Wasm table entry by the target, and after a call out continues at `ra`, as if the callee had returned. The VM layer handles the event and calls `run` again. The interpreter never calls back into anything.
- **Precise events.** A fault leaves the hart as it was before the faulting instruction, with `pc` at it. After an `ecall`, `pc` is past the instruction. The count of completed instructions is kept on the hart; the budget is a number of instructions.
- **Memory:** through a `Bus` trait. The VM layer implements it on the process memory and its permission table ([6.2](#62-page-protection)): fetch requires execute permission, loads read, stores write. Every access asks the table, so a change of protection takes effect at the next instruction. The decode cache ([8.8](#88-code-changes)) keeps instructions, not permissions: it fetches the bytes of a block through the bus each time it enters the block. A violation is `SIGSEGV`, reported with the first address that was refused. The second half of a 32-bit instruction is fetched only when the first half asks for it. Loads and stores may be misaligned. The compare-exchange is a read, a comparison and a write, which is one step as long as nothing else can touch the memory meanwhile: the threads of a process do not run in parallel, and shared mappings replace it with a real atomic ([11.3](#113-kernel-access-under-sharing)).
- **Floating point:** the host's, not a software implementation. All RISC-V code, interpreted or translated ahead of time, has the floating-point model of WebAssembly ([`abi.md` 12.5](abi.md#125-what-rv64-code-sees)): arithmetic rounds to nearest, and no exception flags accrue. NaN results are made canonical, as RISC-V requires, so a result depends neither on the host nor on which of the two ways the code ran, and the two can be compared bit for bit. This was decided on 2026-12-02 against an exact software implementation (SoftFloat). The interpreter's callers are WebAssembly programs, whose own compiled code cannot have rounding modes or flags. Translated code could only get them through software arithmetic, because compiled code has no access to the host's floating-point environment. An exact mode can be added behind the same decoder if a consumer needs one; Linear SUB-2594 is where that is revisited.
- **Atomics:** with the meaning the translator gives them ([8.12](#812-whole-risc-v-executables-translated-ahead-of-time)), on one `Bus` primitive, `compare_exchange`. `lr` loads and reserves the address with the value it read; `sc` succeeds if the reservation is for its address and a compare-exchange against that value does, and ends the reservation either way. An `amo*` is a compare-exchange loop, so it is atomic against other threads. An `lr`, `sc` or `amo*` at an address that is not a multiple of its size is a fault (`SIGBUS`), as on Linux.
  - **Where the reservation is dropped** besides `sc`: whenever `run` returns, for any event (the caller may let another thread run before it calls `run` again), at every call (`jal` with a link register), every `jalr`, and every taken branch or jump to an address at or below its own. The translator drops it at the entry of a function with an `sc`, at its loop headers (targets of backward branches), after a call and after an `ecall` ([`abi.md` 16.8](abi.md#168-threads)), so the two agree on every sequence that has only forward branches and no call between `lr` and `sc`, which is every sequence a compiler emits.
  - **Where the two can differ**, for the differential test (`arch-plan.md` M4-13): a loop header reached by falling through or by a forward jump, and a forward jump into another function, drop the reservation in translated code only; a `jalr` that stays inside a function drops it in the interpreter only; and the budget can end `run` between an `lr` and its `sc`, which then fails once and succeeds when the loop retries. A misaligned atomic is the host's business in translated code. Compiler sequences end with the same memory and registers in both; only the number of retries can differ.
- **Written for this project.** No existing Rust emulator combines complete RV64GCV, exact floating point, no `unsafe`, pluggable memory and user-mode operation.

### 8.5 Calls out and syscalls

Both happen between two calls of the interpreter's `run`, in `crates/vm/src/dyncall/`, where nothing is borrowed from the process: its fiber may be suspended there, and WebAssembly may be entered.

- **A call out** is a jump to a function-table index. The function is looked up in the table of the process: a position-independent module imports it, so its gate imports are bound with the table when the module is instantiated, also in the process a `fork` builds; a statically linked module exports it, and the binding takes the export of the module that called the gate.
  - The function's own type decides where its arguments are, by the assignment of [8.3](#83-calling-convention-across-the-boundary). Stack parameters are read at `sp` through the permission table.
  - The thread's `__stack_pointer` is set to `sp`, rounded down to 16, for the duration of the call and put back afterwards, so the caller of the RV64 code finds its own. Nothing else of the hart changes but `a0` or `fa0`, which get the result, and the program counter, which becomes `ra` as a `ret` would use it. A jump that left the sentinel in `ra` is therefore a tail call.
  - It is a nested entry into Wasm on the same fiber and counts against the nesting cap ([3.6](#36-bounded-host-stack)), like the interpreter frame above it. A trap in the callee, or the end of its process, passes through the interpreter as an error.
  - A callee that forks returns with its thread unwinding. The call is then not over: the interpreter saves the hart and returns too, and makes the call again when the thread rewinds ([8.7](#87-fork-under-interpreter-frames)).
- **`ecall`** takes the syscall number from `a7` and arguments from `a0`–`a5`, and goes through the normal syscall path: the one `linux.SYS__syscall` takes with that number, including blocking and the calls that end a thread or a process. The stack pointer the kernel sees is the hart's.
  - The restart code never reaches the code. The handlers run ([8.6](#86-preemption-signals-and-blocking)) and the call is made again, as libc's wrapper does; only `a0` has changed, so the arguments are still in their registers.
- **A Wasm exception thrown below an interpreter frame** (a `longjmp`, a C++ `throw`) propagates through it; the interpreter frame is discarded. Nothing in `dyncall/` handles exceptions:
  - The engine keeps a thrown exception in the Store. A nested call whose callee does not catch it returns an error that only says so (`ThrownException`), and when a host function returns that error, the engine looks for a `try_table` in the Wasm frames that called the host function. The gate import is such a host function, and so is every level of a deeper nesting.
  - So the error only has to come back unchanged, and it leaves the interpreter the way a trap does: `__stack_pointer` is put back for the caller of the code, the frame is counted out, and the hart is dropped. The function that catches is entered with the stack pointer it had at the gate.
  - RV64 code has no landing pads, so none of it runs as the exception passes. Nothing is caught on the host side either: an exception that reaches the top of the fiber ends the process with `SIGABRT` ([3.5](#35-the-fault-boundary)).
  - A callee that was called again after a `fork` ([8.7](#87-fork-under-interpreter-frames)) can throw as well. The stack pointer its caller gets back is then the one from the record.

### 8.6 Preemption, signals and blocking

- The interpreter is given an instruction budget and returns when it is spent. The VM layer then looks at the time slice and, if it has ended, yields exactly like an epoch preemption. The budget is 16,384 instructions: about a third of a millisecond in a release build without the decode cache and a tenth with it, against a slice of 2 ms. Termination by a signal takes effect at such a yield, so RV64 code that never returns can be killed. The budget lasts across calls out and system calls, and each of those takes 256 instructions from it: they cost far more time than an instruction, and code that does nothing else, such as a loop around an `ecall`, has to reach the end of a budget too.
- At each such point, and after each `ecall`, pending signals are delivered ([section 10](#10-signals)). RV64 code has no polls of its own, so the VM layer calls libc's exported `__submilli_signal_poll` on its behalf, as a normal call out to Wasm (`crates/vm/src/dyncall/signals.rs`).
  - At a yield it polls when the slice it resumes in says a handled signal is waiting (`HostYieldOutcome::Yielded { signal_pending }`). After an `ecall` it reads `signal_pending` in the kernel block, as libc does.
  - The poll is the export of the module that called the gate, which in a statically linked program is the process's one instance. In a dynamically linked process it is libc's, which `ProcessVm::new` looks up once and keeps among the handles of the process (`Os::process_signal_poll`).
  - Its `__stack_pointer` is the hart's `sp`, as for a call out, so the signal frame goes below the code's stack, and the alternate stack is chosen by the code's `sp` as `sigaltstack` reports it.
  - The engine's request for a poll, made when the thread resumed, is left alone. The first epoch check after the yield is the one at the entry of `__submilli_signal_poll`, which the engine never polls from, so the request is used up there and no handler runs twice.
  - A handler that leaves through `siglongjmp` throws out of the poll. That is the exception of [8.5](#85-calls-out-and-syscalls) on the same path: the poll is a nested call like a call out. An `ecall` that was waiting to be made again is not.
- A fault of RV64 code goes to a handler the same way (`crates/vm/src/dyncall/trap.rs`, [`abi.md` §12.8](abi.md#128-faults-in-rv64-code)). The interpreter stops at the faulting instruction with nothing of it done, so the hart is exactly the state to report. The VM layer writes `pc` and `x1`..`x31` in Linux's `__gregs` order below the hart's `sp`, has the kernel queue the signal with a fault context (`KernelState::raise_rv64_fault`, `crates/kernel/src/signal/fault.rs`), and calls the poll below the block. `SYS_sigdeliver` takes that signal first and names the block in `mcontext_t`. When the poll returns, the hart takes `pc` and the integer registers back from the block, so a handler that edits them sends the code elsewhere, which is how V8's WebAssembly trap handler reaches its landing pad. A context the poll never took means no handler ran, and the fault ends the process as it did before.
- A blocking syscall issued by RV64 code suspends the fiber like any other.

### 8.7 Fork under interpreter frames

An interpreter frame is a host frame, and `postlink` cannot instrument it. The interpreter still takes part in unwind and rewind, because all of its state is explicit: a hart, and what the hart is waiting for (`crates/vm/src/dyncall/fork.rs`, `record.rs`).

- **Unwind:** when a call out returns with the thread unwinding, the interpreter pushes a fixed-size record (program counter, integer and floating-point registers, FP control state, the pending call) on the frame buffer and returns to its Wasm caller. The frame buffer is a stack, so the record lies above the frames of what the code called and below those of what called the code.
- **Rewind:** the instrumented Wasm caller re-issues the gate call with the original target. Its other arguments are not preserved across a fork, so the gate import, which finds the thread rewinding, does not read them: it pops its record, restores the hart, and re-issues the call the hart was in. When that call returns, the code goes on as after any call out.
- **An `ecall` that forks** is handled the same way, with the interpreter itself as the fork site. The record says so, and on the way back in the interpreter does what the instrumented code around `linux.SYS_fork` does: it sets the thread running and gives the `ecall` the result of the `fork`.

What makes this fit the rest of the kernel:

- **Nothing in `fork` itself changed.** The interpreter returns from the gate import like an instrumented function returns, the fiber ends, and `clone_forked_process` sees a thread that unwound ([7.1](#71-fork)). The record is in linear memory and is copied to the child with it.
- **`__stack_pointer`.** A call out moves the global below the code's stack and puts it back afterwards ([8.5](#85-calls-out-and-syscalls)). No unwinding function runs its epilogue, so the global must stay where the `fork` call left it until the `fork` returns: after a callee that comes back unwinding the interpreter does not put it back, and for a call it re-issues it does not move it. What the caller of the code had in the global is in the record, and goes back when the callee finally returns.
- **Which state decides.** The interpreter reads `state` from the thread's kernel block, after every call out and `ecall` and at the entry of every gate import. That is what the instrumented functions around it read, so all of them take the same way out and back in. The bounds of the frame buffer are the kernel's own copy, so a record is written and read only inside it, whatever a program does to its kernel block.
- **The count of frames** ([8.3](#83-calling-convention-across-the-boundary)) goes down when a frame unwinds and up when the thread enters it again. The child's thread starts at zero and counts its frames as it rewinds into them.
- **What ends the process** with `SIGILL`: a record that does not fit in the frame buffer, as for an instrumented frame, and a gate import entered rewinding that finds no record on top of it.
- **A callee can fork again** before it returns. The re-issued call then comes back unwinding like the first, and the same record is pushed once more.
- A record is 560 bytes. With the nesting cap of 128 that is at most 70 KiB of a 512 KiB frame buffer.

This requires the Wasm frames above the gate to be instrumented. Treating every gate as fork-reaching would instrument almost all code in every program, so it is opt-in: a binary linked with `--dyncall-may-fork` gets that instrumentation and a header flag. The kernel refuses `fork` while the thread has an interpreter frame of code that a module without the flag called: each gate import is bound with the flag of the module that imports it (`GateModule`, `crates/vm/src/dyncall/gate.rs`), and `ThreadEntry::dyncall_without_flag` counts those frames beside `dyncall_depth`. Process creation through `posix_spawn` needs neither.

**Whether a binary needs the flag is known at link time.** Dynamic code can reach Wasm only by calling a function-table entry, so `fork` under interpreter frames is possible only if a function that can reach `fork` is in the table. `postlink` already computes which functions reach `fork`, so it classifies every module:

| Class | Meaning | Action |
|---|---|---|
| cannot fork | no call path reaches `fork` at all | none |
| fork not reachable from dynamic code | no fork-reaching function is in the function table | none |
| reachable, instrumented | linked with `--dyncall-may-fork` | none; it works |
| reachable, not instrumented | header flag `FORK_FROM_TABLE` set without `DYNCALL_MAY_FORK` | `fork` under code the module called returns `ENOSYS` |

- `postlink` reports the class and, on request, what the flag would cost in instrumented functions and code size, so a package recipe can decide before anything runs. `postlink -v` prints the class. `--dyncall-report` prints the comparison; it rewrites the module both ways and measures the results. A build that goes through the compiler driver sets `WASMOS_POSTLINK_REPORT=<file>` in the environment, and every link appends its report to that file.
- For dynamically linked programs the kernel completes the picture at load time, because it assigns the table slots for symbols resolved across libraries.
- When the kernel refuses a `fork` for this reason it logs the module, so the fourth class is never silent.

**Measured on three programs [P3].** All three are in the fourth class as built today.

| Program | Functions | Instrumented without the flag | With the flag | Code size without → with |
|---|---:|---:|---:|---|
| busybox, statically linked | 1,867 | 335 | 1,075 | 0.70 MB → 1.13 MB |
| bash | 2,349 | 1,816 | 1,816 | 2.15 MB → 2.15 MB |
| Python (`libpython3.13.so`) | 6,431 | 5,615 | 5,618 | 6.79 MB → 6.79 MB |

- These were measured before `linux.SYS__syscall` counted as reaching `fork` (`abi.md` 8.2). A program that calls libc's `syscall()` from widely used code has more instrumented functions in both columns now.
- **For the two interpreters the flag costs almost nothing.** `fork` is reachable from their evaluation loops, so most of their code is instrumented already.
- **For busybox it triples the instrumented functions** and adds 60% to the code. This is the case the opt-in exists for.
- A raw forking `ecall` from RV64 code is treated like the fourth class unless the flag is set.

A recipe in the fourth class has two fixes: link with the flag, or stop calling `fork` by spawning through `posix_spawn`.

**The flag is per module, and what counts is the module that called into the code** (SUB-2622; until then one loaded module without the flag was enough for the refusal). What the packages do: `libffi.so` and Python (M4-14), and PCRE2's libraries, `pcre2grep` and `pcre2test` (SUB-2622; `libpcre2-8`: 142 → 147 instrumented functions of 268) are linked with it. `libc.so` is not: the flag takes it from 338 to 524 instrumented functions of 1,856, the added ones are those that call through a pointer, stdio among them, and `fprintf` and `snprintf` became 45% to 100% slower in a measurement. Every dynamically linked program would pay that, and needs it only for code that libc itself calls, a `qsort` comparator that is generated code: a `fork` under that is `ENOSYS` unless the image carries a `libc.so` linked with the flag. Below code a program or a library with the flag called, `libc.so`'s frames are those of any `fork` (`__libc_start_main`, `fork` itself), instrumented without the flag. A statically linked program decides for itself with its own link.

The kernel does not see the frames below the module that called into the code. Those of another module are instrumented as for a `fork` from a callback (`abi.md` §8.2): a module that called through a gate is counted by its own gate, but one that called the module with the flag through a plain function pointer has a frame that unwinds only if `postlink` found that its call can reach `fork`.

### 8.8 Code changes

JITs patch code in place and commonly use writable-and-executable mappings.

The interpreter keeps code decoded between calls, in a **decode cache** (`run_cached`, `crates/rv64/src/interp/cache.rs`), and still runs code exactly as memory holds it when it runs. Nothing has to be flushed for a change to be seen.

- **Blocks.** The cache holds blocks: the instructions from one address up to the first that always leaves it (a jump, `ecall`, `ebreak`, `fence.i`, an illegal instruction), at most 32, with the bytes they were decoded from. A branch that is not taken goes on in its block.
- **Self-validating.** Each time a block is entered, its bytes are fetched again, with one fetch for all of them, which asks the permission table, and compared with the bytes it was decoded from. If the fetch is refused or the bytes differ, the block is decoded again from memory, one instruction at a time. So whatever wrote the code or changed its protection between two blocks, the program's WebAssembly, the kernel, or another thread, the next block sees it.
- **Inside a block,** a store, `sc` or `amo*` that may reach the block's own bytes ends the block after it, so code that rewrites the instruction it is about to run runs the new one. Nothing else can change memory or its protection while a block runs.
- So `run_cached` gives the same events, registers and memory as `run`, instruction for instruction, with or without `fence.i`. That is stronger than RISC-V asks (a hart needs `fence.i` to see its own stores to code), and it makes the cache invisible to the differential tests (`arch-plan.md` M4-13).
- **Dropping blocks** frees what was decoded from code that is gone; it is never needed for a change to be seen. `mprotect`, `munmap` and anything else that changes the protection of a range drop the blocks with a byte in it (`ProcMem::protect_pages`, `discard_pages`); `riscv_flush_icache` (`GuestMem::flush_icache`) and `fence.i` drop all of them.
- **One per process,** in its `Store`: blocks are found by guest address, the threads of a process share its code and never run at the same time, and a forked child starts with an empty cache. The cache is direct-mapped, 2,048 slots chosen by the start address, so it is bounded (at most about 1.4 MiB) and a new block replaces whatever was in its slot.
- **Speed:** the same programs as before, in a release build on Apple silicon, through a gate and the kernel: a three-instruction loop runs at about 160 million instructions per second instead of 52, a call of a 64-byte loop of `lbu` at about 143 instead of 55 (`crates/vm/tests/rv64_dyncall_speed.rs`). The interpreter alone, on memory whose checks cost little: 243 and 222 instead of 84 and 83 (`cargo bench -p wasmos-rv64`).
- Only the owning process can change its code, and its threads do not run in parallel, so no cross-thread coordination is needed.
- **All of this is the interpreter.** Code that ran long enough to be translated ([8.13](#813-generated-code-translated-when-hot)) is native code, which is not compared with memory each time it runs. It is looked at again when the program says the code changed, which RISC-V requires of the program anyway.

### 8.9 What the guest sees

| Interface | Value |
|---|---|
| `riscv_flush_icache` (259) | drops the decode cache ([8.8](#88-code-changes)) and has the translated code in the range compared with memory before it runs again ([8.13](#813-generated-code-translated-when-hot)); flags other than 0 and `LOCAL` return `EINVAL` |
| `riscv_hwprobe` (258) | reports IMA plus F, D, C, V, Zba, Zbb and Zbs, and `MISALIGNED_FAST` (details in [`abi.md`](abi.md) §12.5) |
| `AT_HWCAP` | `0x20112D` (IMAFDCV) |
| `/proc/cpuinfo` | `isa : rv64imafdcv_zicsr_zifencei_zba_zbb_zbs` for every CPU |
| `uname -m` | unchanged (`wasm64`) |
| `/proc/<pid>/dyncall` | gate entries, instructions, calls out and `ecall`s of the process, and what the translating tier did: instructions run as translated code, regions, calls of regions, time spent translating (`abi.md` §12.7). A gate call adds its counts when it leaves, under the kernel lock it takes then anyway, so counting costs the interpreter nothing more. |

### 8.10 Conformance and later work

- `riscv-tests` (rv64ui, um, ua, uf, ud, uc), built against a user-mode environment, run on every change. The built binaries are committed. The floating-point ones are built without their comparisons of the exception flags and without the cases that set a rounding mode ([8.4](#84-the-interpreter)).
- Differential testing of the interpreter against the translator, bit for bit, and of both against the Sail and Spike reference models (exception flags and rounding modes aside), and fuzzing of the decoder and executor, run in CI.
- **The translating tier is [8.13](#813-generated-code-translated-when-hot).** Every test of dynamic code that has no clock in its output runs twice, interpreted and with every block translated before it first runs, and must write the same (`rv64_dyncall::run_wasm` in `crates/vm/tests`).

Guest libraries that generate code (libffi, JITs) need an "emit RV64" build flavour, because their native riscv64 ports assume the whole program is RISC-V code.

**libffi is the first (M4-14), and its port is small because the bridge does the work.** It is not the riscv64 port with a switch; it is about 80 instructions of RV64 and the marshalling in C.

- `ffi_call` fills the LP64D registers and stack slots and calls one RV64 stub that loads them and jumps to the target. The kernel reads the arguments by the target's own signature ([8.5](#85-calls-out-and-syscalls)), so libffi needs no table of signatures and calls any prototype.
- A closure is a 24-byte trampoline that jumps to a shared entry; the entry saves the argument registers and calls out to a WebAssembly function of libffi.
- What the port had to write is the lowering of C prototypes to scalars: aggregates, `long double`, variadic arguments (`abi.md` 12.2).
- A call through the stub costs about 1 µs against 10 ns for a function pointer. Python's `ctypes` runs on it, and CPython's `test_ctypes` is a CI job (`tests/conformance/suite-ctypes.json`).

**PCRE2's JIT is the second (M4-15), and needs no port at all.** Its code generator, sljit, has a riscv64 backend and takes its target from a macro, so the WebAssembly build names RV64GC and the JIT's code calls PCRE2's C helpers through their table indices with scalar arguments. Upstream's suites pass under the kernel and are a CI job (`tests/conformance/suite-pcre2.json`).

- It is also the benchmark of this tier (`tests/bench/pcre2_jit.py`, results in arch-plan M4-15): the interpreter runs the JIT's code at 140–190 M instructions/s, 40–240 times slower than native, so PCRE2's interpreter compiled to WebAssembly beats its JIT here in most scans. Entering RV64 code costs about 210 ns and a call out about 190 ns.

### 8.11 Runtimes whose interpreter is generated code: V8

V8's `--jitless` mode does not remove machine code. It stops allocating executable memory at run time, but the Ignition interpreter's bytecode handlers and the builtins are still architecture-specific machine code, generated when V8 is built and embedded in the binary ([jitless](https://v8.dev/blog/jitless), [handlers](https://v8.dev/blog/csa)). V8 has no portable C++ interpreter, and no Wasm backend to generate that code for. The guidance in the current `abi.md` that a jitless V8 runs at native Wasm speed is therefore wrong.

A wasm64 build of V8 has two possible shapes:

| Shape | How generated code runs | Fork |
|---|---|---|
| V8's own RISC-V simulator build | inside Wasm, by V8's C++ simulator; the kernel's interpreter and the gate are not involved | ordinary instrumentation; every frame is a Wasm frame |
| RV64 code in `PROT_EXEC` memory | by the kernel's interpreter, through the gate | needs `--dyncall-may-fork`, or no `fork` at all |

Either way JavaScript runs on an interpreter that is itself interpreted, in jitless mode and with the JIT. JavaScript engines with a portable interpreter avoid the problem entirely.

**Decided on 2026-12-03:** the second shape, for Node.js. It is the one the translating tier speeds up ([8.13](#813-generated-code-translated-when-hot)), and it needs no second interpreter inside the guest. `--jitless` is a run-time flag, so the same build runs with the JIT or without. Measured, the JIT is 2 to 23 times faster, so it is the default (M4-17).

Node also creates child processes through libuv, which forks and then execs on Linux. The package switches that path to `posix_spawn`, the one libuv has for macOS, which removes `fork` from Node and with it the question of forking under generated code; `node` is not linked with `--dyncall-may-fork`.

What the port changes in V8, and what it measured, is in arch-plan M4-17.

### 8.12 Whole ELF executables, translated ahead of time

*(Note: `wasmos-rv64-aot` has been removed; the architecture described here is implemented for `linux/aarch64` by `wasmos-aarch64-aot` — see [8.15](#815-aarch64-executables) and [`abi.md` section 18](abi.md#18-aarch64-executables).)*

Sections 8.1 to 8.11 are about machine code a WebAssembly program writes into its own memory at run time. A `linux/aarch64` *executable* is a different case: all of its code is known before it starts. This section is about one that is statically linked; one with shared libraries is made of several such translations ([8.14](#814-dynamically-linked-risc-v-executables)). The kernel translates it ahead of time and runs the result as an ordinary process.

**No WebAssembly in the middle.** The translator reads RISC-V instructions, with the decoder it shares with the interpreter ([8.4](#84-the-interpreter)), and writes Cranelift IR, the register-based SSA form the engine's compiler consumes. Going through WebAssembly would force every function through a stack machine with structured control flow and then ask the compiler to undo it.

**What the engine is given.** Two things, and the engine compiles them into one module:

- a *description* of the module (`ModuleDesc`, `crates/aarch64-aot/src/describe.rs`): its types, imports, exports, memory, tables, globals and segments. What it describes is an ABI v2 module, so everything that inspects a module keeps working: instantiation, `fork`, the caches. On Wasmtime this was an *envelope*, a WebAssembly binary with placeholder function bodies; the engine takes the description as a value, so no guest instruction and no part of the module is ever expressed as WebAssembly. The names of the functions, the address each starts at and the file's debugging sections go beside it ([13.9](#139-module-symbols)).
- a *function source* (`FunctionSource`): for each function of the description, a callback that builds its body as Cranelift IR. The engine has this for any embedder ([15](#15-the-engine), [`wasm-engine.md`](wasm-engine.md) §5.5), and it knows nothing about an instruction set.

**Functions stay functions.** One function of the executable becomes one compiled function of type `(pc) -> pc`, with the original name. The parameter is the guest address to start at; the result is the guest address execution continues at when the function returns.

- A direct call is a direct call. An indirect call or jump goes through the module's function table, which has one slot per sixteen bytes of code (*The function table*, below).
- A function is entered at its start in the common case. Any other address (a `longjmp` target, a landing pad, a `switch` through a jump table) enters through a per-function dispatch on the address: a binary search over the starts of its blocks, not a jump table with a slot for every two bytes of the function.
- A caller compares the address a callee returned with the return address it expected. If they differ (an exception being unwound, a `longjmp`, a coroutine switch), it returns that address to its own caller, until the loop in `__rv64_enter` re-enters guest code there. The guest's stack is in linear memory, so dropping native frames loses nothing.
- A function with an indirect jump the translator cannot explain also gets a second copy in which every instruction is an entry point. The ordinary copy hands over to it when it is entered somewhere unexpected.

**The function table.** An indirect call has an address and needs the function that contains it. Slot `(address - base) / 16` of the table gives it in one step, the engine's `call_indirect`, in all but a few cases:

- Nearly every indirect call is of a function's first instruction. So a slot holds the first function that starts in its sixteen bytes, and a slot in which none starts holds the function that contains them.
- That leaves two kinds of address whose slot holds another function: one in a function that starts in a slot after another function, and one in the last bytes of a function when the next one starts in the same slot. The function a slot holds therefore passes on an address of the slot that is not its own, straight to the function that contains it. This is on the cold side of the test every function makes on entry anyway (is the address my start?), before it loads a register.
- The cost is one more call, about a nanosecond on a call of four. Go aligns functions to sixteen bytes, so in a Go executable no call of a function pays it. In the C fixtures two to seven functions in a hundred start in a slot after another, each after a function of a few instructions.

Why sixteen: a process pays eight bytes of budget per slot. (When this was decided it paid them in every thread, because a thread was then another instance of the module; it is not any more, [9.2](#92-thread-context).) At first a slot stood for two bytes of code, so the table was four times the size of the code (38 MiB per thread for Go's compiler), and since a table has fewer than `DYN_BASE` slots, code could span 32 MiB at most. At sixteen bytes it is half the size of the code, and at thirty-two bytes one Go function in nine would take the extra step.

The slots are not written when a process is made. The tables are ones the engine fills lazily (`Extensions::lazy_tables`, set in `describe.rs`; `docs/wasm-engine.md` §4.4): a slot gets its function the first time something is called through it, and the call after that is the plain `call_indirect`. A shell has 67,000 slots and a child of it calls through a few hundred before it exits or calls `exec`, so writing them all was 5% of every `fork` and `exec`.

One table stands for code that lies together. The empty slots between pieces of code are paid for like any others, so a module is allowed 1 MiB of addresses of them in all; a piece of code across a gap that no longer fits gets its own table, and so does code past the 256 MiB a table can stand for. A module has up to sixteen tables. The two limits together tie the slots a file can ask for to its size, which matters because the engine builds each table's contents in host memory when it compiles the module. In a module with more than one table, an indirect call is a call of `__rv64_route`, which compares the address with each table's range and continues through the right one; only an executable linked that way pays for that. Such a process also has room for fewer threads, because a process may hold 1,024 tables ([3.7](#37-per-store-limits)) and each thread is an instance with all of them. What bounds an executable now is the engine's limit of a million functions in a module, and sixteen tables.

**Registers.** Inside a function the 31 integer and 32 floating-point registers are SSA values, so the compiler keeps them in host registers. Between functions they are WebAssembly globals. A per-function dataflow analysis stores only the registers a function has changed and reloads only the ones it reads, at calls, returns and system calls.

**Memory.** A guest address is a linear-memory address. Loads and stores are the engine's own `memory64` accesses, with the same bounds and page-protection behaviour as compiled WebAssembly.

**Null pointers.** A fault is a trap, and at a trap the registers a function holds as SSA values are gone, so in general a handler cannot run for one ([3.5](#35-the-fault-boundary)). A null pointer is the exception, because a program commonly recovers from it: the Go compiler leaves out a nil check where the load would fault anyway, and its `SIGSEGV` handler turns the fault into a panic. So an access through a base register that can be null (anything but `sp`, `gp` and `tp`) is preceded by a test of the address against the null page, which a RISC-V process cannot read either ([6.2](#62-page-protection)). The cold side stores the registers the function has changed and jumps to one block per function that asks the kernel (`SYS_sigfault`) whether a handler will take the signal, and either leaves for delivery with `pc` at the access or makes the access, which faults. A register is tested at its first access in a block and not again until it is written. In a long function without calls nearly every register becomes changed, and each test's cold side would store them all: `cmd/internal/obj/arm64.init` had 14,000 tests storing 22 registers each. So in a function with 256 tests or more, a test with more than eight changed registers stores them on the normal path instead, if its block is on no cycle, and the tests after it store only what changed since (`flow::choose_syncs`). Outside loops and outside small functions those stores cost nothing measurable.

**Exits.** Every way out of a function that is not a call (a return of an unexpected address, leaving for a signal) jumps to one of two blocks per function, so the engine emits two epilogues per function instead of one per exit.

**Fork** needs no instrumentation pass, because nothing lives on the native stack across a system call: after a call that may have forked, generated code checks the kernel block and returns up the stack, and `_start` re-enters at the saved address in both processes ([`abi.md` 16.5](abi.md#165-fork)).

**Signals** are delivered by the module, not by a libc ([`abi.md` 16.6](abi.md#166-signals)). The program's libc is stock riscv64 musl, or there is none, and it has no `__submilli_signal_poll`. Entering a handler means changing the guest's registers, and inside a function those are SSA values that only that function can store. So the poll is code of the function itself:

- after an `ecall` the registers are already in their globals, and the function checks `signal_pending` there;
- at a loop header and at function entry the engine's preemption check is the safepoint, as for WebAssembly ([10.1](#101-delivery-runs-inside-wasm)). When it finds a poll requested it does not call a poll function: it branches to a cold block of the function, which stores the registers the function has changed and leaves. The engine lets a body an embedder builds do that (`BodyCx::entry_poll`, `loop_header_with_poll`; [15](#15-the-engine)). The fast path has no instruction more than a WebAssembly loop has.

Delivery then builds Linux's riscv64 signal frame below the kernel's own, sets the handler's registers, and returns the handler's address the way a `longjmp` target is returned: down to the loop in `__rv64_enter`. The handler's return address is a table slot that holds the function which loads every register back from the frame. No native frame is held while a handler runs, so a handler may leave through `siglongjmp`, change the saved `pc`, or `fork`.

The price is in the register dataflow: a register that a loop has changed must hold a value at the loop's header on every path to it, so some functions load a few more registers on entry.

**Threads** are made by the module too ([`abi.md` 16.8](abi.md#168-threads)). The program calls Linux's `clone`; the kernel's interface is `SYS_thread_clone` and an exported `__submilli_thread_start` ([9](#9-threads)), which a WebAssembly libc implements and a RISC-V libc has never heard of.

- The register file is globals that have a value for each thread ([9.2](#92-thread-context)), so the new thread's registers are not its creator's. On Linux the new thread starts with a copy of them, and programs rely on it: `gp`, a `tp` that was not replaced, the callee-saved registers of a `clone` written in C. The module writes the whole register file into a page it maps for the purpose, passes the page as the `boot` argument, and `__submilli_thread_start` loads it on the new thread and unmaps it.
- The page is the one place that is certainly free. Linux writes nothing to the new thread's stack, and the Go runtime keeps the thread's arguments below the stack pointer it passes. The kernel block's scratch area belongs to the creator, which can call `clone` again before the first thread has run.
- The page is `MADV_DONTFORK`, so a `fork` by another thread before the new one has run leaves it out of the child, where nothing would unmap it.
- Neither the kernel nor the VM layer changed. The cost is one `mmap`, one `madvise` and one `munmap` per thread, next to the kernel block and the stack a thread already costs.
- `lr`/`sc`: the reservation is two globals, so each thread has its own. A function that contains an `sc` drops it wherever another thread of the process may have run: at its entry and its loop headers (the engine's preemption points), after a call and after an `ecall`. Whatever happened before control last arrived in that function is thereby forgotten, so no other function needs the store. On Linux a thread switch drops the reservation; this gives the same result without the kernel knowing the module has one.

**Vectors** ([`abi.md` 16.9](abi.md#169-vectors)) are not lowered to IR. A thread's vector state is 544 bytes of its memory at the address in the global `rv64.vstate`, mapped at its first vector instruction, and every vector instruction is a call of the imported `submilli.__rv64_vector` with that address, the instruction word and the scalar registers it reads. The VM executes it on the interpreter's vector unit ([8.4](#84-the-interpreter)) over the process memory, so translated and interpreted code give every vector instruction the same result, and nothing in the translator knows what a vector instruction means. The state being memory makes `fork` and threads need nothing further, and the signal frame copies it into Linux's vector context and back. A call per instruction is slower than lowering each one to the engine's SIMD instructions would be; that is the step to take if a program spends its time in vector code, and it can be taken one operation at a time behind the same import.

**Compile cost.** The engine computes a table's contents at compile time only up to its default limit of 1 Mi slots; past it, `_start` would set the table one element at a time, which made that one function tens of millions of IR instructions for a few MiB of code when a slot stood for two bytes. A slot per sixteen bytes reaches the limit at 16 MiB. The VM raises the limit to the largest table the kernel allows (`Config::precomputed_table_limit`). With that, the dispatch, the shared fault block and the exits, translating Go's compiler takes about a tenth of the memory and time it did (`arch-plan.md` M4-25). Register allocation is most of what remains.

**Caching.** The translator runs only on a miss of both module caches ([3.4](#34-instantiation)). A translated module is stored and mapped back like any other. Its cache key is the SHA-256 of the ELF file together with a fingerprint of the translator: a hash, taken at build time, of the translator's sources, the ABI crate and the engine patches. A change to how code is generated therefore misses every existing entry, with no version to bump. The engine's own version and settings are covered by the cache directory's name, as for WebAssembly.

**Trust.** The executable comes from a guest filesystem. The translator runs in the host process and treats the file as hostile: it is `#![forbid(unsafe_code)]`, every size derived from the file is bounded, and a malformed file is `ENOEXEC`. The code it generates reaches memory only through the engine's checked accesses and the host only through the module's imports, so it can do nothing compiled WebAssembly cannot. The engine does not enforce that, though: the hook accepts any Cranelift IR. The translator is therefore part of the trusted computing base ([16](#16-security-model)), and the rule that keeps it safe is that every load and store it emits goes through the hook's bounds-checked address computation.

**Not yet** (`arch-plan.md` M4-24): instructions beyond RV64GCV. Dynamically linked executables are [8.14](#814-dynamically-linked-risc-v-executables). A handler for a fault other than a null pointer does not run, as for WebAssembly ([3.5](#35-the-fault-boundary)). Neither changes the design above.

### 8.13 Generated code, translated when hot

The interpreter runs generated code at 140 to 250 million instructions a second, 40 to 240 times slower than the same code runs natively (M4-15, M4-17). Code it has spent long enough on is translated to native code by the translator of [8.12](#812-whole-risc-v-executables-translated-ahead-of-time) and the engine, and runs there from then on. Everything else stays on the interpreter: cold code, and the instructions the translation leaves out.

```text
gate ─► dyncall loop ─► interpreter ──(a block is hot)──► region ─► region ─► region
              ▲               ▲                               │ table of regions
              │               └── an address no region has ◄──┘
              └── ecall, call out, return, signal poll, fault ◄┘
```

**What is translated: blocks the interpreter ran for many instructions.**

- The interpreter counts, for each block it enters, the instructions of the block (`Heat`, `crates/rv64/src/interp/heat.rs`: 32,768 counters found by address, a new block taking the place of an old one). When a count reaches the limit, 100,000 instructions, `run_profiled` returns `Event::Hot` at that block, and the region around it is translated.
- **Instructions, not calls,** because the cost is in instructions: compiling a region takes about 0.35 ms plus 9 µs for each of its instructions, and the interpreter runs one in about 6 ns. A region of 256 instructions costs what interpreting 400,000 does, and a long loop called once is worth more than a short function called a thousand times.
- **The limit was measured,** on Node.js starting up (15 million instructions, most of them run once) and on four workloads after it (M4-16 in `arch-plan.md`). At 5,000 start-up takes twice as long, spent translating 340 regions; at 100,000 it translates 25 and takes what it takes without the tier, and the workloads are as fast as at any lower limit; at 500,000 they begin to slow down.
- `StoreResourceLimits::region_heat` is the limit and `regions` how many regions a process may have. `WASMOS_RV64_TIER=off` in the kernel's environment turns the tier off, and `WASMOS_RV64_TIER=<n>` sets the limit; zero translates every block before it first runs, which is how the tests cover the tier.

**A region** is found from the hot block (`region::discover`, `crates/rv64-aot/src/region.rs`): the blocks reached by falling through, by branches and by direct jumps, nearest first, until they hold 256 instructions.

- A loop is inside one region, with its registers in machine registers all the way round.
- A call is not followed: the callee is a region of its own when it is hot. The address the call returns to is followed, and the region can be entered there.
- A `jalr` ends the region, and so does an instruction regions do not contain: `ecall`, `ebreak`, `fence.i`, the atomic, CSR and vector instructions, and anything illegal. The interpreter runs those.
- Between an `lr` and its `sc` the interpreter does not report a block and does not leave for a region. Leaving drops the reservation ([8.4](#84-the-interpreter)), and a block that is translated is left for every time, so the `sc` would fail every time round.

**A region is a module with one function, `(hart, pc) -> pc`.** The translator builds its body as Cranelift IR with the code of [8.12](#812-whole-risc-v-executables-translated-ahead-of-time) (`Lower`, with a hart in place of the register globals), the engine compiles it from the same kind of source ([15](#15-the-engine)), and it is instantiated in the process's Store with the process's memory.

- **The hart is the interpreter's.** `wasmos_rv64::Cpu` has a fixed layout (`Cpu::LAYOUT`), and a region is called with the address of the thread's `Cpu` in the host. It loads the registers it reads when it is entered, keeps them in machine registers, and stores the ones it changed where it leaves. Nothing is converted between interpreted and translated code, and the instruction count goes on in the same field.
- **Memory** is reached as compiled WebAssembly reaches it: through the process memory, bounds and page protection included.
- **A region returns the address to go on at.** Two values that no address can be say something else: a signal poll was requested, and (from the function for an empty table slot, below) nothing ran.

**Regions run one into the next.** Calling a function of an instance from the host costs about 200 ns, forty times a call inside compiled code, and generated code is all short pieces: a call, a return, a jump to a shared tail.

- Each process has a table of 16,384 function references, with one slot for each hash of an address. A region that ends at an address makes a tail call to what the slot of that address holds.
- A slot holds a region that can be entered at an address with that hash, or a function that returns the address it was given. A region checks the address it is called with and returns it when it has no entry there, so a slot never has to be right, only safe. Of two entries that share a slot the second is entered from the host.
- What comes back to the host loop (`dyncall::tier::run_code`) is therefore an address no region has: the return to the gate, a call out to WebAssembly, an `ecall`, an instruction for the interpreter, or code that is not hot. The loop does with it what it did before there were regions.
- With the table, a call of a 64-byte loop runs at 3.8 G instructions a second; through the host for each transfer it was 0.58 G; interpreted it is 0.14 G.

**Faults are exact.** A handler for `SIGSEGV` sees the registers of the faulting instruction and may change them (`abi.md` §12.8; V8's WebAssembly trap handler relies on it).

- Before each load and store a region stores the registers it changed and the instruction's address to the hart (`flow::analyze_region` makes every such instruction a point where the hart is whole).
- When the access traps, the region is gone from the stack and the hart is what the interpreter would have at that instruction. The interpreter runs that one instruction and reports the fault as it always did.

**Preemption and signals.** A region has the engine's preemption check at its entry and at every loop header. A thread that is preempted there stays inside the region; its hart is its own. When a signal poll is requested, the check branches to a block of the region that stores the hart and returns, and the host loop delivers the signal as it does between two runs of the interpreter ([8.6](#86-preemption-signals-and-blocking)). A region built as own code ([8.17](#817-aarch64-code-reused-on-arm64-hosts)) only compares at its entry, the engine's clock with its thread's word, and returns the same way when the clock has reached it, which it has after every tick; nothing but a safepoint moves that word on, so the host loop takes the engine's safepoint first (`Caller::safepoint`, [`wasm-engine.md`](wasm-engine.md) §3.7), where the thread also yields if its deadline has come, and then delivers what waits.

**Code changes: the RISC-V contract.** Translated code is not compared with memory each time it runs, as a decoded block is ([8.8](#88-code-changes)). It is looked at again when the program says its code changed, which a program for RISC-V must do, and V8, sljit and libffi do.

| Event | What happens to a region with a byte in the range |
|---|---|
| `riscv_flush_icache(start, end, flags)` | it leaves the table, and before it next runs its bytes are compared with memory: the same, it goes back; changed, it is dropped and its blocks count from zero. `end <= start` is every address. |
| `fence.i` | the same, for every region |
| `mprotect`, `munmap`, `mmap` over it, `madvise(MADV_DONTNEED)` | dropped |

- A program that stores over code that was translated and says nothing may run the old code. On the interpreter it runs the new code, which is more than RISC-V promises.
- A thread that was preempted inside a region goes on in that region when it runs again, whatever another thread did to the code meanwhile, until it leaves the region.
- A region that is dropped stays in the Store.

**A Store never gives a module back,** so the regions of a process are a budget that is only spent: 4,096 ([3.7](#37-per-store-limits)). A process that generates code without end fills it, and its new code then runs on the interpreter. Releasing a module from a live Store is something the engine has room for and does not do yet (SUB-2943; [`wasm-engine.md`](wasm-engine.md) §11).

**Compiled once per host.** The host keeps the compiled module of each region under a hash of everything it was generated from: the translator's fingerprint, the hart's layout, the table's size, the region's head and the bytes of its code with their addresses. A forked child, or a second process running the same program at the same addresses, instantiates what the first compiled. Nothing is kept on disk yet.

**The hart's address is the one thing here the engine does not check.** A region loads and stores at constant offsets inside the `Cpu` it is given, without a bounds check. That is safe because of who can call a region: its function is in the region's own instance and in the table of regions, which only regions import. No WebAssembly of the guest can name either, so the address always comes from `dyncall::tier::call`. Nothing may put a region's function where guest code can call it ([16](#16-security-model)).

**Measured** in a release build on Apple silicon, Node.js 26.14 (`node` is V8 for wasm64, generating RV64 code, M4-17):

| | Interpreter only | With the tier |
|---|---|---|
| Start-up to the first task | 395 ms | 420 ms, 26 regions |
| `fib(27)` | 288 ms | 27 ms |
| A loop of 10⁷ additions | 425 ms | 17 ms |
| Sorting 200,000 numbers with a comparator | 5,860 ms | 530 ms |
| 2,000 `JSON` round trips | 21 ms | 21 ms |

What it does not speed up is what happens outside the code: entering it through a gate (about 210 ns) and calling out of it (about 190 ns). The sort makes 200,000 calls out; the `JSON` round trips are almost all calls out.

And on OpenJDK 25.0.5.1 (`libjvm.so`, `java`, `javac` and the JDK libraries compiled to `wasm64-submilli-linux-musl`; HotSpot Server's template interpreter and C1/C2 emit RV64GC + `Zba`/`Zbb`/`Zbs` code, while OpenJDK Zero interprets bytecodes in WebAssembly C++; `tests/bench/JavaTierBench.java`):

| | OpenJDK Zero (Wasm64 C++) | HotSpot `-Xint` | HotSpot Server (`tier=off`) | HotSpot Server (cold, with tier) | HotSpot Server (steady, with tier) |
|---|---|---|---|---|---|
| `java -version` (warm module cache) | 783 ms | 1,539 ms | 1,558 ms | 1,530 ms, 87 regions | — |
| `fib(34)` | 9,912 ms | 3,414 ms | 2,681 ms | 85 ms (99% translated, 36 regions) | 69.0 ms/iter (100% translated, 15 region calls) |
| A 64-bit arithmetic loop of 10⁷ iterations | 7,707 ms | 2,604 ms | 642 ms | 81 ms (98% translated, 20 regions) | 18.1 ms/iter (100% translated, ~1.0× native) |
| `Arrays.sort` on 200,000 `int`s × 3 | 13,410 ms | 2,966 ms | 2,293 ms | 715 ms (94% translated, 105 regions) | 66.4 ms/iter (100% translated, ~3.0× native) |
| Binary trees of depth 12 × 200 (allocation + G1GC) | 4,460 ms | 1,218 ms | 906 ms | 90 ms (98% translated, 8 regions) | 35.4 ms/iter (100% translated) |
| String/JSON scanning × 15,000 | 25,864 ms | 5,905 ms | 1,703 ms | 316 ms (94% translated, 54 regions) | 34.6 ms/iter (99.9% translated) |
| `javac JavaTierBench.java` | 39,536 ms | 16,760 ms | 25,254 ms | 23,409 ms | — |

**Not done:** a cheaper gate and call out; `lr`/`sc`, CSR and vector instructions in regions; a compiled-region cache on disk; compiling off the thread that runs the code; releasing regions (SUB-2685).

### 8.14 Dynamically linked RISC-V executables

A program from a distribution is not statically linked. Its `PT_INTERP` names a dynamic linker, and its code is spread over files that are mapped when it starts or later: the linker, libc, the libraries it needs, the ones it opens. The guest-visible contract is [`abi.md` 16.10](abi.md#1610-dynamically-linked-executables).

**The program's own linker links it** (Appendix D, question 11). The alternative was to bind each library the way the dynamic-link runtime binds WebAssembly libraries: the kernel reads `DT_NEEDED`, applies relocations and resolves symbols. That would be a second implementation of what `ld.so` does, and it would have to match each libc: musl's linker *is* its libc, glibc's shares private state with `libc.so.6`, and both own thread-local storage, `dlopen`, `dl_iterate_phdr`, symbol versions, IFUNCs and lazy binding. Everything the linker does is system calls and stores to memory, which already work. The one thing it cannot do here is make the bytes it maps executable. That part is the kernel's.

**A module per file.** Each file is translated on its own ([8.12](#812-whole-risc-v-executables-translated-ahead-of-time)) into a module of its own, cached under the SHA-256 of the file, the translator's fingerprint and whether it was translated as a program or as an object. A library is therefore compiled once per Host and shared by every program that maps it, in memory and on disk, and replacing one library invalidates one entry. There are three shapes of module:

| | Memory contents | Registers | Tables |
|---|---|---|---|
| A static executable (8.12) | its own, as data segments | defines them | its own |
| An executable with a `PT_INTERP` | its own | defines and exports them | its own, then the directory |
| An object: a library, or the linker | none: the linker maps the file | imports the executable's | the directory, then its own |

**Position.** An object is translated for one address (64 KiB) and runs wherever it is mapped. The difference is a mutable global of its module, `rv64.bias`, set when it is bound. Every address the code derives from its own position has the bias added: `auipc`, the return address of a call, the `pc` a system call or a fault reports. A function reads the global once, on entry, and only if it needs it. Calls and jumps inside the module stay what they were: direct, or through its own table by `(address - bias - base) / 16`.

**One register file.** The executable's instance defines the register globals; every object's instance imports them, with the memory and the kernel block. The kernel block is the first thread-scoped global a process's store is given and the registers are the next, so the register file starts at cell 1 of every thread's block (`REGISTER_CELL` in `crates/vm/src/aarch64.rs`), which every module is compiled with (`Options::registers_at`, the engine's `thread_cell`): compiled code has a register at a constant distance from the thread's block, and the engine refuses a module in a store where that is not the cell. The cell is part of the cache key. Host code that takes the whole file, which is every entry of the interpreter and of `__a64_resume`, reads and writes those cells directly (`RegisterFile` in `crates/vm/src/dyncall/a64/regfile.rs`, over the engine's `ThreadCell`, found once for a process), not one global at a time through the store. A call from one module into another finds its arguments where the caller put them, and `fork`, signals and threads see one set of registers whichever module was running.

**The directory** is how a jump finds code in another module. It is a table of the executable with one slot for each 64 KiB of the address space, holding the function `__rv64_arrive` of the module whose code is mapped there: `(pc) -> pc`, a tail call through that module's own table. An indirect call or jump first tests the address against its own module's code (inline, or in `__rv64_route` if the module has several tables), and only an address outside it goes through the directory. Address space is given out in whole kernel pages, so two files never share a slot. The executable's own code is in the directory too, for the calls back into it.

- A call into a library is the program's PLT stub, which is an indirect jump: 6.8 ns against 3.1 ns for a direct call in the same module, and the same through a pointer (6.6 ns against 3.6 ns). A library calling back through a pointer pays it again.
- The same program linked statically and dynamically runs at the same speed where it does not call libc in a loop (`arch-plan.md` M4-23).

**Start.** The kernel reads the linker's file while it reads the executable (the pass that reads a WebAssembly program's libraries reads this one file). The VM maps it in the `mmap` region, binds its module, and sets `rv64.pc` to its entry point; the executable's `_start` continues there instead of at its own entry, and puts `AT_ENTRY` in the auxiliary vector beside the program headers it already describes. The VM adds `AT_BASE` and the page size.

**Mapping code.** After that the kernel only sees `mmap`. A private mapping of a file with `PROT_EXEC`, in a process with small pages, ends in a control (`SyscallControl::MapCode`) that suspends the thread as a `dlopen` of a WebAssembly library does. The VM reads the file, works out from the mapping's address and file offset where the file's address 0 is, takes the module from the cache or compiles it, instantiates it over the executable's exports, sets its bias and fills its directory slots (`crates/vm/src/rv64_link.rs`). The call then returns what `mmap` returned. A `dlopen` is the same thing later; the kernel does not know the difference.

- A file that is not a RISC-V object, or that the translator refuses, stays mapped as data.
- A linker maps a file's code in more than one call. A module already bound at the same bias is not bound again.
- Nothing is unbound at `munmap`. A binding ends when another file's code is bound over its addresses, or with the process. musl never unmaps a library; glibc does at `dlclose`, and a jump into the unmapped library then runs its old code on whatever is there now instead of faulting.
- The file is read and hashed whole at each mapping of code. For libc that is a few milliseconds per `execve`. An identity for an open file that is cheaper than its hash would remove it.

**Finding functions in a stripped library.** A translated function is entered at its start, so the translator has to know where functions start (8.12), and a distribution's libraries have no symbol table. An object's functions come from `.dynsym`, from the addends of its relative relocations (`R_RISCV_RELATIVE`, `R_RISCV_IRELATIVE`, and the packed `DT_RELR` form: the function pointers in its data), from `DT_INIT` and `DT_FINI`, and from the unwind index (`.eh_frame_hdr`), which has an entry for nearly every function (`elf/hints.rs`). An address that is none of these is still reached, through the per-function dispatch.

Relocations in code (`DT_TEXTREL`) are refused for an object: the linker would rewrite instructions that have already been translated.

**Threads share the instances.** A linked process has one set of instances, the executable's and one per mapped file, and its threads all run in them, as the threads of any process now do ([9.2](#92-thread-context)). The register file is the executable's globals, which every object imports, and each is a global with a value for each thread (`crates/vm/src/elf_link.rs`): nothing is written when another thread runs. (On Wasmtime the VM swapped the register file, 70 globals for RISC-V, whenever another thread of the process ran, and a thread of a static executable was another instance of the module; creating and joining a thread then cost 51 µs against 41 µs for the static executable.) A new thread starts with its stack pointer and kernel block and loads the rest from the page its creator filled, as in 8.12.

**Fork.** The child's Store gets a new instance of the executable, and then each object bound in the parent is bound again at the same bias. Memory is copied as for any process ([7](#7-fork-exec-and-spawn)), so the linker's own state in the child is the parent's.

**A linker run as a command.** `ld.so PROGRAM` and `ld.so --list PROGRAM`, which is `ldd`, start a process whose executable is the linker. It is recognised as one (`ET_DYN`, no `PT_INTERP`, a `DT_SONAME`) and gets the directory and small pages like an executable that names a linker; the program it maps is bound as an object.

**Pages.** These processes are told pages are 4 KiB ([6.6](#66-4-kib-pages-for-programs-linked-for-them)).

**Trust.** Every file a linker maps is as hostile as an executable, and goes through the same translator under the same rules (8.12). The exports the modules are bound by have names in the `rv64.` namespace, and only the kernel instantiates an object, over one executable's exports. An object's module cannot name another process's memory or registers.

**Not done.** Unbinding at `munmap`. Guard pages below 64 KiB (6.6). glibc picks implementations by `riscv_hwprobe` and may choose vector ones, which run through the vector unit a call at a time (8.12 *Vectors*).

### 8.15 AArch64 executables

A `linux/aarch64` executable runs the way a `linux/riscv64` one does: translated ahead of time into Cranelift IR ([8.12](#812-whole-risc-v-executables-translated-ahead-of-time)), a module per file, linked by the program's own dynamic linker ([8.14](#814-dynamically-linked-risc-v-executables)). The guest-visible contract is [`abi.md` section 18](abi.md#18-aarch64-executables). This section says what is shared with the RISC-V path, what is a second copy, and where AArch64 made a different choice.

**Two crates per instruction set, one loader.**

| | RISC-V | AArch64 |
|---|---|---|
| The instruction set: decoder and reference executor, no dependencies | `wasmos-rv64` | `wasmos-aarch64` |
| The translator: ELF to envelope and Cranelift IR | `wasmos-rv64-aot` | `wasmos-aarch64-aot` |
| Loading, caching, binding the modules of a process | `crates/vm/src/elf_image.rs`, `elf_link.rs` | the same code |

- The translators are separate because nearly all of a translator is the instruction set: the lowering, the register file, the signal frame, the system call convention. What the two have in common in shape (the module's description, the function tables, the dataflow over registers, the dispatch on an address) is the same design written for another register set, and is kept in step by the tests both have, not by a shared crate. The RISC-V path is expected to go; a third instruction set would be the time to factor.
- The VM knows a translator through two values. `ElfArch` (`elf_image.rs`) is chosen from `e_machine` and gives the target header, the cache key, the compile function and the layout of a file. `LinkAbi` describes the register file a process's modules share: the module name (`rv64`, `a64`), the globals with their types (`i64`, `f64`, `v128`), and which are the stack pointer, the program counter and the reservation. `ElfLink` binds, forks and swaps register files through it and has no instruction set in it.
- A process has one instruction set, the executable's. A linker or a library for another is not bound.
- The engine knows of no instruction set: it is given a description and a source of bodies ([15](#15-the-engine)).

**The register file.** `x0`..`x30`, `sp`, the flags, `FPCR`, `FPSR` and `TPIDR_EL0` are `i64` globals, and `v0`..`v31` are `v128` globals. Within a function they are SSA values, loaded when first used and stored where another function or the kernel can see them, by the same liveness analysis as for RISC-V (`flow.rs`), over a register set of 128 bits: the general registers, `sp`, the flags as one member, and the vector registers. Register 31 is `sp` or the zero register by instruction; the decoder resolves it, so nothing after it has to know.

**Flags are computed when read.** Most instructions that set NZCV are followed by one that sets them again, or by a single conditional branch. The lowering keeps what the flags were computed from (`FlagSrc`: the operands of an addition or subtraction, a logical result, a floating-point comparison) and turns a condition on them into one comparison of those operands. The four bits are materialised only where they leave the block: at a call, a system call, a signal, `mrs nzcv`, or a block with several predecessors that reads them. A `cmp` and `b.lt` is one compare and one branch in the generated code.

**Instructions are four bytes**, always, at addresses that are multiples of four. A function table slot is sixteen bytes, four instructions, and an address that is not a multiple of four starts nothing. There is no second copy of a function for entry in the middle of an instruction, which RISC-V's compressed instructions need.

**Floating point is compiled, and so is the Advanced SIMD that programs run most.** Scalar floating-point instructions, loads, stores and moves of SIMD registers (which is what `memcpy` and a function prologue are made of), and the SIMD instructions `wasmos_aarch64::simd::form` describes are Cranelift instructions. Every other SIMD instruction, and CRC32, is one call of the host function `submilli.__a64_exec`, which executes the instruction word with `wasmos_aarch64::step`:

- The module stores the vector registers the instruction reads into a page of the thread's memory, calls, and loads the ones it writes. Which those are comes from the decoder (`simd::operands`), so the call moves two or three registers, not thirty-two.
- That was the first way for all of Advanced SIMD, for correctness: several hundred instructions with saturation, rounding, narrowing and polynomial arithmetic, one implementation of them (`crates/aarch64/src/simd/`) checked against a processor (below), and translated code running that same implementation. The cost is a host call per instruction, 320 to 420 ns, which put the call on hot paths of programs that never use SIMD by hand: Go's `memequal`, `IndexByte` and random numbers, OpenSSL's SHA-256, V8's string scanning.
- **What is compiled is what the executor's own decoder describes.** `simd::form(word)` turns the executor's plan of an instruction into a form a compiler of vectors has: an operation on lanes of one size (integer arithmetic, comparisons, bitwise selects, shifts and shift-inserts by an immediate), the same on pairs of lanes or across a register, lanes widened or narrowed, a permutation of bytes, a table lookup, a constant, a lane to or from a general register, or a load or store of whole lanes in order. A permutation is found by running the executor's plan on registers whose bytes say where they come from, so `zip`, `uzp`, `trn`, `ext`, `rev`, `dup` and `ins` of an element are one form, a Cranelift `shuffle`. `lower/simd.rs`, `simd_lanes.rs` and `simd_mem.rs` give each form its code; a word `form` does not describe goes to the executor, and `lower::on_executor` asks the same function, so a region of generated code and translated code agree on what they hold (8.16). `form` leaves out what Cranelift does not lower on every host (a product of bytes) and everything of floating point, saturation and rounding, which no profiled program ran often.
- Three checks keep a form honest. `simd/form_tests.rs` evaluates each form from its documentation alone and compares it with the executor on random words and registers. The processor's vectors run through translated code (`aarch64_differential.rs`) and through regions (`a64_differential.rs`), on arm64 and, for the SIMD files, on an x86-64 build. A lowering changed on purpose to a wrong one fails a hundred of them.
- **What is left goes to the host, and can be counted.** `WASMOS_A64_EXEC_PROFILE=<file>` makes `__a64_exec` count each instruction word it executes and write the counts when a process ends (`dyncall/a64_profile.rs`). With the first forms, the calls of a `go build` and `go vet` went from 61 million to none, of Python's `hashlib` and three compressors from 10.3 million to 404, and of Node.js `--jitless` from 650,000 to 1,162 (SUB-2727). `extra.elf simd`: `simd-int` 6,482 to 26 ms and `simd-bytes` 1,932 to 7.7 ms, against 12 and 1.6 ms native; the vectorised `sha256` of `bench.elf` 8,692 to 893 ms; `simd-float` and `nbody`, floating point in vectors, are unchanged.
- `Lower::inst` (`lower/ops.rs`) and `interp::execute` match on `decode::Op` without a wildcard arm, as for RISC-V. An instruction is in both or in neither.

**The floating-point model is fixed** (`crates/aarch64/src/fp.rs`, `abi.md` 18.9): round to nearest, a default NaN for every arithmetic NaN, no exception flags. It is what Cranelift's instructions give on every host after one canonicalising select, so a result does not depend on whether the host is x86-64 or arm64. Rounding modes other than nearest and the half-precision conversions go to the executor.

**Atomics.** An exclusive load records address and value in two globals, and the exclusive store is a compare-and-swap against the value, valid only if nothing could have run in between; the reservation is dropped at every call, loop header, system call and signal. The LSE instructions are Cranelift's atomic read-modify-write and compare-and-swap. `abi.md` 18.2 has what a program can observe.

**Signals, faults, threads, fork** are the RISC-V design with arm64's structures: the module writes Linux's `rt_sigframe` below the kernel's frame and loads every register from it on return; a new thread's registers travel in a page; `fork` unwinds to `_start` between two functions, where the whole state is globals and memory. The kernel's `struct sigaction` and open flags are arm64's already, so the two conversions the RISC-V module and kernel make are absent. Because a translated AArch64 thread keeps its stack and return addresses in linear memory and its register file in module globals, a Wasm trap on a memory access, misaligned atomic, wild indirect jump, or host call-stack overflow does not lose architectural state: `flow.rs` flushes dirty registers before every memory access, every instruction's source location is the address it was linked at and every module exports `a64.base_pc`, so a frame of a trap (`Frame::location`) gives back the exact guest `pc` (`resolve_frame_pc`), on a cold compile and on a module loaded from the cache alike, and `crates/vm/src/a64_fault.rs` probes the faulting instruction without mutating memory, queues `SIGSEGV` or `SIGBUS` if a handler can take it, and restarts the thread on a replacement fiber through `a64.fault_resume` (`__a64_signal` -> `__a64_enter`; SUB-2742).

**Calls that are left.** A guest call is a host call, so the frames of a chain of calls that a program leaves without returning (`longjmp`, a handler's `siglongjmp`, a C++ `catch`) stay on the host stack: the `br` that ends `longjmp` is a tail call from the frame it is in, and the frames below it are never returned through. A program that does that in a loop and goes on making calls would use the host stack up, where on Linux it runs to the end. So a guest function that calls checks the host stack at its entry (`Lower::unwind_if_deep`). Within 32 KiB of the engine's limit it returns its own address instead of running, every frame below gives it back as for any return to an address its caller did not expect, and `__a64_enter` calls it again with nothing on the host stack. Nothing is lost: at a function's entry the whole state of the thread is in the register file and memory, and a call that is still to return comes back through `__a64_enter` as well. A function that calls nothing adds one frame and does not check. The check is two loads, a comparison and a branch (SUB-2736). The fork's part is `ForeignCx::stack_limit`, the limit the prologue checks.

**Code generated at run time** is not translated ahead of time, since it does not exist then. An AArch64 process runs it on the interpreter and the tier of regions that a WebAssembly program's generated AArch64 code runs on, entered through the code directory of a dynamically linked process, or from the tables of a statically linked executable ([8.16](#816-generated-aarch64-code)).

**How it is known to be right.** Three things execute AArch64 instructions: a processor, the executor, and translated code. They are held to one answer.

- *Vectors recorded on a processor.* `crates/aarch64/tests/native/` runs instruction words on an arm64 machine, each once from a state derived from a seed, and records what changed: about 170,000 words over every instruction class, with operands chosen for the edges (saturation limits, NaNs, shift counts at the width). The vectors are committed (`tests/vectors/`), so no test needs the processor.
- *The executor replays every vector* on every host (`tests/native_vectors/`), and checks on the way that whatever changed is in the def set `Inst::uses_defs` gives and that the result does not depend on a register outside the use set. The liveness analysis of the translator depends on exactly those two properties.
- *Translated code runs the same vectors* (`crates/vm/tests/aarch64_differential.rs`): the words are put into an executable, a function per test, translated, run in an `Os`, and the state each leaves is compared with the processor's. One vector in sixteen runs with the workspace tests and all of them in CI, on every host a release is built for.
- *What the processor refuses.* `legality.py` runs words the decoder rejects and words it accepts on the processor and compares; the refused ones are a committed list the decoder is tested against.
- *Fuzzing* (`fuzz/src/a64.rs`): the decoder and the SIMD unit agree on which words are whose and which registers they touch; an instruction changes nothing outside its def set; a fault changes nothing at all; and `step` is `run` of one instruction.
- *Generated code runs the same vectors too,* on the interpreter with its decode cache and as translated regions ([8.16](#816-generated-aarch64-code)).
- *Programs.* The fixtures of the RISC-V path, built for `aarch64-linux-musl` (`crates/kernel/tests/fixtures/aarch64/`), with the same expected output: C and C++ with exceptions, processes, signals, threads, a Go-like runtime's use of them, dynamic linking with `dlopen`, and Alpine's dynamic linker and BusyBox as shipped.

**Jump tables.** A `switch` is a load from a table and a `br`, and the translator reads the table to learn the targets (`jumptable.rs`), as for RISC-V. On AArch64 the entries are offsets, counted in instructions, from a label in the code that the compiler takes the address of with `adr`. An address of code taken as a value normally starts a function; this one must not, or the function is cut in two at the label and the jump leaves it. So the label is recognised from the `add` that scales the entry, even when the table itself cannot be read because the compiler kept its address on the stack (GCC does, in large functions). In that case the jump stays unexplained, its function gets the enter-anywhere copy, and so does a function after it that starts only at a guessed address.

**Size.** The limits are those of 8.12: 995,904 functions and sixteen tables of 256 MiB of code each. The measure taken is Alpine Linux's Node.js 22 for aarch64, as shipped: a 51.6 MB stripped executable linked against seventeen shared libraries. Finding its 63,154 functions and planning its two tables takes under a second; compiling it and its libraries takes 25 seconds on a fourteen-core machine the first time, and a start from the cache 1.4 seconds. It runs with `--jitless`, V8's interpreter: scripts, `crypto`, `zlib`, files, timers, ICU and child processes work. A table slot costs eight bytes per thread for sixteen bytes of code, as before, which is 12.6 MB for this program.

### 8.16 Generated AArch64 code

Sections 8.1 to 8.13 are about RV64 code a process writes into executable memory. A process can generate AArch64 code instead, and it runs the same way: interpreted, safe by construction, translated when hot. The guest-visible contract is [`abi.md` 12.9](abi.md#129-aarch64-code). This section says what is the same code as for RV64, what is a second copy, and what is new: generated code in a process that is itself translated AArch64.

**Why a second instruction set.** The programs that generate code have an AArch64 back end that is used everywhere and tested by everyone: V8, HotSpot, PCRE2, libffi. Their RISC-V back ends are younger and some features do not exist there. And a translated `linux/aarch64` executable ([8.15](#815-aarch64-executables)) that generates code generates AArch64. One instruction set for both cases is the plan: RV64 stays until the programs that use it have moved.

**Which instruction set a process generates** is a property of its address space (`AddressSpace::code_arch`, `CodeArch` in `crates/kernel/src/mm/types.rs`): RV64 at start, AArch64 after `prctl(PR_SET_DYNCODE_ARCH, EM_AARCH64)`. A child of `fork` has its parent's, and `execve` starts again with RV64. A gate ([8.2](#82-function-pointers-and-the-gate)) reads it under the kernel lock it takes anyway and sends the call to the interpreter of that instruction set (`dyncall/gate.rs`). It is one value for the process, not one per mapping, because what generates code in a process is one code generator; nothing in the design of the gate keeps it from becoming a property of a range later.

**What is shared and what is copied.**

| | RV64 | AArch64 |
|---|---|---|
| Interpreter, decode cache, heat counters | `wasmos-rv64` `interp/` | `wasmos-aarch64` `interp/` (`cache.rs`, `heat.rs`) |
| Region discovery and lowering | `wasmos-rv64-aot` `region.rs`, `lower/region.rs` | `wasmos-aarch64-aot`, the same files |
| The table of regions of a process, compiling, the cache of compiled regions | `crates/vm/src/rv64_tier.rs`: `Tier<I: Isa>` | the same code, `Tier<A64>` (`aarch64_tier.rs`) |
| The gate, the thread, time slices, calls below the code's stack | `dyncall/` | the same code |
| Bridge, calls out, system calls, signals, faults, fork record, the loop | `dyncall/` | `dyncall/a64/`, a file for each |

- The executor of 8.15 is the interpreter. It was written resumable, returns an `Event` and reaches memory only through a `Bus`; what was added is the decode cache and the heat counters, which are the RV64 ones for four-byte instructions.
- `Tier` is generic over an `Isa`: the heat table, how a pc maps to a slot of the table of regions, and how the code says it changed. Everything else in it, the regions, their owners, the modules, the limits and the counts, has no instruction set in it. A process has a tier for each instruction set (`dyn_code.rs`, `DynCode`), each with its own table of regions, an instance of the same linkage module. The Store's allowance of instances counts the regions once ([3.7](#37-per-store-limits)): a process generates one instruction set, and one that filled both tables would find its later regions refused and that code left on the interpreter. A compiled region is cached under a key that says which translator made it.
- The files in `dyncall/a64/` are the RV64 ones with another register file and calling convention. They are kept apart, not made generic, for the reason the translators are (8.15): nearly every line names a register, and the RV64 copies are to be deleted.

**The bridge** is the procedure call standard of the architecture as Linux uses it (AAPCS64): integers in `x0` to `x7`, floats in `v0` to `v7`, the rest in 8-byte stack slots, the result in `x0` or `v0`, and the return address in `x30`, which holds the sentinel ([8.3](#83-calling-convention-across-the-boundary)). A float never travels in a general register, which RV64's convention lets it. A branch to an address below `DYN_BASE` calls that function-table entry ([8.5](#85-calls-out-and-syscalls)); `svc #0` is a system call with the number in `x8` and arm64 Linux's own structures, which are the kernel's, so nothing is converted.

**Code changes.** The decode cache checks a block against memory each time it enters one, as in [8.8](#88-code-changes), so the interpreter always runs what memory holds. A block ends at `b`, `bl`, `br`, `blr`, `ret`, `svc`, `brk`, `ic ivau` and an illegal instruction, and after a store that may reach its own bytes. Translated regions are not compared with memory each time. The architecture requires a program to execute `ic ivau` for each cache line of code it changed, and that is the signal: the interpreter executes `ic ivau` (no region contains one), notes the line in the heat table (`Heat::flush`), and the tier drops the regions with a byte in a noted line before it calls any region again (`Tier::take_unlink`). `CTR_EL0` says a line is 64 bytes. `mprotect`, `munmap` and `madvise` drop what was decoded and translated from their range, as for RV64 (`DynCode::invalidate`).

**Regions.** A hot block is the head of a region, found and lowered as in [8.13](#813-generated-code-translated-when-hot): a function `(hart, pc) -> pc` over the `Cpu` the interpreter runs on (`Cpu::LAYOUT`), which goes on in the next region through the table of regions.

- A region does not contain what the interpreter has to see (`svc`, `brk`, `ic ivau`, the exclusive loads and stores, and the counters). A Cranelift-compiled region also leaves out what translated executables run on the reference executor: CRC32, Advanced SIMD that `simd::form` does not describe (8.15), and the rare floating-point conversions (`region::translates`, `lower::on_executor`). On an arm64 host (unless `WASMOS_A64_NATIVE=0`) a region is built as machine code from its own instructions (`region::discover_with`, `native/region.rs`; [8.17](#817-aarch64-code-reused-on-arm64-hosts)), which includes those instructions directly (`Region::native_only`); if building or verifying own code fails, the tier falls back to a Cranelift region. A block ends before any instruction the region does not hold, and the interpreter runs it.
- A `bl` is a jump that writes `x30`; a `blr`, a `br` and a `ret` leave with the address in their register, unless the region tests for it: its own head for a `blr`, and the addresses its calls return to for a `ret`.
- A region returns the address to continue at. The value 2⁶⁴ − 1 means that the address is in the hart instead and the time slice is over; it is no instruction's address, so a `br` there says the same and the interpreter then reports the misaligned address.
- **Faults are exact.** Every load and store in a region is preceded by a point where the hart holds what the interpreter would have at that instruction, and carries a source location that names it. When the access traps, the VM finds the instruction from the trap's location (`Tier::fault_pc`) and runs that one instruction on the interpreter, which reports the fault as it always does. A store that crosses into a page it may not write traps before it writes any of it, as the interpreter faults on the whole instruction and writes nothing: a store of up to 16 bytes, a pair of general, `s` or `d` registers included, is one host store, and a processor writes nothing of an instruction that faults; `stp` of `q` registers and `st1` of more than one register are several, so when one crosses a page it first writes to its first and its last byte an atomic `or` of zero, which changes nothing (`Lower::whole_store`). Translated code of an executable leaves that test out, because a fault there that is not through a null pointer ends the process.

**Faults go to a handler with every general register,** as [`abi.md` 12.9](abi.md#129-aarch64-code) says: the registers are written in a block below the code's `sp`, arm64 Linux's `struct user_pt_regs`, the kernel names it in the signal frame (`FaultContext::arch`, `MContext::a64_regs`), and the code goes on from what the handler left there. That is the contract the trap handlers of V8 and HotSpot are written against.

**Fork under AArch64 frames** is [8.7](#87-fork-under-interpreter-frames) with a record of the AArch64 hart: 40 words and the 32 SIMD registers. A record starts with a word that says which interpreter wrote it, and a gate that is entered while its thread rewinds takes the instruction set from that word, not from the address space.

**Generated code in a translated AArch64 process.** A dynamically linked `linux/aarch64` process (8.15) is a set of translated modules that share a register file of globals and a code directory: a table with one slot per 64 KiB of the address space, which holds the entry of the module whose code is there. A jump to an address the jumping module does not have goes through the directory.

```text
translated module ──br/blr/ret──► directory[pc >> 16] ──► another module's entry
                                          │
                                          └─► enter (host): globals → hart, interpreter and regions,
                                               until the code goes to an address a module has,
                                               hart → globals, return that address
```

- **The directory covers generated code.** When pages become executable (`ProcMem::protect_pages`), every directory slot of the range that holds no module's entry gets one host function, the same for all of them (`elf_dyn.rs`). A module's code keeps its slots, and takes a slot over when its file is mapped there (`ElfLink::fill`); a slot it leaves when its code is replaced gets the host function back if pages were made executable there. So translated code needs nothing new to reach generated code: it is a jump to another module. A `fork` child gets the slots its parent had.
- **A slot can be both.** A module's code need not fill its 64 KiB, and a program can map pages of its own into the rest with `MAP_FIXED`. The slot then holds the module's entry, `__a64_arrive`, which looks the address up in the module's tables; one that none of them has goes on to the module's import `submilli.__a64_generated`, which is the same host function. What is a module's code is decided by address: each module's code as far as its tables reach (`BoundObject::code`), which `ElfLink` gives the process whenever it binds or replaces a module (`CodeMap` in `elf_dyn.rs`).
- **A statically linked executable** has no directory: it is the only module of its process. Its jumps go to its own tables, and one to an address that none of them has goes to `__a64_route`, which passes it to `submilli.__a64_generated` (with one table that costs a test of the slot on every jump, the same test as with a directory). Its code is its tables' reach (`elf_dyn::run_static`), and the slots that pages were made executable in are kept as for a dynamic process, without a directory to fill. Each thread has an instance of its own, so the host function takes the registers and the signal function from the instance that called it (`Frames::Own`, `dyncall/a64/regfile.rs`), and a `fork` child gets where its parent had generated code (`elf_dyn::static_snapshot`). With native code on an arm64 host (8.17) an address that code has no code for comes to the same function through `fallback`.
- **The host function** (`dyncall/a64/elf.rs`) is a guest function like a module's: `(pc) -> pc`. It loads the registers from the globals into a hart, runs the code at `pc` on the interpreter and the tier, and when the code goes to an address a module has code for, stores the registers and returns that address. Its caller continues there, as after any call that came back somewhere else. A call from generated code into translated code therefore leaves no host frame behind, and the return into generated code is one more entry.
- **The interpreter never runs a module's code.** Its bus refuses to fetch an instruction from a slot no pages were made executable in, and from any module's code (`GuestBus::fetching_from`, `CodeMap::first_outside`), so the interpreter stops in front of translated code, the decode cache holds none of it, and no region is found in it. A fetch that is refused at an address a module has is how "the code went to translated code" is seen; one refused anywhere else is a fault. So is entering the host function at a module's address, which happens only when another module holds its slot: going back would come here again.
- **Signals and faults use the executable's own signal frames.** The executable exports its `__a64_signal` (`a64.signal`), which writes arm64 Linux's `rt_sigframe` with the registers in the globals and returns the handler's address. For a signal that is waiting when a time slice ends or a system call returns, and for a fault of the generated code (which the host queues with `KernelState::queue_fault`), the host stores the hart to the globals, calls that function, and loads the hart again: it is now at the handler. The handler is translated code, so the host function returns its address, and `rt_sigreturn` later loads every register from the frame and continues at its `pc`, which leads back into generated code. A handler sees and may change every register, the SIMD ones included.
- **System calls.** An `svc` of generated code is the kernel's call, made by the host function, except for the three a translated module makes around its own frames: `clone`, which makes a thread from the registers in the globals or starts a `fork` that unwinds to `_start`, `clone3`, and `rt_sigreturn`, which loads every register from the frame (SUB-2732). For those the host stores the hart to the globals, puts the `svc`'s address in `a64.pc`, and returns the address of the executable's `__a64_svc` (`a64.svc`): the second slot after its code, after the one handlers return to. That function makes the call as the `svc` of translated code does and goes on after it, back into generated code. The host function has returned by then, so the thread holds no interpreter frame and the kernel lets it `fork`.
- **`ic ivau` in translated code** told the host nothing before, since translated code does not change. It is now one call of `submilli.__a64_exec`, which drops the regions with a byte in that line (`DynCode::line_changed`): a code generator is translated code, and its cache flush is this instruction.
- **Limits.** A file of another instruction set that a linker maps executable is not bound (8.15) and is now run as what its pages hold, which ends in `SIGILL`. RISC-V executables ([8.14](#814-dynamically-linked-risc-v-executables)) are unchanged.
- **Threads** share the modules, and each has a register file of its own ([9.2](#92-thread-context)). While generated code runs, the registers of its thread are in the hart, and the globals are written before anything reads them: a module's code or the signal function.

**Safety** is that of 8.13. The interpreter reaches memory through the permission table. A region reaches the process memory as compiled WebAssembly does and the hart without a check, and its function is in no table guest code can call: the table of regions belongs to a module only the host instantiates, and the directory holds the host function, never a region.

**How it is known to be right.** Five things now execute AArch64 instructions: a processor, the executor, the executor with its decode cache, regions, and translated executables. They are held to one answer.

- *Generated code runs the processor's vectors* (`crates/vm/tests/a64_differential.rs`): the words of 8.15's vectors are code a WebAssembly program generates and calls through a gate, once on the interpreter and once with every block translated before it first runs, and the state each leaves is compared with the processor's. One vector in sixty-four runs with the workspace tests; all of them pass.
- *The three ways the executor runs code agree* (`fuzz/src/a64_cached.rs`, `crates/aarch64/tests/interp_cache.rs`): `run`, `run_cached` and `run_profiled` return the same events and leave the same registers and memory, with the same loads and stores in the same order, on generated programs that rewrite themselves, with the code and its protection changed between calls.
- *The dyncall tests* (`crates/vm/tests/a64_dyncall_*.rs`, `a64_tier.rs`) run each guest on the interpreter and translated and compare what it wrote: calls with every kind of argument, calls out, system calls, signals in a loop, fault handlers that read and change the registers, `fork` under AArch64 frames, and code that changes with and without `ic ivau`.
- *A translated program that generates code* (`crates/vm/tests/aarch64_generated.rs`, `fixtures/aarch64/dyn/jit.c`): calls into generated code and back, a loop that is translated and then changed in place, a system call, a fault repaired from the registers, a signal in a loop, a second thread, a `fork` child, a `fork`, a thread and a handler's return made by an `svc` of the generated code itself, pages that stop being executable, and code in a page mapped right after a library's code, which calls that library and is called from a `fork` child. The same program linked statically (`jitstatic.elf`) prints the same, but for the library it cannot open.

### 8.17 AArch64 code reused on arm64 hosts

On an arm64 host the instructions of a `linux/aarch64` executable are instructions the processor runs. Section 8.15 lowers every one of them to Cranelift IR and compiles it again. That costs 1.4 to 4 times the same program as WebAssembly on scalar code, and a host call per Advanced SIMD instruction, 320 to 420 ns each (SUB-2734 has the measurement). This section is a second way to run the executable's code on such a host: machine code built from the guest's own instructions.

**What does not change.** The result is the module of 8.15: the description, the imports, the tables, the register file of globals, signals, threads and `fork`. Cranelift still compiles the guest functions the native code leaves part of to it, which are few (below), and on an x86-64 host all of them, as there is only that code there. Both give the same results, and the same tests hold both to it.

**When it is used.** On any arm64 host, for every executable and for every object a dynamic linker maps, unless the kernel's environment has `WASMOS_A64_NATIVE=0` (`a64_native` in `crates/vm/src/aarch64.rs`); with that, and on every other host, they are compiled code as in 8.15. On an arm64 host without the atomic instructions of Armv8.1 (LSE, for example Cortex-A72 on Raspberry Pi 4 or Graviton 1), the program still runs as own code: only blocks containing Armv8.1 LSE instructions are left to compiled code (`Skip::LseAtomics`, lowered to Armv8.0 LL/SC by Cranelift), and `AT_HWCAP` clears `HWCAP_ATOMICS` (`a64_hwcap`) so programs built with outline atomics take their LL/SC path in own code. Both whether own code is active and whether the host has LSE are part of the key a compiled module is cached under. This code is built for one address, so an object's is built for the address its file is mapped at (`translate_object_with`, `ElfAs::Object`), and that address is part of its key too; a process maps its files at the same addresses every time it runs, so a library is still compiled once for every program that maps it there. Every module of a process is made so, or none: one goes to another's code with the registers where they are (below).

**Where it lives.** In `wasmos-aarch64-aot` (`native/`, and `machine.rs` where it meets the engine). `wasmos-vm` passes the switch and knows nothing else. Two things are outside the crate:

- The engine's `FunctionSource::machine_code`: a function body as a finished buffer of machine code (`MachineCode`) with its trap sites, its relocations, the source location of each word and the places where a fault continues at a stub, beside `translate`. It has no instruction set in it, and the engine checks nothing in the buffer ([15](#15-the-engine), [`wasm-engine.md`](wasm-engine.md) §5.5).
- The engine's two contexts. Compiled code of the engine is called with the context of its instance and the context of its thread, and own code is built against both (`machine.rs::vm`, with the offsets of `wasmos_wasm_compile::layout`): the memory's address and the code directory are the instance's, and the clock of safepoints, the word it is compared with, the stack limit and the block of the thread's globals are the thread's. The register file is the thread's ([9.2](#92-thread-context)): its first global is at a place in that block which the instance's context gives, so one body of code serves every thread of the process with no register moved at a switch. The thunks keep both contexts in the frame (`slot::GLOBALS`, `slot::THREAD`). Own code is refused, and the program compiled, on an engine that has no safepoints, whose memory is not one reservation of a power of two with a guard long enough, or where the register file is not the thread's (`machine::host`).
- Rewriting the register fields of an instruction word, and the instructions the code's own sequences are made of, are `wasmos-aarch64`'s (`encode/`), next to the decoder and checked against it: a rewritten word decodes to the original instruction with its registers mapped.

Everything in `native/` and `encode/` turns bytes into bytes, and is built and tested on every host. Whether the code is used is decided from the engine's target (`machine::host`), which also has to keep a memory in one reservation the size of the address space, with a guard longer than any instruction's offset.

**One body for the program.** All of the executable's code becomes one function of the module, a body of machine code that the engine did not compile. Fourteen more functions go with it:

| Function | Made by | What it is |
|---|---|---|
| the code | `native/emit.rs` | every guest function, with a calling convention of its own, and a table from guest addresses to it |
| entry (`enter`, `run`) | `native/thunk.rs` | `(address) -> address`, like a compiled guest function: loads the registers from the globals, makes the frame, runs the code from the address, stores the registers. `enter` returns the address straight back to its compiled caller; `run` is called only by `__a64_enter` at the top of a thread and keeps running at each returned address (`thunk::go_on`) until `UNWOUND` or the engine's deadline |
| six helpers' thunks | `native/thunk.rs` | what the code calls for something only compiled code does: stores the registers, calls the helper, loads them again |
| six helpers | Cranelift (`lower/`) | run a block the code has not got (`fallback`), the engine's preemption check with the delivery of a signal (`poll`), a fault at an address the code refused (`fault`), `brk` / illegal instructions (`trap`), a system call (`syscall`), and instruction-cache invalidation for generated code (`ic ivau`) |

Compiled code enters the code wherever one guest function reaches another: a call, a return, a jump through a register. So a thread is in native code nearly always.

**Several modules.** A dynamically linked process is a module for each file ([8.14](#814-dynamically-linked-risc-v-executables), 8.15), and its code spends its time going from one to another: a call into libc, a comparator `qsort` calls back. When only the executable was code of its own instructions, each such call went through a thunk that moved every register of the thread to the globals and back, 46 ns for a call out and 82 ns for a call back, where compiled code takes 8. So now every module is such code, and a transfer between two of them is a jump from one body to the other (`native/far.rs`):

- **One plan.** Every module of such a process has its registers in the same places (`Regs::linked`, from how often Alpine's BusyBox and musl name each register), so nothing moves on the way.
- **A second directory.** Beside the directory of 8.14, the executable has `a64.code_directory`, a table with a slot for each 64 KiB of the address space holding the function `a64.code` of the module whose code is there (`ElfLink::fill`). An address none of a function's tables reaches is looked up in it: the slot's index is cut to the table without the flags, which are the guest's, the slot read, and the code jumps to its function's machine code (the first word of the engine's record of a function, `layout::func_ref::CODE`, which `machine::host` checks) at one of the first words of that code. The entry thunks keep where the table is and how long in the frame, and so do the thunks of the helpers after every helper, which may grow it.
- **A header.** The first ten words of a module's code are branches: to where its entry thunk enters, to where code of another module comes in as a jump from a function without a frame, from one with a frame, and as a call, each looking the address up in this module's table as that code would have in its own; and to each helper's thunk. A frame is made by one module's entry thunk, and the code of any module may run in it, so a helper is called through the frame's slot that says where the stubs of the module that made it are, whose thunks know its context. The code sets that slot where its entry thunk enters, and nowhere else.
- **Generated code and gaps.** A slot with no module, or with pages that were made executable, holds nothing in the second directory, and the code goes to `fallback`, which finds the address through the directory of 8.14. A function compiled code routes an address of its own module's slots to that is no address of its tables passes it to `__a64_generated` (`lower::route`), where the directory would send it back to itself.

The verifier knows each of these: the header's words are places other code comes in with nothing known, the first word goes to the store of the stubs' address, a helper is reached only through a stub of that slot, and the jump to another module is the whole sequence above, to one of the three ways in.

**Registers.** The code has 28 host registers: all but `sp`, `x29`, `x30`, which are the host's stack, frame and link, and `x18`, which is the platform's on macOS. The plan is made once for a program from how often its code names each register (`weigh.rs`, `plan.rs`):

- 24 guest registers are in host registers, in the one of the same number wherever that is free, so most instructions are copied unchanged. The guest's link register is always one of them. Frame-pointer (`x29`) prologue/epilogue instructions are weighted like a loop so Go and frame-pointer C code keep `x29` in a host register instead of spilling it twice per call (`weigh.rs`, SUB-2751). In standalone executables, a read-mostly base pointer register (overwhelmingly dereferenced at non-negative immediate offsets and rarely written or read as a number, such as Go's `g` register `x28`) is kept as `Home::Base` — holding `mem + (guest & space)` with `0 <= guest < 2^address_bits` and zero drift — so every non-negative immediate access through it (`ldr x16, [x28, #16]`) is one instruction, while out-of-range writes bail cleanly via `slot::BAIL` (`plan.rs`, `memory.rs`, `value.rs`, `thunk.rs`). A register is only taken if no instruction of the program writes a number to it: everything that writes it is a load of a whole register, a move from another, `adr`, `adrp`, or a constant added to it (`weigh.rs::address`). While such a register holds what is no address, the code cannot be entered at all and the program is stepped a block at a time on the executor until it holds one again, so a register that merely counts as read-mostly must not be chosen: the Go compiler's `x25` did, held `-1` for most of a build, and `go build` did not end on an arm64 host (found and fixed in SUB-2938).
- The guest's stack pointer is in a host register as a host address (below).
- One register holds the address of the memory and two are the code's own, to compute in.
- The seven guest registers used least are in the frame the entry thunk makes. An instruction that names one is rewritten onto a register of the code's, loaded before it and stored after. The code has two such registers, and one of them holds the address where memory is accessed, so an instruction can name more frame registers than there are places for: a register that is only written then takes the place of one that is only read, and a pair of two frame registers (`ldp`, `ldpsw`, `stp`) is made as two accesses (`Emit::halves`), the one that loads the base register last. A fault in the second leaves the first made, as the processor may.
- `v0` to `v31` and the flags are the host's. `TPIDR_EL0`, `FPCR` and `FPSR` are the guest's values in the frame, and the host's own are untouched.

**Loops and exclusive windows that borrow.** A loop that neither calls nor makes a system call, and uses a register of the frame more than it would cost to move it, has that register in a host register for as long as it runs, in place of the one the loop uses least (`Regs::lend`, `lend.rs`). An exclusive load-store window that touches a frame-resident register similarly borrows an unused host register across the window (`Regs::lend_with`, `lend.rs`) so the reservation stays free of frame accesses. The two change places on every way into the region and out of it (and around any call inside it, restoring canonical registers before unwinding if the call does not return to its site), and nowhere else is the plan different.

**Memory.** An access is the guest's own instruction at the end of a short sequence (`native/memory.rs`, SUB-2749). Because `[mem, mem + NULL_PAGE)` is permanently `PROT_NONE` and hardware traps in own code recover full architectural state (`a64_fault.rs`), no inline null-page check is needed: an untested address only checks `addr >> address_bits != 0` (`lsr` + `cbnz` without touching `NZCV`) and branches to a one-word `ldur xzr, [mem]` trap stub (`Stub::Fault`) tagged with the faulting instruction's guest PC, so wild high-bit addresses never alias mapped pages and still raise `SIGSEGV` with the exact 64-bit guest `si_addr`. Negative immediate offsets are folded into `t0` (`sub t0, rn, #|imm|`) before testing and cutting so no non-stack access can ever reach below `mem` (where the `PROT_READ` safepoint page sits). The address is then cut to `address_bits` (`and t0, guest, #space`, leaving a guest offset in `[0, 2^address_bits)`): single-register zero-offset accesses (`ldr`, `ldrs`, `str`, `ldr v`, `str v`) execute directly as `[mem, t0]` (`uxtx #0`), skipping `add t0, mem, t0`; accesses with positive immediate offsets, pairs, atomics, and SIMD structures add `mem` to `t0` and access `[t0, #offset]`. Four things eliminate nearly all per-access tests on hot paths:

- **Intra-block reuse and range tracking (`memory.rs`).** A base register tested in a block is not tested again in it, the next access at a small distance reuses `t0` (upgrading `Offset` to `Memory` only when needed), and `RangeState` tracks small bounded values (`and #imm`, `ldrb`, `ldrh`, `mov #small`) plus `sp`/`adr`-derived addresses to elide tests on stack-relative and jump-table loads (such as Go interface dispatch).
- **Loop-hoisted prechecks (`checked.rs`, `checked_ind.rs`).** Single-entry natural loops without calls, syscalls, or exclusive instructions hoist upper-bound checks for loop-invariant bases, bounded or 64-bit stepping indexed accesses, and upward stepping pointers (`step <= 4096`, dereferenced on every cycle so crossing `2^address_bits` traps in `NULL_PAGE` before wrapping into mapped memory) to a header precheck (`H_precheck`). Intra-loop backedges target `H_inner` past the precheck, every loop block is omitted from the indirect dispatch table (`table_excluded`), and an out-of-range entry value bails cleanly to `f.leave` (`Stub::BailLoop`) so zero-trip loops never false-fault.
- **Threaded-dispatch hoisting (`checked_dispatch.rs`).** Small acyclic computed-`goto` dispatch loops (`br` per handler, no calls/syscalls/exclusives) precheck body-invariant bases and guarded stepping pointers before the entry `br` (`Stub::BailDispatch`) and place their body blocks in a power-of-two function-local dispatch table while excluding them from the global table.

**The stack pointer** is kept as a host address, so an access through it is one instruction, and so is a function's `sub sp, sp, #n`. What keeps it an address of the memory while own code runs (SUB-2743):

- Any other write to it tests the value like an address and cuts it to the address space. A value that fails the test leaves own code cleanly (`slot::BAIL`) with the exact 64-bit value in `slot::ADDR` and the next instruction's address in `t0`: the entry thunk stores all registers (using `slot::ADDR` for `sp`) without re-entering own code and returns to compiled code / `__a64_resume`, so a non-address held in `sp` never faults until it is actually dereferenced.
- It may move by constants without a test for as long as its signed lower and upper drift `(lo_drift, hi_drift)` stay within 4 KiB (`DRIFT = 4095`). An unconditional trapping access through `sp` at a non-positive immediate offset (`-512 <= imm <= 0`, such as a prologue `stur x30, [sp, #-32]` before `sub sp, #32`, or `[sp, #0]` after) proves `sp + imm >= mem + NULL_PAGE` via the permanently `PROT_NONE` null page and clears `lo_drift` (and `sub sp, #n` records `-n` bytes of upper-bound headroom). Non-entry blocks on a strictly forward, call-free path from `sub sp, #n` to an epilogue `add sp, #n` are omitted from the dispatch table (`call_plan.rs`, `sp_excluded`) so that headroom cancels the epilogue's `add` with zero `stack_settled` check; unmatched upward-only drift uses a 3-instruction upper-bound check (`Second::StackHiTest`, skipping `sub #NULL_PAGE`), and any remaining drift is tested before a block ends or exceeds 4 KiB, leaving own code through `slot::BAIL` if out of range. The engine's guard after the memory, and the null page before the first address the test lets through, are longer than that plus any instruction's offset.
- The entry thunk tests the value in the global, and tail-calls `fallback` with one that fails: compiled code or `__a64_resume` (which also handles `svc` via `__a64_svc`) runs until `sp` returns to a valid address. The thunks of the helpers test it after the helper and likewise leave own code via `slot::BAIL` if the helper (for example `rt_sigreturn`) left `sp` outside the address space.

A fault of the host below the memory is not a trap to the engine but the end of the process, which is why no access may be allowed there.

**Calls.** A guest `bl` is the host's `bl`, and a guest `ret` the host's `ret`, so returns are predicted as in the program run natively. A function gives back two registers: the guest address to go on at, and zero if that is the address its caller put in the guest's link register (unframed leaves returning via `ret x30` never modify `x30`, so they emit `and t0, link, #~3; mov t1, xzr; ret` directly without comparing). A caller that gets something else does not go on but gives the same address to its own caller, down to the entry thunk: that is `longjmp`, a goroutine switch, and a block the code has not got. The top-level entry thunk (`thunk::run`, called by `__a64_enter`) goes on there itself, with the registers where they are, unless the engine's deadline has come or the address is the one that ends it (`thunk::go_on`): a Go program switches goroutines this way all the time, and to leave for the loop of `__a64_enter` and come back stores and loads every register and writes `FPCR` twice. That made `go-chan` a fifth slower (SUB-2735). Compiled guest code enters through `thunk::enter` instead, which skips `thunk::go_on` and returns the address straight back to its caller so the caller can resume at its expected return address (or unwind) without piling nested frames on the host stack. A function that calls keeps what its caller expects on the host stack beside the host's return address (its **record**); when a framed function has a call-free fast path to `ret` (such as a recursive base case or a closure comparator), entry pushes the 16-byte record without testing `slot::LIMIT` and defers the host-stack limit check to the minimal dominating set of blocks that reach a call, syscall, or cross-function jump (`call_plan.rs`, SUB-2751).

**Records that are left.** A program that leaves calls without returning from them (`longjmp` out of a chain of calls, a handler's `siglongjmp`) leaves their records on the host stack and goes on putting more there: the `br` of `longjmp` goes through the table to code that puts its own record on top. When a record finds the code's limit reached, the code drops them all (`Shared::reset`): it puts the host stack back where the entry thunk left it and returns to the thunk (`slot::RETURN`), which goes on at the address the record was for. A call still to return loses nothing by it, since its return then comes back through the thunk, as the return of a function entered from the table does. The thunk sets the limit 64 KiB above the engine's, which the helpers the code calls have to themselves, or 16 KiB below itself if it is entered deeper than that (by compiled code a helper runs). With less than 16 KiB the stack is used up, as in compiled code. So every time the code starts again it has room for a thousand records before it does so again, and dropping them costs nothing but the returns that then go through the thunk (SUB-2736).

**Preemption.** Instead of an inline five-instruction epoch load and compare on every check, own code polls via a single hardware safepoint load (`ldur xzr, [mem, #-256]`) into the host page immediately below the process's linear memory (`native/cold.rs`, SUB-2748). That page lies inside `hostmem`'s pre-guard (`Reservation::set_safepoint`, `crates/hostmem/src/reservation.rs`) and is unreachable by any guest access (`NULL_PAGE` = 64 KiB, max negative offset −512, `DRIFT` ≤ 4095):

- **Fast path (disarmed).** The safepoint page is `PROT_READ`, so `ldur xzr, [mem, #-256]` executes as one retired load with no flags clobbered, no register renamed, and no branch.
- **Arming and trap redirect.** While a thread of a process runs a time slice, `crates/vm/src/safepoint.rs` (`SafepointRegistry`, `ActiveSafepoint`) has the slice's deadline and the process's `Reservation`. The page is made `PROT_NONE` at the start of the slice if a poll is wanted, and by `EpochTicker` when the engine's epoch reaches the deadline. The next `ldur xzr, [mem, #-256]` faults; the engine's fault handler finds the faulting address among the redirects the code gave with its body (`MachineCode::redirects`, which are part of the module and so of its file in the cache), sets only the program counter to that site's `Stub::Poll`, and resumes with nothing unwound ([`wasm-engine.md`](wasm-engine.md) §7.5). `Stub::Poll` calls `Helper::Poll` (`__a64_poll`), whose entry is a safepoint of the engine's: the thread yields there if its slice is over, and takes the poll if one was asked for. A poll that was taken asks the kernel for the signal (`SYS_sigdeliver`), and the page is made `PROT_READ` again there (`ActiveSafepoint::poll_taken`) unless the slice is over as well; without that every check of the rest of the slice would fault.
- **One page for a process.** The page is the process's, not the thread's, which is enough while the threads of a process run one at a time. The engine also has a page for each thread (`Config::safepoint_page`, which the VM leaves off); threads that run at the same time will need it (SUB-2939).
- **Minimal placement (`native/polls.rs`, `native/bounded.rs`).** Every cycle in the control-flow graph must still pass a poll (plus indirect jumps/calls and backward inter-function edges). `polls::plan` computes a small feedback vertex set via iterative Tarjan SCC decomposition — preferring cold `Call`/`Svc` blocks (moving Go's `morestack` retry poll off hot function entries), then highest intra-SCC in-degree hubs (collapsing multi-header dispatch loops to one poll), then outermost headers. Provably bounded innermost loops (`<= 64` instructions, `<= 8` blocks, `<= 4096` trips, `<= 65,536` guest instructions, no calls/syscalls/nested cycles) are left unpolled: unsigned wrap-immune inequality loops (`Bounded::AnyEntry`) terminate from any initial register value, while exact-step `b.ne`/`cbnz` loops (`Bounded::PreheaderOnly`) omit their blocks from the indirect dispatch table (`table_excluded`) so any adversarial `br` into the loop falls back to `__a64_resume` (which checks the time slice). `polls_tests.rs` proves no unbounded cycle remains unpolled, and `crates/vm/tests/aarch64_native_preempt.rs` verifies tight-loop termination, cold/warm-cache signal delivery, borrowing-loop register preservation, adversarial `br` fallback, and single-vCPU fairness.

**The tables** map guest instruction addresses to own-code block starts without paying for holes between separate executable segments (`native/table.rs`, `native/table_plan.rs`, SUB-2745, SUB-2750):

- `plan_spans` groups `Image::exec_ranges` into up to 32 (`MAX_SPANS`) disjoint power-of-two base-relative tables concatenated after the code body. Adjacent sections separated by a small gap (at most 64 KiB across the whole module, and bounded by the code size beyond one 4 KiB page) merge into one span so ordinary executables stay in a single table; wide holes between segments cost nothing. Each span aligns its base down when doing so does not overlap the previous span or inflate the table past the span's code size (`0` when the first span starts within 64 KiB such as Go's `.text` at `0x10000`, 4 KiB-aligned below 16 MiB for a single-instruction `sub_imm`, or 64 KiB-aligned below 4 GiB), and keeps its power-of-two window `[base, base + (1 << bits) * 4)` strictly disjoint from every other span.
- Each 32-bit table entry holds a signed byte offset relative to the start of its table (`(target - table_start) | framed_bit`, bit 0 set iff the target expects a frame on the host stack), loaded in one indexed instruction (`ldrsw t0, [t1, t0]`) from a 1-instruction table address (`adr` on small blobs under ~200K words with zero padding, or 4 KiB-aligned `adrp` on larger blobs). Range and 4-byte alignment are checked together in one bitmask without touching `NZCV` (`and t1, ..., #!mask; cbnz t1, range`), followed by `and t0, ..., #mask` (decoupled from the base subtraction whenever `base` is aligned to the table window so `ldrsw` starts immediately in parallel, and preventing Spectre v1 out-of-bounds loads). Every empty or `table_excluded` span slot points to `shared.miss_framed` (bit 0 set) instead of `0`, eliminating the inline `cbz` miss branch on the hot path; homogeneous function-local tables (`checked_dispatch`, all entries sharing the function's record state) also drop `tbnz`, jumping directly to the handler in one taken branch (`7–9` instructions, `2` branches). In a multi-span module, a range miss branches to the shared multi-span lookup (`ways_in`, or `multi_far_ways` in a linked module before consulting the code directory); cold `CallMid`/`JumpMid` stubs reload the raw guest PC from its register or frame slot into `slot::ARG` only on the miss/mid-function path.
- **Bounds and memory accounting.** Compiled modules live in the host-level `ModuleCache` and `DiskModuleCache` (both bounded at the host, default 2 GiB each) and are not charged to an individual OS's `MemoryBudget` — only the input executable bytes are charged ([6.3](#63-what-is-charged)). Because `Image::parse` holds total executable code to the file's size and per-span tables allocate nothing for holes (with gap merging and base/page alignment bounded by code size), a small executable cannot amplify into a large table. Total table entries across all spans are capped at 256 MiB (`MAX_TABLE_WORDS = 1 << 26` entries, holes excluded): AArch64 `b`/`bl` branches (`Kind::Jump`) reach at most ±128 MiB across the emitted code body anyway, so no buildable program needs a larger table, and refusing upfront keeps host memory and disk cache bounded.

**Exclusive loads and stores** are the host's, and the host's reservation is not the one compiled code keeps for the same instructions. A window is every place in a function where a load's reservation may be held and a store may still come for it, found from the function's blocks (`window.rs`). A call, a system call and a jump out of the function end it.

- The blocks of a window are built together or left to compiled code together. A store that never found its load's reservation would fail every time, and a program that tries again would not end. An exclusive instruction whose other half is not in the function is left to compiled code for the same reason.
- The code adds no access to memory in a window: no register of the frame, no preemption check, no borrowed register changing places. When a window names a frame-resident register, the emitter borrows an unused host register across the window (`lend.rs`, `Regs::lend_with`) so it still builds as own code; a window that still needs a memory access of the code's own (such as a preemption check at a loop header inside the window, a frame-stored system register or `ic ivau` inside it, or more live registers than host registers can hold) is left to compiled code whole.
- A store a few instructions after its load is not put over the end of a page of the code. The host's kernel brings in a page of code when it first runs, and the processor has no reservation after that.

**Floating point.** The model of 8.15 is the processor's behaviour with `FPCR.DN` set and every other field at reset, which is how the vectors were recorded. Native code runs with exactly that `FPCR`: the entry thunks and non-syscall helper thunks set it and put the host's back. The `syscall` helper thunk leaves `FPCR` in guest default-NaN mode across `Callee::Compiled(Helper::Syscall)` (both `syscall_function` and `wasmos-kernel` are integer-only), avoiding two serialising `msr FPCR` writes on every system call; when a system call suspends the thread, the engine's switch of stacks carries the floating-point control words with the stack, so host threads never see guest `FPCR.DN` and a resumed thread keeps it on whatever worker resumes it ([15](#15-the-engine), [`wasm-engine.md`](wasm-engine.md) §6.2).

**A system call** is a call of the `syscall` helper with the address of the `svc`, which is one function for every `svc` of the program. It is the `svc` of 8.15 with the number read from `x8` as it runs: it asks the kernel and does what follows a call there, which is a `fork` being unwound, a handler that waits, a call to make again, `rt_sigreturn`, a new thread. It gives back where the program goes on. After the instruction, the code goes on there with the registers the helper's thunk loaded; anywhere else it leaves as for any address it did not expect. No guest function is compiled for the sake of its system calls. For wall and monotonic `clock_gettime` calls (`x8 == SYS_clock_gettime` and `w0` in `{CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC_COARSE, CLOCK_BOOTTIME, CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM, CLOCK_TAI}`), the `syscall` thunk takes a verified fast path (`thunk_clock.rs`): it saves only AAPCS64 caller-saved registers (`x0..x17`, `NZCV`, `q0..q31`) on the host stack, leaves `FPCR` untouched, and calls a compiled tail-call wrapper (`Callee::ClockGettime`) into the typed `linux.SYS_clock_gettime` host import, which reads `Os::clock` lock-free and writes directly to the process's `Reservation` without acquiring `Os::lock_kernel` (`crates/vm/src/fast_clock.rs`, shared with wasm64 and compiled AArch64 `clock_gettime` / `gettimeofday`). CPU-time clocks and invalid clock IDs fall through to the regular `syscall` helper.

**What it leaves to compiled code.** `brk` and illegal instructions call the `trap` helper (`lower::trap_function`), which asks the kernel through `SYS_sigfault` and either returns the handler's address or ends the process with `SIGTRAP` / `SIGILL`. `ic ivau` calls the `ic_ivau` helper (`lower::ic_ivau_function`, outside exclusive windows) to notify the host of invalidated generated-code cache lines and stays in own code (SUB-2746). Arbitrary moves and writes of `sp` are built in own code (`stack_written` / `slot::BAIL`, SUB-2743), and exclusive windows touching frame-resident registers borrow host registers across the window (`lend.rs`, SUB-2746). A block is still left to compiled code (`Skip`) only for cases that cannot or should not be emitted directly:

- **Monotonic counters and unrecognized system registers (`sysreg`).** `CNTVCT_EL0` and `CNTPCT_EL0` must read the OS's `Clock` (`clock_gettime`, [5.4](#54-capabilities)), never the host's hardware counter. Entering compiled code once for a counter-polling leaf function such as Go's `runtime.procyieldAsm` avoids saving and restoring the entire register file across a thunk on every read; unrecognized system registers trap in compiled code.
- **Unpaired exclusive instructions (`exclusive_alone`).** An `ldxr`/`ldxp` or `stxr`/`stxp` whose other half is not reachable in the same function (for example across `svc`, or unreachable literal-pool constants after `ret` in Go's `runtime.call134217728.abi0` that decode as `stxrb`), because the host processor's hardware reservation cannot cross a thunk or compiled code.
- **Spoiled exclusive windows (`exclusive_window`).** A window between an exclusive load and its store that still needs a memory access of the code's own — a preemption check at a loop header inside the window (as in `threads.elf`'s spin-between-`ldxr`-and-`stxr` test), a frame-stored system register (`TPIDR_EL0`, `FPCR`, `FPSR`) or `ic ivau` inside it, or more live registers than host registers can hold.
- **Armv8.1 LSE atomics on Armv8.0 hosts (`lse_atomics`).** Lowered to Armv8.0 LL/SC by Cranelift when the host lacks `FEAT_LSE` (SUB-2744).
- **Rare operand, renaming, and addressing forms (`frame_regs`, `rewrite`, `memory`, `stack`, `control`).** An instruction that reads more frame-resident registers than the code has scratch registers (two for ALU instructions, one beside a memory base except `ldp`/`ldpsw`/`stp` which split via `Emit::halves`); an instruction with implicit register-number couplings that `encode::rewrite` declines to rename (such as `casp` when an implicit odd register would move); architecturally unpredictable write-back to a register also loaded or stored; or an out-of-range PC-relative literal load. Adding a third scratch register would take a host register from every guest function for patterns that occur 0 times across all fixtures, BusyBox, musl, the C benchmarks, and the Go toolchain.

A block that is not built is run by the compiled function, entered at that block; the rest of that function's activation is then compiled code, and its calls and its return enter the native code again. Across the C benchmark binaries (`bench`, `bench-novec`, `extra`, `jit`), BusyBox, musl, and most fixtures (`simd`, `torture`, `dyn/jit`, `dyn/jitstatic`, and all non-counter/non-spin-window fixtures) **0 blocks** are left. In the Go toolchain (`go`: 3 of 477,553; `link`: 4 of 201,533; `compile`: 4 of 804,979) and Go benchmark (`gobench`: 3 of 80,912), the only left blocks are Go's contended spin-wait leaf `runtime.procyieldAsm.abi0` (2 `sysreg` blocks reading `CNTVCT_EL0`) and unreachable literal-pool constants in `runtime.call134217728.abi0` (1–2 `exclusive_alone` blocks) — none on a hot path. If the build of a program fails as a whole, or the verifier refuses it, the program runs as in 8.15: the body is a single jump to `fallback`, the entry is a jump to the compiled `fallback` that moves no register, and every guest function is compiled as in a module without native code, so that they call each other and not the entry (`GuestCode::guest_layout`). What is left of the difference is a jump or two more where a transfer goes through a register.

**What Cranelift still compiles.** The functions of the module that are not guest code, the six helpers, and the guest functions compiled code runs part of (`Native::runs_compiled`):

- a function with a block that was not built;
- a function with an enter-anywhere copy (8.15), and the copy: an address that starts no block of it is entered there;
- the function a table slot holds for the first bytes of one of those, which passes the address on to it (`tables::handoffs`).

That is 8 of the 2699 functions of the Go benchmark and 8 of the 106 of the C one. Every other guest function has a body of one tail call to `__a64_resume`, which the engine takes as it is (`machine::resume_stub`): the module keeps its functions and its tables, and nothing is compiled for them. `fallback` is the only way to a guest function's body, and it is called for a block that was not built, for an address the table has nothing for (such as a fault handler returning to the middle of a block), and for a stack pointer that is no address at the entry. The first is in a compiled function by the list above. The second reaches `__a64_resume` (either directly via `resume_stub` or from the compiled function's dispatch miss), which steps the code on the reference executor until a block start or signal (`docs/abi.md` §18.6).

The build of the code and the verifier run when the engine first asks for a guest function or one of the code's own, whichever comes first, and decide this for all of them.

**Seeing what ran.** Whether an executable or shared object runs as own code or compiled code, why not when it does not, how many blocks were built or left (broken down by skip reason: `ic_ivau`, `sysreg`, `frame_regs`, `rewrite`, `memory`, `stack`, `exclusive_alone`, `exclusive_window`, `lse_atomics`, `control`), and how many functions Cranelift compiled are reported in three ways:

- **Per-executable runtime log (`WASMOS_A64_NATIVE_LOG`).** Set to `1` / `stderr` (or `true` / `yes`) to print one line per loaded AArch64 executable or shared object to host stderr, or to a file path to append to that file: `wasmos: a64-native <path>: own blocks=<built>/<total> left=<left> functions=<N> compiled=<M> [skips=...]` when own code runs, or `compiled reason="<why>" functions=<N> compiled=<N>` when compiled code runs (`crates/vm/src/aarch64_report.rs`). The report travels in `Translation::native_report()`, is cached in memory with the module and as a `.a64` sidecar next to each `.cwasm` file in the disk cache (and recomputed on demand if a sidecar is missing), so warm caches report the same answer.
- **Unconditional warning on verifier refusal.** If the verifier rejects emitted code (`NotBuilt::Verifier(Refused)`), `wasmos-vm` always writes a warning to host stderr (`wasmos: warning: a64-native <path>: verifier refused at word <N> (<why>); falling back to compiled code`), even when `WASMOS_A64_NATIVE_LOG` is unset.
- **On-demand inspection (`wasmos inspect`).** `wasmos inspect <binary>` and `wasmos inspect <image> --exe <path>` include an `aarch64_native` JSON object (`Host::inspect_aarch64_native`, `Os::inspect_with_native`) reporting both what this host runs (`mode`, `reason`, `compiled_functions`) and what the arm64 own-code builder and verifier produce (`built`, `build_reason`, `blocks_built`, `blocks_left`, `own_compiled_functions`, `skip_reasons`), on any host.

**Safety.** A body compiled by Cranelift cannot reach what a WebAssembly body could not, because the engine builds every access. This body gives that up. What stands in for it is a verifier (`native/verify.rs`, `verify/`) that reads the finished code and every thunk before the engine gets them. It shares only the decoder with the emitter, and `architecture_guards_native.rs` keeps it so: a mistake in a template or an encoder is then not made twice. For the guest's code it walks every reachable path with what is known of the code's two registers, stack-pointer drift, and whether the activation holds a record on the host stack, joined where branches meet, and accepts:

- an instruction that computes on registers, from the same list the emitter copies from, naming none of the host's registers;
- the code's own sequences, whole: the mask that produces a bounded guest offset (`First::Offset`) and optional `add t0, mem, t0` (`First::Memory`), the full or upward-only test and the write of the stack pointer, reading or safely writing an optional `Home::Base` host pointer (`and base, rn, #space; add base, mem, base`), the look-up in any power-of-two table in `words[blob.code..]` (global spans or function-local dispatch tables), the reads of the frame's slots that are the engine's (forbidding `slot::EPOCH` and `slot::DEADLINE` in `Callee::Code`), the hardware safepoint poll (`ldur xzr, [mem, #-256]` at every registered `blob.safepoints` site, with settled `sp` drift and a verified flow edge to its `Stub::Poll`), the one-word null-page fault stub (`ldur xzr, [mem, #0]` at `Trap::Memory`), and the way back to the entry thunk, which puts the host's stack pointer and link register where the thunk left them;
- an access only through a verified guest offset (`[mem, t0]`, `uxtx #0`, with `First::Offset`), a verified host address (`[t0, #imm]` with `First::Memory` and `imm >= 0`, preventing any access below `mem`), an optional `Home::Base` register at `imm >= 0`, or the stack pointer (whose unconditional trapping accesses at `-512 <= imm <= 0` prove `lo_drift <= imm`), without write-back, at a trap site;
- a branch only to an instruction of the code, a jump through a register only with an address from a verified base-relative table (`and t0, rn, #mask; adr|adrp[+add] t1, table; ldrsw t0, [t1, t0]`), a return only by the link register; and every reachable table whose entries are all non-zero valid offsets relative to the table start leading to instructions with a matching framed/unframed flag (classifying each table as `UnframedOnly`, `FramedOnly`, or `Mixed`, requiring `tbnz` on `Mixed` tables and `sub #1` before jumping to framed entries);
- balanced records on the host stack: unframed code holds its caller's return address untouched in `x30` (never clobbering it with a call and never popping), pushes at most one 16-byte record to become framed, and returns only after popping its own record (or through the reset/bailout sequences to `slot::RETURN` / `slot::BAIL`), with every branch join, table entry, helper call, and cross-module entry agreeing on whether a record is on the stack.

Every entry thunk, helper thunk, and tail stub is checked the same way (`verify::verify_thunk`, `verify::verify_tail_stub`) in `machine.rs` before being handed to the engine: abstract pointer provenance over the engine's offsets proves every load and store stays within the instance's context, the thread's context, the thread's block of globals, the memory's and the code directory's records in the instance's context, and the frame; `x18` is never touched; `FPCR` switches only between host and guest default-NaN modes, is restored on every entry-thunk return and non-syscall helper call, and stays in guest mode across `Helper::Syscall`; the host stack limit, `slot::LIMIT`, `slot::RETURN`, `slot::BAIL`, callee-saved registers (`x19`–`x28`, `d8`–`d15`, `x29`, `x30`), and guest stack pointer bounds are verified on every path; and helper thunks keep their host-stack record balanced (or unwind to `slot::BAIL` when `sp` is out of range), never overwrite read-only engine slots, and refresh the deadline and code directory before returning.

It refuses everything else, a system call and a write to a system register among it. What it does not prove is that no host address leaks into a guest register, which gives nothing a way out of the memory.

**Crash reports and fault handlers.** Crash reports have the frames compiled code has, one for each function of the program that a call is in, at the same instructions (SUB-2737). The code is one function to the engine, so two things say what it cannot. Each word of the code carries the source location of the guest instruction it was built from, as compiled code's do (`Code::at`, `machine::finish`; `None` for the code's own sequences), and that names the instruction at an address of it. And the calls it is in are its records: the first word of each is a host return address into the code, at the call. The engine keeps with a trap what the VM asks for in `Config::capture`: the words of each frame's host stack (`Frame::stack`), every register at the fault (`Trap::registers`) and the words below the faulting frame's frame pointer (`Trap::frame_top`, as many as the frame has slots); a backtrace with no trap reads the frames above a host function the same way (`Caller::frames`; [15](#15-the-engine), [`wasm-engine.md`](wasm-engine.md) §7.4). `crates/vm/src/native_frames.rs` turns a frame of the code into the guest function its location is in, then reads its records (`native::frames::returns`, everything between the stack pointer and the slots) and the link register of a trap in a function without a frame, which has a caller no record holds; a frame of a thunk or a helper becomes the callers its records name. So that a fault or a trap reached through a helper says where it was, the code calls the helper at the instruction (`Emit::raise`) instead of jumping to one shared block per function. Where nothing says (a jump through a register that went to compiled code, a frame of the engine's in between), the report has what the engine's frames say. For synchronous fault delivery (`docs/abi.md` §18.6, SUB-2742), `native/meta.rs` appends a compact register map (`RegMap`, recording the canonical `Regs` plan and every borrowing loop's `Loan` ranges) after `Callee::Code`'s machine words; the VM keeps a copy with the module (`Translation::register_map`, `ModuleSymbols`; [13.9](#139-module-symbols)). On a hardware trap, `crates/vm/src/a64_fault.rs` decodes it, reconstructs the exact guest `Cpu` (`x0`..`x30`, `sp`, `nzcv`, `fpcr`, `fpsr`, `tpidr`, `v0`..`v31`) from `Trap::registers` and `Trap::frame_top` (`meta::recover_cpu`), writes it into the thread's globals, and enters the signal handler on a replacement fiber through `a64.fault_resume`. It works identically on a cold compile and on a module loaded from the cache, whose map is in the file beside the artifact.

**What a guest can tell.**

- Compiling takes a tenth to a fifth of the processor time (below). The code's tables hold four bytes per instruction slot across each executable span (rounded to a power of two per span), costing nothing for holes between segments.

**How it is known to be right.** `crates/vm/tests/aarch64_native.rs` asks for the code and runs the programs of 8.15 and the vectors, which on an arm64 host are then the processor's own answers through this code's sequences: one in sixteen in the workspace tests, all of them in CI on the arm64 host. A vector whose exclusive store failed is run again before it counts, since the processor may fail one for an interrupt between it and its load (`docs/abi.md` §18.13), and code that is wrong fails it every time. The emitter, the verifier, and the verifier's refusal of real code with one instruction changed are tested on every host (`crates/aarch64-aot/tests/native.rs`), along with the committed benchmark binaries (`tests/bench/aarch64/{bench,bench-novec,extra,jit}.elf`). CI also checks that the Go toolchain's `go`, `compile`, `link` and built test binary get own code (`tests/go/check.py`), and `tests/bench/aarch64_exe.py` checks via `WASMOS_A64_NATIVE_LOG` that every benchmark binary runs as own code on arm64. Beyond the verifier's safety proofs (`verify/record_tests.rs`, `verify/thunks_tests.rs`), the thunks also run on the executor on every host to check their functional behaviour: every register of a thread gets from the globals to where the code has it and back, the registers the engine's convention has a callee keep come back, the host's stack is where it was, a stack pointer outside the process does not enter, the code's limit leaves the helpers their room, and the way back from the code goes on from the thunk with the registers where they are (`native/thunk_tests.rs`). And `records.elf` makes 25.6 million calls and returns, which a record left on the host's stack at any of them would not survive. It also leaves chains of calls by `longjmp` and by a handler a thousand times each: on a host whose threads have a 1 MiB stack, what those leave fills the host stack many times over, in this code and in compiled code (`aarch64_elf.rs`), and the program runs to the end (SUB-2736).

**Measured** on the engine (SUB-2938, 2027-01-01) on Apple silicon (M4 Pro), release build, the benchmark of `tests/bench/aarch64_exe.py`, milliseconds, the least of six runs. The host was doing other work that day; what this change was judged by is counts of instructions, and cycles with both builds kept on the efficiency cores (the issue has them).

| case | native | compiled | own code | compiled / own code | own code / native |
|---|---:|---:|---:|---:|---:|
| sha256, not vectorised | 165 | 500 | 197 | 2.5× | 1.2× |
| nbody, not vectorised | 174 | 673 | 193 | 3.5× | 1.1× |
| matmul, not vectorised | 301 | 1738 | 359 | 4.8× | 1.2× |
| fib, not vectorised | 81 | 315 | 82 | 3.8× | 1.0× |
| indirect, not vectorised | 122 | 671 | 164 | 4.1× | 1.3× |
| sort, not vectorised | 80 | 215 | 107 | 2.0× | 1.3× |
| threads, not vectorised | 23 | 58 | 59 | 1.0× | 2.5× |
| sha256 | 155 | 398 | 185 | 2.2× | 1.2× |
| nbody | 158 | 597 | 166 | 3.6× | 1.1× |
| matmul | 134 | 863 | 151 | 5.7× | 1.1× |
| simd-int | 12 | 12 | 12 | 1.0× | 1.0× |
| simd-bytes | 1.59 | 10 | 1.63 | 6.3× | 1.0× |
| simd-float | 2.12 | 14 | 2.84 | 5.0× | 1.3× |
| dispatch-goto | 56 | 178 | 73 | 2.4× | 1.3× |
| dispatch-switch | 72 | 298 | 103 | 2.9× | 1.4× |
| go-fib | 90 | 574 | 119 | 4.8× | 1.3× |
| go-iface | 202 | 1504 | 392 | 3.8× | 1.9× |
| go-sort | 96 | 332 | 119 | 2.8× | 1.2× |
| go-trees | 31 | 184 | 48 | 3.9× | 1.5× |
| go-map | 221 | 703 | 288 | 2.4× | 1.3× |
| go-chan | 149 | 817 | 214 | 3.8× | 1.4× |
| go-json | 52 | 341 | 68 | 5.0× | 1.3× |
| go-text | 30 | 64 | 33 | 1.9× | 1.1× |

"Native" is the same source built for the host and run by the processor, "compiled" is 8.15. Code that computes is within 1.0 to 1.5 times the processor, but for a Go call through an interface at 1.9. `threads` creates and joins threads one at a time, which is the kernel's work and not the program's code, so it is the same either way. Against the last build on Wasmtime, measured the same day, own code is the same code and runs the same (every case within 2%), and compiled code is faster in most cases, by up to a third (`sha256` 568 to 398, `nbody` 729 to 597, `indirect` 824 to 717, `go-iface` 1744 to 1504, `go-text` 83 to 64). Why each is faster was not taken apart.

Getting machine code, with `crates/vm/examples/compile_time.rs`, for the Go benchmark (1 MiB of code) and the C one (30 KiB):

| | Go, compiled | Go, native | C, compiled | C, native |
|---|---:|---:|---:|---:|
| compile, elapsed (ms) | 327 | 308 | 37 | 12 |
| processor time, whole process (ms) | 3870 | 500 | 140 | 30 |
| peak memory, whole process (MiB) | 271 | 134 | 58 | 20 |
| compiled module (KiB) | 14931 | 9983 | 476 | 340 |

The native module of the Go benchmark is mostly the code and its table, 6 MiB of them. The last build on Wasmtime, the same day: 323 and 319 ms, 4090 and 660 ms of processor time, 305 and 184 MiB, 15709 and 10042 KiB for Go; 47 and 14 ms, 160 and 50 ms, 70 and 26 MiB, 560 and 385 KiB for C.

A dynamically linked program, Alpine 3.22's BusyBox with musl, on a 40 MB text file (SUB-2738, SUB-2772). The applets are each a whole `wasmos run` of a container, seconds, the best of seven interleaved runs on an idle Apple silicon host; a call to a library and back is a loop of calls to a function of a shared library and of calls from the library back to a function of the program, nanoseconds a call:

| | compiled | own code |
|---|---:|---:|
| `gzip -c` | 1.20 | 0.59 |
| `sha256sum` | 0.40 | 0.17 |
| `wc` | 1.11 | 0.63 |
| `sort` | 5.95 | 1.75 |
| a call into a library | 6.9 | 1.7 |
| a call back from it | 5.9 | 1.7 |

Before every module was own code, the executable alone ran `wc` and `sort` in four times the time of compiled code, and a call into a library took 46 ns. This table was measured on Wasmtime and on an idle host. On the engine, on a host that was not idle, the four applets took 1.00, 0.99, 1.02 and 0.87 of the time of the last build on Wasmtime as own code and 0.89, 0.75, 1.10 and 0.85 compiled (`wc` compiled with 8% fewer instructions, so its 1.10 is the host's), and a call into a library and back 1.8 ns as before, 7.0 and 5.8 ns compiled.

**Regions of generated code** ([8.16](#816-generated-aarch64-code)) are built the same way on an arm64 host unless `WASMOS_A64_NATIVE=0` (`native/region_plan.rs`, `region.rs`, `region_emit.rs`, `region_mem.rs`, wired through `machine::region_body` and `dyncall/a64/tier.rs`):

- Each region's `(hart, pc) -> pc` body is emitted directly as A64 machine code and handed to the engine through `FunctionSource::machine_code`, skipping Cranelift entirely while keeping the engine's trap sites, the source location of each word (`Tier::fault_pc`), and the `regions` table of function references.
- A per-region allocator (`RegionPlan::build`) maps hot guest general registers into caller-saved host registers first (`x0`–`x17`, skipping `x18`), spills excess guest registers directly into `[hart, #off]` rather than a separate stack frame, and saves only the callee-saved pairs (`x19`–`x28`, `d8`–`d15`) the region actually uses.
- Entry checks `pc` against the region's entry addresses before pushing a host frame, returning `pc` immediately on a table-slot collision. Exiting to another address tail-calls straight through the imported `regions` table (the context and the code of the engine's record of a function, `layout::func_ref::CONTEXT` and `CODE`) with no host frame left behind.
- Unlike an executable's own code, guest `sp` stays a plain 64-bit guest register (not a host pointer), because generated code may hold arbitrary values in `sp`. Before every memory access, dirty registers are synced to `hart`, and multi-register stores (`stp`, `stp` of vectors, `st1`–`st4`) emit a 64 KiB page-crossing test with a cold dual-page `stsetb` probe of zero on LSE hosts (or a cold trap to the interpreter on hosts without LSE) so a faulting store leaves memory untouched. On hosts without LSE, native region discovery also stops before guest LSE instructions so the remaining SIMD and scalar code still runs as own code.
- Because the instructions run directly on the processor, Advanced SIMD (every form, including floating-point, saturating, and rounding), CRC32, and the scalar floating-point conversions that `lower::on_executor` leaves out of Cranelift regions execute inside own-code regions without leaving for the interpreter.
- Every region body is checked before the engine sees it by an independent verifier (`verify::verify_region` in `verify/regions.rs` and `verify/regions_ops.rs`) that shares only the decoder with the emitter: it proves `x18` is untouched, host stack-limit and frame balance hold, callee-saved registers and `FPCR` are restored on every exit, memory accesses target only verified `Cpu::LAYOUT` hart offsets, frame slots, the engine's contexts and records, or bounds-checked guest memory at `Trap::Memory` sites, and indirect tail-calls target only the code of non-null function records loaded from the masked `regions` table. If building or verification fails, the tier falls back to Cranelift (logging a warning on verifier refusal).

Measured on the engine on Apple silicon, release build, the least of six runs (`tests/bench/aarch64_exe.py`, `jit.elf`). On Wasmtime a call or a jump that left a compiled region through the table took 5.1 to 5.4 ns and 3.2 ns where own code took 3.9 to 4.1 and 2.3; on the engine the two are level:

*Region build and publish*, µs each, by the instructions of the loop:

| loop | compiled and published | own code, built and published | compiled, already built | own code, already built |
|---|---:|---:|---:|---:|
| 8 | 141 | 32 | 3 | 3 |
| 32 | 161 | 35 | 4 | 4 |
| 128 | 315 | 73 | 14 | 13 |
| 256 | 447 | 114 | 27 | 28 |

*One instruction, one call*, ns:

| | interpreted | translated | own code | translated / own code |
|---|---:|---:|---:|---:|
| an instruction of a loop | 6.23 | 0.36 | 0.36 | 1.0× |
| `bl` and `ret` | 85.55 | 3.92 | 3.60 | 1.1× |
| `blr` and `ret` | 82.89 | 3.91 | 3.97 | 1.0× |
| `blr` and `ret`, far | 87.19 | 3.83 | 4.00 | 1.0× |
| `br` | 59.19 | 2.28 | 2.32 | 1.0× |

## 9. Threads

### 9.1 Model

A guest thread is a fiber inside its process's Store.

- Threads of one process are scheduled preemptively against each other, at the same epoch points as everything else, but never run in parallel.
- Threads of different processes run in parallel on different vCPUs.
- Thread creation is `SYS_thread_clone`: the kernel allocates the tid and the VM layer creates the fiber.

### 9.2 Thread context

A guest thread is a thread of the engine in its process's Store, and what differs between the threads of a process is kept by the engine: a global can have a value for each thread ([`wasm-engine.md`](wasm-engine.md) §3.8). Compiled code reads such a global through the thread's context, so a switch between threads writes nothing (`crates/vm/src/thread_ctx.rs`; which globals are a thread's is said when a module is compiled, `validate::module_options`).

| Linking | What is a thread's own | The instances |
|---|---|---|
| Static | every mutable global the module defines (`__stack_pointer`, `__tls_base`) and the `submilli.__kernel_block` it imports | one instance of the module, which every thread runs in |
| Dynamic (PIE plus shared libraries) | `env.__stack_pointer`, `submilli.__kernel_block`, every mutable global a module defines (its `__tls_base` and what its relocation functions derive from it) and the `GOT.mem.*` globals | the process's one set of library instances |
| A translated AArch64 executable, alone or with a dynamic linker ([8.15](#815-aarch64-executables)) | the kernel block and the register file, which the executable defines and every mapped object imports | the executable's instance and one per mapped file |

Until SUB-2938 a thread of a static process was a fresh instance of the module, kept in a pool, and a switch in a dynamic or translated process rewrote the stack pointer, the TLS globals or the whole register file. None of that is left.

A `dylink.0` module keeps addresses in globals that are the same for every thread (its `GOT.mem.*` entries and what its relocation functions compute). They are a thread's all the same, because a module is compiled before anyone knows which of its `GOT.mem` imports names a thread-local symbol, so the VM keeps them equal: a new thread starts with a copy of its creator's globals and is then given what is its own, and when a thread loads a library every other thread is given the loader's globals and then its own back. This rests on the threads of a process running one at a time ([9.1](#91-model)).

### 9.3 Atomics

ABI v2 compiles atomics to real Wasm atomic instructions on the unshared memory **[E1]**.

- This is required as soon as two processes share memory on two vCPUs: a process-shared mutex needs a real compare-exchange.
- It keeps binaries ready for parallel threads without another ABI break.
- `memory.atomic.wait` and `notify` are not part of the ABI. Blocking goes through `futex`. On an unshared memory `wait` traps and `notify` returns 0 **[E1]**.
- A misaligned atomic access traps **[E1]**.

### 9.4 Futex

- The key for a private address is (address space, address). The key for an address inside a shared mapping is (shared object, offset), so processes that map the object at different addresses meet on the same queue.
- Each key has its own wait queue. Timeouts use the OS timer heap.
- The value check in `FUTEX_WAIT` is an atomic load performed under the kernel lock, so a waker that changes the word and then calls `FUTEX_WAKE` cannot be missed.
- Robust lists, `set_tid_address`, and `CLONE_CHILD_CLEARTID` wakeups are supported as today.

### 9.5 Stacks and thread-local storage

- The C stack of a thread is guest memory allocated by libc with `mmap`, with a guard page that is enforced ([6.2](#62-page-protection)).
- The Wasm value stack of a thread is its fiber stack on the host. Its size is a Host setting, 256 MiB by default, half of it for Wasm frames: 128 MiB, sixteen times the stack Linux gives a program by default (`RLIMIT_STACK`, 8 MiB). On Linux a thread has one stack, and runtimes that check their own depth against it (V8, CPython) stop with an error before it runs out. Here the depth they can see is the C stack in guest memory, while the same frames also take Wasm stack, several times as much for code that keeps few locals in memory: V8's JSON parser in a Node.js worker with a 4 MiB stack needs more than 16 MiB of Wasm stack. The Wasm stack is therefore sized well past any C stack a guest sizes its checks by, so that such a check, not the end of the Wasm stack, is what stops the recursion.
- The host commits a fiber stack only as frames touch it, so a thread is charged to the budget a fixed estimate of what it uses, 4 MiB, or the whole stack if it is smaller.
- Thread-local storage uses the linker's TLS model: one TLS block per thread per module, initialised through `__wasm_init_tls`.

### 9.6 Limits

Threads count toward `pids.max`. `RLIMIT_NPROC` is enforced.

## 10. Signals

### 10.1 Delivery runs inside Wasm

The kernel never calls a guest signal handler from host code. It publishes "a signal is pending" and libc runs the handler as ordinary Wasm.

1. When a caught signal becomes deliverable for a thread, the kernel sets `signal_pending` in that thread's kernel block. For a thread that is running on another vCPU, this happens when its slice ends.
2. Guest code reaches `__submilli_signal_poll` in two places: in libc after every syscall returns, and at **engine preemption safepoints** (loop headers and function entries), where the cold slow half of the engine's safepoint calls the module's `__submilli_signal_poll` when the kernel has asked a poll of the thread ([`wasm-engine.md`](wasm-engine.md) §3.7; the VM names the function to the engine in `validate::module_options`).
3. If a signal is pending, libc calls `SYS_sigdeliver` with its stack pointer. The kernel picks the next signal, applies the handler's mask and flags, and builds the signal frame (handler, `siginfo_t`, `ucontext_t`) itself, as Linux does: below the caller's stack pointer, or on the alternate stack if the handler has `SA_ONSTACK`. It returns the frame's address. Only the kernel knows the handler's flags at that point, so only the kernel can choose the stack in one step.
4. libc moves the stack pointer to the frame, calls the handler with the right signature, then calls `rt_sigreturn` with the frame, which restores the mask. It repeats until nothing is pending.

Why this design:

- **No host frame sits under a handler**, so `siglongjmp` out of a handler is a normal Wasm exception, and handlers do not consume the host-to-Wasm nesting budget.
- **A handler can interrupt a compute loop** with zero compiled-in poll instructions on the fast path.
- **The host's half of a safepoint only yields.** Running handlers *inside* a host callback (Wasmtime's epoch callback, when this was designed) was rejected because it puts a host frame under the handler and breaks `siglongjmp`. In the engine the slow half of a safepoint is a call into the runtime that yields, or answers that a poll was asked for; the call of the poll function is an ordinary call that compiled code makes in the cold block *after* that returns, with the handlers of the enclosing `try_table`. The poll function itself, `__submilli_thread_start` and `__wasm_init_tls` run no poll at their entry.

Two things follow from polls occurring at arbitrary preemption safepoints:

- **The target has no red zone.** The compiler normally lets a leaf function use 128 bytes below the stack pointer without moving it. A safepoint poll in a leaf loop or at function entry would let the handler overwrite them, so ABI v2 turns the red zone off.
- **libc keeps a handler-depth counter in the kernel block**, restored by `longjmp`. The frames under a handler stopped at a safepoint, not at a `fork` call site, so the kernel uses the counter to refuse `fork` there.

Compiled-in loop-header polls were measured first and rejected ([`arch-plan.md`](arch-plan.md) issue M0-20, **[P1]**): reading `signal_pending` from memory through `submilli.__kernel_block` added +15.1% retired instructions on busybox (+24.7% worst) and +1.5% on Python because 64-bit loads are bounds-checked; a fixed memory address cost +6.6%; an imported Wasm global cost +6.0% and +0.6%; a module-defined global cost +3.8% and +0.7%. Moving the poll to the cold slow path of the epoch check (Wasmtime's then, the engine's safepoint now) leaves the fast path untouched (−4.5% average / +0.4% worst on busybox, +0.6% on Python) while keeping binaries free of poll instructions. Re-measured on the v2 packages (M5-09, `abi.md` §10.2), the poll blocks cost under 2% on arm64 but +3.5% on busybox and +7.9% on Python in CPU time on Linux x86-64, through register allocation around them; issue M5-10 follows that up. All of these were measured on Wasmtime. On the engine the call of the poll is made out of line by code of the engine's own, and on arm64 the packages as built run within 0.2% of the instructions of the same without a poll (`abi.md` §10.2); x86-64 is not measured yet.

A handler that jumps back into the very function it interrupted is caught only where the compiler already emitted a `try_table`, because a call-free loop has none.

### 10.2 Default actions and faults

- Terminate, stop and continue are carried out by the kernel directly, at syscall boundaries and at preemption, so `SIGKILL`, `SIGSTOP` and an uncaught `SIGINT` take effect in any loop without polls.
- Synchronous faults (trap-derived `SIGSEGV`, `SIGFPE`, `SIGILL`, `SIGBUS`) always take the default action ([3.5](#35-the-fault-boundary)). The faults of RV64 code are not traps: the interpreter stops before the instruction, and a handler can take them ([8.6](#86-preemption-signals-and-blocking)).

### 10.3 Interrupted syscalls

- A blocked syscall interrupted by a caught signal returns `EINTR`, or an internal restart code when the handler has `SA_RESTART` and the syscall is restartable.
- libc's syscall epilogue delivers the signal and, on the restart code, re-issues the syscall. The restart code never reaches application code.
- `sigsuspend`, `sigtimedwait` and `ppoll`-style mask swaps are done in the kernel, and the original mask is the one saved in the signal frame.

### 10.4 Other rules

- Signals carry `siginfo`. Real-time signals queue; the queue is charged to the budget.
- A process-directed signal is delivered to one thread that does not block it. Thread-directed signals go to that thread.
- `fork` inside a handler is refused ([7.2](#72-when-fork-is-refused)).
- A handler registered with the wrong arity for its `SA_SIGINFO` flag traps on the indirect call's type check and ends the process with `SIGSEGV`.

## 11. Shared memory

### 11.1 Objects and mappings

A **shared object** is a kernel object backed by a host memory object. Sources:

- `shm_open` and files in `/dev/shm`;
- `memfd_create`;
- `MAP_SHARED | MAP_ANONYMOUS`;
- `MAP_SHARED` of a tmpfs file;
- `MAP_SHARED` of a file on a host bind mount, where the host memory object is the file itself ([11.5](#115-files));
- System V segments (`shmget`, `abi.md` 17.2). The IPC table holds the object until `IPC_RMID`, after which only the attachments, which are ordinary `MAP_SHARED` VMAs, keep it.

Mapping an object into a process makes the host map the object's pages over a range of that process's linear memory. A second process mapping the same object gets the same physical pages at its own address. Two processes in two Stores, on two host threads, incrementing one aliased word with atomic instructions lose no updates **[S1]**.

The process memories stay **unshared** Wasm memories. Only the aliased pages are common.

### 11.2 `hostmem`

The one crate of the kernel's side allowed `unsafe` (I9). It:

- reserves each process's address space and commits, protects and returns pages;
- maps and unmaps shared objects inside a reservation, after checking the range against its own registry;
- provides race-tolerant copies and atomic word operations on guest memory;
- keeps its own accesses alive on a page of a host file that the file no longer reaches ([11.5](#115-files)).

Its surface is small, it has no knowledge of kernel policy, and every entry point validates that the range lies inside a live reservation it created.

- `unsafe` is denied crate-wide and re-allowed module by module: the host calls, the fault handler for pages of host files, and the view of the permission table. Range arithmetic and the page-state logic are safe code. The rules are in the crate's top-level documentation and are checked by the architecture guards.
- The public API is safe. It takes offsets into a reservation, never pointers.
- One thing the type system cannot express: taking access away from a range is memory-safe in itself, but host code that touches the range afterwards without checking the table takes a fatal host fault. This is why kernel code reaches guest memory only through `GuestMem` ([5.3](#53-guestmem)).
- What it is to the engine is an optional feature of the crate (`engine`; `provider.rs`), so the rest builds and is tested without the engine. `HostMemoryProvider` is the engine's `MemoryProvider`: it makes a reservation for each memory of a Store, with a guard before it that the VM asks for (`with_guard_before`), and commits nothing in one the kernel manages. `ReservedMemory` is the engine's `LinearMemory`: every access of the engine's own (`read`, `write`, `fill`, `copy_within`) asks the permission table first and is refused when it says no. That module has no `unsafe`.

### 11.3 Kernel access under sharing

Once two processes share pages and run on two vCPUs, guest memory can change during a syscall.

- All kernel access goes through `hostmem`'s race-tolerant copies. No Rust reference to guest memory is ever formed (I6).
- A value is copied in once and validated on the copy. Nothing is re-read after a check.

### 11.4 Rules

| Rule | Reason |
|---|---|
| A host backing object never shrinks while it is mapped (I10). For an object the kernel owns, guest-visible truncation is logical; the truncated tail reads as zeros. A mapped host file cannot be truncated logically, so making it shorter is refused ([11.5](#115-files)). | Access beyond the end of a host object raises `SIGBUS`. Inside host code that is fatal. |
| Shared mappings are aligned to the host page size. Kernel-chosen addresses always are. A `MAP_FIXED` request that is not aligned fails. | Aliasing works on host pages; 16 KiB on Apple Silicon. |
| An object is charged to the budget once, at creation or growth, not per mapping. | It is one set of pages. |
| A shared mapping stays shared across `fork`. `exec` and exit unmap. | POSIX. |
| `MAP_PRIVATE` file mappings are eager copies. | Copy-on-write is later work. |

### 11.5 Files

- tmpfs files are inodes. A file's content becomes a shared object the first time it is mapped `MAP_SHARED`; `read` and `write` then operate on the same pages, so the mapping and file I/O stay coherent.
- This requires the VFS to identify files by inode rather than by path. That change also fixes file descriptors that break on rename.
- `msync` is a no-op for tmpfs.
- A shared mapping of a file on a host bind mount maps the host file itself: the file the descriptor holds, of which the host gives the kernel another handle (`HostFile::mapping`), so a file that was renamed or unlinked after it was opened is still the one mapped. The kernel records one shared object per host file, found by the host's `(st_dev, st_ino)`: every process of the OS that maps the file, through whichever name or descriptor, gets the same pages and the same futex keys, and so does everything else on the host that maps or reads the file. A descriptor opened read-only gets a mapping that cannot be made writable. `fork`, `mremap`, `mprotect` and `munmap` treat the mapping as they treat a mapped tmpfs file. `msync` is a no-op: the pages are the host's page cache, and the host writes them back.
- The file is the host's, so the kernel does not own its length and cannot truncate it logically. The rule for it is:

  | Case | What happens |
  |---|---|
  | A guest shrinks a file that is mapped in this host process (`ftruncate`, `truncate`, `open` with `O_TRUNC`) | refused with `ETXTBSY`. Growing it is allowed. The check and the truncation are under one lock with the taking of the file for a mapping (`crates/vm/src/host_fs/map.rs`) |
  | A mapping reaches past the end of the file, which Linux allows | guest code that touches a page the file does not reach takes a fault, and its process ends as with any fault (`SIGSEGV`, where Linux raises `SIGBUS`). The engine's bulk copies ask `hostmem` first, which touches the pages and answers no, so they end the same way ([6.2](#62-page-protection)) |
  | The kernel reads or writes such a page for a guest (a `write` from it, a `read` into it) | it reads zeros, and what it writes is lost: `hostmem` has a `SIGBUS` handler that puts a page of zeros under a fault of one of its own accesses and maps the file again when the access is over. The handler acts only on a thread that is inside such an access, at an address the permission table records as a page of a host file; anything else goes to the handler that was there before |
  | Something outside this host process truncates the file | the same two rows. The kernel cannot prevent it |

- A private mapping of a host file stays an eager copy. So does a shared one where the file cannot be mapped: on a host other than Linux and macOS, or behind a `HostDir` that is not the host's filesystem. The copy is written back on `msync`, `munmap` and exit, to the file the descriptor held, which the mapping keeps open for that (a mapping of a file opened for writing only; no other is written back), and does not hold the file's length.
- Known limits. On macOS, a file that shrinks while one thread stores to a mapping of it and another faults on the part cut off can leave the process stuck in the host kernel **[F2]**; refusing to shrink a mapped file is what keeps a guest from doing that, and it remains possible for another host process. A bulk copy that was told yes is not protected if another host process then cuts the file under it.

### 11.6 Platforms

| Host | Backing |
|---|---|
| Linux | `memfd_create` |
| macOS | an unlinked file in a private directory, because POSIX shm objects cannot be resized after the first `ftruncate` |

A host file is mapped directly on Linux and macOS ([11.5](#115-files)). A fault past the end of a mapped file reaches the engine as `SIGBUS`, which its fault handler takes as it takes `SIGSEGV`, on Linux and on macOS ([section 15](#15-the-engine)).

## 12. The OS

### 12.1 What an OS is

An OS is one isolated guest system. It contains:

- its own process tree with pid 1, sessions and process groups;
- its own filesystem namespace: a root built from an image, tmpfs, `/proc`, `/dev`, and explicit host mounts;
- its own network namespace: loopback and Unix sockets inside the OS, and host access only as its `NetPolicy` allows;
- its own memory budget, vCPUs and limits;
- its own time and entropy sources;
- one console.

Two OSes in one host process share only the Engine's compiled code and the worker pool.

### 12.2 Configuration and lifecycle

```rust
let host = Host::new(HostConfig { task_size: 4 << 30, workers, module_cache_bytes, .. })?;

let os = host.create_os(OsConfig {
    rootfs, mounts, argv, env, cwd,
    vcpus: 2,
    memory_max: 512 << 20,
    oom_policy: OomPolicy::KillOs,
    pids_max: 4096,
    net: NetworkConfig { namespace: NetNamespace::Own, policy: NetPolicy::deny_all(), .. },
    host_net, clock, entropy, console,
})?;

let handle = os.start().await?;           // boots the main process
handle.send_signal(SIGTERM)?;             // also: resize, stats, events
let outcome = handle.wait().await.outcome;
```

`create_os` checks the configuration, admits the OS ([13.4](#134-admission)) and builds the kernel state: the filesystem, the budget, the console. A configuration no OS can run with is `KernelError::InvalidConfig`, as is a `HostConfig` no Host can; an OS that would take the Host past what it admits is `KernelError::Oversubscribed`. Nothing runs yet and no host directory has been opened. `start` mounts the host directories, finds the command in the OS's own filesystem as `execve` would (a path, or a name on `PATH`; a script by its `#!` line), loads it as the main process and hands the OS to the Host's worker pool. A command that cannot be loaded is an error of `start`, and the OS is gone. An `Os` is used once: `start` consumes it. `os.run()` is `start` and `wait` in one call, and `os.inspect()` loads the command without running it and reports how it was built.

The `OsHandle` is the embedder's end of a running OS. It gives everything the `Os` does (signals, resize, the kernel state for inspection, `state()`, its `id()` on the Host; console input and output are streams whose other ends the embedder holds, [5.5](#55-terminals)), and other tasks hold the same `Os` through `handle.os()`. `wait` returns when the OS has ended, with its outcome ([12.3](#123-outcomes)) and output; it cannot fail. `kill()` ends the OS at once: every process is killed and the outcome is `Shutdown`; `shutdown(grace)` gives the main process a grace period first. Dropping the handle, or the future of `wait`, kills the OS and returns only after its threads have stopped and every process's Store and mappings are gone. What is left is the kernel's own state (its tables, the files of its filesystem and what those charge), which goes with the last reference to the `Os`: when the handle held the only one, the budget is at zero when the drop returns.

States: created → running → shutting down → ended (`Os::state`). `shutdown(grace)` (`crates/vm/src/os_shutdown.rs`) sends `SIGTERM` to the main process ([12.4](#124-pid-1)), under the built-in init PID 2, and kills every process, as `kill` does, if the OS has not ended when the grace period has passed; `handle.stop(grace)` is that and `wait`, as `docker stop -t` is. The outcome is the main process's when it ends in time, by the signal or by its handler's exit, and `Shutdown` when it had to be killed. The OS is shutting down from the call on. The grace period is host time, counted by the run's supervisor task, so nothing outlives the OS and no guest sees it. A second `shutdown` changes nothing; `kill` cuts the grace period short. An OS that has not started has no process to signal and is killed instead.

### 12.3 Outcomes

An OS ends with exactly one outcome, that of its main process: pid 1, or pid 2 under the built-in init ([12.4](#124-pid-1)). Nothing is reported as success unless the main process exited with status 0.

| Outcome | Meaning | CLI exit code |
|---|---|---|
| `Exited(code)` | the main process exited | `code` |
| `Signaled(sig)` | the main process was killed by a signal | `128 + sig` |
| `OomKilled` | the OS exceeded its memory limit; the outcome carries what crossed it and the largest consumers | 137 |
| `Deadlocked` | no thread can ever run again | 125 |
| `Faulted(reason)` | kernel bug, panic or host failure inside this OS ([13.3](#133-failure-containment)) | 125 |
| `Shutdown` | the embedder stopped it | 143 |

The type is `OsOutcome` (`crates/vm/src/error.rs`), the code is `OsOutcome::exit_code`, and `wasmos run` exits with it, saying on stderr why the OS ended when the code alone does not (`crates/cli/src/commands.rs`). The first outcome recorded is the OS's, so `kill` after the main process exited, or a deadlock found while it is being killed, changes nothing, with two exceptions. `OomKilled` replaces any other: a charge over the limit ends the OS however it was ending (§6.4). `Faulted` replaces everything, `OomKilled` too, because whatever the OS did after a kernel bug cannot be trusted: the run's output is kept as far as it got, also when a panic left the kernel lock poisoned (`RunOutput::unless_faulted` is the output of a run that did not fault). A kernel bug or a panic while the main process is being loaded, before the OS runs, is an error of `start` instead (`KernelError::Bug`), like a command that cannot be found.

### 12.4 PID 1

By default there is no init process: PID 1 is the command the OS was started with. With the built-in init (`wasmos run --init`, `OsConfig::init`; `crates/kernel/src/sched/init.rs`), PID 1 is a process of the kernel's own and the command is PID 2, as with `docker run --init` and tini. Either way the command is the *main process* (`KernelState::main_pid`): its exit ends the OS, its status is the outcome ([12.3](#123-outcomes)), and its crash is the one the CLI reports.

The command is found as `docker run` finds it (`resolve_executable_or_shebang`, `crates/kernel/src/syscall/spawn_exec.rs`): a name without a `/` is looked up on the `PATH` of its environment (the image's, with `-e` over it), or on Docker's default `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` when that sets none, and must be a regular file with an execute bit; `argv[0]` stays the name as given. A `#!` script runs its interpreter with the script's path, which is not looked up, as on Linux.

- Orphaned processes are re-parented to the nearest living ancestor that marked itself a child subreaper with `prctl(PR_SET_CHILD_SUBREAPER)`, or to pid 1 when there is none, as Linux's `find_new_reaper` does (`crates/kernel/src/sched/reaper.rs`). An ancestor that is already exiting is passed over. The mark belongs to the process, so all its threads share it; it survives `execve`, and a new process starts without it, a forked child included. The children of a process are its process's, not a thread's, so Linux's preference for another live thread of the exiting group has nothing to choose here. A zombie that changes parent is announced to the new one as if it had just exited (`SIGCHLD` with its pid and status, and a `wait4` wake-up), or reaped at once if that parent ignores `SIGCHLD` or set `SA_NOCLDWAIT`; a live child that changes parent is not announced. There are no PID namespaces, so the last resort is always pid 1.
- The built-in init has no image and no threads: it never runs, never execs and never exits. `/proc/1` shows it as `init`, with the command line `/sbin/init -- <command...>`; no file of that name need exist. The command boots as its child, PID 2, leading its own session and process group, which own the controlling terminal when there is one. Init ignores `SIGCHLD`, so whatever it adopts, live or already a zombie, is reaped as soon as it has exited: orphans do not pile up as zombies, as they do under a PID 1 that never calls `wait` (Node, Python). A subreaper still adopts before init does.
- A signal a process sends to the built-in init (`kill(1, sig)`, or to its process group) is passed on to PID 2 with init as the sender, as tini does, except `SIGCHLD` and the signals tini leaves at their default (`SIGFPE`, `SIGILL`, `SIGSEGV`, `SIGBUS`, `SIGABRT`, `SIGTRAP`, `SIGSYS`, `SIGTTIN`, `SIGTTOU`), which Linux does not carry out for init. `SIGKILL` and `SIGSTOP` are dropped, as Linux drops them for init from inside its namespace. A PID 1 that is the command has no such immunity.
- When the main process exits, every other process is killed and the OS ends.
- Signals sent by the embedder are delivered to the main process, or to the foreground process group for terminal signals. One the embedder sends to the built-in init by pid comes from outside the OS, so it reaches the main process, `SIGKILL` included. `wasmos run` is such an embedder for its own signals, as `docker run` proxies them: `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGUSR1` and `SIGUSR2` sent to the `wasmos` process are passed in with their Linux numbers (`crates/cli/src/host_signals.rs`, Unix hosts), so `kill <wasmos-pid>` reaches the guest's handlers instead of killing `wasmos`. A guest that ignores the signal keeps running; `SIGKILL` still ends `wasmos`.

### 12.5 The filesystem namespace

The namespace is the image's root on the overlay tmpfs, with `/proc`, `/sys`, `/dev`, `/dev/pts` and the host bind mounts over it (`crates/kernel/src/vfs/`). Every path is resolved by one walker: `Vfs::plan_walk_segments` for the overlay and the synthetic filesystems, `BindTable::walk_bind_inner` inside bind mounts, off the kernel lock.

- **A host mount is an open directory, and a descriptor under it holds an open file** (`crates/kernel/src/vfs/host_fs.rs`). The kernel never names a host file. `HostDir` is a directory that is open; each of its operations takes one name in it and never follows that name if it is a symbolic link. `HostFile` is a file that is open.
  - **The walk.** Inside a bind mount the walker opens each directory of a path from the one before it (`HostDir::open_dir`) and keeps the directories it came through. `..` goes back to the one before, and at the mount's root leaves the mount for the namespace above it. A symbolic link is read (`readlink`) and its target walked as a guest path: an absolute target restarts at the guest root `/` (or at `openat2`'s `RESOLVE_IN_ROOT` root) and may continue into the overlay, `/proc` or another bind mount, as on Linux, never reaching the host outside its mounts; a relative target carries the mount's root as a ceiling and fails with `EACCES` if it tries to climb above it with `..`. The host is never given more than one component, so it has nothing to resolve, and nothing done to the host tree during a walk, by a guest thread or a host process, moves an operation out of the directory the mount is of: a directory swapped for a link is not entered (`ENOTDIR`), and one that was already open is still the directory it was.
  - **Descriptors.** `open` opens the host file or directory and the open file description holds it. `read`, `write`, `fstat`, `ftruncate`, `fchmod`, `getdents64`, `sendfile` and `mmap` act on that handle; nothing is opened again. The description also keeps the guest path it was opened by, as a name only: for `/proc/<pid>/fd`, for paths relative to a directory descriptor, and for inotify. A rename a guest makes moves the names of the descriptions under it. An `unlink`, or a `rename` over the file, removes the name from the host at once; the description goes on working, `fstat` reports `st_nlink` 0 and `/proc/<pid>/fd` shows ` (deleted)`. No hidden name is left on the host for an unlinked open file. A name a host process moves is not followed: the description is on its file all the same.
  - **What holds no handle** goes by path each time: a directory made up above a nested mount point, and an `O_PATH` descriptor of something the host will not open.
  - **A file mount** is a name in an open directory (`BindRoot::File`), so it is the file of that name even after an editor replaced it with a new one.
  - **The host's implementation** is `crates/vm/src/host_fs/`. On Unix a directory is a file descriptor and every operation is the `*at` call on it with `O_NOFOLLOW` (`unix.rs`). On a host without directory descriptors (Windows) a directory is its path and each operation looks at what a name is before acting on it (`portable.rs`), which leaves a window between the two that the Unix implementation does not have. `OsConfig::mounts` are `Mount`s: a host path, opened once when the OS starts (a path that cannot be opened is a configuration the OS does not start with), or a directory that is already open, of any implementation.
  - **Cost.** Each open description of a bind-mounted file or directory is one descriptor of the host process, so the host's limit on open files bounds what all its OSes hold open on bind mounts together; a host out of descriptors is `ENFILE` to the guest. The CLI raises its soft limit to the hard one when it has a mount. A walk costs an `openat` and a `close` per directory. A directory the host user may search but not read is opened without reading it where the host can (`O_PATH`, Linux); on macOS such a directory can be entered only if the host user owns it.

- `renameat2` checks its flags before either path, as Linux does. `RENAME_NOREPLACE` fails with `EEXIST` when the destination exists and `RENAME_EXCHANGE` swaps two existing names (`ENOENT` if either is missing, `EINVAL` if one lies under the other), with the trees under them and the open descriptions that name them. On the overlay the check and the move happen under the kernel lock. On a bind mount they happen under the mount's namespace lock and as one host call, Linux `renameat2` or Apple `renameatx_np` with `RENAME_EXCL` / `RENAME_SWAP`, so they are atomic against host processes too. `HostDir::rename` refuses with `EINVAL` where the host cannot do that, rather than emulating it in two steps. Names in `/proc`, `/sys`, `/dev` and `/dev/pts`, and mount points, cannot be renamed (`EPERM`); a rename between two filesystems is `EXDEV`.

- `openat2`'s `RESOLVE_*` flags are kept by the same walker, not a second one (`crates/kernel/src/vfs/resolve_scope.rs`). The walk starts at the directory descriptor's path and each path segment carries the flags with that path as its root, as a host symlink's segments carry their ceiling, so they hold across every hop between the in-memory walk and a bind mount and a symlink's expansion inherits them. `..` at the root is `EXDEV` under `RESOLVE_BENEATH` and stays put under `RESOLVE_IN_ROOT`; an absolute path or symlink target is `EXDEV` or starts again at the root (a host symlink's absolute target too, read as a guest path); following any symlink is `ELOOP` under `RESOLVE_NO_SYMLINKS`; a `/proc` link to an open file (`fd/<n>`, `exe`, `cwd`, `root`, also under `task/<tid>`) is `ELOOP` under `RESOLVE_NO_MAGICLINKS` and `EXDEV` under the other two; a step onto another mount of the mount table is `EXDEV` under `RESOLVE_NO_XDEV`. `/proc/self` and `/proc/thread-self` are ordinary relative links, as on Linux. Inside a bind mount the walk ends at an open directory and the open is one host call on a name in it, so there is no path that is checked and then named again; on the overlay both happen under the kernel lock.

- Permission bits on a host bind mount are the host's, as on a Linux bind mount into a container whose root is the guest (`crates/kernel/src/vfs/bind_mode.rs`). `HostMetadata::mode` carries the host's `st_mode & 0o7777` from `lstat`, and `stat`, `fstat`, `lstat` and `statx` report it with the file type from the entry's kind; a symlink is `0777` and a directory made up above a nested mount point `0755`, as before. Nothing about a file is cached at `open`: `fstat` asks the host again, so it sees a `chmod` at once. `chmod` and `fchmodat` set the mode of a name in its open directory, which is not followed if it is a symlink (`HostDir::set_mode_of`); `fchmod` sets the mode of the host file the descriptor holds (`HostFile::set_mode`). `fchmodat2`'s `AT_SYMLINK_NOFOLLOW` changes anything but a symlink, which is `EOPNOTSUPP` as on Linux; a read-only bind is `EROFS` first. `mkdir`, `mkdirat`, `open` and `openat` with `O_CREAT` (only when they create) and `mknod` of a regular file give the new file exactly the mode asked less the calling process's umask, whatever the host process's umask: `HostDir::mkdir` and `HostDir::create_file` set it after creating. A symlink stays `0777`; a FIFO or socket is not made on a bind mount (`EOPNOTSUPP`).
  - **No setuid on the host.** The guest is root, but the host file belongs to the user running wasmos, and a setuid file there would let any other host user run as that user, a setgid one as that user's group. So the host never gets `S_ISUID`, nor `S_ISGID` on anything but a directory: `chmod` and creation drop them silently, as a `nosuid` mount would, and the call succeeds. A directory keeps `S_ISGID` and the sticky bit, which grant nothing.
  - **Root reads and writes whatever the mode.** What a descriptor may do was settled when it was opened, as on Linux: git writes an object it created `0444` through the descriptor it created it with, and no mode is looked at again. The open itself is checked by the host against the host user's permissions, which root's would not be. So an open, or a directory listing, that the host refuses with `EACCES` is tried once more with the owner bits it needs added for the open, and the mode is put back at once (`crates/vm/src/host_fs/unix_mode.rs`); one lock orders these windows. The host refuses that `chmod` for a file the host user does not own, and the `EACCES` stands. Search permission is not overridden: a directory without its owner's `x` bit cannot be walked into, nor can its entries be created or removed without `w`, until a `chmod` gives them back.
  - **Ownership** is not passed through: every bind-mounted file reads as owned by root (`st_uid` and `st_gid` 0), the guest's own identity, whoever owns it on the host, and `chown` changes nothing, on a bind mount as on the overlay. A guest that compares a file's owner with its own uid, as ssh and git's `safe.directory` do, therefore sees its own files.

- `sendfile` and `copy_file_range` copy through a kernel buffer of at most 1 MiB per call (`crates/kernel/src/syscall/copy.rs`). A call keeps no state across blocking: no offset moves until the destination has taken the bytes, so a call that blocks on a full pipe or socket reads again when it resumes, and at most one host operation runs per call (a read of a bind-mounted source, a write to a bind-mounted destination, or both in one step). Positions follow Linux: a given offset is read and updated and the description's position left alone; otherwise the description's position moves.

- The mount table (`crates/kernel/src/vfs/mounts.rs`) has fixed IDs for the in-memory filesystems (1 `/`, 2 `/proc`, 3 `/dev`, 4 `/sys`, 5 `/sys/fs/cgroup`, 6 `/dev/pts`), unlisted ones for pipes, sockets and anonymous inodes (7 to 9, as Linux's `pipefs`, `sockfs` and `anon_inodefs`), and host bind mounts from 10, shortest mount point first. `/proc/<pid>/mountinfo`, `/proc/<pid>/mounts` and `/proc/mounts` (the same as `/proc/self/mounts`) are rendered from it, and `/proc/<pid>/fdinfo/<fd>` names a descriptor's mount by the same ID, so a program can tell which filesystem a descriptor is on (openclaw's proc-safe opens `/proc` and checks its mount has no `hidepid=`). `fdinfo` is listed, like `fd`, under `/proc/<pid>`, `/proc/self`, `/proc/thread-self` and `/proc/<pid>/task/<tid>`. It is computed in the `/proc` snapshot without touching the host: the inode of a bind-mounted file is the one `open` saw.

- Time in `/proc` comes from the OS's clock. `/proc/uptime` is the time since boot to 1/100 s, and `btime` in `/proc/stat` is the wall-clock second the OS booted (`Clock::boot_time`: the realtime clock less the time since boot, read once at boot by the host clock so it stays put when the host clock moves), so `btime` plus field 22 of `/proc/<pid>/stat` over 100 is when the process started, which is how tools date a process. Each vCPU counts the whole uptime as idle, in `/proc/stat` and in the second figure of `/proc/uptime`; the busy figures are fixed.

- `/proc/<pid>/oom_score_adj` is the one `/proc` file a write changes (`ProcFs::tunable`). It holds `-1000..=1000`, 0 at first; a forked or spawned child takes its parent's and `execve` keeps it, as on Linux. A write is a decimal integer with blanks or a newline around it, else `EINVAL`, and any process may write any other's, since the guest is root. `O_CREAT | O_TRUNC`, as a shell redirect opens it, opens it as it is. The open description names the path like any file, and every write path (`write`, `writev`, `pwrite*`, `sendfile`, `copy_file_range`) goes through `KernelState::write_file_at` (`crates/kernel/src/fd/proc_write.rs`), which sets the process's value and hands every other path to the VFS. Nothing acts on it: at the memory limit the whole OS ends (§6.4). `oom_score` is read-only and computed as Linux does: the process's resident memory in thousandths of the OS limit plus `oom_score_adj`, offset by 1000 and scaled by 2/3; `-1000` reads 0.

- `/proc/<pid>/limits` is read-only and shows the process's resource limits (§6.5) in Linux's table (`fs/proc/base.c`), `unlimited` for `RLIM_INFINITY`, so `prlimit --core=…` followed by a read of `/proc/self/limits` sees the new value.

- `inotify` (`crates/kernel/src/inotify/`, `syscall/inotify.rs`). An instance is an open file description (`OpenFileKind::Inotify`), so `read`, `poll`, `epoll`, `FIONREAD`, `fstat`, `dup`, `fork`, `O_CLOEXEC` and `close` treat it like any other; `fdinfo` lists its watches in Linux's `inotify wd:… ino:… sdev:… mask:…` lines, `sdev` being the mount ID. `read` returns whole `struct inotify_event`s, the name NUL-padded to a multiple of 16 bytes as Linux pads it, `EINVAL` if the first does not fit, `EAGAIN` or a wait (interrupted by signals) when the queue is empty. Watch masks follow Linux: one descriptor per object and instance, `IN_MASK_ADD`, `IN_MASK_CREATE`, `IN_ONLYDIR`, `IN_DONT_FOLLOW`, `IN_ONESHOT`; `inotify_rm_watch` queues `IN_IGNORED`. An event equal to the one at the tail of the queue is dropped; past `max_queued_events` (16384) one `IN_Q_OVERFLOW` is queued and further events are lost until the queue is read. `/proc/sys/fs/inotify/max_queued_events`, `max_user_instances` (128) and `max_user_watches` (65536) are read-only and count the whole OS, which is one user. Instances, watches and queued events are charged to the memory budget; an event the budget cannot hold is an overflow.
  - Events come from the kernel's own VFS operations: each syscall path reports what it did through a handful of calls on `KernelState` (`inotify/hooks.rs`: `fsn_changed`, `fsn_event`, `fsn_renamed`, `fsn_linked`), and write paths through `write_file_at`, the overlay read paths through `read_file_at`, bind-mount I/O through the `fs_async` dispatchers, and the last close through `release_ofd`. Every call returns at once while no watch exists. An event goes to the watches on the object, without a name, and to those on its parent directory, with the child's name, as Linux sends `IN_CREATE`, `IN_DELETE`, `IN_MODIFY`, `IN_ATTRIB` (`chmod`, `utimensat`, `fchown`, link count), `IN_OPEN`, `IN_CLOSE_WRITE`/`IN_CLOSE_NOWRITE`, `IN_ACCESS`, `IN_MOVED_FROM`/`IN_MOVED_TO` with one cookie, `IN_MOVE_SELF`, `IN_DELETE_SELF` and `IN_IGNORED`, `IN_ISDIR` marking a directory.
  - A watch on the overlay names the inode, so hard links share it and a rename keeps it. A bind-mounted object has no inode the kernel can see under its lock without asking the host, so its watch names the path it was added by (with the host inode, for one descriptor per object) and follows the renames guests make; a write through a second hard link inside a bind mount reaches the watch on the directory but not the one on the file, and `IN_ISDIR` there is known only from a watch on the directory itself or from a rename's own check. `IN_DELETE_SELF` comes at the last unlink, not when the last open description closes, and events on an unlinked file reach no directory, as if every watch had `IN_EXCL_UNLINK`. Changes host processes make behind a bind mount produce no events: the kernel sees only what guests do through it.

### 12.6 The network namespace

An OS has sockets of two kinds. Those that end inside it (Unix sockets, loopback TCP and UDP, an echo to loopback, netlink) are the kernel's own objects (`crates/kernel/src/net/in_store.rs`) and involve the host in nothing. Those that reach the host's network are sockets of the host, which the kernel gets from the `HostNet` capability ([5.4](#54-host-capabilities)) and only for an address the OS's `NetPolicy` allows. `OsConfig::net` is a `NetworkConfig`: the namespace, the policy, the published ports, the name servers written to `/etc/resolv.conf`, and the OS's link to a virtual network if it is on one ([12.8](#128-virtual-networks)).

- **The namespace** (`NetNamespace`) says whose loopback the guest sees.
  - `Own`, the default: `127.0.0.0/8`, `::1` and the unspecified address (`0.0.0.0`, `::`, which Linux takes for "this machine") are the OS's. A connection or datagram there stays inside the OS, and a server the guest starts is reachable only from inside it, or from the host through a published port. Nothing the guest can write as an address is the host's loopback.
  - `Host`: the guest uses the host's addresses as a host process would. Loopback is the host's, and a `bind` or `listen` takes the address on the host. The policy still decides every one of these.
- **The policy** (`NetPolicy`, `crates/kernel/src/net/policy.rs`) is a list of rules read in order. The first rule that is about the address decides; an address no rule is about is refused. The default has no rules: an OS reaches nothing of the host's network, and with `NoHostNet` it has none to reach.
  - A rule allows or refuses a direction (outbound: connecting and sending to an address; inbound: waiting on a local one), optionally one protocol (`Tcp`, `Udp`, or `Icmp` for echo, which has no ports: a rule about some ports only is not about it), a range of ports, and a target: any address, a block (`IpNet`, IPv4 or IPv6), or `Host`.
  - `Host` is the host itself: its loopback, the unspecified address, and every address assigned to one of its interfaces. Only the host knows the last, so the policy asks `HostNet::is_host_address`, when a rule about the host is reached and at most once a decision. `TokioHostNet` answers by trying to bind the address, which the host allows for its own addresses only; when it cannot tell it says yes. A multicast or broadcast address is not the host's, though the host receives what is sent there.
  - An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is matched as the IPv4 address it is on the wire.
  - The policy is about addresses. It never sees a name: the guest resolves names itself, with datagrams to its name servers that the policy decides like any other.
  - Ready-made: `deny_all()`; `allow_all()`, both directions; `external()`, every destination outside the host: it refuses link-local addresses (`169.254.0.0/16`, where a cloud's metadata service is, and `fe80::/10`), multicast, broadcast and the host, then allows the rest. `NetPolicy::new(rules).then(preset)` puts rules before a preset.
- **Where it is asked.** Every path from a guest syscall to the host's network passes one of these, in the kernel, before the host is asked for anything. A refusal is `EACCES`, and no socket was opened, no packet sent.
  - `connect` on a TCP socket (`net/connect.rs`), outbound.
  - `sendto`, `sendmsg` and `connect` on a UDP socket (`net/datagram.rs`), outbound, for each datagram's destination. The check comes before the socket gets an address of the host, so a refused datagram costs the host nothing.
  - `sendto`, `sendmsg` and `connect` on an ICMP echo socket (`net/echo.rs`), outbound, as `Icmp`, before the host's echo socket is opened.
  - `listen` on TCP and an explicit `bind` on UDP in the `Host` namespace, inbound, for the local address. An inbound rule is about the address and port waited on, not about who connects to it.
  - **Datagrams received.** A UDP socket the guest only sends from is bound to a port of the host, where anyone who can reach the host could send to it. Such a socket is given only datagrams whose source is an address the policy lets the guest send to; the others are dropped unread by the guest, at most 64 a call, with the reader woken again while more wait. A socket bound through an inbound rule or a published port takes datagrams from anyone: that is what it is for.
- **Published ports** (`PortMapping`, `-p [host_ip:]host_port:guest_port[/tcp|udp]`) are grants of their own, and the policy is not asked. In the `Own` namespace a guest listener on a published port also listens on the host address of the mapping, and a UDP socket bound to one is bound there. An accepted connection is an ordinary host connection.
- **Echo (`ping`)** (`net/echo.rs`, `net/icmp.rs`). `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)` and its ICMPv6 twin are Linux's echo sockets, which need no privilege; `SOCK_RAW` with the same protocol is accepted too, since the guest is root and BusyBox's `ping` opens only that, and any other raw socket is `EPROTONOSUPPORT`. Both kinds send echo requests and nothing else (another type or code is `EINVAL`), and read the replies to their own: the ICMP message, behind an IPv4 header on a raw IPv4 socket, from the address that answered at port 0. A datagram socket's identifier is its port (`bind`, or chosen at the first request) and replaces the guest's; a raw socket keeps its own. An echo to the OS itself (loopback, the unspecified address, its address on a network) is answered by the kernel. Anything else asks the policy for `Icmp`, then `HostNet::open_echo` once, for a `HostEchoSocket` that sends a request with a sequence number and payload and takes back the replies to it; the kernel puts the identifier back. `TokioHostNet` opens the host's own unprivileged echo socket on Linux and macOS (`crates/vm/src/host_net/echo.rs`). Linux chooses the identifier and filters the replies itself; on macOS, which delivers every echo reply behind its IP header, the socket's own identifier tells which are its. A Linux host whose `net.ipv4.ping_group_range` leaves out the process's group refuses the socket, and the guest's `sendto` is `EACCES`. Windows has none (`EOPNOTSUPP`): its `IcmpSendEcho` needs `unsafe`, which `wasmos-vm` does not have. A request is a packet the host sends, as a datagram is, and has no rate of its own beyond the host's.
- **Time to live and ICMP errors (`traceroute`)** (`net/ip_opts.rs`, `net/icmp_error.rs`, `net/err_queue.rs`, `net/icmp_route.rs`). `IP_TTL` and `IPV6_UNICAST_HOPS` are kept on UDP and echo sockets and given to the host's socket before its next datagram; `IP_RECVERR` and `IPV6_RECVERR` ask for the errors. An ICMP error about a datagram the OS sent goes where Linux sends it:
  - to every raw ICMP socket of its family, as the message with the IP and UDP header (or echo request) of the datagram it quotes, behind an IP header on IPv4, from the address that sent it. That is what `traceroute` reads; its probes are matched by the quoted destination port, or with `-I` by the quoted identifier, which is the guest's own. A raw socket also reads a copy of every echo reply another socket of the OS gets, since `traceroute -I` reads on a socket it did not send from.
  - to the socket that sent it, if it asked: queued, at most 64 and each charged, and read with `recvmsg(MSG_ERRQUEUE)`, which returns what the error quotes of the datagram, its destination as the name, and an `IP_RECVERR` control message of a `sock_extended_err` (origin ICMP, type, code, the errno of Linux's table) and the address of who sent the error. The socket has `POLLERR` while one waits, and its pending error is the latest, as on Linux.
  - to a connected socket that did not ask, an error Linux calls hard (Port Unreachable is `ECONNREFUSED`): its next `send`, `recv` or `SO_ERROR` fails with it, once. An unconnected socket that did not ask is told nothing.
  - A UDP datagram to a port of the OS nobody has is answered by the kernel with Port Unreachable from the destination; nothing else inside the OS has a time to live to run out.
  - **From the host.** A host socket gives the errors of its datagrams through `HostUdpSocket::try_recv_error` and `HostEchoSocket::try_recv_error`, once the kernel asks (`watch_errors`: an asking socket, a connected one, or any while the OS has a raw ICMP socket). `TokioHostNet` needs no privilege for them (`crates/vm/src/host_net/icmp_err.rs`). Linux keeps them on the socket's error queue (`IP_RECVERR`), with the original destination and the router's address, and the socket keeps none as its pending error. macOS has no error queue, but its unprivileged ICMP socket is given every ICMP message the host receives: a socket that watches opens one, which keeps the errors that quote a datagram from its port (an echo request with its identifier). macOS quotes only the UDP header and limits Port Unreachable to a few a second, as routers limit theirs; `traceroute` sends again. Windows gives none. The policy is asked for every probe before it leaves, as for any datagram: a probe to a refused address is `EACCES` and the host sees nothing.
- **Bounds and charges.** What a peer outside the OS can make the kernel hold is bounded, and what the kernel holds is charged to the OS's memory budget.
  - Every host socket (a connection from the moment it is asked for, each host listener, each connection accepted but not yet taken by the guest, each UDP socket, each echo socket) reserves 4 KiB of the budget before the host is asked. A budget that cannot hold it is `ENOBUFS`, and the host is not asked. The reservation ends when the socket is closed; a listener's queue is released when the listener closes, not when its tasks have stopped.
  - The kernel takes a connection from a host listener only while the guest's accept queue is shorter than the backlog of `listen` (`backlog + 1` connections, at most 4097, as Linux counts; `net/accept_queue.rs`). The rest wait in the host's own queue, which was given the same backlog. A second `listen` changes the bound. A connection the budget cannot hold is closed, not queued.
  - The kernel buffers no socket data: a read or write goes to the host socket directly, in pieces of at most 64 KiB, and the host's socket buffers are the bound. `poll` looks at the socket with a one-byte `MSG_PEEK`, which takes nothing from it.
  - **Inside the OS** the peer is another guest process, and the same holds. A listener of a Unix or loopback socket holds `backlog + 1` connections waiting to be accepted, counted as above. A `connect` to a full one waits until `accept` makes room or the listener closes (`ECONNREFUSED`), and a non-blocking one is `EAGAIN`, as Linux answers for a Unix socket; no connection is made and nothing is charged until there is room. A loopback UDP or Unix datagram socket queues at most 256 datagrams nobody has read. One more to a UDP socket is dropped, as UDP allows; a Unix socket loses nothing, so its sender waits, or gets `EAGAIN`. A netlink socket queues at most 64 KiB of replies; a request whose reply does not fit is `ENOBUFS`. An echo socket holds at most 64 of the replies the OS gives itself, each charged; one more is lost. A socket holds at most 64 ICMP errors it asked for, and a raw ICMP socket 64 messages, each charged by what it quotes; one more is lost, and one the budget cannot hold too (the socket's pending error still says it came). Stream data between two sockets of the OS is charged as it is queued and bounded by the socket buffer.
  - Each host socket has one task that waits for the readiness the guest armed ([4.6](#46-timers-and-host-events)); the kernel owns it and it stops when the socket closes or the OS is dropped. `HostNet` spawns nothing.
- **The CLI** (`crates/cli/src/network.rs`). `--network bridge` (the default) is the `Own` namespace with `external()`, on a virtual network of its own ([12.8](#128-virtual-networks)): the guest reaches the internet and the networks around the host through the gateway, not the host. `--network none` is `Own` with nothing. `--network host` is the `Host` namespace with everything. `--net-allow DEST` and `--net-deny DEST` add rules before the mode's: every deny, then every allow. `DEST` is `ADDR[:PORT[-PORT]][/tcp|/udp|/icmp]` (`/icmp` is `ping`, without ports) with `ADDR` an address, a block (`10.0.0.0/8`, `2001:db8::/32`), `host` or `any`; an IPv6 destination with ports goes in brackets (`[2001:db8::1]:443`). So `--net-allow host:5432` lets a guest on the bridge reach a database of the host, by the host's own address (the guest's `127.0.0.1` is still its own), and `--network none --net-allow 10.1.2.3:443/tcp` gives one destination. `--dns` names servers and adds no rule. Without it the guest gets those of the host's resolvers that the policy lets it reach (a resolver on the host's loopback is not one outside `--network host`), or else public ones.
- **Limits.**
  - A directed broadcast address of a subnet (`192.168.1.255`) is an ordinary address to the policy. The host refuses to send there from a socket without `SO_BROADCAST`, which no guest socket has on the host.
  - On a Linux host with `net.ipv4.ip_nonlocal_bind` set, every address can be bound, so every address looks like the host's: `external()` then refuses everything. That is the safe side.
  - In the `Host` namespace a TCP `bind` only records the address; the host's refusal of it (`EADDRINUSE`) comes at `listen` or `connect`.

### 12.7 System information

What a guest can learn about the system it runs on is the OS's configuration, the same in every place it can look, so a runtime that sizes itself from its container (Go's `GOMAXPROCS`, Node's heap, the JVM, .NET) sizes itself from the OS.

| Configuration | What shows it |
|---|---|
| `vcpus` | `sched_getaffinity` (`nproc`), `/proc/cpuinfo`, the `cpu` lines of `/proc/stat`, `/sys/devices/system/cpu/{online,possible,present}` and `cpuN`, and the cgroup's `cpu.max` (`vcpus × 100000 100000`) and `cpuset.cpus` |
| `memory_max` | `MemTotal` and `CommitLimit` of `/proc/meminfo`, `totalram` of `sysinfo`, the cgroup's `memory.max` |
| `oom_policy` | the cgroup's `memory.oom.group`: 1 for `KillOs`, which ends the OS as one group, 0 for `Fail` |
| `pids_max` | the cgroup's `pids.max`, `/proc/sys/kernel/threads-max`, and the main process's `RLIMIT_NPROC` |
| `hostname` | `uname`'s node name, `/proc/sys/kernel/hostname`, `/etc/hostname`, and a name of loopback in `/etc/hosts` |
| `machine` | `uname -m` and `/proc/sys/kernel/arch` (`wasm64` by default, or `aarch64` when configured with `aarch64`/`arm64`; writable at runtime via `/proc/sys/kernel/arch`, and overridable per process tree with `WASMOS_ARCH`) |
| `net.link` (an OS on a network, [12.8](#128-virtual-networks)) | the interface `eth0` over netlink and the interface `ioctl`s, `/proc/net/dev`, `/proc/net/route`; without one there is only `lo` |

- **The cgroup** (`crates/kernel/src/vfs/cgroup.rs`). `/proc/self/cgroup` is `0::/` and `/proc/self/mountinfo` lists `cgroup2` at `/sys/fs/cgroup`, so the OS is the root of its own cgroup namespace, as a container is. Its files are read-only and it has no children. `cgroup.controllers` is `cpuset cpu memory pids`; `/proc/cgroups` lists the four on hierarchy 0, which is how the JVM tells cgroup v2 from v1. Beside the limits: `cpu.weight` is 100; `memory.high` is `max` (nothing is reclaimed or throttled before `memory.max`); `memory.low` and `memory.min` are 0; `memory.swap.max` and `memory.swap.current` are 0, since nothing is swapped; `memory.current` is what the OS has charged, `memory.stat` counts all of it as anonymous memory in use (`anon`, `active_anon`), so a runtime that subtracts `inactive_file` gets the same figure; `memory.events` and `pids.events` count the refusals at the limits; `cgroup.procs` and `cgroup.threads` list the processes and threads. A limit of `u64::MAX` reads `max`. Which runtime reads what: Go and Rust (`available_parallelism`) find the `cgroup2` mount in `mountinfo` and read `cpu.max`; libuv, under Node, builds `/sys/fs/cgroup/<path>` from `/proc/self/cgroup` and needs `cpu.max`, `cpu.weight`, `memory.max` and `memory.high` all present, or it takes no limit at all; the JVM reads `/proc/cgroups`, `memory.max`, `memory.swap.max`, `cpu.max`, `cpu.weight` and `cpuset.cpus`. `cpu.stat` and `memory.peak` are not there: the kernel keeps no per-OS CPU total or peak.
- **Names** (`crates/kernel/src/uts.rs`). `uname` is `Linux`, release `6.12.0-submilli`, version `#1 SMP PREEMPT_DYNAMIC wasmos`, and machine `OsConfig::machine` (`wasmos run --arch`; `wasm64` by default, or `aarch64`/`arm64`, normalized to Linux's canonical `aarch64`, or `create_os` is `InvalidConfig`), the same in `/proc/version` and `/proc/sys/kernel/{ostype,osrelease,version,arch}`. Writing `wasm64`, `aarch64`, or `arm64` to `/proc/sys/kernel/arch` changes the OS-wide machine at runtime (`EINVAL` for any other value), and setting `WASMOS_ARCH` in a guest process's environment overrides `uname -m` for that process and its children without changing the OS default. The node name is `OsConfig::hostname` (`wasmos run --hostname`; `wasmos` by default, 1 to 64 letters, digits, `-` and `.`, or `create_os` is `InvalidConfig`), and the domain name `(none)`. The OS is its own UTS namespace and every process is root, so `sethostname` and `setdomainname` succeed and change this OS's names only, `EINVAL` for a length above 64. `create_os` writes `/etc/hostname` and an `/etc/hosts` that maps `localhost` and the host name to loopback, over the image's, as `docker run` does.
- **Other values**: `/proc/sys/kernel/pid_max` is 4194304, Linux's limit on 64-bit hosts (PIDs are not reused); `sysinfo`'s `procs` counts threads, as Linux's does.
- **What is not the configuration.** A RISC-V process sees machine `wasm64` too: the machine is the OS's, not the process's. CPU times in `/proc/stat` and the load in `/proc/loadavg` are fixed figures, not measurements.

### 12.8 Virtual networks

Several OSes of one Host can share a private network: each has a name and an address there, they reach each other by either, and one gateway stands between the network and the host's. It needs no privilege of the host, because it carries no packets: it is a switch at the level of sockets (`crates/vm/src/vnet/`), behind the `HostNet` capability each member's kernel already asks for every socket that leaves its OS.

```rust
let net = host.create_network(NetworkSpec::default())?;          // 10.42.0.0/24, gateway 10.42.0.1
let db  = host.create_os(OsConfig { network: Some(Attachment::new(&net, "db")),  ..db_config })?;
let app = host.create_os(OsConfig { network: Some(Attachment::new(&net, "app")), ..app_config })?;
net.publish("127.0.0.1:8080".parse()?, "app", 80)?;               // the way in
```

- **The kernel's part is a link** (`NetLink`, `crates/kernel/src/net/link.rs`; `NetworkConfig::link`): the OS's IPv4 address, the subnet's prefix and the gateway. The kernel does not know a switch exists. With a link, in a namespace of its own:
  - The OS's own address stays inside it, like loopback.
  - Every other address of the subnet is reached through `HostNet` **without asking the policy**: being a member is the grant. Everything beyond the subnet is still the OS's own `NetPolicy`'s to decide, in the kernel, before the gateway is asked.
  - A listener on every address (`0.0.0.0`, `::`) or on the OS's own asks `HostNet` to listen at the OS's address; a UDP socket bound so is bound there, and one that only sends is bound there at its own port when it first sends outside the OS. Such a UDP socket hears every member and, from beyond the network, only whom the policy lets the guest send to ([12.6](#126-the-network-namespace)). A listener on loopback stays the OS's alone.
  - A network is IPv4. An OS on one has no route to an IPv6 address: `ENETUNREACH`, whatever the policy says. Name lookups still return IPv6 addresses; a resolver sorts them last, as on a host without IPv6.
- **What a guest sees.** An interface `eth0` (index 2, `02:42:` and the address as its hardware address, MTU 1500) with the address and prefix, a default route through the gateway and the subnet's route on the link: over netlink (`net/netlink_link.rs`; `ip addr`, `ip route`, `getifaddrs`), the interface `ioctl`s, `/proc/net/dev` and `/proc/net/route` (`vfs/proc_net.rs`). Its name on the network is its host name unless `OsConfig::hostname` gives another, `/etc/hosts` has its names at its address, and `/etc/resolv.conf` names the gateway. `getsockname` and `getpeername` show addresses of the network, never the host's. An OS on no network has `lo` and no route.
- **The switch** (`vnet/switch.rs`) knows the members by address, which of their TCP ports listen and which UDP ports have sockets. A member's port on it (`vnet/port.rs`) is its `HostNet`; dropping the OS leaves the network.
  - **TCP between members** (`vnet/pipe.rs`, `listener.rs`) is two byte queues in memory. Each direction holds at most 256 KiB, charged as it is queued to the budget of the OS that reads it; a full one makes the writer wait. A reader whose budget has no room refuses the write (`ENOBUFS`) when nothing is queued, and makes the writer wait when something is. A listener holds the connections nobody accepted, at most its backlog; one more waits, as in a host's backlog. An address of the subnet nobody has, or a port nobody listens at, is `ECONNREFUSED`, decided on the network: no address of the subnet is ever asked of the host.
  - **UDP between members** (`vnet/udp.rs`) is a queue of at most 256 datagrams and 256 KiB at the receiving socket, charged to its OS. What does not fit, or has nobody to take it, is lost; a sender never waits.
  - **Echo** (`vnet/echo.rs`). An echo to the gateway or to a member is answered by the switch, as the member's kernel would, without asking it; one to an address nobody has gets nothing back. Replies wait at the sender's socket, at most 64 and 256 KiB, charged to its OS. An echo beyond the subnet is sent from an echo socket of the host behind the gateway, opened at the first, and a reply there that claims a source inside the subnet is dropped.
  - **Hops** (`vnet/icmp.rs`). A member is one hop from another and from the gateway. A UDP datagram to a port of a member, or of the gateway but its name server, that nobody has is Port Unreachable from that address. Beyond the subnet the gateway is the first hop: a datagram or echo with a time to live of 1 goes no further, and the gateway says Time Exceeded without asking the host for anything; otherwise the host's socket sends it with one less, and the errors it gets back pass through, but one that claims a source inside the subnet. A member's socket keeps them only once its kernel asks, at most 64, charged to its OS.
  - **The gateway** is the subnet's first address. For a destination outside the subnet it makes the connection, or sends the datagram, on the host's network behind it (`NetworkSpec::host_net`, `TokioHostNet` by default), and the member sees its own address on the socket. A datagram that arrives there claiming a source inside the subnet is dropped. A member's `OsConfig::host_net` is not used.
  - **Names** (`vnet/dns.rs`). The gateway is every member's name server (UDP port 53). It answers for the names and aliases of the members, with the addresses of all that have the name, and for the reverse names of the subnet; a name of the network has no IPv6 address (no error, no record). Any other query is relayed, as it is, to a resolver outside: the member's own `dns_servers` or else the network's (`NetworkSpec::dns`, public ones by default), and of those only what the member's policy lets it reach, so the gateway is no way around a policy. A repeated query goes to the next resolver. A member that may reach none is told the name does not exist. A query over TCP is passed through to the first such resolver.
- **Ingress belongs to the network** (`vnet/ingress.rs`). `Network::publish(host_addr, member, port)` listens at an address of the host and carries each connection to whichever member of that name listens at the port when it arrives; none is a closed connection. The member sees the peer's own address when that is an IPv4 address from beyond the host, and the gateway's otherwise. A connection waits in the host's backlog while the member's is full, so a peer cannot make the network hold more than the member agreed to. `Network::dial(member, port)` is the same for the embedder, with no address of the host involved. The published ports of an OS's own `NetworkConfig` still work for a member (they are asked of the host behind the gateway), but a UDP socket bound to one talks to the outside only.
- **Two layers of policy**, as a machine and its network each have one:

  | Layer | Egress | Ingress |
  |---|---|---|
  | The OS (`NetPolicy`, in its kernel) | by address, today | by peer: not yet |
  | The gateway (the network) | everything the OS's policy let out, today; rules of its own: not yet | published addresses |

- **`wasmos run --network bridge`** is a network of one member (`crates/cli/src/network.rs`): the OS has `eth0` at `10.42.0.2`, resolves through the gateway, and `-p` for TCP is published by the network. `-p` for UDP stays the OS's own.
- **Limits.**
  - One host process is one trust domain ([13.2](#132-isolation-and-trust)); a network does not change that. It separates what its members can address, not what a kernel bug could reach.
  - The subnet shadows the same addresses of the host's own networks for its members. Choose another (`NetworkSpec::subnet`) where that matters.
  - No ICMP but echo and the errors of its datagrams, no multicast or broadcast, no IPv6 on the network.
  - A network's published addresses stay until the network is gone, which is when its last handle and its last member are.

## 13. The host daemon and multiple OSes

### 13.1 Sharing

| Shared by all OSes in a host process | Per OS |
|---|---|
| `Engine` and compiled modules | kernel state and lock |
| epoch ticker | memory budget and limits |
| worker pool | run queue and vCPU loops |
| image store ([13.6](#136-the-image-store)) | filesystem, network namespace, console |
| virtual networks, by the OSes on them ([12.8](#128-virtual-networks)) | |

One host process can run many OSes. Each costs its kernel state plus its process VMs; an idle OS uses no host thread.

A Host is made from one `HostConfig` (`Host::new`): the address-space size, the workers, the epoch tick, the fiber stack size, the in-memory module cache's byte budget, the disk cache's directory and what memory it admits ([13.4](#134-admission)). It keeps a registry of its OSes (`crates/vm/src/os_registry.rs`). `create_os` gives each `Os` an `OsId` that the Host never gives again, and the OS is listed (`Host::oses`, `Host::os_info`) with its state, vCPUs, memory limit and what its budget charges until the `Os` itself is dropped, after its kernel state is gone: an OS that has ended is listed while something still holds it, because it still holds memory. An entry does not keep its OS alive, and listing takes no kernel lock. Two OSes that run the same executable run one compiled copy of it ([3.4](#34-instantiation); `crates/vm/tests/host_registry.rs`).

If the vCPUs of all OSes outnumber the workers, the worker pool multiplexes the vCPU loops, as a hypervisor overcommits physical CPUs. An OS that is killed, shut down or dropped while every worker is busy ends without holding up the others, and the Host is left with nothing of it (`crates/vm/tests/multi_os_teardown.rs`).

**Concurrency scaling within one host process (`SUB-2946`, `SUB-2947`).** All OSes in a `Host` share one `Engine` and one host process virtual address space:

- **Off-caller boot execution (`Os::start`, `Os::inspect`).** Booting an OS — resolving the command, verifying runtime snapshots, compiling/loading the module, instantiating linear memory, and running `dylink.0` linking (which for large binaries such as `/usr/bin/node` is ~32 ms warm and several seconds cold) — runs on the `Host`'s blocking worker pool inside an `OsTask`, bounded to `HostConfig::workers` concurrent boots (`Host::acquire_boot_slot`). A single-threaded or small caller runtime is never stalled while an OS boots, concurrent `Os::start` calls scale across `HostConfig::workers` even when driven from one caller thread, and already-running OSes' `vcpu_loop` tasks on the async worker threads continue uninterrupted (keeping completed short-lived OSes draining and recycling their `hostmem` reservations immediately).
- **Dynamic-linking calls and instantiation.** A function import of a `dylink.0` module binds directly to a definition that is already instantiated, strong and the only one, when no module still to come in the batch exports the name; every other import that goes through a `GOT.func` entry is a function of one WebAssembly module per module loaded (`crates/vm/src/dylink/trampoline.rs`): it reads the entry and does `call_indirect`, so a call through the GOT never leaves compiled code. The module depends only on how many imports there are of each signature, and the Host keeps it compiled (`GotTrampolineCache`); its instance is the kernel's own, not one of those the guest may have (`instantiate_own_in_store`). An entry that is not bound, one outside the table and one of another type trap where the call is made, which is `SIGSEGV`. This was made on Wasmtime against contention on its registry of types (`SUB-2946`); the engine has no such registry, and what remains of the reason is the call itself: a host function there was a call out of compiled code and back for every call through a GOT entry.
- **Host virtual-memory lock (`vm_map_lock` / `mmap_lock`).** Creating and unmapping `TASK_SIZE` reservations on every `fork`/`exec`/exit serializes on the host kernel's per-process address-space lock and sends cross-core TLB shootdowns — most sharply on macOS (`vm_map_lock`). The Host therefore keeps a bounded pool of clean `PROT_NONE` reservations (`ReservationPool`, `crates/hostmem/src/pool.rs`; `2 * workers`, clamped to `16..=64`), which the memory provider of every process store takes from and gives back to (`HostMemoryProvider::with_pool`, [6.2](#62-page-protection)), resetting only the compact list of page ranges actually touched by `commit`/`map_shared` and draining automatically whenever the last OS leaves the `Host` (or when the host refuses a new reservation). A memory goes back only if it is the last to hold its reservation when its Store frees it, and is taken out again as a new object, so that no handle from a process that ended reaches the pages of the next (`ReservationPool::take`). Bursts that simultaneously create and tear down hundreds of distinct guest address spaces above the pool still share one host process address-space lock; embedders scaling fork/exec-heavy bursts beyond a single process's VM-lock ceiling (or VA ceiling) should shard OSes across multiple host processes.

### 13.2 Isolation and trust

- OSes in one host process share an address space. What separates them is the engine's sandbox and the kernel's correctness. There is no hardware or process boundary between them, and the engine does not harden compiled code against Spectre (SUB-2944; [`wasm-engine.md`](wasm-engine.md) §11).
- **One host process is one trust domain.** Run OSes for the same tenant together. For mutually untrusting tenants, run a host process per tenant.
- Within one host process, each OS has its own filesystem, processes and PIDs, signals, host name, network namespace (the same port can be bound in every OS), memory budget and `pids.max`; one OS reaching its memory limit or task limit changes nothing for the others (`crates/vm/tests/multi_os_isolation.rs`).

### 13.3 Failure containment

A failure inside one OS ends that OS as `Faulted` ([12.3](#123-outcomes)) and nothing else: not the host process (I1) and not another OS (I2). A kernel bug the code detects is returned as an error up to the OS's supervisor ([3.5](#35-the-fault-boundary)). A bug it does not detect is a panic, and a panic is caught.

**Task boundaries.** Rust unwinds a panic to the task it happened in. Everything that runs for an OS runs in a task of that OS, behind the OS's `FaultLatch` (`crates/kernel/src/fault.rs`), which catches the panic, drops what the task held, records the panic as the OS's fault and ends the OS. The first panic recorded is the fault; its reason names the task and carries the panic's message, at most 1 KiB of it (`kernel panic in a vCPU: …`). The panic's location is what the host's panic hook printed.

| Task | Where the panic stops |
|---|---|
| a vCPU loop, with every syscall handler and host function a guest calls on its fiber | `OsTask` (`crates/vm/src/os_task.rs`). The panic unwinds out of the host function, through the engine and off the fiber to the task's `poll`. The `Store` the vCPU had checked out is dropped there |
| the timer, wake and console input tasks | `OsTask` |
| the supervisor, which runs the teardown and collects the output | `OsTask`; `OsHandle::wait` then collects the output itself |
| a host socket task of the kernel (a connection in progress, a readiness notifier, an accept loop) | `SocketTaskRegistry::spawn`. Nothing joins these: before, the panic ended the task unseen and left the guest waiting on its socket for good |
| a host filesystem operation on the blocking pool | `run_host_fs_op_pinned`. The thread that asked is woken with `EIO` all the same |
| the teardown of a process or of an exec's old image on the blocking pool | `teardown.rs`; the process is still finished as the task unwinds |
| opening the mounts at boot, reading a library from a mount | awaited: the panic is the error of the caller's task |
| `Os::start`, `Os::inspect`, on the Host's blocking worker pool | `OsTask`: caught and returned to the caller as `KernelBug::Panic` after dropping everything the boot held |
| `Host::create_os`, on the embedder's own task | an error of the call (`KernelBug::Panic`), not a panic of the caller |

A new task is added to this table and to the list in `crates/vm/tests/architecture_guards_faults.rs`, which fails for a file that starts a task and is not on it.

**Locks.** The kernel lock is the one lock a panic makes unusable: a panic while it is held poisons it, and every later `lock_kernel` of that OS is a kernel bug. Its guard therefore notes the fault as it is dropped by a panic, which ends the OS at once, also when the panic is on a thread that is none of the OS's tasks (an embedder's call into the OS) and every vCPU is idle. The teardown takes the poisoned lock anyway, to keep the output. Every lock that more than one OS uses (the module cache, the OS registry, the epoch ticker, the address-space registry, a virtual network's switch and pipes) ignores poisoning: a panic under one faults the OS it happened in, and the others go on using it. None of them is held across code that runs for a guest.

**What it does not contain.** A panic is caught only where it unwinds. These end the host process, and every OS in it:

| Host-fatal path | Why a guest cannot reach it |
|---|---|
| Stack overflow in host code on a thread's stack: a fault in the guard below the stack, which is no trap | Compiled code never goes below the thread's stack limit, every entry on the thread is under that one limit, and the nesting is capped ([3.6](#36-bounded-host-stack)), so what is below the limit is used by one host call. Tested from a guest binary, which aborted the process before M8-03 (`fault_boundary_lifecycle.rs`) |
| A fault in compiled code that is no trap of it (not at a trap site, or an access outside every memory's reservation): the engine's handler passes it on, to the signal's default action | Compiled code addresses memory only as base plus a bounded index, inside the reservation or its guard ([6.1](#61-address-space), `memory64_guard_bounds.rs`); a protected page is inside the reservation, so it is a trap ([6.2](#62-page-protection), `protection_faults.rs`). Machine code the engine takes unchecked is checked by the verifier first, which lets no access below the memory ([8.17](#817-aarch64-code-reused-on-arm64-hosts)). The one code that takes a host address is a translated region, which only the host calls ([8.16](#816-generated-aarch64-code)) |
| A fault in host code: the signal's default action | Host code reaches guest memory only through `ProcMem` and `GuestView`, which ask the permission table first ([5.3](#53-guestmem)), and the engine reaches a process memory only through its provider, which asks the same table ([section 15](#15-the-engine)). A mapped host file that another process truncates is healed by `hostmem` ([11.5](#115-files), `host_file_tests.rs`) |
| A panic that cannot unwind: in a destructor while another panic unwinds, in an `extern "C"` function (the fault handlers of the engine and of `hostmem`), or with `panic = "abort"` | The workspace lints deny `unwrap`, `expect`, `panic!`, indexing and unchecked arithmetic in all kernel, VM and engine code, destructors included; what the engine's fault handler decides is safe code that allocates nothing and takes no lock; no profile sets `panic = "abort"` (`architecture_guards_faults.rs`). A panic in a host function does not unwind into compiled code: the engine carries it past as a trap and resumes it on the embedder's side |
| An allocation the host cannot satisfy: Rust aborts | What a guest can make the host allocate is charged to its OS's budget or bounded (I7) |
| Stack overflow of a worker thread, outside any fiber | Kernel code off the fibers does not recurse on guest input: the path walker counts links, and wake-ups go through queues |

The first of these was reachable until M8-03: the Wasmtime fork of the time gave each nested entry a stack limit of its own. Three more that were Wasmtime's own (a failed `mach_msg` in its exception thread on macOS, its `pthread_atfork` handler, `Engine::unload_process_handlers`) went with it: the engine has no exception thread and no such handler, and a failure to install its fault handler is an error of `Engine::new`. The others rest on the invariants named, which is why those are invariants.

**Outside an OS.** The Host's own thread, the epoch ticker, runs no code of any OS. The tasks of a virtual network that carry connections in from the host ([12.8](#128-virtual-networks)) belong to the network: a panic in one ends that connection or that published address, the runtime catches it, and no OS faults.

### 13.4 Admission

The Host refuses `create_os` with `KernelError::Oversubscribed` in two cases:

- **Host memory** (`AdmissionResource::Memory`): the sum of all OS memory limits, each plus `OS_OVERHEAD` (2 MiB), would exceed the configured share of host memory (`HostConfig::memory_admission`, 80% by default).
- **Host virtual address space** (`AdmissionResource::AddressSpace`): each guest process reserves `TASK_SIZE` plus its permission table and guards (`reservation_va_cost(task_size)`), drawn from the host process's user virtual address space (`host_address_space()`, honoring finite `RLIMIT_AS`, 128 TiB on 47-bit macOS/Linux x86-64/Windows, 256 TiB on 48-bit Linux arm64). Admission budgets 90% of that space (`DEFAULT_HOST_VA_SHARE`), counting one reservation slot per admitted OS (PID 1) plus any extra live forked processes without double-counting PID 1. A guest `fork` or `posix_spawn` that exhausts remaining host address space still receives `ENOMEM`, and a failed host reservation reports host address-space exhaustion rather than an OS memory-budget failure.

At startup the Host also probes host limits that the design leans on, including the mapping count limit on Linux (`vm.max_map_count`), because every guest mapping is a host mapping, and `RLIMIT_NOFILE`.

- **What is counted** (`crates/vm/src/admission.rs`). Each OS counts as its memory limit plus `OS_OVERHEAD`, 2 MiB: what an OS costs the host that its budget does not charge (its kernel state's own tables, its run queue and tasks, the engine's bookkeeping for each process's `Store`). Guest pages, kernel objects and the charge for each thread's host stack are inside the memory limit ([6.3](#63-what-is-charged)), so they are not overhead. Measured on macOS arm64, an OS that is created but not started costs the host about 35 KiB of resident memory and one with a running busybox shell about 0.4 MiB, charged pages included; the estimate is five times that.
- **What is admitted** is `HostConfig::memory_admission`: a share of the host's memory, 80 percent by default (`MemoryAdmission::HostShare`; over 100 overcommits), a number of bytes (`Bytes`), or no limit (`Unlimited`). The host's memory is its physical memory, or less when the host process's control group has a lower `memory.max` (cgroup v2, its own group or one above it; `wasmos_hostmem::host_memory`). A share is turned into bytes once, when the Host is made; a share of a host that does not report its memory is `InvalidConfig`.
- **When.** `create_os` takes the OS's share right after checking its configuration and before building anything, under the lock of the Host's registry (§13.1), so OSes created at once from many threads are never both admitted into the room for one. One that does not fit is `KernelError::Oversubscribed`, which says what the OS asked for, what the Host's OSes hold, what the Host admits and what is left; it takes nothing and no id, and the same configuration may fit once another OS is gone. The share goes with the OS's entry in the registry: when the `Os` is dropped, after its kernel state. An OS that has ended but is still held still holds memory, and its share. `Host::admitted_memory` is the sum, the OSes being made included.
- **Host limits at start-up** (`crates/vm/src/host_limits.rs`). `Host::new` reads the host's memory, its limit on mappings and the process's soft limit on open files into `HostLimits` (`Host::limits`), with the bytes the Host admits. `HostLimits::warnings` names those that fall short of what the Host admits: a capacity past the host's memory; a mapping limit below what OSes filling the capacity can need at one mapping per 64 KiB page ([6.2](#62-page-protection)); fewer than 4,096 open files, which every open description of a bind-mounted file uses ([12.5](#125-the-filesystem-namespace)). None is fatal, since what runs short is refused to a guest with an error (`ENOMEM`, `ENFILE`) when it gets there, so the Host reports them and the embedder decides: the daemon logs them. The CLI runs one OS and warns about that OS's mappings instead, as before.

### 13.5 The daemon

The daemon (`crates/daemon`, exposed as `wasmos daemon {start, serve, status, stop}` in the single `wasmos` binary so no second engine binary is shipped) owns one `Host`, the shared OCI `ImageStore`, and named virtual networks, and exposes a control API over a Unix domain socket (`wasmosd.sock`, `0600` inside a `0700` runtime directory):

| Verb | Effect |
|---|---|
| create, delete | make or remove an OS from an image (or seeded files) and a configuration; bind mounts overlapping the compilation cache or runtime directory are refused |
| start, stop | boot pid 1; shut down with an optional grace period (or immediate kill) |
| exec | start an additional process inside a running OS (tracked in Linear SUB-2723) |
| attach | upgrade a connection to binary-framed full-duplex console streams (`Stdin`, `Stdout`, `Stderr`, `StdinEof`, `Resize`, `Signal`, `Exit`) |
| signal, resize | deliver to the OS |
| wait, stats, events | outcome (multi-waiter safe), per-OS CPU/memory/peak/OOM/scheduler metrics (`OsStatsInfo`), and bounded lifecycle/signal/OOM event history (`OsEventInfo`) |

- **On-demand lifecycle.** No host service manager (`systemd`, `launchd`) is required. `Client::connect_or_start` connects when a daemon is listening and otherwise spawns `wasmos daemon start`, which launches `wasmos daemon serve` in its own session (`setsid`) behind a non-blocking exclusive advisory `flock` on `wasmosd.lock` (`0600`) and exits once `serve` signals readiness on a pipe (re-parenting the daemon to host PID 1 with no zombies). Concurrent auto-starters that lose the `flock` race exit `0` and connect to the winner; a stale `wasmosd.sock` left by `SIGKILL` is unlinked only after acquiring `flock`. When zero OS records, zero named virtual networks, and zero client connections remain for the idle timeout (15 minutes by default, configurable or disabled), the daemon unlinks `wasmosd.sock` under `wasmosd.lock` and exits cleanly.
- **Console and reclamation.** Each OS created on the daemon gets a lock-free `ConsoleBroker` (`crates/daemon/src/console.rs`): attaching before `start` loses no boot output and applies end-to-end 64 KiB back-pressure while attached; while unattached, output drains into a bounded 64 KiB ring buffer so a detached OS never blocks on full stdout/stderr; closing the attach socket detaches without stopping the OS or closing guest stdin. When an OS ends, the daemon drops its `Arc<Os>` immediately — returning `KernelState` and its `Host` memory admission slot — while retaining a lightweight outcome/crash tombstone until `delete` (or removing it at once when `rm: true`).
- **Ordered shutdown.** On `ShutdownDaemon`, `SIGTERM`/`SIGINT`, or idle timeout, the daemon rejects new `create`/`start`/`create_network` requests, stops accepting on and unlinks `wasmosd.sock`, stops every OS in reverse creation order (unstarted OSes dropped immediately, running OSes given a shared `SIGTERM` grace window with a second signal escalating to immediate kill, in-flight `Starting` OSes drained), tears down all named virtual networks (releasing published host TCP ports), and releases `wasmosd.lock` only after `Host::oses()` is empty and `Host::admitted_memory()` is zero (`crates/daemon/src/shutdown.rs`, `server.rs`).
- **Compilation cache.** The daemon owns one on-disk compilation cache directory for its `Host` (`--cache-dir`, `$WASMOS_CACHE_DIR`, or `$SUBMILLI_HOME/wasmos/cache`, disableable via `--no-cache`), shared by every OS on that daemon and across restarts (`crates/daemon/src/cache.rs`, `crates/vm/src/disk_store.rs`). Because `.cwasm` artifacts hold native machine code, which the engine maps and runs unchecked ([`wasm-engine.md`](wasm-engine.md) §5.4), daemon start-up enforces: (1) the directory and every existing entry under the directory of the cache's format must be real directories or regular files (never symbolic links), owned by the daemon's effective UID, and never group- or world-writable (`mode & 0o022 == 0`), refusing to start on any violation and tightening owner-only-writable entries to `0700` (directories) and `0600` (`.cwasm` files); (2) `validate_mounts` (`crates/daemon/src/rootfs.rs`) refuses any guest bind mount whose canonical path overlaps the canonical cache directory (the directory itself, any child, any ancestor, or any symlink resolving to them), and `HostDir`'s single-component `*at` + `O_NOFOLLOW` operations prevent symlinks inside a legal mount from escaping to it; (3) total on-disk size is capped by `HostConfig::disk_cache_max_bytes` (`--cache-max-bytes`, default 2 GiB, non-zero when caching is enabled) and enforced at daemon start-up and on every write via mtime-LRU eviction across all version namespaces down to an 80% watermark, alongside stale `.tmp.*` cleanup.

The CLI (`crates/cli`) is a client of the daemon (`ps`, `attach`, `start`, `stop`, `kill`, `rm`, `wait`, `stats`, `events`, `network {create, rm, ls}`, and daemon-backed `run`) and also embeds a `Host` in-process (`--daemon=auto|yes|no` / `--no-daemon`; under `auto`, ephemeral foreground `wasmos run --rm` runs in-process while `-d`, retained OSes, and named virtual networks use the on-demand daemon). Host signals are proxied in both modes, and raw-mode terminals are restored on exit, detach (`Ctrl-P Ctrl-Q`), or signal termination.

### 13.6 The image store

Images are `wasmos-oci`'s (`crates/oci`). The kernel knows only what an image unpacks to, a `BaseImage` (`crates/kernel/src/vfs/base.rs`): it has no HTTP, TLS, archive or compression crate in its dependency tree, which `crates/vm/tests/architecture_guards_deps.rs` checks against the resolved tree. The store is an OCI image layout on disk: content-addressed blobs (`blobs/sha256/`), a file per tag naming its manifest (`refs/`), files being written (`ingest/`) and the locks of blobs being downloaded (`locks/`). It is shared by every OS of a host (§13.1), and an image is untrusted input, from a registry or from an archive.

- **Size caps** (`ImageLimits`, `crates/oci/src/limits.rs`). A manifest, index, configuration or token answer is read up to 8 MiB. An image has at most 128 layers, a layer blob is at most 2 GiB and an image's layers 4 GiB together. A layer's size is taken from its descriptor and checked, with the sum, before any layer is requested; a descriptor without a size is refused, and a body that is longer or shorter than its descriptor says is not stored. What an image unpacks to, every byte of its layers' decompressed tar streams, is at most 4 GiB, in at most 1,000,000 entries with paths and link targets of at most 4,096 bytes. The decompressed stream is cut off at what is left of that, so a gzip bomb, or a GNU long name or PAX header of any size (which the tar reader holds whole), stops there. A file is refused from its header before anything is allocated for it, and its buffer is reserved fallibly. An archive that is loaded holds at most 4,096 files, each at most the size of a layer and all together the size of an image.
- **Streaming** (`layer.rs`, `archive.rs`, `pull.rs`). Nothing holds a layer or an archive whole. A layer is downloaded straight to a staged file, hashed as it is written; it is unpacked from its blob through the decompressor and the tar reader into the `BaseImage`, its digest checked as it is read, and an image whose layer does not match its digest does not load. A `docker save` or `oci-archive` tarball is read once: each of its files goes to a staged file, and only those an image refers to become blobs (in an OCI layout, a blob's name must be its digest). A rootfs archive is imported in two passes over a staged gzip layer, the second checking it and computing its `diff_id`.
- **Concurrent pulls** (`ingest.rs`). Pulls and loads into one store may run at once, from threads or processes. Every file is written under a name of its own in `ingest/`, flushed to disk and renamed into place, so a blob or a tag is seen whole or not at all, and a staged file that is not committed is removed. A layer is downloaded under a lock of its own (`File::lock` on `locks/<digest>`, which excludes other processes and other threads alike): whoever takes it first downloads the layer, and the others find it in the store and download nothing. One pull downloads three layers at a time (`ImageLimits::parallel_downloads`); the first failure stops the others from starting another.
- **Unpacked image cache** (`unpacked_cache.rs`, `unpacked_codec.rs`). Repeated launches across independent CLI processes and daemon restarts reuse a verified on-disk unpacked snapshot under `unpacked/v1/<aa>/<key>.img`, separate from the compiled `.cwasm` cache. Mutable tags are resolved to their manifest digest before lookup, and entries are keyed by format version, manifest digest, image config digest, and ordered layer descriptors. Fills serialize through a staged file in `unpacked/tmp/` behind a per-key `BlobLock`, publish atomically via `rename`, and prune oldest entries down to 80% of `ImageLimits::max_unpacked_cache_bytes` (default 4 GiB). Cache hits verify header and payload CRC-32 checksums, enforce the caller's `ImageLimits` identically to cold unpacking, and transparently remove and refill corrupt entries.
- **Timeouts** (`Timeouts`, `crates/oci/src/transport.rs`). `UreqTransport` gives a registry 30 s to resolve and connect, 60 s to answer a request with its headers, 60 s between two reads or writes once a body is under way (a body that stalls fails, one that keeps arriving does not), and an hour for one request with its whole response. The tests run them against a server on the loopback that never answers, stalls a body, or sends one slowly.

### 13.7 Language SDKs and `libwasmos`

Python (`sdk/python/`) and TypeScript/Node.js (`sdk/typescript/`) applications embed WasmOS through a two-package split in each ecosystem:

- **Lightweight daemon clients** (`wasmos-client` on PyPI, `@submilli/wasmos-client` on npm): zero-dependency, pure-language packages speaking the Unix-socket daemon wire protocol ([13.5](#135-the-daemon)) and owning the shared typed configuration, outcome, and error models (`GuestExitError`, `OomKilledError`, `OversubscribedError`, `InvalidConfigError`, `ImageLoadError`, `CancelledError`, `HostFaultError`).
- **In-process embedders** (`wasmos` on PyPI, `@submilli/wasmos` + `@submilli/wasmos-<os>-<cpu>` on npm): depend on the client package and bundle `libwasmos` (`crates/ffi`, built as `libwasmos.{dylib,so}` / `wasmos.dll`), defaulting `WasmOS.connect()` to in-process `"embedded"` mode while supporting `"daemon"` and `"auto"` behind the exact same async `Host` / `PreparedImage` / `Os` interface.

`crates/ffi` exports two foreign ABIs from a single shared binary with zero external language-binding dependencies: six `catch_unwind`-guarded C ABI entrypoints (`c_api.rs`, loaded via Python `ctypes`) and a `napi_register_module_v1` entrypoint (`napi_api.rs`, loaded via Node `process.dlopen` and resolving Node-API symbols dynamically from the host `node` binary with `dlsym` / `GetProcAddress`, including `napi_create_threadsafe_function` for native libuv event-loop completions). Requests and responses use a binary envelope (`[json_len: u32le][blob_count: u32le][UTF-8 JSON][raw blobs...]`, `envelope.rs`) so seeded input files, `stdin`, `stdout`, and `stderr` cross the FFI boundary as raw bytes without base64 encoding. Long-running operations (`image_prepare`, `os_run`, `os_start`, `os_wait`, `os_stop`, stream I/O) run asynchronously on the `Host`'s worker pool and notify the caller's `asyncio` or Node event loop on completion; `wasmos_ffi_cancel` aborts the in-flight operation and, for `os_run`, awaits `OsHandle::wait` teardown before completing so `Host::admitted_memory()` returns to zero deterministically. Daemon mode exposes matching `PrepareImage` / `ReleaseImage` RPCs backed by a bounded LRU cache (`crates/daemon/src/image_cache.rs`) so `host.prepare_image(...)` unpacks once and runs many fresh OSes in both modes.

### 13.8 Initialized language-runtime snapshots

Filesystem caching ([13.6](#136-the-image-store)) and compiled-module caching ([3.4](#34-instantiation)) eliminate OCI unpacking and Wasm compilation from warm OS starts, leaving OS creation, Wasm module instantiation, and language-runtime initialization. Profiling `ghcr.io/wasmos-pkgs/wasmos-node:v2-26` (Node.js 26.14.0, 10,451 VFS entries, `wasm64` dynamic PIE + AArch64 V8 JIT) with a resident `BaseImage` and warm `ModuleCache` on M4 Pro separates these costs:

- **OS setup (`BaseImage::clone` + `Host::create_os`)**: 6.51 ms p50 (tracked separately in `SUB-2758`).
- **Dynamic linking & module instantiation (`Os::inspect`, no `_start`)**: 27.62 ms p50 for `/usr/bin/node` (183 MiB, 49.1 MiB static `.data`, 31,149 table elements, 41,646 exports) + `/lib/libc.so`.
- **`node --version`**: 34.46 ms p50 (62.32 MiB peak) — guest execution is under 1 ms and never enters V8.
- **`node -e ''` (cold)**: 248.05 ms p50 (145.04 MiB peak) — **213.9 ms** is V8 + Node.js JS bootstrap (~9.47M AArch64 dynamic-code instructions, 701 dyncall entries, 9,928 callouts, 22 translated regions).
- **`node -e 'console.log(42)'` (cold)**: 272.19 ms p50 / 276.74 ms p95 (145.98 MiB peak).

**Boundary evaluation and choice.** Three boundaries were evaluated:

1. *Node build-time startup snapshot (`node_mksnapshot` during package build).* Currently disabled (`--without-node-snapshot --without-node-code-cache`) because cross-compiling Node would have to execute a target `wasm64` `node_mksnapshot` under `wasmos` at build time, bakes one fixed ~7 MiB blob into `/usr/bin/node`'s static `.data` (growing `.wasm`/`.cwasm` size and `node --version` instantiation cost), cannot work on already-published images, and provides no reusable WasmOS template abstraction.
2. *Full WasmOS process-memory checkpoint/restore after `node::Start`.* Restoring a `ProcessVm` into a fresh `Os` still requires a new `Store` and full `dylink.0` instantiation (~27.6 ms) plus copying ~80–120 MiB of committed V8 heap and AArch64 builtins pages (~15–25 ms); `/usr/bin/node` is linked without `--dyncall-may-fork` and `uv_run`/`node::Start` are not fork-instrumented; and post-init C++ memory already freezes `AT_RANDOM`, OpenSSL DRBG state, `Clock` origins, `argv`/`env`/`cwd`, `/proc` & cgroup limits, `libuv` `epoll` fds, and V8 background threads.
3. *WasmOS-managed reusable runtime snapshot (`crates/vm/src/runtime_snapshot/`) over Node's runtime V8 startup snapshot (`--build-snapshot` / `--snapshot-blob`).* **Chosen.** Works on unmodified `/usr/bin/node`, skips ~91% of AArch64 bootstrap instructions (9.47M → 815k, 0 translated regions), preserves fresh per-OS `argv`, `env`, `cwd`, `Entropy` (both `crypto.randomBytes` and `Math.random`), `Clock`, `Vfs`, descriptors, `NetPolicy`, `MemoryBudget`, `vcpus`, `hostname`, `worker_threads`, and `child_process`, and adds zero overhead to `node --version`.

**Preparation, compatibility keys, unsupported resources, and trust model.**

- **Clean preparation (`Host::prepare_node_snapshot`).** Runs `/usr/bin/node --build-snapshot` inside an ephemeral, network-denied (`NetworkConfig::default()`), timeout-bounded OS with a minimal secret-free environment (`PATH`, `HOME`, `TZ=UTC`, `LC_ALL=C`) and an in-memory `MemHostFs` output mount (zero host temp files). One-time cost: ~0.9–1.2 s (including ~601 ms Node snapshot build), producing a 6.75 MiB (7,082,239 B) raw blob wrapped in a 7,082,513 B self-verifying envelope (`wasmos-runtime-snapshot-v1`) shared zero-copy across OSes via `Arc<[u8]>`.
- **Compatibility keys (`RuntimeCompatKey`).** Every template records `runtime_kind`, `abi_major`/`abi_minor`, normalized `exe_path`, `exe_sha256`, sorted `dso_hashes` for all transitive `DT_NEEDED` libraries (e.g. `/lib/libc.so`), `guest_arch` (`wasm64+aarch64-dyncode`), `runtime_version`, and `builder_sha256`. At `Os::start`, WasmOS verifies these against the live OS VFS (including any host bind-mount shadows) using a Host-level `Arc<[u8]>` SHA-256 cache (`ArcSha256Cache`) so warm runs verify in O(1).
- **Corruption & incompatibility handling.** The binary envelope (`WMRTSNP\0`, format v1) enforces hard header (64 KiB) and payload (256 MiB) caps before allocating, verifies SHA-256 over both the header prefix and the payload, validates Node's `SnapshotMetadata` magic (`0x0143da19`), version, `arm64`/`linux` target, and rejects truncated or trailing bytes. On-disk `save_file`/`load_file` refuse symbolic links, write atomically via `0600` staged files, and reject oversized files before reading. Under `RuntimeRestoreMode::Strict`, incompatible snapshots fail `Os::start` with `KernelError::InvalidConfig` before any guest code runs; under `RuntimeRestoreMode::FallbackToCold`, WasmOS records `RuntimeRestoreStatus::RejectedFallback` and boots via the normal cold startup path.
- **Unsupported resources & invocation bypasses.** Builder scripts cannot retain open host/guest file descriptors, sockets, libuv handles, timers, active `worker_threads`, or external native addon state (Node's snapshot serializer rejects them at preparation time). At restore time, WasmOS automatically bypasses snapshot injection (`RuntimeRestoreStatus::Bypassed`) when the resolved executable differs from `exe_path`, when the user already supplies `--snapshot-blob` / `--build-snapshot` / `--build-snapshot-config` in `argv` or `NODE_OPTIONS`, or when leading non-V8 flags (`-v`/`--version`, `-h`/`--help`, `--v8-options`, `--completion-bash`) appear before any positional script/`-e`/`-p`/`--`. Otherwise WasmOS seeds the immutable `Arc<[u8]>` blob at read-only `/.wasmos/runtime-snapshot.blob` (`0444`, uncharged `Made::Seeded`, private CoW per OS) and prepends `--snapshot-blob=/.wasmos/runtime-snapshot.blob` after `argv[0]`.
- **Trust.** Templates follow the one-trust-domain-per-host model ([13.2](#132-isolation-and-trust)). Prepared templates are treated as untrusted bytes on load (envelope SHA-256 + Node header checks + compatibility keys), and should only be shared across OSes within the same trust domain because a custom builder script runs code whose pure JS heap state is embedded in the blob.

**Measured results (`crates/ffi/examples/node_restore_bench.rs`, M4 Pro release, 20 iters after 3 warmups):**

| Command | Cold p50 / p95 | Restored p50 / p95 | Speedup (p50) | Peak Mem (cold → restored) |
|---|---:|---:|---:|---:|
| `node --version` | 34.46 ms / 34.95 ms | 34.53 ms / 36.18 ms | 1.00× (bypassed) | 62.32 → 62.32 MiB (+0.00 MiB) |
| `node -e ''` | 248.05 ms / 269.19 ms | 71.26 ms / 71.99 ms | **3.48×** (5.76× JS init) | 145.04 → 150.79 MiB (+5.75 MiB) |
| `node -e 'console.log(42)'` | 272.19 ms / 276.74 ms | 82.72 ms / 84.90 ms | **3.29×** (3.26× p95) | 145.98 → 151.41 MiB (+5.43 MiB) |

**Reusability for Python.** On the same machine, `ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13` (1,964 entries) takes 5.69 ms p50 for `python3 --version` (1.10 ms `create_os` + 4.67 ms `Os::inspect`, 14.54 MiB peak) and 43.64 ms p50 / 47.28 ms p95 for `python3 -c 'print(42)'` (19.48 MiB peak), so ~38 ms is CPython `Py_Initialize` + `site` + stdlib import. The entire WasmOS template infrastructure — `RuntimeSnapshot` envelope codec, SHA-256 integrity & safe file persistence, `RuntimeCompatKey` (`exe_sha256` + `dso_hashes` + `ArcSha256Cache`), clean `MemHostFs` preparation harness, `Vfs::seed_readonly_file`, `OsConfig::runtime_snapshot`, `RuntimeRestoreMode`, and `RuntimeRestoreStatus` — is runtime-agnostic and directly reusable. Only the payload format and injection hook are runtime-specific: because CPython lacks a built-in `--snapshot-blob` equivalent to V8's heap serializer, a future `RuntimeKind` for Python can plug into the same envelope either via pre-compiled/frozen stdlib bytecode bundles or via a post-`Py_Initialize` process-memory template once CoW memory cloning lands alongside `SUB-2758`.

### 13.9 Module symbols

The engine says of a frame which module it is in, which function, and the source location the body recorded for the instruction (`Frame`; [`wasm-engine.md`](wasm-engine.md) §7.4). It keeps no names and reads no debugging information: those are the embedder's. What the VM knows of a compiled module beyond that is a `ModuleSymbols` (`crates/vm/src/symbols.rs`):

| Module | Names | A source location is | Also |
|---|---|---|---|
| WebAssembly | the `name` section, read when a name is first asked for | the instruction's offset in the binary | where each function's body starts; the `.debug_*` sections |
| A translated ELF file ([8.15](#815-aarch64-executables)) | the translator's (`Translation::names`) | the address the instruction was linked at | the address each function starts at; whether the module has own code and that code's register map ([8.17](#817-aarch64-code-reused-on-arm64-hosts)); the file's `.debug_*` sections |

- **It is kept with the module** (`ModuleSymbols::attach`, the engine's `Module::attach`), so whoever has a module has its symbols: every process that runs it, the in-memory cache, and a frame of a trap, which names its module by id. Nothing is looked up in a table of the VM's.
- **A name, an offset and lines.** `func_name` and `func_offset` give a frame its function and how far into it the instruction is; `lines` reads the source file, line and column from the debugging information, with one entry for each function inlined there (`addr2line`). The reader is made for a backtrace and not kept. `crates/vm/src/backtrace.rs` makes crash reports and `SYS_backtrace` of them ([`abi.md`](abi.md) §15), and `native_frames.rs` the frames of own code, which is one function to the engine.
- **On disk, beside the artifact.** A WebAssembly module's symbols are read from the binary again when it is loaded from the cache. A translated file's cannot be had without translating it again, so they are stored in a file next to the artifact (`<sha256>.sym`, `ModuleSymbols::encode`) and a cached module is a hit only with them ([3.4](#34-instantiation)).
- **The file is untrusted.** Everything read from it is bounded by its length, and a part that cannot be read is a part that is missing: a frame then has no name or no line, and nothing fails.

## 14. ABI v2

The ABI changes are made first, so that the build pipeline is rebuilt once ([`arch-plan.md`](arch-plan.md), milestone M0). The target header's major version becomes 2 and the kernel rejects version 1.

**[`abi.md`](abi.md) is the specification.** This section only summarises what changes and why.

| Area | v1 as implemented | v2 |
|---|---|---|
| Syscall imports | module `wali` | module `linux`. The imports were never compatible with the WALI specification, and the name implied they were. |
| Atomics | stripped at compile time; libc compare-exchange is a plain load and store | real Wasm atomic instructions on the unshared memory; `wait`/`notify` not allowed |
| Default features | the patch enables its feature list only when no CPU is named, and the compiler driver always names one | atomics, bulk memory, tail calls, SIMD, extended constants and exceptions set explicitly for the target |
| Signals | the kernel calls the handler from host code with null `siginfo` | libc delivers inside Wasm: `signal_pending`, `SYS_sigdeliver`, a kernel-built frame, `rt_sigreturn`, engine-safepoint polls, restart code, real `sigaltstack`, a compact `ucontext` |
| Stack | leaf functions use a 128-byte red zone; the main stack sits after the data | no red zone; the main stack is first in the image, so an overflow faults on page 0 |
| Kernel block | a thread-local array in libc, found through an exported offset; a kernel global only in dynamic links | allocated by the kernel; its address is the imported global `submilli.__kernel_block` in every link mode; gains a handler-depth field |
| Indirect calls | plain `call_indirect` | gated; `submilli.dyncall_<sig>` imports; `DYN_BASE`; return sentinel |
| Dynamic code syscalls | none | `riscv_flush_icache` (259), `riscv_hwprobe` (258) |
| Process creation | everything is `fork` | `SYS_spawn` behind `posix_spawn`, `system`, `popen`; `vfork` defined as `fork`; raw `syscall(SYS_clone)` no longer reaches `fork` |
| Kernel reaching into the guest | the kernel indexes the function table | the kernel only calls named exports: `_start`, `__submilli_thread_start`, and `__submilli_signal_poll` on behalf of RV64 code. Everything else is libc's job. |
| Fork frame buffer | 512 KiB per thread at creation | allocated by the kernel at the first fork |
| Memory | guest `memory.grow` possible | not part of the ABI; always fails |
| Address space | 4 KiB alignment checks on a 64 KiB page size | 64 KiB pages throughout; null page unmapped; `PROT_EXEC` only at or above `DYN_BASE` |

Target header flags, a 32-bit field:

| Bit | Name | Set by |
|---|---|---|
| 0 | `FORK_INSTRUMENTED` | postlink, when any function was instrumented |
| 1 | *(reserved, zero)* | — (`SIGNAL_POLLS` removed in M0-20) |
| 2 | `DYNCALL_MAY_FORK` | `wasm-ld` / postlink, with `--dyncall-may-fork` |
| 3 | `FORK_FROM_TABLE` | postlink, when a function that can reach `fork` is in the module's function table |

There is no flag for gating. Every v2 module is gated, so a flag would carry no information.

Source of truth (I11):

- The `abi` crate in this repository owns the syscall table and its generator, the kernel-block layout, the header format and every shared constant.
- The musl header is generated from it. `postlink` depends on the crate by revision. No other copy exists.
- Packages, the package index and images carry the ABI major version, and are consumed by digest.

## 15. The engine

Everything a guest runs is compiled and run by our own engine: `wasmos-wasm-compile` (the module model, validation, translation to Cranelift IR, compilation, linking; no `unsafe`, and it never runs what it makes) and `wasmos-wasm-engine` (stores, threads on stacks of their own, the fault handler, the code cache). [`wasm-engine.md`](wasm-engine.md) is its design. It has the names of the WebAssembly specification and none of WasmOS's, depends on no other crate of the workspace and on no part of Wasmtime, and no dependency of the workspace is patched or vendored. Until SUB-2938 WasmOS ran on a fork of Wasmtime 49.0.6; every change that fork carried is, in the engine, something an embedder switches on or provides, and the tests that failed without a change of the fork now pass on the engine.

`wasmos-vm` is the engine's embedder and the only crate that runs code on it. `wasmos-hostmem` provides its memories, behind the feature `engine`. `wasmos-aarch64-aot` uses the compile half only: what it makes is a description of a module and a source of function bodies. The engine is made once per Host (`Config` in `crates/vm/src/host.rs`).

**How the model of this document maps onto the engine**

| Here | In the engine | Where |
|---|---|---|
| A process VM | a `Store` with the VM's data, a memory provider and a limiter (`StoreOptions`) | `proc_store.rs`, `state.rs` |
| A guest thread | a `Thread`: a stack of its own that suspends in a host function or yields at a safepoint and resumes on any host thread | `ChargedFiber` in `process_vm.rs`, `scheduler.rs` |
| A syscall | a host function, made once for the engine (`SharedFunc`, raw for the common case) and handed the thread that called it (`Caller`) | `linker.rs` |
| What is a thread's own | globals that have a value for each thread, which a switch neither saves nor restores ([9.2](#92-thread-context)) | `thread_ctx.rs`, `elf_link.rs`, `validate::module_options` |
| A time slice | a deadline on the thread (`Thread::yield_after`) against the engine's epoch, which the Host's ticker advances | `epoch.rs` |
| A signal that has to reach a compute loop | a poll asked of the thread (`ThreadHandle::request_poll`), which the next safepoint answers by calling the module's `__submilli_signal_poll` ([10.1](#101-delivery-runs-inside-wasm)) | `epoch.rs`, `validate.rs` |
| A guest fault | a `Trap` with its code, and as fields the fault's address, the registers and the frames; nothing is read out of the text of an error | `fault.rs` (`ExecError`, `HostTrap`), `crash.rs`, `a64_fault.rs`, `backtrace.rs`, `native_frames.rs` |
| A translated executable | a module made from a description and a source of bodies (`Module::from_desc`), as IR or as machine code | `aarch64.rs`, `crates/aarch64-aot` |
| The compilation caches | modules shared in memory, and the engine's artifacts on disk (`Module::save_to`, `Module::load`) | `module_cache.rs`, `disk_cache.rs`, `disk_store.rs` |

**What WasmOS asks of the engine, and the test that shows it.** Each row was a change to the Wasmtime fork, or a property of Wasmtime the design rested on. The engine's own tests are in `crates/wasm-engine/tests/`, the VM's in `crates/vm/tests/`.

| What is asked | How the engine gives it | Tests |
|---|---|---|
| Several threads in one Store, each suspended and resumed on any host thread, with its floating-point control words (`FPCR` on arm64, which own code runs with `DN` set, [8.17](#817-aarch64-code-reused-on-arm64-hosts)) going with its stack | `Thread`; the stack switch carries the control words ([`wasm-engine.md`](wasm-engine.md) §6) | `threads.rs`; `process_vms_sched_churn.rs`, `vcpu_parallel_lifecycle.rs` |
| Calling compiled code from a host function on a thread, under the one stack limit of that thread and a cap on the nesting ([3.6](#36-bounded-host-stack)) | `Caller::call`, `Config::host_stack`, `Config::entry_depth` (§6.2, §6.6) | `embedder.rs`; `fault_boundary_lifecycle.rs`, `engine_safepoint_c.rs` |
| A process memory that is a `hostmem` reservation in which the engine commits nothing ([6.2](#62-page-protection)) | `MemoryProvider` (§4.6); `HostMemoryProvider` in `crates/hostmem/src/provider.rs` | `embedder.rs`; `crates/hostmem/tests/engine_provider.rs`, `hostmem_address_space.rs` |
| `memory.copy`, `memory.fill`, `memory.init` and a data segment that trap on a protected page, and no access of the engine's own to a memory but through its provider | the bulk instructions and `Memory::read` and `write` go through `LinearMemory`, which answers from the permission table (§4.6) | `embedder.rs`; `protected_pages.rs`, `crates/hostmem/tests/shared_aliasing.rs`, `shared_aliasing_traps.rs`, `shared_aliasing_wasm.rs` |
| A fault in compiled code that is a trap on every host, `SIGBUS` as `SIGSEGV`: a guest that touches a page past the end of a mapped host file takes a signal, not the host process ([11.5](#115-files)) | the fault handler takes both signals on Linux and macOS (§7.2) | `traps.rs`; `shared_file_host.rs`, `protection_faults.rs` |
| A poll at a safepoint that costs nothing until one is asked for, and then calls the module's own function with no host frame under it ([10.1](#101-delivery-runs-inside-wasm)) | `Config::safepoints`; the `poll` and `unpolled` functions of a module (§3.7, §2.1) | `safepoints.rs`; `engine_safepoint_a.rs`, `engine_safepoint_b.rs`, `engine_safepoint_c.rs`, `signals_v2.rs` |
| A module whose function bodies the embedder supplies as Cranelift IR, which can take a poll itself at a block of its own: how a `linux/aarch64` executable is compiled ([8.15](#815-aarch64-executables)) | `Module::from_desc` with a `FunctionSource`; `BodyCx::loop_header_with_poll`, `entry_poll` (§5.5) | `custom_bodies.rs`, `safepoints.rs`; `aarch64_elf.rs`, `aarch64_differential.rs` |
| A function body that is finished machine code, with its trap sites, relocations and source locations: how a `linux/aarch64` executable's own code is reused on an arm64 host ([8.17](#817-aarch64-code-reused-on-arm64-hosts)). The engine checks nothing in it; `wasmos-aarch64-aot`'s verifier does | `FunctionSource::machine_code`, `MachineCode` (§5.5) | `custom_bodies.rs`; `aarch64_native.rs`, `aarch64_native_mem.rs`, `aarch64_native_sp.rs` |
| A fault at an instruction the code named that continues at a stub of the same function with nothing unwound: own code's safepoint is a read of a page | `MachineCode::redirects` (§7.5) | `faults.rs`; `aarch64_native_preempt.rs` |
| What a trap says of its fault: the address, every register, the frames with their words, and the words below the faulting frame's frame pointer. A crash report gets the program's frames from them, and a fault in own code its exact registers for a handler | `Config::capture`, `Config::locations`; `Trap::registers`, `frames`, `frame_top`; `Caller::frames` for a backtrace with no trap (§7.4) | `faults.rs`; `crash_backtraces.rs`, `sys_backtrace.rs`, `aarch64_native_mem.rs`, `a64_dyncall_faults.rs` |
| An access to a memory indexed by `i64` that needs no comparison with the memory's length for an offset within the guard: an index past the reservation is made the reservation's size, where the guard is | `FuncEnv::address` and `MemoryPlan` (§3.4), with the VM's guard of 32 MiB and a reservation of the task size | `bounds.rs`, `memory64.rs`; `memory64_guard_bounds.rs` |
| Globals that have a value for each thread, in a module that was not written for it | `ModuleOptions::thread_globals`, `thread_imports`, `thread_import_modules`; `Thread::global`, `copy_globals_from` (§3.8) | `thread_globals.rs`; `static_threads_churn.rs`, `thread_context_dylink.rs`, `fork_non_main_thread.rs` |
| Limits on what a Store may hold, asked before the engine allocates ([3.7](#37-per-store-limits)) | `Limiter` (§4.6) | `embedder.rs`; `store_limits_and_sync_limiter.rs`, `thread_limits.rs` |
| Compiled code kept on disk and loaded without compiling, never loaded by another build or under other settings ([3.4](#34-instantiation)) | `Module::save_to`, `Module::load`, `Engine::fingerprint` (§5.4) | `cache.rs`; `vm_dylink_cache.rs`, `vm_threads_dylink_cache.rs`, `shared_linker_host_cache.rs` |
| Names and lines for a frame without the engine knowing of either | `Module::attach` keeps the embedder's table with the module ([13.9](#139-module-symbols)) | `embedder.rs`; `crash_backtraces.rs` |

What the fork had that nothing asks for any more: resetting a memory for reuse and growing a memory or a table from a host function (a process memory dies with its Store and grows only through the kernel; what is used again is its reservation, which is `hostmem`'s to reset), the 32-bit memory Wasmtime's collector needed (the engine has no collector), the instance a static WebAssembly process made for each thread, and the envelope module a translated executable was wrapped in.

Rules:

- **The engine knows nothing of WasmOS.** What WasmOS needs is asked through the engine's API, and a mechanism is named for what it does. `crates/vm/tests/architecture_guards_engine.rs` checks the engine's dependencies and where its `unsafe` is, and `architecture_guards_deps.rs` that only `wasmos-vm`, `wasmos-hostmem` (behind its feature) and `wasmos-aarch64-aot` (the compile half) use it.
- **Nothing is patched.** A change of what compiled code does is a change to the engine's sources, which its fingerprint covers, so the on-disk cache never survives it ([`wasm-engine.md`](wasm-engine.md) §5.4). The VM's key adds the version of `wasmos` and of the ABI, the task size, the options it compiles every module with and, for a translated executable, the translator's fingerprint ([3.4](#34-instantiation)).
- **The engine's gate is the specification's test suite** and the comparison with upstream Wasmtime in `fuzz/src/wasm_diff/`, the one place upstream Wasmtime is still used.
- **Threads of a process run one at a time** ([9.1](#91-model)). The engine does not force that: two threads of a Store can run on two host threads. What WasmOS would need to use it is SUB-2939. Until then two things rest on it: the VM keeps the thread-scoped globals of a dynamically linked process equal across its threads by copying them, and own code's safepoint is a page of the process, not of the thread ([8.17](#817-aarch64-code-reused-on-arm64-hosts)).

## 16. Security model

**Trust boundaries**

| Boundary | Protected by |
|---|---|
| guest code ↔ host | the engine's sandbox: every address of guest memory in compiled code is made by one function of the compiler and is inside the memory's reservation or its guard ([`wasm-engine.md`](wasm-engine.md) §3.4); the software checks of the interpreter of generated code; for a translated executable, the same sandbox, given that the translator emits only checked memory accesses ([8.15](#815-aarch64-executables)); for a translated region of generated code, the same, given also that only the host calls a region and passes it the address of a hart ([8.16](#816-generated-aarch64-code)); for machine code the engine takes unchecked (own code and regions on an arm64 host), the verifier of `wasmos-aarch64-aot` ([8.17](#817-aarch64-code-reused-on-arm64-hosts)) |
| guest ↔ host resources (files, network, time, entropy) | capability traits; nothing ambient in the kernel |
| process ↔ process in one OS | separate Stores and memories; kernel checks |
| OS ↔ OS in one host process | separate kernel state, budgets and namespaces; the same sandbox |
| tenant ↔ tenant | a host process each |

**Trusted computing base:** the engine (`wasm-compile`, `wasm-engine`) with Cranelift under it, `hostmem`, `vm`, `kernel`, `aarch64`, `aarch64-aot`, and (when embedded via `libwasmos`) `ffi`. Of these only `hostmem`, the engine's `sys/`, `stack/` and `entry.rs`, and `ffi`'s foreign-ABI boundary (`c_api.rs`, `napi_api.rs`) contain `unsafe` (`crates/vm/tests/architecture_guards_hostmem.rs`, `architecture_guards_engine.rs`). The code `aarch64-aot` generates for a region is the one other place that touches host memory by address: the registers of the hart it is called with. The on-disk compilation cache is part of it too: whoever can write that directory can run native code in the host process.

**What the kernel being host-side means.** A logic error in the kernel cannot corrupt host memory, but it can misuse whatever host authority the kernel holds. The design therefore keeps that authority narrow: the kernel crate holds none, which its lint enforces ([5.1](#51-crates)), and the host's side of its capabilities in `vm` (`host_fs/`, `host_net/`, `host_caps.rs`) is the only code that opens host files or sockets.

---

## Appendix A: Evidence

Experiments E1–E9 were run on macOS arm64 (16 KiB host pages) against the patched Wasmtime 49.0.6 that WasmOS ran on then, with the kernel's engine configuration. They say what Wasmtime did, in the past tense of that engine; what our engine does in each case is in [section 15](#15-the-engine) with the test that shows it. The programs were in `spikes/arch-exp`, which now holds only its README: it says how they were run and which commit last had them and the patches (`spikes/arch-exp/README.md`). Guest-level results used the release CLI built at commit `f9167e8` and the cached `wasmos-base` image.

| Id | Question | Result |
|---|---|---|
| G1 | How long can one OS run commands today? | `/bin/true` in a loop: "instance count too high at 10001" between 3,000 and 3,500 iterations; the OS dies. |
| G2 | Does host memory grow per command today? | RSS 222 MiB after 200 commands, 523 MiB after 3,000, with a 512 MiB budget. |
| E1 | Do atomics work on an unshared memory64? | Compare-exchange and add work. A misaligned access traps. `notify` returns 0, `wait32` traps. Requires only the `threads` cargo feature. |
| E2 | What happens on a host-protected page inside a linear memory? | Load and store: clean `MemoryOutOfBounds` trap; the Store stays usable. `memory.fill`, `memory.copy`, `memory.init`: the host process is killed by a signal. Host-side `Memory::read`: the host process is killed. (On our engine the three bulk instructions trap as well, and its own `Memory::read` is refused instead: [section 15](#15-the-engine); `crates/vm/tests/protected_pages.rs` runs every instruction class.) |
| E5 | Can a Store with suspended fibers move between host threads? | A fiber suspended in a host import resumed on other threads. A compute loop preempted by epochs ran as 435 slices on 435 different threads and finished correctly. |
| E6 | What does a Store per process cost, and is it reclaimed? | 39–47 µs to create a Store and memory, instantiate static busybox with 89 imports from a shared Linker, and drop. RSS flat over 20,000 iterations. In one Store: 11–18 KiB retained per instance. |
| E7 | What is `Send`/`Sync`? | `Store<T: Send>` is `Send`; `Engine`, `Module` and `Linker<T>` are `Send + Sync`. |
| E9 | Can Wasm → host → Wasm recursion overflow the host stack? | Yes. Wasmtime aborts the process: "execution on async fiber has overflowed its stack". Shown at the API level, and in M8-03 from a guest binary: a dynamically linked executable that recurses 200,000 frames between calls across libraries. Closed first by a stack limit the fork made nested entries inherit, and now by the engine's one limit per thread ([3.6](#36-bounded-host-stack)). |
| P1 | What do the v2 loop poll and the indirect-call gate cost? | `spikes/poll-gate-cost`, on existing binaries rewritten to add them; extra instructions executed. Poll with the flag in memory: busybox +15.1% (worst +24.7%), Python +1.5%. Flag at a fixed address: +6.6% (worst +12.2%). Flag in an imported Wasm global: +6.0% and +0.6%. Flag in a global the module defines: +3.8% and +0.7%. Engine safepoint (chosen in M0-20): busybox −4.5% (worst +0.4%), Python +0.6%; re-measured on v2 packages in M5-09 (`tests/bench/signal_poll.py`): instructions +1.8% and +0.7% on arm64, CPU time +3.5% (worst +18.4%) and +7.9% on Linux x86-64. Gate: +1.2% (worst +9.4%) and +2.2%. Time overhead was about two thirds of these, measured under load. |
| P2 | What does a gate cost on one indirect call? | `postlink/0.1.0/tests/gate-cost.sh` in the toolchain repository: a loop of calls through a pointer to a function that adds one, under Wasmtime 49 on Apple silicon, counted per iteration. Without the gate 27.9 instructions and 4.3 cycles; with it 53.0 and 7.4. A gate whose table branch is a plain call and not a tail call costs the same: 54.0 and 7.0. |
| P3 | What would `--dyncall-may-fork` cost real programs? | `postlink --dyncall-report` on BusyBox 1.37 (static), bash 5.3 and CPython 3.13, built from the packages recipes with the 0.1 compiler, the v2 libc and the M0-12 `postlink`. Instrumented functions without and with the flag: 335 and 1,075 of 1,867; 1,816 and 1,816 of 2,349; 5,615 and 5,618 of 6,431. Code section from the linker, without the flag, with it: 0.64, 0.70, 1.13 MB; 1.19, 2.15, 2.15 MB; 3.27, 6.79, 6.79 MB. |
| F1 | Can host code survive a touch past the end of a mapped file? | macOS arm64: a `SIGBUS` handler that maps an anonymous page over the faulting page and returns lets the access go on; pages it did not touch follow the file when it grows again. `si_code` is not reliable there. `crates/hostmem/src/host_file_tests.rs` is the same in the product. |
| F2 | Is a file that shrinks under a mapping safe on macOS? | No. Three threads, one cutting and regrowing the file with `ftruncate`, one storing to the mapping, one reading the part cut off (recovering from `SIGBUS` with `siglongjmp`): the process stops in the kernel within seconds and cannot be killed. Without stores, or with stores only to a part that is never cut and no reads of the part that is, it runs to the end; so does a file that only grows. macOS 26.4, APFS. |
| S1 | Does host page aliasing work across Stores? | `spikes/shm-alias`, test T1: two Stores with private memories and one aliased object; atomic increments from two host threads lose no updates. |

Not yet verified on Linux: E2, E9, F1 and F2 were run on macOS only. Wasmtime's source showed the same trap path for `SIGSEGV` on Linux, and that upstream on Linux had no handler for `SIGBUS` at all, which is why the fork added one and why the engine's handler takes both ([section 15](#15-the-engine)).

## Appendix B: Parallel threads are not part of this architecture

When this was written, on Wasmtime, running the threads of one process in parallel had exactly one implementation: a Store per thread, all importing one Wasm `shared` memory. It was deliberately excluded. Our engine can run two threads of one Store on two host threads ([`wasm-engine.md`](wasm-engine.md) §6.5), which is a different way there and the subject of SUB-2939; what follows is the reasoning of the time, and this architecture still runs the threads of a process one at a time.

| Cost | Detail |
|---|---|
| Every process memory becomes `shared` | Resource limiters do not see shared-memory growth; safe accessors are unavailable; shared memories are a second-tier feature upstream. |
| Dynamic linking | Tables and globals are per Store, so every `dlopen` must be replayed into every thread's Store before any thread can call into the new library. |
| Fork | Needs every sibling thread stopped at a safe point to get a consistent snapshot. |
| Kernel | Guest memory changes under every syscall, not only in shared mappings. |

What is kept open:

- ABI v2 binaries use real atomics and thread-safe initialisation, so the toolchain change needed later is small.
- Kernel code never relies on "no other thread of this process is running". Only the VM layer does.

## Appendix C: Prior art

| System | Relevant choice | Source |
|---|---|---|
| lind-wasm | A Store per process on one Engine; `fork` by Asyncify unwind, copy and rewind; signals by checks inserted into the Wasm binary because engine epochs did not fit | [multi-process](https://lind-project.github.io/lind-wasm/internal/multiprocess-support/), [signals](https://lind-project.github.io/lind-wasm/internal/signals/) |
| WALI | Signal safepoints at loop headers cost 0.5–11.3%; one native process per Wasm process | [paper](https://arxiv.org/html/2312.03858v4) |
| WASIX | `fork` by Asyncify and store snapshot, not supported for dynamically linked modules; signals only at syscalls | [proc_fork](https://github.com/wasmerio/wasmer/blob/main/lib/wasix/src/syscalls/wasix/proc_fork.rs) |
| Wasmtime | `wasi-threads` removed in 47; shared-memory creation off by default since 40; limiters not consulted for shared memories; epoch callbacks lose store access in 50 | [release notes](https://github.com/bytecodealliance/wasmtime/blob/main/RELEASES.md), [proposal tiers](https://github.com/bytecodealliance/wasmtime/blob/main/docs/stability-wasm-proposals.md) |
| Emscripten | `dlopen` with threads must be mirrored on every thread before returning; still experimental | [dynamic linking](https://emscripten.org/docs/compiling/Dynamic-Linking.html) |
| gVisor | Memory limit enforced only by the host cgroup around the sandbox; reports the limit as total memory; virtual CPU count derived from the quota | [resource model](https://gvisor.dev/docs/architecture_guide/resources/) |
| Linux cgroup v2 | Charge at fault; OOM-kill inside the cgroup; `memory.oom.group`; `memory.events` | [cgroup-v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) |
| libriscv | A user-mode RISC-V sandbox that runs JIT-based runtimes; decode cache and block techniques | [repository](https://github.com/libriscv/libriscv) |
| rv32emu | RISC-V blocks translated to Wasm modules installed in the function table | [design](https://github.com/sysprog21/rv32emu/blob/HEAD/docs/wasm.md) |

## Appendix D: Open questions

| # | Question | Decided by |
|---|---|---|
| 1 | Closed on 2026-12-02: no software floating point. RISC-V code has WebAssembly's model with canonical NaNs ([8.4](#84-the-interpreter)), so there is no SoftFloat port to audit. Revisited in Linear SUB-2594 | decided |
| 2 | Is an overcommit valve (`commit_ratio`) needed in practice? | experience after M3 |
| 3 | Is a borrowed-address-space `vfork` worth adding for programs that call `fork` then `exec` directly? | measurement after M3 |
| 4 | Closed on 2026-12-14: our own protocol over a Unix domain socket (`crates/daemon`, [13.5](#135-the-daemon), `arch-plan.md` M8-06): length-prefixed JSON control frames and binary-framed `attach` streams, carrying WasmOS outcomes, admission errors, network policies and virtual networks directly with no HTTP/gRPC runtime | decided |
| 5 | Closed on 2026-12-14: one daemon-owned cache directory verified at start-up (non-symlink, daemon eUID, no group/world write bits, tightened to `0700`/`0600`), shared by all OSes on the Host, unreachable from guest bind mounts, and bounded by a configurable soft limit (`--cache-max-bytes`, default 2 GiB) with mtime-LRU eviction at start-up and on write ([13.5](#135-the-daemon), `arch-plan.md` M8-11) | decided |
| 6 | Enforced protection and stack-overflow behaviour on Linux (x86-64 and arm64): the tests of M3-03 and M3-04 run on both in CI | M3 |
| 7 | Whether to advertise optional RISC-V extensions (Zba, Zbb) once a consumer benefits | M4 |
| 8 | How many host mappings a large OS creates, against `vm.max_map_count`. At most one per 64 KiB of its memory limit while accounting is by extent ([6.2](#62-page-protection)); a limit of its own is needed once `PROT_NONE` mappings are free | M3-05 |
| 9 | Real demand for parallel threads within a process | product |
| 10 | Closed on 2026-12-07: JavaScript is Node.js on V8, built for wasm64 with RV64 generated code on the kernel's interpreter (decided 2026-12-03), and `node` runs with the JIT by default, which is 2 to 23 times faster than `--jitless` ([8.11](#811-runtimes-whose-interpreter-is-generated-code-v8), arch-plan M4-17). The package's libuv spawns with `posix_spawn` | decided |
| 11 | Closed on 2026-12-09: dynamically linked `linux/riscv64` executables run, and the program's own dynamic linker does the linking, over one address space of code translated a file at a time ([8.14](#814-dynamically-linked-risc-v-executables), arch-plan M4-23). Not the dynamic-link runtime: a libc and its linker are one thing, and what the linker does is ordinary memory and system calls | decided |
| 12 | `vfork`-style `clone` in a RISC-V executable is a `fork` whose child starts on the given stack ([8.12](#812-whole-risc-v-executables-translated-ahead-of-time), `abi.md` 16.3). Enough for musl's `posix_spawn`; whether anything depends on the child sharing memory with the parent is the same question as 3 | experience with real programs |

Settled: loop-header signal polls use the engine's safepoints, on the cold slow path of its epoch check (`arch-plan.md` issue M0-20; see [10.1](#101-delivery-runs-inside-wasm) and **[P1]**).
