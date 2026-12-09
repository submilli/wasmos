# WasmOS architecture plan

This is the work that takes the code from its current state to [`arch.md`](arch.md). Section references such as "arch §6.2" point there.

## How to read this

- **Milestones** follow the agreed priority: ABI first, then one Store per process, vCPUs, fork, dynamic code, threads, shared memory, the OS, the daemon.
- **Issues** have stable ids (`M3-04`). Each lists the repository, a size, what it depends on, what to do, and how to tell it is done.
- **Repositories:** `K` is this repository (kernel), `T` is `wasmos-pkgs/toolchain`, `P` is `wasmos-pkgs/packages`.
- **Sizes** are relative: `XS` a trivial change; `S` one pull request; `M` a few pull requests; `L` a subsystem; `XL` must be split into the listed parts before starting.
- **Status** of every issue is in the [status board](#status-board), and nowhere else. To pick the next task, take the first `ready` row there.
- **Model** is the model recommended for the agent that does the issue, shown on the board and on each issue. Claude Fable 5.2 costs twice what Claude Opus 5.5 does per token (as of November 2026), so it is recommended only where the extra capability pays for itself:
  - the issue still contains a design decision;
  - a plausible but wrong implementation would pass the tests: concurrency, `unsafe` code, the sandbox boundary, rewriting binaries, changes inside Wasmtime;
  - one change has to stay consistent across a large part of the kernel.

  Everything else, where the issue is specified and tests decide whether it is right, is recommended for Opus 5.5. The recommendation is a default, not a rule: move an issue up when it turns out harder than it looked.

## Order of work

| Milestone | Outcome | Depends on |
|---|---|---|
| **X** Fix now | Confirmed defects closed, each with a regression test | nothing |
| **M0** ABI v2 and the pipeline | Every published binary is ABI v2, built by one pipeline that also runs guest tests under the kernel. The current kernel supports v2 minimally. | nothing |
| **M1** One Store per process | Process exit and exec return all host memory. A process fault no longer ends the OS. | M0-16, M0-18 |
| **M2** vCPUs | An OS runs N processes in parallel under one kernel lock. | M1 |
| **M3** Memory model and fork | Kernel-owned, page-protected address spaces; exact memory accounting and limit policy; fork hardened. | M1 |
| **M4** Dynamic code | RV64GC code in `PROT_EXEC` memory runs, including under fork. Statically linked `linux/riscv64` executables run, translated ahead of time (M4-18 on; these depend on M3-04 only). | M3, M0-12 |
| **M5** Threads and signals | Complete, conformance-tested pthreads, futex, timers and signals. | M2, M0-11 |
| **M6** Shared memory | `MAP_SHARED`, POSIX shm and process-shared primitives across vCPUs. | M3, M2 |
| **M7** The OS | A public OS object with capabilities, limits and outcomes. | M2 |
| **M8** Daemon and multi-OS | Many OSes in one daemon with a control API. | M7 |

M0 is mostly toolchain and pipeline work in `T` and `P`. It can run in parallel with M1, which is kernel refactoring in `K`. M3 and M2 are independent of each other after M1. M4 and M6 both build on M3.

## Status board

Last updated: 2026-12-08. This is the only place status is recorded.

| Status | Meaning |
|---|---|
| `ready` | every dependency is done; it can be started |
| `waiting` | a dependency is not done |
| `doing` | in progress; add who or which branch |
| `done` | its "done when" holds in CI |
| `dropped` | no longer planned; the issue says why |

- **Pick the next task:** take the first `ready` row from the top. The board is in priority order.
- **When an issue is finished:** set it to `done`, then set to `ready` every `waiting` issue whose dependencies are now all `done`.

**X — Fix now**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| X-01 | Real entropy | S | — | none | `done` |
| X-02 | Contain host mounts | M | — | none | `done` |
| X-03 | No allocation before the budget check | S | — | none | `done` |
| X-04 | Scope registry credentials | S | — | none | `done` |
| X-05 | Pipes release what is read | S | — | none | `done` |
| X-06 | Bind-mount reads by offset | S | — | none | `done` |

**M0 — ABI v2 and the rebuild pipeline**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M0-01 | ABI v2 specification | M | — | none | `done` |
| M0-02 | The `abi` crate is the source of truth | M | — | M0-01 | `done` |
| M0-03 | Toolchain consumes the ABI from this repository | M | — | M0-02 | `done` |
| M0-04 | One toolchain | M | — | none | `done` |
| M0-05 | Compiler features and link checks | S | — | none | `done` |
| M0-06 | Real atomics in libc | S | — | M0-05, M0-07, M0-13 | `done` |
| M0-07 | postlink foundations | M | — | M0-03 | `done` |
| M0-08 | Rust target | S | — | M0-05 | `done` |
| M0-09 | Signals v2 in libc | M | — | M0-02 | `done` |
| M0-10 | Signal polls in postlink | M | — | M0-07, M0-09, M0-20 | `dropped` |
| M0-11 | Signals v2 in the kernel | M | — | M0-02 | `done` |
| M0-12 | Dynamic-call gate in postlink | M | — | M0-07 | `done` |
| M0-13 | Minimal v2 support in the current kernel | S | — | M0-02 | `done` |
| M0-14 | `SYS_spawn` | M | — | M0-02 | `done` |
| M0-15 | Versioned, reproducible package pipeline | M | — | M0-04 | `done` |
| M0-16 | Kernel CI and the conformance runner | M | — | none | `done` |
| M0-17 | Conformance content, first set | L | — | M0-16 | `done` |
| M0-18 | Wasmtime as a fork, and the bounded host stack | M | Fable 5.2 | none | `ready` |
| M0-19 | Switch to v2 | S | — | M0-03 to M0-09, M0-11 to M0-15, M0-22 | `done` |
| M0-20 | Loop polls: engine safepoint spike and decision | M | — | M0-18 | `done` |
| M0-21 | DWARF after rewriting | M | — | none | `done` |
| M0-22 | Engine-safepoint import in PIC modules | XS | — | M0-07, M0-20 | `done` |

**M1 — One Store per process**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M1-01 | Separate kernel state from engine handles | L | — | M0-16 | `done` |
| M1-02 | The syscall seam | M | — | M1-01 | `done` |
| M1-03 | Move every handler behind the seam | XL | — | M1-02 | `done` |
| M1-04 | Split the crates | M | — | M1-03 | `done` |
| M1-05 | The fault boundary | M | — | M1-01 | `done` |
| M1-06 | The OS object holds the kernel | M | — | M1-04 | `done` |
| M1-07 | Shared Linker and explicit imports | S | — | M1-04 | `done` |
| M1-08 | Process VMs | L | — | M1-06, M1-07 | `done` |
| M1-09 | Fork into a new Store | M | — | M1-08 | `done` |
| M1-10 | Exec builds before it destroys | M | — | M1-08 | `done` |
| M1-11 | Remove what one Store needed | S | — | M1-08 | `done` |
| M1-12 | Leak gate | S | Opus 5.5 | M1-09, M1-10 | `done` |

**M2 — vCPUs**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M2-01 | Thread states and wait queues | L | Fable 5.2 | M1-06 | `done` |
| M2-02 | Run queue and VM hand-off | M | Fable 5.2 | M1-08, M2-01 | `done` |
| M2-03 | N vCPU loops | M | Fable 5.2 | M2-02 | `done` |
| M2-04 | Timers and host events | M | Opus 5.5 | M2-01 | `done` |
| M2-05 | Per-socket wakeups | M | Opus 5.5 | M2-01 | `done` |
| M2-06 | Host epoch ticker and slices | S | Opus 5.5 | M2-03 | `done` |
| M2-07 | Blocking host operations off the lock | M | Fable 5.2 | M2-03 | `done` |
| M2-08 | CPU count the guest sees | S | Opus 5.5 | M2-03 | `done` |
| M2-09 | Idle and deadlock | S | Opus 5.5 | M2-04 | `done` |
| M2-10 | Concurrency tests | L | Fable 5.2 | M2-03 | `done` |
| M2-11 | Scheduler metrics | S | Opus 5.5 | M2-03 | `done` |

**M3 — Memory model and fork**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M3-01 | Address spaces as VMAs | L | Opus 5.5 | M1-03 | `done` |
| M3-02 | `hostmem`: kernel-owned address spaces | L | Fable 5.2 | M1-08 | `done` |
| M3-03 | Fault-safe bulk memory operations | M | Fable 5.2 | M3-02 | `done` |
| M3-04 | Enforced protection | M | Fable 5.2 | M3-01, M3-03 | `done` |
| M3-05 | Commit accounting and the limit policy | M | Opus 5.5 | M3-04 | `done` |
| M3-06 | Fork by VMA | M | Opus 5.5 | M3-01, M1-09 | `done` |
| M3-07 | Lazy fork frame buffer | S | Opus 5.5 | M3-01 | `done` |
| M3-08 | Fork refusal rules | S | Opus 5.5 | M3-06, M0-12 | `done` |
| M3-09 | Fork and exec conformance | M | Opus 5.5 | M3-06 | `done` |
| M3-10 | No loads from the null page | S | Opus 5.5 | M3-04 | `done` |

**M4 — Dynamic code (RV64)**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M4-01 | `rv64`: base interpreter | L | Fable 5.2 | none | `done` |
| M4-02 | Atomics extension | S | Opus 5.5 | M4-01 | `done` |
| M4-03 | Floating point | M | Opus 5.5 | M4-01 | `done` |
| M4-04 | Compressed instructions | M | Opus 5.5 | M4-01 | `done` |
| M4-05 | Conformance harness | M | Opus 5.5 | M4-01 | `done` |
| M4-06 | Executable mappings and identification | S | Opus 5.5 | M3-04 | `done` |
| M4-07 | Dynamic-call binding | M | Fable 5.2 | M4-01, M4-06, M0-12 | `done` |
| M4-08 | Calls out and `ecall` | M | Fable 5.2 | M4-07 | `done` |
| M4-09 | Preemption and signals in the interpreter | S | Opus 5.5 | M4-08, M0-11 | `done` |
| M4-10 | Fork under interpreter frames | M | Fable 5.2 | M4-08, M3-06 | `done` |
| M4-11 | Exceptions across interpreter frames | S | Fable 5.2 | M4-08 | `done` |
| M4-12 | Decode cache | M | Opus 5.5 | M4-07 | `done` |
| M4-13 | Differential testing and fuzzing | M | Opus 5.5 | M4-05 | `done` |
| M4-14 | First consumer: libffi | L | Fable 5.2 | M4-10 | `done` |
| M4-15 | Second consumer and benchmarks | M | Opus 5.5 | M4-14 | `done` |
| M4-16 | Translating tier for generated code | L | Fable 5.2 | M4-15 | `done` |
| M4-17 | Node.js on V8, as a package | XL | Fable 5.2 | M4-10 | `done` |
| M4-18 | RISC-V executables, translated ahead of time | L | Fable 5.2 | M3-04 | `done` |
| M4-19 | Signal handlers in RISC-V executables | M | Fable 5.2 | M4-18 | `done` |
| M4-20 | Threads in RISC-V executables | M | Fable 5.2 | M4-18 | `done` |
| M4-21 | RISC-V executables: benchmark | S | Opus 5.5 | M4-18 | `done` |
| M4-22 | RISC-V executables with 32 MiB of code or more | M | Fable 5.2 | M4-18 | `done` |
| M4-23 | Dynamically linked RISC-V executables | L | Fable 5.2 | M4-18 | `done` |
| M4-24 | RISC-V extensions beyond RV64GC | M | Opus 5.5 | M4-18 | `waiting` |
| M4-25 | The Go toolchain as the first RISC-V package | M | Opus 5.5 | M4-19, M4-20 | `done` |
| M4-26 | The vector extension (V) | L | Opus 5.5 | M4-10, M4-18 | `done` |

**M5 — Threads and signals**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M5-01 | Thread context in the VM | M | Fable 5.2 | M1-08 | `done` |
| M5-02 | Futex table | M | Fable 5.2 | M2-01 | `done` |
| M5-03 | Signals, complete | L | Fable 5.2 | M0-11, M2-01 | `done` |
| M5-04 | Timers | M | Opus 5.5 | M2-04 | `done` |
| M5-05 | Thread exit paths | S | Opus 5.5 | M2-03 | `done` |
| M5-06 | CPU time | S | Opus 5.5 | M2-11 | `done` |
| M5-07 | Thread limits | S | Opus 5.5 | M3-05 | `done` |
| M5-08 | Thread conformance | M | Opus 5.5 | M5-02, M5-03 | `done` |
| M5-09 | Poll overhead | S | Opus 5.5 | M0-20 | `ready` |

**M6 — Shared memory**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M6-01 | `hostmem`: shared objects and aliasing | M | Fable 5.2 | M3-02 | `done` |
| M6-02 | Race-tolerant guest memory access | M | Fable 5.2 | M3-02 | `done` |
| M6-03 | Shared anonymous mappings | M | Opus 5.5 | M6-01, M3-06 | `done` |
| M6-04 | Inodes in the VFS | XL | Fable 5.2 | M1-03 | `done` |
| M6-05 | Mappable file content | M | Opus 5.5 | M6-04, M6-01 | `done` |
| M6-06 | POSIX shm and memfd | M | Opus 5.5 | M6-05 | `done` |
| M6-07 | Shared futex keys | S | Opus 5.5 | M6-03, M5-02 | `done` |
| M6-08 | Shared-memory conformance | M | Opus 5.5 | M6-06, M6-07 | `ready` |
| M6-09 | Shared mappings of host files | M | Fable 5.2 | M6-05, M7-04 | `waiting` |
| M6-10 | System V shared memory | M | Opus 5.5 | M6-03 | `ready` |

**M7 — The OS**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M7-01 | OS API | M | Fable 5.2 | M2-03 | `ready` |
| M7-02 | Outcomes | S | Opus 5.5 | M7-01 | `waiting` |
| M7-03 | Clock and entropy providers | S | Opus 5.5 | M7-01 | `waiting` |
| M7-04 | `HostFs` on capability handles | L | Fable 5.2 | M6-04 | `ready` |
| M7-05 | `HostNet` and policy | L | Fable 5.2 | M2-05 | `ready` |
| M7-06 | Console | M | Opus 5.5 | M7-01 | `waiting` |
| M7-07 | Limits and budget audit | L | Fable 5.2 | M3-05 | `ready` |
| M7-08 | Init and shutdown | S | Opus 5.5 | M7-01 | `waiting` |
| M7-09 | System information | S | Opus 5.5 | M3-05, M2-08 | `ready` |
| M7-10 | Authority lint | S | Opus 5.5 | M7-04, M7-05 | `waiting` |

**M8 — Daemon and multi-OS**

| Id | Issue | Size | Model | Depends on | Status |
|---|---|---|---|---|---|
| M8-01 | The Host object | M | Opus 5.5 | M7-01 | `waiting` |
| M8-02 | Multi-OS tests | M | Opus 5.5 | M8-01 | `waiting` |
| M8-03 | Failure containment | M | Fable 5.2 | M8-01 | `waiting` |
| M8-04 | Admission and host limits | M | Opus 5.5 | M8-01 | `waiting` |
| M8-05 | The `oci` crate | L | Opus 5.5 | M1-04 | `ready` |
| M8-06 | `wasmosd` | L | Fable 5.2 | M8-01 | `waiting` |
| M8-07 | CLI as a client | M | Opus 5.5 | M8-06 | `waiting` |
| M8-08 | Observability | S | Opus 5.5 | M8-06 | `waiting` |
| M8-09 | Daemon shutdown | S | Opus 5.5 | M8-06 | `waiting` |
| M8-10 | Security document | S | Fable 5.2 | M8-03 | `waiting` |
| M8-11 | Compilation cache in the daemon | S | Opus 5.5 | M8-01 | `waiting` |

## Rules for every change

1. A defect gets a failing test before its fix.
2. Moving code and changing behaviour never share a pull request.
3. The conformance suite is green on every merge once M0-16 exists.
4. A change is checked against the invariants in arch §2. A change that weakens one updates `arch.md` in the same pull request.
5. An issue is done when its "done when" holds in CI, not on a developer machine.
6. `abi.md` is not a gate. Work starts from it as written, and a change that finds it wrong or incomplete corrects it in the same pull request, together with the `abi` crate.

---

## X — Fix now

Confirmed defects that do not depend on the architecture. Do them first.

### X-01 · Real entropy `S`
Repo: K
- **Do:** Replace the fixed-seed xorshift behind `getrandom`, `/dev/urandom`, `/dev/random` and `AT_RANDOM` with the host CSPRNG, behind a small provider type so tests can inject a deterministic source.
- **Done when:** two boots return different bytes; a test pins the deterministic provider.

### X-02 · Contain host mounts `M`
Repo: K
- **Do:** Resolve every path under a bind mount without following host symlinks out of the mount root. Refuse removing the mount root. This is the interim fix; M7-04 replaces the mechanism.
- **Done when:** a host symlink inside a mount that points outside it cannot be read or written from the guest; test included.

### X-03 · No allocation before the budget check `S`
Repo: K
- **Do:** In tmpfs `truncate`, sparse `write`/`pwrite` and the bind-mount write path, reserve budget before allocating, and reject sizes above the limit outright.
- **Done when:** `truncate -s 3G` in a 256 MiB OS fails with flat host memory; test included.

### X-04 · Scope registry credentials `S`
Repo: K
- **Do:** Send stored credentials only to the registry they are stored for. Require HTTPS for token realms. Fix the `127.0.0.1` prefix match.
- **Done when:** a test registry on another host that answers with a Basic challenge receives no credentials.

### X-05 · Pipes release what is read `S`
Repo: K
- **Do:** Replace the append-only pipe buffer with a bounded ring buffer (64 KiB default). Writers block when it is full. Remove pipes when both ends are closed.
- **Done when:** 300 MB through one pipe in a 128 MiB OS completes; budget use stays bounded.

### X-06 · Bind-mount reads by offset `S`
Repo: K · Model: Opus 5.5
- **Do:** Make `read()` on a bind-mounted file read only the requested range, with a positioned read on the host file. Today `Vfs::read_at` loads the whole host file on every call and returns a slice of it, so reading a file in chunks copies the file once per chunk, and each call allocates a file-sized host buffer with no budget check. Check the budget before `read_all` loads a whole host file for `execve`.
- **Done when:** `sha256sum` of a 92 MB bind-mounted file takes seconds (it takes about 20 minutes today); reading a bind-mounted file larger than the OS memory limit leaves host memory flat; test included.
- Found on 2026-11-28 while measuring poll and gate costs.

---

## M0 — ABI v2 and the rebuild pipeline

Goal: design the ABI once, rebuild everything once, and have a pipeline that can do it again on demand. The kernel gets only the minimum support needed to run v2 binaries on the current single-Store code.

### M0-01 · ABI v2 specification `M`
Repo: K · Depends: none
- **Do:** Rewrite `docs/abi.md` as the v2 specification: module format and code-generation rules, target header v2 and flags, address space, process start, the syscall import rules and the imports that are not Linux syscalls, kernel block v2, threads, the fork protocol, the `SYS_spawn` argument format, the signal frame and delivery protocol, `jmp_buf`, the dynamic-call gate and bridge convention, and the dynamic-linking contract.
- **Done when:** the toolchain issues below can be implemented from it without reading kernel code.
- **Outcome:** written on 2026-11-28. Decisions it made beyond arch §14 as first written, now reflected there:
  - the syscall import module is `linux`, not `wali`;
  - the target has no red zone, and the main stack is first in the image;
  - the kernel allocates the kernel block, and every link mode finds it through `submilli.__kernel_block`;
  - the kernel builds the signal frame; libc keeps a handler-depth counter in the kernel block;
  - header flags are 32 bits and there is no gating flag;
  - a `jalr` target below `DYN_BASE` keeps its low bit.
- It was not put through a separate acceptance review. Rule 6 applies: the issues below correct it as they find problems.

### M0-02 · The `abi` crate is the source of truth `M`
Repo: K · Depends: M0-01
- **Do:**
  - Move the syscall generator into this repository and vendor the syscall number table it reads.
  - Rename the import module from `wali` to `linux`, and the generated header to `bits/linux_syscalls.h`.
  - Add the synthetic imports `SYS_sigdeliver` and `SYS_spawn`, and syscalls 258 and 259. Give `rt_sigreturn` its frame parameter. Remove `SYS_vfork` and the `submilli.yield` import.
  - Remove the path that turns a non-constant `syscall(SYS_clone, …)` into `fork`.
  - Define kernel block v2 with `sig_depth`, header v2 with a 32-bit flags field and its four flags, the signal frame, the compact `ucontext_t`, the `SYS_spawn` structures, `DYN_BASE`, the restart code, and the missing errno values (abi §2.3, §6, §9, §10.5).
  - Move the Linux constants that live in `os.rs` and other kernel modules into the crate.
  - Emit both the Rust table and `bits/linux_syscalls.h`.
- **Done when:** CI regenerates the outputs and fails on any difference from what is checked in.

### M0-03 · Toolchain consumes the ABI from this repository `M`
Repo: T, P · Depends: M0-02 · Model: Opus 5.5
- **Do:** Make `postlink` depend on the `abi` crate by revision. Generate the musl header during the musl build. Delete the vendored `abi` copies and the committed header. Make the linker write header major 2 and the new flags.
- **Done when:** no ABI definition exists outside this repository.

### M0-04 · One toolchain `M`
Repo: T, P · Depends: none · Model: Opus 5.5
- **Do:** Delete the toolchain copy inside `P`. Make the packages pipeline consume toolchain artifacts from `T` by digest. Keep one Rust target definition.
- **Done when:** a toolchain change is made in exactly one place.
- **Outcome (2026-11-29):** completed across `T` and `P`.
  - The duplicate toolchain and Rust target definitions in `P` were deleted (`d9d2150`), leaving `wasmos-pkgs/toolchain` as the single source.
  - `toolchain.toml` in `P` now pins exact `sha256:<hex>` digests for every consumed toolchain release archive under `[toolchain.digests]`. `scripts/fetch-toolchain.py` verifies every download strictly against those pinned digests (never trusting unpinned remote `SHA256SUMS.txt` at build time) and exposes `--update-digests` for intentional toolchain bumps.
  - `scripts/publish-releases.py` in `T` no longer publishes mutable `latest-<suffix>` OCI tags.

### M0-05 · Compiler features and link checks `S`
Repo: T · Depends: none · Model: Opus 5.5
- **Do:**
  - Set the target's features explicitly for the generic CPU: atomics, bulk memory, tail calls, SIMD, extended constants, exceptions. Today's feature list is never applied by the driver.
  - Make the linker reject objects whose atomics were stripped.
  - Turn the red zone off for the target (abi §2.2). Leaf functions use 128 bytes below the stack pointer today, and a signal poll inserted into one would let a handler overwrite them.
  - Place the main stack first in a static image, directly above page 0. Stock `wasm-ld --stack-first` starts the stack at address 0, so either the stack size includes the unmapped page or the linker patch starts it at 64 KiB.
- **Done when:** a C file using `_Atomic` and a tail call compiles to the corresponding Wasm instructions; a v1 object fails to link; no function in busybox reads `__stack_pointer` without writing it back; in a static image the initial `__stack_pointer` is 64 KiB plus the stack size and every data segment starts at or above it. These four checks run in the toolchain's CI. (That an overflow then ends with `SIGSEGV` depends on page protection in the kernel, M3-04.)

### M0-06 · Real atomics in libc `S`
Repo: T · Depends: M0-05, M0-07, M0-13 · Model: Opus 5.5
- **Order:** after M0-07, because postlink must be able to type atomic instructions, and after M0-13, because the kernel must build Wasmtime with its `threads` feature before a binary containing them will load.
- **Do:** Replace the load/compare/store `a_cas` family in `atomic_arch.h` with compiler atomic builtins. Add 16-byte atomic support routines to the runtime library.
- **Done when:** libc's lock primitives disassemble to Wasm atomic instructions.
- **Outcome:** done on 2026-11-29, toolchain commit `7a78251` (branch `m0-06-real-atomics`).
  - **`atomic_arch.h`** defines every musl atomic with a compiler builtin, each one Wasm atomic instruction: `a_cas`/`a_cas_p` → `atomic.rmw.cmpxchg`, `a_swap` → `xchg`, the fetch and in-place operations (including the 64-bit `and`/`or`) → `atomic.rmw.add/sub/and/or`, `a_store` → `atomic.store`, `a_barrier` → `atomic.fence`. The read-modify-write operations are defined directly, so musl does not build them as compare-exchange loops. None of them is `wait` or `notify`.
  - **16-byte atomics:** compiler-rt's `atomic.c` is now in the compiler runtime, giving `__atomic_*_16` and the generic-size `__atomic_*`, which lock a spinlock table hashed by address. The table is hidden, one per linked module, as in upstream compiler-rt, so a 16-byte atomic is atomic only among callers in the same module. Calls from a program and from a shared library to the same object take different locks. AArch64 has native 16-byte atomics, so this differs from the reference platform. Revisit with M6.
  - **A defect in compiler-rt for wasm64:** `atomic.c` declares the generic routines' size as `int`, but the compiler passes a `size_t`. `wasm-ld` turned every such call into a trapping `signature_mismatch:` stub, and only warned. `build.py` patches the parameter type.
  - **Tests** (`musl/1.2.5/tests/sigtest`, run by `run-sigtest.sh` in `T`'s musl CI job):
    - `atomics` checks what mutexes, spinlocks, semaphores, `pthread_once` and the 16- and 24-byte operations return.
    - `lock_primitives_are_atomic` requires an atomic instruction in `__lock`, `__unlock`, `__vm_lock`, `__vm_unlock`, the mutex lock/trylock/unlock functions, the spinlock and semaphore functions and `__pthread_once_full`. It fails on the old libc and names all of them.
  - **Run under the kernel** (by hand, `K` at `c35f62a`): the `atomics` program prints the same. Eight threads updating counters under a mutex, a spinlock, an atomic and a 16-byte atomic lose no update. The old libc passes that test too, because the kernel runs one thread of a Store at a time. The atomics become necessary with M2 and M6. Multi-threaded atomics tests belong to M0-17 and M2-10.
  - **Found on the way: long double comparisons trapped** (toolchain `66a1f83`). compiler-rt's `__eqtf2`, `__lttf2`, `__unordtf2` and the rest return `long`, but the Wasm backend calls them expecting `i32`. Every long double comparison went through a trapping stub. Under the kernel, `a == b` on two long doubles ended the program. compiler-rt now uses `int` on `__wasm__`, as it does on AArch64. The `longdouble` and `runtime_calls_match_their_definitions` tests fail without the fix. `wasm-ld` emits such stubs with only a warning, so other mismatches may exist in code these tests do not link.
  - **Not done:** `T`'s CI has not run these changes. A CI run builds musl only after its `submilli_version` is raised or with `[rebuild-all]`, and it needs a v2 LLVM, which the released 0.1 is not. Locally the build used the LLVM built for M0-08 and a `postlink` built from `T`'s `main`.

### M0-07 · postlink foundations `M`
Repo: T · Depends: M0-03 · Model: Fable 5.2
- **Do:**
  - Type the atomic (`0xFE`-prefixed) instructions, so instrumented functions may contain them. This part is urgent: M0-05 turned atomics on by default, and until postlink types them, any program with an atomic instruction in a function that can reach `fork` fails to link.
  - Reject `memory.grow`, `memory.atomic.wait` and `memory.atomic.notify`.
  - Preserve the name section and debug information when a module is rewritten.
  - Add the ability to append imports and types, with function indices remapped everywhere.
  - Read the kernel block through the imported global `submilli.__kernel_block` in every link mode, appending the import when the module lacks it. Drop the path that locates it through the exported `__submilli_kernel_block` offset and `__tls_base` (abi §6).
  - Add a test suite: unit tests, round-trip tests, and protocol tests that run fork-instrumented fixtures under the kernel.
- **Done when:** the tests run in `T`'s CI; a rewritten module keeps its function names.
- **Outcome:** done on 2026-11-28, toolchain commit `117fc78`. Two things differ from the text above:
  - **The protocol tests do not use the kernel.** They run the instrumented fixtures under Wasmtime with a host that plays the kernel's part of the fork sequence, and compare call order and memory with the uninstrumented module for every combination of parent and child results. Running the same fixtures under the real kernel needs the conformance runner and is now part of M0-17.
  - **Debug information is kept but not updated.** The name section survives a rewrite, with names added for trampolines and appended imports. DWARF sections are copied as they are, so the code offsets in them are stale for a rewritten module. That is M0-21.
- It also fixed two defects found in review: a reference-typed argument at a call that can fork silently became null (now rejected), and a block, loop or `if` with parameters around a fork site produced an invalid module.
- A statically linked forking binary built with this postlink imports `submilli.__kernel_block`, so it needs a kernel with M0-13.
- Publishing it needs `submilli_version` raised in `postlink/0.1.0/tool.toml`: releases are immutable and `0.1` exists.

### M0-08 · Rust target `S`
Repo: T, P · Depends: M0-05 · Model: Opus 5.5
- **Do:**
  - Enable atomics and native thread-locals in the Rust target. Until this lands, every Rust program fails to link: the linker check from M0-05 rejects objects built without atomics, and the Rust target compiles as `wasm64-unknown-unknown`, so it gets none of the Linux defaults.
  - Turn the red zone off in the Rust target (`disable_redzone`). The backend default from M0-05 keys on a Linux triple, which Rust objects do not carry, so Rust leaf functions still use it.
  - Update the patched `libc` crate for the new signal structures of M0-09.
- **Done when:** a Rust program using `std::thread`, `AtomicU64` and `thread_local!` passes under the kernel; no function in a Rust binary reads `__stack_pointer` without writing it back.
- **Outcome:** implemented on 2026-11-28, toolchain commit `8ccc942`.
  - `P` needed no change: its duplicate Rust target copy was already deleted in `wasmos-pkgs/packages` commit `d9d2150`, leaving `rustc/1.94.1/` in `T` as the single definition.
  - `rustc/1.94.1/build.py` builds a test binary using `std::thread`, `AtomicU64`, `thread_local!` (including `Drop` destructors), leaf stack frames, and compile-time assertions on `libc`'s v2 `mcontext_t`, `ucontext_t`, `MINSIGSTKSZ` and `SIGSTKSZ`, and checks both the standalone Rust object and the linked binary for Wasm atomic instructions, `__tls_base` reads, and no red-zone `__stack_pointer` reads (allowing only `_start`, which reads the initial stack pointer passed by the kernel without allocating a frame).
  - Running the ABI v2 binary under the kernel was verified locally with Wasmtime `threads` enabled and `submilli.__kernel_block` provided; both land in the kernel in M0-13, and running Rust thread/atomic/TLS tests under the kernel in CI belongs to M0-16/M0-17.
  - As with M0-05, M0-03 and M0-07, an incremental `rustc`-only CI job in `T` pulls the published `0.1` releases unless run with `[rebuild-all]` / `--tools all` or after `submilli_version` is raised for `postlink`, `llvm`, `musl` and `rustc`.

### M0-09 · Signals v2 in libc `M`
Repo: T · Depends: M0-02 · Model: Fable 5.2
- **Do:**
  - Add a wasm64 `bits/signal.h` with a compact machine context and matching stack-size constants (abi §10.5).
  - Implement `__submilli_signal_poll` (abi §10.3): the `SYS_sigdeliver` loop, moving the stack pointer to the frame the kernel built, the one- and three-argument handler calls, and `rt_sigreturn` with the frame.
  - Add the syscall epilogue: check `signal_pending`, deliver, and re-issue the syscall on the restart code.
  - Keep the handler depth in the kernel block's `sig_depth`. Save it in word 2 of `jmp_buf` at `setjmp` and write it back at `longjmp`, so every jump out of a handler restores it, not only `siglongjmp`.
  - Remove the thread-local kernel-block array from the start files and reach the block through `submilli.__kernel_block`. Remove `__submilli_signal_deliver`.
  - Export the entry point in static, PIE and shared-library links.
- **Done when:** the M0-17 signal tests pass with the kernel from M0-11.
- **State on 2026-11-28:** done. Pushed to the toolchain as `4755cde`, after M0-08. The "done when" names the M0-17 suite, which does not exist yet; what it asks for holds: eleven signal programs built against this libc pass under the kernel from M0-11 (`crates/kernel/tests/signals_v2.rs`). Still open, and not blocking: the toolchain's own CI has not run the libc tests green. Its run on `4755cde` failed as expected: a run that rebuilds postlink cannot link libc with the released LLVM `0.1`, whose linker writes a version 1 header. A defect in this libc was found and fixed under M0-12 (the signal poll was inlined into the syscall epilogue).
  - Everything in the list above is implemented. The linker still lists `__submilli_signal_deliver` and `__submilli_kernel_block` as exports-if-defined; neither symbol exists any more, and the entries can go with the next change to the LLVM patch.
  - **Tested without the kernel.** `musl/1.2.5/tests/sigtest` in `T` is a host that plays the kernel's side of signal delivery for one statically linked program. Ten C programs pass under it: raise, siginfo and ucontext, masks, `SA_NODEFER` and `SA_RESETHAND`, nested handlers, the alternate stack, `siglongjmp` out of a handler, restart against `EINTR`, `sigsuspend`, and editing `uc_sigmask`. That host is also a small reference for M0-11.
  - **Not tested:** dynamically linked programs, threads, and the real kernel. The "done when" above still stands and needs M0-11.
  - **postlink change that came with it:** `__submilli_signal_poll` is a barrier for fork reachability (abi §8.2). Without it, the new syscall epilogue would make nearly all of libc fork-instrumented as soon as one handler-shaped function can fork.
  - **CI:** a run that rebuilds postlink but takes the released LLVM `0.1` cannot link libc, because that linker writes a v1 target header and postlink now rejects it. The first green run needs the M0-05 LLVM built in the same run or released.

### M0-10 · Signal polls in postlink `M`
Repo: T · Depends: M0-07, M0-09, M0-20
- **Dropped on 2026-11-28:** M0-20 chose engine safepoints over compiled-in loop polls. Binaries carry no loop-poll instructions, and `SIGNAL_POLLS` was removed from `abi.md` and `crates/abi`.

### M0-11 · Signals v2 in the kernel `M`
Repo: K · Depends: M0-02 · Model: Fable 5.2
- **Do:**
  - Publish `signal_pending` in the thread's kernel block at syscall exit and at the end of a slice.
  - Implement `SYS_sigdeliver` (abi §10.3): dequeue, mask and flag handling, the choice between the caller's stack and the alternate stack, and the frame with `siginfo` and `ucontext` written by the kernel. Implement `rt_sigreturn` with its frame parameter.
  - Set `signal_pending` only while the thread's fork state is running.
  - Return the restart code for restartable interrupted syscalls.
  - Implement `sigaltstack`.
  - Remove every place the kernel calls a guest handler from host code. Keep default actions in the kernel.
- **Done when:** no host-to-Wasm call exists for signals; the M0-17 signal tests pass.
- **Outcome:** done on 2026-11-28 for ABI v2 processes. `crates/kernel/src/os_signals.rs` holds the kernel's side: `SYS_sigdeliver` with the kernel-built frame, `rt_sigreturn(frame)`, `sigaltstack`, the pending flag published at syscall exit and before a thread is stepped, and the restart code decided at the moment of interruption.
  - **Version 1 processes keep the old path**, where the kernel calls the handler from host code. Removing it now would take handlers away from every existing image, since none has been rebuilt for v2 yet. It goes with M0-19. So "no host-to-Wasm call exists for signals" holds for v2 processes only.
  - **Two items of M0-13 were done here**, because signals could not be tested without them: the kernel allocates each thread's kernel block and provides `submilli.__kernel_block` to statically linked modules, and `fork` is refused while `sig_depth` is not zero.
  - **Tests:** `crates/kernel/tests/signals_v2.rs` runs eleven C programs built against the M0-09 libc under the kernel. Nine of them also pass against the toolchain's test host, so the two sides agree on the protocol. The binaries are stand-ins built by hand; `tests/fixtures/signals/README.md` says how.
  - **Left out:** `siginfo` carries the sender only for `kill` and `tkill`; `setitimer` and `alarm` still deliver nothing; `ppoll`, `pselect6` and `epoll_pwait` still ignore their signal mask. None of these is new.

### M0-12 · Dynamic-call gate in postlink `M`
Repo: T · Depends: M0-07 · Model: Fable 5.2
- **Do:**
  - Rewrite `call_indirect` and `return_call_indirect` on table 0 into per-signature gates and `submilli.dyncall_<sig>` imports, named as in abi §12.1. A signature with no bridge gets a gate that traps for dynamic targets.
  - Add `--dyncall-may-fork`, forwarded by the compiler driver, which treats gates as fork sites and sets `DYNCALL_MAY_FORK`.
  - Classify every module at link time (arch §8.7): set `FORK_FROM_TABLE` when a fork-reaching function is in the function table, and print the class.
  - Add a report mode that prints what `--dyncall-may-fork` would cost in instrumented functions and code size, without changing the output.
- **Done when:** a gated binary runs unchanged; the measured cost per indirect call is recorded; the class and the report are printed for busybox, bash and Python.
- **Outcome:** done on 2026-11-28. In the toolchain worktree as `6068ac2`, on top of a libc fix, `743c26f`.
  - **Gates.** One per signature, with `submilli.dyncall_<sig>` imports named as abi §12.1 says. Both branches of a gate are tail calls, which the spec did not say and now does: a gate leaves no frame, so a tail call through a pointer still runs in constant stack. `postlink` recognises its own gates, so a second run changes nothing.
  - **`--dyncall-may-fork` is a linker option**, given as `-Wl,--dyncall-may-fork`. `wasm-ld` sets `DYNCALL_MAY_FORK` in the header it writes and `postlink` acts on the flag, so the compiler driver needed no change. `postlink` takes the option directly too. **The LLVM patch for this has not been compiled**: it was regenerated against the upstream sources and applies, and the toolchain's CI will build it.
  - **Class and report.** `FORK_FROM_TABLE` is set when a function that can reach `fork` has its address taken. `postlink -v` prints the class; `--dyncall-report`, or `WASMOS_POSTLINK_REPORT=<file>` for a whole build, prints what the flag would cost.
  - **A gated binary runs unchanged.** The kernel resolves `dyncall_<sig>` imports to a stub that ends the process with `SIGILL` (an item of M0-13, done here). `crates/kernel/tests/dyncall_gate.rs` runs a v2 busybox, gated and fork-instrumented, through a shell script with a pipeline, a command substitution and a subshell. The eleven signal programs were rebuilt gated and still pass.
  - **Cost per indirect call:** about 25 instructions and 3 cycles, on a call of 28 instructions and 4 cycles (arch evidence P2).
  - **Class and report for busybox, bash and Python** (arch §8.7, evidence P3). All three are "fork reachable from dynamic code, not instrumented". The flag would take busybox from 335 to 1,075 instrumented functions of 1,867 and its code from 0.70 to 1.13 MB. For bash and Python it changes almost nothing, because 77% and 87% of their functions are instrumented already.
  - **Found on the way: a defect in the M0-09 libc.** The compiler had inlined the signal poll into the syscall epilogue, which defeated the rule that keeps signal handlers out of fork analysis. A static busybox had 1,392 functions instrumented instead of 335, and twice the code. Fixed in `743c26f`, with a test that fails on the old libc.
  - **These numbers come from stand-in builds:** the released 0.1 compiler and linker, the v2 libc, the new `postlink`, and the target header's version changed from 1 to 2 in between. They should be taken again when the pipeline builds v2 packages (M0-19).

### M0-13 · Minimal v2 support in the current kernel `S`
Repo: K · Depends: M0-02 · Model: Opus 5.5
- **Do:**
  - Enable Wasmtime's `threads` feature so atomic instructions validate.
  - Accept header major 2 and its flags only. Register the syscall imports under `linux`.
  - Allocate each thread's kernel block in the kernel and provide `submilli.__kernel_block` to statically linked modules too (abi §6).
  - Resolve `submilli.dyncall_*` imports to a stub that terminates the process with `SIGILL`.
  - Add syscall 259 as a no-op and 258 as `ENOSYS`.
  - Make guest `memory.grow` fail. Cap the function table below `DYN_BASE`.
  - Refuse `fork` while the thread's `sig_depth` is not zero.
- **Done when:** v2 busybox, bash and Python boot on the current kernel.
- **Outcome (2026-11-29):** implemented in `K`, and ABI v1 support was dropped immediately rather than waiting for M0-19:
  - Wasmtime's `threads` feature and `cfg.wasm_threads(true)` are enabled so Wasm atomic instructions validate and execute on the unshared `submilli.memory` (`m0_13_tests::wasm_atomics_validate_and_execute_on_unshared_memory`).
  - `extract_target_header` accepts ABI v2 headers and flags only (`TargetHeader::decode`); `validate_v2_module` rejects v1 headers, module-defined or shared memories, tables with `min >= DYN_BASE`, and unknown `submilli.*` / `linux.*` imports. Legacy `wali.SYS_*`, `submilli.yield`, `SYS_vfork`, v1 `__submilli_kernel_block`, and the v1 host-to-Wasm signal handler path in `check_and_deliver_signals` are all removed (completing M0-11's "no host-to-Wasm call exists for signals" across the whole kernel).
  - Guest `memory.grow` returns `-1` via `StoreBudgetLimiter::memory_growing`, while kernel-initiated growth (`mmap`, `brk`, stacks, frame buffers, DSO/TLS allocations) and Wasmtime's budgeted 32-bit GC heap for `exnref` remain allowed.
  - Function tables are capped strictly below `DYN_BASE` (`0x0100_0000`) at compile time, in `StoreBudgetLimiter::table_growing`, and during `dylink.0` loading.
  - Added `SYS_riscv_hwprobe` (258 → `ENOSYS`), `SYS_riscv_flush_icache` (259 → `0` for flags `0 | SYS_RISCV_FLUSH_ICACHE_LOCAL`, else `EINVAL`), and `AT_HWCAP = 0x112D` in `auxv`.
  - **Verification:** all unit tests (`wasmos-abi`, `wasmos-kernel` including `m0_13_tests`, `engine_safepoint_tests`, and v2 `dylink.0`) plus integration tests (`signals_v2`, `dyncall_gate`) pass, including v2 BusyBox across shell, interactive TTY pipeline, bind-mount containment, 3G `truncate`, and 300 MB pipe streaming tests. Obsolete v1 binary fixtures (`busybox.wasm`, `hello.wasm`, `smoke.wasm`, `dylink/*`) were removed. Booting v2 `bash` and `Python` remains to be verified once the v2 toolchain (`M0-06`, `M0-22`) and packages (`M0-15`, `M0-19`) are rebuilt. `M0-06` is now `ready`.

### M0-14 · `SYS_spawn` `M`
Repo: K, T · Depends: M0-02 · Model: Opus 5.5
- **Do:** Implement the syscall in the kernel with the argument format of abi §9: resolve the executable, apply file actions and attributes, create the process, and report exec errors synchronously. Implement `posix_spawn` and `posix_spawnp` on it in libc. Remove `system` and `popen` from postlink's fork seed list.
- **Done when:** `system("true")` creates a process with no unwind; a binary that only spawns has no fork instrumentation.
- **Outcome (2026-11-29):** implemented in `K` and `T`:
  - **Kernel.** `linux.SYS_spawn` reads `path`, `argv`, `envp` and `submilli_spawn_args` with the existing `wasmos_abi::spawn` types, checks the attributes, runs the file actions on a copy of the caller's descriptor table and directory (through the ordinary `close`/`dup3`/`openat`/`chdir`/`fchdir` handlers), closes close-on-exec descriptors, then finds and compiles the executable relative to the child's directory. Every one of those errors returns before any process exists. Loading the image needs the scheduler, so the caller suspends with a `SpawnRequest` and `spawn_new_process` resumes it with the child's pid, or with `ENOEXEC`/`ENOMEM` if instantiation fails. `execve` and `SYS_spawn` share `resolve_exec_image`; a directory now fails with `EACCES`, as on Linux, so `PATH` searches step over it. A failed image load gives its memory slot back. The `abi` crate is unchanged.
  - **What §9 left open**, now written there: musl's action semantics (`close` ignores errors, `dup2` onto itself clears close-on-exec, `open` moves its result with `dup2`), `EPERM` for `SETPGROUP` into a group outside the session or together with `SETSID`, and a 4096 limit on `size` and on `actions_len` (`E2BIG`).
  - **libc and postlink** (toolchain commit `e36fee1`): `posix_spawn` and `posix_spawnp` are overrides in `musl-arch/overrides/src/process/wasm64/`. `posix_spawnp` searches `PATH` with one `SYS_spawn` per candidate. `system` and `popen` are unchanged musl and use `posix_spawn`. `system` and `popen` are off postlink's list of imports assumed to fork.
  - **Verification:** `crates/kernel/tests/spawn.rs` and the conformance suite run `tests/fixtures/spawn/spawn.c`, built statically with the new libc, under busybox as `/bin/sh`: `system`, `popen` both ways, each file action, close-on-exec, `posix_spawnp`, the signal, group and session attributes, synchronous errors with no child left, and raw-import argument checks. Its module has no `FORK_INSTRUMENTED` flag and no `SYS_fork` import, so no unwind is possible. All workspace tests, clippy and the 17 conformance tests pass.
  - **Found on the way:** a *dynamic* executable stays fork-instrumented along its start-up path, because it imports `__libc_start_main`, which is on postlink's list. Only static programs that spawn drop instrumentation entirely (noted in abi §9). The fixture is a stand-in built with a local v2-header LLVM; M0-19 rebuilds it (`scripts/rebuild-fixtures.py` passes `-static` for it). `M0-19` is now `ready`; the ABI can be tagged at the commit that lands this.

### M0-15 · Versioned, reproducible package pipeline `M`
Repo: P · Depends: M0-04 · Model: Opus 5.5
- **Do:** Put the ABI major version in package tags, the package index and image labels. Make a toolchain or ABI change rebuild every package in dependency order. Consume toolchain and packages by digest; stop consuming `latest`.
- **Done when:** one dispatch rebuilds the world; a v1 package cannot be installed into a v2 image.
- **Outcome (2026-11-29):** completed across `P` (`wasmos-pkgs/packages`), `K` (`crates/wpkg`), and `wasmos-pkgs/images`.
  - **ABI major version everywhere:** `toolchain.toml` declares `[abi] major = <N>`. Package OCI tags are `v<abi>-<version>-r<rev>` and `v<abi>-<version>` (no `:latest`). Every package carries `org.wasmos.abi` and `org.wasmos.toolchain.digest` in both OCI manifest `annotations` and image config `Labels`, plus `"abi"` in `/usr/share/wasmos-pkg/<name>.json`. The package index is published to `index:v<abi>` (schema 2, carrying top-level `abi`, `toolchain_digest`, and digest-pinned `manifest_digest`/`layer_digest`/`image: ...@sha256:...` entries). Base images write `/etc/wasmos-abi`, `WASMOS_ABI_MAJOR=<abi>` in `/etc/os-release`, and `LABEL org.wasmos.abi="<abi>"`, and consume base packages and parent images by digest instead of `:latest`.
  - **Dependency-ordered full rebuild:** any change to `toolchain.toml` (ABI major, toolchain tags, or pinned digests) or core scripts — or a single `workflow_dispatch` (`packages=all`) — rebuilds all eligible packages (`min_abi <= abi`) in topological wave order (`wave1..wave4`), passing digest-verified `.tar.gz` + `.artifact.json` between waves and resolving unchanged `build_deps` from `index:v<abi>` by immutable `@sha256:<manifest_digest>`.
  - **Strict ABI enforcement in `wpkg`:** `wpkg` detects the rootfs ABI from `/etc/wasmos-abi` or `/etc/os-release` (or `--abi`), pulls `index:v<abi>` and packages by `@sha256:<manifest_digest>`, and rejects ABI-mismatched indexes, OCI manifests (including legacy unannotated v1 packages), embedded package metadata, and Wasm `submilli.target` binary headers *before* writing any files to `<root>`. Covered by unit tests in `crates/wpkg` (`rejects_v1_package_in_v2_image_and_v2_package_in_v1_image`) and `tests/test_pipeline.py` in `P`.

### M0-16 · Kernel CI and the conformance runner `M`
Repo: K · Depends: none · Model: Opus 5.5
- **Do:** Add CI: build, lints, unit tests. Add a runner that boots a pinned test image, runs guest test programs, and compares results with expectations. The test fixtures are binaries committed to this repository; record which toolchain built them and rebuild them through the pipeline, so they follow the ABI. Publish the CLI binary so `T` and `P` can run guest tests.
- **Done when:** `cargo test` passes on a clean checkout in CI; CI runs at least one guest test under the kernel; every fixture names the toolchain digest that built it.
- **Outcome (2026-11-29):** implemented in `K`:
  - **Clean-checkout CI & CLI publishing (`.github/workflows/ci.yml`):** updated `scripts/apply-wasmtime-patch.py` to download and SHA-256-verify `wasmtime-49.0.6` and `wasmtime-internal-cranelift-49.0.6` against the crates.io sparse index when absent from `$CARGO_HOME`, so `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --workspace --bins`, `cargo test --workspace`, and the conformance runner run on clean checkouts on `ubuntu-latest` (`linux-x86_64`) and `macos-latest` (`darwin-arm64`). On `main` pushes / tags / `workflow_dispatch`, builds and publishes release `wasmos` CLI archives + `SHA256SUMS` to immutable `cli-<short-sha>` and rolling `cli-latest` GitHub Releases for `T` and `P`.
  - **Fixture provenance & rebuild pipeline:** added `crates/kernel/tests/fixtures/manifest.json` recording all 14 committed ABI v2 binaries with their SHA-256, size, ABI major version, and toolchain digest (currently stand-in provenance until M0-19 replaces it with the published v2 toolchain digest), enforced by `scripts/check-fixtures.py` and `crates/kernel/tests/fixtures_manifest.rs`. Added `scripts/rebuild-fixtures.py` and `.github/workflows/rebuild-fixtures.yml` to rebuild fixtures from a digest-verified v2 toolchain artifact.
  - **Conformance runner (`tests/conformance/`):** added `tests/conformance/runner.py`, `suite.json`, `known-failures.json`, and `README.md`. Boots a deterministic pinned test image (`fixture-rootfs` built from SHA-256-verified fixtures, or a `@sha256:`-pinned OCI image for M0-17+) under the compiled `wasmos` CLI binary, compares stdout and exit code against expectations, tracks `XFAIL`/`XPASS`, and emits JSON reports. Runs 16 guest tests (3 BusyBox shell/VFS/shebang/`uname` tests, 2 dynamic-call gate tests, and 11 signals v2 tests) — all 16 pass locally. `M0-17` and `M1-01` are now `ready`.

### M0-17 · Conformance content, first set `L`
Repo: K, P · Depends: M0-16 · Model: Opus 5.5
- **Do:** Package and run musl `libc-test` and the busybox test suite, plus focused programs for fork/exec, spawn, signals, atomics and threads. Produce expected results by running the same sources on aarch64 Linux with musl, whose layouts the ABI mirrors.
- Include postlink's protocol fixtures (`postlink/0.1.0/src/crates/postlink/tests/protocol.rs` in `T`), built as real programs, so that unwind and rewind are exercised under the kernel and not only under the test host.
- **Done when:** the suite runs in CI with a tracked list of known failures.
- **Outcome (2026-11-30):** completed across `P` (`wasmos-pkgs/packages` commit `160ac7a`, CI run `46388312963`) and `K`:
  - **Packaged upstream suites in `P`:** added `packages/libc-test` (upstream `repo.or.cz/libc-test.git` rev `63e36e934e8f`, compiling 343 test binaries + 4 DSOs across `functional`, `regression`, and `math`, plus 79/80 `api` header checks; published to `ghcr.io/wasmos-pkgs/libc-test@sha256:c26612b20de3a1245f189776f752f203f04a1f5a9f2425901004ec62bb737b2a`) and `packages/busybox-tests` (BusyBox 1.37.0 `testsuite/` + exact matching `.config` across 71 enabled applets; published to `ghcr.io/wasmos-pkgs/busybox-tests@sha256:506c9fa6d255250554af595b1dbaf845d6a56bba5f4a87c0846d7482e5c6d620`).
  - **Focused C programs & postlink protocol fixtures in `K`:** added 8 portable focused ABI v2 C fixtures (`fork_exec/{fork_basic,exec_basic}`, `atomics/{atomics_basic,atomics_mt}`, `threads/{threads_lifecycle,threads_sync}`, `signals/process_signals`, `spawn/spawn_posix`) and all 14 `postlink` unwind/rewind protocol fixtures (`crates/kernel/tests/fixtures/protocol/`, mirroring `protocol.rs` verbatim with real `SYS_fork`/`SYS_wait4`/`SYS_write`/`SYS_exit_group` syscalls), all built against official toolchain `0.2.3`, recorded in `manifest.json` (37 total verified ABI v2 fixtures), and rebuildable via `scripts/rebuild-fixtures.py`.
  - **Native `aarch64-linux-musl` reference verification:** added `tests/conformance/gen-aarch64-reference.py` and `.github/workflows/aarch64-reference.yml` (native `ubuntu-24.04-arm` + `alpine:3.21`). All 18 portable focused C fixtures match native `aarch64-linux-musl` output and exit status byte-for-byte; captured the native `aarch64-linux-musl` `libc-test` baseline (`137 passed, 7 failed`) in `tests/conformance/aarch64-reference/libc-test.json`.
  - **Conformance runner & CI (`tests/conformance/`):** extended `runner.py` + `oci_overlay.py` with digest-pinned OCI package overlays, compiled-module warmup, `"extends"` suite inheritance (`suite.json` offline 39-test core suite; `suite-full.json` 254-test full suite), and dynamic discovery for `libc-test` and `busybox-tests`. Wired `suite-full.json --strict-xpass` into `.github/workflows/ci.yml` with tracked `tests/conformance/known-failures.json`: **228 passed, 26 tracked xfail (7 of which also fail identically on native `aarch64-linux-musl`), 0 failed, 0 xpass** across both `linux-x86_64` and `darwin-arm64` (Kernel CI run `46392121146`). Running the postlink protocol fixtures under the real kernel immediately surfaced a real single-Store-per-process `fork` gap (`protocol/shifted_globals`, tracked for M3-06).

### M0-18 · Wasmtime as a fork, and the bounded host stack `M`
Repo: K · Depends: none · Model: Fable 5.2
- **Do:** Replace the patch against one crate's tarball with a branch of the Wasmtime repository. Make nested Wasm entry on a fiber inherit the stack limit, and add a nesting depth cap (arch §3.6). Add the E9 recursion test. Name the on-disk compilation cache after the fork revision, so compiled code never outlives a fork change (arch §15).
- **Also:** the toolchain's engine-safepoint test (`postlink/0.1.0/tests/safepoint`, from M0-22) rebuilds the patched engine itself: `tests/run-safepoint.sh` downloads the wasmos patch files at the commit postlink pins for `wasmos-abi` and applies them to Wasmtime from crates.io. Point that test at the fork instead, as a git dependency on a fork tag or commit in its `Cargo.toml`, and delete the script. The engine the toolchain tests on is then named directly, not chosen by the ABI pin.
- **Done when:** unbounded Wasm → host → Wasm recursion ends in `SIGSEGV` for the process; CI builds from the fork; changing the fork revision invalidates the cache; the toolchain's safepoint test builds from the fork, and `run-safepoint.sh` is gone.

### M0-19 · Switch to v2 `S`
Repo: K, T, P · Depends: M0-03 to M0-09, M0-11 to M0-15, M0-22 · Model: Opus 5.5
- **Do:** Rebuild every package on v2. Republish base images. Update fixtures. The kernel now rejects v1.
- **Also: pin the ABI by tag.** The toolchain names `wasmos-abi` by commit hash: `rev` in `postlink/0.1.0/src/crates/postlink/Cargo.toml`, and `abi_rev` in `musl/1.2.5/tool.toml`, which still points at a commit from before v2. A hash says nothing about the ABI version, and a pin written before its commit is pushed breaks when a rebase changes the hash (it happened with M0-22). Once v2 is frozen, tag that wasmos commit `abi-v2.0.0` and pin both with `tag = "abi-v2.0.0"`. From then on an ABI change is a new tag, created after the push, and a deliberate bump in the toolchain.
- **Done when:** no v1 artifact is referenced anywhere; the toolchain pins `wasmos-abi` by the `abi-v2.0.0` tag in both places.
- **Outcome (2026-11-29):** completed across `K`, `T`, `P`, `wasmos-pkgs/images`, and `wasmos-pkgs/wheels`:
  - **ABI pinned by tag:** tagged `abi-v2.0.0` (`bdd425b`) and pinned `wasmos-abi` by `tag = "abi-v2.0.0"` in `postlink/0.1.0/src/crates/postlink/Cargo.toml` and `abi_tag = "abi-v2.0.0"` in `musl/1.2.5/tool.toml`.
  - **Unified toolchain release:** published all 5 tools across all 5 hosts (including `linux-wasm64`) into the single `wasmos-pkgs/toolchain` release `0.2.0` (`SHA256SUMS.txt` digest `sha256:a216741c326076b4a319dc04aeda1a25947147a2e00928b02d9c886b822fa807`), with stamped `install.sh` / `install.ps1`.
  - **Packages, images, and wheels rebuilt on v2:** rebuilt all 27 ABI v2 packages (including `clang`, `rustc`, `cargo`, `wpkg 0.2.1`) and published `ghcr.io/wasmos-pkgs/index:v2`; published `ghcr.io/wasmos-pkgs/wasmos:v2` and `wasmos-python:v2-{3.12,3.13,3.14}`; rebuilt all 50/50 Python wheels (154 `.whl` files across 3.12/3.13/3.14, every `.so` verified for `submilli.target` ABI major 2) to `wheels-v2` and `https://wasmos-pkgs.github.io/wheels/v2/simple/`.
  - **Fixtures & CI updated:** rebuilt all 15 committed fixtures in `crates/kernel/tests/fixtures/` statically from official toolchain `0.2.0` (and published `busybox` from `index:v2`), removed all stand-in/v1 entries from `manifest.json`, updated `.github/workflows/rebuild-fixtures.yml` to install from unified releases, and enabled `scripts/check-fixtures.py --require-sha256-digest` in Kernel CI.
  - **Verification:** `cargo clippy --workspace --all-targets -- -D warnings`, all 64 workspace unit/integration tests, all 17 conformance tests, and live boots of `ghcr.io/wasmos-pkgs/wasmos:v2` (`bash`, `wpkg 0.2.1`) and `ghcr.io/wasmos-pkgs/wasmos-python:v2-3.13` (`Python 3.13.2`, `OpenSSL 3.4.1`) all pass.

### M0-21 · DWARF after rewriting `M`
Repo: T · Depends: none · Model: Opus 5.5
- **Why:** postlink re-encodes the code section, so the code offsets in `.debug_line` and the address ranges in `.debug_info` no longer match. Function names are unaffected; they come from the name section, which M0-07 preserves.
- **Do:** Either rewrite the DWARF sections with the new offsets, or have postlink run before debug information is finalised. Decide which after checking what the linker can do.
- **Done when:** `llvm-symbolizer` resolves an address inside an instrumented function and inside an untouched one to the right source line, in a module built with `-g`.
- Not needed for the switch to v2 (M0-19).
- **Outcome (2026-11-29):** **rewrite DWARF sections inside `postlink`** chosen and implemented in `wasmos-pkgs/toolchain` commits `4a18a31` and `4473319`.
  - **Decision:** `postlink` requires the linked call graph and function table and cannot run on `.o` files before `wasm-ld`; even inside `wasm-ld`, `R_WASM_FUNCTION_OFFSET_I32` only tracks function starts and cannot account for intra-function instruction shifts caused by fork unwind/rewind instrumentation or by compact LEB128 re-encoding (which shrinks `wasm-ld`'s 5-byte padded relocated immediates even in untouched functions).
  - **Implementation (`postlink/0.1.0/src/crates/postlink/src/dwarf.rs`, `lib.rs`):** during `Code` section emission, `postlink` records a `CodeOffsetMap` mapping every original defined function's `[orig_start, orig_end)` and every original operator's code-section offset to its rewritten offset (for both untouched and fork-instrumented functions). Buffered `.debug_*` custom sections are rewritten with `gimli::read`/`gimli::write` across DWARF v2–v5 (`.debug_info`, `.debug_abbrev`, `.debug_line`, `.debug_line_str`, `.debug_str`, `.debug_str_offsets`, `.debug_addr`, `.debug_ranges`, `.debug_rnglists`, `.debug_loc`, `.debug_loclists`), preserving linear-memory `DW_OP_addr` expressions and dead-code tombstones (`0`, `u64::MAX`).
  - **Verification:** `llvm-dwarfdump --verify` reports zero errors and `llvm-symbolizer` / `llvm-dwarfdump --lookup` resolve exact source file, line, and column inside both untouched functions and fork-instrumented functions (before and after `fork()`) across DWARF v4 (`-g`), DWARF v5 (`-gdwarf-5`), `-O2 -g`, `-O2 -gdwarf-5`, and multi-CU `--gc-sections` binaries. Automated unit tests (`dwarf::tests`) and DWARF v4/v5 integration tests (`crates/postlink/tests/dwarf.rs`, including `llvm-symbolizer` verification when available) pass in `wasmos-pkgs/toolchain` CI run `46257099074` across all 4 hosts (`linux-amd64`, `linux-arm64`, `darwin-arm64`, `windows-amd64`).

### M0-20 · Loop polls: engine safepoint spike and decision `M`
Repo: K · Depends: M0-18
- **Why:** the loop poll in abi §10.2 was measured on 2026-11-28 by rewriting existing binaries (`spikes/poll-gate-cost`). Figures are extra instructions executed; time overhead was about two thirds of each.

  | Form of the poll | busybox, average | busybox, worst | Python, average |
  |---|---|---|---|
  | as specified: flag in the kernel block, reached through the imported global | +15.1% | +24.7% | +1.5% |
  | flag at a fixed address | +6.6% | +12.2% | not run |
  | flag in an imported Wasm global | +6.0% | +11.7% | +0.6% |
  | flag in a global the module defines | +3.8% | +8.0% | +0.7% |
  | **engine safepoint (chosen)** | **−4.5%** | **+0.4%** | **+0.6%** |

  The specified form pays for a bounds-checked load on a 64-bit memory. Wasmtime already checks an epoch counter at every loop header and function entry, which is how threads are preempted, and the fork already hooks the slow path of that check.
- **Do:**
  - In the Wasmtime fork, make the code generated for the slow path of the epoch check call the module's `__submilli_signal_poll` (defined or imported) after the yield returns, when the Store has a poll requested. The fast path does not change.
  - In the kernel, request the poll when it resumes a thread that has a handled signal deliverable and whose fork state is running.
  - Show, with tests:
    1. the benchmark executes the same number of instructions as the unpolled binary, within noise;
    2. a handler interrupts `for(;;){}`;
    3. `siglongjmp` from that handler reaches a `sigsetjmp` in a calling function;
    4. a poll that happens inside a `try_table` region is covered by that region's catch clauses;
    5. no poll runs during a fork unwind or rewind;
    6. no host frame sits under the handler, so the host-to-Wasm nesting cap is not consumed.
  - Decide, and record the decision with the measurements in abi §10.2 and arch §10.1:
    - **engine safepoints:** M0-10 is dropped, the `SIGNAL_POLLS` flag and the loop-poll instructions leave `abi.md`, and binaries carry no polls; or
    - **compiled-in polls:** M0-10 proceeds with the flag in a Wasm global, and abi §6 and §10.2 change to that form.
- **Done when:** the decision is written down; M0-10 is updated or set to `dropped`; if the engine approach is chosen, its tests run in CI.
- **Outcome (2026-11-28):** **engine safepoints** chosen.
  - `wasmtime-internal-cranelift` (`epoch_check_full`) emits a cold `poll_block` calling the module's defined or imported `__submilli_signal_poll` via `translate_call` when `libcalls::new_epoch` sets bit 63 on its returned deadline; `epoch_check_cached` is untouched.
  - The kernel requests a poll before stepping a fiber only when an unmasked handled signal (`handler >= 2`) is deliverable and the thread's fork state is `STATE_RUNNING` with no pending fork, and binds `env.__submilli_signal_poll` directly to `libc.so`'s Wasm `Func` in dynamic links so zero host frames sit under handlers.
  - Benchmarked in `spikes/poll-gate-cost/results/safepoint.txt` (−4.5% avg / +0.4% worst on busybox, +0.6% avg on Python). All six correctness and nesting-cap properties run as unit tests in `crates/kernel/src/os.rs` (`engine_safepoint_tests`).
  - `M0-10` dropped; `SIGNAL_POLLS` removed from `docs/abi.md`, `docs/arch.md` and `crates/abi` (leaving bit 1 reserved/zero so existing v2 flags stay at their bit positions); `M0-22` added so `postlink` appends `env.__submilli_signal_poll` to PIC modules that lack it and bumps its `wasmos-abi` pin; `M5-09` moved to `ready`.
- Known limit stated in `abi.md` §10.2: a handler that jumps back into the very function it interrupted is caught only where the compiler already expected a jump, because a loop with no calls is not inside any `try_table`.

### M0-22 · Engine-safepoint import in PIC modules `XS`
Repo: T · Depends: M0-07, M0-20 · Model: Opus 5.5
- **Why:** M0-07 landed before M0-20 chose engine safepoints and dropped M0-10. Shared libraries (`dylink.0` modules other than `libc.so`) that make no direct calls to `__submilli_signal_poll` have no import entry for it unless `postlink` adds one, and `postlink`'s `wasmos-abi` pin still predates removing `FLAG_SIGNAL_POLLS`.
- **Do:** Bump `postlink`'s `wasmos-abi` revision in `T`, and make `postlink` append `(import "env" "__submilli_signal_poll" (func))` to position-independent modules (`dylink.0`) that neither define nor import `__submilli_signal_poll` (abi §10.2, §13.3).
- **Done when:** a shared library with a call-free loop and no reference to `__submilli_signal_poll` gains the import after `postlink` and can be interrupted at an engine safepoint; test in `T`'s CI.
- **Outcome:** done on 2026-11-29.
  - **Toolchain:** `postlink` appends `env.__submilli_signal_poll` (`() -> ()`) to a `dylink.0` module that neither exports nor imports a function of that name, and its `wasmos-abi` pin moves to the M0-22 wasmos commit. `postlink -v` says when it added the import. Three protocol tests cover it, including a forking library whose gates and trampolines move up by one index.
  - **Interrupted at a safepoint, in the toolchain's CI:** `postlink/0.1.0/tests/safepoint` runs a shared library with `for (;;) {}` on the kernel's patched Wasmtime, which `tests/run-safepoint.sh` builds from crates.io and the wasmos patches at the pinned revision. After `postlink` the engine calls the poll and the loop ends. The control, the library as linked, is never polled and stays preemptible.
  - **Found on the way, fixed in the engine patch:** a poll requested while a module without `__submilli_signal_poll` was running left bit 63 in the deadline that function caches, so a loop with no calls in that function was never preempted again. The slow path now clears the bit in every module. Test: `requested_poll_in_a_module_without_one_keeps_it_preemptible` in `engine_safepoint_tests`; it fails on the old code.
  - **Also fixed: `scripts/apply-wasmtime-patch.py` applied nothing.** Run inside the repository, `git apply` skipped every path of the patch without an error, and the script printed "Applied". It now hides the repository from `git apply` and checks that each patch is in.

---

## M1 — One Store per process

Goal: arch §3. The work is mostly separating kernel state from Wasmtime handles; the Store split itself is then small.

### M1-01 · Separate kernel state from engine handles `L`
Repo: K · Depends: M0-16 · Model: Fable 5.2
- **Do:** Inside the current single Store, split `StoreState`, `ProcessEntry` and `ThreadEntry` into engine-free kernel structures and VM-side structures that hold the Wasmtime handles. No behaviour change.
- **Done when:** no kernel structure has a field of a Wasmtime type.
- **Outcome:** done on 2026-11-29.
  - **Engine-free kernel structures (`crates/kernel/src/state.rs`, `signal.rs`, `dylink.rs`):** `KernelState`, `ProcessEntry`, `ThreadEntry`, `ExecRequest`, `SpawnRequest`, `OpenFileDesc`, `PipeChannel`, `FutexWaiter`, `SignalsV2`, `DylinkMetadata`, and `DlopenRequest` hold zero Wasmtime types or imports. `ExecRequest` carries `(exe_path, wasm_bytes, argv, env)` while preserving synchronous `ENOEXEC` validation and module caching on `execve` / `SYS_spawn`.
  - **VM-side handle structures (`crates/kernel/src/vm.rs`):** `VmState`, `ProcessVm`, `ThreadVm`, `DynamicProcessVm`, `LoadedDso`, `StoreBudgetLimiter`, and `EpochTickerState` own all Wasmtime handles (`Engine`, `Module`, `Memory`, `Instance`, `Global`, `Table`, `Tag`, `Func`, `TypedFunc`), paired with `KernelState` in `StoreState { kernel, vm }`.
  - **Tests:** unit tests in `state.rs` exercise `KernelState` (task/FD/pipe/futex/signal/procfs operations) without instantiating Wasmtime and guard all kernel modules (`budget.rs`, `dylink.rs`, `entropy.rs`, `image.rs`, `net.rs`, `signal.rs`, `state.rs`, `tty.rs`, `vfs.rs`) against Wasmtime references; clippy (`-D warnings`), workspace unit/integration tests, and all 17 ABI v2 conformance tests pass. `M1-02` and `M1-05` are now `ready`.

### M1-02 · The syscall seam `M`
Repo: K · Depends: M1-01 · Model: Fable 5.2
- **Do:** Introduce `SyscallCtx`, `GuestMem` with typed and bounded accessors, and the `Done` / `Block` / `Control` outcome (arch §5.2, §5.3). Port one syscall area end to end as the pattern, and add the unit-test harness that runs a handler against a byte-vector memory.
- **Done when:** the ported area has handler-level unit tests with no guest binary.
- **Outcome:** done on 2026-11-29.
  - **`GuestMem` (`crates/kernel/src/mem.rs`, `mem_abi.rs`, `mem_vec.rs`):** introduced `GuestMem` (`copy_in`/`copy_out`, pre-allocation bounded `read_bytes_capped`/`read_bytes_clamped`, bounded C-string reads, page-permission checks via `check_access`, typed `AbiStruct` reads/writes across all `wasmos-abi` UAPI/signal/spawn/kernel-block structs via `GuestMemExt`, and 4-byte-aligned `atomic_load_u32` / `atomic_cmpxchg_u32` for `futex`), plus simulated per-page `PagePerm` enforcement on `VecGuestMem`.
  - **Synchronous seam & outcomes (`crates/kernel/src/syscall/seam.rs`, `crates/vm/src/linker.rs`):** introduced `SyscallCtx<'a>` (`kernel`, `pid`, `tid`, `sp`, `mem`), `SyscallOutcome` (`Done(i64)` / `Block` / `Control(SyscallControl)`), and per-thread `SyscallBlockState` so restartable `Block` handlers preserve relative deadlines and post-handler `SIGSTOP` completions across wakeups while dropping all borrows of `KernelState` and `SliceGuestMem` before `suspend_fiber()` (Invariant I5).
  - **Ported area & byte-vector harness (`crates/kernel/src/syscall/time_sys.rs`, `harness.rs`):** ported all 16 `nr::*` syscalls in `time_sys.rs` (`clock_gettime`, `clock_getres`, `gettimeofday`, `nanosleep`, `clock_nanosleep`, `times`, `setitimer`, `sysinfo`, `uname`, `getrlimit`/`prlimit64`, `getrusage`, `getcpu`, `getrandom`, `riscv_hwprobe`, `riscv_flush_icache`) onto `SyscallCtx` -> `SyscallOutcome`, tested directly against `SyscallHarness` (`VecGuestMem` with unmapped page 0, `FakeClock`, `DeterministicEntropy`, and zero guest binaries) and guarded in `architecture_guards.rs`. `M1-03` is now `ready`.

### M1-03 · Move every handler behind the seam `XL`
Repo: K · Depends: M1-02 · Model: Opus 5.5
- **Do:** One pull request per area, each moving code first and porting second: filesystem; descriptors and I/O; poll and epoll; time; futex; signals; process and wait; network; memory; miscellaneous. Replace the numeric dispatch `match` with a table built from the `abi` crate. Replace hand-written struct encoders with the `abi` layouts.
- **Done when:** no handler takes a Wasmtime type; every area has unit tests.
- **Outcome:** done on 2026-11-29 (landed in one commit per request).
  - **Every syscall area ported onto `SyscallCtx` -> `SyscallOutcome` (`Done` / `Block` / `Control`):** ported filesystem (`fs.rs`, `fs_stat.rs`), descriptors/I/O/ioctl (`io.rs`, `io_vec.rs`, `ioctl.rs`), poll/epoll (`poll.rs`), futex/scheduler (`sync.rs` using `GuestMem::atomic_load_u32`/`atomic_cmpxchg_u32` and `FutexWaiting`), signals (`signal.rs`, `signal/delivery.rs`), process/wait/spawn/exec/dlfcn (`process.rs`, `spawn_exec.rs`), networking (`net.rs`, `net_msg.rs`), memory (`mm.rs` with `SyscallControl::GrowMemory` retry on non-inline-growable `SliceGuestMem`), and miscellaneous syscalls. Removed legacy `SyscallEnv`, `TestSyscallEnv`, `SuspendError`, and `CallerSyscallEnv` completely.
  - **ABI-driven dispatch table (`crates/kernel/src/syscall/dispatch.rs`, `crates/vm/src/linker.rs`):** replaced the numeric `match` dispatch with an O(1) `Box<[SyscallHandler]>` table sized directly from `wasmos_abi::syscalls::SYSCALL_SPECS` plus a synthetic-import table, bound directly per import in `register_syscalls`.
  - **ABI wire layouts (`crates/abi/src/wire_net.rs`, `linux.rs`, `crates/kernel/src/mem_abi.rs`):** added typed `ITimerVal`, `MsgHdr`, `CMsgHdr`, `MMsgHdr`, `IfConf`, `IfReq`, `UCred`, `SockAddrIn`, and `SockAddrIn6` codecs plus `SCM_RIGHTS` / `MSG_CTRUNC`, replacing all hand-written struct encoders across `ioctl`, `net_msg`, `net/addr`, `sync`, `process`, `signal`, and `time_sys`.
  - **Tests & guards:** every syscall area has Wasmtime-free unit tests against `SyscallHarness` (`VecGuestMem` + `FakeClock` + `DeterministicEntropy`); `architecture_guards.rs` enforces that every file under `crates/kernel/src/syscall/` is free of `SyscallEnv`, `TestSyscallEnv`, `SuspendError`, `.suspend(`, and `wasmtime`, and stays within the 550 LOC cap. `M1-04`, `M3-01`, and `M6-04` are now `ready`.

### M1-04 · Split the crates `M`
Repo: K · Depends: M1-03 · Model: Opus 5.5
- **Do:** Create `wasmos-vm`. `wasmos-kernel` drops its Wasmtime dependency. Move image handling toward `oci` (finished in M8-05).
- **Done when:** `wasmos-kernel` builds without Wasmtime in its dependency tree.
- **Outcome:** done on 2026-11-29 (crate split landed in `12464f9`; closed and enforced in CI after M1-03).
  - **Crate layout (`Cargo.toml`):** `wasmos-abi` (zero dependencies) → `wasmos-kernel` (engine-, HTTP-, and archive-free: `wasmos-abi`, `getrandom`, `tokio`) → `{wasmos-vm, wasmos-oci}` → `wasmos-cli`. `wasmos-vm` is the sole workspace crate depending on `wasmtime`, and `wasmos-oci` owns the OCI image store, layer/whiteout unpacking, and `RegistryTransport` client (size caps, streaming unpack, concurrent pulls, and timeouts remain in `M8-05`).
  - **Guards & CI:** `crates/vm/tests/architecture_guards.rs` enforces the resolved `cargo metadata --format-version 1 --locked` transitive dependency tree (`wasmos-abi` has 0 dependencies; `wasmos-kernel` has no `wasmtime*`, `ureq`, `flate2`, `zstd`, `tar`, `wasmos-vm`, or `wasmos-oci` transitively; `wasmos-oci` has no `wasmtime*` or `wasmos-vm`; only `wasmos-vm` directly depends on `wasmtime`), `crates/kernel/src/state.rs` checks every kernel source file without pre-split exemptions, and `.github/workflows/ci.yml` runs `cargo test -p wasmos-kernel --all-targets` standalone before workspace checks. `M1-06`, `M1-07`, and `M8-05` are now `ready`.

### M1-05 · The fault boundary `M`
Repo: K · Depends: M1-01 · Model: Fable 5.2
- **Do:** Split errors into guest faults and kernel bugs. Map traps to signals for the faulting process (arch §3.5). Remove every path where a guest-caused error propagates out of the scheduler.
- **Done when:** a child that overflows its stack is reported to its parent as killed by `SIGSEGV`, and the OS continues.
- **Outcome:** done on 2026-11-29.
  - **Explicit `GuestFault` vs `KernelBug` split (`crates/vm/src/error.rs`, `fault.rs`):** replaced catch-all `KernelError::Wasmtime` / `ProcessFault` and removed blanket `From<wasmtime::Error>` / `From<wasmtime::MemoryAccessError>` conversions so every Wasmtime error is explicitly classified into `GuestFault` (`TrapSignal`, `InvalidBinary`, `OutOfMemory`) or `KernelBug` (`Invariant`, `Host`, `Engine`).
  - **Trap-to-signal mapping (`crates/vm/src/fault.rs`):** implemented `trap_to_signal` and `classify_wasm_exec_error` per arch §3.5 (`MemoryOutOfBounds` / `TableOutOfBounds` / `IndirectCallToNull` / `BadSignature` / `StackOverflow` → `SIGSEGV`, `UnreachableCodeReached` / `AtomicWaitNonSharedMemory` → `SIGILL`, `IntegerDivisionByZero` / `IntegerOverflow` / `BadConversionToInteger` → `SIGFPE`, `HeapMisaligned` → `SIGBUS`, uncaught `ThrownException` / `UncaughtException` → `SIGABRT` with `RootScope` pending-exception cleanup), plus `HostTrap` sentinels for unresolved/mistyped `GOT.func` calls (`SIGSEGV`), `dyncall_*` stubs (`SIGILL`), and a 128-frame `max_wasm_entry_depth` cap on nested `call_on_fiber` entries (`SIGSEGV`).
  - **Zero guest-fault escapes from the scheduler (`crates/vm/src/scheduler.rs`, `session.rs`, `lifecycle/`, `dylink/`):** `step_runnable_thread`, `handle_post_step`, and all post-boot lifecycle/dylink transitions return `Result<StepControl, KernelBug>` (enforced at compile time and in `architecture_guards.rs`). Post-unwind `execve` faults and trapping DSO relocations/TLS initializers terminate only the faulting process without double-recycling memory slots; `fork` OOM rewinds the parent with `-ENOMEM`; `SYS_thread_clone` setup failures reclaim VMAs and return negative errnos.
  - **Verification (`crates/vm/tests/fault_boundary.rs`, `fault_boundary_lifecycle.rs`):** verified child Wasm call-stack and linear-stack overflows (including with `SIGSEGV` caught and masked, and under BusyBox `/bin/sh`), all 12 arch §3.5 trap classes plus post-exception `Store` reuse, PID 1 and multi-threaded child traps, post-unwind `execve` / `GOT.func` / `fork`-OOM faults, and `KernelBug::Host` propagation on broken entropy providers.

### M1-06 · The OS object holds the kernel `M`
Repo: K · Depends: M1-04 · Model: Fable 5.2
- **Do:** Move kernel state into an `Os` object behind the kernel lock. Store data shrinks to the OS handle, pid, current tid and limiter. Handlers run under the lock; the lock is released before any suspension.
- **Done when:** nothing but the VM layer reads Store data.
- **Outcome:** done on 2026-11-29.
  - **`Os` and the kernel lock (`crates/vm/src/os_instance.rs`, `os.rs`, `lib.rs`):** introduced `Os` owning `KernelState` behind a private `Mutex<KernelState>` (`Os::lock_kernel`), per-OS `MemoryBudget`, capability providers, compiled-module cache, and a leaf step-handle index (`Memory` per `pid`, `stack_pointer` per `tid`). Enabled `#![deny(clippy::await_holding_lock)]` across `wasmos-vm`.
  - **Shrunk `StoreData` & external `VmState` (`crates/vm/src/state.rs`, `session.rs`, `scheduler.rs`):** replaced `StoreState { kernel, vm }` with four-field `StoreData { os, pid, current_tid, limiter }` per arch §3.2 and moved `VmState` outside `Store`. Removed `SyscallCtx::from_active` and parameterized `finish_control_return` / `build_proc_view_for` on explicit `(pid, tid)` so resuming fibers never read stale task identity across critical sections.
  - **Lock-release before suspension (`crates/vm/src/linker.rs`, `dylink/`, `lifecycle/`):** every syscall handler step acquires `Os::lock_kernel` synchronously and drops both `MutexGuard<KernelState>` and `SliceGuestMem` before `suspend_fiber()`, `grow_on_fiber()`, module compilation, guest Wasm execution, or `tokio::select!` waits (Invariant I5). Routed `SyscallControl::{DlSym, DlClose, DlAddr}` through fiber suspension into post-step `handle_dlfcn_request` alongside `dlopen`.
  - **Verification (`crates/vm/tests/os_kernel_lock.rs`, `architecture_guards.rs`):** verified handlers run with `Os::is_kernel_locked() == true`, blocking suspensions and compute loops run with the kernel lock released, external threads can lock `Os` and signal spinning guests across epoch slices, `(pid, tid, stack_pointer)` remain isolated across `fork` and `sched_yield`, and `StoreData` has only `(os, pid, current_tid, limiter)` read exclusively by VM store/caller glue. `M2-01` is now `ready`.

### M1-07 · Shared Linker and explicit imports `S`
Repo: K · Depends: M1-04 · Model: Opus 5.5
- **Do:** Build one immutable Linker per engine. Resolve imports into an explicit list per instantiation. Move the module cache to the Host level with a byte budget.
- **Done when:** no code mutates a Linker after start-up.
- **Outcome:** done on 2026-11-29.
  - **Host-level runtime & immutable `Linker` (`crates/vm/src/host.rs`, `linker.rs`):** introduced `Host` owning the shared Wasmtime `Engine`, single immutable `Linker<StoreData>` (constructed once at start-up by `build_shared_linker` with private `register_syscalls`), optional on-disk compilation cache, epoch ticker (shut down on `Host::drop`), and Host-level `ModuleCache`. Added `WasmOs::with_host(Arc<Host>, ...)` and `WasmOs::host()` so multiple OSes share one compiled-module cache and `Linker`; removed the per-OS `module_cache` from `Os` (`os_instance.rs`) and all `&mut Linker<StoreData>` plumbing across `scheduler.rs`, `loader.rs`, `lifecycle/`, and `dylink/`.
  - **Explicit import resolution (`crates/vm/src/loader.rs`, `dylink/batch.rs`, `dylink/fork.rs`):** replaced static `Linker::allow_shadowing` / `Linker::define` / `Linker::instantiate_async` with `resolve_static_import` + `Instance::new_async(&mut store, module, &imports)`, binding `submilli.memory`, `submilli.__kernel_block`, `submilli.dyncall_*` stubs, and host `linux.SYS_*` externs from the shared immutable `&Linker<StoreData>` via `try_get_by_import`.
  - **Byte-budgeted Host LRU `ModuleCache` (`crates/vm/src/module_cache.rs`):** keyed by `(content_sha256, engine_config_hash)`, sized from `Module::image_range()` / `.text` / input bytes with a configurable byte budget (`DEFAULT_MODULE_CACHE_BYTES = 256 MiB`), O(log N) LRU eviction, concurrent compilation outside the cache lock, and `ModuleCacheStats`.
  - **Verification (`crates/vm/tests/shared_linker_host_cache.rs`, `architecture_guards.rs`):** verified `Host` / `Os` / `WasmOs` are `Send + Sync`, two OSes on one `Host` share the exact compiled `Module` (`Module::same`) and immutable `Linker` across threads, tight byte budgets evict LRU entries cleanly, static explicit imports resolve `dyncall_*` stubs (`SIGILL`) and reject unknown imports (`ENOEXEC`), and `architecture_guards.rs` bans any `Linker` mutation or `Linker::instantiate*` call after start-up across `crates/vm/src/`. `M1-08` is now `ready`.

### M1-08 · Process VMs `L`
Repo: K · Depends: M1-06, M1-07 · Model: Fable 5.2
- **Do:** Introduce the process VM: one Store per process. Spawn and exec create one; exit drops it. The scheduler loop iterates over process VMs, still on one vCPU.
- **Done when:** each live process has its own Store; a finished process leaves none behind.
- **Outcome:** done on 2026-11-29.
  - **One `Store` per `ProcessVm` (`crates/vm/src/process_vm.rs`, `os_instance.rs`, `state.rs`, `memory.rs`):** introduced `ProcessVm` owning its dedicated `wasmtime::Store<StoreData>`, `Memory`, `Module`, `DynamicProcessVm`, and per-process `ThreadVm` table + runnable-thread deque, removing the OS-wide `Store` from `SessionBootstrap` and eliminating cross-process `free_memories` / `recycle_memory_slot` pooling. `StoreData` construction/drop tracks exact live `Store` counts (`Os::live_store_count`, `Os::process_store_id`, `Os::process_vm_pids`), and `ProcessVm::drop` aborts remaining fibers, unregisters step handles, and drops `Store<StoreData>` + `StoreBudgetLimiter` so all linear-memory, table, instance, and GC reservations return immediately on exit or `execve`.
  - **Spawn, exec, fork, and teardown (`crates/vm/src/loader.rs`, `validate.rs`, `lifecycle/`, `dylink/`):** unified initial PID 1 boot, `SYS_spawn`, and `SYS_execve` onto `spawn_image_into_new_store` (`PreparedProcessVm`), building child `fork` `ProcessVm`s (static and `dylink.0`) into their own fresh `Store`s, and dropping `ProcessVm` synchronously in `finish_process` before recording `ZombieChild` so un-reaped zombies hold zero `Store`s.
  - **1-vCPU `ProcessVm` scheduler (`crates/vm/src/scheduler.rs`, `session.rs`):** refactored the scheduler loop onto `next_runnable_process_vm` + `step_process_vm` (`PostStep::Keep` / `PostStep::ProcessExited`), scheduling queued `ProcessVm`s round-robin and runnable threads round-robin within each `ProcessVm` (arch §4.2, §4.7).
  - **Verification (`crates/vm/tests/process_vms.rs`, `process_vms_sched_churn.rs`, `architecture_guards.rs`):** verified pairwise-distinct `Store`s across spawned and forked live processes, immediate `Store` and budget reclamation when processes become un-reaped zombies or `execve` after growing memory, round-robin fairness between multi-threaded and single-threaded processes, and 2,600 sequential 4-module `dylink.0` spawns (10,400 Wasm instances, exceeding Wasmtime's 10,000 single-`Store` cap) inside a 32 MiB OS budget with zero leaked `Store`s or budget bytes. `M1-09`, `M1-10`, `M1-11`, `M3-02`, and `M5-01` are now `ready`.

### M1-09 · Fork into a new Store `M`
Repo: K · Depends: M1-08 · Model: Fable 5.2
- **Do:** Build the child's VM from the parent's memory. The parent re-enters its existing instance. Port the dynamic-linking fork path.
- **Done when:** fork creates one new Store and no instance in the parent.
- **Outcome:** done on 2026-11-29.
  - **Parent in-place re-entry & per-`Store` `Instance` accounting (`crates/vm/src/process_vm.rs`, `os_instance.rs`, `lifecycle/fork.rs`):** retained each thread's `entry_instance` on `ThreadVm` so `spawn_parent_rewind_fiber` re-enters the parent's existing `_start` or `__submilli_thread_start` `Instance` directly in both static and `dylink.0` modes, creating zero `Instance`s, `Global`s, or `Func`s in `parent_vm.store`. Routed all module instantiations through `process_vm::instantiate_in_store` (`Os::process_instance_count`, `Os::total_live_instances`), and typed `build_fork_child` over an immutable `&Store<StoreData>` reference to the parent.
  - **Child `Store` memory-copy ordering & `dylink.0` fork reconstruction (`crates/vm/src/lifecycle/fork.rs`, `dylink/fork_snap.rs`, `dylink/fork.rs`):** split parent dynamic-linker state extraction into a Store-handle-free `ParentDynSnapshot`, instantiated child modules in the new `Store` *before* copying `parent_vm.memory` over `child_mem` (zeroing candidate image/DSO pages dirtied by instantiation when the parent zeroed them at runtime while leaving untouched stack/mmap pages uncommitted), and applied per-DSO `__tls_base` + `__wasm_apply_global_tls_relocs` *after* the memory copy so active data segments never clobber runtime `.data` mutations or `__wasm_apply_data_relocs` pointer relocations. Preserved `sigaltstack` inheritance, `RTLD_LOCAL` symbol scope, and undefined weak `0` `GOT.func` entries, and reclaimed dead sibling thread VMAs in multi-threaded forks.
  - **Verification (`crates/vm/tests/fork_new_store.rs`, `fork_dylink_store.rs`, `fork_threads_and_oom.rs`, `architecture_guards_vm.rs`):** verified `fork` creates exactly 1 new `Store` and 0 `Instance`s in the parent across static, `dylink.0` (including post-fork `dlopen` in the child), and worker-thread forks; verified 10,050 sequential `fork`+`wait4` cycles in one static parent `Store` succeed with `process_instance_count(1) == Some(1)`; and verified mutated/zeroed active `.data`, relocated pointers, `sigaltstack` inheritance, and `-ENOMEM` OOM rewinds.

### M1-10 · Exec builds before it destroys `M`
Repo: K · Depends: M1-08 · Model: Opus 5.5
- **Do:** Construct the new VM fully, then swap. Return errno on any failure. Preserve the signal mask. Raise `ARG_MAX` to 2 MiB and the per-argument limit to 128 KiB.
- **Done when:** exec of a bad binary or an oversized argument list returns an error to the caller.
- **Outcome:** done on 2026-11-30.
  - **Build-before-destroy `execve` (`crates/vm/src/linker.rs`, `scheduler.rs`, `lifecycle/exec_spawn.rs`, `crates/kernel/src/state.rs`):** switched `SyscallControl::Exec` from `HostTrap::ControlUnwind` to suspending the caller's fiber (`ThreadEntry::{exec_requested, exec_result}`), removing `kill_faulted_exec`. `exec_replace_process` resolves/compiles the target module and constructs the complete `PreparedProcessVm` (`Store`, linear memory, static or `dylink.0` instances/relocations, initial stack, `_start` fiber) before touching `old_proc_vm` or `KernelState`. Any guest-caused failure (missing/corrupt binary, missing `_start` or `DT_NEEDED`, unknown import, trapping relocations, `E2BIG`, or `ENOMEM`) drops the temporary `Store` and resumes the calling thread with `-errno` while keeping the old `Store`, memory, FDs, signal handlers, and sibling threads intact. On success, `old_proc_vm` is flushed and dropped before registering the new VM's step handles.
  - **Preserved signal mask & pending signals (`crates/vm/src/lifecycle/exec_spawn.rs`, `crates/kernel/src/signal/mod.rs`):** `exec_replace_process` captures the calling thread's `sig_blocked` and `sig_pending` onto the new main thread `pid`, keeps process-directed pending signals and `SignalTarget::Process(pid)` origins intact via `SignalsV2::prepare_exec` (migrating calling-thread origins to `pid` on multi-threaded worker `execve`), resets caught handlers to `SIG_DFL` while keeping `SIG_IGN`, and clears `sigaltstack`.
  - **2 MiB `ARG_MAX` and 128 KiB per-argument limit (`crates/kernel/src/mem.rs`, `syscall/spawn_exec.rs`, `crates/vm/src/loader.rs`, `dylink/mod.rs`):** enforced combined `argv` + `envp` `ARG_MAX_BYTES` (2 MiB, including string + NUL + 8-byte pointer slot) and `ARG_SINGLE_MAX_BYTES` (128 KiB) across `read_str_vec_budgeted` and `compute_arg_area_bytes`, raised `MAX_STR_VEC_LEN` to `ARG_MAX_BYTES / 8`, and replaced the fixed 16 KiB `INITIAL_STACK_RESERVE` / 1-page aux area with dynamic `aux_pages` sizing in both static and `dylink.0` loaders.
  - **Verification (`crates/vm/tests/exec_build_before_destroy.rs`, `exec_signals_and_args.rs`, `fault_boundary_lifecycle.rs`, `architecture_guards_vm.rs`, `crates/kernel/src/mem_vec.rs`):** verified all 11 failure paths (`ENOENT`, `EACCES`, `ENOEXEC`, `ENOMEM`, `E2BIG`) return `-errno` without leaking `Store`s or mutating caller state, verified signal mask/pending preservation and handler/altstack reset, verified multi-threaded worker `execve` recovery and mask preservation, and verified 128 KiB single args + ~1.33 MiB combined `argv+env` in both static and `dylink.0` targets. `M1-12` is now `ready`.

### M1-11 · Remove what one Store needed `S`
Repo: K · Depends: M1-08 · Model: Opus 5.5
- **Do:** Delete the memory slot pool and the reset-and-decommit change in the fork. Use a synchronous limiter and delete the grow-on-fiber changes. Set per-Store limits explicitly. Pool thread instances.
- **Done when:** the Wasmtime fork matches the "kept" rows of arch §15.
- **Outcome:** done on 2026-11-30.
  - **Trimmed Wasmtime patch (`patches/wasmtime-49.0.6-submilli.patch`):** removed `Memory::reset_and_decommit`, `Instance::memory_set_byte_size`, `Memory::set_local_byte_size`, `Memory::grow_on_fiber`, `Table::grow_on_fiber`, and `Table::_grow_opaque` (reverting `src/runtime/memory.rs`, `src/runtime/externals/table.rs`, `src/runtime/vm/instance.rs`, and `src/runtime/vm/memory.rs` completely to upstream 49.0.6). The remaining Wasmtime and Cranelift patches match only the kept/added rows of arch §15 (multi-fiber `Store`, `call_on_fiber` + `max_wasm_entry_depth`, and engine-safepoint signal poll).
  - **Synchronous `ResourceLimiter` & explicit per-`Store` limits (`crates/vm/src/state.rs`, `process_vm.rs`, `memory.rs`, `linker.rs`, `dylink/`, `os.rs`, `os_instance.rs`, `Cargo.toml`):** switched `StoreBudgetLimiter` from `ResourceLimiterAsync` to synchronous `ResourceLimiter` (`store.limiter(|s| s.limiter_mut())`), removed `async-trait` from `wasmos-vm`, replaced `kernel_memory_grow_on_fiber`, `kernel_memory_grow_async`, `Memory::new_async`, `Table::new_async`, and `Table::grow_async` with synchronous `Memory::new`, `Memory::grow`, `Table::new`, and `Table::grow`, and added explicit `StoreResourceLimits` (`DEFAULT_PROCESS_STORE_LIMITS`: `instances: 1_024`, `tables: 1_024`, `memories: 1`, configurable via `WasmOs::with_store_limits`).
  - **Static thread instance pooling (`crates/vm/src/process_vm.rs`, `lifecycle/threads.rs`, `loader.rs`, `lifecycle/fork.rs`):** retained per-thread `kb_global` on `ThreadVm`, recycled exited static thread `(instance, kb_global, tls_base, stack_pointer)` entries into `ProcessVm::free_thread_instances` on `abort_and_remove_thread`, and reused pooled instances in `init_static_cloned_thread` (resetting `__tls_base` when `wasm_tls == 0` and returning the entry on non-trap setup errors).
  - **Verification (`crates/vm/tests/thread_instance_pool.rs`, `store_limits_and_sync_limiter.rs`, `architecture_guards_vm.rs`):** verified 1,200 sequential static threads (>1,024 instance cap) complete with `process_instance_count(1) == Some(2)`, two 4-thread concurrent waves stabilize at `Some(5)`, exited main-thread instances recycle for later workers, explicit `StoreResourceLimits` cap concurrent static threads (`-ENOMEM` with recovery after exit) and `dylink.0` `dlopen` (`NULL` without crashing), synchronous on-fiber `mmap` growth succeeds while guest `memory.grow` returns `-1`, and `architecture_guards_vm.rs` pins the exact arch §15 patch file set.

### M1-12 · Leak gate `S`
Repo: K · Depends: M1-09, M1-10 · Model: Opus 5.5
- **Do:** Add a CI test that runs 100,000 fork-and-exec cycles in one OS and measures host memory.
- **Done when:** the test passes with host memory flat after warm-up.
- **Outcome (2026-12-03):**
  - **Host RSS query (`crates/hostmem/src/lib.rs`, `sys/{mod,unix,windows}.rs`):** added safe `wasmos_hostmem::host_rss_bytes() -> Option<u64>`, reading `VmRSS` from `/proc/self/status` on Linux and `proc_pidinfo(..., PROC_PIDTASKINFO, ...)` (`pti_resident_size`) on macOS, covered by unit tests.
  - **100,000 fork+exec leak gate (`crates/vm/tests/leak_gate.rs`):** runs 100,000 sequential `fork` → `execve` → `wait4` cycles inside one 64 MiB `Os`, alternating static children that `mmap` and fault in a 64 KiB page (exit 42) and 2-module `dylink.0` children importing `libleak.so` (exit 43) — 200,000 `wasmtime::Store`s and `hostmem::Reservation`s, 250,000 Wasm instances. Samples quiescent checkpoints every 10,000 cycles (post-warm-up baseline at 10,000), asserting `next_pid`/`next_mem_id` progress, exact zero drift across live `Store`s, Wasm instances, `hostmem` reservations/committed bytes, `MemoryBudget` bytes/VMAs, and kernel tables, flat host RSS within an 8 MiB drift bound after warm-up, and full return to zero on OS exit. A 200-cycle smoke test runs in every debug `cargo test`.
  - **CI & measurement (`.github/workflows/ci.yml`):** added the `leak-gate` release CI job running `fork_exec_100k_cycles_host_memory_stays_flat` on both `linux-x86_64` and `darwin-arm64`. Verified locally on `darwin-arm64`: 100,000 cycles completed in 33.00s with host RSS at 15.50 MiB at cycle 10,000 and flat at 16.08 MiB from cycle 20,000 through 100,000 (+0.58 MiB net delta, 0.00 MiB drift over the final 80,000 cycles).

---

## M2 — vCPUs

Goal: arch §4.

### M2-01 · Thread states and wait queues `L`
Repo: K · Depends: M1-06 · Model: Fable 5.2
- **Do:** Give threads explicit states. Replace the predicate scans over all threads with per-object wait queues. Implement the wake protocol of arch §4.3, including the "woken while running" flag.
- **Done when:** no wake path iterates over all threads; unit tests cover each ordering of wait and wake.
- **Outcome:** done on 2026-11-30.
  - **Explicit `ThreadState`, `ProcRunState`, and arch §4.3 wake protocol (`crates/kernel/src/sched/`, `state.rs`, `crates/vm/src/process_vm.rs`, `scheduler.rs`):** gave every `ThreadEntry` an explicit `ThreadState` (`Running`, `Runnable`, `Blocked`, `Stopped`, `Dead`) plus `woken_while_running` and active wait registrations (`wait_queues`, `wait_deadline`, `wait_futex_key`), and gave every `ProcessEntry` a kernel-locked `ProcRunState` (`Parked`, `Queued`, `Running { woken_while_running }`), `runnable_threads` deque, and `proc_run_queue`. Removed `WaitReason`, `KernelState::wake_matching`, and duplicate `VmState` run-queue scanning, implementing both single-phase (`block_thread`) and two-phase (`prepare_thread_wait` / `commit_thread_wait`) waiting and preserving wakeups arriving between handler unlock and fiber suspension (`woken_while_running`) as well as wakeups arriving while a process is `Stopped` (`Blocked -> Stopped`, resumed on `SIGCONT`).
  - **Per-object wait queues, futex queues, and timer deadlines (`crates/kernel/src/event.rs`, `sync.rs`, `fd/`, `net/`, `syscall/`, `crates/vm/src/session.rs`):** extended `WaitQueue` with thread waiter registration and bounded-depth cascading `epoll` wakeups, added `NetWakeQueue` (`VecDeque<(WaitQueue, u32)>` + `tokio::sync::Notify`) so sync in-store and async host TCP/UDP socket events wake only matching waiters on that socket or `epoll` instance, replaced flat `futex_waiters` with per-key `FutexTable`, added per-inode wait queues to `FileLockTable` and per-process `child_wq` for `wait4`, and indexed sleeps/timeouts in `BTreeSet<(Instant, i32)>` (`earliest_deadline` / `wake_expired_timers`).
  - **Verification (`crates/kernel/src/sched/tests.rs`, `crates/vm/tests/architecture_guards_vm.rs`):** unit-tested all six wait/wake orderings and `SIGSTOP`/`SIGCONT`/`SIGKILL`/`Dead` transitions plus per-object isolation across pipes, sockets, `wait4`, futexes, and file locks, and added a CI guard forbidding `WaitReason`, `wake_matching`, and any `KernelState::threads` iteration across `crates/kernel/src` and `crates/vm/src`. `M2-02`, `M2-04`, `M2-05`, `M5-02`, and `M5-03` are now `ready`.

### M2-02 · Run queue and VM hand-off `M`
Repo: K · Depends: M1-08, M2-01 · Model: Fable 5.2
- **Do:** Implement the three VM states (parked, queued, running) and the OS run queue.
- **Done when:** the single scheduler loop is expressed as one vCPU loop over the run queue.
- **Outcome:** done on 2026-11-30.
  - **Explicit `VmRunState` and OS-owned `OsRunQueue` (`crates/vm/src/run_queue.rs`, `os_instance.rs`, `process_vm.rs`, `crates/kernel/src/sched/mod.rs`):** removed the stack-local `VmState` table and moved `ProcessVm` ownership into `Os::sched` (`Arc<OsRunQueue>`), partitioning live `ProcessVm`s into disjoint `VmRunState::Parked`, FIFO `VmRunState::Queued`, and `VmRunState::Running` (checked out by value to at most one vCPU) states kept in lockstep with `KernelState` via engine-free `VmSchedHook` (`on_queued` / `on_unqueued_to_parked`) and `tokio::sync::Notify`, plus cancellation-safe `OsShutdownGuard` teardown.
  - **Race-free VM publication & `vcpu_loop` (`crates/vm/src/scheduler.rs`, `session.rs`, `lifecycle/`):** updated PID 1 boot, `SYS_spawn`, and `fork` to construct and initialize each child `ProcessVm` completely before registering it as `Parked` and calling `enqueue_runnable` inside one atomic `Os::lock_kernel` critical section, consolidated `finish_kernel_process` under a single lock acquisition, and expressed `run_module_with_vfs` as a single `vcpu_loop(Arc::clone(&os))` over `os.sched.next(&os)` and `os.after_step(proc_vm, tid)` (arch §4.2).
  - **Verification (`crates/kernel/src/sched/hook_tests.rs`, `crates/vm/tests/run_queue_handoff.rs`, `architecture_guards_vm.rs`):** verified `VmSchedHook` transitions across wait/wake/stop/continue/dead-thread cases, live `Parked`/`Queued`/`Running` FIFO snapshots and `SIGSTOP`/`SIGCONT` unqueue/requeue on `Os`, external thread wakeups resuming an idle `vcpu_loop` purely through `OsRunQueue`'s `Notify`, `Store`/`Os` reclamation on mid-flight task abort, and CI guards forbidding `VmState` and inline loops in `run_module_with_vfs`. `M2-03` is now `ready`.

### M2-03 · N vCPU loops `M`
Repo: K · Depends: M2-02 · Model: Fable 5.2
- **Do:** Spawn one loop per vCPU on the worker pool. Audit `Send` for everything a VM carries. Deny holding a lock across an await by lint.
- **Done when:** two CPU-bound processes in a 2-vCPU OS finish in about the time of one.
- **Outcome:** done on 2026-11-30.
  - **`Host` worker pool & `N` parallel `vcpu_loop`s (`crates/vm/src/host.rs`, `os.rs`, `os_instance.rs`, `scheduler.rs`, `run_queue.rs`, `session.rs`):** added a shared multi-threaded Tokio worker pool on `Host` (`Host::with_workers`, `Host::worker_count`, `default_worker_count`, non-blocking `shutdown_background` on `Host::drop`), added per-OS vCPU configuration and live tracking (`DEFAULT_OS_VCPUS`, `WasmOs::with_vcpus` / `vcpu_count`, `Os::vcpu_count` / `active_vcpu_count`), and updated `run_module_with_vfs` to spawn `os.vcpu_count()` `vcpu_loop` tasks onto `os.host.worker_pool()` via `JoinSet::spawn_on` with cooperative step yields (`tokio::task::yield_now`), daisy-chained run-queue wakeups, `input_rx`/timer poller hand-offs, and RFC-1857-ordered `TrackedVcpuFuture` + `VcpuTracker` teardown on PID 1 exit, `KernelBug`, or mid-flight task abort.
  - **`Send` audit & workspace `await_holding_lock` lint (`Cargo.toml`, `crates/wpkg/Cargo.toml`, `crates/kernel/src/lib.rs`, `crates/vm/src/process_vm.rs`, `scheduler.rs`):** audited all VM/kernel state and synchronous fiber callback frames (`linker.rs`, `dylink/reloc.rs`, `loader.rs`) for `Send` soundness across worker-thread migration, added compile-time `Send` / `Send + Sync` assertions across all VM/kernel types and `vcpu_loop` futures, and enforced `await_holding_lock = "deny"` and `await_holding_refcell_ref = "deny"` workspace-wide and in `wpkg`.
  - **Verification (`crates/vm/tests/vcpu_loops.rs`, `vcpu_parallel_lifecycle.rs`, `architecture_guards_vm.rs`):** verified two CPU-bound processes in a 2-vCPU OS finish in ~1.01x single-process wall time (~0.49x of a 1-vCPU OS), verified concurrent execution and `ProcessVm` `Store` migration across distinct host worker threads (`arch` E5), verified 6-vCPU overcommit on a 2-worker `Host` with 256 KiB pipe streaming plus TTY/timer poller hand-offs, verified synchronous `Store`/`Os`/budget reclamation on mid-flight 4-vCPU abort and `KernelBug` propagation, and added CI guards banning `await_holding_lock` suppressions and `!Send` interior mutability (`Rc`, `RefCell`, `Cell`). `M2-06`, `M2-07`, `M2-08`, `M2-10`, `M2-11`, `M5-05`, and `M7-01` are now `ready`.

### M2-04 · Timers and host events `M`
Repo: K · Depends: M2-01 · Model: Opus 5.5
- **Do:** Add the per-OS timer heap and its task. Route console, socket and embedder events through the kernel lock to the wait queues.
- **Done when:** no sleep or timeout is found by scanning threads.
- **Outcome:** done on 2026-12-01.
  - **Per-OS `TimerHeap`, `Clock::advance_notify`, and embedder signal routing (`crates/kernel/src/sched/timer.rs`, `sched/mod.rs`, `sched/signal.rs`, `clock.rs`, `event.rs`, `state.rs`):** replaced raw `timer_waiters` with `TimerHeap` tracking the timer task's `armed_deadline` and notifying `timer_task` via `tokio::sync::Notify` whenever an earlier deadline is inserted, an active deadline is armed while unarmed, or a `SIGSTOP`-stopped process with pending timers resumes on `SIGCONT`. Added `Clock::advance_notify()` (implemented on `FakeClock`) so deterministic virtual-clock tests advance timers without wall-clock sleeps, added `NetWakeQueue::has_pending()` and `KernelState::flush_net_wakes_count()`, and added `KernelState::apply_embedder_signal` / `apply_embedder_signal_to_pid` (routing terminal signals `SIGINT`/`SIGQUIT`/`SIGTSTP`/`SIGWINCH` to `tty.fg_pgid` when a controlling TTY is enabled and other signals to PID 1 with sender PID 0).
  - **Per-OS timer & host-event tasks and decoupled `vcpu_loop` (`crates/vm/src/events.rs`, `run_queue.rs`, `os_instance.rs`, `session.rs`, `scheduler.rs`, `error.rs`):** added dedicated per-OS worker-pool tasks (`timer_task`, `net_wake_task`, and `console_event_task` when a host input channel is attached) tracked by `VcpuTracker` and woken cleanly on `OsRunQueue::shutdown` / `shutdown_all` / PID 1 exit, added `VmInputEvent::Signal(u8)` plus direct embedder methods on `Os` (`send_event`, `send_console_input`, `resize_console`, `close_console_input`, `send_signal`, `send_signal_to_pid`), and simplified `OsRunQueue::next()` to park purely on the run-queue `Notify` (removing `wait_for_wakeup`, `drain_events_and_try_pop`, `handoff_pollers`, and `tokio::sync::Mutex` around `input_rx`).
  - **Verification (`crates/kernel/src/sched/timer.rs`, `crates/vm/tests/timers_task.rs`, `host_events_routing.rs`):** unit-tested `TimerHeap` re-arming, stopped-process filtering, `SIGCONT` timer notifications, and embedder terminal vs. PID 1 signal routing; end-to-end tested `FakeClock` multi-syscall (`nanosleep`, `ppoll`, `epoll_pwait`, `futex`) unsorted deadline re-arming, `HostClock` timer wakeups under a saturated 1-vCPU spinner, `SIGSTOP`/`SIGCONT` timer resume, console input/resize/direct-embedder & channel signals, out-of-lock `NetWakeQueue` wakeups through `net_wake_task` to `epoll_pwait`, and CI decoupling guards. `M2-09` and `M5-04` are now `ready`.

### M2-05 · Per-socket wakeups `M`
Repo: K · Depends: M2-01 · Model: Opus 5.5
- **Do:** Wake only the waiters of the socket that became ready. Fix the busy loop when polling a connected host socket. Own host socket tasks and stop them on close and on OS drop.
- **Done when:** an idle `poll` on a connected socket uses no CPU; no global network wake remains.
- **Outcome:** done on 2026-12-01.
  - **Owned host socket tasks (`crates/kernel/src/net/tasks.rs`, `provider.rs`, `host_tcp.rs`, `host_udp.rs`, `mod.rs`; `crates/vm/src/os.rs`, `os_instance.rs`, `session.rs`, `teardown.rs`):** introduced per-OS `SocketTaskRegistry` and RAII `SocketTaskHandle` owning every host TCP connect, unified TCP readiness notifier (1 task per socket instead of 2), TCP listener accept, and UDP readiness notifier task — removing all detached `tokio::spawn` calls and `Notify::notify_waiters()` stop races. Closing any socket (including mid-connect) or dropping `NetSubsystem` / tearing down `Os` (`finish_os_teardown`, `OsShutdownGuard::drop`) aborts all owned tasks immediately and releases host ports; exposed `WasmOs::with_host_net`, `Os::active_host_socket_tasks`, and `Os::net_wake_count`.
  - **Zero-CPU idle host-socket polling & per-socket interest arming (`crates/kernel/src/net/provider.rs`, `host_tcp.rs`, `host_udp.rs`, `fd/ops.rs`, `syscall/poll.rs`, `poll_mask.rs`, `event.rs`):** routed host TCP/UDP `peek`/`read`/`write`/`recv_from` through Tokio's `try_io(Interest::READABLE/WRITABLE, ...)` with direct non-blocking fallback so `WouldBlock` always clears Tokio's edge-triggered cached readiness (eliminating the post-recv busy loop), replaced unconditional `arm_socket_notifiers` with demand-driven `arm_socket_interest(sid, mask)` + `NotifierArm` (arming `READABLE` only when read/error is requested and not at EOF, and `WRITABLE` only when send-buffer backpressure cleared `POLLOUT`), notified only `POLLOUT | EPOLLWRNORM` on connect completion, coalesced consecutive identical `WaitQueue` entries in `NetWakeQueue`, and fixed `NetworkMode::Host` UDP port-0 binding to use OS-assigned ephemeral ports.
  - **Verification (`crates/kernel/src/net/tasks.rs`, `host_wake_tests.rs`, `crates/vm/tests/per_socket_wakeups.rs`):** unit- and VM-tested zero-wakeup/zero-CPU idle `ppoll` and `epoll_pwait` on connected host TCP (before and after draining `recv`) and UDP sockets, per-socket wakeup isolation across 2 vCPUs, host TCP `POLLOUT` backpressure, immediate task abort and port release on `close()` and mid-flight `Os` drop, and CI guards forbidding `wake_tx`, `arm_socket_notifiers`, and detached `tokio::spawn` in `crates/kernel/src/net/`. `M7-05` is now `ready`.

### M2-06 · Host epoch ticker and slices `S`
Repo: K · Depends: M2-03 · Model: Opus 5.5
- **Do:** One ticker per Host. Slice length is configurable. Provide the yield hook that long-running host code uses.
- **Done when:** a tight loop cannot hold a vCPU beyond one slice.
- **Outcome:** done on 2026-12-01.
  - **Single per-`Host` `EpochTicker` (`crates/vm/src/epoch.rs`, `host.rs`, `scheduler.rs`, `teardown.rs`):** extracted `EpochTicker` and `EpochRunGuard` into `crates/vm/src/epoch.rs` with one `"wasmos-epoch"` thread per `Host`, configurable tick interval (`Host::with_epoch_tick_interval`, `DEFAULT_EPOCH_TICK_INTERVAL = 2 ms`, rejecting zero with `EINVAL`), drift-free `Condvar::wait_timeout` cadence that parks with zero CPU when `active_runs == 0`, synchronized `Host::current_epoch()` / `epoch_ticker_ticks()` / `active_epoch_runs()`, synchronous `JoinHandle::join()` on `Host::drop`, and centralized epoch bumping (`Host::bump_epoch` / `Os::bump_epoch_for_shutdown`) removing all scattered `engine().increment_epoch()` calls (including the cross-OS-perturbing call in `prepare_step`).
  - **Configurable per-`Os` time slices (`crates/vm/src/epoch.rs`, `os.rs`, `os_instance.rs`, `session.rs`, `process_vm.rs`, `scheduler.rs`, `state.rs`):** added `WasmOs::with_slice_ticks`, `WasmOs::with_slice_duration`, `slice_ticks()`, and `slice_duration()` (plus `Os::slice_ticks`, `Os::slice_duration`, `DEFAULT_SLICE_TICKS = 1`, `MAX_SLICE_TICKS = 10_000`, `duration_to_slice_ticks`, `slice_ticks_to_duration`, and `EINVAL` startup validation); wired `os.slice_ticks()` into `new_process_store` (`epoch_deadline_release_task_fiber(os.slice_ticks())`) and `epoch::prepare_step` (arming both Wasmtime's `Store` deadline/release delta and `StoreData`'s slice deadline before every step).
  - **Cooperative yield hooks for long-running host code (`crates/vm/src/epoch.rs`, `linker.rs`, `run_queue.rs`, `state.rs`):** added lock-free `HostYieldHook` (`should_yield`, `remaining_ticks`, `reset_slice`, `checkpoint_with`, `force_yield_with`, `maybe_yield_async`, `Os::yield_hook`) and in-fiber `host_slice_expired` / `host_yield_if_expired` / `host_yield_now` returning `HostYieldOutcome::{Continue, Yielded { signal_pending }}` on `Caller<'_, StoreData>` (wired into `SyscallControl::Yield` and backed by lock-free `OsRunQueue::is_stopped`), ready for long-running host loops such as the M4 RV64 interpreter.
  - **Verification (`crates/vm/src/epoch_tests.rs`, `crates/vm/tests/epoch_slices.rs`):** unit- and VM-tested idle parking, shared single-ticker cadence across concurrent OSes with independent slice lengths, tight-loop preemption within one slice on a 1-vCPU OS, measurable slice scaling (`slice_ticks = 1` vs. `6`), immediate sibling-vCPU preemption on PID 1 exit under a 2-second slice, `HostYieldHook` + in-fiber `host_yield_if_expired` / `host_yield_now` preemption and `signal_pending` delivery, `EINVAL` validation, and CI guards enforcing a single `"wasmos-epoch"` spawn site, zero raw `.increment_epoch(` outside `epoch.rs`, and zero hardcoded 1-tick deadlines.

### M2-07 · Blocking host operations off the lock `M`
Repo: K · Depends: M2-03 · Model: Fable 5.2
- **Do:** Perform host file I/O outside the kernel lock: resolve under the lock, run on the blocking pool, commit under the lock.
- **Done when:** a slow host read in one process does not delay syscalls in another.
- **Outcome:** done on 2026-11-30.
  - **Cloneable `BindTable` snapshot, unified path planning & `FsAsyncQueue` (`crates/kernel/src/vfs/bind.rs`, `plan.rs`, `async_op.rs`, `mod.rs`, `state.rs`, `sched/mod.rs`, `syscall/seam.rs`, `fd/mod.rs`, `fd/locks.rs`):** switched `BindTable` to O(1)-cloneable `Arc<[BindMount]>`, unified `Vfs` path traversal with `Vfs::plan_resolve_path` / `plan_walk_segments` and `BindWalkResult::Escaped` (handling multi-hop and symlink-induced bind escapes while keeping `OverlayTmpFs`, `ProcFs`, and `DevFs` 100% synchronous), retained `BudgetGuard`s inside `HostFsResult` across async queues and `GrowMemory` stashes, pinned open-file-description IDs (`FsAsyncQueue::pinned_ofds`) across `SyscallOutcome::Block` re-entries so sibling-thread `close`/`dup2` cannot redirect or orphan an in-flight FD op, wired cleanup on `begin_syscall` / `clear_block_state` / `mark_thread_dead` / wait helpers, and eliminated redundant `HostFs::stat` calls on `close(fd)` lock cleanup and interrupted `F_SETLKW` `SEEK_END` waits.
  - **Off-thread bind-mount syscalls & VM paths (`crates/kernel/src/syscall/fs_async.rs`, `fs_async_two.rs`, `fs.rs`, `fs_open.rs`, `fs_stat.rs`, `fs_fifo.rs`, `io.rs`, `io_vec.rs`, `io_pvec.rs`, `ioctl.rs`, `mm.rs`, `spawn_async.rs`, `spawn_actions.rs`; `crates/vm/src/host.rs`, `run_queue.rs`, `os.rs`, `session.rs`, `lifecycle/`, `dylink/`):** offloaded all bind-mount path resolution and `HostFs` I/O (data I/O, `openat`, single- and two-path metadata/dir ops, `lseek`/`fcntl` `SEEK_END`, `mmap`/`msync`/`munmap` + `execve`/exit `MAP_SHARED` writeback, TOCTOU-snapshotted `execve`/`SYS_spawn` executable reads and draft file actions, PID-1 bind-mount boot + `canonicalize`, and dynamic-linker `DT_NEEDED`/`dlopen` reads) onto Tokio's blocking pool outside `os.lock_kernel()`, suspending guest fibers via `SyscallOutcome::Block` and waking through `NetWakeQueue`, with synchronous inline fallback for engine-free `SyscallHarness` tests outside Tokio. Separated `"wasmos-worker"` vs. `"wasmos-blocking"` thread names in `Host`, exposed `WasmOs::with_host_fs`, and wired `FsAsyncQueue::has_active_waiters` into `OsRunQueue::next()`.
  - **Verification (`crates/kernel/src/vfs/async_tests.rs`, `async_edge_tests.rs`, `async_race_tests.rs`, `crates/vm/tests/async_host_fs.rs`, `async_host_fs_edge.rs`, `bind_mount_reads.rs`, `architecture_guards*.rs`):** verified that zero `HostFs` calls execute on `"wasmos-worker"` threads or async callers, verified on a 1-worker, 1-vCPU `Host` that same-`ProcessVm` sibling threads and sibling processes make progress while another thread is parked in `HostFs::read_at`, verified `Os::is_kernel_locked() == false` during host reads, verified spurious `SIGUSR1` wakeups, `SIGKILL` mid-`HostFs`, sibling-thread `dup3` FD swaps, shared-OFD `f_pos_lock` serialization, concurrent `O_APPEND` atomicity, `iovec`/`symlinkat`/`utimensat`/`execve` TOCTOU snapshots, `1 MiB` budgeted write chunking, `MAP_SHARED` `munmap` VMA race protection and `msync` error propagation, `SharedBudgetGuard` retention on bind-mounted executables/DSOs, multi-hop/symlink bind escapes, `F_SETLKW` `SEEK_END` signal interruption, `close(fd)` zero-I/O, and 92 MiB bind-mount `sha256sum` plus the full workspace, `wpkg`, and conformance suites pass.

### M2-08 · CPU count the guest sees `S`
Repo: K · Depends: M2-03 · Model: Opus 5.5
- **Do:** Report the vCPU count in affinity, `/proc/cpuinfo`, `/proc/stat` and `cpu.max`. Add `--cpus` to the CLI.
- **Done when:** `nproc` prints the configured count.
- **Outcome:** done on 2026-12-01.
  - **Kernel vCPU count & affinity (`crates/kernel/src/state.rs`, `fd/mod.rs`, `syscall/sync.rs`, `syscall/dispatch.rs`, `crates/vm/src/os.rs`, `session.rs`, `scheduler.rs`):** plumbed `vcpu_count` into `KernelState` and `ProcView` (`DEFAULT_OS_VCPUS = 1`, `MAX_OS_VCPUS = 1024`), updated `SYS_sched_getaffinity` to emit multi-word little-endian masks covering `0..vcpu_count` with Linux alignment/size validation (`EINVAL` / `EFAULT` / `ESRCH`), and implemented `SYS_sched_setaffinity` online-CPU intersection validation.
  - **`/proc` and read-only synthetic `/sys` (`crates/kernel/src/vfs/dev_proc.rs`, `sysfs.rs`, `mod.rs`, `bind.rs`, `plan.rs`, `base.rs`, `overlay.rs`, `syscall/fs_open.rs`, `spawn_actions.rs`, `fs_async_two.rs`):** synthesized `N` processor stanzas in `/proc/cpuinfo` and matching aggregate + `cpu0..cpu{N-1}` lines in `/proc/stat`, added `SysFs` exposing read-only `/sys/fs/cgroup/cpu.max` (`{N * 100000} 100000`), `/sys/fs/cgroup/cgroup.controllers`, and `/sys/devices/system/cpu/{online,possible,present,cpu0..cpu{N-1}}`, and advertised `sysfs`/`cgroup2` in `/proc/mounts`, `/proc/filesystems`, `/proc/<pid>/cgroup`, and `/proc/<pid>/mountinfo`.
  - **CLI `--cpus` & verification (`crates/cli/src/args.rs`, `commands.rs`, `crates/kernel/src/syscall/sync_tests.rs`, `crates/kernel/src/vfs/sysfs.rs`, `crates/vm/tests/cpu_count.rs`, `tests/conformance/runner.py`, `suite.json`):** added `--cpus <1..=1024>` to `wasmos run`, unit- and VM-tested `nproc`, `nproc --all`, multi-word affinity masks (65/128 vCPUs), `/proc/cpuinfo`, `/proc/stat`, and read-only `/sys/fs/cgroup/cpu.max`, and added `busybox/nproc_and_cpu_visibility` (`--cpus 4`) to the conformance suite (40/40 passing).

### M2-09 · Idle and deadlock `S`
Repo: K · Depends: M2-04 · Model: Opus 5.5
- **Do:** Park idle vCPUs. Detect that no thread can ever run again and end the OS as `Deadlocked`.
- **Done when:** the stopped-child case from the review ends with a non-zero, distinct outcome.
- **Outcome:** done on 2026-12-01.
  - **Distinct `OsOutcome::Deadlocked` & CLI exit code (`crates/vm/src/error.rs`, `run_queue.rs`, `lifecycle/mod.rs`, `session.rs`, `metrics.rs`, `lib.rs`, `crates/cli/src/commands.rs`):** added `OsOutcome::{Exited(i32), Signaled(u8), Deadlocked}` and `DEADLOCK_EXIT_CODE = 125` (`docs/arch.md` §4.8, §12.3), exposed `Os::outcome()` and `RunOutput::outcome`, recorded PID 1's exit/signal outcome atomically on `finish_exited_process` and `OsOutcome::Deadlocked` atomically under `Os::lock_kernel()` on `PopAttempt::IdleDeadlock` (preventing any silent exit-0 fallback when PID 1 never exited), and updated `wasmos run` to report `wasmos: OS deadlocked` on stderr and exit `125`.
  - **Idle vCPU parking & exact external-event detection (`crates/vm/src/run_queue.rs`, `events.rs`, `metrics.rs`, `crates/kernel/src/net/mod.rs`, `host_udp.rs`):** added RAII `ParkedVcpuGuard` tracking `Os::parked_vcpu_count()` and `vcpu_parks`, eliminated spurious broadcast wakeups when a VM parks in `checkin_after_step`, closed the `console_event_task` disconnect race by clearing `has_live_input` under the kernel lock, and restricted `NetSubsystem::has_active_waiters` to sockets with real host event sources (`HostTcp`, host-published `Listening`, and `HostUdp`) so purely in-OS `AF_UNIX`/loopback IPC deadlocks are detected instead of hanging.
  - **Verification (`crates/vm/tests/idle_and_deadlock.rs`, `tests/conformance/suite.json`):** verified the stopped-child case (`SIGSTOP` + `wait4(0)` without `WUNTRACED`, plus BusyBox `sh -c '(kill -STOP $$) & wait'`) ends with `OsOutcome::Deadlocked` / exit code `125` (while `wait4(WUNTRACED)` + `SIGCONT` recovers cleanly with `Exited(0)`), verified self-`SIGSTOP`, `FUTEX_WAIT`, `AF_UNIX` `socketpair`, multi-vCPU circular pipe, and stopped-child-with-timer deadlocks, verified 4-vCPU idle parking with zero spurious wakeups/lock polling, verified live host input channel deferral until disconnect, and added `busybox/stopped_child_deadlock` (`expected_status: 125`) to the conformance suite.

### M2-10 · Concurrency tests `L`
Repo: K · Depends: M2-03 · Model: Fable 5.2
- **Do:** Stress tests under several vCPUs: parallel pipelines, races among kill, exit and wait, many short processes. Model-check the scheduler core. Add a thread-sanitizer CI job.
- **Done when:** the stress suite runs for a fixed duration in CI with no failure.
- **Outcome:** done on 2026-12-04 (completes Milestone `M2`).
  - **Concurrency race fixes (`crates/kernel/src/sched/{mod,job_control,signal}.rs`, `crates/kernel/src/syscall/process.rs`, `crates/vm/src/{run_queue,events}.rs`):** uncovered and fixed four cross-vCPU races (each preceded by a failing regression test): (1) ignored non-`SIGKILL` signals on processes with `group_exit_status.is_some()` and guarded `stop_process` so an exiting process in off-lock teardown never emits a spurious `CLD_STOPPED`; (2) consumed pending `SIGSTOP` and unmasked default-stop signals (`SIGTSTP`/`SIGTTIN`/`SIGTTOU` not waited on via `rt_sigtimedwait`) at `finish_process_step` even when the running thread transitioned to `ThreadState::Blocked` between syscall unlock and vCPU check-in; (3) woke `ppid`'s `child_wq` in `sys_setpgid` and `sys_setsid` when a child changes its `pgid` on a sibling vCPU so a parent blocked in process-group `wait4`/`waitid` returns `-ECHILD` instead of hanging; and (4) added `OsRunQueue::notify_if_idle` on embedder signal/event delivery so stopping a `Parked` timer-bearing child immediately wakes a parked vCPU to classify `OsOutcome::Deadlocked`.
  - **Exhaustive scheduler & `OsRunQueue` model checker (`crates/kernel/src/sched/{model_check,model_harness,model_wait_tests,model_lifecycle_tests}.rs`, `crates/vm/src/run_queue_tests.rs`):** built a closed-graph BFS explicit-state model checker driving the real `KernelState` + `VmSchedHook` (`Parked`/`Queued`/`Running` partition + `Notify` binary-permit/waiter FIFO) across 2 vCPUs, verifying safety invariants (run-queue partition equality, exclusive vCPU checkout, single-vCPU per-process serialization, stopped-process and timer filtering, zero stale wait-queue/futex/timer waiters, no stranded queued VMs, exact `IdleDeadlock` detection) and reverse-BFS liveness (no lost wakeup across two-phase prepare/commit, unlock-to-suspend `woken_while_running`, futex, wait queues, and timers; guaranteed `SIGKILL` termination across `SIGSTOP`/`SIGTSTP`/`SIGCONT`/`wait4(WUNTRACED)` and `SIG_IGN` auto-reap), plus 4-host-thread contention tests on `OsRunQueue`.
  - **Multi-vCPU stress suites & CI jobs (`crates/vm/tests/{concurrency_pipelines,concurrency_kill_exit_wait,concurrency_stress}.rs`, `crates/vm/tests/support/stress_progs.rs`, `scripts/tsan.supp`, `.github/workflows/ci.yml`):** added multi-vCPU stress suites covering 4x3-stage ring-buffer-wrapping pipelines (4-vCPU/4-worker and 6-vCPU/2-worker overcommit) plus BusyBox 4-stage shell pipelines, 4-family `kill`/`SIGSTOP`/`SIGCONT`/`SIGTSTP` vs `exit_group` + `wait4` races, 3-level orphan reparenting + cross-vCPU `setpgid`/`wait4(0)` + multi-threaded `exit`/`exit_group`/`SIGKILL` races, 4x5-thread concurrent `atomics_mt.wasm` lock/atomic contention, and a combined fixed-duration stress harness (`spawn` static+`dylink.0`, `fork`+`execve`, `kill`+`wait4`, `pipe2`, and TTY resize events). Added `concurrency-stress` (20s `--release` gate on Linux and macOS; measured locally at `371,930` short processes, `14.55M` kernel-lock acquisitions, `1.04M` context switches, and `560 KiB` post-warmup RSS drift in `20.02s`) and `tsan` (`-Zsanitizer=thread -Cllvm-args=-tsan-instrument-func-entry-exit=0` with `-Zbuild-std` on `ubuntu-latest`, unsuppressed across all workspace crates) to CI.

### M2-11 · Scheduler metrics `S`
Repo: K · Depends: M2-03 · Model: Opus 5.5
- **Do:** Record kernel-lock hold and wait times, run-queue length and context switches per OS.
- **Done when:** the numbers are available through the OS handle.
- **Outcome:** done on 2026-12-01.
  - **Per-OS `SchedulerMetrics` & instrumented `KernelLockGuard` (`crates/vm/src/metrics.rs`, `os_instance.rs`, `run_queue.rs`, `scheduler.rs`, `linker.rs`, `session.rs`, `lib.rs`):** added lock-free atomic `SchedulerMetricsInner` on `Os` and `Os::scheduler_metrics() -> SchedulerMetrics` (also snapshotted in `RunOutput::scheduler_metrics`). Wrapped `Os::lock_kernel()` in `!Send` `KernelLockGuard<'_>` using a `try_lock` fast path to record `kernel_lock_acquisitions`, `kernel_lock_contentions`, `kernel_lock_wait_{total,max}`, `kernel_lock_hold_{total,max}`, and mean helpers (`avg_kernel_lock_hold`, `avg_kernel_lock_wait`, `avg_contended_lock_wait`); tracked live/peak run-queue length (`run_queue_len`, `run_queue_max_len`, `running_vms`, `parked_vms`) in `OsRunQueue::queue_snapshot()`, per-vCPU dispatch/thread/process switches (`context_switches`, `thread_switches`, `process_switches`) in `vcpu_loop`, and `vcpu_parks`/`parked_vcpus`/`active_vcpus`.
  - **Verification (`crates/vm/src/metrics.rs`, `crates/vm/tests/scheduler_metrics.rs`):** unit-tested atomic accounting and zero-division-safe averages, and end-to-end tested live `Os::scheduler_metrics()` snapshots during multi-process run-queue depth (`run_queue_len == 2`, `run_queue_max_len >= 2`, `process_switches >= 4`), deterministic contended kernel-lock wait/hold measurement (`kernel_lock_contentions >= 1`, `kernel_lock_hold_max >= 10 ms`, `kernel_lock_wait_total >= 2 ms`), and single-process multi-threaded switching (`thread_switches > 0`, `process_switches == 0`). `M5-06` is now `ready`.

---

## M3 — Memory model and fork

Goal: arch §6 and §7.

### M3-01 · Address spaces as VMAs `L`
Repo: K · Depends: M1-03 · Model: Opus 5.5
- **Do:** Implement the address-space type in the kernel crate: VMA tree, `brk`, `mmap`, `munmap`, `mprotect`, `mremap`, 64 KiB pages, placement policy with the `mmap` region at or above `DYN_BASE`. Start in flat mode. Property-test it.
- **Done when:** every memory syscall goes through it; `mprotect` and `madvise` are no longer silent stubs.
- **Outcome:** done on 2026-12-01.
  - **VMA-based `AddressSpace` (`crates/kernel/src/mm/{mod,types,tree,ops,mremap_madvise,flush}.rs`, `crates/abi/src/linux.rs`, `crates/kernel/src/mem.rs`):** replaced `ProcessEntry`'s legacy `brk_pos` / `free_vmas` / `mmap_tails` / `shared_mmaps` / `unmapping_vmas` fields with a single `mm: AddressSpace` maintaining a sorted, strictly non-overlapping, maximally coalesced 64 KiB page-aligned `BTreeMap<u64, Vma>` with page 0 permanently unmapped, `VmaProt`/`VmaSharing`/`VmaFlags`/`VmaBacking` (`Anonymous`, `File` with writeback clamping and `file_writable`/`may_have_dirty`, `SharedObject`, and `Kernel` regions protecting `KernelBlock` from guest unmap/reprotect), and transient `unmapping` reservations for off-lock bind-mount `munmap` writeback. Supports both `AddressSpaceMode::Flat` (active bring-up default: contiguous linear memory, `PROT_EXEC` refused with `EACCES`, compact placement above `brk`) and `AddressSpaceMode::Sparse` (`mmap` region at or above `max(DYN_BASE, brk)`, `PROT_EXEC` permitted only `>= DYN_BASE`), plus bounded zero-heap `GuestMem::copy_within` for `mremap`.
  - **Every memory syscall & VM lifecycle caller routed through `AddressSpace` (`crates/kernel/src/syscall/{mm,mm_ops,dispatch}.rs`, `crates/vm/src/{memory,loader,session}.rs`, `dylink/`, `lifecycle/`):** wired `SYS_brk` (including shrink + zero-on-regrow), `SYS_mmap` (64 KiB alignment, `MAP_FIXED`, `MAP_FIXED_NOREPLACE`), `SYS_munmap`, `SYS_msync` (flag & coverage validation), `SYS_mprotect` (alignment, atomic gap check `ENOMEM`, `PROT_EXEC` and `O_RDONLY` `MAP_SHARED` `EACCES`, VMA split/coalesce), `SYS_madvise` (advice validation, VMA flag recording including `MADV_DONTFORK`/`MADV_WIPEONFORK` honored on `fork()`, `MADV_POPULATE_*`, and `MADV_DONTNEED` zeroing of anonymous private pages), and `SYS_mremap` (in-place shrink/grow, `MREMAP_MAYMOVE`, `MREMAP_FIXED`, `MREMAP_DONTUNMAP`), plus unified VM kernel-region allocation (`alloc_kernel_vma`) for initial images, `SYS_thread_clone` frame buffers/TLS, `dlopen`, and `dladdr`.
  - **Verification (`crates/kernel/src/mm/{tests,proptest}.rs`, `crates/kernel/src/syscall/mm_tests.rs`, `crates/vm/tests/{syscalls_mm,vma_address_space}.rs`):** added unit tests for both `Flat` and `Sparse` modes, seeded property tests comparing 4,800 randomized operations across `Flat` and `Sparse` modes against an exact per-page reference oracle plus structural VMA invariant checks after every step, end-to-end VM tests covering `brk` shrink/regrow, 64 KiB alignment, `mprotect`, `madvise`, `mremap`, `MAP_FIXED_NOREPLACE`, and `MADV_WIPEONFORK`/`MADV_DONTFORK` across `fork(2)`, and an architecture guard verifying all memory syscalls route through `AddressSpace` with legacy flat fields and `SUBPAGE_MASK` removed. `M3-06` and `M3-07` are now `ready`.

### M3-02 · `hostmem`: kernel-owned address spaces `L`
Repo: K · Depends: M1-08 · Model: Fable 5.2
- **Do:** Create the crate and its `unsafe` policy. Reserve `TASK_SIZE` per process through Wasmtime's memory-creator hook, with nothing accessible. Provide commit, protect, decommit, and the per-page permission table. Include the fork change that makes host-created memories use the creator.
- **Done when:** a process memory is a `hostmem` reservation; the crate's tests cover every range check.
- **Outcome:** done on 2026-12-01.
  - **The crate (`crates/hostmem/src/{lib,layout,reservation,backing,access,registry,error}.rs`, `sys/{mod,unix,windows}.rs`):** a `Reservation` is one host mapping laid out as `permission table | guard | data | guard`, with nothing in the data range or the guards accessible. Pages are *reserved* or *committed* with no, read, or read-write access. `commit` makes reserved pages usable and zero-filled, `protect` changes access and keeps content, `decommit` discards content and returns the pages to the host, and `check_access` is the byte-range check `GuestMem` will make before copying (M3-04). The table is one atomic byte per page and never records more access than the host grants. Backends: `mmap`/`mprotect` on Unix (decommit remaps with `MAP_FIXED`, because `MADV_DONTNEED` does not zero on macOS) and `VirtualAlloc`/`VirtualProtect`/`VirtualFree` on Windows.
  - **`unsafe` policy (`crates/hostmem/src/lib.rs`, `crates/hostmem/Cargo.toml`):** `unsafe_code` is denied crate-wide and re-allowed on three modules only (`sys`, `backing`, and `creator`). Range arithmetic and the commit/protect/decommit state machine are safe code. Every block has a `// SAFETY:` comment and holds one unsafe operation (`undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`, `unsafe_op_in_unsafe_fn`). The public API is safe, takes offsets instead of pointers, and validates every range before any host call.
  - **Engine hook and fork change (`crates/hostmem/src/creator.rs`, `patches/wasmtime-49.0.6-submilli.patch`, `crates/vm/src/{host,memory,process_vm,vm_handles}.rs`):** `HostMemoryCreator` (feature `wasmtime`) implements Wasmtime's `MemoryCreator`, so every linear memory is a reservation of `memory_reservation` (`TASK_SIZE`) bytes with a guard on both sides, in flat mode: the minimum is committed and growth commits up to the new size. The fork now passes the engine's creator to `Memory::new` (`trampoline/memory.rs`); upstream uses it only for memories a module defines. `Host` installs the creator, `allocate_process_memory` refuses a memory that is not a `TASK_SIZE` reservation, and `Os::process_address_space` / `Host::live_address_spaces` expose the result. The VM keeps only a weak handle to a process's reservation, so the `Store` stays the sole owner of the mapping (I8). The engine cache key moves to `wasmos-engine-v7` for the fork change. `scripts/apply-wasmtime-patch.py` now fails on a `vendor/` tree that predates the patch instead of silently keeping it.
  - **Verification (`crates/hostmem/src/**` unit tests, `crates/hostmem/tests/wasmtime_creator.rs`, `crates/vm/tests/{hostmem_address_space,architecture_guards_hostmem}.rs`):** every range check (alignment, overflow, bounds, already-committed, not-committed, access-denied with the first failing byte) is tested at each layer that makes it. Tests probe the protection the host really enforces, without faulting, and compare it with the table after each operation, including 400 seeded random operations against a model and a 16 GiB reservation. The engine tests fail without the fork change. End to end, a forked child and its parent each own a `TASK_SIZE` reservation (16 GiB by default, 1 GiB when configured), `mmap` commits only in the caller's reservation, and exit unmaps it; the live count returns to zero after every OS. Guards pin `unsafe` to the listed files and `Memory::new` to one call site. Run on macOS arm64 (16 KiB host pages) when written; the Linux backend runs in the existing CI jobs and a new Windows job in `ci.yml` lints and tests the crate there. `M3-03`, `M6-01`, and `M6-02` are now `ready`.

### M3-03 · Fault-safe bulk memory operations `M`
Repo: K · Depends: M3-02 · Model: Fable 5.2
- **Do:** In the Wasmtime fork, make `memory.copy`, `memory.fill` and `memory.init` consult the memory's permission table and trap, in the host calls and in the inlined small copies. Reject modules with active data segments into an imported memory. Add a test that runs every memory-touching instruction class against protected pages.
- **Done when:** the test passes on macOS and Linux with traps only, no process death.
- **Outcome:** done on 2026-12-01.
  - **Host calls (`patches/wasmtime-49.0.6-submilli.patch`, `patches/wasmtime-environ-49.0.6-submilli.patch`, `crates/hostmem/src/creator.rs`):** Wasmtime 49 compiles `memory.copy`, `memory.fill`, `memory.init` and the initialization of active data segments into two builtins, `memory_copy` and `memory_fill`, which receive raw host addresses that compiled code has already bounds-checked. Both now find the linear memory of the calling instance, defined or imported, that an address points into and ask it through a new `LinearMemory::is_accessible(offset, len, write)`; `hostmem` answers from the permission table. A refused operation traps with `MemoryOutOfBounds` before a byte is moved. An address in no linear memory (a data segment, a table, a GC array) is storage the engine owns and is not checked. To report the trap the two builtins return a flag, which is a signature change in `wasmtime-environ`, now the third vendored crate (`scripts/apply-wasmtime-patch.py`, `Cargo.toml`).
  - **Inlined copies (`patches/wasmtime-internal-cranelift-49.0.6-submilli.patch`):** a copy of at most 128 constant bytes is expanded into loads and stores that were marked as unable to trap. On a linear memory they now carry the heap trap code of a plain load or store, so a fault in any chunk is a trap. A store that faults may leave earlier chunks of the same copy written.
  - **Active data segments (`crates/vm/src/validate.rs`, `docs/abi.md` §2.1, §2.2):** the loader refuses a module that has one with `ENOEXEC`, before the engine compiles it. This turned out not to be needed for fault safety, because the engine applies an active segment through the checked builtin. It is needed for correctness: a module is instantiated into memory that is in use, for every thread and in a forked child, and an active segment would overwrite live data each time. The toolchain emits only passive segments with a guarded `__wasm_init_memory`; none of the 350 modules in the conformance packages, the 37 committed fixtures and the 598 module files in the image layers cached on the development machine has an active one. The hand-encoded test modules keep writing "these bytes at this address" and are rewritten by `crates/vm/tests/support/passive_data.rs`.
  - **Verification (`crates/vm/tests/protected_pages.rs`, `protected_pages/{bulk,ops,encode}.rs`, `abi_v2_validation.rs`, `architecture_guards_hostmem.rs`, unit tests in `validate.rs` and `creator.rs`):** 155 functions, one per instruction and width (plain, SIMD and atomic loads and stores, every atomic read-modify-write, `notify` and `wait`, and the three bulk instructions at lengths on both sides of the inline limit), each run against a read-write, a no-access, a read-only and a decommitted page of a `hostmem` reservation, with the `Store` used again after every call. Further tests cover ranges that only partly lie in a protected page, to the byte and for every chunk of the inline expansion; a protected page in the middle of a range whose ends are accessible; copies between two memories; GC arrays, which share the builtins; unchanged out-of-bounds, empty-range and overlap semantics; and active segments at instantiation. With either fork change disabled the test process dies of `SIGBUS`. The engine cache key moves to `wasmos-engine-v8`. Cost, measured in a release build on Apple silicon: a `memory.copy` that reaches the host goes from about 3 ns to about 11 ns of fixed cost and a `memory.fill` from 3 ns to 8 ns; an inlined copy costs nothing extra. Looking the memory up once per copy instead of twice saved under 1 ns and was left out. Run on macOS arm64 (16 KiB host pages) when written; Linux runs in the existing CI jobs. `M3-04` is now `ready`.

### M3-04 · Enforced protection `M`
Repo: K · Depends: M3-01, M3-03 · Model: Fable 5.2
- **Do:** Mirror VMAs into host page protection. Unmap the null page. Enforce guard pages and read-only mappings. `GuestMem` checks the permission table before every copy. Protection faults become `SIGSEGV`.
- **Done when:** a null-pointer write in a guest ends that process with `SIGSEGV`; `munmap` returns host memory.
- **Outcome:** done on 2026-12-02.
  - **The kernel owns every page (`crates/hostmem/src/creator.rs`, `crates/vm/src/{host,memory,state}.rs`):** `HostMemoryCreator::kernel_managed()` commits nothing in a `memory64`, at creation or on growth, so the size of a process memory is only the bound compiled code checks. A 32-bit memory is still committed for the engine: that is the GC heap of a `Store`, which comes from the same hook and which the engine touches from host code without asking (the first run with nothing committed died there). `allocate_process_memory` refuses a memory with a committed page and keeps the reservation in `StoreData`.
  - **VMAs mirrored into pages (`crates/kernel/src/{mem,mem_vec}.rs`, `mm/{mirror,flush}.rs`, `syscall/{mm,mm_ops}.rs`):** `GuestMem` gains `protect_pages` (give pages an access and keep what they hold) and `discard_pages` (give them back to the host). `brk`, `mmap`, `munmap`, `mprotect`, `mremap` and `madvise` call them, and `AddressSpace::mirror_range` derives the pages from the tree where an operation can be overtaken or starts from nothing. A page under no VMA holds nothing, so new mappings are zero-filled by the host and the kernel's zeroing of reused ranges is gone. `PROT_NONE` keeps content, and a `PROT_NONE` mapping that never had access costs no page. The kernel's own work ignores guest protection: writeback of a shared file mapping, the move in `mremap`, and `MADV_DONTNEED` work on `PROT_NONE` and read-only pages. A `munmap` that first has to write a bind-mounted file back takes the guest's access away at once and returns the pages when it ends.
  - **Checked access (`crates/vm/src/guest_mem.rs`, and every former user of the engine's accessors in `linker`, `loader`, `memory`, `teardown`, `dylink/`, `lifecycle/`):** `ProcMem` is the `GuestMem` of a process. It asks the reservation's permission table before every copy and takes the engine's slice for that one copy; `GuestView` does the same for a `Store` held shared. An address the table does not grant is `EFAULT`, and so is any address in the null page. A string is read page by page, so one that ends just below an unreadable page is still read. Kernel-owned regions (kernel blocks, frame buffers, thread-local storage, `dlopen`) are backed when allocated and returned when freed.
  - **Fork (`crates/vm/src/lifecycle/fork_mem.rs`):** the child is built from the page runs the parent holds, not by reading the parent end to end: backed read-write for instantiation, copied (pages the parent has at `PROT_NONE` included), then mirrored from the child's address space, which also drops `MADV_DONTFORK` mappings and the regions of threads that do not exist in the child.
  - **Faults and guards:** a protected or unmapped page traps as `MemoryOutOfBounds`, which was already `SIGSEGV` for the process (arch §3.5). A static image overflows its stack into the null page; a dynamic image now has an unmapped page below its main stack (`crates/vm/src/dylink/mod.rs`); thread stacks keep the `PROT_NONE` guard libc maps.
  - **The null page reads as zeros (`NULL_PAGE_PERM`, `docs/arch.md` §6.2, `docs/abi.md` §3):** with page 0 unmapped, `libc-test/functional/socket` died in `fcntl`. The compiler passes a null `va_list` when a variadic call has no variadic arguments, and libc reads the optional argument of `fcntl`, `ioctl` and others unconditionally, so correct programs load from address 0. Page 0 is therefore committed read-only: stores and stack overflows fault, loads read zeros, and the kernel still refuses it. Removing the loads is M3-10.
  - **Host mappings (`crates/hostmem/src/limits.rs`, `crates/vm/src/host_limits.rs`, `crates/cli/src/commands.rs`):** each run of pages with one protection is a host mapping. Neighbours with equal protection are merged by the VMA tree and by the host; a host refusal is `ENOMEM` for the guest; the CLI warns at start when `vm.max_map_count` is below one mapping per 64 KiB of the OS memory limit. That limit bounds an OS only while accounting is by extent, so M3-05 adds a limit of its own.
  - **Still flat (`docs/arch.md` §6.2):** compact placement, no `PROT_EXEC`, and accounting by extent. `munmap` returns pages to the host but not bytes to the budget until M3-05.
  - **Verification (`crates/vm/tests/{protection_faults,protection_mappings}.rs`, `architecture_guards_hostmem.rs`, `thread_instance_pool.rs`, `crates/kernel/src/syscall/{mm_mirror_tests,mm_tests}.rs`, `mm/mirror.rs`, unit tests in `creator.rs`, `limits.rs`, `host_limits.rs`, `dylink/mod.rs`):** in a forked child, a store to the null page, to a read-only mapping, to a mapping made read-only, a load or store on `PROT_NONE`, on a stack guard and on unmapped ranges, and `memory.copy` and `memory.fill` across a protected page each end the child with `SIGSEGV` while the parent reports the status and exits 0; the same access by PID 1 ends the OS as signaled with a crash report. The kernel returns `EFAULT` for the same pages in `read`, `write`, `clock_gettime` and `openat`. The committed bytes of a live process follow `mmap`, `munmap`, `PROT_NONE`, `mprotect`, `MADV_DONTNEED` and `brk` exactly, and return to the image after 1,200 threads have come and gone. Content is kept or dropped as on Linux across the same calls, `MAP_FIXED` and `mremap`; a forked child inherits content and protection; a shared mapping of a host file is written back from `PROT_NONE` pages on `munmap` and at exit. A seeded property test runs 24 sequences of 200 memory syscalls and checks the access and the content of every page after each call. Eighteen deliberate breaks of the new code (no table check, no mirroring of image, child or freed region, no discard, a writable null page, and so on) each fail a test. A guard keeps the engine's memory accessors in `guest_mem.rs`. The full conformance suite passes with 234 tests and 22 tracked failures: `libc-test/regression/sem_close-unmap` is new, a store through the null result of an unsupported `sem_open` that used to land in page 0. Cost, measured in a release build on Apple silicon with 6 million 64-byte `read` and `write` calls (busybox `dd`): the table check adds about 13 ns per call, 5% of a syscall that does nothing else. Run on macOS arm64 (16 KiB host pages) when written; Linux runs in the existing CI jobs. `M3-05`, `M3-10` and `M4-06` are now `ready`.

### M3-05 · Commit accounting and the limit policy `M`
Repo: K · Depends: M3-04 · Model: Opus 5.5
- **Do:**
  - Charge on map and release on unmap (arch §6.3).
  - Implement `oom_policy`: `KillOs` (the default) and `Fail` (arch §6.4).
  - Under `KillOs`, a charge over the limit ends the OS with outcome `OomKilled`, recording what crossed the limit and the largest consumers.
  - Return `ENOMEM` for a request that cannot fit in an empty OS, and `ENOSPC` for stored-data growth, without ending the OS.
  - Add the `oom` counter. Report the limit in `/proc/meminfo` and the cgroup-style files.
  - Move the size of a process memory to `TASK_SIZE` and placement to sparse mode (arch §6.2): the size is then only a bound, and nothing is charged for it.
  - Limit the host mappings an OS can create. Each run of pages with one protection is one, and once `PROT_NONE` mappings are free the memory limit no longer bounds them (arch §6.2, risk 8). Charge VMAs to the budget and cap them per OS, with `ENOMEM` at the cap.
- **Done when:** tests cover both policies; a memory hog ends the OS as `OomKilled` with the diagnosis attached; a request larger than the limit gets `ENOMEM` and the OS continues; budget use returns to zero after every test.
- **Outcome (2026-12-02):**
  - **Commit accounting & VMA cap (`crates/kernel/src/{oom.rs,budget.rs,mm/accounting.rs}`, `crates/kernel/src/syscall/{mm.rs,mm_ops.rs}`):** `AddressSpace` tracks per-VMA `committed: bool` and holds RAII byte + VMA-count guards (`MmAccounting`). Pages with any access (plus `NULL_PAGE_PERM` while page 0 is readable) are charged on map/upgrade and released immediately on unmap, shrink, `MADV_DONTNEED` of private anonymous `PROT_NONE` pages, or process drop; `mprotect(..., PROT_NONE)` keeps committed pages charged while fresh `PROT_NONE` mappings hold no pages and are free (only `VMA_METADATA_BYTES = 256` per VMA). Each OS enforces a per-OS VMA cap (`DEFAULT_MAX_VMAS_PER_OS = 16_384`, configurable via `WasmOs::with_max_vmas`), returning `ENOMEM` at the cap without ending the OS.
  - **Limit policy & outcomes (`crates/kernel/src/oom.rs`, `crates/vm/src/{error.rs,run_queue.rs,os_instance.rs,os.rs,scheduler.rs,session.rs}`, `crates/cli/src/{args.rs,commands.rs}`):** `OomPolicy::{KillOs, Fail}` defaults to `KillOs` (CLI `--oom-policy kill-os|fail`). Under `KillOs`, an incremental commit charge crossing `memory.max` ends the OS with `OsOutcome::OomKilled(Box<OomDiagnosis>)` (CLI exit code `137`), recording the triggering pid/process/operation/requested/used/limit bytes and largest consumers. Single requests exceeding `memory.max` fail with `ENOMEM`, and stored-data growth (`tmpfs`) fails with `ENOSPC`, without ending the OS.
  - **Guest visibility (`crates/kernel/src/vfs/{dev_proc.rs,sysfs.rs}`):** `/proc/meminfo` reports `MemTotal`, `MemFree`, `MemAvailable`, `CommitLimit`, and `Committed_AS`; read-only `/sys/fs/cgroup/{cgroup.controllers,memory.max,memory.current,memory.events}` expose the `memory` controller, limit, current usage, and `oom`/`oom_kill` counters (`Os::oom_count()`, `RunOutput::oom_count`).
  - **Sparse mode & `TASK_SIZE` bound (`crates/hostmem/src/reservation.rs`, `crates/vm/src/{guest_mem.rs,state.rs,memory.rs,loader.rs,dylink/mod.rs,lifecycle/fork.rs}`):** process `memory64` size is now `TASK_SIZE` (uncharged in `StoreBudgetLimiter`; guest `memory.grow` stays disabled) with `AddressSpaceMode::Sparse` placement at `>= DYN_BASE`. `Reservation::committed_high_water()` keeps `discard`, `set_access(None)`, and `committed_runs` O(committed high-water) rather than scanning `TASK_SIZE`.
  - **Verification:** `crates/kernel/src/syscall/mm_accounting_tests.rs`, `crates/kernel/src/mm/proptest.rs`, `crates/vm/tests/commit_accounting_oom.rs`, and `busybox/memory_cgroup_and_meminfo` in `tests/conformance/suite.json` verify both policies, `OomKilled` with diagnosis and exit code 137, `ENOMEM` on oversized requests and VMA cap, `ENOSPC` on `tmpfs`, sparse `TASK_SIZE` placement, cgroup/meminfo visibility, and zero budget/reservation leak after every test. `M5-07`, `M7-07`, and `M7-09` are now `ready`.

### M3-06 · Fork by VMA `M`
Repo: K · Depends: M3-01, M1-09 · Model: Opus 5.5
- **Do:** Copy private mappings only, after charging the budget. On failure, rewind the parent with the errno. (Mutable exported Wasm globals on static `fork` were fixed early; `protocol/shifted_globals` already passes.)
- **Done when:** a fork that cannot fit returns `ENOMEM` to the caller and the OS continues.
- **Outcome (2026-12-02):**
  - **VMA-by-VMA fork planner & private-page accounting (`crates/kernel/src/mm/{fork.rs,mod.rs,types.rs,tree.rs,accounting.rs}`):** moved `AddressSpace::clone_for_fork` into `mm/fork.rs` returning `ForkMmSnapshot` with explicit disjoint, sorted `copy_vmas` (`ForkCopyVma`), `zero_vmas` (`ForkZeroVma`), and `shared_objects` (`ForkSharedObjectVma`) lists. Added `Vma::has_private_pages()` so `VmaBacking::SharedObject` VMAs are excluded from private `committed_bytes` accounting (charged once to the shared object, only VMA metadata per mapping) and from private-page copying. `MADV_DONTFORK`, dead sibling thread regions (including a dead main thread's `KernelBlock` when a secondary thread forks), parent transient `unmapping` ranges, and uncommitted `PROT_NONE` VMAs (including `PROT_NONE` `MADV_WIPEONFORK`) are excluded from backing and copying.
  - **VMA-driven child memory clone & failure rewind (`crates/vm/src/lifecycle/{fork_mem.rs,fork.rs}`, `crates/vm/src/dylink/{fork.rs,fork_snap.rs}`, `crates/vm/src/fault.rs`):** replaced full-reservation `committed_runs` scanning and `mirror_all` gap-discarding with strictly VMA-driven `back_child_private_vmas`, `copy_private_vmas`, and `finish_child_memory` (O(VMAs + committed private pages), committing `MADV_WIPEONFORK` VMAs directly at their final protection with zero copy/discard and preserving `Errno::Enomem` on host copy failures). `snap.child_mm.charge_initial` runs before creating the child `Store` or backing any pages; `child_store` attributes `StoreBudgetLimiter` charges to `parent_pid` and surfaces `KillOs` via `classify_store_resource_error`; `set_rewind_result` on the child runs inside `build_fork_child` before allocating `child_pid` or touching `ptid_ptr`. On any `GuestFault` failure (`OomPolicy::Fail`, `max_vmas` cap under `KillOs`, or host/Store refusal), the partial child `Store` and `AddressSpace` accounting guards drop immediately and the parent rewinds with the errno while the OS continues.
  - **Verification (`crates/kernel/src/mm/fork.rs`, `crates/vm/tests/{fork_by_vma,fork_dylink_oom}.rs`):** verified kernel VMA partitioning, `SharedObject` exclusion, and zero-leak budget refusal; verified end-to-end static and dynamic (`dylink.0`) `fork` `-ENOMEM` rewind and post-`munmap` recovery under `OomPolicy::Fail`, `max_vmas` cap `-ENOMEM` recovery under default `OomPolicy::KillOs`, tight-budget `fork` skipping `MADV_DONTFORK` and 64 MiB uncommitted `PROT_NONE`, `MADV_WIPEONFORK` (RW and `PROT_NONE`), 4 GiB sparse `MAP_FIXED` copy, and exact child `hostmem` committed bytes matching `child_mm`. `M3-08` and `M3-09` are now `ready`.

### M3-07 · Lazy fork frame buffer `S`
Repo: K · Depends: M3-01 · Model: Opus 5.5
- **Do:** Allocate a thread's frame buffer at its first fork.
- **Done when:** creating a thread maps no frame buffer.
- **Outcome (2026-12-02):**
  - **Distinct `ForkFrameBuffer` VMA & lazy `sys_fork` allocation (`crates/kernel/src/mm/{types,tree}.rs`, `crates/kernel/src/syscall/{process,mm,mm_ops}.rs`):** added `KernelVmaKind::ForkFrameBuffer` (covered by `Vma::is_kernel_block` so guest `munmap`, `mprotect`, `madvise`, `mremap`, and `MAP_FIXED` refuse touching it, while `Vma::is_fork_frame_buffer` distinguishes it from per-thread `KernelBlock` VMAs). `sys_fork` now lazily plans, budget-charges, backs RW, and commits a 512 KiB `ForkFrameBuffer` VMA on a thread's first `fork` (after checking handler refusal so refused forks allocate nothing), records `ThreadEntry::frame_buf_addr`, and writes `frame_buf_start`, `frame_buf_end`, `frame_buf_top`, and `STATE_UNWINDING` into the kernel block (reusing the existing buffer and resetting `frame_buf_*` on subsequent forks, and returning `-ENOMEM`/`OomKill` with `STATE_RUNNING` if the charge fails). In `AddressSpaceMode::Sparse`, `plan_kernel_region` places kernel-internal mappings top-down from `task_size` so lazy `fork`/thread allocations never collide with or reuse freshly `munmap`ped guest addresses growing up from `DYN_BASE`.
  - **No eager frame buffers at process or thread creation (`crates/vm/src/{memory,loader,dylink/mod,lifecycle/threads,lifecycle/mod,lifecycle/fork}.rs`):** static/dynamic process startup and `SYS_thread_clone` now allocate only a 1-page (64 KiB) `KernelBlock` VMA with `frame_buf_{start,end,top} = 0` (`init_kernel_block_at`) and `ThreadEntry::frame_buf_addr = None`. `finish_single_thread` frees the exiting thread's `kb_addr` page and (if allocated) its `frame_buf_addr` independently; `snapshot_parent_for_fork` drops both dead sibling `KernelBlock` and `ForkFrameBuffer` VMAs independently.
  - **Verification (`crates/kernel/src/syscall/fork_fb_tests.rs`, `crates/vm/tests/{lazy_fork_frame_buffer,lazy_fork_frame_buffer_edge}.rs`):** verified zero `ForkFrameBuffer` VMAs and zero `frame_buf_*` fields at static/dynamic process start and across 4 live cloned threads (mapping only 4 × 64 KiB kernel blocks instead of 4 × 512 KiB), lazy 512 KiB allocation on the first `fork()` of a single worker (reused on second `fork()`, protected from guest `munmap`/`mprotect`/`MAP_FIXED`, inherited by the child while dropping all dead sibling kernel blocks, and freed when the worker exits), refused-in-handler and OOM/`VmaCap`/`EFAULT` failure cleanliness without unwinding, and full conformance suite (42/42) and workspace tests passing with zero budget/reservation leaks.

### M3-08 · Fork refusal rules `S`
Repo: K · Depends: M3-06, M0-12 · Model: Opus 5.5
- **Do:** Refuse fork inside a signal handler and under dynamic-call frames without the flag, and log the module when refusing. At load time, combine the modules' `FORK_FROM_TABLE` flags with the table slots the dynamic linker assigns, so the process's class (arch §8.7) is known before it runs and shown by `inspect`. Test fork from a non-main thread.
- **State on 2026-12-02, after M4-18:**
  - **A fork has three entries:** `linux.SYS_fork`, `linux.SYS_clone`, and `clone` through `linux.SYS__syscall`, which the kernel serves and whose callers `postlink` instruments from toolchain 0.2.11 on (`abi.md` §5.4, §8.2). All three end in `sys_fork` (`crates/kernel/src/syscall/process.rs`). Put every rule there, not on one import, and test each rule through all three.
  - **Inside a signal handler** is already refused there (`fork_refused_in_handler_mem`) and tested for `SYS_fork` (`signals/fork_in_handler`). What is left is the test through the two `clone` entries. The rule reads `sig_depth`, which a translated RISC-V executable never raises: its handlers leave nothing on the native stack, so `fork` in one works and is tested (M4-19, `abi.md` §16.5).
  - **The first row of `abi.md` §8.3 is not enforced:** a process none of whose modules has `FORK_INSTRUMENTED` gets its fork started and then runs on with the state *unwinding*. The kernel reads no header flag today; each module's header is in `ModuleCache`. Refuse with `ENOSYS`, as the table says. The same plumbing carries `FORK_FROM_TABLE` and `DYNCALL_MAY_FORK`.
  - **Translated RISC-V executables** (arch §8.12) have `FORK_INSTRUMENTED` and no other flag, no gates and no frame buffer. Their class is "fork not reachable from dynamic code"; `inspect` has to say so and not expect a `postlink` report.
  - **Not detectable, and not this issue's job:** a WebAssembly module linked before toolchain 0.2.11 that forks through `syscall(SYS_clone, …)`. It has `FORK_INSTRUMENTED` but no instrumentation at that call. It was decided not to add a header flag for it; the world rebuild removes such binaries.
- **Done when:** each case has a test; the class of a loaded process is visible.
- **Outcome (2026-12-02):**
  - **Kernel fork policy, refusal enforcement, and logging (`crates/kernel/src/fork_policy.rs`, `crates/kernel/src/state.rs`, `crates/kernel/src/signal/delivery.rs`, `crates/kernel/src/syscall/process.rs`):** added `ForkClass`, `LoadedModuleForkInfo`, `ProcessForkInfo`, `ForkRefusalReason`, `ForkRefusalRecord`, and bounded `ForkRefusalLog` (`MAX_FORK_REFUSALS_PER_OS = 64`), plus `ThreadEntry::dyncall_depth` (`enter_dyncall_frame` / `leave_dyncall_frame`) and `ProcessEntry::fork_info`. Enforced all three ABI v2 §8.3 refusal rules directly in `sys_fork` (covering `linux.SYS_fork`, `linux.SYS_clone`, `clone` through `linux.SYS__syscall`, and `SYS_clone3`): no loaded module carrying `FLAG_FORK_INSTRUMENTED`, inside a signal handler (`sig_depth != 0`), and under active dynamic-call frames (`dyncall_depth != 0`) when any loaded module lacks `FLAG_DYNCALL_MAY_FORK`. Every refusal leaves `KB_STATE = STATE_RUNNING`, allocates no frame buffer, records the offending module(s) in `KernelState::fork_refusals` (surfaced on `RunOutput::fork_refusals` and printed to stderr by `wasmos run`), and returns `-ENOSYS`. Translated `linux/riscv64` executables (`is_riscv_aot`) skip allocating a `ForkFrameBuffer` VMA in `sys_fork` (`docs/abi.md` §16.5).
  - **Load-time `TargetHeader` & dynamic-linker table-slot classification (`crates/vm/src/{state,loader,os,os_instance,session,scheduler,inspect}.rs`, `crates/vm/src/dylink/{topo,batch,mod,dlopen,dlfcn,fork_snap,fork}.rs`, `crates/vm/src/lifecycle/{exec_spawn,fork}.rs`, `crates/cli/src/{args,commands,inspect}.rs`):** plumbed `TargetHeader` flags from `ModuleCache` into `LoadedDso` and `ProcessEntry::fork_info` across PID 1 boot, `execve`, `SYS_spawn`, `fork`, `dlopen`, and `dlsym`. Combined each module's `FLAG_FORK_FROM_TABLE` with indirect-function-table slots assigned by the dynamic linker (`LoadedDso::func_slots`) right after linking (before `_start`) and on runtime `dlopen`/`dlsym`, so `Os::process_fork_info` / `Os::process_fork_class`, `WasmOs::inspect_binary` / `inspect_image_executable`, and `wasmos inspect [<image> [--exe <path>] | <binary>]` report the exact arch §8.7 fork class (`"cannot fork"`, `"fork not reachable from dynamic code"`, `"reachable, instrumented"`, `"reachable, not instrumented"`). Translated `linux/riscv64` ELF executables carry `FLAG_FORK_INSTRUMENTED` only and inspect as `"fork not reachable from dynamic code"` without expecting a `postlink` report.
  - **Verification (`crates/kernel/src/fork_policy.rs`, `crates/kernel/src/syscall/fork_refusal_tests.rs`, `crates/vm/tests/{fork_refusal_rules,fork_non_main_thread,fork_class_inspect}.rs`, `crates/cli/src/inspect.rs`):** verified all three refusal rules through all three fork entries (plus `SYS_clone3`), offending-module logging, recovery after handler/dynamic-call exit, non-main-thread fork refusals and succeeding forks across all three entries, all four static classes, dynamic `GOT.func` and runtime `dlsym` table-slot class promotion, and standalone + OCI-image CLI inspection of RISC-V ELF and Wasm fixtures. All workspace, `wpkg`, fixture, architecture-guard, and conformance (42/42) checks pass.

### M3-09 · Fork and exec conformance `M`
Repo: K, T · Depends: M3-06 · Model: Opus 5.5
- **Do:** Add the relevant `libc-test` cases, a subset of the bash test suite, and tests for `clone` and `vfork` flag combinations and `clone3`. `clone3` itself was added on 2026-12-02 (`crates/kernel/src/syscall/clone3.rs`, with unit tests and a case in the `rv64/process` fixture): it checks its arguments as Linux does and refuses with `ENOSYS` what `clone` silently ignores (`abi.md` §5.4). What is left for it here is a WebAssembly fixture, and deciding whether `clone` should refuse the same flags. `clone(CLONE_VM | CLONE_VFORK)` is a fork with a null stack and `ENOSYS` with a stack of its own. Include `syscall(SYS_clone, SIGCHLD, 0)`: it needs binaries linked with toolchain 0.2.11.
- **Done when:** they run in CI.
- **Outcome (2026-12-02):**
  - **`clone` flag policy unified with `clone3` (`crates/kernel/src/syscall/{process.rs,clone3.rs,clone_tests.rs}`, `docs/abi.md` §5.4):** decided that `SYS_clone` refuses the same unsupported flags and exit signals with `ENOSYS` rather than silently ignoring them (sharing `SERVED_CLONE_FLAGS = CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID`). `clone` accepts `SIGCHLD`, `CLONE_VFORK | SIGCHLD`, and `CLONE_VM | CLONE_VFORK | SIGCHLD` (plus TID flags) on a null stack, and refuses `CLONE_VM` without `CLONE_VFORK`, any non-null stack, any flag outside `SERVED_CLONE_FLAGS` (`CLONE_PIDFD`, `CLONE_FILES`, `CLONE_FS`, `CLONE_SIGHAND`, `CLONE_THREAD`, `CLONE_SETTLS`, namespaces, etc.), and any exit signal other than `SIGCHLD` with `ENOSYS` while leaving `KB_STATE == STATE_RUNNING` and allocating no frame buffer. Also fixed `fcntl(F_DUPFD | F_DUPFD_CLOEXEC)` in `crates/kernel/src/syscall/ioctl.rs` to return `EINVAL` when `min_fd >= RLIMIT_NOFILE` (matching Linux `fs/file.c:f_dupfd`, uncovered by Bash's `vredir6.sub`).
  - **WebAssembly `clone`/`vfork`/`clone3` fixture compiled with toolchain `0.2.11` (`crates/kernel/tests/fixtures/fork_exec/clone_vfork.{c,wasm,expected}`, `manifest.json`, `tests/conformance/suite.json`, `crates/vm/tests/clone_vfork_conformance.rs`):** exercises `vfork` (exit and `execve`), runtime-dispatched `syscall(SYS_clone, SIGCHLD, 0)` across recursive frames (importing `linux.SYS__syscall`), direct `linux.SYS_clone` and `linux.SYS_clone3` imports, `CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID`, `CLONE_VFORK | SIGCHLD` and `CLONE_VM | CLONE_VFORK | SIGCHLD` on a null stack vs `ENOSYS` with a stack, all refused `clone` flag combinations, `clone3` v0/v2/extended structs, nested fork inside a `clone3` child, and all Linux `EINVAL`/`E2BIG`/`EFAULT`/`ENOSYS` `clone3` error cases.
  - **Full CI conformance suite (`tests/conformance/{oci_overlay.py,runner.py,suite-full.json,known-failures.json,README.md}`):** updated `suite-full.json` overlays (`musl`, `busybox`, `libc-test`, `busybox-tests`) to the freshly built toolchain `0.2.11` GHCR digests (removing the 3 newly-passing `libc-test` dynamic TLS entries `tls_align_dlopen`, `tls_init_dlopen`, and `tls_get_new-dtv` from `known-failures.json`), added `ncurses` and dynamic PIE `bash` (`5.3`) overlays plus digest-pinned upstream GNU Bash 5.3 `tests/` (`bash-tests`) with clean-room `recho`/`zecho`/`xcase` helpers, and wired 20 upstream Bash 5.3 test suites (`bash-suite/*`: `arith`, `arith-for`, `braces`, `case`, `comsub`, `comsub-eof`, `comsub-posix`, `comsub2`, `coproc`, `exportfunc`, `func`, `herestr`, `invert`, `lastpipe`, `posixpipe`, `procsub`, `set-e`, `trap`, `varenv`, `vredir`) into `runner.py`.
  - **Verification:** all workspace + `wpkg` clippy and test checks, `check-fixtures.py --require-sha256-digest` (42 fixtures), offline `suite.json` (43/43 passing), and full CI `suite-full.json --strict-xpass` (259 passed, 0 failed, 19 tracked xfail, 0 xpass across `fork_exec`, `libc-test`, `busybox-suite`, and `bash-suite`) pass.

### M3-10 · No loads from the null page `S`
Repo: T, P, K · Depends: M3-04 · Model: Opus 5.5
- **Why:** a variadic call that passes no variadic argument gives the callee a null `va_list` (the WebAssembly backend passes 0 for an empty argument buffer), and libc reads the optional argument of `fcntl`, `ioctl`, `open`, `prctl`, `semctl` and `syscall` before it knows one was passed. Correct programs therefore load from address 0, and the kernel keeps the null page readable for them (arch §6.2).
- **Do:** In the toolchain, pass the address of a zeroed slot instead of null for an empty variadic buffer, or make libc read the optional argument only for the commands that have one; the first fixes third-party code too. Add a toolchain test that a variadic callee reading one argument too many does not load from page 0. Rebuild the packages. Then set `NULL_PAGE_PERM` to no access, bump the ABI minor so the kernel can tell old binaries, and correct `docs/abi.md` section 3.
- **Done when:** a load from address 0 ends the process with `SIGSEGV`, and the conformance suite passes on rebuilt packages.
- **Outcome (2026-12-02):**
  - **ABI 2.1 (`crates/abi`, tag `abi-v2.1.0`, `v0.2.11`):** bumped `wasmos-abi` to `2.1.0` (`TARGET_ABI_MINOR = 1`) so the kernel can distinguish binaries built before (`minor == 0`) and after (`minor == 1`) M3-10 while still rejecting `minor > 1` with `ENOEXEC`.
  - **Toolchain (`wasmos-pkgs/toolchain` `a3b9fd9`, release `0.2.12`):** patched `WebAssemblyTargetLowering::LowerCall` (`llvm-21.1.8-submilli.patch`) to allocate and zero a pointer-sized stack slot instead of passing `0` for empty variadic calls (covering both C/C++ `wasm64-submilli-linux-musl` and Rust `wasm64-unknown-unknown` targets); updated `wasm-ld`'s `SubmilliTargetSection` to emit `minor = 1`; pinned `abi-v2.1.0` in `postlink`, `safepoint`, and `musl`; poisoned page 0 with `0xAA` in `sigtest` and added `varargs_null_page` (direct, indirect, multi-arg, and `fcntl(1, F_GETFD)`) and `target_header_is_abi_v2_1` tests.
  - **Packages (`wasmos-pkgs/packages` `436dceb`):** bumped `toolchain.toml` to `0.2.12` (17 pinned digests), rebuilt all ABI v2 packages across waves 1–4, and published the updated ABI v2 package index to GHCR.
  - **Kernel & fixtures (`crates/kernel/src/mm/mirror.rs`, `crates/vm/tests/{protection_faults,protection_mappings}.rs`, `scripts/check-fixtures.py`, `crates/kernel/tests/fixtures/`, `tests/conformance/suite-full.json`, `docs/{abi,arch}.md`):** set `NULL_PAGE_PERM = PagePerm::NONE` (keeping page 0 uncommitted/reserved on the host so zero host bytes are charged for it), rebuilt all 38 committed `.wasm` fixtures (including `dyncall/busybox-v2.wasm`) under toolchain `0.2.12`, pinned `suite-full.json` overlays (`musl`, `ncurses`, `bash`, `busybox`, `libc-test`, `busybox-tests`) to the rebuilt GHCR digests, and updated `docs/abi.md` §3 and `docs/arch.md` §6.1–§6.2.
  - **Verification:** `protection_faults` verifies loads from `[0, 8, PAGE-8, PAGE-4]` end a child or PID 1 with `SIGSEGV` (with crash report at `0x0`) while loads at `PAGE` succeed; `protection_mappings` verifies committed host bytes equal mapped VMA bytes (page 0 uncommitted); all workspace + `wpkg` clippy and test checks, `check-fixtures.py --require-sha256-digest` (44 fixtures), offline `suite.json` (43/43), and full `suite-full.json --strict-xpass` (259 passed, 0 failed, 19 tracked xfail, 0 xpass) pass.

---

## M4 — Dynamic code (RV64)

Goal: arch §8.

### M4-01 · `rv64`: base interpreter `L`
Repo: K · Depends: none · Model: Fable 5.2
- **Do:** Create the crate: decoder and executor for RV64I and M, the resumable `run` interface, the `Bus` trait, the instruction budget. No `unsafe`.
- **Done when:** rv64ui and rv64um pass (with M4-05).
- **Outcome:** done on 2026-12-02, in `crates/rv64` (`wasmos-rv64`, no dependencies).
  - **One decoder for both ways of running RISC-V code.** The crate was not written from nothing: the RV64GC decoder of the ahead-of-time translator (M4-18) moved into it as `wasmos_rv64::decode`, and `wasmos-rv64-aot` now depends on the crate for it. The interpreter and the translator therefore accept the same instructions. Each dispatches on `decode::Op` in a match with no wildcard arm (`interp::execute`, `Lower::inst`), so an instruction added to the decoder does not compile until both give it a meaning. The translator's cache fingerprint covers the decoder's sources (`crates/rv64-aot/build.rs`).
  - **Executed so far:** RV64I and M, and `fence` / `fence.i` as no-ops. Compressed forms of those run already, because the decoder expands them. A, F, D and the CSR instructions are decoded and stop as an illegal instruction until M4-02 and M4-03; a test pins that down so the change is visible when they land.
  - **Interface (arch §8.4):** `run(&mut Cpu, &mut impl Bus, budget) -> Event`. Events: `Budget`, `Ecall` (`pc` past it), `Ebreak` (`pc` at it), `Fault` (illegal instruction, or a fetch, load or store refused by the bus, with the first refused address) and `Outside { target }`. `Outside` is one event where arch §8.4 used to list two: control went below the code base given to `Cpu::new` (`DYN_BASE`), and whether that is the return sentinel or a call to a table entry is for the binding to say (M4-07). `jalr` keeps the low bit of such a target. Faults are precise. `Cpu::instret` counts completed instructions. `Bus` is `fetch`, `load` and `store` on byte slices; an atomic compare-and-exchange is for M4-02 to add.
  - **Not here:** no decode cache (M4-12), no binding to `GuestMem` or to `dyncall` (M4-07); nothing in `wasmos-vm` uses the interpreter yet.
  - **Verification:** 30 tests in `crates/rv64/tests/` (every RV64I and M operation with edge values, the events and the state each leaves, precise faults, fetches at the edge of executable memory, small programs, and every 16-bit encoding plus 200,000 random 32-bit ones executed or refused without a panic). The upstream `riscv-tests` (commit `fbf2e99`) were built locally with Zig 0.16.0 against a ten-line user-mode environment header and run through the interpreter: all 54 of rv64ui and all 13 of rv64um pass, and so do the same tests assembled with compressed instructions and the integer part of rv64uc. Breaking `sltu` on purpose fails both that run and the crate's own tests. The binaries are not committed and nothing in CI runs them: that is M4-05.

### M4-02 · Atomics extension `S`
Repo: K · Depends: M4-01 · Model: Opus 5.5
- **Do:** `LR`/`SC` with a reservation and compare-exchange; `AMO*`. They are decoded since M4-01; what is left is executing them in `crates/rv64/src/interp/`, with the meaning the translator gives them (`crates/rv64-aot/src/lower/ops.rs`), and a compare-and-exchange on the `Bus` trait.
- **The reservation rule, since M4-20:** in a translated executable an `sc` succeeds only if no other thread of the process can have run since its `lr`. The translator drops the reservation at the entry of a function that has an `sc`, at its loop headers, after a call and after an `ecall` (`Lower::drop_reservation`, `abi.md` §16.8). The interpreter has no functions and no loop headers to attach that to. Decide here what it does instead (at the least, drop the reservation whenever it returns an `Event`), and say for which sequences the two may then differ, so that the comparison in M4-13 knows. A sequence a compiler emits must give the same result in both. Linear SUB-2595 (item 3) records the difference from Linux this rule makes, and an exact rule to move both sides to if a program needs one.
- **Done when:** rv64ua passes.
- **Outcome:** done on 2026-12-02, in `crates/rv64/src/interp/atomic.rs`.
  - **`Bus::compare_exchange(addr, old, new) -> bool`**, on 4 or 8 aligned bytes, needing read and write permission whether or not it stores; on a mismatch it copies what memory holds into `old`. It is the only new primitive: `sc` is one exchange of the reserved value, and an `amo*` a loop of them that starts from a guess of zero, so it is atomic against other threads without a read-modify-write per operation on the bus. The trait now also says that an aligned `load` or `store` of 4 or 8 bytes must not tear, which `lr` relies on and RISC-V requires anyway.
  - **Same meaning as the translator:** the reservation is an address and the sign-extended value `lr` read (`Cpu` holds it, private); `sc` compares the address, exchanges against the value narrowed to its own width, writes 1 on failure, and touches no memory without a matching reservation, so it fails rather than faults on memory it may not write. A store by the same thread that puts the value back is not noticed, as in translated code.
  - **The reservation rule (decided here):** dropped whenever `run` returns, at every `jal` that links, every `jalr`, and every taken branch or jump to an address at or below its own. arch §8.4 lists where it can then differ from translated code, for M4-13: loop headers reached without a backward jump and forward jumps into another function (translated code drops, the interpreter does not), a `jalr` inside a function (the reverse), and a budget that ends between `lr` and `sc` (one extra retry). Compiler sequences, with only a forward branch between the two, end the same in both.
  - **Misaligned** `lr`, `sc` and `amo*` stop with a new `Fault::Misaligned { addr }` (`SIGBUS`, as Linux does). Other loads and stores may still be misaligned.
  - **Verification:** 14 tests in `crates/rv64/tests/interp_atomic.rs`: every `amo*` at both widths against an independent reference on 81 operand pairs each, with the neighbouring word of a `.w` untouched; `lr`/`sc` success, a second `sc`, another address, a changed and a restored value; each place that drops the reservation and the forward branch and jump that do not; the compiler's compare-and-exchange loop; faults and permissions; and a bus with a second writer that makes an `amo` retry and an `sc` fail. The rv64ua binaries of `riscv-tests` (commit `fbf2e99`), built with Zig 0.16.0 as in M4-01, all 19 pass through the interpreter; making `amominu` signed or `sc` succeed without a reservation fails both them and the crate's tests. Not committed and not in CI: that is still M4-05.

### M4-03 · Floating point `M`
Repo: K · Depends: M4-01 · Model: Opus 5.5
- **Decided on 2026-12-02:** no SoftFloat. RISC-V code has one floating-point model, interpreted or translated: WebAssembly's, with canonical NaNs (arch §8.4, `abi.md` §12.5). Arithmetic rounds to nearest, no exception flags accrue, `fflags` / `frm` / `fcsr` hold what was written to them. The issue was size `L` for the audit and the port; it is `M` now. Linear SUB-2594 is the reminder to revisit this and to consider SoftFloat on both sides.
- **Do:**
  - *Interpreter (`crates/rv64/src/interp/`):* F and D on the host's `f32` and `f64`, with the meaning the translator gives each instruction (`crates/rv64-aot/src/lower/fp.rs`): NaN-boxed singles, `fmin` / `fmax`, sign injection, saturating conversions that obey a static rounding mode, `fclass`, comparisons. The three floating-point CSRs, any other CSR being an illegal instruction. The float registers and `fcsr` join `Cpu`. The compressed floating-point loads and stores then run too (M4-04).
  - *Canonical NaNs, on both sides:* the NaN an arithmetic instruction produces becomes the canonical one. The translator does not do this today, so `0.0 / 0.0` has the sign of the host's default NaN, which differs between x86-64 and arm64. Record what the check costs on a floating-point loop.
  - *Differential test:* the same instructions on the same operands through the interpreter and through the translator, compared bit for bit, NaNs included, on every CI host. The rv64uf and rv64ud binaries of M4-05 are a ready set of operands.
- **Done when:** rv64uf and rv64ud, built without their comparisons of the exception flags and without the cases that set a rounding mode, pass through the interpreter and through the translator; the differential test passes on all four hosts; and a translated program prints the same NaN on x86-64 and on arm64.
- **Outcome:** done on 2026-12-02, in `crates/rv64/src/interp/float.rs` and `crates/rv64-aot/src/lower/fp.rs`.
  - **Interpreter:** `Cpu` gains `f0`..`f31` as raw bits and `fcsr` (`f`, `set_f`, `fcsr`, `set_fcsr`). F and D run on the host's `f32` and `f64` with the translator's meaning: a single that is not NaN-boxed reads as the canonical NaN, `fmin` / `fmax` return the other operand for one NaN and order `-0` below `+0`, conversions to integers saturate (a NaN to the largest value) after rounding in the static mode (`rtz`, `rdn`, `rup`, `rmm`; the reserved modes and `dyn` are nearest-even, as in the translator), and every other rounding mode is ignored. `fflags`, `frm` and `fcsr` are fields of `fcsr`, the counters stay read-only, and any other CSR is an illegal instruction. `c.fld`, `c.fsd`, `c.fldsp` and `c.fsdsp` run, since the decoder already expanded them (M4-04).
  - **Canonical NaNs, on both sides:** add, subtract, multiply, divide, square root, the four fused forms, `fmin` / `fmax` of two NaNs and `fcvt.s.d` / `fcvt.d.s` write the canonical NaN (`0x7fc00000` boxed, `0x7ff8000000000000`); moves, loads, stores and sign injection keep a NaN's bits. In translated code this is a compare and a select after each of those instructions (`Lower::canonical`). Without it, rv64ud `fcvt` and rv64uf / rv64ud `fmin` fail through the translator even on arm64, and 10,476 of the differential test's results differ there. **Cost:** a loop of fused multiply-add, multiply, add, divide and square root in both precisions (`zig cc -O2`, 10^8 iterations), translated, in a release build on Apple silicon: 0.931 s before, 0.994 s after (median of five), 7%.
  - **Differential test (`crates/vm/tests/rv64_fp_differential.rs`, `rv64_fp/`):** the test writes a static RISC-V executable that executes every F and D instruction (each conversion in six rounding modes, sign injection with one register and with two, `flw` / `fsw` of unboxed values, the CSRs) on 2,304 records of operands: every pair of 48 doubles (zeros, subnormals, the extremes, infinities, NaNs of each sign, quiet and signaling, with and without a payload, halves, integer limits, seven random patterns) with a third rotated in, 45 singles likewise, three of them not boxed, and 25 integers; 119 results per record. It runs the program through the interpreter and translated under the kernel, and compares the 274,176 results bit for bit; it also checks that `0.0 / 0.0` and `sqrt(-1)` give the canonical NaN in translated code. CI runs it on the four release hosts (`rv64-other-hosts` and the workspace job). Breaking the interpreter's `fmin` zero ordering or the NaN result of `fcvt.wu` fails it, the unit tests and rv64uf / rv64ud alike.
  - **Verification:** 11 tests in `crates/rv64/tests/interp_float.rs` with values written out from the specification, and the floating-point CSRs in `interp_csr.rs`. The rv64uf and rv64ud binaries of `riscv-tests` (commit `fbf2e99`), built with Zig 0.16.0 as in M4-01 with the four comparisons of `fflags` removed from `test_macros.h`, all 23 pass through the interpreter and through the translator, also built with compressed instructions. None of them sets a dynamic rounding mode other than what `move` writes and reads back, so no case had to be left out. Run on macOS arm64; the differential test covers the other hosts in CI. Committing the binaries and running them in CI is M4-05.

### M4-04 · Compressed instructions `M`
Repo: K · Depends: M4-01 · Model: Opus 5.5
- **Do:** Decode the C extension, including reserved encodings and hints. Most of this exists: the shared decoder expands compressed instructions (M4-18, M4-01), and the integer ones run. Left: a check of the reserved encodings and hints against the specification. The floating-point loads and stores run since M4-03.
- **Done when:** rv64uc passes.
- **Outcome:** done on 2026-12-02. The decoder needed no change: every 16-bit encoding already decoded as the specification says.
  - **Checked against the specification:** `crates/rv64/tests/decode_compressed.rs` holds the C extension's table for RV64, written from the specification and not from the decoder: for each of the 49,152 16-bit encodings, the 32-bit instruction it expands to, or that it is reserved. Each compressed instruction must decode to what its expansion decodes to (operation, width, immediate and the register fields it uses), and each of the 2,409 reserved encodings (all-zero and the rest of `c.addi4spn` with a zero immediate, quadrant 0 `funct3 = 100`, `c.addiw` / `c.lwsp` / `c.ldsp` with `rd = 0`, `c.addi16sp` and `c.lui` with a zero immediate, the two unused `c.subw` / `c.addw` slots, `c.jr x0`) to `Op::Illegal`, which the interpreter stops on as an illegal instruction with nothing changed. The encodings Zcb, Zcmp and Zcmt give a meaning to stay reserved, since RV64GC has none of them (M4-24).
  - **HINTs** are not reserved: each of the 394 in the specification's table (`c.nop` with an immediate, `c.addi`, `c.li`, `c.lui`, `c.slli`, `c.mv` and `c.add` with `rd = 0`, `c.addi` with a zero immediate, shifts by zero) decodes to the instruction it expands to, which writes `x0` or leaves its register as it was. A test runs each and checks that only `pc` moves. The translator shares the decoder, so both run the same instructions and refuse the same ones.
  - **Verification:** the three tests above, and five deliberate breaks of `decode/compressed.rs` (an immediate scrambled, `c.subw` decoded as `sub`, three reserved encodings accepted) each fail them; rv64uc notices only the first two, because it runs no reserved encoding. `rv64uc-rvc` of `riscv-tests` (commit `fbf2e99`), built with Zig 0.16.0 as in M4-01, passes through the interpreter and translated under the kernel; an expected value changed on purpose fails both with its test number. It has no floating-point case; `c.fld`, `c.fsd`, `c.fldsp` and `c.fsdsp` are covered by the table and by `interp_float.rs` (M4-03). Committing the binary and running it in CI is M4-05.

### M4-05 · Conformance harness `M`
Repo: K · Depends: M4-01 · Model: Opus 5.5
- **Do:** Build `riscv-tests` against a user-mode environment, commit the binaries, and run them in CI through a minimal `Bus`. M4-01 did this by hand and found it small: Zig's bundled clang assembles the tests for `riscv64-freestanding`, the environment is a header that ends a test with `exit(0)` or `exit(test number)`, and the runner loads the `PT_LOAD` segments into one block of memory. Run the same binaries through the translator as well (M4-24 asks for that).
- **Done when:** the gate is required for merges that touch `rv64`.
- **Outcome:** done on 2026-12-04.
  - **Committed binaries (`crates/rv64/tests/riscv-tests/`):** all 110 user-mode RV64GC binaries from upstream `riscv-tests` (`fbf2e99730936310d54ed356467d2178d05d3328`) — `rv64ui` (54), `rv64um` (13), `rv64ua` (19), `rv64uf` (11), `rv64ud` (12), and `rv64uc` (1) — built reproducibly with Zig 0.16.0 via `build.py` against `env/riscv_test.h` (`SYS_exit` 93 with 0 on pass or `TESTNUM` on failure) and `env/link.ld` (`.text` at `0x10000`, above `MIN_IMAGE_START`). Assembled with `-mcpu=baseline_rv64-c` (`rv64g`, matching upstream `isa/Makefile` so 32-bit instructions stay uncompressed while `rv64uc/rvc.S` enables `.option rvc` explicitly), with the four `fflags` comparisons stripped from `test_macros.h` (M4-03, `docs/arch.md` §8.4). Total size 780.7 KiB, pinned by SHA-256 and byte size in `manifest.json`.
  - **Interpreter runner (`crates/rv64/tests/riscv_tests.rs`):** parses ELF64 `PT_LOAD` segments directly with zero dependencies, loads them into `common::Ram`, and runs all 110 binaries through both `run` and `run_cached` (~0.01 s total), plus a mutated-binary check verifying non-zero `TESTNUM` reporting.
  - **Translator runner (`crates/vm/tests/rv64_riscv_tests.rs`):** translates and executes the same binaries under `WasmOs` (~2.4 s total): all 109 static binaries pass (`rv64ui/fence_i` executes self-modified instructions in `.data` and is verified to terminate cleanly as a guest signal without crashing the host, while the interpreter runs it in full), alongside a mutated-binary check and exact `manifest.json` verification.
  - **CI & guards (`.github/workflows/ci.yml`, `crates/vm/tests/architecture_guards.rs`):** `kernel` (`linux-x86_64`, `darwin-arm64`) runs both runners via `cargo test --workspace --all-targets`; `rv64-other-hosts` (`linux-arm64`, `windows-x86_64`) runs `cargo test -p wasmos-rv64 -p wasmos-rv64-aot` and now also `--test rv64_riscv_tests`, pinned in `architecture_guards.rs`.
  - **Verification:** deliberate `Sltu` breaks in `crates/rv64/src/interp/mod.rs` and `crates/rv64-aot/src/lower/ops.rs` fail `riscv_tests::rv64ui` (`rv64ui/sltu` at `TESTNUM=35` in both `run` and `run_cached`) and `rv64_riscv_tests::rv64ui_translated` (`rv64ui/sltiu` status 6, `rv64ui/sltu` status 35). `M4-13` is now `ready`.

### M4-06 · Executable mappings and identification `S`
Repo: K · Depends: M3-04 · Model: Opus 5.5
- **Do:** Allow `PROT_EXEC` only at or above `DYN_BASE`. Add the execute bit to the permission table. Implement `riscv_flush_icache` and `riscv_hwprobe`, `AT_HWCAP`, and the `isa` line.
- **Done when:** the values in arch §8.9 are observable from a guest.
- **Outcome:** done on 2026-12-02. Much was there already: `mmap` and `mprotect` refused `PROT_EXEC` below `DYN_BASE` with `EACCES` (M3-02), `AT_HWCAP` was `0x112D`, and `riscv_flush_icache` checked its flags. What was missing:
  - **The execute bit (`wasmos-hostmem`, arch §6.2):** `PERM_EXEC` in the permission table, set by `Reservation::set_exec` and checked by `Reservation::check_exec`. It is guest metadata only: the host never maps guest memory executable, so it is not part of `Access` and needs read access, which `set_exec` checks. `protect` keeps it while a page stays readable and clears it with the last access; `decommit` clears it. In the kernel, `PagePerm` gains `exec` (`RX`, `RWX`), which `From<VmaProt>` sets for an executable mapping, so every path that mirrors the address space (`mmap`, `mprotect`, `mremap`, a forked child) carries it; `ProcMem::protect_pages` records it. `GuestMem::check_exec` is the check M4-07 makes before fetching an instruction: `ProcMem` and `VecGuestMem` answer it from their pages, and a memory without protection has no executable page.
  - **`riscv_hwprobe`** (`crates/kernel/src/syscall/riscv.rs`, which `riscv_flush_icache` moved to as well): IMA, F, D and C, nothing optional, the `time` CSR at 1 GHz and `TASK_SIZE` − 1 as the highest address; an unknown key reads back as −1. Any CPU set that names an online CPU gets the answers; `RISCV_HWPROBE_WHICH_CPUS` is `EINVAL`, as before Linux 6.9. The table is in `abi.md` §12.5.
  - **`/proc/cpuinfo`** has `isa : rv64imafdc_zicsr_zifencei` for each CPU (`wasmos_abi::RV64_ISA`).
  - **Verification:** `crates/vm/tests/rv64_identification.rs` runs a guest that calls both syscalls, maps `PROT_EXEC` at `DYN_BASE`, is refused it at 8 MiB by `mmap` and on its image by `mprotect`, and reads `/proc/cpuinfo`; and a guest that maps code, makes part of it writable and forks, while the test reads the permission table of the parent and of the child (`Os::process_executable`). Unit tests in `reservation_exec_tests.rs` (the bit across commit, protect, decommit, and the host still granting only read or read-write), `mm/mirror.rs` (W^X flips, `PROT_NONE`, `munmap`), `syscall/riscv_tests.rs` and `vfs/sysfs.rs`. `abi_v2_validation.rs` expected `ENOSYS` from `riscv_hwprobe` and now expects 0. Leaving out the bit in `ProcMem::protect_pages` fails the VM test. Nothing executes from those pages yet: M4-07 is now `ready`.

### M4-07 · Dynamic-call binding `M`
Repo: K · Depends: M4-01, M4-06, M0-12 · Model: Fable 5.2
- **Do:** Bind `submilli.dyncall_<sig>` imports to the interpreter with the bridging convention, the return sentinel, and the nesting cap (abi §12.2, §12.3). A `jalr` target below `DYN_BASE` keeps its low bit.
- **Done when:** a guest test writes RV64 code into an executable mapping and calls it with integer and floating-point arguments.
- **Outcome:** done on 2026-12-02, in `crates/vm/src/dyncall/`. `wasmos-vm` now depends on `wasmos-rv64`.
  - **The binding (`mod.rs`):** the three places that resolve imports (`loader.rs`, `dylink/batch.rs`, `dylink/fork.rs`) give each `submilli.dyncall_<sig>` import a host function made for its type, in place of the stub that raised `SIGILL`. The type decides the bridge, not the name; a type with no bridge keeps the `SIGILL`. A call builds a hart, calls `wasmos_rv64::run` in a loop, and returns `a0` or `fa0` when the code jumps to the sentinel. Two rules the specification did not have are in abi §12.1 now: a target below `DYN_BASE` is `SIGSEGV`, and the low bit of a target is dropped, as `jalr` does.
  - **The bridge (`bridge.rs`, no engine types):** `Signature::new` gives each parameter a register or a stack slot, once per import; `enter` builds the hart and the bytes of the stack parameters, `leave` reads the result. M4-08 needs the same assignment in the other direction.
  - **abi §12.2 corrected.** It sent every parameter beyond eight of a kind to the stack, and said in the next paragraph that scalar prototypes follow LP64D. LP64D passes a floating-point parameter in an integer register once `fa0`–`fa7` are used, and code from a riscv64 code generator expects it there, so that is what the bridge does. Also written down: a stack slot holds what a register would (sign-extended, NaN-boxed), a 32-bit result is the low half of `a0`, and an `f32` result that is not NaN-boxed is the canonical NaN.
  - **Memory (`bus.rs`):** the interpreter's `Bus` on `ProcMem`, so every fetch, load and store asks the permission table. `ProcMem::fetch_into` is the fetch, checked against the execute bit of M4-06. There is no permission cache: arch §8.4 had one, and it is left to the decode cache (M4-12), which has a benchmark to justify it. `compare_exchange` is a read, a comparison and a write, which is one step while the threads of a process do not run in parallel; M6-02 has to replace it for shared mappings.
  - **The nesting cap:** each activation is counted in `ThreadEntry::dyncall_depth`, the count `fork` already refuses on (M3-08), and released on every way out. More than 128, the cap on host-to-Wasm entries (arch §3.6), is `SIGSEGV`. Nothing can nest before M4-08, so the test puts the frames below the guest's own.
  - **Preemption, ahead of M4-09:** the loop gives `run` a budget of 16,384 instructions and calls `host_yield_if_expired` each time it is spent. Without that a guest holds a vCPU for ever with `j .` (invariant I1). Left for M4-09: running signal handlers at those yields.
  - **What ends the process:** an illegal instruction (`SIGILL`), a refused fetch, load or store (`SIGSEGV`), a misaligned atomic (`SIGBUS`), `ebreak` (`SIGTRAP`), a jump to 0 (`SIGSEGV`). These are a new `HostTrap::Rv64Fault`; the crash report says what the code did and at which `pc`, and has the refused address. A call to a table entry and an `ecall` are `SIGILL` until M4-08.
  - **Verification:** 10 unit tests (`dyncall::bridge`, `dyncall`), and 14 guest tests in `crates/vm/tests/rv64_dyncall_calls.rs` and `rv64_dyncall_faults.rs`. The guests are hand-assembled ABI v2 modules that map a page, copy RV64 instruction words into it, make it executable and call them through `submilli.dyncall_<sig>` imports, as a gate does.
    - **Calls:** integer and floating-point arguments and results of every type, mixed (`d_idfj`); ten integers, of which two are on the stack; ten doubles, of which two are in `a0` and `a1`; a seventeenth parameter of each kind after eight integers and eight doubles, in the first stack slot; the state at entry; loads, stores, `amoadd.d`, a compressed instruction and `rdtime`; a loop of three million instructions.
    - **Faults:** each signal above with its address, a fetch from a page without the execute bit and after `mprotect` took it away, a store to the code's own page, an access that straddles a page, the cap at 128 frames and the count after a return, and a child that spins in `j .` until its parent's `SIGKILL` ends it.
    - **13 deliberate breaks, each caught:** an `i32` zero-extended; an `f32` not boxed; the ninth float sent to the stack; the low bit of the target kept; `sp` not aligned; an `f32` result not unboxed; a frame never left; no cap; a target below `DYN_BASE` accepted; a fetch that does not ask for the execute bit; a compare-exchange that always stores; a fault that reports the start of the access; no yield on the budget (the kill test hangs).
    - **A C program**, built by hand with a local toolchain and not committed (no fixture can be rebuilt until the toolchain release with `postlink` gates is pinned): it `mmap`s a page, writes three functions, and calls them through function pointers, one of them as the comparator of `qsort`. It prints the right results, so real gates in libc reach the binding.
    - **Changed expectation:** the committed gate fixture (`dyncall.wasm`, M0-12) calls a target above `DYN_BASE` that is not mapped. That was `SIGILL` from the stub and is `SIGSEGV` from the interpreter now.
    - **Speed, measured once:** the three-million-instruction loop takes under 60 ms in a release build on macOS arm64 with module compilation included, so a budget is at most a third of a millisecond. A debug build is about 25 times slower and overruns a 2 ms slice by a few milliseconds.
    - **CI:** `rv64_dyncall_calls` joins the tests the other release hosts run (`rv64-other-hosts`). Run here on macOS arm64 only.

### M4-08 · Calls out and `ecall` `M`
Repo: K · Depends: M4-07 · Model: Fable 5.2
- **Do:** Call Wasm table entries from RV64 code by signature. Route `ecall` through the syscall path.
- **Where it goes, since M4-07:** `crates/vm/src/dyncall/mod.rs` turns `Event::Outside` with any target but the sentinel, and `Event::Ecall`, into `SIGILL` (`stop`). The parameters of a table entry are where `bridge::Signature` puts them; it needs the reverse of `enter` and `leave`. A call out is a nested entry into Wasm, which the engine caps at 128 (`set_max_wasm_entry_depth`), and the interpreter frame above it is already counted in `dyncall_depth`.
- **Fork before M4-10:** with a call out or an `ecall`, `fork` becomes reachable under an interpreter frame. The kernel refuses it without `DYNCALL_MAY_FORK` (M3-08) and allows it with the flag, but nothing saves the hart until M4-10. Refuse it in both cases until then.
- **Done when:** RV64 code calls a libc function and issues a blocking syscall.
- **Outcome:** done on 2026-12-02, in `crates/vm/src/dyncall/`.
  - **Calls out (`callout.rs`):** a jump to a value below `DYN_BASE` other than 0 and the sentinel calls that function-table entry. The entry's own type gives a `bridge::Signature`, and `Signature::arguments` and `set_result` are the reverse of `enter` and `leave`. The callee runs as a nested entry on the same fiber (`Func::call_on_fiber`), with the thread's `__stack_pointer` at the code's `sp` rounded down to 16 and put back afterwards. The hart then continues at `ra` as a `ret` would, so a jump that left the sentinel there is a tail call. An empty slot or an index beyond the table is `SIGSEGV`, a signature without a bridge `SIGILL`, unreadable stack parameters `SIGSEGV`.
  - **Which table:** a position-independent module imports its table, so the two places that resolve imports for one (`dylink/batch.rs`, `dylink/fork.rs`) bind its gate imports with the table of the process. A statically linked module exports it (abi §2.5), and the binding takes the export of the module that called the gate, which for a thread is that thread's own instance.
  - **`ecall` (`mod.rs`):** `a7` and `a0`–`a5` go to `linker::run_syscall` with the handler `SYS__syscall` would pick, so blocking, `exit` and the rest are the existing path. The stack pointer the kernel sees is the hart's, which only `sigaltstack` reads.
  - **Decided here, and written into abi §12.2–§12.4:**
    - A 32-bit argument of a call out is the low half of its register or slot, whatever is above it. LP64D leaves the upper half of a single in an integer register undefined, so nothing stricter can be asked of a code generator.
    - The number of a system call is all of `a7`; one that does not fit the table is `ENOSYS`, not its low half.
    - The restart code becomes `-EINTR`. The handler has to run before the call is made again, and no handler runs inside RV64 code before M4-09; made again without it the call would return the restart code for ever.
    - A `jal` or a branch that lands below `DYN_BASE` is a call of that table entry too. The interpreter reports any such program counter the same way, and the specification named only `jalr`.
  - **`fork`:** the kernel refuses it while a thread has interpreter frames, also when every module has `DYNCALL_MAY_FORK`, with the new reason `ForkRefusalReason::DyncallFramesNotSaved` (`crates/kernel/src/fork_policy.rs`). Two tests of M3-08 expected the fork with the flag to go through under frames that the test itself had counted; they now expect the refusal, and M4-10 turns them back.
  - **Preemption:** the budget of 16,384 instructions now lasts across events instead of starting again at each one, and a call out or an `ecall` takes 256 from it. Without the first, `ecall; j -4` never reached the end of a budget and kept its vCPU for ever (invariant I1). The second keeps the time between two looks at the slice near what it is for plain instructions: an exit costs far more than one, and without the charge a budget could hold 8,000 system calls.
  - **Nesting:** each call out is one more host-to-Wasm entry, and each call back in one more interpreter frame. Both are capped at 128 (arch §3.6), so code and a function that call each other without end are `SIGSEGV`; a hundred levels of each return.
  - **Verification:** 5 new unit tests (`dyncall::bridge`, `dyncall::callout`, `dyncall`), and 16 guest tests in `crates/vm/tests/rv64_dyncall_out.rs`, `rv64_dyncall_ecall.rs` and `rv64_dyncall_dylink.rs`, hand-assembled as in M4-07.
    - **Calls out:** integers and floats of every type from the registers, with a 32-bit argument whose upper half is not its sign extension and a single that is not boxed; parameters from the stack; the callee's `__stack_pointer` at the code's `sp` and, for an `sp` that is not a multiple of 16, 8 below it; `s0` and `s11` kept across a call; the `__stack_pointer` of the code's caller unchanged afterwards; a tail call; a function pointer handed through RV64 code and called back; a hundred levels of mutual recursion, and recursion without end; an empty slot, an index beyond the table, a module without a table, a function with two results, stack parameters in unmapped memory, a trap in the callee.
    - **System calls:** `write`, `getpid`, six arguments to `mmap`, an unknown number and one above 32 bits; `nanosleep` for 30 ms, and a `read` of a pipe that blocks until another process writes; `exit_group`; `sigaltstack` with `sp` inside and outside the alternate stack; a `read` of an empty pipe with a signal pending whose handler has `SA_RESTART`, which gives the import the restart code and the `ecall` `-EINTR`; `clone` by `ecall` and `SYS_fork` from a called function, each with and without `DYNCALL_MAY_FORK`; a loop around an `ecall`, and one of calls out, ended by `SIGKILL`.
    - **A dynamically linked process:** the program and its forked child each call a function of a shared library through RV64 code, by its `GOT.func` slot.
    - **20 deliberate breaks, 19 caught:** the budget started again at every event (the kill test hangs); the restart code passed on; `sp` not given to the syscall; the number cut to 32 bits; the arguments one register off; `__stack_pointer` not set, not put back, not rounded; the result not extended; a single result not boxed; a single argument not unboxed; no stack parameters; stack slots in the wrong order; the bound table ignored; either `dylink` binding without its table; `fork` allowed with the flag; the low bit of `ra` kept; an empty slot called. **Not caught:** no charge for a call out. The loop of calls out is still preempted, because the callee is WebAssembly and has the engine's own check at its entry. No test pins the charge of 256.
    - **A C program**, built by hand with a local toolchain and not committed, as in M4-07: `strlen` and `puts` called through a function pointer that goes through RV64 code, `qsort` with an RV64 comparator that calls a C function back, and `nanosleep`, a `read` of standard input, `getpid` and `write` by `ecall`. It prints the right results, so real gates and real libc functions reach both paths. This is the "done when".
    - **Changed expectations:** the two assertions of M4-07 that a call to a table entry and an `ecall` are `SIGILL`, and the two M3-08 tests named above.
    - **CI:** `rv64_dyncall_out` joins the tests the other release hosts run (`rv64-other-hosts`). Run here on macOS arm64 only.

### M4-09 · Preemption and signals in the interpreter `S`
Repo: K · Depends: M4-08, M0-11 · Model: Opus 5.5
- **Do:** Deliver pending signals at yields and after `ecall`. The yield on the instruction budget exists since M4-07, and a signal that terminates already takes effect there; `host_yield_if_expired` returns `signal_pending`, which the loop in `crates/vm/src/dyncall/mod.rs` ignores so far.
- **Since M4-08:** `dyncall::ecall` turns the restart code into `-EINTR`. With handlers delivered that becomes: poll, then make the call again; its arguments are still in `a1`–`a7`, and only `a0` has to be kept. The poll is an ordinary nested call (`Func::call_on_fiber`, as in `callout.rs`), of an export of the module that has libc, not of a table entry. `crates/vm/tests/rv64_dyncall_ecall.rs` has the test that expects `-EINTR` today.
- **Done when:** a tight RV64 loop is preempted and interrupted by a signal handler.
- **Outcome:** done on 2026-12-03, in `crates/vm/src/dyncall/signals.rs`.
  - **Where handlers run:** at a yield on the instruction budget when the slice the thread resumes in reports `signal_pending`, and after every `ecall` when `signal_pending` in the kernel block is set, which is what libc's syscall epilogue reads. The kernel calls `__submilli_signal_poll` there as a nested call on the fiber, with `__stack_pointer` at the hart's `sp` rounded down to 16 and put back afterwards. That is `callout::call_below`, which calls out now share. The signal frame goes below the code's stack, and the alternate stack is chosen by the code's `sp`, as `sigaltstack` already reported it. The hart is not in the frame and does not change.
  - **Which poll:** the export of the module that called the gate, which in a statically linked program is the calling thread's own instance. A position-independent module only imports the poll, so in a dynamically linked process `ProcessVm::new` looks up libc's once (`DynamicProcessVm::signal_poll`) and keeps it among the process's handles (`Os::process_signal_poll`). A program with neither runs no handler inside RV64 code, as before.
  - **Restart:** an `ecall` that returns the restart code polls and is made again with the number and the arguments it started with, as libc's wrapper does. Only a program without a poll still turns the restart code into `-EINTR`.
  - **The engine's own poll request** is left set across the yield. It is used up by the epoch check at the entry of `__submilli_signal_poll`, which the engine never polls from, so nothing is delivered twice. Clearing it instead would leave the epoch deadline at 0 and release the fiber at the next safepoint.
  - **Verification:** 4 new guest tests, in `crates/vm/tests/rv64_dyncall_signals.rs` and `rv64_dyncall_dylink.rs`, with a hand-written poll that does what libc's does (`rv64_dyncall::with_signal_poll`).
    - **The "done when":** RV64 code spins on a flag with `ld` and `beqz`, with no call out and no `ecall`, until a child signals its parent 20 ms in. The handler runs at a yield and the loop returns 1. Should it not, the child kills its parent after 5 s, so the test fails instead of hanging.
    - A `kill` by `ecall` is handled before the next instruction. The handler runs on a frame below the code's own stack, not the caller's, and the caller's `__stack_pointer` is the same afterwards.
    - A `read` of an empty pipe by `ecall`, with the signal already pending: with `SA_RESTART` the handler writes to the pipe and the call made again returns its 8 bytes. Without it the call returns `-EINTR` after the handler has run.
    - In a dynamically linked process, the poll and the handler of a shared library run for RV64 code that the program called.
    - **Changed expectation:** the M4-08 test that expected `-EINTR` for the restart code now covers a module without a poll, and passes unchanged under its new name.
    - **6 deliberate breaks, each caught:** no delivery at a yield (the loop test fails after 5 s); no poll after an `ecall`; no restart; a restart that reads `a0` again; the poll run on the caller's stack; no poll kept for a dynamically linked process.
    - **A C program**, built by hand with the local toolchain and not committed, as in M4-07, with the real libc's poll. An `SA_SIGINFO` handler interrupts the spin loop and sees its `siginfo`. A signal sent by a child 30 ms into a blocked `read` by `ecall` restarts the call with `SA_RESTART`, which then returns what the handler wrote, and gives `-EINTR` without it.
    - **Checks:** clippy, the workspace tests, the fixture check, the build, and the default conformance suite (43 passed) all pass. Run on macOS arm64. `rv64_dyncall_signals` joins the tests the other release hosts run (`rv64-other-hosts`).

### M4-10 · Fork under interpreter frames `M`
Repo: K · Depends: M4-08, M3-06 · Model: Fable 5.2
- **Do:** Save and restore the interpreter record in the frame buffer on unwind and rewind. Handle a forking `ecall`. Refuse fork without `DYNCALL_MAY_FORK`.
- **Since M4-08:** the kernel refuses every `fork` under interpreter frames (`ForkRefusalReason::DyncallFramesNotSaved`). Remove that reason here and turn back the tests that pin it: `crates/kernel/src/syscall/fork_refusal_tests.rs`, part C of `crates/vm/tests/fork_refusal_rules.rs`, and the flagged half of `fork_under_rv64_frames_is_refused_with_and_without_the_flag` in `rv64_dyncall_ecall.rs`. A call out sets `__stack_pointer` for its callee and puts it back (`callout.rs`); an unwinding callee returns through that code.
- **Done when:** RV64 code that calls a Wasm function that forks returns correctly in parent and child.
- **Outcome:** done on 2026-12-03, in `crates/vm/src/dyncall/fork.rs` and `record.rs`.
  - **The record (`record.rs`, no engine types):** the program counter, `x0`–`x31`, `f0`–`f31`, `fcsr`, and what the hart was waiting for: a call of a table entry, with its index, or an `ecall` that forked. 560 bytes, a multiple of 16 like every frame `postlink` writes. Its first word is a tag, so that bytes that are not a record are refused. The count of instructions and the reservation of an `lr` are not in it: nothing the code can observe depends on the first, and the second never outlives a return from the interpreter.
  - **Unwind (`fork.rs`, `callout.rs`, `signals.rs`):** after every call out and every `ecall` the interpreter reads `state` in the thread's kernel block. If it is *unwinding*, it pushes the record at `frame_buf_top` and returns from the gate import with a zero result. The frame buffer is a stack (`postlink` pops what it pushed last), so the record needs no index: it lies between the frames of the callee and those of the caller.
  - **Rewind (`mod.rs`):** a gate import that finds `state` *rewinding* does not read its arguments. It pops the record and goes on from it. A pending call is made again, by the same code as the first time, with the arguments the restored hart and its stack give; a pending `ecall` sets `state` to *running* and puts `fork_result` in `a0`, then polls for signals as after any `ecall`.
  - **`__stack_pointer`, decided here** (abi §8.1 and §12.6 have it now). Instrumented functions leave the global alone on the way out and on the way in, so when `fork` returns it must hold what it held when `fork` was called. `callout.rs` moved it for the callee and put it back afterwards, which on the way out would have replaced that value with the caller's. So: a callee that comes back unwinding leaves the global as it is; a call that is made again does not move it; and the value for the caller of the code is in the record, from where it goes back when the callee finally returns. The alternative, to put it back and record the callee's value instead, also works, but it makes the interpreter the one frame that moves the global during an unwind and a rewind.
  - **Which state decides:** the kernel block's, because that is what the instrumented functions above and below the interpreter read; a kernel-side flag could disagree with them. The bounds of the frame buffer are the kernel's own (`ThreadEntry::frame_buf_addr`), so a record is written and read only inside it.
  - **A callee that forks twice** before it returns comes back unwinding from a call that was already made again. It is the same path: the record is pushed again with the caller's stack pointer it was restored with.
  - **The count of frames** (`dyncall_depth`) goes down on every way out of the import, unwinding included, and up when the thread enters the frame again. The child's thread starts at zero.
  - **What ends the process, `SIGILL`:** no room for the record, as for an instrumented frame, and a gate import entered rewinding with no record on top of the frame buffer. The crash report says which.
  - **Kernel:** `ForkRefusalReason::DyncallFramesNotSaved` is gone; `check_refusal` refuses under RV64 frames only when a module lacks `DYNCALL_MAY_FORK`, as before M4-08. `signals.rs` no longer takes the kernel lock after each `ecall`: the address of the kernel block is looked up once per call through a gate.
  - **Not changed:** nothing in `lifecycle/fork.rs`. The interpreter returns as an instrumented function does, the fiber ends, and the record is copied with the memory it is in.
  - **Verification:** 3 unit tests (`dyncall::record`), 7 guest tests in `crates/vm/tests/rv64_dyncall_fork.rs` and 1 in `rv64_dyncall_dylink.rs`. The guests are hand-assembled as `postlink --dyncall-may-fork` leaves a program (`rv64_dyncall/forking.rs`): `_start` returns when the gate call comes back unwinding and makes it again when entered rewinding, with garbage where the arguments were.
    - **The "done when":** RV64 code with a stack frame, a callee-saved register and a callee-saved float register calls a function that forks. Parent and child both get the right sum from the three, the function sees `__stack_pointer` at the return of `fork` where it was at the call (80 bytes below `_start`'s), `_start` has its own back, and `state` is *running*.
    - **A forking `ecall`:** `clone(SIGCHLD)`, with a temporary register and `fcsr` set before it and read after it, in parent and child.
    - **Nested:** `_start` → RV64 → an instrumented function that pushes and pops a 16-byte frame of its own → RV64 → a function that forks. Three things on the frame buffer, each taken back by the one that pushed it.
    - **Twice:** a function called from RV64 code forks, and forks again in the parent before it returns. Two children and the parent each get their own result through the code, and the parent its stack pointer.
    - **The count:** with 127 frames counted below the guest's, the fork under the 128th and a call into RV64 code after it both go through.
    - **`SIGILL`:** a program that says it rewinds and never forked; one that forks from WebAssembly and calls a gate where it should take the result; a callee that leaves 16 bytes of the frame buffer.
    - **A dynamically linked process:** the program calls RV64 code, which calls a function of a shared library through its `GOT.func` slot, which forks. The one `__stack_pointer` the modules share is right in both processes.
    - **19 deliberate breaks, each caught:** the global set for a call made again; the global put back when the callee unwinds; the caller's stack pointer lost from the record, or taken from the global; float registers, integer registers, `pc` or `fcsr` not restored; the rewinding state ignored; `state` left *rewinding* after an `ecall`; `a0` not set; a frame not counted out; the top of the frame buffer not moved by the pop, or by the push; no look for unwinding after an `ecall`, or after a call out; no check for room; a record accepted without its tag (the unit test only: no guest puts other bytes there); the wrong table entry called again.
    - **A C program**, built by hand with the local toolchain and not committed, as in M4-07. Its `wasm-ld` predates `--dyncall-may-fork`, so the program was linked without the driver and given to `wasmos-postlink --dyncall-may-fork`, which instrumented 33 of its 116 functions. musl's `fork()` under one RV64 frame, under two with C frames between them, `clone` by `ecall`, and a `fork` at the fifth comparison of a `qsort` whose comparator is RV64 code that tail-calls a C function: each returns in parent and child, the array is sorted in both, and a plain `fork` afterwards works. Linked without the flag, the same program gets `ENOSYS` three times, each logged with `DyncallWithoutFlag`.
    - **Changed expectations:** the three tests named above are turned back. `fork_under_rv64_frames_is_refused_without_the_flag` keeps the half that is still refused.
    - **Checks:** both `clippy` runs, the workspace tests (704) and the `wpkg` tests, `check-fixtures.py`, the build of the binaries and the conformance suite (43) pass. `aborting_vcpu_run_with_parked_and_queued_vms_drops_all_stores_and_os` (`run_queue_handoff.rs`, M2-02) failed once in a full run and passed in the next; it has no RV64 code and no `fork`, and fails as often without this change (3 of 40 runs of the commit before it, on a loaded machine).
    - **CI:** `rv64_dyncall_fork` joins the tests the other release hosts run (`rv64-other-hosts`). Run here on macOS arm64 only.

### M4-11 · Exceptions across interpreter frames `S`
Repo: K · Depends: M4-08 · Model: Fable 5.2
- **Do:** Propagate a Wasm exception through an interpreter frame.
- **Since M4-08:** a call out is `Func::call_on_fiber` in `callout.rs`. Whatever the callee fails with comes back as its error and passes through `dyncall::call`, which releases the frame count on every way out. Whether a thrown exception arrives at a `try_table` above the gate that way has not been tried.
- **Done when:** `longjmp` from a Wasm callback to a `setjmp` above the RV64 frames works.
- **Since M4-09:** a signal handler that interrupted RV64 code runs inside `__submilli_signal_poll`, which `dyncall/signals.rs` calls with `callout::call_below`, the same nested call as a call out. A `siglongjmp` out of such a handler is the same case, and needs the same test.
- **Outcome:** done on 2026-12-03. The kernel needed no change: an exception already passed through an interpreter frame. This issue adds the tests that pin it, and writes down what the catching function finds.
  - **Why it already works:** the engine keeps a thrown exception in the Store. A nested call whose callee does not catch it (`Func::call_on_fiber`) returns an error that only says so, and when a host function returns that error the engine looks for a `try_table` in the WebAssembly frames that called the host function. The gate import is such a host function. `callout.rs`, `signals.rs` and `dyncall::call` pass every error on unchanged and leave as on any other way out, which M4-08 to M4-10 built for traps and for `fork`: `__stack_pointer` goes back to the caller of the code, the frame is counted out, the hart is dropped. Only comments changed in `crates/vm/src/dyncall/`.
  - **Written into abi §12.3 and §12.4, and arch §8.5 and §8.6:**
    - The function that catches finds `__stack_pointer` as it was when it called the code. Compiled code does not depend on it, because it sets the global from its own frame in every landing pad: the `longjmp` parts of the C program below give the same output with the kernel leaving the callee's value there. Only the hand-assembled guests notice.
    - The RV64 frames in between are no longer counted, and none of their code runs for the exception: RV64 code has no landing pads. It neither throws nor catches, and it cannot be the target of a `longjmp`.
    - A function between two levels of RV64 code that catches leaves the code above it as it was.
    - A handler that leaves through `siglongjmp` is the same exception, thrown out of the poll. An `ecall` it interrupted is not made again. Its signal stays blocked unless the jump restores the mask, as on Linux.
  - **Verification:** 6 guest tests in `crates/vm/tests/rv64_dyncall_exceptions.rs` and 2 in `rv64_dyncall_signals.rs`, hand-assembled as in M4-07. The test builders have exception tags now (`WasmProg::add_tag`, `DynMod::tag_imports`).
    - **The "done when", by hand:** a function that RV64 code called throws a tag with a value, as `longjmp` does, and the `try_table` of the function that called the code gets the value, as its `setjmp` would. Its `__stack_pointer` is what it was before the call, and a call into RV64 code afterwards returns.
    - **Two levels:** `_start` → RV64 → a function → RV64 → a function that throws, caught in `_start`, twice, with 126 frames counted below the guest's own. The second throw gets as deep as the first only if both frames were counted out.
    - **Caught in the middle:** the function between the two levels catches. It has its own `__stack_pointer`, and the outer code returns a sum of the function's result, a value from its stack frame and one from a callee-saved register.
    - **Not caught:** `SIGABRT`, with "uncaught exception" in the crash report, as without RV64 code.
    - **After a `fork`:** a function that RV64 code called forks, and throws once `fork` has returned. In the parent and in the child the exception arrives at the `try_table` of the instrumented `_start`, from a call the kernel made again while the thread rewound, and `_start` has the stack pointer that only the record still had.
    - **A dynamically linked process:** a function of a shared library throws `env.__c_longjmp` through RV64 code of the program, which catches it.
    - **Handlers:** the handler of a signal that interrupts a loop of RV64 code with no call and no `ecall` throws, and the function that called the loop catches. The same after a `kill` by `ecall`; raised again the signal stays pending and the code returns; an `rt_sigprocmask` by `ecall` unblocks it, and the handler runs and throws again.
    - **6 deliberate breaks, each caught:** `__stack_pointer` not put back when a callee throws, when the poll throws, and when a call made again after a `fork` throws; the frame count kept when the import fails; what the callee throws dropped, so that the code goes on; what the poll throws dropped (the loop test fails after 5 s).
    - **A C program**, built by hand with the local toolchain and not committed, as in M4-07, with musl's `setjmp`, `longjmp`, `sigsetjmp` and `siglongjmp`. `longjmp` at the fifth comparison of a `qsort` whose comparator is RV64 code that tail-calls a C function, and a complete `qsort` afterwards; C → RV64 → C → RV64 → C with a `longjmp` to the top, 1000 times, which is more than the 128 frames a thread may have (with the frame count kept, the process dies of `SIGSEGV` at the 129th); a `setjmp` in the function between the two levels; `siglongjmp` out of a handler that interrupted an RV64 loop, three times, and after a `kill` by `ecall`, three times; then a `fork`, which the kernel refuses while `sig_depth` still counts a handler (`ForkRefusalReason::InSignalHandler`). Every part prints the result it should.
    - **A C++ program**, built the same way with the toolchain of the packages repository, whose sysroot has libc++ and libc++abi (release 0.2.12). A `std::runtime_error` out of a `qsort` comparator that RV64 code tail-calls, caught by reference with its message; C++ → RV64 → C++ → RV64 → C++ with a `std::out_of_range` thrown at the bottom, 1000 times, where the destructors of a local object in each of the three functions run every time (3000); a `catch (int)` in the function between the two levels, after which the outer code returns its result; `catch (...)` and `throw;` between the levels, caught again above the outer code; and a throw that nothing catches, which is `SIGABRT` with "uncaught exception". So landing pads that clean up and rethrow, in frames between the levels of RV64 code, work with the real runtime.
    - **Met on the way, not part of this:** the first version of the C program sent its signal with `setitimer`, and hung. It hangs the same way in a C loop without RV64 code: `setitimer` and `alarm` deliver nothing yet (M5-04). A child sends the signal instead.
    - **Checks:** both `clippy` runs, the workspace tests (712) and the `wpkg` tests, `check-fixtures.py`, the build of the binaries and the conformance suite (43) pass. Run on macOS arm64 only.
    - **CI:** `rv64_dyncall_exceptions` joins the tests the other release hosts run (`rv64-other-hosts`): how the engine unwinds differs by host.

### M4-12 · Decode cache `M`
Repo: K · Depends: M4-07 · Model: Opus 5.5
- **Do:** Add a self-validating decode cache per executable region, dropped on flush, `mprotect`, `munmap` and `fence.i`.
- **Done when:** a self-modifying-code test passes; a benchmark records the speed-up.
- **Outcome:** done on 2026-12-03, in `crates/rv64/src/interp/cache.rs` (arch §8.8 has the design).
  - **The interpreter (`wasmos-rv64`):** `run_cached(cpu, bus, cache, budget)` is `run` with a `DecodeCache`. The cache holds blocks: up to 32 instructions from one address to the first that always leaves it (a jump, `ecall`, `ebreak`, `fence.i`, an illegal instruction), with the bytes they were decoded from. A branch not taken goes on in its block. `Bus` is unchanged: a block's bytes are one `fetch`.
  - **Self-validating, and exact:** each entry into a block fetches its bytes again and compares them; a refused fetch or a difference decodes the block again, so a later instruction that cannot be fetched still faults where `run` faults. Inside a block, a store, `sc` or `amo*` whose address may reach the block's own bytes ends it after that instruction. So `run_cached` gives `run`'s events, registers and memory, instruction for instruction, also for code that rewrites the next instruction without `fence.i`. RISC-V would allow the stale one; being exact keeps the cache out of what M4-13 compares.
  - **Decided here: one cache per process, not per executable region.** It is in the `Store` (`StoreData::decode_cache_mut`), direct-mapped with 2,048 slots chosen by the block's address, so it is bounded (about 1.4 MiB at most) and needs no eviction. Threads share it: they share the code and never run at the same time. A forked child starts empty. For each call of `run_cached`, `state::with_decode_cache` takes it out of the `Store` while the bus borrows the memory, and puts it back.
  - **Dropping**, which frees blocks and is never needed for a change to be seen: `ProcMem::protect_pages` and `discard_pages`, the two calls every `mmap`, `mprotect`, `munmap` and `mremap` reaches the pages through, drop the blocks that overlap their range; `riscv_flush_icache` drops all of them, through a new `GuestMem::flush_icache` (a no-op for every other memory); `fence.i` drops all of them in the interpreter.
  - **Speed-up, release builds on Apple silicon.** Through a gate and the kernel (`crates/vm/tests/rv64_dyncall_speed.rs`, ignored, prints its numbers; three runs each, the "before" with the gate's loop switched back to `run`): a three-instruction loop, 90 million instructions, 50–52 M instructions/s before and 156–168 after (3.1×); a loop that calls a function summing 64 bytes with `lbu`, 105 million instructions, 44–56 before and 139–147 after (2.6×). The interpreter alone on the tests' memory, whose checks cost little (`cargo bench -p wasmos-rv64`, a `harness = false` bench that only runs each program once under `cargo test`): 84 → 243 and 83 → 222 M/s. A budget of 16,384 instructions is now about 0.1 ms.
  - **Verification:** 7 tests in `crates/rv64/tests/interp_cache.rs`: a loop fetched once per iteration and decoded once (the count of `fetch` calls is exact: 1,016 against 6,004); a store over the next instruction of the same block; code rewritten between calls, also into shorter compressed instructions; a block whose page lost execute permission faults at the same instruction as `run`; the budget ending a block at every point; `fence.i`, `invalidate` and its edges; and 3,000 random programs of 40 instructions, compressed ones, branches both ways, calls, `jalr`, `fence.i`, and loads, stores and `amoadd.w` over the program itself, run both ways with random budgets and compared after every call (cpu, event, memory). 3 guest tests in `crates/vm/tests/rv64_dyncall_code_changes.rs`, the "done when": code the program's WebAssembly rewrites with no flush, under W^X with `mprotect`, and after `munmap` and a `MAP_FIXED` remap; RV64 code that stores over the instruction after next and runs it, twice; and code that patches a function it already ran and tail-calls it, with nothing, with `fence.i` and with `riscv_flush_icache` by `ecall`.
    - **Deliberate breaks, each caught:** blocks used without checking their bytes (4 interpreter tests and all 3 guest tests fail); a store into the block not ending it (2 and 1).
    - **Not caught by a test, on purpose:** leaving out any of the drops. They are not visible to a program; only memory use would show them.
    - **Changed expectation:** the architecture guard that lists the fields of `StoreData` (`architecture_guards.rs`) has `decode_cache` after `address_space`: both belong to the process memory, and neither is kernel state.
  - **CI:** `rv64_dyncall_code_changes` joins the tests the other release hosts run (`rv64-other-hosts`); `interp_cache` runs there with the rest of `wasmos-rv64`.

### M4-13 · Differential testing and fuzzing `M`
Repo: K · Depends: M4-05 · Model: Opus 5.5
- **Do:** Compare against the Sail and Spike models on generated programs, leaving out the exception flags and rounding modes of floating point, which differ by decision (M4-03). Compare the interpreter with the translator on the same programs, bit for bit. Fuzz the decoder and executor.
- **Since M4-12:** the kernel runs RV64 code through `run_cached`, which must give exactly what `run` gives (arch §8.8). Fuzz the two against each other as well; `crates/rv64/tests/interp_cache.rs` has a generator of self-modifying programs to start from.
- **Done when:** both run in CI.
- **Outcome:** done on 2026-12-05.
  - **Bug found and fixed (`crates/rv64/src/vector/fp.rs`):** the unary `OPFVV` instructions `vfsqrt.v`, `vfrsqrt7.v`, `vfrec7.v` and `vfclass.v` (`VFUNARY1`) put their 5-bit sub-opcode (`0`, `4`, `5`, `16`) in the `vs1` field rather than a source vector register group. `fp::same_width` checked `vs1` alignment against `LMUL` whenever `src == Src::V`, rejecting `vfrec7.v` (`vs1 = 5`) at `LMUL ≥ 2` and `vfrsqrt7.v` (`vs1 = 4`) at `LMUL = 8` with `Fault::Illegal`. Caught by the differential generator against Sail and Spike; regression test `unary_float_estimates_work_above_lmul_one` added in `crates/rv64/tests/interp_vector.rs` before fixing.
  - **5-way RV64GCV differential suite (`crates/vm/tests/rv64_differential.rs`, `crates/vm/tests/rv64_diff/`):** generates deterministic multi-function (`entry`, `sub_0`, `sub_1`) RV64IMAFDCV programs across six profiles (`IntAndBranch`, `MulDivAndMem`, `Atomics`, `Float`, `Vector`, `FullMix`) with bounded loops, diamond branches, direct `jal` and indirect `jalr` calls, mixed 16-bit/32-bit alignments, aligned and misaligned scalar/vector memory accesses, compiler-shaped `lr`/`sc` loops, NaN-boxed and unboxed `f32`/`f64` edge values, and RVV 1.0 (`VLEN = 128, ELEN = 64`), recording a 164-word (1,312 B) architectural signature per program (16 GPRs, 32 FPRs, 32 VPRs, `vl`/`vtype`/`vxsat`/`vxrm`, 256 B scratch memory, 128 B atomic memory):
    - `generated_programs_match_across_interpreter_cached_and_translator` compares `wasmos_rv64::run`, `wasmos_rv64::run_cached` and `wasmos-rv64-aot` under `WasmOs` bit for bit across 144 programs (23,616 64-bit words, both symbolled and stripped ELFs, including WasmOS-specific `fcsr`/`vta`/`vma` cases) on all four release hosts.
    - `generated_programs_match_sail_and_spike` packages the same generated machine code and `WorkArea`s as both Linux user ELFs and bare-metal HTIF ELFs and compares all five engines (`sail_riscv_sim` 0.16, `spike` with `rv64imafdcv_zicsr_zifencei_zicclsm` and exact reservation matching, `run`, `run_cached`, and `wasmos-rv64-aot`) bit for bit across 192 programs (31,488 64-bit words), plus mutated-state divergence checks.
  - **Fuzzing (`fuzz/`, standalone `cargo-fuzz` workspace, `#![forbid(unsafe_code)]`):**
    - `decode`: framing, Quadrant length, register/rounding bounds, `x0` exclusion in `uses_defs()`, trailing-byte independence, and RVV sub-decoder (`vector::{arith, mem, vset}`) consistency.
    - `execute`: `wasmos_rv64::run` over arbitrary `Cpu` scalar/FP/CSR/`Vregs::from_bytes` states and permission-ranged `Bus` instances (including bounded `compare_exchange` contention and ticking `time()`), checking `x0 == 0`, `fcsr ≤ 0xff`, `Vregs` round-trip canonicality, `budget == 0` invariance, and single-step precise fault invariants.
    - `run_cached` vs `run` (`run_vs_cached`): compares `Event`, `Cpu`, memory, and non-fetch bus operation trace hash step by step across (1) arbitrary fuzzer bytes at direct-mapped slot-colliding addresses (`BASE` and `BASE + 0x1000`) with random budgets, external code overwrites with and without `invalidate`, and permission changes, and (2) structured self-modifying RV64IMAFDCV programs where scalar, FP, atomic, compressed, and vector stores rewrite running code bytes alongside branches, calls, and `fence.i`.
  - **CI (`.github/workflows/ci.yml`, `crates/vm/tests/architecture_guards_rv64.rs`):** `rv64-models` installs pinned Sail `0.16` (SHA-256 verified) and Spike (`1d1fdefd17e5`) via `scripts/setup-rv64-models.py` (cached) and runs the 5-way suite; `rv64-fuzz` builds and runs `decode`, `execute` and `run_vs_cached` with LLVM SanitizerCoverage + AddressSanitizer on nightly via `scripts/run-fuzz.py`; `rv64-other-hosts` runs `rv64_differential` on `linux-arm64` and `windows-x86_64`; `kernel` lints and tests `fuzz/Cargo.toml` on `linux-x86_64` and `darwin-arm64`.

### M4-14 · First consumer: libffi `L`
Repo: P · Depends: M4-10 · Model: Fable 5.2
- **Do:** Port libffi with RV64 closure trampolines and an RV64 `ffi_call`, following the bridge convention. Enable Python `ctypes`.
- **Since M4-10:** a `fork` under a closure or under `ffi_call` works only if every loaded module has `DYNCALL_MAY_FORK`, libc included; otherwise it is `ENOSYS` and logged (arch §8.7). Whether `libc.so`, `libffi` and `libpython` are linked with `--dyncall-may-fork` is a decision for their recipes. For Python the flag costs almost nothing (arch §8.7, [P3]).
- **Done when:** the `ctypes` test subset passes under the kernel.
- **Outcome:** done on 2026-12-03, with libffi 3.8.2 and CPython 3.13.2. CPython's `test_ctypes` passes under the kernel: 56 modules, 511 tests, 472 passed and 39 skipped. Of the skipped, 25 are for Windows, macOS or Android, 9 skip themselves (no compiler, no OpenGL, 2 GiB of memory, `_testbuffer`, a libc that is not `libc.so.6`, two that CPython disables), and 5 are left out by the test package, each with its reason (below). The kernel changed in one place, a `dlerror` text; the rest is in the packages repository.
  - **`ffi_call` is one RV64 function for every signature.** `ffi_call` puts the arguments where LP64D has them, in a `struct rv64_call` (the target, `a0`–`a7`, `fa0`–`fa7`, the stack slots), and calls the **call stub**: 43 instructions that copy the stack slots, load the registers, `jalr` to the target and store `a0` and `fa0` back. The stub is entered through one gate (`dyncall_v_j`). When the target is a function-table entry the kernel takes the arguments by the function's own signature (`abi.md` §12.3), so no signature has to be known when libffi is built.
    - The port it replaces called through a table generated for 4,465 signatures and had no closures. `libffi.so` went from 921,876 bytes and 4,465 gate imports to 37,217 bytes and 3.
    - **A prototype that does not match the function no longer traps.** The callee gets what the registers hold, as on other machines. `test_ctypes` calls `atan2(double, double)` with a struct of two doubles; that returns a wrong number here instead of ending the process.
  - **A closure is 24 bytes of RV64 code** in memory from libffi's own allocator (`closures.c`, unchanged: `mmap` with `PROT_EXEC`): `auipc t1, 0`, `ld t2, 16(t1)`, `jr t2`, and the address of the **closure entry**. The entry saves `a0`–`a7` and `fa0`–`fa7` in a frame whose integer part ends where the caller's stack arguments begin, calls out to `ffi_closure_inner` (WebAssembly; its table index is a literal in the code page) and loads the result. The stubs are one read-and-execute page per process, mapped on first use.
  - **The toolchain has no RISC-V assembler,** so the recipe encodes the 80 words itself (`packages/libffi/rv64_stubs.py`, also the source of the offsets the C code asserts). `tests/test_libffi_rv64_stubs.py` in the packages repository compares every word with what LLVM's assembler gave for the same source.
  - **What goes in the registers is the WebAssembly C ABI lowered to scalars,** which is the part a port has to write and `abi.md` §12.2 only named. It is spelled out there now: aggregates by pointer to a copy, a struct with one scalar member as that scalar, `long double` as two halves and returned through a pointer, `_Complex` as an aggregate, and variadic arguments through one pointer to a buffer with its own layout. Each rule was read off what clang emits before it was written.
  - **Cost, release build on Apple silicon:** a call through a function pointer is 10–11 ns; `ffi_call` of the same function about 0.95 µs; a call of a closure about 0.9 µs; `ffi_call` of a closure 1.3 µs. Most of it is entering the interpreter and leaving it for the callee. A table of common signatures in front of the stub would make those calls fast again and bring the trap on a wrong prototype back for them; it was left out, and M4-15 measures the gate.
  - **Decided here: `--dyncall-may-fork` for libffi and Python, not for `libc.so`.**

    | Module | Instrumented functions without → with | Code without → with |
    |---|---:|---|
    | `libffi.so` | 19 → 22 | 29.5 KB → 30.9 KB |
    | Python 3.13: `libpython`, the executable, 55 extension modules | 8,437 → 8,496 of 10,016 | 10.36 MB → 10.40 MB |
    | `libc.so` | 338 → 524 of 1,856 | 550 KB → 626 KB |

    - For `libc.so` the functions it adds are the ones that call through a pointer, and stdio is among them: with the flag `fprintf` took 45–50% longer, `snprintf` 65–100%, `fputc` about 30%, `qsort` and `bsearch` up to 35% (a 0.2.12 `libc.a` linked both ways, minimum of five runs on a busy machine; the direction is not in doubt, the exact numbers are). Every dynamically linked program would pay that.
    - So with the published packages a `fork` under a `ctypes` call or inside a callback is `ENOSYS`, and the kernel's log names `/lib/libc.so` as the one module without the flag. `subprocess` and `os.fork()` outside a callback are unaffected. With a `libc.so` linked with the flag in the same image, `libc.fork()` called through `ctypes` and `os.fork()` in a `qsort` callback both work, parent and child. An image that needs this ships such a libc; the toolchain's default stays without.
  - **The kernel change: `dlopen` of a name that is not UTF-8 left `dlerror` empty.** The kernel's names are UTF-8, the read of the name failed with `EINVAL` before any text was written, and libc reported "Dynamic loading failed". `test_ctypes` opens `missing\xff.so` and looks for the name in the message. `SYS_dlopen` now writes "Error loading shared library *name*: No such file or directory" with the bytes as given (`write_dl_path_err`, `GuestMem::read_cstr_bytes_bounded`); 3 unit tests in `syscall/dlopen_name_tests.rs`.
  - **Packages** (`wasmos-packages`):
    - `libffi` r1: the port (`wasm64_ffi.c`, `ffitarget.h`, `rv64_stubs.py`).
    - `python` r4, `python3.12` r4, `python3.14` r3: `_ctypes` is built and required. `ctypes.util.find_library` asks `ldconfig`, `gcc` and `ld`, none of which an image has, so it got a last resort that reads the library directories (`packages/python/ctypes_wasmos.py`; `m`, `pthread`, `dl` and the like are libc, as in musl).
    - `pip`, `pip3.12`, `pip3.14` r1: they installed a pure-Python stand-in over the standard library's `ctypes/__init__.py`, which would have replaced the real one. Removed; `pip --version`, `pip list` and `pip debug` run with the real module.
    - `python-ctypes-tests` (new): `test_ctypes`, `test.support`, `_ctypes_test`, a runner for one test module, and a manifest with the modules and the tests left out. A name there that no test has makes the runner fail, so the list cannot go stale. Left out: one test that runs `gcc`, one that needs `_testcapi`, and the three that pass a struct of two doubles to `atan2`, which need a C ABI that passes such a struct in two float registers.
  - **Verification beyond `test_ctypes`**, all under the kernel:
    - libffi's own testsuite: all 238 programs of `libffi.call`, `closures`, `complex` and `threads` except one that is for PowerPC, and their 105 expected-output patterns; the 161 ABI tests of `libffi.bhaible` (81 calls, 80 callbacks).
    - Two programs beside the recipe. `rv64_frames.c`: `fork` under `ffi_call`, in a closure, and in a closure under `ffi_call` (parent and child right with the flag, `ENOSYS` and logged without); `qsort` with a closure as comparator; 1,000 `longjmp`s across two levels of RV64 frames; calls with a wrong prototype; `snprintf` through `ffi_prep_cif_var`; 8,000 closures made and called on four threads. `int_results.c`: libffi's rule that an integer result fills the whole `ffi_arg`.
    - `packages/libffi/tests/run.py --wasmos <binary>` builds and runs all of the above from the recipe's build directory, 402 programs in about 10 s, and takes another `libffi.a` to test with `--libffi`.
    - `test_ctypes` of 3.12.16 (54 modules) and of 3.14.10 (58 modules, less the six tests under "found" below), each against its own package.
    - **Deliberate breaks of the port:**

      | Break | libffi tests failing (of 238 + 161) | `test_ctypes` modules failing |
      |---|---|---|
      | a single not NaN-boxed | 20 + 35 | 3 |
      | a ninth float argument put on the stack, not in an integer register | 5 + 9 | not run |
      | a struct passed without copying it | 8 + 0 | 2 |
      | variadic arguments passed like fixed ones | 11 + 0 | 1 |
      | a closure reading a ninth float from the float registers | 4 + 5 | 0 |
      | an integer result not extended to its type | 0 + 0; `int_results.c` fails | not run |

    - **Not caught by the CI job:** the closure reading a ninth float, since `test_ctypes` has no callback with nine floats. The two marked "not run" were not tried against it; `ctypes` reads a result at its own width, so the last one would not show there either. libffi's testsuite is not in CI: it is `run.py` above, run by hand after a change to the port.
    - **The kernel fix taken out:** all 3 unit tests fail, and `test_dlerror` with them.
  - **Found, not fixed, both in Python 3.14 only and neither about `ctypes`:**
    - **Deep recursion in C ends the process:** `SIGSEGV`, "call stack exhausted", where 3.13 raises `RecursionError`. `json.loads("[" * 200000)` and `repr` of a deeply nested list do it, with no `ctypes` involved; recursion in Python code is still caught. Not looked into further. The likely cause: 3.14 bounds C recursion by the stack pointer instead of a count, the stack pointer it sees is the one in linear memory, and the engine's own stack runs out first. Four tests of `test_as_parameter`.
    - **`dl_iterate_phdr` lists only the main program,** so 3.14's new `ctypes.util.dllist()` does. Two tests of `test_dllist`.
  - **CI:** the `python-ctypes` job builds a release `wasmos` and runs `tests/conformance/suite-ctypes.json`: a root made only from packages, and a new `discover` kind, `python-ctypes-tests`, with one case per test module (about 27 s with six jobs here). Every overlay is pinned by digest, and the suite passes against the published packages (`libffi` r1, `python` r4 and `python-ctypes-tests` r0 from `wasmos-packages` `acb0a7e`). An overlay may also name a version by tag, with `"allow_tag": true`, for a suite written before its package is published: the runner resolves the tag to a digest, verifies against it and prints it. `--overlay name=<tarball>` runs a package built locally instead.

### M4-15 · Second consumer and benchmarks `M`
Repo: P · Depends: M4-14 · Model: Opus 5.5
- **Do:** Port one code generator (`tcc -run` or PCRE2's JIT). Record interpreter throughput and gate overhead.
- **Since M4-14:** libffi is the baseline for the gate: a call through its RV64 stub costs about 0.95 µs against 10 ns for a function pointer, nearly all of it entering and leaving the interpreter, and M4-14 left a fast path out until this is measured. A code generator passes aggregates and variadic arguments by the rules now listed in `abi.md` §12.2. `libc.so` is not linked with `--dyncall-may-fork`, so a `fork` under generated code is `ENOSYS` in a dynamically linked program. For a test payload, `python-ctypes-tests` and `tests/conformance/suite-ctypes.json` are the pattern: a package with the tests and a manifest, a `discover` kind in the runner, a CI job of its own.
- **Done when:** results are published with the port.
- **Outcome:** done on 2026-12-03, with PCRE2 10.49. The second consumer is PCRE2's JIT, chosen over `tcc -run`: it is a real code generator with a RISC-V backend that needs no change, it has a baseline to compare with (PCRE2's own interpreter, compiled to WebAssembly), and its tests are upstream's. What it leaves untested is a second producer of the aggregate and variadic rules of `abi.md` §12.2, which only libffi implements; `tcc` remains the candidate for that.
  - **The port is configuration.** The library, `pcre2_jit_compile` and sljit itself are WebAssembly. sljit picks its target from a macro, so `sljitConfigPre.h` (sljit's own hook, `SLJIT_HAVE_CONFIG_PRE`) names `SLJIT_CONFIG_RISCV_64`, turns on the C and A extensions, and flushes with `riscv_flush_icache`. Zba, Zbb, Zicond and V stay off: sljit takes them only from `__riscv_*` macros, which a WebAssembly compiler never defines. `pcre2test -C` reports `RISCV (rv64gac) 64bit (little endian + unaligned)`. The JIT's code calls PCRE2's C helpers by `jalr` to their table indices, with scalar arguments: the bridge's claim that an unmodified generator works for scalar prototypes (§12.2) holds here.
  - **One source change, in `pcre2grep`:** a callout script (`(?C"/bin/echo|...")`) runs its program with `fork` and `execv` from inside the match, which under the JIT is under RV64 code. With the published `libc.so`, linked without `--dyncall-may-fork` (M4-14), that `fork` is `ENOSYS`. It uses `posix_spawn` now, as §8.3 advises for a program that only starts another. That is a workaround, not the fix: the `fork` should work, and Linear SUB-2622 tracks making it work and reverting the patch.
  - **Counts, `/proc/<pid>/dyncall` (`abi.md` §12.7, new):** gate entries, instructions, calls out and `ecall`s of a process. The benchmark needs them to give a rate on code it did not write. `DyncallCounts` (`crates/kernel/src/dyncall_counts.rs`) is a field of `ProcessEntry`; `dyncall::call` counts in a local and adds it in `leave_dyncall_frame`, under the kernel lock it took there already, so the interpreter pays nothing more. A call is counted when it leaves; a call made again while a `fork` rewinds is not counted again.
  - **Benchmark** (`tests/bench/pcre2_jit.py`, with `pcre2-bench` from `pcre2-tests`; release build, Apple silicon, best of three runs of at least 1 s per case). The same `bench.c` is built natively against the same release for the right-hand columns. Times per rep: one scan of a fixed 1 MiB text for every match of the pattern, 1000 calls on a 3-byte subject for `tiny-*`, one match with 1000 callouts, eight compiles.

    | Case | wasmos JIT ms | wasmos no-JIT ms | JIT ÷ no-JIT | RV64 instructions | entries | M instr/s | native JIT ms | native no-JIT ms |
    |---|---:|---:|---:|---:|---:|---:|---:|---:|
    | literal `Sherlock` | 6.38 | 1.22 | 5.25 | 956,293 | 202 | 151 | 0.027 | 0.095 |
    | class `[a-z]+ing\b` | 118.7 | 142.2 | 0.83 | 18,637,702 | 14,336 | 161 | 1.90 | 27.2 |
    | alternation of five words | 44.3 | 5.99 | 7.40 | 5,948,112 | 12,363 | 143 | 1.10 | 1.73 |
    | caseless `sherlock\s+holmes` | 9.02 | 17.6 | 0.51 | 1,429,426 | 270 | 159 | 0.054 | 1.17 |
    | backref `\b(\w+)\s+\1\b` | 369.8 | 109.0 | 3.39 | 59,205,479 | 2,953 | 160 | 3.33 | 13.9 |
    | e-mail address | 115.4 | 54.6 | 2.11 | 22,142,144 | 432 | 192 | 1.62 | 12.5 |
    | UTF-8 `\p{Greek}+` | 295.1 | 61.8 | 4.78 | 51,436,849 | 7,249 | 175 | 1.80 | 15.3 |
    | UTF-8 caseless words | 89.6 | 15.8 | 5.65 | 17,001,339 | 7,325 | 193 | 1.25 | 4.23 |
    | `tiny-match` (1000 calls) | 0.808 | 0.296 | 2.73 | 77,000 | 1,000 | 129 | 0.010 | 0.025 |
    | `tiny-nomatch` (1000 calls) | 0.825 | 0.278 | 2.97 | 68,000 | 1,000 | 111 | 0.011 | 0.053 |
    | 1000 callouts in one match | 0.524 | 0.036 | 14.6 | 44,098 | 1 | 84 | 0.003 | 0.011 |
    | compile eight patterns | 0.092 | 0.015 | 5.96 | – | – | – | 0.020 | 0.003 |

    M instr/s takes out 213 ns per entry; what is left includes the WebAssembly side of `pcre2_match`. The gate alone, with RV64 code the benchmark writes (`gate-*`, not PCRE2): entering code that only returns and coming back costs **213 ns**; a call out to a C function that returns at once **188 ns**; a two-instruction loop runs at **135 M instructions/s**.
    - **The interpreter runs real JIT code at 140–190 M instructions/s,** no slower than a tight loop: the decode cache (M4-12) holds, and the loads, stores and branches of generated code cost about what `addi` does. That is **40–240 times slower than the same JIT's native code.**
    - **So the JIT loses to PCRE2's interpreter in six of eight scans,** by 2.1 to 7.4 times, and wins only where its code does much less work than the interpreter's (a class with a quantifier, a caseless literal). A program that runs here is better off without `pcre2_jit_compile` today. The library ships with the JIT, as PCRE2 leaves the choice to the program; `pcre2grep` uses it, as upstream does, and `--no-jit` turns it off.
    - **The gate is about 20 times the cost of a native indirect call,** and on short subjects it is the larger part: `tiny-match` is 213 ns of entry and 77 instructions. Of libffi's 0.95 µs per call (M4-14), this entry and its stub's 43 instructions make about half. M4-14's fast path, a table of common signatures that calls the target without the stub, would save that half; it stays out until a workload needs it.
    - **A call out from JIT code is 14.6 times one from WebAssembly** (524 against 36 ns per callout), most of it the 188 ns of leaving and re-entering the interpreter.
    - **For the translating tier (M4-16):** compiled at native speed, the scans would drop to about the native JIT column, and the entries would then dominate: the alternation's 12,363 entries cost 2.6 ms at today's 213 ns, more than twice the native JIT's whole scan. Entry has to get about ten times cheaper along with the code.
    - **Not about RV64, found on the way:** PCRE2's interpreter as WebAssembly is 3.5 to 16 times slower than natively. The worst cases, the literal and the caseless literal, are `memchr`-like scans, where Apple's libc uses vector instructions and musl's WebAssembly build does not.
  - **Packages** (`wasmos-packages`):
    - `pcre2` r0 (new): `libpcre2-8`, `-16`, `-32` and `-posix`, headers, `pcre2grep` and `pcre2test`, the JIT on.
    - `pcre2-tests` r0 (new): `RunTest` and `RunGrepTest` with `testdata/`, `pcre2_jit_test`, `pcre2-bench` and its source, a `run.sh` that gives each script a directory of its own, and a manifest of 33 cases.
  - **Verification**, all under the kernel, release build, macOS arm64:
    - `RunTest`: every one of its 30 tests, each with and without the JIT in 8-, 16- and 32-bit mode, passes. The locale test skips itself (no `fr_FR` locale in the image), as do the EBCDIC ones and test 16 (for builds without the JIT).
    - `RunGrepTest` passes, its script callouts included: RV64 code calls the callout, which starts `/bin/echo` with `posix_spawn`.
    - `pcre2_jit_test`: all JIT regression tests and the invalid-UTF-8, -16 and -32 tests pass.
    - 1 guest test, `crates/vm/tests/rv64_dyncall_counts.rs`: exact counts for a loop, a call out and an `ecall`, and zeros before any. Unit tests for the counts and the `/proc` file.
    - **Deliberate breaks, each caught by the suite:** `lbu` in the interpreter sign-extending, 11 of 33 cases fail (several by running into their timeout); the JIT told the CPU has Zbb, 16 fail, `pcre2_jit_test` and `pcre2-bench` with `SIGILL`; `pcre2grep` back on `fork`, `RunGrepTest` fails with the refusal logged for `/lib/libc.so`.
    - **Checks:** both `clippy` runs, the workspace tests (754) and the `wpkg` tests, `check-fixtures.py`, the build of the binaries and the conformance suite (43) pass. Run on macOS arm64 only.
  - **Found, not fixed:** `wasmos run -i` with stdin from a pipe gives the guest nothing: `printf 'x\n' | wasmos run -i <root> /bin/busybox cat` prints nothing, and a `read` in `sh` gets an empty line. Without `-t`, fd 0 reads only the run's initial stdin, and host input goes to the TTY. Not about dynamic code; the benchmark and the suite do not use stdin. Linear SUB-2623.
  - **CI:** the `pcre2-jit` job runs `tests/conformance/suite-pcre2.json` (a root of `musl`, `busybox` with links for the applets the scripts use, `pcre2` and `pcre2-tests`) with the runner's new `pcre2-tests` discover kind: 33 cases, about 50 s with six jobs here. The suite pins `pcre2` and `pcre2-tests` r0 by digest, as published from `wasmos-packages` main; 33 of 33 pass against them.

### M4-16 · Translating tier for generated code `L`
Repo: K · Depends: M4-15 · Model: Fable 5.2
- **Was:** a design note that picks between compiling hot traces to Wasm modules and emitting Cranelift IR into a code slab of our own. The answer came out as neither, and small enough to build with the note: Cranelift IR through the engine, as M4-18 does for whole executables. The design is arch §8.13; Linear SUB-2573.
- **Decided:**
  - **Regions, not traces.** From a hot block, the blocks reached by falling through, branches and direct jumps, up to 256 instructions. No recorder: the translator already lowers control flow, and a region needs no side exits to compensate for.
  - **Through the engine, reusing `wasmos-rv64-aot`.** A region is a module with one function whose body the translator supplies as Cranelift IR (the hook of arch §15, unchanged). The engine brings code memory, the bounds and protection checks on guest memory, the epoch check and unwinding; a slab of our own would have needed each of them again, in `unsafe`. The lowering is M4-18's with one difference: the registers are a hart in host memory, the interpreter's own `Cpu`, so nothing is converted between the two.
  - **The cap is a budget.** A Store never releases a module, so a process may translate 4,096 regions and no more; after that its code is interpreted. The fork change that would lift it is Linear SUB-2685, not needed yet: Node's start-up and four workloads used 80 regions.
  - **Hot is counted in instructions, and the limit is high:** 100,000 instructions in one block. SUB-2573 proposed 16 to 64 entries; compiling costs about 9 µs an instruction against 6 ns to interpret one, so translation pays for itself only after some 1,500 runs of every instruction in the region.
  - **Code changes follow RISC-V:** translated code is looked at again at `riscv_flush_icache` (for its range), `fence.i`, and a change of mapping or protection, not at every entry as the interpreter's blocks are.
  - **Regions chain** through a table of function references, because a transfer through the host costs 200 ns.
- **Measured** with `tests/bench/node_tier.mjs`, release build on Apple silicon, `node` 26.14 from `wasmos-node` (V8 for wasm64 with the RV64 JIT), `WASMOS_RV64_TIER=off` against the default:

  | | Interpreter only | With the tier |
  |---|---|---|
  | Start-up to the first task | 395 ms | 420 ms, 26 regions, 36 ms translating |
  | `fib(27)`, 42 M instructions | 288 ms | 27 ms |
  | A loop of 10⁷ additions, 108 M | 425 ms | 17 ms |
  | Sorting 200,000 numbers with a comparator, 696 M | 5,860 ms | 530 ms |
  | 2,000 `JSON` round trips, 1.5 M | 21 ms | 21 ms |

  - **The limit,** on the same run (start-up; regions and time translating in it; then the four workloads):

    | Limit | Start-up | `fib` | Loop | Sort | `JSON` |
    |---|---|---|---|---|---|
    | off | 395 ms | 288 | 425 | 5,860 | 21 |
    | 5,000 | 830 ms (338, 540 ms) | 25 | 21 | 555 | 19 |
    | 20,000 | 570 ms (150, 220 ms) | 23 | 21 | 530 | 21 |
    | 50,000 | 440 ms (62, 86 ms) | 24 | 17 | 515 | 19 |
    | 100,000 | 410 ms (25, 36 ms) | 27 | 17 | 515 | 19 |
    | 200,000 | 400 ms (8, 17 ms) | 28 | 16 | 600 | 18 |
    | 500,000 | 400 ms (1, 2 ms) | 38 | 19 | 900 | 19 |

  - **The pieces,** `crates/vm/tests/rv64_dyncall_speed.rs`: a three-instruction loop runs at 166 M instructions/s interpreted and is compiled to almost nothing; a call of a 64-byte loop of `lbu` runs at 140 M/s interpreted, 580 M/s translated with each transfer through the host, and 3.8 G/s with the table.
  - **Compiling:** 234 regions of 35,515 instructions took 319 ms: 9 µs an instruction, 0.37 ms for a region of 20 or fewer, 2.1 ms for one of 200 or more. Finding a region is 4% of that and instantiating it 0.3%.
- **Tested:** every `rv64_dyncall_*` guest runs interpreted and with every block translated, and must write the same (`rv64_dyncall::run_wasm`); `crates/vm/tests/rv64_tier.rs` has the limit, the chaining, the budget, the code changes and an `lr`/`sc` pair with a branch between them; `rv64_dyncall_code_changes.rs`, which is about code that changes with no flush, runs on the interpreter alone. A Node.js script that makes V8 deoptimize, throw through hot frames, compile regular expressions and take a WebAssembly memory trap in translated code prints the same with the tier off, at the default and at a limit of 2,000.
- **Found on the way:**
  - A block that is translated is left for each time it is reached, and leaving the interpreter drops an `lr`'s reservation: an `lr`/`sc` loop with a taken branch inside it never ended. The interpreter now reports nothing while a reservation is held.
  - Translated code has a preemption check at its entry, so a pending signal can be delivered there, before the first instruction, where the interpreter delivers only at the end of a budget. Both are instruction boundaries; a test that relied on the second was changed.
- **Left for later:**
  1. **The gate and the call out** (210 and 190 ns) are now most of a call-heavy workload: the sort is 200,000 calls out, and M4-15's alternation scan is 12,363 entries.
  2. **Start-up.** Node's is no faster: 15 M instructions spread thin. A compiled-region cache on disk would let the limit come down.
  3. **PCRE2's benchmark** (`tests/bench/pcre2_jit.py`) has only been run on a machine busy with other work, so its times are not recorded here. Within each run, the JIT's time over that of PCRE2's interpreter compiled to WebAssembly was 0.6 to 9.2 without the tier (the JIT faster in one scan of eight) and 0.05 to 1.26 with it (faster in seven; `alternation`, 12,363 entries, is the eighth). `tiny-match` and `tiny-nomatch`, 1,000 entries each, are still 1.5 times slower with the JIT. Run it again on an idle machine, with the native reference. The suite (`suite-pcre2.json`) passes, 33 of 33, at the default limit and at zero.
  4. Atomic, CSR and vector instructions in regions; compiling off the running thread; releasing regions (SUB-2685).
- **Done when:** met. The architecture is picked, built and measured.

### M4-17 · Node.js on V8, as a package `XL`
Repo: K, P · Depends: M4-10 · Model: Fable 5.2
- **Decided on 2026-12-03:** JavaScript is Node.js on V8. V8 is built for wasm64 and generates RV64 code, which runs in `PROT_EXEC` memory on the kernel's interpreter (arch §8.11) and later on the translating tier (M4-16). Not pursued: an engine with a portable interpreter, V8's RISC-V simulator build, and a `linux/riscv64` Node through the ahead-of-time translator.
- **Whether `node` runs with the JIT or with `--jitless` by default** (closed on 2026-12-07: the JIT, from the measurements below). `--jitless` is a run-time flag, so one build with the compilers in it answers the question. In both modes the Ignition handlers and the builtins are RV64 code that `mksnapshot` generated at build time, and they run on the interpreter. With the JIT, hot functions are also compiled at run time, by compilers that are themselves WebAssembly. Things to weigh besides speed: `--jitless` turns `WebAssembly` off in V8, which parts of Node use (check `fetch`); the JIT patches, moves and frees code, so it exercises `riscv_flush_icache` and code invalidation far more. A build that leaves the compilers out (`v8_jitless`, lite mode) is smaller, but closes the first option; do not use it before the numbers say so.
- **Do, in parts** (built straight as Node, not `d8` first: Node carries V8 and its build):
  1. **Node for wasm64, with V8 generating RV64 code.** Done locally, see below.
  2. **Measure, and pick the default.** Start-up, and a few benchmarks with the JIT and with `--jitless`, with the counts from `/proc/<pid>/dyncall`. Record them here, as M4-15 did; they are also input for M4-16.
  3. **The package in CI**, then what is left out of the first build: ICU, the inspector, Node's startup snapshot and code cache, `node:ffi`, Temporal.
- **State on 2026-12-03:** the recipe `packages/nodejs` in `P` (Node 26.14.0, V8 14.6) cross-compiles on macOS, and under the kernel `node` runs with the JIT: modules, `fs`, `crypto` and `zlib`, timers and promises, a worker thread, an HTTP server and client over loopback, `child_process` (`spawnSync`, `execFileSync`), WebAssembly through V8, and the exit code. How, in the recipe's patches:
  - **V8 takes the host to be riscv64** when compiling for wasm64 (`V8_HOST_WASMOS`), so there is no simulator: C++ calls generated code through the gates, and generated code calls C++ through function-table indices. `V8_TARGET_WASMOS` marks the target in the code generator, which also runs in `mksnapshot` on the build machine (with V8's RISC-V simulator).
  - **The builtins** are RV64 code that `mksnapshot` writes as assembly; the build turns it into C arrays, and `DefaultEmbeddedBlobCode()` copies them into `PROT_EXEC` memory once per process. They are position independent.
  - **A runtime function that returns a pair** (`ObjectPair`) takes the address for it as a hidden first argument, as the WebAssembly C ABI has it (§12.2), not `a0`/`a1`: `CEntry` reserves two slots and loads them back, and the simulator does the same for `mksnapshot`.
  - **Pages are 64 KiB** (`kMinimumOSPageSize`): with 16 KiB table segments V8 unmapped half pages at exit, which fails with `EINVAL`.
  - **libuv starts children with `posix_spawn`** (`SYS_spawn`), the path it has for macOS: `fork` under RV64 frames is refused without `--dyncall-may-fork`, which would make every gate a fork site. Its threads start through a function of the right type: libuv passes `void (*)(void *)` as `void *(*)(void *)`, a trap in WebAssembly.
  - **Two toolchain defects:** the sysroot's `<asm/unistd.h>` includes an `asm/unistd_64.h` it does not ship; and `syscall()` with `int` arguments passes the kernel garbage, because variadic `int`s take 4 bytes in the argument buffer and musl reads every argument as a `long` (about 30 call sites in Node, libuv, V8 and abseil, the futex wrapper among them). Fixed in the toolchain, not in the recipe: release 0.2.14 ships `asm/unistd_64.h`, and since ABI 2.2 (`abi.md` §12.2) every variadic argument takes an 8-byte slot with integers sign-extended, so C that reads an `int` as a `long` works as on 64-bit Linux. Packages pin 0.2.14 and Node builds and runs with no workaround.
- **State on 2026-12-04:** the recipe is on `P` main, so CI builds and publishes `nodejs`, with a companion package `npm` (npm 11.21.3, the version Node 26.14.0 bundles, at `/usr/lib/node_modules/npm`). Under the kernel `npm init`, `npm install` from the registry, `npm run` and `npx` work; scripts need `/bin/sh`, as on Linux. The kernel-side CI test of the Done-when line is still to write.
- **Measured on 2026-12-03** with a script that runs each phase in its own macrotask and reads `/proc/self/dyncall` in the next, because the file counts a call only once it has returned; release kernel on Apple silicon, wall-clock ms in the guest:

  | Phase | JIT | `--jitless` | native Node 24 on the host |
  |---|---:|---:|---:|
  | `fib(27)` | 293 (41 M instructions) | 3,273 (272 M) | 5 |
  | loop of 10⁷ | 1,039 (261 M) | 23,652 (3,391 M) | 10 |
  | sort of 2·10⁵ with a comparator | 4,777 (660 M) | 9,818 (1,185 M) | 22 |
  | 2,000 JSON round trips | 45 (3 M) | 88 (5 M) | 3 |

  The JIT is 2 to 23 times faster than `--jitless`, so it is the default for now; the interpreter runs its code at 140–250 M instructions/s, as in M4-15, and 60–200 times slower than native. Start-up without Node's snapshot: `node -e 1` takes about 4 s of CPU in the guest once the module is compiled.
- **Done when:** in CI, `wasmos pull` of the package followed by `node` running a script that reads a file, starts a child process and makes an HTTP request passes; the default mode and the numbers behind it are recorded here; and arch §8.11 and Appendix D question 10 say what was built.
- **Outcome:** done on 2026-12-07.
  - **Default mode:** the JIT, 2 to 23 times faster than `--jitless` in the table above. `--jitless` stays a flag. arch §8.11 and Appendix D question 10 record it.
  - **CI:** the `nodejs` job pulls `ghcr.io/wasmos-pkgs/wasmos-node:v2-26.14.0` and runs `tests/node/check.py`: `node --version`, then `tests/node/demo.mjs`, which reads a file from a bind mount, runs `node` as a child with `execFile`, and fetches from an HTTP server on loopback (`fetch` parses HTTP with llhttp, which is WebAssembly, so V8's WebAssembly runs too). Each output is compared with what Linux prints. A cold run takes about 40 s, most of it compiling `node`; compiled code is cached between runs. The job pulls the image from `wasmos-pkgs/images`, not the bare `nodejs` package: a package image holds only its own files, and `node` needs `libc.so` from `musl`.
  - **The package since 2026-12-04** (`P`, `nodejs` rev 9): full ICU and the inspector are built, and the CPU profiler walks from the last exit frame; V8's WebAssembly trap handler is on; `memory.copy`, `memory.fill` and `memory.init` see another thread's `memory.grow`; V8 gives `mmap` no random address hints; addons that node-gyp builds inside WasmOS have threads. The image `wasmos-node:v2-26` is `wasmos:v2` with `nodejs`, `npm`, `python`, `make` and `clang`, so `npm install` builds native addons, and `procps-ng` and `util-linux`.
  - **Prebuilt addons:** napi-rs addons have no `linux-riscv64-musl` build upstream, so `wasmos-pkgs/node-addons` builds them as wasm64 side modules under that name, the one Node's loaders look for inside WasmOS (`process.arch` is `riscv64`): rolldown's binding (and through it Vite and Vitest), oxfmt's, and openclaw's `proc-safe` and `fs-safe`. pnpm runs, on the vector extension (M4-26).
  - **The workload that proved it: openclaw**, a large Node.js application with native dependencies. Under the kernel, `pnpm install`, its build (tsdown and rolldown), and two of its Vitest configurations run with four workers: `unit-fast` passed 15,162 tests and failed 93, all timeouts or performance budgets; `process` passed 1,132 and failed 26, and of the 30 files with a failure, rerun alone, 183 tests pass and 1 fails (a `spawnSync` timeout at load 17). Nothing crashed. Run locally, with `wasmos run --init`.
  - **What the kernel gained for it** (2026-12-04 to 2026-12-07; each commit says why): Unix98 pseudo-terminals; inotify; `prctl(PR_SET_CHILD_SUBREAPER)`; `sendfile` and `copy_file_range`; `renameat2` flags and `openat2`; resource limits that are kept and inherited, with `RLIMIT_AS` and `RLIMIT_DATA` unlimited; `kill(-pgid)` for a group of zombies; `getdents64` from a snapshot; open files that follow `rename` and `unlink`; bind mounts with the host's permission bits; in `/proc`, links and `fdinfo` for descriptors, `mountinfo` and `mounts`, `limits`, start times, zombies, `oom_score_adj`, `btime` and `uptime`; faults of RV64 code delivered to a handler that can edit the registers; signal handlers called by their WebAssembly type; 128 MiB Wasm stacks per thread; `--max-vmas`; a default `TASK_SIZE` of 256 GiB, since V8 reserves about 8 GiB per WebAssembly memory; `wasmos run --init`, a built-in init as with `docker run --init`; and host signals passed on to the guest.
  - **Left for later:**
    - Node's startup snapshot and code cache, which need the target `node` to run at build time (`node -e 1` takes about 4 s of CPU without them); `node:ffi`; Temporal.
    - Speed. Under load, process start-up misses deadlines of 5 to 20 s that openclaw's tests set; the translating tier (M4-16) is the fix.
    - Not reproduced: one openclaw test hung once, where a broker process is killed with `SIGKILL` while it spawns a child; 16 runs since passed.
    - `wchan` in `/proc/<pid>`; `sqlite-vec` for riscv64; openclaw's other Vitest configurations.

### M4-18 · RISC-V executables, translated ahead of time `L`
Repo: K · Depends: M3-04 · Model: Fable 5.2
- **Do:** Run statically linked `linux/riscv64` ELF executables (arch §8.12, `abi.md` §16). Recognise the file in `execve`, `SYS_spawn` and `#!` resolution; translate RV64GC straight to Cranelift IR in a crate of its own, with no WebAssembly in between and with the original functions kept; compile through one generic hook in the Wasmtime fork; cache the result in memory and on disk under a key that changes with the translator.
- **Done when:** the `rv64/` fixtures (arithmetic and control flow against a native build, C++ exceptions, `fork`/`clone`/`posix_spawn`/`execv`, a crash report) pass in CI from the ELF files alone, a second host loads them from the disk cache, and damaged files are `ENOEXEC`.
- **Outcome:** done on 2026-12-02 (Linear SUB-2572), released in 0.2.10.
  - **Recognition (`crates/abi/src/image.rs`, `crates/kernel/src/syscall/{spawn_exec,spawn_async}.rs`):** `ImageFormat::sniff` tells a WebAssembly module from a RISC-V executable by the identifying header fields. The kernel stays engine-free; what the file is worth is decided when the VM layer loads it.
  - **Translator (`crates/rv64-aot`):** decoder, function and basic-block recovery (symbols, call targets, jump tables, code pointers in data), a per-function register dataflow, and the lowering to Cranelift IR. It depends on `wasmos-abi` and on `wasmtime-environ` / `wasmtime-internal-cranelift` only, which `architecture_guards.rs` enforces. The file is untrusted input: sizes are bounded and about 4,000 damaged variants of a fixture are refused or translated without a panic (`crates/rv64-aot/tests/translate.rs`).
  - **Compile and cache (`crates/vm/src/{rv64,module_cache}.rs`):** one branch in `ModuleCache`. The key adds a build-time fingerprint of the translator's sources, the `abi` crate and `patches/`; a disk hit translates nothing.
  - **The fork (`patches/`, arch §15):** `CodeBuilder::compile_module_with_foreign_code` and `ForeignFunctionSource`, additive and without RISC-V knowledge (+147, +33 and +460 patch lines in `wasmtime`, `wasmtime-environ`, `wasmtime-internal-cranelift`).
  - **No postlink:** the header flags, the kernel-block import and the `fork` unwind/rewind come from the translator by construction; there is no frame buffer (`abi.md` §16.5).
  - **Found on the way:** the kernel's auxiliary vector has no `AT_PHDR`, which static musl needs for TLS and the exception tables, so `_start` adds it. musl's `posix_spawn` uses `clone(CLONE_VM | CLONE_VFORK)`, which the kernel refuses; the module turns it into a `fork` whose child starts on the given stack (`abi.md` §16.3, arch Appendix D question 12). `abi.md` §5.4 said `clone` through `SYS__syscall` fails with `ENOSYS`, but the kernel forks there, and `postlink` did not instrument callers of that import, so a WebAssembly module that forked this way ran on with the state *unwinding*. Decided: the kernel is right and the rule is that any call through `SYS__syscall` may fork. The ABI table now marks the import `is_process_fork` (`crates/abi/syscalls/generate.py`, `wasmos-abi` 2.0.2), which is what `postlink` reads; `postlink` also takes `syscall` as a fork-reaching name (toolchain 0.2.11, built against `abi-v2.0.2`). Translated RISC-V code already checked after every such call. Cost on WebAssembly: everything that can reach libc's `syscall()` is instrumented; in `lld`, 15,937 functions reach it by direct calls against 418 that reach `fork` today, mostly through `__cxa_guard_acquire`. SUB-2591 (constant numbers use the typed imports) brings that back down. Binaries have to be relinked with the new `postlink` to be correct here.
  - **Fixtures:** `crates/kernel/tests/fixtures/rv64/` (Zig 0.16.0, `build.sh`), recorded in `manifest.json`; `scripts/check-fixtures.py` and `fixtures_manifest.rs` accept `.elf`, and `scripts/rebuild-fixtures.py` leaves them alone.
  - **Hosts:** run locally on macOS arm64 only. In CI the workspace tests cover linux-x86_64 and darwin-arm64, and the `rv64-other-hosts` job runs the translator's and the end-to-end tests on linux-arm64 and windows-x86_64 (`.github/workflows/ci.yml`, pinned by `architecture_guards.rs`). The first CI run is the first time the lowering meets the x86-64 backend.
  - **Left for later:** signal handlers (M4-19, since done), threads (M4-20, since done), a benchmark (M4-21), code of 32 MiB or more (M4-22, since done), dynamically linked executables (M4-23, since done), and extensions beyond RV64GC (M4-24).

### M4-19 · Signal handlers in RISC-V executables `M`
Repo: K · Depends: M4-18 · Model: Fable 5.2
- **Do:** Have the translated module export `__submilli_signal_poll` and call it where libc would (after each `ecall`, and from the engine safepoint): fetch the signal with `SYS_sigdeliver`, run the RISC-V handler on the frame the kernel built, return through `rt_sigreturn`, and restart an interrupted call on the restart code (`abi.md` §5.5, §10). Registers must be in their globals wherever a poll can run.
- **Needed by Go (M4-25):** the frame has to be Linux's riscv64 `rt_sigframe` (`siginfo`, then `ucontext` with the 32 integer registers and the floating-point state), not the compact wasm64 one of `abi.md` §10.5. The Go runtime's handler reads `pc` and `sp` from it and rewrites them to preempt a goroutine, so `rt_sigreturn` must load every register back from the frame. It runs its handlers on a `sigaltstack`.
- **Done when:** a RISC-V build of the signal fixtures passes: a handler interrupts `sleep` and a compute loop, `SA_RESTART`, `sigaltstack`, `siglongjmp` out of a handler; a handler that changes `pc` in its `ucontext` resumes there. Today a handler never runs and its signal stays pending, so blocking calls keep returning `EINTR`.
- **Outcome:** done on 2026-12-02. The kernel is unchanged; everything is in the translator and one hook in the fork (`abi.md` §16.6, arch §8.12).
  - **No `__submilli_signal_poll`, against the text above.** That function takes and returns nothing and is called from the middle of a function, where the guest's registers are SSA values it cannot reach, and it could not send its caller to the handler. If the module had a function of that name, the engine would call it from every prologue. Instead the poll is code of the interrupted function: after an `ecall` it reads `signal_pending` itself, and at loop headers and function entries the engine's epoch check branches to a cold block of the function that stores its changed registers and leaves.
  - **The fork (`patches/`, arch §15):** `ForeignFunctionSource::takes_signal_poll`, `ForeignCx::entry_poll` and `ForeignCx::loop_header_with_poll`, +55 patch lines in `wasmtime-internal-cranelift`, no RISC-V knowledge. The fast path of the check is unchanged.
  - **Delivery (`crates/rv64-aot/src/lower/signal.rs`):** `__rv64_signal` calls `SYS_sigdeliver`, writes Linux's riscv64 `rt_sigframe` (1088 bytes) below the kernel's frame, sets `a0`..`a2`, `sp` and `ra`, and returns the handler's address to the loop in `__rv64_enter`. `ra` is one extra table slot after the code, which holds `__rv64_sigreturn`; that function and an explicit `rt_sigreturn` load every register and `pc` from the frame. No native frame is held, so `siglongjmp`, a rewritten `pc` and `fork` in a handler need nothing more.
  - **Restart (`lower/syscall.rs`, `program.rs`):** every `ecall` now starts a basic block, and on the restart code the frame's `pc` is the `ecall` itself. A typed `ecall` therefore compares `a7` with its constant at run time and falls back to `SYS__syscall`, which every module now imports.
  - **`rt_sigaction`:** riscv64's `struct sigaction` has no `sa_restorer`, so the mask is one word earlier than the kernel reads it. The module converts both structures in 64 bytes of the kernel block that were reserved and are now scratch (`abi.md` §6, `wasmos_abi::kernel_block::SCRATCH_OFFSET`).
  - **Dataflow (`flow.rs`):** a register a loop has changed is live at its header, since a poll there stores it.
  - **Fixture:** `rv64/signals.c` (`crates/vm/tests/rv64_elf.rs`). Besides the list above: the `siginfo` and `ucontext` a handler gets, masks, a mask edited in the `ucontext`, nested handlers, a chain of tail calls interrupted at function entry, integer and floating-point registers across an interrupted loop, `fork` in a handler, and `a0` and `fa0` rewritten along with `pc`. The kernel has no interval timers yet, so the asynchronous signals come from a child that calls `kill`. Removing either poll makes the test hang.
  - **Still different from Linux, and what M4-25 will meet first:** a signal raised by a fault takes its default action (arch §3.5), so the Go runtime's `SIGSEGV` handler does not turn a nil dereference into a panic; the process dies with the signal. Here a trap loses nothing of the guest's state, so this could be lifted for RISC-V executables. `setitimer` is a stub, so `SIGPROF` never arrives. Two frames go on the stack, 1488 bytes together.
  - **Hosts:** run locally on macOS arm64 only, as M4-18.

### M4-20 · Threads in RISC-V executables `M`
Repo: K · Depends: M4-18 · Model: Fable 5.2
- **Do:** Map `clone(CLONE_VM | CLONE_THREAD | ...)` onto `SYS_thread_clone` and export `__submilli_thread_start`, which loads the new thread's `sp`, `tp` and start address and enters guest code. Honour `CLONE_SETTLS`, `CLONE_PARENT_SETTID` and `CLONE_CHILD_CLEARTID`; make `lr`/`sc` and the atomic instructions correct between fibers of one process.
- **Done when:** a RISC-V build of the thread fixtures passes (`pthread_create`/`join`, mutex and condition variable, thread-local storage per thread), and so does a thread made with a raw `clone` and no `CLONE_SETTLS`, the way the Go runtime makes one (flags `0x50f00`). Today `pthread_create` returns `EAGAIN` and the raw call `ENOSYS`.
- **Outcome:** done on 2026-12-02. The kernel and the VM layer are unchanged, and so is the fork; everything is in the translator (`abi.md` §16.8, arch §8.12).
  - **The whole register file, against the text above.** `sp`, `tp` and the start address are not enough: Linux starts the thread with a copy of every register, and a static executable needs at least `gp` from it, a thread made without `CLONE_SETTLS` its creator's `tp`. A thread is another instance of the module, so the copy travels through memory: `__rv64_thread_clone` maps a page, writes the registers and the address after the `ecall` into it and passes it to `SYS_thread_clone` as `boot`; `__submilli_thread_start` loads it in the new instance and unmaps it (`crates/rv64-aot/src/lower/thread.rs`). Instances come from a pool, so everything is loaded, not only what differs from zero.
  - **Why a page.** The new thread's stack is not free to use: Linux writes nothing there, and the Go runtime stores the thread's arguments below the stack pointer it passes. The kernel block's scratch area is the creator's, which may call `clone` again before the first thread runs. Cost: one `mmap` and one `munmap` per thread.
  - **`clone` (`lower/syscall.rs`):** with `CLONE_THREAD` in the flags it goes to the module's function, from a typed `ecall` and from one whose number is only known at run time (`syscall(SYS_clone, ...)`). The flags reach `SYS_thread_clone` unchanged, so the kernel does `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID`; `CLONE_SETTLS` is the module's. Every module now imports `SYS_mmap`, `SYS_munmap` and `SYS_thread_clone`.
  - **`fork` from a thread:** the kernel calls `__submilli_thread_start` again in both processes, so it has the rewind `_start` has (`lower/glue.rs`).
  - **`lr`/`sc`:** each instruction was already one atomic host operation, and the reservation is per instance. What was wrong between threads is that `sc` compared only the value: a thread preempted between `lr` and `sc` could store over a word another thread had changed and changed back. A function with an `sc` now drops the reservation at its entry, at its loop headers, after a call and after an `ecall`, which are the places another thread can run. Compiler-generated sequences have none of them between the two instructions. A hand-written sequence with a call or a loop in between now always fails, which the specification allows.
  - **`abi.md` §7.1 corrected:** it said the kernel does not read what `boot` points to. It reads the word at `boot + 16` as the TLS block for `__wasm_init_tls` (`crates/vm/src/lifecycle/threads.rs`). The page keeps that word zero.
  - **Fixture:** `rv64/threads.c` (`crates/vm/tests/rv64_elf.rs`). Besides the list above: thread-specific keys, two busy threads that must take turns, counters under `amoadd`, compare-and-swap and a spinlock with four threads, an `sc` that must fail after another thread wrote the word back and after a system call, `pthread_kill`, `fork` from a thread, a detached thread, 6,000 threads one after another and 6,000 refused `clone` calls (a page left behind by each would exhaust the OS), and the raw `clone` with and without the thread-id flags, which checks `s2`, `fs0`, `tp` and the words below the stack pointer in the new thread. Nine deliberate breaks of the new code each fail the test.
  - **Still different from Linux** (Linear SUB-2595, which has a recommendation for each). Since done:
    - A null stack was `EINVAL`. Since SUB-2595 it is the creator's stack pointer, in the translator (`abi.md` §16.3). `clone` without `CLONE_FS` or `CLONE_FILES` stays `EINVAL`: the kernel has one descriptor table and one working directory per process. `abi.md` §16.3 now says so.
    - A `fork` by another thread between `clone` and the new thread's first step left the page mapped in the child. Since SUB-2595 the page is `MADV_DONTFORK`: one more import (`SYS_madvise`) and one more system call per thread. The new thread is queued ahead of its creator, so only a third thread that is already waiting can fork in that window; the `threads` fixture does that and fails without the call.
    - Left as it is: an `lr`/`sc` pair with a call or a loop between the two never succeeds, where on Linux it does when nothing interferes. If a program needs it, the kernel counts thread switches in the kernel block and `sc` compares the count, which replaces the static rule. The interpreter follows the same rule (M4-02).
  - **Not run:** a Go binary. M4-25 is next and will meet the counter CSRs first (`rdtime` is still an illegal instruction).
  - **Hosts:** run locally on macOS arm64 only, as M4-18.

### M4-21 · RISC-V executables: benchmark `S`
Repo: K · Depends: M4-18 · Model: Opus 5.5
- **Do:** Record translation time, compile time, code size and run time for one compute-bound and one call-heavy program against the same source built for wasm64, on x86-64 and arm64. Also the time to create and join a thread: a RISC-V thread costs one `mmap`, one `madvise` and one `munmap` more than a wasm64 one (M4-20, SUB-2595), and that number decides whether the page is worth replacing (Linear SUB-2595, item 2).
- **Done when:** the numbers are in the issue, with the two or three changes they suggest.
- **Outcome:** done on 2026-12-08. The kernel is unchanged; this adds the benchmark and what it found.
  - **Benchmark** (`tests/bench/rv64_exe.py`, `tests/bench/rv64/`): one C program built as a static riscv64 executable (Zig 0.16.0) and as a wasm64 module (toolchain 0.2.12), both `-O2 -ffp-contract=off` and committed, and natively by the host's `cc` for reference. Compute-bound: `sha256` (integer), `nbody` (doubles, `sqrt`), `matmul` (256 × 256 doubles). Call-heavy: `fib(38)` (direct recursion), `indirect` (160 M calls through a table of four pointers), `sort` (a heap sort of 1 Mi words calling its comparison through a pointer; in the program because Zig's libc has its own `qsort`). Each case times itself, so start-up is not in it, and prints a check value that is the same in every build. Compile cost comes from `cargo run -p wasmos-vm --example compile_time`: `wasmos_rv64_aot::translate` (decode, recovery, dataflow, the module's description), then the engine's compile with no cache, which for the executable includes lowering each function to Cranelift IR. Best of five rounds, the builds taking turns in each. Linux numbers from the `bench-rv64` workflow (run 48021178477, GitHub's shared runners); macOS on an M4 Pro that was also running other builds.

    | | Linux x86-64 rv64 | wasm64 | Linux arm64 rv64 | wasm64 | macOS arm64 rv64 | wasm64 |
    |---|---:|---:|---:|---:|---:|---:|
    | code in the file (KiB) | 29 | 42 | 29 | 42 | 29 | 42 |
    | translate (ms) | 2.5 | – | 2.4 | – | 1.7 | – |
    | compile (ms) | 140 | 35 | 127 | 27 | 58 | 13 |
    | CPU, whole process (ms) | 340 | 110 | 287 | 87 | 179 | 63 |
    | peak memory, whole process (MiB) | 67 | 25 | 62 | 22 | 87 | 30 |
    | compiled module (KiB) | 774 | 212 | 646 | 276 | 598 | 212 |
    | `wasmos run`, cold cache (ms) | 155 | 52 | 139 | 48 | 108 | 22 |
    | `wasmos run`, warm cache (ms) | 4 | 4 | 12 | 9 | 6 | 5 |

    | Case, ms | x86-64 native | wasm64 | rv64 | rv64 ÷ wasm64 | arm64 native | wasm64 | rv64 | rv64 ÷ wasm64 | macOS native | wasm64 | rv64 | rv64 ÷ wasm64 |
    |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
    | `sha256` | 208 | 356 | 703 | 1.98 | 357 | 391 | 629 | 1.61 | 158 | 209 | 396 | 1.90 |
    | `nbody` | 285 | 383 | 974 | 2.54 | 341 | 559 | 1721 | 3.08 | 160 | 215 | 542 | 2.52 |
    | `matmul` | 313 | 635 | 2299 | 3.62 | 259 | 581 | 2568 | 4.42 | 135 | 255 | 1075 | 4.22 |
    | `fib` | 86 | 200 | 550 | 2.76 | 87 | 240 | 637 | 2.65 | 81 | 207 | 333 | 1.61 |
    | `indirect` | 316 | 779 | 2081 | 2.67 | 283 | 934 | 2381 | 2.55 | 122 | 538 | 1463 | 2.72 |
    | `sort` | 159 | 293 | 638 | 2.18 | 122 | 373 | 745 | 1.99 | 81 | 168 | 391 | 2.32 |
    | 2,000 threads | 52 | 134 | 167 | 1.25 | 58 | 145 | 194 | 1.34 | 28 | 56 | 89 | 1.61 |

  - **In short:** translated code runs at 1.6 to 4.4 times the time of the same program as wasm64, and 2 to 10 times native; getting it costs 4 to 5 times the compile time, about 3 times the memory and 2.3 to 3.7 times the compiled size of the wasm64 module, from less code going in. Translation proper is 2 ms; the compile is the cost. With the module in the disk cache, start-up is the same as for wasm64.
  - **Where the time goes**, read from the compiled code on macOS arm64 (`compile_time FILE OUT` writes the module; `llvm-objdump -d` reads it, function names included when the executable has symbols):
    - **Calls.** `fib` is 188 host instructions against 76 for wasm64. Around each call it stores the 7 registers it holds to the register file's globals and loads 6 back; the callee loads 7 at entry, dispatches on the entry address, and stores 7 before returning, and the caller compares the returned address with the one it expects. wasm64 passes the argument in a register.
    - **Loops.** `main`, where the compute cases are inlined, is 7,072 instructions against 2,459, with 1,366 loads from the native stack (spill slots) against 234. Every floating-point operation is followed by an `fcmp` and an `fcsel` that make a NaN result the canonical one (93 in `main`, none in wasm64), and each access through a pointer that a loop advances tests it against the null page again (`cmp #0x10000`, `b.lo`) on every iteration. The bounds check and the epoch check are in both.
    - **Large functions.** `printf_core` is 6.0 KB of RISC-V code and 137 KB of host code, 34,392 instructions of which 18,479 are loads and stores on the native stack; as wasm64 it is 6,061 instructions. This is where the compile time and the module's size go.
    - **Threads.** A RISC-V thread costs 45 µs to create and join against 28 µs for wasm64 on macOS (84 against 67 µs on x86-64). The page its registers travel in (M4-20; `mmap`, `madvise`, `munmap`, SUB-2595) is 5 to 6 µs of that, measured alone. The rest is not attributed here.
  - **The changes they suggest**, in the order of what they would save:
    1. **Registers as parameters between translated functions.** A direct call to a known guest function passes the registers its callee may read as arguments and returns the ones it may write, from the dataflow the translator already has (`flow.rs`); the globals stay what an unknown target, an `ecall`, a signal poll and `fork` see. It removes most of the per-call traffic above, the larger part of `fib`, `indirect` and `sort`.
    2. **Two per-access costs out of loops.** Make a NaN canonical only where its bits can be seen (a store, `fmv.x.*`, sign injection, `fclass`, a register written back to its global) rather than after every operation: an operation on any NaN gives a NaN, which is then made canonical where it is seen. And keep a register known not to be null across an addition of a small constant, also around a loop, so that a pointer tested once before a loop is not tested in it (arch §8.12 *Null pointers*). Both are absent from wasm64's loops and present in every iteration of `nbody` and `matmul`.
    3. **Code size of large functions.** Most of a large function is spill code: the register file as SSA values lives across the whole function. Candidate: above a size bound, keep it in its globals between blocks, as the null-check rule already stores registers on the normal path above 256 tests, and measure compile time, module size and run time on the Go toolchain (M4-25) before choosing the bound.
  - **Decided: the thread page stays** (SUB-2595, item 2). It is about an eighth of a thread's cost and a third of the gap to wasm64; removing it would make the VM layer know RISC-V modules.
  - **Not about RISC-V, found on the way:** in wasm64 every call through a pointer goes through `__postlink_gate` (the dyncall gate, `abi.md` §12), which makes `indirect` 2.5 to 4.4 times native there; musl's `qsort` also calls `memcpy` for every swap. An executable with symbols compiles to about twice the size of the stripped one: the rest is `.wasmtime.dwarf` for backtraces (668 KiB for this program).
  - **Workflow:** `.github/workflows/bench-rv64.yml` runs the script by hand on linux-x86_64 and linux-arm64 and puts the tables in the job summary. Shared runners are noisy, so the ratios, measured side by side in each round, are the numbers to compare.

### M4-22 · RISC-V executables with 32 MiB of code or more `M`
Repo: K · Depends: M4-18 · Model: Fable 5.2
- **Do:** Remove the bound that comes from the function table having one slot per two bytes of code (capped below `DYN_BASE`, and eight bytes of budget a slot). Candidates: a slot per function start with a search for other targets, or a table per code range.
- **Done when:** an executable with more than 32 MiB of code runs, and a small program's table costs less budget than today.
- **Outcome:** done on 2026-12-08. The table has a slot per sixteen bytes of code instead of two, and a module may have several tables (arch §8.12 *The function table*, `abi.md` §16.1 and §16.2; `crates/rv64-aot/src/tables.rs`).
  - **Neither candidate as written.** A slot per function start needs a map from an address to its slot before the call: a search, or a jump table in code that every indirect call of the program would share, with one indirect branch for all of them. A table per code range removes the bound and leaves the cost. What was built keeps the one-step `call_indirect` and makes the slot coarser.
  - **Sixteen bytes.** A slot holds the first function that starts in it, so a call of a function's first instruction arrives directly unless another function starts earlier in the same sixteen bytes; the function the slot holds then passes the address to the one that contains it, as it does an address in the tail of the function before it. That is one more call at most. A first version passed an address from each function to the next, and four functions of four bytes in one slot, called in turn, took twice as long as before. Measured with the translator's own function boundaries:

    | executable | code | functions that start in a slot after another, at 16 bytes | at 32 bytes | table before | table now |
    |---|---:|---:|---:|---:|---:|
    | Go 1.27.4 `cmd/compile` | 9.5 MiB | 0 of 23,471 | 11.6% | 37.8 MiB | 4.7 MiB |
    | Go hello world | 467 KiB | 0 of 1,705 | 3.6% | 1,868 KiB | 233 KiB |
    | `torture.elf` (C, musl) | 45 KiB | 4 of 110 | 5.5% | 181 KiB | 22 KiB |
    | `exceptions.elf` (C++) | 140 KiB | 7 of 293 | 4.8% | 563 KiB | 70 KiB |
    | `threads.elf` | 20 KiB | 9 of 124 | 14.5% | 82 KiB | 10 KiB |

    The table is charged to every thread, so the eightfold is per thread.
  - **More than 32 MiB.** A generated Go program of 180,000 functions, 38.5 MiB of code in a 92 MiB file, runs and prints what its native build prints, with half of the calls on a second goroutine; before, it was `ENOEXEC`. Translating and compiling it took 41 s (twice that with the machine busy) and 6.0 GiB at peak on an M-series laptop; the compiled module is 523 MiB. It is not a fixture for those reasons. In CI: `tablesfar.elf`, whose code spans 64 MiB in two places (`crates/vm/tests/rv64_elf.rs`), and the layout of several tables under a lowered limit (`tables/tests.rs`).
  - **Speed** (`tests/bench/rv64/bench.elf`, best of 6 rounds that ran both builds in turn, on a busy machine): `indirect` 1,497 ms to 1,052 ms, `sort` 397 ms to 364 ms, `fib` 335 ms to 331 ms; `sha256`, `nbody` and `matmul` moved by less than they vary. The four targets of `indirect` are entry points inside one function of the stripped file, so that case measures the function's entry dispatch, which this change reordered: an address that is not the function's start is tested against its bounds once, before any register is loaded. A call through a pointer of a four-byte function costs 3.8 ns when its slot holds it (4.0 ns before) and 5.0 ns when the slot holds another function.
  - **What bounds an executable now:** the engine's million functions per module (995,904 for the executable, enter-anywhere copies included), and sixteen tables: 4 GiB of code that lies together, fewer when it is spread out, because the empty slots between pieces of code are limited to 1 MiB of addresses in all. Both are `ENOEXEC`. Not tried: anything larger than the 38.5 MiB program. Its compiled module is 14 times the size of its code, so about 150 MiB of code would make 2 GiB of machine code, and what the engine does there is unknown.
  - **A file's code is held to the file's size**, and the translator stops at the function limit before it builds anything per function. The 32 MiB check had been the only thing that bounded the translator's work on a hostile file: segments can name the same bytes at many addresses, and a file of `jal ra, +4` is a function every four bytes. Likewise the limit on empty slots: without it, 8 KiB of code in 4,000 pieces 1 MiB apart asked for sixteen full tables, 1 GiB of host memory at compile time. Both were found in review.
  - **A process with several tables has room for fewer threads:** the 1,024 tables a process may hold (M1-11) are counted per instance, so two tables allow 512 threads. Left as it is: only an executable linked with its code far apart has two.
  - **The bound was 20 MiB in practice.** The engine's parser allows one element segment ten million entries, and the table of one piece of code was one segment: a Go program with 22.6 MiB of code failed with `failed to parse WebAssembly module` before this change and runs now. Segments are cut at 4 Mi slots.
  - **Found on the way, not fixed:** on macOS the kernel process takes about 30 s to exit after running that 180,000-function module from the cache: Wasmtime unregisters its unwind entries one at a time (`__deregister_frame`), which is what libunwind's interface asks for. With libgcc, as on glibc Linux, the module's unwind table is one registration.

### M4-23 · Dynamically linked RISC-V executables `L`
Repo: K · Depends: M4-18 · Model: Fable 5.2
- **Do:** Decide arch Appendix D question 11 first: translate each shared object into its own module and bind them as the dynamic-link runtime binds WebAssembly libraries, or run the program's own `ld.so` over one address space of translated code. Then build it: `PT_INTERP`, relocations, `dlopen`, and a cache entry per object. Today a file with `PT_INTERP` is `ENOEXEC`.
- **Done when:** a dynamically linked `linux/riscv64` program from a stock distribution image runs, with its libraries compiled once and shared between programs.
- **Outcome:** done on 2026-12-09. Question 11 is decided: the program's own dynamic linker does the linking, over one address space of code that is translated a file at a time (arch §8.14, `abi.md` §16.10).
  - **Why the program's `ld.so`.** Binding the libraries in the kernel would be a second dynamic linker that has to agree with each libc's own: musl's linker is its libc, and glibc's shares state with `libc.so.6` (thread-local storage, `dlopen`, IFUNCs, symbol versions). All of that is stores to memory and system calls, which worked already. What was missing is narrow: code for the bytes a linker maps, and 4 KiB pages.
  - **What runs.** From Alpine Linux 3.22 for riscv64 (musl), unchanged: `busybox` and its shell with pipelines, `apk` (five libraries, OpenSSL among them), `ldd`. From Debian 13 for riscv64 (glibc 2.41), unchanged: `bash`, `dash`, coreutils, `sed`, `perl`, `dpkg`, `apt` (C++), `ldd`. In CI: Alpine's `/lib/ld-musl-riscv64.so.1` and `/bin/busybox` are fixtures as shipped (`fixtures/rv64/alpine/`), and a program of ours linked against them covers calls both ways, a library's data and thread-local storage, `longjmp` and a signal handler through a library, four threads of which one is the first to `dlopen`, `dlsym` and `dladdr`, `fork`, and `execl` of itself, as a position-independent executable and as one linked for a fixed address (`fixtures/rv64/dyn/`, `crates/vm/tests/rv64_dynamic.rs`). Debian was run by hand.
  - **A module per file, compiled once.** The translator has a second mode (`translate_object`): a module with the file's code and none of its data, that imports the executable's register file and runs at whatever address it is mapped (`rv64.bias`). A table of the executable, the directory, has a slot per 64 KiB holding the module mapped there, and an indirect jump that leaves its module goes through it. The cache key is the file's SHA-256, the translator's fingerprint and the mode, so a library is one entry in memory and on disk whichever program maps it: the test runs `busybox` and then our program on one host and counts five compilations for the five files, with libc taken from the first program.
  - **The kernel learns of code from `mmap`.** A private file mapping with `PROT_EXEC` ends in a control that has the VM bind the file's module at the address (`SyscallControl::MapCode`, `crates/vm/src/rv64_link.rs`). `dlopen` needed nothing more. The linker itself is the one file the kernel loads, in the pass that preloads a WebAssembly program's libraries.
  - **4 KiB pages, emulated** (arch §6.6). Distribution binaries are linked for 4 KiB pages and a library's segments meet inside one 64 KiB kernel page, so these processes are told `AT_PAGESZ` 4096 and a layer in front of the mapping calls turns them into calls for whole kernel pages, keeping a neighbour's bytes across a fixed mapping. Protection is per kernel page: a 4 KiB guard page does not guard. Static executables keep 64 KiB.
  - **Threads share one set of instances**, unlike in a static executable, where a thread is an instance: with a module per library that would be every table again per thread. The VM swaps the register file, 70 globals, when another thread of the process runs.
  - **Measured** (macOS arm64, release build; the same source static and dynamic, best of 3):

    | | cold | from the disk cache |
    |---|---:|---:|
    | Alpine `busybox echo` (program and libc) | 0.93 s | 0.07 s |
    | Alpine `apk --version` (four more libraries, libc cached) | 2.2 s | 0.41 s |
    | Debian `bash -c 'echo hi; ls / \| wc -l'` (three programs, glibc) | 3.6 s | 0.30 s |

    | `tests/bench/rv64/bench.c` | static | dynamic |
    |---|---:|---:|
    | `sha256` | 373 ms | 339 ms |
    | `nbody` | 503 ms | 552 ms |
    | `matmul` | 1,120 ms | 1,076 ms |
    | `fib` | 329 ms | 327 ms |
    | `indirect` | 968 ms | 881 ms |
    | `sort` | 289 ms | 280 ms |
    | 2,000 threads | 83 ms | 101 ms |

    The differences in the compute cases are within what they vary by. A call into a library costs 6.8 ns against 3.1 ns for a direct call in the same module, because a PLT stub is an indirect jump and it leaves the module; through a pointer it is 6.6 ns against 3.6 ns. A thread costs 51 µs against 41 µs.
  - **A dynamic linker run as a command** works too (`ld.so PROGRAM`, `ldd`): an `ET_DYN` executable without `PT_INTERP` and with a `DT_SONAME` gets the directory and small pages, and the program it maps is bound as an object.
  - **Functions in stripped libraries** are found from `.dynsym`, relative relocations (also `DT_RELR`), `DT_INIT`/`DT_FINI` and `.eh_frame_hdr` (`crates/rv64-aot/src/elf/hints.rs`).
  - **A translator defect found by Debian's `bash`, older than this change:** a constant a program loads (`lui`+`addi`) that happens to be the address of code was taken for a function's start even in the middle of an instruction, and the function it cut in two ended in an illegal instruction (`SIGILL` in `waitchld`). A position-independent file is translated at 64 KiB, where small integers are addresses. Such a guess now counts only where the sweep of the code finds an instruction (`Program::new`; test in `crates/rv64-aot/tests/translate.rs`).
  - **Left as differences from Linux** (`abi.md` §16.10): `munmap` does not unbind a library's code, so a jump into a library glibc unloaded runs stale code instead of faulting; guard pages narrower than 64 KiB; `mremap` of a mapping that does not start on a kernel page is `ENOMEM`; a file with `DT_TEXTREL` gets no code. Each mapping of code reads and hashes its file whole, a few milliseconds per `execve` for libc.
  - **No engine change.** The modules are bound with imports, exports and tables the engine already has.

### M4-24 · RISC-V extensions beyond RV64GC `M`
Repo: K · Depends: M4-18 · Model: Opus 5.5
- **Do:** Translate the extensions compilers now emit by default for newer profiles, starting with Zba, Zbb, Zbs and Zicond, and report them in `AT_HWCAP` / `riscv_hwprobe` only once translated (arch Appendix D question 7). Today an instruction outside RV64GC is `SIGILL` when reached. The decoder is shared with the interpreter (M4-01), so each extension is added to both in the same change, and reported only when both run it.
- **Done when:** a program built with `-march=rv64gc_zba_zbb_zbs_zicond` passes the torture fixture, and `riscv-tests` for those extensions pass through the translator.

### M4-25 · The Go toolchain as the first RISC-V package `M`
Repo: K, P · Depends: M4-19, M4-20 · Model: Opus 5.5
- **Do:** Publish the upstream `linux/riscv64` Go distribution as a package and run it. Go is the candidate because porting its compiler and runtime to `wasm64-submilli-linux-musl` is a large job, while its release binaries are statically linked RV64GC and need nothing from a libc. In `P`: a recipe that repackages the release archive under `/usr/local/go`, and a package check that accepts a static RISC-V ELF where it now requires a WebAssembly binary. In `K`: the three counter CSRs, read by `rdcycle`, `rdtime` and `rdinstret` (the runtime's `cputicks` is `rdtime`; today it is an illegal instruction), and whatever the run below turns up.
- **Measured on 2026-12-02** with Go 1.27.4 and the kernel of M4-18: every tool is a static executable with 0.9 to 9.5 MiB of code (`compile` is the largest), so none meets the 32 MiB bound of M4-22. `gofmt` is recognised, translated and compiled in about 3 seconds, and a crash report names Go's functions from the ELF symbol table. With the counter CSRs filled in, the runtime finishes its start-up: it reserves about 1.1 GiB of `PROT_NONE` address space, installs its signal handlers, then fails at its first `clone` for a thread (`ENOSYS`) and the OS reports a deadlock. Nothing else failed on the way. `go build` will also need handlers that run (`SIGCHLD` from the tools it starts, `SIGURG` for preemption): a signal whose handler never runs stays pending and makes every blocking call return `EINTR`.
- **Since M4-20:** `clone` for a thread works. Three differences from Linux are left (Linear SUB-2595), and none stood in the way. Checked on the run below and against the release's sources: the runtime passes a stack and the flags `0x50f00`, and its `lr`/`sc` sequences (`internal/runtime/atomic/atomic_riscv64.s`) have only a `bne` between the two instructions; its loads use `lr` alone and everything else an `amo`. The page a `fork` can leave in the child while another thread is being made did not show up.
- **Done when:** in CI, `wasmos pull` of the package followed by `go version`, `gofmt` and `go build` of a program that starts goroutines and a child process passes, and the built program runs under the kernel too.
- **Outcome:** done on 2026-12-02, with Go 1.27.4. Programs that were run: hello, goroutines and channels, a recovered nil dereference, `os/exec`, `net/http` over the loopback, and the toolchain itself (`go version`, `gofmt`, `go vet`, `go build`). What they turned up, each with a case in `rv64/goruntime.c` (`crates/vm/tests/rv64_elf.rs`) or a kernel unit test:
  - **Counter CSRs.** `rdcycle`, `rdtime` and `rdinstret` read `CLOCK_MONOTONIC` in nanoseconds, in the translator (`lower/counter.rs`, through the `SYS_clock_gettime` import every module now has) and in the interpreter (`Bus::time`); a write to one is `SIGILL` (`abi.md` §12.5). The rule which CSR instructions write lives in the shared decoder (`Inst::csr_writes`).
  - **A nil dereference is a panic, not a crash.** Go leaves out a nil check where the load would fault, and its `SIGSEGV` handler makes the panic. At a trap the translated function's registers are lost, so an access through a base register that can be null tests its address first, and the cold side stores the registers and asks the kernel through a new import, `SYS_sigfault` (`abi.md` §5.3), whether a handler will take the signal (`lower/fault.rs`, arch §8.12). The null page of a RISC-V process is unreadable too (`AddressSpace::forbid_null_page_reads`), so a load faults where a WebAssembly program reads zeros. `siginfo` carries `si_addr`.
  - **`goexit + 4`.** Every goroutine returns to the instruction after `runtime.goexit`'s leading `nop`, an address computed at run time. The translator makes that an entry point, also for code a stripped executable only takes the address of (`Program::after_leading_nops`).
  - **`os/exec` hung** reading its child's pipes: closing a descriptor dropped the epoll registration of the open file description, so a forked child's exit, which closes its copies, removed the parent's (`KernelState::release_ofd`).
  - **`go vet` and `go build` hung** on a lost futex wake: a waiter resumed by something else (a signal another thread took) was off the queue when the `FUTEX_WAKE` came and blocked again. It now compares the word again first (`syscall/sync.rs`).
  - **The linker** maps its output after `fallocate`, which was missing: mode 0 grows the file, `FALLOC_FL_KEEP_SIZE` succeeds, other modes are `EOPNOTSUPP`.
  - **Translation cost.** A cold `go build` of the demo took 19.7 GB and 447 s; `compile` alone 18.8 GB. Most of it was one function: above 1 Mi table slots Wasmtime sets each slot in `_start` instead of computing the table, which made `_start` 19.3 million IR instructions. A generic hook raises that limit (`Config::precomputed_table_limit`, arch §15). The entry dispatch became a binary search over block starts instead of a jump table with a slot per two bytes, the exits and the fault path became one block per function, and in large functions null-check sites outside loops store registers on the normal path (arch §8.12). Now the cold `go build` takes 3.0 GB at peak and 45 s (139 s of CPU), with no measurable cost at run time on `encoding/json`, `fmt` and `strings` benchmarks. Register allocation is most of what is left.
  - **Package:** `go` in `wasmos-packages` repackages the release under `/usr/local/go`, with `/usr/bin/go` and `/usr/bin/gofmt` linking to it; the package check accepts a static riscv64 ELF as an executable (`is_static_riscv64_elf`). One file of the release, `src/cmd/compile/profile.sh`, is executable without a `#!` line and loses the bit.
  - **CI:** the `go-toolchain` job pulls `ghcr.io/wasmos-pkgs/go:v2-1.27.4-r0` and runs `tests/go/check.py`: `go version`, `gofmt` of a badly formatted file, `go build` of `tests/go/demo` (four goroutines, and the program starting itself as a child), then the built program, each compared with what Linux prints. A cold run is about 45 s and 3.5 GB; compiled code is cached between runs. Run locally against the package the recipe built; the job goes green once the packages repository publishes the package.
  - **No Go binary among the fixtures.** `goruntime.c` covers each mechanism and rebuilds bit for bit with Zig; a Go binary is megabytes, takes seconds to translate in every test run, and would need a second toolchain. The real Go programs are the CI job's.

### M4-26 · The vector extension (V) `L`
Repo: K · Depends: M4-10, M4-18 · Model: Opus 5.5
- **Why:** Node.js needs it (M4-17). pnpm 12 ships as `@pnpm/wasm`, a 45 MB WebAssembly module with about 281,000 SIMD instructions, and V8 compiles WebAssembly SIMD to RISC-V only through V (`CpuFeatures::SupportsWasmSimd128()` is `RISCV_SIMD`). Without V, Node refuses the module and pnpm cannot run; turning WebAssembly off in Node removes pnpm with it.
- **Do:** V 1.0 with VLEN 128 in the interpreter and in RISC-V executables, with one implementation for both; report it in `AT_HWCAP`, `riscv_hwprobe` and `/proc/cpuinfo`; carry the vector state through `fork` under interpreter frames (M4-10), signal handlers and threads.
- **Outcome:** done on 2026-12-04.
  - **One vector unit** (`crates/rv64/src/vector/`): `Vregs` holds the registers and the vector CSRs and executes an instruction given the scalar registers it reads. The decoder gives the OP-V and vector memory encodings ten operations that say only which scalar registers they use (`decode/vector.rs` decodes the rest). Every instruction of V is there: integer, fixed point (`vxrm`, `vxsat`), widening and narrowing, carry, compares, reductions, masks, permutations, single- and double-precision floating point with the scalar model (`abi.md` §12.5) and the specification's `vfrec7` / `vfrsqrt7` tables, and loads and stores of every kind with segments and fault-only-first.
  - **Interpreter:** the hart holds a `Vregs`. The fork record grows from 560 to 1104 bytes (`dyncall/record.rs`).
  - **Translator:** no vector IR. Each vector instruction is a call of the new import `submilli.__rv64_vector` (`crates/vm/src/dyncall/vector.rs`) with the address of the thread's vector state, which is 544 bytes of its memory at `rv64.vstate`, mapped at first use (`abi.md` §16.9). `fork` copies it as memory; a new thread starts without one, and a reused instance unmaps the old thread's page. The signal frame gains Linux's vector context, so it is 1664 bytes for a thread with vector state and 1088 otherwise.
  - **Tests:** `crates/rv64/tests/interp_vector.rs` (the unit through the interpreter) and the fixture `rv64/vector.elf`, built with `-mcpu=baseline_rv64+v`: loops clang vectorizes (musl's `memcpy` and `strlen` included), intrinsics for each group, the CSRs, a handler that reads the vector context and clobbers every register, `fork` and four threads with different `vtype`s. All of it passes translated.
  - **V8:** WebAssembly cannot read `vlenb`, so V8 is told VLEN 128 by a patch (packages, `nodejs` patch 0002, rev 3). With it, pnpm 12 (`@pnpm/wasm`) runs under Node and installs packages.
  - **Left:** A call per instruction is the cost in translated code; lowering hot operations to the engine's SIMD is the step if a program spends its time there. Half precision (Zvfh) and the vector crypto and bit-manipulation extensions are not implemented. Linux may discard vector registers at a system call; here they are kept.

---

## M5 — Threads and signals

Goal: arch §9 and §10, complete and tested.

### M5-01 · Thread context in the VM `M`
Repo: K · Depends: M1-08 · Model: Fable 5.2
- **Do:** Make the static and dynamic thread context models explicit in the VM layer. Document and test the global swap for dynamic linking. Fix `dylink.0` dynamic TLS allocation/DTV growth and `dlopen`/`dlsym` symbol lookup (`RTLD_DEFAULT` / reopen) uncovered by M0-17 (`libc-test/functional/dlopen`, `tls_align_dlopen`, `tls_init_dlopen`, `libc-test/regression/tls_get_new-dtv`) and remove them from `tests/conformance/known-failures.json`.
- **Done when:** thread switching has unit tests in both link modes; the four `libc-test` `dlopen`/dynamic-TLS conformance tests pass.
- **Outcome (2026-12-02):** Replaced the flat `Option`-laden `ThreadVm` / `SpawnedImage` fields with explicit `ThreadLinkMode::{Static, Dynamic}` and `ThreadContext::{Static(StaticThreadContext), Dynamic(DynamicThreadContext)}` in `crates/vm/src/thread_ctx.rs`, documenting and unit-testing both models (`crates/vm/src/thread_ctx_tests.rs`, `crates/vm/tests/thread_context_dylink.rs`): structural no-op switching + `PooledThreadInstance` recycling in static mode, and `env.__stack_pointer`, `submilli.__kernel_block`, per-DSO `__tls_base` + `__wasm_apply_global_tls_relocs`, and cross-DSO `GOT.mem` TLS relocation swapping in dynamic mode. Fixed lazy post-`dlopen` DTV growth (`ensure_thread_tls_allocated`) and `SYS_thread_clone` to honor over-page TLS alignments and track all per-thread TLS VMAs on `ThreadEntry::tls_vmas` so thread exit and `fork` reclaim them without leaks; fixed `dlopen` explicit `'/'` path matching vs SONAME lookup and over-page `mem_align` VMA placement; fixed `dlsym` on `dlopen(NULL, ...)` (`handle == 1`) to search `global_order` (including `RTLD_GLOBAL`-promoted DSOs), resolved Clang `main` mangling (`__original_main` / `__main_argc_argv` / `__main_void`) on the main PIE, preserved canonical static `elem` table slots via `Func::to_raw` (`(void*)fn == dlsym(h, "fn")`) and `dladdr` symbol names, made `dlsym(RTLD_NEXT, ...)` caller-DSO-aware via `WasmBacktrace`, avoided premature reverse-topological direct binding of interposed imports in `batch.rs`, and shimmed `libc.so`'s `dlclose` onto `PendingDlfcn::Close`. Removed `libc-test/functional/dlopen` from `tests/conformance/known-failures.json` (`tls_align_dlopen`, `tls_init_dlopen`, and `tls_get_new-dtv` were already removed in M3-09 and pass alongside `dlopen`).

### M5-02 · Futex table `M`
Repo: K · Depends: M2-01 · Model: Fable 5.2
- **Do:** Per-key wait queues; timeouts on the timer heap; requeue; wake-op; robust lists; PI futexes (`FUTEX_LOCK_PI`/`FUTEX_UNLOCK_PI`) for `PTHREAD_PRIO_INHERIT`.
- **Done when:** no futex operation scans all waiters; `libc-test/functional/pthread_mutex_pi` and `pthread_robust` pass and leave `tests/conformance/known-failures.json`.
- **Outcome (2026-12-03):** Replaced `VecDeque`-backed futex queues with indexed per-key FIFO `BTreeMap` queues (`fifo: BTreeMap<u64, FutexWaiter>`, `by_tid: BTreeMap<i32, u64>`) in `crates/kernel/src/sync.rs` so enqueue, timeout/signal removal, wake, and requeue execute in `O(log Q)` / `O(woken * log Q)` with zero full-waiter scans (enforced by `crates/vm/tests/futex_pi_and_robust.rs`). Added UAPI futex constants (`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_UNLOCK_PI`, `FUTEX_TRYLOCK_PI`, `FUTEX_WAIT_REQUEUE_PI`, `FUTEX_CMP_REQUEUE_PI`, `FUTEX_OP_*`, `ROBUST_LIST_*`) in `crates/abi/src/linux.rs`; implemented per-key `PiFutexState` and per-owner `owner_pi_keys` (`crates/kernel/src/sync_pi.rs`), atomic `walk_robust_list` + `exit_pi_state_list` (`crates/kernel/src/sync_robust.rs`), PI/requeue-PI syscalls (`crates/kernel/src/syscall/futex_pi.rs`), signed 12-bit `FUTEX_WAKE_OP` and `FUTEX_CLOCK_REALTIME` deadline handling (`crates/kernel/src/syscall/sync.rs`), and VM thread/process/exec exit cleanup (`crates/vm/src/lifecycle/`). Removed `libc-test/functional/pthread_mutex_pi` and `libc-test/functional/pthread_robust` from `tests/conformance/known-failures.json`.

### M5-03 · Signals, complete `L`
Repo: K · Depends: M0-11, M2-01 · Model: Fable 5.2
- **Do:** Queued `siginfo` and real-time signals; thread-directed signals; `sigtimedwait` and `sigwaitinfo`; the mask-swapping syscalls; the full `SA_*` matrix; `SIGKILL` priority; stop and continue under several vCPUs.
- **Done when:** the signal sections of `libc-test` pass.
- **Outcome (2026-12-03):** Fixed `SigInfo::encode`/`decode` union layout handling across `SI_QUEUE`, `SIGCHLD` (`CLD_*`), and fault signals, added `signalfd_siginfo` encoding, and exported `SIGRTMIN`/`SIGRTMAX`, `CLD_*`, `RLIMIT_SIGPENDING`, `SFD_*`, and `waitid` UAPI constants (`crates/abi/src/signal.rs`, `crates/abi/src/linux.rs`). Replaced plain pending bitmasks and `SignalsV2::origins` with RAII `MemoryBudget`-accounted (`QUEUED_SIGNAL_BYTES`) per-process and per-thread `SigPending` queues (`crates/kernel/src/signal/queue.rs`) enforcing `RLIMIT_SIGPENDING` (`prlimit64` resource 11), coalescing standard signals (`1..32`), and delivering real-time signals (`32..=64`) lowest-signal-first in FIFO order. Implemented `SYS_rt_sigtimedwait` (`sigwait`/`sigwaitinfo`/`sigtimedwait`), `SYS_rt_sigqueueinfo`, `SYS_rt_tgsigqueueinfo`, `SYS_signalfd4` (`OpenFileKind::SignalFd` in `FdOps`), and `SYS_waitid` (`WNOWAIT`/`WEXITED`/`WSTOPPED`/`WCONTINUED`) in `crates/kernel/src/syscall/signal_ext.rs`. Completed the `SA_*` matrix (`SA_NOCLDWAIT` and `SIGCHLD == SIG_IGN` auto-reaping, `SA_NOCLDSTOP` gating `SIGCHLD` without suppressing `wait4(WUNTRACED)`, `SS_AUTODISARM` disarm/re-arm on `sigaltstack`/`SYS_sigdeliver`/`SYS_rt_sigreturn`, pending-signal flushes on `rt_sigaction`, and `suspend_saved` restoration on empty `SYS_sigdeliver`), thread-directed `SIGPIPE`, `SIGKILL` top priority across `seam.rs` and `scheduler.rs`, and multi-vCPU stop/continue (`crates/kernel/src/sched/signal.rs`, `crates/kernel/src/sched/job_control.rs`, `crates/kernel/src/sched/mod.rs`), verified by engine-free unit tests (`crates/kernel/src/syscall/signal_complete_tests.rs`), 4-vCPU VM tests (`crates/vm/tests/signals_complete.rs`), and `suite-full.json` conformance.

### M5-04 · Timers `M`
Repo: K · Depends: M2-04 · Model: Opus 5.5
- **Do:** `setitimer` and `alarm`, POSIX timers, `timerfd`.
- **Done when:** `alarm(1)` delivers `SIGALRM`.
- **Outcome (2026-12-03):** Added `CLOCK_*`, `ITIMER_*`, `SIGEV_*`, and `TFD_*` UAPI constants, `ITimerSpec`/`SigEvent` wire codecs (`crates/abi/src/wire_timer.rs`), `Timeval::to_duration`, and `SI_TIMER` `siginfo_t`/`signalfd_siginfo` support (`crates/abi/src/linux.rs`, `crates/abi/src/signal.rs`). Generalized `TimerHeap` (`crates/kernel/src/sched/timer.rs`) to `TimerKey::{Thread, ITimer, Posix, TimerFd}` and added `KernelTimers` (`crates/kernel/src/timers.rs`) with O(1) drift-free periodic advancement, `SIGSTOP`-stopped process filtering, RAII `MemoryBudget` charges, and `SigPending::coalesce_pending_timer` overrun coalescing (`crates/kernel/src/signal/queue.rs`). Implemented `SYS_getitimer`, `SYS_setitimer` (backing musl `alarm(2)` across `ITIMER_REAL`/`ITIMER_VIRTUAL`/`ITIMER_PROF`), `SYS_timer_create`/`timer_settime`/`timer_gettime`/`timer_getoverrun`/`timer_delete` (`SIGEV_SIGNAL`, `SIGEV_THREAD_ID`, `SIGEV_NONE`, `TIMER_ABSTIME`), and `SYS_timerfd_create`/`timerfd_settime`/`timerfd_gettime` (`OpenFileKind::TimerFd` in `FdOps`, blocking/non-blocking `read`, `poll`/`epoll`, `FIONREAD`, `dup`, `close`) in `crates/kernel/src/syscall/{timers,timerfd}.rs`, preserving interval timers across `execve` while deleting POSIX timers and isolating both across `fork` (`crates/vm/src/lifecycle/{exec_spawn,mod}.rs`). Verified with engine-free unit tests (`crates/kernel/src/syscall/timers_tests.rs`) and end-to-end VM tests (`crates/vm/tests/{timers,timers_posix_fd}.rs`) including `HostClock` `alarm(1)` delivering `SIGALRM` (default termination and caught handler interrupting a pure Wasm loop).

### M5-05 · Thread exit paths `S`
Repo: K, T, P · Depends: M2-03 · Model: Opus 5.5
- **Do:** Cancellation, `exit` against `exit_group` races, `set_tid_address`, clear-child-tid wakeups. Clear the M0-17 cancellation failures (`libc-test/functional/pthread_cancel-points`, `libc-test/regression/pthread_cond_wait-cancel_ignored`) from `tests/conformance/known-failures.json`.
- **Done when:** stress tests of create, join and cancel pass under several vCPUs; both `libc-test` cancellation tests pass.
- **Outcome (2026-12-03):**
  - **Kernel & VM (`crates/kernel/src/{state,sched/signal,signal/delivery,syscall/{process,seam,sync}}.rs`, `crates/vm/src/{lifecycle/mod,scheduler,linker,teardown}.rs`):** added first-writer-wins `ProcessEntry::latch_group_exit` across `sys_exit_group`, fatal signals, `finish_single_thread`, `finish_process`, `linker.rs`, and `teardown.rs` so `exit` vs `exit_group` / fatal-signal races cannot overwrite a latched wait status; checked latched `group_exit_status` at the start of `run_process_vm_step` and inside `finish_single_thread`; added `KernelState::retarget_process_signals_on_thread_exit` so process-directed pending signals (`SIGKILL`, `SIGSTOP`, caught/fatal signals) are re-routed to surviving blocked siblings when a non-last thread exits; aligned-guarded `clear_child_tid` futex wakeups (`(ctid & 3) == 0`) while keeping safe `EFAULT` ignore on unmapped/read-only addresses; and checked `check_signals_for_wait(false)` before the spurious-wake `expected_val` check in `futex_wait` so a pending `SIGCANCEL` always returns `-EINTR` even if the futex word mutates concurrently.
  - **Toolchain (`wasmos-pkgs/toolchain` `869b357`, release `0.2.13`):** replaced `__wasm_cp_check`/`__wasm_cp_finish` with `__wasm_cp_begin`/`__wasm_cp_again` and inline `__wasm_syscall_cp0..6` wrappers in `musl/1.2.5/musl-arch/wasm64/syscall_arch.h` and `musl-arch/overrides/src/thread/wasm64/syscall_cp.c` (plus `musl/1.2.5/build.py`). `__wasm_cp_begin` checks `self->canceldisable != PTHREAD_CANCEL_DISABLE` (handling `PTHREAD_CANCEL_MASKED` set by `__pthread_cond_timedwait`, while preserving upstream's `SYS_close` exclusion) inside the syscall loop after the loop-header safepoint and returns `__cancel()`'s `-ECANCELED` without issuing the syscall; `__wasm_cp_again` drains deliverable signals and acts on cancellation on both `-EINTR` and `__SUBMILLI_RESTART` (except `SYS_close`) so `SA_RESTART` signals such as `SIGCANCEL` cancel instead of restarting indefinitely once `cancel_handler` masks signal 33. Added `sigtest` regression tests `cancel_masked`, `cancel_restart`, and `cancel_disable` (all 20 `sigtest` tests pass in `T` CI).
  - **Packages & Conformance (`wasmos-pkgs/packages` `11d1d30`, `tests/conformance/{suite-full,known-failures}.json`):** bumped `toolchain.toml` to `0.2.13`, rebuilt and published all ABI v2 packages to GHCR, pinned `suite-full.json` overlays to the rebuilt `0.2.13` digests, and removed `libc-test/regression/pthread_cond_wait-cancel_ignored` from `tests/conformance/known-failures.json` (while `libc-test/functional/pthread_cancel-points` remains assigned to `M6-06` because all its cancellation-point subtests pass and only the non-cancellation-point `shm_open` subtest fails `ENOENT` without `/dev/shm`).
  - **Verification (`crates/kernel/src/syscall/thread_exit_tests.rs`, `crates/vm/tests/{thread_exit_paths,thread_cancel_stress}.rs`):** engine-free tests for first-writer-wins `exit_group` latching, `set_tid_address` on secondary threads, signal retargeting on non-last thread exit, and `FUTEX_WAIT` `SIGCANCEL` priority; 4-vCPU VM tests for `set_tid_address` override/clear/unmapped/read-only, `clear_child_tid` across `SYS_exit`/fiber return/main-thread exit, concurrent `exit` vs `exit_group` races across 6 processes, signal retargeting, blocked `FUTEX_WAIT`/`nanosleep` + async spin-loop safepoint cancellation, and a 4-vCPU create/join/cancel stress test (384 threads across 4 processes) with zero `MemoryBudget` or `hostmem` leaks; plus full `libc-test` conformance against the published `0.2.13` GHCR overlays (`pthread_cond_wait-cancel_ignored` passes; 131 passed, 0 failed, 13 xfail, 0 xpass).

### M5-06 · CPU time `S`
Repo: K · Depends: M2-11 · Model: Opus 5.5
- **Do:** Per-thread and per-process CPU clocks, `times`, `getrusage`.
- **Done when:** the clocks advance only while the thread runs.
- **Outcome (2026-12-03):** Added `CLOCK_TAI`, `CPUCLOCK_*`, and `RUSAGE_SELF`/`RUSAGE_CHILDREN`/`RUSAGE_THREAD` constants (`crates/abi/src/linux.rs`), `AddressSpace::peak_committed_bytes` high-water RSS tracking (`crates/kernel/src/mm/`), and `crates/kernel/src/cputime.rs` (`ThreadCpuTime`, `ProcessCpuTime`, `ChildExitUsage`) backed by `KernelState::clock` (Invariant I12). Wired vCPU slice boundaries in `prepare_step` (`crates/vm/src/epoch.rs`) and `handle_post_step` (`crates/vm/src/scheduler.rs`), user/sys transitions and blocking pauses in `run_handler_step` / `finish_control_return` (`crates/kernel/src/syscall/seam.rs`), thread/process exit flushing and `ZombieChild` usage capture (`crates/kernel/src/sched/{mod,job_control}.rs`, `crates/vm/src/lifecycle/mod.rs`), `execve` CPU-time preservation (`crates/vm/src/lifecycle/exec_spawn.rs`), and fresh-zero initialization on `fork`/`SYS_spawn`. Updated `SYS_clock_gettime` and `SYS_clock_getres` (supporting `CLOCK_PROCESS_CPUTIME_ID`, `CLOCK_THREAD_CPUTIME_ID`, and negative dynamic CPU clock IDs for `clock_getcpuclockid`/`pthread_getcpuclockid`), `SYS_clock_nanosleep` (rejecting CPU clocks), `SYS_times`, `SYS_getrusage` (`RUSAGE_SELF`/`RUSAGE_CHILDREN`/`RUSAGE_THREAD`), `SYS_wait4`/`SYS_waitid` `rusage` + reaped-child accumulation, and `/proc/<pid>/stat` fields 14–17 (`crates/kernel/src/syscall/{time_sys,dispatch,process,signal_ext}.rs`, `crates/kernel/src/fd/mod.rs`, `crates/kernel/src/vfs/dev_proc.rs`). Verified with engine-free unit tests (`crates/kernel/src/syscall/cputime_tests.rs`), end-to-end VM tests (`crates/vm/tests/cputime.rs` covering burn vs. sleep, blocked sibling threads + exited worker retention, `spawn`/`wait4`/`RUSAGE_CHILDREN`/`times`/`execve`, and multi-vCPU `SIGSTOP`/`SIGCONT`), clippy, fixture checks, and the conformance suite (43 passed).

### M5-07 · Thread limits `S`
Repo: K · Depends: M3-05 · Model: Opus 5.5
- **Do:** Count threads in `pids.max`. Enforce `RLIMIT_NPROC` on `fork` and thread creation. Make the fiber stack size a Host setting and charge it. Clear `libc-test/regression/daemon-failure` from `tests/conformance/known-failures.json`.
- **Done when:** a thread bomb ends in `EAGAIN`; `libc-test/regression/daemon-failure` passes.
- **Outcome (2026-12-03):** Added `RLIMIT_NPROC` (`crates/abi/src/linux.rs`), per-OS `pids_max` (`DEFAULT_PIDS_MAX = 4096`) / `pids_max_events` and per-process `rlim_nproc` (`crates/kernel/src/state.rs`), `KernelState::task_count` (counting live threads + unreaped zombies) and `KernelState::check_task_limits` enforcing both `pids.max` and `RLIMIT_NPROC` across `SYS_fork`/`SYS_clone`/`SYS_clone3`, `SYS_thread_clone`, and `SYS_spawn` (`crates/kernel/src/syscall/{process,time_sys,spawn_actions,spawn_async}.rs`) plus commit-time re-checks and `CLONE_{PARENT,CHILD}_SETTID` rollback in VM lifecycle paths (`crates/vm/src/lifecycle/{threads,fork,exec_spawn}.rs`). Exposed `/sys/fs/cgroup/pids.{max,current,events}` and the `pids` controller in `/sys/fs/cgroup/cgroup.controllers` (`crates/kernel/src/vfs/{dev_proc,sysfs}.rs`, `crates/kernel/src/fd/mod.rs`), added `WasmOs::with_pids_max` (`crates/vm/src/os.rs`), and added `HostConfig` / `Host::from_config` / `Host::with_fiber_stack_size` (`crates/vm/src/{host,host_config}.rs`, default `4 MiB`, min `256 KiB`, page-aligned). Wrapped every live Wasmtime task fiber in RAII `ChargedFiber` (`crates/vm/src/{process_vm,loader,scheduler}.rs`, `crates/vm/src/lifecycle/{threads,fork}.rs`) charging `fiber_stack_size` against `MemoryBudget`, including fiber stacks in `OomDiagnosis` (`crates/kernel/src/oom.rs`), and releasing immediately on thread/process exit. Updated `tests/conformance/runner.py` to execute discovered `libc-test` binaries under upstream `/usr/libexec/libc-test/common/runtest` (so tests do not run as PID 1, where `daemon-failure`'s `getppid() == 1` check falsely fires even when `daemon()` fails cleanly), and cleared both `libc-test/regression/daemon-failure` and `libc-test/regression/pthread_atfork-errno-clobber` from `tests/conformance/known-failures.json`. Verified with engine-free unit tests (`crates/kernel/src/syscall/thread_limits_tests.rs`), end-to-end VM tests (`crates/vm/tests/thread_limits.rs`), clippy, fixture checks, the core conformance suite (43 passed), and the full `libc-test` suite (130 passed, 0 failed, 14 xfail, 0 xpass).
- **Changed on 2026-12-03:** the default fiber stack is 16 MiB again, an 8 MiB Wasm stack as before M5-07 and as Linux's default `RLIMIT_STACK`. At 4 MiB (a 2 MiB Wasm stack) Python's `ctypes/test_as_parameter` ran out of stack on linux-x86_64: CPython sizes its C recursion limit for an 8 MiB stack. A thread is charged `fiber_stack_charge`: its stack size up to 4 MiB (`FIBER_STACK_CHARGE_CAP`), an estimate of what it touches, since the host commits a fiber stack only as it is used; so thread limits and budgets behave as M5-07 made them.

### M5-08 · Thread conformance `M`
Repo: K, P · Depends: M5-02, M5-03 · Model: Opus 5.5
- **Do:** Run the pthread parts of `libc-test`, an atomics stress test, Rust's thread tests and a Python threading subset.
- **Done when:** they run in CI.
- **Outcome (2026-12-06):** Implemented entirely in `K` using the already-published, digest-pinned ABI v2 OCI packages (`libc-test`, `python`, `python-ctypes-tests`, `clang`, `rustc`, `postlink`, `musl-dev`, `libcxx-dev`) and the digest-pinned upstream `Python-3.13.2.tgz` archive (no new package in `P` required):
  - **Conformance runner (`tests/conformance/runner.py`):** added overlay `include_prefixes` filtering (to extract only the threading test modules from `Python-3.13.2.tgz`), `repo_files` copying, `libc-test` glob `include` + `cpus` configuration, and optional `--wasmos-cache-dir` for persistent Wasmtime compiled-module caching.
  - **`libc-test` pthreads + CPython 3.13.2 threading (`tests/conformance/suite-threads.json`, `tests/conformance/threads/{py_thread_runner.py,py_thread_manifest.json}`):** runs all 25 `libc-test` pthread/TLS/semaphore cases (`24 passed, 1 xfail` on `pthread_cancel-points` for M6-06 `/dev/shm`), the 4 core `atomics/*` and `threads/*` fixtures, and 11 upstream CPython 3.13.2 threading modules (`test_thread`, `test_threading` [210 tests including `test_4_daemon_threads` and fork-from-threads], `test_threading_local` [24], `test_threadsignals` [6], `test_queue` [162], `test_sched` [11], `test_threadedtempfile`, and `test_concurrent_futures` `test_future`/`test_thread_pool`/`ThreadPoolWaitTests`/`ThreadPoolShutdownTest`, with only `test_hang_global_shutdown_lock` skipped for `ProcessPoolExecutor` / M6-08 in the stale-checked manifest) under `--cpus 4` (39 passed, 0 failed, 1 xfail, 0 xpass).
  - **C11 atomics stress + Rust `std::thread`/`std::sync` (`tests/conformance/threads/{atomics_stress.c,rust_threads.rs,run_compiled.py}`):** compiles and runs inside WasmOS with self-hosted `clang` and `rustc --test` (mounted read-only at `/usr` over a minimal `musl`+`busybox` rootfs) under `--cpus 4`: `atomics_stress.c` exercises 8-thread multi-width RMW/CAS, a generation-tagged Treiber stack (24k nodes), a Vyukov bounded MPMC ring (48k items), a SeqLock with acquire/release fences (166k+ snapshots), a ticket spinlock + 16-byte `__int128` CAS contention, an `atomic_exchange` token ring, and concurrent `SIGUSR1` delivery mid-atomic-loop; `rust_threads.rs` runs 15 `std::thread`/`std::sync` tests under `--test-threads=4` (`Builder` name/stack_size, `ThreadId`/`is_finished`, `available_parallelism == 4`, nested `thread::scope` + `spawn_scoped`, `park`/`unpark`/`park_timeout`, `thread_local!` isolation + `Drop` destructors, `Mutex`, `RwLock`, `Condvar`, `Barrier`, `Once`/`OnceLock`/`LazyLock`, `mpsc` channels, `Arc`/`Weak`/`Atomic*`/`AtomicPtr`, and `Command` subprocess spawn from a worker thread; `wasm64-submilli-linux-musl` uses `panic = "abort"`, so unwind-only tests are omitted).
  - **VM-level multi-vCPU atomics stress (`crates/vm/tests/atomics_stress.rs`):** 4 parallel processes × 6 threads × 2,000 iterations of Wasm `0xFE` atomic RMW/CAS/fence + 3-state futex mutex on 4 vCPUs with zero `MemoryBudget` / `hostmem` leaks; wired into both `kernel` and `tsan` CI jobs.
  - **CI (`.github/workflows/ci.yml`):** added the `thread-conformance` job (release build on `ubuntu-latest`, caching overlays and compiled guest modules, running `suite-threads.json` and `run_compiled.py` with JSON report uploads) and added `--test atomics_stress` to `tsan`.

### M5-09 · Poll overhead `S`
Repo: K, P · Depends: M0-20 · Model: Opus 5.5
- **Do:** Re-measure engine-safepoint signal polls (chosen in M0-20) on Linux x86-64 and arm64, on real workloads, once v2 packages are built. The first measurement was on macOS arm64 only, on rewritten binaries.
- **Done when:** the numbers are recorded in `abi.md`.

---

## M6 — Shared memory

Goal: arch §11.

### M6-01 · `hostmem`: shared objects and aliasing `M`
Repo: K · Depends: M3-02 · Model: Fable 5.2
- **Do:** Shared objects on Linux and macOS backings. Map and unmap an object inside a reservation. Enforce the never-shrink rule.
- **Done when:** two process memories alias one object in a crate test.
- **Outcome (2026-12-07):**
  - **Shared objects & platform backings (`crates/hostmem/src/{shared.rs,error.rs}`, `crates/hostmem/src/sys/{mod.rs,unix.rs,windows.rs}`):** added `SharedObject` backed by `memfd_create(..., MFD_CLOEXEC)` on Linux and by an immediately unlinked `0600` file created inside an immediately removed `0700` private directory on macOS (`docs/arch.md` §11.6; Windows returns `Unsupported` after spec checks). Enforced the never-shrink rule (`docs/arch.md` I10, §11.4) at both `SharedObject::grow` (`HostMemError::CannotShrink`) and `sys::SharedFile::grow` under a serializing mutex so backing lengths are strictly non-decreasing and concurrent growth races cannot shrink the descriptor.
  - **Reservation aliasing, unmapping, and permission table (`crates/hostmem/src/{access.rs,backing.rs,reservation.rs,lib.rs}`, `crates/vm/src/guest_mem.rs`):** added `PERM_SHARED` / `PageState::Shared(Access)`, `Reservation::map_shared`, `Reservation::unmap_shared`, and `Reservation::shared_bytes` (keeping `Reservation::committed_bytes` strictly for private committed pages while `committed_high_water` covers both). `map_shared` validates reservation alignment/bounds, host-page `object_offset` alignment, and `object_offset + len <= object.size()` (`HostMemError::ObjectOutOfRange`) before `mmap(MAP_SHARED | MAP_FIXED)`, tracks live intervals in `SharedMap` (`SharedObject::mapped_bytes` / `is_mapped`, released on partial/full `unmap_shared`, `decommit`, or `Reservation` drop), and unmaps sub-ranges via `MAP_FIXED` anonymous `PROT_NONE` replacement so reservation address space never opens holes. `protect` and `set_exec`/`check_exec` work uniformly across private and shared pages.
  - **Verification (`crates/hostmem/src/{shared_tests.rs,shared_alias_tests.rs}`, `crates/hostmem/tests/shared_aliasing.rs`, `crates/vm/tests/{shared_aliasing_wasm.rs,shared_aliasing_traps.rs,architecture_guards_hostmem.rs}`):** unit tests cover descriptor `FD_CLOEXEC` / unlinked / `memfd` checks, never-shrink enforcement (mapped, unmapped, and under 4-thread growth races), every range/state error, partial `unmap_shared`, `protect`/`PERM_EXEC`, handle drop while mapped, and a 300-step randomized model check; `crates/hostmem/tests/shared_aliasing.rs` aliases one `SharedObject` across two `HostMemoryCreator::kernel_managed` `wasmtime::Memory` process memories at distinct guest offsets; `crates/vm/tests/{shared_aliasing_wasm.rs,shared_aliasing_traps.rs}` verify compiled Wasm scalar, bulk (`memory.copy`/`memory.fill` including read-only/unmapped traps), and 2-thread parallel Wasm `i64.atomic.rmw.add` + `i32.atomic.rmw.cmpxchg` increments (`[S1]`, 100k updates with zero loss). `M6-03` is now `ready`.

### M6-02 · Race-tolerant guest memory access `M`
Repo: K · Depends: M3-02 · Model: Fable 5.2
- **Do:** Implement `GuestMem` on `hostmem`'s raw copies and atomic word operations. Remove every use of Wasmtime's slice accessors on guest memory.
- **Done when:** no reference into guest memory is formed anywhere.
- **Outcome (2026-12-07):**
  - **Race-tolerant copies & atomic word operations in `hostmem` (`crates/hostmem/src/{backing.rs,copy.rs,reservation.rs,error.rs,lib.rs}`, `crates/hostmem/src/sys/mod.rs`):** added `Reservation::{read_into,write_from,fetch_into,is_zero}` and sequentially consistent 32-/64-bit word atomics (`Reservation::{atomic_load_u32,atomic_store_u32,atomic_cmpxchg_u32,atomic_load_u64,atomic_store_u64,atomic_cmpxchg_u64}`, `HostMemError::MisalignedAtomic`), holding a per-reservation reader lock across the permission-table check and data access so concurrent `protect`/`decommit`/`unmap_shared` calls cannot remove page access mid-copy while concurrent data accesses proceed in parallel. `Backing` executes every copy and zero scan through `AtomicU8`/`AtomicU16`/`AtomicU32`/`AtomicU64` (single-copy atomic for aligned 2-, 4-, and 8-byte accesses, peeled 8-byte atomic chunks otherwise) without ever forming `&[u8]` or `&mut [u8]` over the data range.
  - **Zero Wasmtime slice accessors & zero guest references (`crates/vm/src/{guest_mem.rs,teardown.rs}`, `crates/vm/src/lifecycle/fork_mem.rs`, `crates/vm/src/dyncall/bus.rs`, `crates/kernel/src/mm/flush.rs`, `crates/hostmem/tests/{wasmtime_creator.rs,shared_aliasing.rs}`, `crates/vm/tests/memory64_guard_bounds.rs`):** migrated `ProcMem` (`read_into`, `write_bytes`, `fetch_into`, `is_zero`, `atomic_load_u32`, `atomic_cmpxchg_u32`, `atomic_cmpxchg_u64`) and `GuestView` (`check_read`, `read_into`, `is_zero`, removing `GuestView::bytes`) directly onto `Reservation`, switched `ProcMem::new`/`GuestView::new` to raw `data_ptr`/`data_size` validation, updated `fork_mem.rs` and `BindMmapTeardownPlan::execute_with` to bounded chunked copies, upgraded `GuestBus::compare_exchange` to real 32-/64-bit atomic compare-exchange, and removed every remaining `Memory::{data,data_mut,read,write}` call across `src/` and `tests/`.
  - **Verification & guards (`crates/hostmem/src/{backing_tests.rs,copy_tests.rs}`, `crates/vm/src/guest_mem_tests.rs`, `crates/vm/tests/{shared_aliasing_wasm.rs,architecture_guards_hostmem.rs}`):** unit and multi-threaded tests cover bounds/permission/alignment errors, read-only `cmpxchg` refusal without host faults, unaligned peeled copies, concurrent `protect`/`decommit` vs copies, 4-thread aliased `SharedObject` CAS + tear-free aligned copies, concurrent RV64A (`amoadd.w`/`amoadd.d`/`lr.w`+`sc.w`) `GuestBus` vs `ProcMem` across two `Store`s, and concurrent compiled Wasm `0xFE` atomics vs `Reservation` copies/atomics (verified clean under LLVM ThreadSanitizer). `architecture_guards_hostmem.rs` now bans Wasmtime slice accessors across the entire workspace (`guest_mem.rs` included) and forbids slice/reference-returning methods on `guest_mem.rs`.

### M6-03 · Shared anonymous mappings `M`
Repo: K · Depends: M6-01, M3-06 · Model: Opus 5.5
- **Do:** `MAP_SHARED | MAP_ANONYMOUS`, kept shared across fork, charged to the object.
- **Done when:** parent and child see each other's writes on two vCPUs.
- **Outcome (2026-12-07):**
  - **Engine-free shared-object model (`crates/kernel/src/mm/{shm.rs,types.rs,ops.rs,fork.rs,mirror.rs,mremap_madvise.rs,accounting.rs,mod.rs}`, `crates/kernel/src/{mem.rs,mem_vec.rs,state.rs,oom.rs}`):** added `SharedObjectBacking`, `SharedMemProvider`, `SharedMemObject`, `SharedObjectRef` (`Arc<SharedMemObject>`), and `SharedObjectTable` on `KernelState::shm` (with `InMemorySharedBacking` / `InMemorySharedProvider` for engine-free `VecGuestMem` tests). Each `SharedMemObject` owns one RAII `BudgetGuard` charged once at creation (and extended monotonically on growth, honoring I7 and I10) and updates an OS-wide `shm` live-bytes counter reported in `OomDiagnosis`. Replaced `VmaBacking::SharedObject { id, offset }` with `VmaBacking::SharedObject { object: SharedObjectRef, offset }`, wired `GuestMem::{map_shared_pages,mirror_shared_pages}` into `AddressSpace::mirror_range`, and kept `AddressSpace::committed_bytes()` strictly for private pages so shared objects are never double-charged per mapping or on `fork`.
  - **Syscalls (`crates/kernel/src/syscall/{mm.rs,mm_ops.rs,mm_shared.rs}`):** routed `MAP_SHARED | MAP_ANONYMOUS` (and `MAP_SHARED_VALIDATE | MAP_ANONYMOUS`) through `sys_mmap_shared_anon` (charging VMA metadata/cap to `AddressSpace` and object bytes once to `SharedMemObject` before allocating the host object, including for `PROT_NONE`), and routed `SYS_mremap` on `SharedObject` VMAs through `sys_mremap_shared_object` so relocation (`MREMAP_MAYMOVE` / `MREMAP_FIXED`), monotonic growth, and shrink all preserve aliasing across processes without copying into private pages or shrinking the backing object.
  - **VM & `fork` aliasing (`crates/vm/src/{shm.rs,guest_mem.rs,session.rs,memory.rs,lib.rs}`, `crates/vm/src/lifecycle/{fork.rs,fork_mem.rs}`):** added `HostSharedBacking` / `HostSharedMemProvider` wrapping `wasmos_hostmem::SharedObject`, implemented `ProcMem::{map_shared_pages,mirror_shared_pages}` (invalidating the RV64 decode cache and preserving `PageState::Shared` across `mprotect`), exposed `AddressSpaceStats::shared_bytes`, and wired `finish_child_memory` to alias every `ForkSharedObjectVma` in the child's reservation at the exact address and protection without copying.
  - **Verification (`crates/kernel/src/syscall/mm_shared_tests.rs`, `crates/vm/tests/{shared_anon.rs,shared_anon_ops.rs,shared_anon_traps.rs}`, `.github/workflows/ci.yml`):** 5 engine-free kernel unit tests cover once-per-object accounting, partial/full `munmap`, `PROT_NONE` + `mprotect` + `MADV_DONTNEED`/`MADV_WIPEONFORK`/`MADV_DONTFORK`/`msync`, two-`VecGuestMem` fork aliasing, `mremap` move/grow/shrink, and `OomPolicy::{KillOs,Fail}` + VMA cap + `"shm"` in `OomDiagnosis`; end-to-end 2-vCPU VM tests verify 500-round shared-memory ping-pong + 50k parallel Wasm `i64.atomic.rmw.add` / `i32.atomic.rmw.cmpxchg` updates between parent and child on 2 vCPUs, once-charged 4 MiB shared mapping under a tight 15 MiB `KillOs` budget surviving parent `munmap`, `PROT_NONE` upgrade + `mremap(MREMAP_FIXED)` aliasing + `MADV_DONTFORK` + `execve` teardown, and child `PROT_READ` store `SIGSEGV` isolation. Added `--test shared_anon` and `--test shared_anon_ops` to the CI `tsan` job. `M6-07` and `M6-10` are now `ready`.

### M6-04 · Inodes in the VFS `XL`
Repo: K · Depends: M1-03 · Model: Fable 5.2
- **Do:** In parts: an inode table and directory entries; open files hold inodes; unlink and rename on inodes, removing the hidden unlinked directory; name-based directory cursors; hard links; modification/access times from the clock; and move advisory record locks onto VFS inodes. (Directory-into-subdir `rename`, `/dev/full`, `/dev/zero` 1 MiB reads, `utimensat` `atime`/`ENOTDIR`, and POSIX `fcntl` record locks were fixed early; `busybox-suite/{dd,du,mv}`, `libc-test/functional/utime`, and `libc-test/functional/fcntl` already pass.)
- **Done when:** a descriptor survives rename; `rm -r` of a large directory succeeds.
- **Outcome (2026-12-07):**
  - **Inode table, directory entries, hard links, and name-based cursors (`crates/kernel/src/vfs/{inode.rs,inode_ops.rs,overlay.rs,overlay_ino.rs,overlay_path.rs,overlay_dir.rs,overlay_rename.rs,mounts.rs,dev_proc.rs,mod.rs}`):** replaced `OverlayTmpFs`'s flat `paths: BTreeMap<String, u64>` table with `inodes: BTreeMap<Ino, Inode>` and `dentries: BTreeMap<DentryId, Dentry>`, storing per-directory `BTreeMap<String, DentryId>` children, directory `self_dentry` pointers (so `".."` reports the real parent `d_ino` and open descriptors reconstruct live paths or `" (deleted)"` `/proc/<pid>/fd` links in `O(depth)`), and `nlink` (`2 + subdirs` on directories, reference-counted on files/hard links). Implemented `O(1)` dentry/inode `unlink`, `rename`, and `RENAME_EXCHANGE` without any hidden `/.unlinked/` directory (reaping unlinked dentries and zero-`nlink` inodes once `open_refs == 0`), `link_ino` for `linkat(..., AT_EMPTY_PATH)`, and `O(1)` name-based `DirCursorState` directory streaming (`BTreeMap::range((Bound::Excluded(prev), Bound::Unbounded))` with bounded `telldir`/`seekdir` cookie recall).
  - **Open files, `MAP_SHARED` writeback, `Clock` timestamps, and VFS-owned advisory locks (`crates/kernel/src/fd/{mod.rs,ops.rs,locks.rs,proc_view.rs,proc_write.rs,retarget.rs}`, `crates/kernel/src/vfs/locks.rs`, `crates/kernel/src/inotify/hooks.rs`, `crates/kernel/src/mm/{types.rs,ops.rs,mremap_madvise.rs,flush.rs}`, `crates/kernel/src/syscall/{mod.rs,seam.rs,fs.rs,fs_attr.rs,fs_open.rs,fs_rename.rs,fs_stat.rs,fs_getdents.rs,io.rs,io_vfs.rs,io_vec.rs,io_pvec.rs,ioctl.rs,copy.rs,copy_out.rs,mm.rs,mm_ops.rs,spawn_actions.rs,spawn_actions_open.rs,spawn_async.rs}`, `crates/vm/src/session.rs`):** changed `OpenFileKind::VfsFile` to hold `VfsFileTarget::Inode { ino, dentry }` and `DirStream::Cursor` for overlay descriptors (routing `read*`, `write*`, `fstat`, `lseek`, `getdents64`, `fchdir`, `ftruncate`, `fallocate`, `fchmod`, `futimens`, `mmap`, `sendfile`, `copy_file_range`, `inotify` events, and `/proc/self/fd/<n>` magic-link reopening directly by inode), persisted `ino: Option<u64>` on `VmaBacking::File` / `SharedWritebackSpan` so `MAP_SHARED` writeback survives `rename`/`unlink`, wired the OS `Clock` into `Vfs::set_clock` in `session.rs` (updating parent directory `mtime` on create/unlink/link/rename, file `mtime` on non-empty write/truncate, and file/dir/symlink `atime` on read/`getdents64`/`readlinkat`/`mmap`/`execve` honoring `O_NOATIME`), and moved POSIX advisory byte-range record locks (`fcntl` `F_GETLK`/`F_SETLK`/`F_SETLKW`) off `KernelState::file_locks` onto `Inode::locks` in `Vfs` (`VfsLockKey`).
  - **Verification (`crates/kernel/src/syscall/vfs_inodes_tests.rs`, `crates/vm/tests/vfs_inodes.rs`):** engine-free kernel unit tests cover file & `dirfd` survival across file/ancestor `rename`, `RENAME_EXCHANGE`, replacement, and `unlink` (zero `/.unlinked/`, `/proc/self/fd/<n>` `" (deleted)"` + magic-link reopen), directory `st_nlink` + `".."` `d_ino` + `linkat(AT_EMPTY_PATH)` + `copy_file_range` hard-link overlap rejection, a 5,000-entry `rm -r` directory sweep with `budget.used() == 0` + `seekdir` after unlinking at the cookie, `FakeClock` `atime`/`mtime`/`O_NOATIME`, per-inode `fcntl` record locks across hard links surviving `rename`/`unlink` and waking `F_SETLKW` waiters, and `MAP_SHARED` writeback after `rename`; end-to-end VM tests verify BusyBox `rm -rf` of a 2,500-file multi-directory tree and shell descriptor survival across `mv` and `rm`, plus guest Wasm `FakeClock` timestamps, hard-link locks, and renamed `MAP_SHARED` writeback. `M6-05` and `M7-04` are now `ready`.

### M6-05 · Mappable file content `M`
Repo: K · Depends: M6-04, M6-01 · Model: Opus 5.5
- **Do:** Turn a tmpfs file's content into a shared object on its first shared mapping. `read` and `write` use the same pages.
- **Done when:** a write through the mapping is visible to `read`, and the reverse.
- **Outcome (2026-12-08):**
  - **Direct page-cache I/O on `hostmem::SharedObject` (`crates/hostmem/src/{shared.rs,sys/{mod.rs,unix.rs,windows.rs}}`, `crates/vm/src/shm.rs`):** wrapped the Unix shared descriptor as `std::fs::File` and added validated `SharedObject::{read_at,write_at,zero_range}` backed by `FileExt::{read_exact_at,write_all_at}` (`pread`/`pwrite` on `memfd` / unlinked private file, coherent with all live `MAP_SHARED` aliases without forming host slices or adding `unsafe`), forwarded through `SharedObjectBacking::{read_at,write_at,zero_range}` and `HostSharedBacking`.
  - **Kernel shared-object promotion & tmpfs `FileContent::Mapped` (`crates/kernel/src/{budget.rs,mm/{shm.rs,shm_mem.rs,types.rs,ops.rs,mremap_madvise.rs,fork.rs,mirror.rs},vfs/{inode.rs,inode_ops.rs,overlay.rs,overlay_ino.rs,overlay_path.rs,mod.rs},syscall/{mm.rs,mm_ops.rs,mm_shared.rs}}`):** added `FileContent::Mapped { object: SharedObjectRef, logical_len: u64 }` in `OverlayTmpFs`, two-phase `SharedObjectTable::{prepare_file_promotion,finish_file_promotion}` + `BudgetedVec::into_guard` (transferring existing tmpfs budget without temporary double-charging), `SharedMemObject::grow_stored` (stored-data growth via `try_reserve` returning `ENOSPC` without triggering `KillOs`), and `writable: bool` on `VmaBacking::SharedObject` so `O_RDONLY` `MAP_SHARED` files still refuse `mprotect(PROT_WRITE)` with `EACCES`. Routed `MAP_SHARED` / `MAP_SHARED_VALIDATE` on overlay tmpfs inodes through `sys_mmap_shared_tmpfs` so `read*`, `write*`, `ftruncate` (logical shrink with tail zeroing, never shrinking the backing per I10), `fallocate`, `open(O_TRUNC)`, `mremap`, `fork`, hard links, and independent opens all operate on the same pages, while `msync` is a no-op and `MAP_PRIVATE` stays isolated.
  - **Verification (`crates/hostmem/src/shared_tests.rs`, `crates/kernel/src/syscall/mm_file_shared_tests.rs`, `crates/vm/tests/shared_file_tmpfs.rs`, `.github/workflows/ci.yml`):** `hostmem` unit tests verify `read_at`/`write_at`/`zero_range` bounds and live coherence with `Reservation::map_shared`; engine-free kernel unit tests cover bidirectional `read`/`write`/hard-link/offset/past-EOF coherence, `MAP_PRIVATE` isolation, `ftruncate` logical shrink & `O_TRUNC` & sparse-hole zeroing, `O_RDONLY`/`O_PATH`/`O_WRONLY`/dir checks, `mremap`/rename/unlink, base-image CoW, zero double-charge promotion, `ENOSPC` without `KillOs`, and `OomPolicy::{KillOs,Fail}`; 2-vCPU end-to-end VM tests verify single-process coherence and cross-process `pwrite64`/`pread64` vs Wasm atomic load/store/RMW over a once-charged 4 MiB tmpfs file under a tight 15 MiB `KillOs` budget with zero budget/hostmem leaks, wired into the CI `tsan` job. `M6-06` is now `ready`.

### M6-06 · POSIX shm and memfd `M`
Repo: K, P · Depends: M6-05 · Model: Opus 5.5
- **Do:** `/dev/shm`, `shm_open` and `shm_unlink`, `memfd_create`, `ftruncate` with logical shrink, `msync`. Remove `ac_cv_func_memfd_create=no` from `packages/python*` (`python`, `python3.12`, `python3.14`).
- **Done when:** the POSIX shm tests of `libc-test` pass and Python's `os.memfd_create` works without `config.site` overrides.
- **Outcome (2026-12-08):**
  - **`/dev/shm` tmpfs mount (`crates/kernel/src/vfs/{overlay.rs,mounts.rs,mod.rs,overlay_rename.rs,inode_ops.rs}`, `crates/kernel/src/fd/proc_view.rs`):** seeded `/dev/shm` (`0o1777`) in `OverlayTmpFs`, added `DEVSHM_MOUNT_ID` (`/dev/shm` `tmpfs rw,nosuid,nodev`) and unlisted `MEMFD_MOUNT_ID` to the mount table and `/proc/<pid>/fdinfo`, allowed full file/dir/link/unlink/rename/FIFO/socket operations inside `/dev/shm/` (supporting musl `shm_open`, `shm_unlink`, `sem_open`, and `sem_unlink` directly on M6-05 shared-object tmpfs inodes) while protecting `/dev/shm` itself (`EPERM`) and enforcing `EXDEV` across the mount boundary.
  - **`memfd_create` & file sealing (`crates/abi/src/{linux.rs,linux_memfd.rs}`, `crates/kernel/src/vfs/{inode.rs,overlay.rs,overlay_ino.rs,inode_ops.rs}`, `crates/kernel/src/syscall/{memfd.rs,dispatch.rs,ioctl.rs,fs_attr.rs,mm_shared.rs,spawn_async.rs}`):** added `MFD_*`, `F_ADD_SEALS`, `F_GET_SEALS`, and `F_SEAL_*` UAPI constants; implemented `SYS_memfd_create` (nr 279) as an anonymous unlinked `OverlayTmpFs` inode (`st_nlink == 1` in `fstat`, `/memfd:<name> (deleted)` in `/proc/<pid>/fd`, automatic reaping on last close) with full flag/name validation, `MFD_CLOEXEC`, `MFD_ALLOW_SEALING`, `MFD_NOEXEC_SEAL`, and `MFD_EXEC`; implemented `F_GET_SEALS` / `F_ADD_SEALS` with `F_SEAL_SEAL`, `F_SEAL_SHRINK`, `F_SEAL_GROW`, `F_SEAL_WRITE` (returning `EBUSY` while any writable `MAP_SHARED` VMA exists), `F_SEAL_FUTURE_WRITE`, and `F_SEAL_EXEC`; rejected negative `truncate`/`ftruncate` lengths with `EINVAL`; and supported `execve("/proc/self/fd/<n>")` for memfds (enforcing execute bits).
  - **Packages (`wasmos-pkgs/packages` `98c6a47`):** removed `ac_cv_func_memfd_create=no` from `packages/python/build.py` (rev 5), `packages/python3.12/build.py` (rev 5), and `packages/python3.14/build.py` (rev 4) so Python detects and exposes `os.memfd_create` natively without `config.site` overrides.
  - **Verification & Conformance (`crates/kernel/src/syscall/memfd_shm_tests.rs`, `crates/vm/tests/shm_and_memfd.rs`, `tests/conformance/known-failures.json`, `.github/workflows/ci.yml`):** engine-free kernel unit tests cover `/dev/shm` mount/fdinfo/`EXDEV`, `shm_open`/`shm_unlink` + `ftruncate` logical shrink (I10) + `msync` validation/no-op, `memfd_create` flags/reopen, and the full seal matrix; 2-vCPU VM tests verify 4 MiB `/dev/shm` cross-process atomic aliasing + `shm_unlink` + logical shrink under a 15 MiB `KillOs` budget and `memfd_create` cross-process aliasing + `EBUSY`/sealing with zero budget/hostmem leaks, wired into the CI `tsan` job. Cleared `libc-test/functional/pthread_cancel-points`, `libc-test/functional/sem_open`, and `libc-test/regression/sem_close-unmap` from `tests/conformance/known-failures.json`.

### M6-07 · Shared futex keys `S`
Repo: K · Depends: M6-03, M5-02 · Model: Opus 5.5
- **Do:** Key futexes in shared mappings by object and offset.
- **Done when:** a process-shared mutex works between two processes.
- **Outcome (2026-12-08):**
  - **Typed `FutexKey` & VMA-based resolution (`crates/kernel/src/{sync.rs,sync_pi.rs,mm/mod.rs}`):** replaced the `(u64, u64)` tuple with `enum FutexKey { Private { mem_id, addr }, Shared { object_id, offset } }`. Added `AddressSpace::resolve_futex_key` / `KernelState::resolve_futex_key_for_proc` (returning `Private` whenever `FUTEX_PRIVATE_FLAG` is set or outside a `MAP_SHARED` `SharedObject` VMA, `EFAULT` on `PROT_NONE` shared VMAs, and `Shared { object_id, offset: vma.offset + (addr - vma.start) }` on readable shared-object VMAs) and reverse lookup `AddressSpace::find_shared_object_addr` / `KernelState::resolve_futex_key_to_addr` (for spurious-wakeup word checks across requeue/`mremap` and dead-owner PI cleanup).
  - **Futex syscalls, robust-list / PI exit, and `clear_child_tid` (`crates/kernel/src/{sync_robust.rs,syscall/{sync.rs,futex_pi.rs}}`, `crates/vm/src/lifecycle/{mod.rs,exec_spawn.rs}`):** routed every `SYS_futex` op (`WAIT`/`WAKE`/`BITSET`/`REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`/`LOCK_PI`/`LOCK_PI2`/`TRYLOCK_PI`/`UNLOCK_PI`/`WAIT_REQUEUE_PI`/`CMP_REQUEUE_PI`) through `resolve_futex_key_for_proc` with explicit guest `uaddr` parameters (rejecting aliased `key1 == key2` in `*_REQUEUE_PI` and avoiding spurious `EFAULT` on already-woken/acquired waiters); resolved shared keys in `walk_robust_list`, `exit_pi_state_list` (including waking stranded waiters cleanly when an exiting PI owner already unmapped the shared object), and `clear_child_tid`; cancelled dying sibling threads' futex waits before `exit_thread_futex_state` on `finish_process`/`exec_replace_process` so shared PI handoff never targets a dying sibling.
  - **Verification (`crates/kernel/src/syscall/futex_shared_tests.rs`, `crates/vm/tests/shared_futex.rs`, `.github/workflows/ci.yml`):** 5 engine-free kernel unit tests cover cross-process `/dev/shm` matching across different addresses & VMA offsets, `FUTEX_PRIVATE_FLAG` isolation, `PROT_READ`/`PROT_NONE` permissions, cross-process `CMP_REQUEUE`/`WAKE_OP` + spurious wakeup after `mremap`, shared PI handoff/`*_REQUEUE_PI`/alias rejection, and cross-process robust-list & PI owner death (including unmapped owner); 3 end-to-end 2-vCPU VM tests verify a 3-state process-shared mutex on `/dev/shm` at different virtual addresses & offsets (`3,000` critical sections, zero overlap, real `FUTEX_WAIT`/`FUTEX_WAKE` wakes), a process-shared PI mutex + owner-death `FUTEX_OWNER_DIED` handoff after `mremap`, and `FUTEX_PRIVATE_FLAG` isolation + cross-process `FUTEX_CMP_REQUEUE` with zero budget/hostmem leaks, wired into the CI `tsan` job. `M6-08` is now `ready`.

### M6-08 · Shared-memory conformance `M`
Repo: K, P · Depends: M6-06, M6-07 · Model: Opus 5.5
- **Do:** Process-shared mutex, condition variable and semaphore tests. Remove `py_cv_module__posixshmem=n/a` and `py_cv_module__multiprocessing=n/a` from `packages/python*` (`python`, `python3.12`, `python3.14`) and run `multiprocessing` / `multiprocessing.shared_memory` tests.
- **Done when:** they run in CI.

### M6-09 · Shared mappings of host files `M`
Repo: K · Depends: M6-05, M7-04 · Model: Fable 5.2
- **Do:** Map a host-mounted file directly, with the never-shrink rule applied to the mapping.
- **Done when:** two processes share a mapping of a host file.

### M6-10 · System V IPC and shared memory `M`
Repo: K, P · Depends: M6-03 · Model: Opus 5.5
- **Do:** `shmget`, `shmat`, `shmdt`, `shmctl`, plus `msgget`/`msgctl` and `semget`/`semctl` if needed for conformance (`libc-test/functional/ipc_shm`, `ipc_msg`, `ipc_sem`). Remove `ext/IPC-SysV` from `--disable-mod` in `packages/perl/build.py`.
- **Done when:** Perl's `IPC::SysV` and the `libc-test/functional/ipc_*` cases pass and leave `tests/conformance/known-failures.json`.

---

## M7 — The OS

Goal: arch §12.

### M7-01 · OS API `M`
Repo: K · Depends: M2-03 · Model: Fable 5.2
- **Do:** `OsConfig`, `Os`, `OsHandle` and the lifecycle states. Replace the fifteen-argument run function.
- **Done when:** the CLI and the tests use only this API.

### M7-02 · Outcomes `S`
Repo: K · Depends: M7-01 · Model: Opus 5.5
- **Do:** Implement the outcome type and the CLI exit-code mapping.
- **Done when:** each outcome has a test.

### M7-03 · Clock and entropy providers `S`
Repo: K · Depends: M7-01 · Model: Opus 5.5
- **Do:** Make both capabilities of the OS. Remove direct host clock calls from handlers.
- **Done when:** a test OS runs with a fake clock and fixed entropy.

### M7-04 · `HostFs` on capability handles `L`
Repo: K · Depends: M6-04 · Model: Fable 5.2
- **Do:** Implement host mounts on directory capabilities with real file handles, as one filesystem behind the VFS trait.
- **Done when:** the kernel contains no path-string host access.

### M7-05 · `HostNet` and policy `L`
Repo: K · Depends: M2-05 · Model: Fable 5.2
- **Do:** Put host sockets behind a trait with a per-destination policy, default deny. Bound queues and buffers and charge them.
- **Done when:** a guest cannot reach a destination the policy does not allow, including host-local addresses.

### M7-06 · Console `M`
Repo: K · Depends: M7-01 · Model: Opus 5.5
- **Do:** Bounded streams with back-pressure; stdout and stderr separate; window size and host signals as events.
- **Done when:** a fast writer against a slow reader uses bounded memory.

### M7-07 · Limits and budget audit `L`
Repo: K · Depends: M3-05 · Model: Fable 5.2
- **Do:** Enforce pids, descriptors, and remaining rlimits. Charge kernel objects. Replace the per-append budget guard with a resizable reservation. Bound every queue a guest or peer can grow. (`RLIMIT_NOFILE` persistence and fd-allocation enforcement were fixed early; `libc-test/regression/rlimit-open-files` already passes.)
- **Done when:** a test per object type shows the charge and its release.

### M7-08 · Init and shutdown `S`
Repo: K · Depends: M7-01 · Model: Opus 5.5
- **Do:** Re-parenting and reaping, pid 1 exit ending the OS, the shutdown sequence.
- **Done when:** shutdown of an OS with a process that ignores `SIGTERM` completes after the grace period.

### M7-09 · System information `S`
Repo: K · Depends: M3-05, M2-08 · Model: Opus 5.5
- **Do:** `/proc`, cgroup-style files and `uname` consistent with the configuration.
- **Done when:** container-aware runtimes read the configured limits.

### M7-10 · Authority lint `S`
Repo: K · Depends: M7-04, M7-05 · Model: Opus 5.5
- **Do:** Ban host file, network, process and environment access in the kernel crate by lint.
- **Done when:** the lint is required in CI.

---

## M8 — Daemon and multi-OS

Goal: arch §13.

### M8-01 · The Host object `M`
Repo: K · Depends: M7-01 · Model: Opus 5.5
- **Do:** Engine, epoch ticker, worker pool, module cache with a byte budget, OS registry.
- **Done when:** two OSes share one compiled copy of busybox.

### M8-02 · Multi-OS tests `M`
Repo: K · Depends: M8-01 · Model: Opus 5.5
- **Do:** Many OSes with several vCPUs each in one process: isolation of namespaces and budgets, teardown under load.
- **Done when:** the tests run in CI.

### M8-03 · Failure containment `M`
Repo: K · Depends: M8-01 · Model: Fable 5.2
- **Do:** Catch panics at each OS's task boundary and end that OS as `Faulted`. Audit every path where Wasmtime aborts the process and show it is unreachable or tested.
- **Done when:** an injected kernel panic in one OS leaves the others running.

### M8-04 · Admission and host limits `M`
Repo: K · Depends: M8-01 · Model: Opus 5.5
- **Do:** Refuse OS creation beyond the configured share of host memory. Estimate per-OS overhead. Check host limits at start-up.
- **Done when:** over-subscription is refused with a clear error.

### M8-05 · The `oci` crate `L`
Repo: K · Depends: M1-04 · Model: Opus 5.5
- **Do:** Move image storage and the registry client out of the kernel. Add size caps and streaming unpack, safe concurrent pulls, and timeouts.
- **Done when:** the kernel has no HTTP, tar or compression dependency.

### M8-06 · `wasmosd` `L`
Repo: K · Depends: M8-01 · Model: Fable 5.2
- **Do:** The daemon and its control API (arch §13.5) over a Unix socket.
- **Done when:** an OS can be created, attached to, signalled and waited on from another process.

### M8-07 · CLI as a client `M`
Repo: K · Depends: M8-06 · Model: Opus 5.5
- **Do:** The CLI talks to the daemon and can also run in-process. Remove build-machine paths. Handle host signals and restore the terminal.
- **Done when:** the installed binary works outside the source tree.

### M8-08 · Observability `S`
Repo: K · Depends: M8-06 · Model: Opus 5.5
- **Do:** Per-OS metrics and events: CPU, memory, OOM, scheduler.
- **Done when:** `stats` and `events` return them.

### M8-09 · Daemon shutdown `S`
Repo: K · Depends: M8-06 · Model: Opus 5.5
- **Do:** Stop every OS in order on daemon shutdown.
- **Done when:** a daemon stop leaves no host resource behind.

### M8-10 · Security sections in `arch.md` `S`
Repo: K · Depends: M8-03 · Model: Fable 5.2
- **Do:** Update `docs/arch.md` (§2, §13, and §16) with final multi-tenant guidance and the `unsafe` policy (replaces the removed `security-and-kernel.md`).
- **Done when:** `docs/arch.md` describes the security invariants of the system as built.

### M8-11 · Compilation cache in the daemon `S`
Repo: K · Depends: M8-01 · Model: Opus 5.5
- **Do:** The on-disk compilation cache exists today, per CLI store directory. Define it for the daemon: one directory owned by the daemon and writable by nothing else, shared by all OSes, never reachable from a guest mount, with a size limit and eviction.
- **Done when:** the rules are enforced at daemon start-up and recorded in `docs/arch.md`.

---

## Risks

| # | Risk | Affects | Mitigation |
|---|---|---|---|
| 1 | Engine-safepoint cold blocks regress Cranelift register allocation on Linux x86-64 or arm64 | M5-09 | benchmarked on macOS arm64 in M0-20 (−4.5% / +0.6%); re-verify on Linux in M5-09 |
| 2 | The dynamic-call gate slows indirect-call-heavy code | M0-12 | measured in M0-12; gates are small enough to inline later |
| 3 | Enforced protection behaves differently on Linux | M3-03, M3-04 | the tests of M3-03 and M3-04 run on both hosts in CI |
| 4 | The Wasmtime fork makes upgrades slow | all | keep the fork to the table in arch §15; one test per change; upgrade on a schedule |
| 5 | postlink grows complex with no tests today | M0 | M0-07 adds the test suite before the new passes |
| 6 | Moving ten thousand lines of handlers regresses behaviour | M1-03 | conformance suite first (M0-17); move and port in separate pull requests |
| 7 | One kernel lock limits syscall-heavy parallel workloads | M2 | metrics in M2-11 decide where to split the lock |
| 8 | Many guest mappings exhaust the host mapping limit | M3-05, M8 | since M3-04: a start-up warning, neighbours with equal protection merged, `ENOMEM` on a host refusal, the sysctl documented (arch §6.2). M3-05 adds the per-OS limit that free `PROT_NONE` mappings make necessary |
| 9 | RISC-V floating point is not exact: one rounding mode, no exception flags. A program that calls `fesetround` or `fetestexcept` gets wrong answers silently | M4-03 | the model is WebAssembly's and is stated in `abi.md` §12.5; NaNs are canonical, so results do not vary by host; an exact mode can be added behind the shared decoder if a consumer needs one (Linear SUB-2594) |
| 10 | A world rebuild is slow or flaky | M0-15 | dependency-ordered builds; digests; the rebuild is one dispatch |
| 11 | The RISC-V translator reads untrusted files in the host process and emits compiler IR the engine does not check for sandbox safety | M4-18 | no `unsafe`; every size taken from the file is bounded; damaged-input tests; all memory accesses go through the hook's checked address computation (arch §8.12, §16); output compared with native builds |
| 12 | A hand-written `lr`/`sc` pair with a call or a loop in between never succeeds in a RISC-V executable or in the interpreter, so its retry loop hangs instead of failing | M4-20, M4-02 | compilers emit nothing between the two but a forward branch; the specification lets such a pair fail forever; stated in `abi.md` §16.8; an exact rule is sketched in Linear SUB-2595 |

## Not planned

| Item | Why |
|---|---|
| Parallel threads within a process | arch Appendix B |
| Copy-on-write fork | possible later because the kernel owns the mappings; not needed for correctness |
| A translating tier for RV64 dynamic code | built (M4-16, arch §8.13). Whole executables are translated ahead of time (M4-18) |
| Memory overcommit | decided by experience after M3 |
| A process-level OOM killer | the default is to end the whole OS; killing one process only makes sense once an OS runs something that supervises its children |
| Unloading libraries on `dlclose` | Wasmtime cannot free instances from a live Store |
