# The `wasm64-submilli-linux-musl` Target ABI

Status: v1 specification.

`wasm64-submilli-linux-musl` is a native 64-bit WebAssembly target that behaves like **64-bit musl Linux** at both compile time and runtime. C, C++, and Rust programs compile directly to WebAssembly 3.0 (`memory64`) and interact with the `wasmos` kernel exclusively through WALI-style typed Linux system call imports (`wali.SYS_*`).

---

## 1. Triple, Preprocessor & Data Model

- **Canonical triple:** `wasm64-submilli-linux-musl`
- **Accepted compiler aliases:** `wasm64-linux-musl`, `wasm64-unknown-linux-musl`
- **Predefined OS/arch macros:** `__linux__`, `__linux`, `linux`, `__unix__`, `__unix`, `unix`, `_LP64`, `__LP64__`, `__wasm__`, `__wasm64__`. Hardware CPU macros (`__aarch64__`, `__x86_64__`) are never defined, ensuring inline assembly falls back to portable C and compiler intrinsics (`__atomic_*`, `__builtin_*`).

### LP64 Data Model (Little-Endian)

Every scalar size, alignment, syscall number, and UAPI struct layout matches **`aarch64-linux-musl` (`asm-generic`)** byte-for-byte:

| C Type | Size (bytes) | Alignment (bytes) | Notes |
|---|---:|---:|---|
| `char` | 1 | 1 | Signed (standard Wasm C ABI) |
| `short` | 2 | 2 | |
| `int`, `wchar_t`, `wint_t` | 4 | 4 | |
| `long`, `int64_t` | 8 | 8 | `Int64Type = SignedLong` (Linux LP64) |
| `long long` | 8 | 8 | |
| `void *`, `size_t`, `ssize_t`, `off_t` | 8 | 8 | 64-bit `memory64` address |
| `__int128` | 16 | 16 | Lowered via `compiler-rt` |
| `float`, `double` | 4, 8 | 4, 8 | IEEE 754 |
| `long double` | 16 | 16 | IEEE 754 binary128 |
| `max_align_t` | 16 | 16 | |

- **Function pointers** are 64-bit values with two non-overlapping ranges:
  - **Static Wasm functions (`< 0x0100_0000`):** Indices into the process's `__indirect_function_table` (`--table-base=2`). Index `0` is `NULL` (`SIG_DFL`) and index `1` is reserved for `SIG_IGN`.
  - **Dynamic `PROT_EXEC` code (`>= 0x0100_0000`):** Byte addresses inside `PROT_EXEC` virtual memory areas in `memory64` containing **`RV64GC` (`riscv64` LP64D)** machine code (see [Section 5](#5-dynamic-code--jit-execution-prot_exec--rv64gc)).

---

## 2. Module Format, Imports & Exports

### WebAssembly Features
- **Enabled:** `memory64`, `bulk-memory`, `mutable-globals`, `sign-ext`, `nontrapping-fptoint`, `multivalue`, `reference-types`, `simd128`, `atomics` (on unshared linear memory), `exception-handling` (`exnref`), `tail-call`.
- **Prohibited:** Wasm `shared` memory, `memory.atomic.wait`/`notify` (threads synchronize via `wali.SYS_futex`), and guest `memory.grow` (memory is owned and grown solely by the kernel).

### Custom Section: `submilli.target`

`execve` validates native executables via `\0asm` magic + a 16-byte `submilli.target` custom section:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Magic `"smli"` |
| 4 | 2 | Major ABI version (`1`) |
| 6 | 2 | Minor ABI version (`0`) |
| 8 | 1 | Profile (`0` = `wasm64-submilli-linux-musl`) |
| 9 | 1 | Flags (bit 0: module carries `SYS_fork` unwind/rewind instrumentation) |
| 10 | 6 | Reserved (`0`) |

### Runtime Imports & Exports

```wat
(import "submilli" "memory" (memory i64 0))
(import "submilli" "yield"  (func))
```

| Export | Kind | Purpose |
|---|---|---|
| `_start` | `(func (param $sp i64))` | Process entry (`argc`, `argv`, `envp`, `auxv` at `$sp`) |
| `__submilli_thread_start` | `(func (param $sp i64) (param $tls i64))` | Thread entry for `clone(CLONE_VM)` |
| `__stack_pointer` | `(global (mut i64))` | Thread C shadow-stack pointer |
| `__tls_base` | `(global (mut i64))` | Thread-local storage base pointer |
| `__submilli_kernel_block` | `(global (mut i64))` | Per-thread kernel control block address in `memory64` |

All mutable per-thread globals are exported so the kernel can snapshot and clone them on `fork()`.

---

## 3. Typed System Call Imports (`wali.SYS_*`)

Syscalls follow the Linux `asm-generic` repertoire and struct layouts, imported individually under the `"wali"` namespace:

```wat
(import "wali" "SYS_read"       (func (param $fd i32) (param $buf i64) (param $count i64) (result i64)))
(import "wali" "SYS_write"      (func (param $fd i32) (param $buf i64) (param $count i64) (result i64)))
(import "wali" "SYS_openat"     (func (param $dirfd i32) (param $path i64) (param $flags i32) (param $mode i32) (result i64)))
(import "wali" "SYS_mmap"       (func (param $addr i64) (param $len i64) (param $prot i32) (param $flags i32) (param $fd i32) (param $off i64) (result i64)))
(import "wali" "SYS_futex"      (func (param $uaddr i64) (param $op i32) (param $val i32) (param $timeout i64) (param $uaddr2 i64) (param $val3 i32) (result i64)))
(import "wali" "SYS_fork"       (func (result i64)))
(import "wali" "SYS_vfork"      (func (result i64)))
(import "wali" "SYS_clone"      (func (param $flags i64) (param $stack i64) (param $ptid i64) (param $tls i64) (param $ctid i64) (result i64)))
(import "wali" "SYS_execve"     (func (param $path i64) (param $argv i64) (param $envp i64) (result i64)))
(import "wali" "SYS_exit_group" (func (param $status i32) (result i64)))
```

- **Return convention:** Every `wali.SYS_*` returns `i64`: `>= 0` on success, or negative Linux `-errno` (`-4095..=-1`).
- **Generated bindings:** `<bits/wali_syscalls.h>` (for `musl`) and the Rust kernel linker registration are generated from one canonical syscall definition table.
- **Dynamic `syscall(long nr, ...)`:** Compile-time constant `SYS_*` calls map directly to `wali.SYS_*`; variable syscall numbers dispatch through `musl`'s `syscall.c` switch or a fallback `wali.SYS__syscall(nr, a0..a5) -> i64`.

---

## 4. `fork()`, Threads & Signals

### 4.1 Call-Graph-Scoped `fork()` Unwind/Rewind
- Blocking syscalls (`SYS_read`, `SYS_futex`, `SYS_epoll_pwait`, `SYS_nanosleep`, `SYS_wait4`, `SYS_vfork`) suspend on host async fibers with **zero** guest stack unwinding.
- Because `SYS_fork` (and non-`CLONE_VM` `SYS_clone` / `SYS_clone3`) is a distinct typed import, LLVM's suspend pass instruments **only** functions on the call graph reaching a process-forking syscall:
  1. **Unwind:** `SYS_fork` sets `kernel_block.state = UNWINDING` (`1`) and returns. Active frames on the `fork` call path spill their live SSA values and resume index into the per-thread frame buffer in `memory64` until `_start` (or `__submilli_thread_start`) returns to the kernel.
  2. **Clone:** With the Wasm stack empty, the kernel allocates a new `wasmtime::Memory` (`memory64`) inside the OS `Store`, copies mapped writable VMAs (and shared mappings), instantiates the module, and copies exported mutable globals.
  3. **Rewind:** Both parent and child enter `_start` with `kernel_block.state = REWINDING` (`2`), restoring frames down to `SYS_fork`, which sets `state = RUNNING` (`0`) and returns `child_pid` in the parent and `0` in the child.

### 4.2 Per-Thread Kernel Block

Pointed to by `__submilli_kernel_block` (128 bytes, 16-byte aligned, located in reserved memory above `TASK_SIZE`):

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `state`: `0` = running, `1` = unwinding, `2` = rewinding |
| 4 | 4 | `signal_pending`: nonzero when unblocked signals await guest delivery |
| 8 | 8 | `frame_buf_start`: start of thread's unwind frame buffer |
| 16 | 8 | `frame_buf_end`: end of thread's unwind frame buffer |
| 24 | 8 | `frame_buf_top`: current frame-buffer cursor |
| 32 | 8 | `fork_result`: `child_pid` or `0` consumed at end of rewind |
| 40 | 88 | Reserved (`0`) |

### 4.3 Threads (`CLONE_VM | CLONE_THREAD`)
Within the OS's single `wasmtime::Store`, spawning a thread creates a new `Instance` of the process's `Module` importing the **same** `wasmtime::Memory` (`memory64`) and indirect function table, initializes its globals (`__stack_pointer`, `__tls_base`, `__submilli_kernel_block`), and enters `__submilli_thread_start(sp, tls)`.

### 4.4 Signals, `setjmp`/`longjmp`, and `siglongjmp`
- Code compiles with `-fwasm-exceptions -mllvm -wasm-enable-sjlj`, lowering `setjmp`/`longjmp` to standard Wasm `exnref` `try_table` / `throw`.
- When an unblocked signal interrupts a syscall (`-EINTR`) or triggers at `submilli.yield`, the kernel writes `siginfo_t` and `ucontext_t` to the guest signal stack (honoring `SA_ONSTACK`), updates the signal mask, and sets `kernel_block.signal_pending = 1`.
- `musl`'s syscall/yield epilogue checks `signal_pending` and calls the handler **purely inside Wasm** (zero host frames on the stack), then invokes `wali.SYS_rt_sigreturn`. Calling `siglongjmp()` inside a handler therefore unwinds cleanly via Wasm EH directly to `sigsetjmp()`.

---

## 5. Dynamic Code & JIT Execution (`PROT_EXEC = RV64GC`)

WebAssembly modules are immutable at runtime, whereas standard Linux applications occasionally emit machine code dynamically into `mmap(..., PROT_EXEC)` / `mprotect(..., PROT_EXEC)` pages (e.g., `libffi` closures such as Python `ctypes`, LLVM ORC JIT, LuaJIT, TCC, or V8 when not running `--jitless`).

Rather than inventing an ad-hoc Wasm-in-Wasm module compilation ABI, **`RV64GC` (`riscv64` LP64D, little-endian) is the official dynamic machine-code ISA of `wasm64-submilli-linux-musl`**:

1. **Shared LP64 Address Space (`memory64`):**
   - `wasm64-submilli-linux-musl` and `riscv64-linux-musl` share identical LP64 scalar sizes, pointer widths (`8` bytes), endianness, and struct layouts.
   - `RV64GC` loads, stores, and atomics operate directly on the process's `memory64` linear memory, subject to the kernel's per-process VMA permission table (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`) and unified `MemoryBudget`.
2. **Non-Overlapping Function Pointer Space:**
   - `< 0x0100_0000`: Static Wasm function indices in `__indirect_function_table`.
   - `>= 0x0100_0000`: Byte addresses in `memory64` targeting `PROT_EXEC` `RV64GC` code.
   - Indirect calls from Wasm to addresses `>= 0x0100_0000` (or explicit simulator gates such as V8's `USE_SIMULATOR` with `V8_TARGET_ARCH_RISCV64`) enter the kernel's `RV64GC` engine using Wasm's `__stack_pointer` as `sp` (`x2`).
   - Conversely, `RV64GC` `jalr` jumps to addresses `< 0x0100_0000` invoke the corresponding Wasm function in `__indirect_function_table`, marshaling `a0..a7` / `fa0..fa7` via runtime `FuncType` inspection.
3. **Cache Coherency & `W^X` Invalidation:**
   - Standard Linux `SYS_riscv_flush_icache` (syscall `259`) and `SYS_mprotect` serve as explicit invalidation hooks whenever dynamic code or inline caches are written or patched.
4. **Execution Model & Security Boundary:**
   - **Default Execution (`RV64GC` Interpreter):** Executed by a memory-safe `#![forbid(unsafe_code)]` Rust interpreter inside `wasmos-kernel`. No host `PROT_EXEC` pages are allocated, preserving 100% of Wasm's sandbox isolation and eliminating host JIT-spray surfaces.
   - **Runtime Guidance:** Runtimes with high-speed portable bytecode interpreters (such as V8 / Node.js `--jitless` Ignition + Irregexp) should run in `--jitless` mode by default so the interpreter executes at native Wasmtime speed, using `PROT_EXEC` `RV64GC` for 100% compatibility with dynamic trampolines, closures, and JIT-only workloads.
   - **Future Acceleration:** Optional host dynamic binary translation (e.g., lifting `PROT_EXEC` `RV64GC` blocks through Cranelift with `memory64` bounds checks) can be layered later behind the exact same ABI without guest changes.
