# The `wasm64-submilli-linux-musl` ABI, version 2

Status: specification of ABI major version 2. The kernel accepts major 2 only.

This is the contract between a compiled program and the WasmOS kernel. It is written so that the toolchain can be built from it without reading kernel code. The reasons behind it are in [`arch.md`](arch.md); the work that implements it is milestone M0 of [`arch-plan.md`](arch-plan.md).

- **Machine-readable copy.** The `abi` crate carries the syscall table, the layouts and every constant in this document. A difference between the two is a bug, and one change fixes both.
- **This document changes as the work finds problems.** A change that would make an already-built binary misbehave raises the minor or major version ([section 14](#14-versioning)).
- **Marked "v2"** means the rule is new or different from version 1. [Appendix A](#appendix-a-changes-from-version-1) lists every such rule with the plan issue that implements it.

Contents: [1 Data model](#1-target-and-data-model) · [2 Module format](#2-module-format) · [3 Address space](#3-address-space) · [4 Process start](#4-process-start) · [5 System calls](#5-system-calls) · [6 Kernel block](#6-the-kernel-block) · [7 Threads](#7-threads) · [8 Fork](#8-fork) · [9 Spawn](#9-spawn) · [10 Signals](#10-signals) · [11 Non-local jumps](#11-non-local-jumps-and-exceptions) · [12 Dynamic code](#12-dynamic-code) · [13 Dynamic linking](#13-dynamic-linking) · [14 Versioning](#14-versioning) · [15 Backtraces](#15-backtraces-and-symbolication) · [16 RISC-V executables](#16-risc-v-executables) · [17 System V IPC](#17-system-v-ipc) · [18 AArch64 executables](#18-aarch64-executables)

---

## 1. Target and data model

- **Triple:** `wasm64-submilli-linux-musl`. The compiler also accepts `wasm64-linux-musl` and `wasm64-unknown-linux-musl`.
- **Predefined macros:** `__linux__`, `__linux`, `linux`, `__unix__`, `__unix`, `unix`, `_LP64`, `__LP64__`, `__wasm__`, `__wasm64__`. No hardware macro (`__aarch64__`, `__x86_64__`, `__riscv`) is defined, so inline assembly falls back to portable C.
- **Byte order:** little-endian.

Scalar sizes and alignments are LP64:

| C type | Size | Alignment |
|---|---:|---:|
| `char` (signed), `short`, `int` | 1, 2, 4 | 1, 2, 4 |
| `long`, `long long`, pointers, `size_t`, `off_t` | 8 | 8 |
| `float`, `double` | 4, 8 | 4, 8 |
| `long double` (IEEE binary128), `__int128`, `max_align_t` | 16 | 16 |

**Every syscall number and every kernel structure layout is that of `aarch64-linux-musl`** (Linux's generic table and generic layouts), with these exceptions:

| Item | Value here | Section |
|---|---|---|
| Page size | 64 KiB | [3](#3-address-space) |
| `ucontext_t`, `mcontext_t`, `MINSIGSTKSZ`, `SIGSTKSZ` | compact, defined here | [10.5](#105-structures-and-constants) |
| `jmp_buf` | four 8-byte words | [11](#11-non-local-jumps-and-exceptions) |

A **function pointer** is a 64-bit value with two ranges, told apart by `DYN_BASE` = `0x0100_0000`:

| Value | Meaning |
|---|---|
| 0 | null |
| 1 | reserved. It is `SIG_IGN`, and the return sentinel of [section 12](#12-dynamic-code). It is never a callable function. |
| 2 to `DYN_BASE` − 1 | an index into the function table |
| `DYN_BASE` and above | the address of RV64 machine code in linear memory |

---

## 2. Module format

A program is one WebAssembly module (static linking) or a main module plus libraries ([section 13](#13-dynamic-linking)). Every module, libraries included, obeys this section.

### 2.1 WebAssembly features

A module may use: `memory64`, bulk memory, mutable globals, sign extension, non-trapping float-to-int, multi-value, reference types, overlong `call_indirect` encodings, exception handling in its `exnref` form (`try_table`, `throw`, `throw_ref`), tail calls, 128-bit SIMD, extended constant expressions, and the atomic instructions of the threads proposal applied to the unshared memory. **v2:** atomics, tail calls, SIMD and extended constants are on by default for the target.

A module must not contain:

| Not allowed | What happens if present |
|---|---|
| a memory of its own, or a shared memory | exec fails with `ENOEXEC` |
| an active data segment | exec fails with `ENOEXEC` ([2.2](#22-code-generation-rules)) |
| `memory.grow` | `postlink` rejects the module. At run time it returns −1. |
| `memory.atomic.wait32`, `wait64`, `notify` | `postlink` rejects the module. At run time `wait` ends the process with `SIGILL` and `notify` returns 0. Blocking goes through `futex`. |
| the legacy exception instructions (`try`, `catch`, `rethrow`) | exec fails with `ENOEXEC` |

The value of `memory.size` is unspecified. Programs learn about their address space from the kernel, not from the engine.

### 2.2 Code generation rules

- **The C stack** lives in linear memory and grows down. `__stack_pointer` is 16-byte aligned at every call.
- **No red zone (v2).** Nothing below `__stack_pointer` is live. A function that uses stack memory lowers `__stack_pointer` first, including leaf functions. Signal delivery ([section 10](#10-signals)) writes below the stack pointer at arbitrary preemption safepoints (loop headers and function entries).
- **One function table**, with 64-bit indices, named `__indirect_function_table`. The linker places functions from index 2. The table never reaches `DYN_BASE` entries.
- **The image starts at 64 KiB**, so page 0 is never mapped.
- **The main stack comes first (v2).** In a statically linked program the main thread's stack is the lowest part of the image, directly above page 0, so an overflow faults instead of overwriting data. Its size is set at link time (`-z stack-size`, default 1 MiB). In a dynamically linked program the kernel allocates the main stack (8 MiB) with an unmapped page below it.
- **Data segments are passive.** The linker emits every data segment as a passive one, and a start function (`__wasm_init_memory`) that copies them into place with `memory.init` and zeroes `.bss`. The function does this once: it sets a flag in the module's own data and returns at once when the flag is already set. An active segment would instead be applied by the engine each time the module is instantiated, and a module is instantiated more than once into the same memory, for each thread and in a forked child. It would overwrite data the program has changed.
- **Mutable globals.** The only mutable globals a module defines are `__stack_pointer` and `__tls_base`. Both are exported. The kernel saves them per thread and copies them on `fork`.
- **Indirect calls are gated (v2)**: [section 12.1](#121-the-gate).

### 2.3 Target header

Every module carries a custom section named `submilli.target` with a 16-byte payload. The linker writes it; `postlink` sets the flags.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic, the bytes `smli` |
| 4 | 2 | major version: **2** |
| 6 | 2 | minor version: **2** (`1` for binaries built before variadic arguments took 8-byte slots, `0` before M3-10) |
| 8 | 1 | profile: 0 |
| 9 | 3 | reserved, zero |
| 12 | 4 | flags (**v2:** 32 bits, moved from offset 9) |

All integers are little-endian.

| Bit | Flag | Set when | The kernel uses it to |
|---:|---|---|---|
| 0 | `FORK_INSTRUMENTED` | `postlink` instrumented at least one function for `fork` | refuse `fork` from a process whose modules lack it |
| 1 | *(reserved, zero)* | — | rejected if set (`SIGNAL_POLLS` removed in M0-20) |
| 2 | `DYNCALL_MAY_FORK` | the module was linked with `--dyncall-may-fork` ([12.6](#126-fork-and-dynamic-code)) | allow `fork` under generated code the module called ([8.3](#83-when-fork-is-refused)) |
| 3 | `FORK_FROM_TABLE` | `postlink` found a function that can reach `fork` in the function table | name the module when it refuses such a `fork` |

The linker writes the header with every flag clear except `DYNCALL_MAY_FORK`, which it sets when asked. `postlink` sets the others.

Exec fails with `ENOEXEC` when the section is missing or malformed, the major version is not 2, the minor version is higher than the kernel supports, the profile is not 0, a reserved byte is not zero, or an unknown flag bit is set.

### 2.4 Imports

| Module | Name | Type | Meaning |
|---|---|---|---|
| `submilli` | `memory` | `(memory i64 N)` | the process's linear memory. `N` is the image size in 64 KiB pages. |
| `submilli` | `__kernel_block` | `(global (mut i64))` | address of the calling thread's kernel block ([section 6](#6-the-kernel-block)). **v2:** every module that needs the block imports this global, in every link mode. |
| `linux` | `SYS_<name>` | function, result `i64` | a system call ([section 5](#5-system-calls)). **v2:** the module was `wali`. |
| `submilli` | `dyncall_<sig>` | function | a call into RV64 code ([section 12](#12-dynamic-code)). Added by `postlink`. **v2.** |
| `submilli` | `__rv64_vector` | `(func (param i64 i32 i64 i64 i64) (result i64))` | a vector instruction of a translated RISC-V executable ([16.9](#169-vectors)). Only such a module imports it. **v2.** |
| `submilli` | `__a64_exec` | `(func (param i64 i32 i64 i64) (result i64))` | a SIMD or CRC32 instruction of a translated AArch64 executable ([18.9](#189-floating-point-and-advanced-simd)). Only such a module imports it. **v2.** |
| `env`, `GOT.mem`, `GOT.func` | various | various | dynamic linking ([section 13](#13-dynamic-linking)) |

**v2:** the import `submilli.yield` no longer exists. A thread gives up the processor with `sched_yield` and is preempted otherwise.

An import from `submilli` or `linux` that this document does not define makes exec fail with `ENOEXEC`.

### 2.5 Exports

| Name | Type | Who uses it |
|---|---|---|
| `_start` | `(func)` | the kernel: process entry and `fork` re-entry ([4](#4-process-start), [8](#8-fork)) |
| `__submilli_thread_start` | `(func (param i64))` | the kernel: thread entry ([7](#7-threads)) |
| `__submilli_signal_poll` | `(func)` | libc's syscall epilogue; the engine's preemption check; the kernel, on behalf of RV64 code ([10](#10-signals)). **v2.** |
| `__stack_pointer` | `(global (mut i64))` | the kernel |
| `__tls_base` | `(global (mut i64))` | the kernel |
| `__wasm_init_tls` | `(func (param i64))` | libc, and the kernel for libraries |
| `__indirect_function_table` | table | the kernel |

- `_start` comes from the C start file and is exported by the main program. The other two functions are defined by libc and exported by the module that contains it.
- In a position-independent module `__stack_pointer` and the table are imports, not exports ([13.1](#131-module-requirements)).
- The kernel calls only these three functions and the linker-generated functions of [section 13](#13-dynamic-linking). It calls a function through the table only for RV64 code that jumps to its index ([12.3](#123-jumps-below-dyn_base)), which is what the export of the table is for. **v2:** the export `__submilli_signal_deliver` no longer exists.

---

## 3. Address space

Each process has one address space of `TASK_SIZE` bytes. `TASK_SIZE` is a power-of-two host setting, 32 GiB by default: large enough for every measured workload — BusyBox (1.25 MiB), Python 3.13 (17 MiB), Go (1.2 GiB), OpenJDK (1.8 GiB), plain Node.js (756 MiB), and Node.js with up to three simultaneous 8 GiB V8 WebAssembly memory cages (~25 GiB) — while fitting about 3,600 concurrent guest processes per host process on 47-bit hosts (macOS arm64, Linux x86-64, Windows; 128 TiB user address space) and about 7,300 on 48-bit Linux arm64 (256 TiB). Workloads needing more virtual space (such as Node with many WebAssembly instances) can raise `--task-size` (e.g. `64g` or `256g`); dense shell-only hosts can lower it (e.g. `4g` or `8g`).

- **The page size is 64 KiB.** `AT_PAGESZ` and `sysconf(_SC_PAGESIZE)` report 65536. `mmap`, `munmap`, `mprotect`, `mremap` and `brk` work in 64 KiB units, and an address or offset that is not a multiple of 64 KiB is rejected where Linux would reject a non-page-aligned one.
- **Only the kernel changes the address space**, through those calls.
- **Protection is enforced.** A load or store that the page's protection does not allow ends the process with `SIGSEGV`. This includes read-only mappings, `PROT_NONE`, guard pages, addresses that are not mapped, and any load or store on page 0. A system call given such an address fails with `EFAULT` instead.
- **Page 0 is never mapped.** Both loads and stores on `[0, 64 KiB)` end the process with `SIGSEGV`. Starting in ABI 2.1 (M3-10), empty variadic calls pass the address of a zeroed stack slot instead of null, so correct programs never load from page 0.
- **The main stack has a guard.** In a static image the stack is the lowest part of the image, so it overflows into page 0. In a dynamic image the page below the stack is not mapped.
- `PROT_WRITE` implies `PROT_READ`, and `PROT_EXEC` implies `PROT_READ`.

| Range | Use |
|---|---|
| `[0, 64 KiB)` | never mapped; loads and stores fault with `SIGSEGV` |
| from 64 KiB | the image: main stack, data, then the `brk` heap growing up |
| from `DYN_BASE` or the end of the image, whichever is higher | mappings placed by the kernel |

- **`PROT_EXEC` is allowed only at or above `DYN_BASE`.** `mmap` or `mprotect` asking for it below `DYN_BASE` fails with `EACCES`. Executable memory holds RV64 code ([section 12](#12-dynamic-code)).
- `brk` grows until it meets the first mapping, then fails with `ENOMEM`.
- The kernel also maps kernel blocks and `fork` frame buffers into the address space. A program must not unmap or change those mappings; one that does may be ended with `SIGSEGV`.

---

## 4. Process start

The kernel instantiates the module, sets `__stack_pointer`, and calls `_start()`. `__stack_pointer` then points at the Linux argument block, 16-byte aligned:

```
sp ->  argc                      8 bytes
       argv[0] ... argv[argc-1]  8 bytes each
       0
       envp[0] ...               8 bytes each
       0
       auxv: (type, value) ...   16 bytes each, ending with (AT_NULL, 0)
```

The auxiliary vector contains at least:

| Entry | Value |
|---|---|
| `AT_PAGESZ` (6) | 65536 |
| `AT_UID` (11), `AT_EUID` (12), `AT_GID` (13), `AT_EGID` (14) | the process credentials |
| `AT_HWCAP` (16) | `0x20112D`, the RV64 extensions IMAFDCV. **v2.** |
| `AT_SECURE` (23) | 0 |
| `AT_RANDOM` (25) | address of 16 random bytes |

- `_start` takes no parameters and reads `__stack_pointer` itself.
- `_start` does not return in normal operation. A return while the kernel block's state is *running* ends the thread as `exit(0)` would. A return while it is *unwinding* is part of `fork` ([section 8](#8-fork)).
- Limits on `execve` arguments are Linux's: 2 MiB in total and 128 KiB for one string. Exceeding them fails with `E2BIG`.

---

## 5. System calls

Each system call is a separate function import in the module `linux`, named `SYS_` followed by the Linux name: `linux.SYS_read`, `linux.SYS_openat`. **v2:** the module name was `wali`. It was renamed because these imports are not compatible with the WALI specification.

### 5.1 Signatures

- The numbers and names are Linux's generic table, the one arm64 and riscv64 use.
- Every import returns `i64`: zero or positive on success, or a negated Linux `errno` from −4095 to −1.
- Each parameter is `i32` where the Linux prototype has a 32-bit integer (`int`, `unsigned`, a descriptor, `pid_t`, `uid_t`, `mode_t`) and `i64` otherwise (a pointer, `long`, `size_t`, `off_t`).
- The syscall table records the parameter list of every syscall that has one. A syscall without an entry takes six `i64`.

```wat
(import "linux" "SYS_read"   (func (param i32 i64 i64) (result i64)))
(import "linux" "SYS_openat" (func (param i32 i64 i32 i32) (result i64)))
(import "linux" "SYS_mmap"   (func (param i64 i64 i32 i32 i32 i64) (result i64)))
(import "linux" "SYS_futex"  (func (param i64 i32 i32 i64 i64 i32) (result i64)))
```

The table itself is not repeated here. It lives in the `abi` crate (`crates/abi/syscalls/syscall.h.in` and `crates/abi/syscalls/generate.py`), which generates both the Rust table (`crates/abi/src/syscalls.rs`) the kernel links against and the C header (`crates/abi/include/bits/linux_syscalls.h`) that libc includes.

### 5.2 How imports resolve

| The import is | Result |
|---|---|
| in the table, with the table's signature, and implemented | it works |
| in the table, with the table's signature, not implemented | it returns `-ENOSYS` when called |
| not in the table, or with a different signature | exec fails with `ENOEXEC` |

### 5.3 Imports that are not Linux syscalls

These have no syscall number and cannot be reached through `syscall(nr, …)` or from RV64 code.

| Import | Parameters | Purpose |
|---|---|---|
| `SYS_fork` | none | create a process by copying this one ([8](#8-fork)) |
| `SYS_spawn` | `i64 i64 i64 i64` | create a process from an executable ([9](#9-spawn)). **v2.** |
| `SYS_thread_clone` | `i64 i64 i64 i64 i64` | create a thread ([7](#7-threads)) |
| `SYS_sigdeliver` | `i64` | take the next pending signal ([10](#10-signals)). **v2.** |
| `SYS_sigfault` | `i32` signal, `i32` `si_code`, `i64` address | raise a fault of the calling thread's own for its handler. Returns 1 if the signal is one a fault raises (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGTRAP`), is caught and is not blocked: it is then pending for the thread, with that `si_code` and `si_addr`, and the caller delivers it. Returns 0 otherwise, and the caller lets the fault happen, which takes the default action. `-EINVAL` for any other signal. Used by translated RISC-V code ([16.6](#166-signals)). |
| `SYS_dlopen`, `SYS_dlsym`, `SYS_dlclose`, `SYS_dladdr` | see [13.4](#134-run-time-loading) | run-time loading |
| `SYS_backtrace`, `SYS_backtrace_symbolize` | see [15](#15-backtraces-and-symbolication) | live stack capture and DWARF symbolication |
| `SYS__syscall` | `i64` number, then six `i64` | a syscall whose number is not a compile-time constant |

**v2:** `SYS_vfork` no longer exists. libc implements `vfork` with `SYS_fork`.

### 5.4 Differences from Linux

| Syscall | Difference |
|---|---|
| `rt_sigreturn` (139) | takes one `i64`, the signal frame ([10.3](#103-delivery)). **v2.** |
| `clone` (220) | without `CLONE_VM`, or with `CLONE_VM \| CLONE_VFORK`, with exit signal `SIGCHLD`, a null stack, and only flags from `CLONE_VM`, `CLONE_VFORK`, `CLONE_PIDFD` and the three tid flags (`CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID`, `CLONE_CHILD_CLEARTID`) it creates a process, as `SYS_fork` does, and honours `CLONE_PIDFD` (storing a close-on-exec pidfd at `ptid_ptr`; `CLONE_PIDFD \| CLONE_PARENT_SETTID` is `EINVAL`) and the tid flags. Any other flag (such as `CLONE_FILES`, `CLONE_FS`, `CLONE_SIGHAND`, `CLONE_THREAD`, `CLONE_SETTLS`, or a namespace), another exit signal, or a non-null stack fails with `ENOSYS`; threads are created with `SYS_thread_clone`. |
| `clone3` (435) | takes Linux's `struct clone_args` (64 to 4096 bytes) and creates a process in the cases `clone` does, with `CLONE_PIDFD` and `CLONE_PARENT_SETTID` allowed together in their separate fields. Arguments Linux rejects fail with its error: `EINVAL`, `E2BIG` for a size above 4096 or a non-zero byte past the 88 the kernel knows, `EFAULT`. A flag other than `CLONE_VM`, `CLONE_VFORK`, `CLONE_PIDFD` and the three tid flags (so a namespace, a cgroup), an exit signal other than `SIGCHLD`, `set_tid`, or a stack fails with `ENOSYS`, on which callers fall back to `clone` or `fork`. |
| `clone` through `SYS__syscall` | behaves as through `SYS_clone`. The number is only known at run time, so every call through this import is treated as one that may create a process ([8.2](#82-what-postlink-instruments)). |
| `openat` (56) of `/dev/tty`, `ioctl` (29) on terminals | `/dev/tty` with no controlling terminal is the console rather than `ENXIO`, and `TIOCNOTTY` by a process that does not lead its session does nothing: the controlling terminal is a session's (`docs/arch.md` §5.5). `/dev/ptmx` and `/dev/pts/<n>` are otherwise Linux's, pairs numbered from 1. |
| `sendfile` (71), `copy_file_range` (285) | copy through a kernel buffer, at most 1 MiB per call (also bounded by free memory budget): a short count is normal and callers loop, as Linux allows (`docs/arch.md` §12.5). `sendfile`'s source must be a file, not a pipe or socket (`EINVAL`); its destination is anything `write` takes, but not a file opened `O_APPEND` (`EINVAL`). `copy_file_range` takes `flags` 0 and two files, and copies across filesystems too (overlay and bind mounts), as Linux 5.3 to 5.18 did rather than the `EXDEV` of later kernels; overlapping ranges are refused (`EINVAL`) when both descriptors name one path. |
| `openat2` (437) | Linux's checks of `struct open_how` (`EINVAL` below 24 bytes, `E2BIG` for nonzero bytes past them or more than 4096 bytes; unknown open or `RESOLVE_*` bits, a mode without `O_CREAT`, `O_CREAT \| O_DIRECTORY` and `RESOLVE_BENEATH \| RESOLVE_IN_ROOT` are `EINVAL`), and `RESOLVE_NO_XDEV`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH` and `RESOLVE_IN_ROOT` as Linux has them (`docs/arch.md` §12.5). `RESOLVE_CACHED` is always `EAGAIN`, which Linux allows when a lookup is not cached; callers retry without it. `O_TMPFILE` is `EOPNOTSUPP`. `O_PATH` opens the file for reading. |
| `fchmod` (52), `fchmodat` (53), `fchmodat2` (452), `mkdirat` (34), `openat` (56) with `O_CREAT`, `newfstatat` (79), `fstat` (80), `statx` (291) on a host bind mount | the host's permission bits pass through both ways, the caller's umask applied on creation whatever the host's (`docs/arch.md` §12.5). `S_ISUID` is never set on the host, nor `S_ISGID` on anything but a directory: they are dropped and the call succeeds, as on a `nosuid` mount. Files read as owned by root (`st_uid` and `st_gid` 0) whoever owns them on the host. `fchmodat2` takes `AT_SYMLINK_NOFOLLOW` (`EOPNOTSUPP` on a symlink, as on Linux) but not `AT_EMPTY_PATH` (`EINVAL`). |
| `mmap` (222) with `MAP_SHARED` of a file on a host bind mount; `ftruncate` (46), `truncate` (45), `openat` (56) with `O_TRUNC` on such a file | the mapping is the host file itself (`docs/arch.md` §11.5). While any process maps it, making the file shorter fails with `ETXTBSY`, where Linux truncates and lets the mappers take `SIGBUS`; growing it is allowed. A touch of a page past the end of the file raises `SIGSEGV`, where Linux raises `SIGBUS`. On a host that cannot map the file (neither Linux nor macOS), the mapping is a copy that `msync` and `munmap` write back, and the file can be truncated. |
| `renameat2` (276) | `RENAME_NOREPLACE` and `RENAME_EXCHANGE` are Linux's (`docs/arch.md` §12.5). `RENAME_WHITEOUT` is `EINVAL`, as on a Linux filesystem without whiteouts, rather than the `EPERM` an unprivileged caller gets. On a host bind mount whose host cannot do the flag in one operation (anything but Linux `renameat2` or Apple `renameatx_np`) both flags are `EINVAL`, as on a Linux filesystem without them. |
| `read` (63) of `/proc/<pid>/fdinfo/<fd>`, `/proc/<pid>/mountinfo` | Linux's format (`docs/arch.md` §12.5): `pos`, `flags` in octal with a leading 0, `mnt_id`, `ino`, `eventfd-count` for an eventfd, `Pid` / `NSpid` (`Pid: -1` once reaped) for a pidfd, and an `inotify wd:… ino:… sdev:… mask:… ignored_mask:0` line per watch for an inotify instance (`sdev` is the mount ID; no file handle); no other type-specific lines. `flags` are the description's status flags plus `O_CLOEXEC`, without the `O_LARGEFILE` a 64-bit Linux adds. `mnt_id` is the mount's ID in `mountinfo`, which lists `/`, `/proc`, `/dev`, `/sys`, `/sys/fs/cgroup`, `/dev/pts` and each host bind mount (type `hostfs`). |
| `inotify_init1` (26), `inotify_add_watch` (27), `inotify_rm_watch` (28) | Linux's (`docs/arch.md` §12.5), with events from what guests do through the kernel only: changes host processes make behind a bind mount produce none. Limits count the whole OS. |
| `unshare` (97) | `0` and `CLONE_FILES` are Linux's; any other flag is `EINVAL`. |
| `prctl` (167) | `PR_SET_CHILD_SUBREAPER` and `PR_GET_CHILD_SUBREAPER` are Linux's (`docs/arch.md` §12.4). `PR_SET_DYNCODE_ARCH` and `PR_GET_DYNCODE_ARCH` are wasmos options ([12.9](#129-aarch64-code)). Every other option returns 0 and does nothing. |
| `riscv_hwprobe` (258), `riscv_flush_icache` (259) | present, with riscv64's numbers ([12.5](#125-what-rv64-code-sees)). **v2.** |

### 5.5 The restart code

A blocking syscall that a signal interrupts returns one of two values:

- `-EINTR`, or
- **−512**, the restart code, when the syscall is restartable and the handler that will run has `SA_RESTART`. The kernel decides which at the moment of interruption.

libc wraps every syscall import, `SYS__syscall` included, like this. The restart code never reaches the application.

```c
again:
    r = SYS_x(args);
    if (kernel_block->signal_pending) __submilli_signal_poll();
    if (r == -512) goto again;
    return r;
```

`SYS_exit`, `SYS_exit_group`, `SYS_sigdeliver` and `SYS_rt_sigreturn` are not wrapped.

---

## 6. The kernel block

Each thread has a kernel block: 128 bytes of linear memory, 16-byte aligned, through which the kernel and the thread's code exchange a few words without a call.

- **v2: the kernel allocates it**, before the thread runs its first instruction, and frees it when the thread exits. In version 1 it was a thread-local array in libc.
- **Its address is the value of the imported global `submilli.__kernel_block`.** Reading that global always yields the block of the thread that is running. In every link mode the global has a value for each thread, which the engine keeps ([7.2](#72-per-thread-state)).
- `postlink` adds the import to a module that needs it and does not have it.

| Offset | Size | Field | Written by |
|---:|---:|---|---|
| 0 | 4 | `state`: 0 running, 1 unwinding, 2 rewinding | the kernel sets 1 and 2; instrumented code sets 0 |
| 4 | 4 | `signal_pending`: non-zero when a signal is waiting for a handler | the kernel |
| 8 | 8 | `frame_buf_start` | the kernel |
| 16 | 8 | `frame_buf_end` | the kernel |
| 24 | 8 | `frame_buf_top` | instrumented code; the kernel resets it |
| 32 | 8 | `fork_result` | the kernel |
| 40 | 4 | `sig_depth`: number of signal handlers running on this thread. **v2.** | libc |
| 44 | 20 | reserved, zero | |
| 64 | 64 | scratch | the thread's own code. The kernel reads or writes it only when a syscall argument points there. A translated RISC-V executable builds `rt_sigaction`'s structures in it ([16.6](#166-signals)); libc does not use it. |

- The block is ordinary writable memory. The kernel keeps its own copy of everything it relies on and treats what it reads from the block as a hint. A program that corrupts its block can only break itself.
- The three `frame_buf` fields are zero until the thread's first `fork`.

---

## 7. Threads

Threads of one process never run in parallel. They are preempted against each other at arbitrary points, so every data race a Linux program can have exists here too.

### 7.1 Creating a thread

```
SYS_thread_clone(flags, sp, ptid, boot, ctid) -> tid, or a negative errno
```

| Parameter | Meaning |
|---|---|
| `flags` | Linux `clone` flags. `CLONE_VM`, `CLONE_FS`, `CLONE_SIGHAND` and `CLONE_THREAD` must be set. With `CLONE_FILES` the new thread shares its creator's descriptor table; without it the thread gets a copy of its own. The kernel honours `CLONE_PARENT_SETTID`, `CLONE_CHILD_SETTID` and `CLONE_CHILD_CLEARTID`. |
| `sp` | the new thread's initial `__stack_pointer`, 16-byte aligned, non-zero |
| `ptid`, `ctid` | as in Linux `clone` |
| `boot` | a non-zero value passed unchanged to the new thread |

The new thread starts in `__submilli_thread_start(boot)` with `__stack_pointer` equal to `sp`, its own kernel block, and an empty signal-handler depth. The thread's signal mask is inherited.

- `boot` belongs to libc, except for one word. Today libc places a small structure there holding the start function, its argument, and the thread's TLS block and thread descriptor.
- **The kernel reads the 8-byte word at `boot + 16`.** A non-zero value is the address of the thread's TLS block: the kernel stores zero in the word and calls `__wasm_init_tls` with the address before the thread starts. If the word is zero or cannot be read, the thread starts with `__tls_base` zero.
- `__submilli_thread_start` sets up thread-local storage by calling `__wasm_init_tls` with the block libc allocated, runs the start function, and calls `SYS_exit`. A return from it is treated as `exit(0)`.
- The thread's C stack is memory that libc obtained with `mmap`, with a guard page below it.

### 7.2 Per-thread state

| State | Static linking | Dynamic linking |
|---|---|---|
| `__stack_pointer` | a global of the module | the global `env.__stack_pointer` every module imports |
| `__tls_base` | a global of the module | a global of each library |
| kernel block | the imported global `submilli.__kernel_block` | the same import, in every module |

Each of these globals has a value for each thread. All threads of a process run in the same instances of its modules, and the engine gives a thread its own values of the mutable globals a module defines and of these imports ([`arch.md` 9.2](arch.md#92-thread-context)); nothing is saved or restored when another thread runs. Before the kernel ran on its own engine a statically linked program had a copy of the module for each thread, and a dynamically linked one had its globals rewritten at every switch. What a program can see is the same in both modes now: a mutable global a module defines is a thread's own, so a module must not use one to pass a value from one thread to another (the toolchain's output has no such global but the stack pointer and the TLS base), and a function reached through the table runs on the values of the thread that calls it.

In a dynamically linked process the kernel also allocates and initialises a TLS block for every thread in every loaded library that has thread-local data, including libraries loaded after the thread was created.

### 7.3 Atomics and blocking

- **v2: atomic operations compile to Wasm atomic instructions** on the unshared memory. libc's compare-and-swap primitives use them. They are required as soon as two processes share memory.
- An atomic access to a misaligned address ends the process with `SIGBUS`.
- A thread waits and wakes others with `futex`. `memory.atomic.wait` and `notify` are not part of the ABI ([2.1](#21-webassembly-features)).

---

## 8. Fork

A Wasm stack cannot be copied, so `fork` works by making the stack reconstructible. `postlink` instruments every function on a call path that can reach `fork`: the function can save its live values and return (unwind), and can later be re-entered and jump back to where it was (rewind).

### 8.1 The sequence

1. Code calls `SYS_fork`. The kernel allocates the thread's frame buffer if it has none, sets `frame_buf_start`, `frame_buf_end` and `frame_buf_top`, sets `state` to *unwinding*, and returns. The return value is ignored.
2. Each instrumented function sees *unwinding* after a call returns, pushes a frame holding its locals and its call-site number onto the frame buffer at `frame_buf_top`, and returns to its caller. This continues until the thread's entry function (`_start` or `__submilli_thread_start`) returns to the kernel.
3. The kernel creates the child: it copies the address space, the function table and the exported mutable globals. Only the calling thread exists in the child.
4. In both processes the kernel writes `fork_result` (the child's pid in the parent, 0 in the child), sets `state` to *rewinding*, and calls the entry function again with the same arguments.
5. Each instrumented function sees *rewinding* on entry, pops its frame, restores its locals, and repeats the call it was in. At the call to `SYS_fork` the instrumented code sets `state` to *running* and uses `fork_result` in place of calling the import.

Rules:

- **The frame format is private to `postlink`.** The kernel never reads frames.
- **The frame buffer is a stack.** A function pushes its frame at `frame_buf_top` on the way out and pops it on the way in, so the frames come back in the reverse of the order they were written. The kernel pushes and pops there too, one record for each RV64 frame the thread unwinds through ([12.6](#126-fork-and-dynamic-code)).
- **`__stack_pointer` is not touched between the call of `SYS_fork` and its return.** An unwinding function returns without its epilogue and a rewinding one enters without its prologue, so in both processes the global holds, when `fork` returns, what it held when `fork` was called.
- **If a frame does not fit** between `frame_buf_top` and `frame_buf_end`, the instrumented code executes `unreachable` and the process ends with `SIGILL`. The buffer is at least 512 KiB.
- **If the child cannot be created**, the parent is rewound with a negative `fork_result`, and `fork` returns that errno.
- **No signal handler runs during unwind or rewind.** The kernel sets `signal_pending` only while `state` is *running*.
- **Arguments are not preserved across a fork.** When a call is repeated during rewind, its arguments are unspecified. Only the target of an indirect call is the original one. An instrumented callee restores its parameters from its own frame; anything else that can be entered during rewind, such as a gate or the RV64 bridge, must not read them. A frame holds numbers and vectors only, so a call that can reach `fork` must not take a reference-typed argument; `postlink` rejects a module that has one.

### 8.2 What `postlink` instruments

A function is instrumented when it can reach one of these, directly or through other functions:

- the imports `linux.SYS_fork`, `SYS_clone` and `SYS_clone3`;
- the import `linux.SYS__syscall`, because the number it is given at run time can be `clone`'s. This makes libc's `syscall()` and everything that can call it instrumented.
- an imported function that a library exports and that can itself reach `fork`. `postlink` reads the libraries named at link time to find these.
- an imported function with one of these names: `fork`, `_Fork`, `vfork`, `syscall`, `wordexp`, and the start-up chain `__libc_start_main`, `__main_argc_argv`, `__main_void` and `main`. **v2:** `system` and `popen` are no longer on the list, because they use `SYS_spawn`.
- an indirect call whose signature matches a function that reaches `fork` and whose address is taken;
- with `--dyncall-may-fork`, every gate ([12.1](#121-the-gate)).

**`__submilli_signal_poll` is never treated as reaching `fork`**, whatever it calls. It calls handlers through function pointers, and libc calls it at the end of every syscall wrapper, so by signature alone one handler-shaped function that forks would make the poll, every syscall wrapper and all their callers instrumented. The kernel refuses `fork` while a handler is running ([8.3](#83-when-fork-is-refused)), so no unwind ever passes through the poll.

`postlink` sets `FORK_INSTRUMENTED` when it instrumented anything.

### 8.3 When fork is refused

`SYS_fork` returns `-ENOSYS`, with `state` left *running*, when the stack cannot be unwound:

| Situation | How the kernel knows |
|---|---|
| no loaded module has `FORK_INSTRUMENTED` | the target headers |
| a signal handler is running | `sig_depth` is not zero. The frames below a handler were interrupted at a poll, which is not a `fork` call site. **v2.** |
| frames of generated code are on the stack that a module without `DYNCALL_MAY_FORK` called into | the kernel counts, per thread, the calls into generated code and whose module made them. **v2.** SUB-2622: before, the kernel refused when any loaded module lacked the flag. |

With `DYNCALL_MAY_FORK` on every module that called into the code on the stack, `fork` works under it ([12.6](#126-fork-and-dynamic-code)), whatever the other loaded modules have: a program and its libraries linked with the flag can fork under their generated code though `libc.so` is linked without it.

**The kernel sees the module that made the call, not the frames below it.** A frame of another module below is instrumented as for any `fork` from a callback ([8.2](#82-what-postlink-instruments)): if that module calls through a gate itself, the kernel counts that call too, but if it calls the module with the flag through a plain function pointer, its frame unwinds only if `postlink` found that its call can reach `fork`. A library that calls back into a program's generated code, such as `qsort` with a comparator that is generated code, is a module that calls through a gate, and needs the flag.

`vfork` is `fork`. A program that only needs to start another program should use `posix_spawn`, which has none of these limits.

---

## 9. Spawn

**v2.** `SYS_spawn` creates a process directly from an executable, with no unwind and no copy of the parent. `posix_spawn`, `posix_spawnp`, `system` and `popen` use it.

```
SYS_spawn(path, argv, envp, args) -> pid of the child, or a negative errno
```

`path`, `argv` and `envp` are as for `execve`. `args` points to:

```c
struct submilli_spawn_args {        /* 56 bytes */
    uint64_t size;         /*  0: bytes of this structure the caller filled in */
    uint64_t flags;        /*  8: POSIX_SPAWN_* bits, with musl's values */
    uint64_t actions;      /* 16: address of an array of submilli_spawn_action */
    uint64_t actions_len;  /* 24: number of entries in that array */
    uint64_t sigmask;      /* 32: used with POSIX_SPAWN_SETSIGMASK */
    uint64_t sigdefault;   /* 40: used with POSIX_SPAWN_SETSIGDEF */
    int32_t  pgroup;       /* 48: used with POSIX_SPAWN_SETPGROUP */
    uint32_t reserved;     /* 52: zero */
};

struct submilli_spawn_action {      /* 32 bytes */
    uint32_t op;           /*  0: see below */
    int32_t  fd;           /*  4 */
    int32_t  newfd;        /*  8 */
    int32_t  oflag;        /* 12 */
    uint32_t mode;         /* 16 */
    uint32_t reserved;     /* 20: zero */
    uint64_t path;         /* 24: address of a string, or 0 */
};
```

| `op` | Action | Fields used |
|---:|---|---|
| 1 | `close(fd)` | `fd` |
| 2 | `dup2(fd, newfd)` | `fd`, `newfd` |
| 3 | `open(path, oflag, mode)`, with the result moved to `fd` | `fd`, `path`, `oflag`, `mode` |
| 4 | `chdir(path)` | `path` |
| 5 | `fchdir(fd)` | `fd` |

| Flag | Value | Effect |
|---|---:|---|
| `POSIX_SPAWN_RESETIDS` | 1 | effective ids are reset to the real ids |
| `POSIX_SPAWN_SETPGROUP` | 2 | the child joins process group `pgroup`, or its own when 0 |
| `POSIX_SPAWN_SETSIGDEF` | 4 | the signals in `sigdefault` get their default action |
| `POSIX_SPAWN_SETSIGMASK` | 8 | the child's signal mask is `sigmask` |
| `POSIX_SPAWN_USEVFORK` | 64 | accepted and ignored |
| `POSIX_SPAWN_SETSID` | 128 | the child starts a new session |

Any other flag fails with `EINVAL`. Signal sets are 64 bits, one bit per signal, bit *n* − 1 for signal *n*.

Behaviour:

- **The child inherits** what `fork` followed by `execve` would give it: the descriptor table, the working directory, umask, credentials, session and process group, the signal mask, and ignored signals. Handled signals return to their default action.
- **Actions run in order**, in the child's context, before the image is loaded. Close-on-exec descriptors are closed after the actions have run. The executable is looked up after the actions, so a relative `path` is relative to a directory that an action set.
- **Actions behave as in musl's child.** `close` of a descriptor that is not open succeeds. `dup2` with `fd` equal to `newfd` clears close-on-exec on it. `open` opens the file and, if the result is not `fd`, moves it there with `dup2`. An action whose `op` is not in the table, or whose `reserved` is not zero, fails with `EINVAL` before any action runs.
- **Process group and session.** `POSIX_SPAWN_SETPGROUP` with a non-zero `pgroup` fails with `EPERM` unless that group exists in the caller's session, and with `EPERM` when combined with `POSIX_SPAWN_SETSID`, because a session leader cannot change its group. A negative `pgroup` fails with `EINVAL`. `POSIX_SPAWN_SETSID` alone makes the child the leader of a new session and of a new group.
- **Limits.** A `size` larger than 4096 bytes fails with `E2BIG`, as in `clone3`, and so does an `actions_len` larger than 4096.
- **Errors are synchronous.** If the executable cannot be loaded or an action fails, no process is created and `SYS_spawn` returns the errno.
- **The parent is not suspended.**
- **`size` makes the structure extensible**, as in `clone3`. A kernel that knows a larger structure treats the missing fields as zero. A kernel that knows a smaller one fails with `E2BIG` unless the extra bytes are zero.
- **The `PATH` search is libc's.** `posix_spawnp` calls `SYS_spawn` once per candidate and continues on `ENOENT`, `ENOTDIR` and `EACCES`, as `execvp` does.
- **A null `args`** means no actions and no flags. A null `argv` or `envp` is an empty list.
- **A dynamic executable is still fork-instrumented** along its start-up path, because it imports `__libc_start_main`, which `postlink` assumes can reach `fork` ([8.2](#82-what-postlink-instruments)). A static program that only spawns has no instrumentation at all.

---

## 10. Signals

**v2.** The kernel never calls a signal handler. It tells the thread that a signal is waiting, and libc runs the handler as ordinary code.

### 10.1 What the kernel does itself

- **Default actions**: terminate, stop, continue and ignore are carried out by the kernel, at any syscall and at any preemption. `SIGKILL`, `SIGSTOP` and an unhandled `SIGINT` therefore take effect inside any loop.
- **Faults**: a signal caused by a trap ([`arch.md` §3.5](arch.md#35-the-fault-boundary)) always takes its default action. The Wasm stack is gone after a trap, so a handler for it cannot run. A fault of RV64 code is the exception: it goes to a handler, which sees and may change the code's registers ([12.8](#128-faults-in-rv64-code)).

### 10.2 Polling and engine safepoints

`signal_pending` in the kernel block is non-zero when the thread has an unblocked signal whose action is a handler.

- Only the kernel writes it. It does so when a syscall returns and when a preempted thread is resumed.
- It is set, and engine polls are requested, only while `state` is *running* ([8.1](#81-the-sequence)). No poll runs during a `fork` unwind or rewind.

`__submilli_signal_poll()` is reached in two ways:

| Place | Mechanism | Purpose |
|---|---|---|
| after every syscall import returns ([5.5](#55-the-restart-code)) | libc checks `kernel_block->signal_pending` | a signal raised by the syscall itself, or one that interrupted it, is handled before the wrapper returns |
| at loop headers and function entries | the engine's epoch preemption check | a handler can interrupt a compute loop that makes no syscalls, with zero instructions added to guest binaries |

When the kernel resumes a thread whose `state` is *running* and that has an unblocked handled signal pending, it asks a poll of the thread. Compiled code already compares a counter of the engine with a word of its thread at every function entry and loop header, which is the engine's safepoint ([`wasm-engine.md` §3.7](wasm-engine.md)); that fast path is the same with and without a poll. On the cold slow path, after the engine's runtime has answered that a poll was asked for, compiled code calls the module's `__submilli_signal_poll` as an ordinary Wasm call, with the handlers of the `try_table` it is in. The kernel tells the engine which function that is by its name, for every module it compiles (`validate::module_options` in `crates/vm/src/validate.rs`). A poll that is asked for where nothing can run it stays asked until a safepoint can.

- Binaries carry no compiled-in loop-poll instructions.
- The entry checks of `__submilli_thread_start` and `__wasm_init_tls` do not call `__submilli_signal_poll`, so a newly created thread can finish storing its thread pointer in TLS before any handler runs; loop headers inside `__submilli_thread_start` still poll normally.
- In a position-independent module other than libc, `__submilli_signal_poll` is the import `env.__submilli_signal_poll` (`() -> ()`). `postlink` appends that import when the module lacks it, and the kernel's dynamic linker binds it directly to libc's exported Wasm function so no host frame sits under a handler.
- On an arm64 host the code of a translated AArch64 executable that runs as the processor's own instructions ([18.13](#1813-native-code-on-an-arm64-host)) compares nothing: its safepoint is a read of a page that the kernel takes away when a poll is wanted or the time slice is over. The poll it then takes is the same one, at the same kinds of place.
- RV64 code has no Wasm safepoints. The kernel calls `__submilli_signal_poll` on its behalf when an `ecall` returns and when a time slice ends, if `signal_pending` is set ([12.4](#124-system-calls-from-rv64-code)). The poll is the one the module that called the code exports, or libc's in a dynamically linked process; a program without one runs no handler inside RV64 code.
- A translated RISC-V or AArch64 executable ([section 16](#16-risc-v-executables), [section 18](#18-aarch64-executables)) has no `__submilli_signal_poll`. Its generated code is polled at the same two kinds of place and delivers the signal itself ([16.6](#166-signals)).
- **Known limit:** a handler that jumps back into the very function it interrupted is caught only where the compiler already expected a jump, because a loop with no calls is not inside any `try_table`.

Both tables below were measured on Wasmtime, which WasmOS ran on until SUB-2938. The engine's safepoint has the same fast path, a comparison, but the poll is no longer a block of the function that a register allocation has to go around: the call is made out of line by a piece of code of the engine's that saves every register, which is passed the poll function where the module has one ([`wasm-engine.md`](wasm-engine.md) §3.7). Measured again on the engine on 2027-01-01 with the same script and the same packages on macOS arm64 (Apple M4 Pro, three runs of each workload, the overhead of the packages as built over the same with the poll renamed away):

| Counted | busybox | Python |
|---|---|---|
| instructions | −0.2% (+0.2%) | +0.2% (+0.5%) |
| cycles | −2.1% (−0.3%) | −1.9% (+1.5%) |
| CPU time | −1.7% (+0.8%) | −2.4% (−0.2%) |

The instructions say that nothing is left of the 1.7%; the cycles and the time are within what other work on the host moved them that day. Linux and x86-64, where the blocks cost most, have not been measured on the engine: `bench-signal-poll.yml` does that.

Measured on 2026-11-28 (`spikes/poll-gate-cost`, macOS arm64, extra retired instructions relative to an unpolled binary across nine busybox and six Python workloads):

| Form of the poll | busybox, average | busybox, worst | Python, average |
|---|---|---|---|
| compiled-in: flag in the kernel block, reached through `submilli.__kernel_block` | +15.1% | +24.7% | +1.5% |
| compiled-in: flag at a fixed memory address | +6.6% | +12.2% | not run |
| compiled-in: flag in an imported Wasm global | +6.0% | +11.7% | +0.6% |
| compiled-in: flag in a global the module defines | +3.8% | +8.0% | +0.7% |
| **engine safepoint (chosen)** | **−4.5%** | **+0.4%** | **+0.6%** |

Re-measured on 2026-12-09 (M5-09; `tests/bench/signal_poll.py`, and the workflow `bench-signal-poll.yml` for Linux) on the released v2 packages. The same nine busybox and six Python workloads run with the packages as built, and again with `__submilli_signal_poll` renamed in every module so that the engine emits no poll blocks. Each figure is what the poll blocks cost: the mean over the workloads, with the worst single workload in brackets, start-up subtracted, best of 3 runs (2 on macOS).

| Host | Counted | busybox | Python |
|---|---|---|---|
| macOS arm64 (Apple M4 Pro) | instructions | +1.7% (+3.0%, `awk`) | +0.6% (+1.1%) |
| | CPU time | −0.1% (+2.7%) | −0.7% (+1.9%) |
| Linux arm64 (GitHub `ubuntu-24.04-arm`, Neoverse N2) | instructions | +1.8% (+3.1%, `awk`) | +0.7% (+1.0%) |
| | cycles | +1.9% (+4.2%) | +0.8% (+1.5%) |
| | CPU time | +1.9% (+4.3%) | +0.9% (+1.5%) |
| **Linux x86-64** (GitHub `ubuntu-latest`, AMD EPYC 9V74) | CPU time | **+3.5% (+18.4%, `wc`)** | **+7.9% (+12.2%)** |

- The poll blocks are never entered in these runs. Their cost is in the code around them: a function with a block that calls out gets a different register allocation on its hot paths.
- On arm64 that costs under 2% on average on both hosts. On x86-64 it costs more: Python's `loops`, `objects` and `containers` workloads run 11–12% slower, and busybox `wc` 18% slower. Run-to-run variation was under 1%, so this is not noise. The GitHub x86-64 runner has no hardware counters, so there are no instruction counts for it. Plan issue M5-10 follows this up.
- The first measurement's −4.5% compared rewritten v1 binaries with and without an exported poll, which changed more than the poll blocks. These figures replace it.

### 10.3 Delivery

`__submilli_signal_poll` takes no parameters and returns nothing. It may run handlers, and it may not return at all if a handler leaves through `siglongjmp`. It does this:

```c
for (;;) {
    frame = SYS_sigdeliver(current __stack_pointer);
    if (frame == 0) return;
    saved = __stack_pointer;
    __stack_pointer = frame;
    kernel_block->sig_depth++;
    if (frame->flags & SA_SIGINFO)
        ((void (*)(int, siginfo_t *, void *))frame->handler)(frame->signo, &frame->info, &frame->uc);
    else
        ((void (*)(int))frame->handler)(frame->signo);
    kernel_block->sig_depth--;
    __stack_pointer = saved;
    SYS_rt_sigreturn(frame);
}
```

**`SYS_sigdeliver(sp)`** takes the stack pointer of its caller.

- It returns 0 when no handled signal is deliverable, and clears `signal_pending`.
- Otherwise the kernel removes one signal from the pending set and builds a **signal frame**, as Linux does:
  1. It chooses the stack. If the handler has `SA_ONSTACK`, the thread has an alternate stack, and `sp` is not already inside it, the frame goes at the top of the alternate stack. Otherwise it goes directly below `sp`.
  2. It writes the frame at a 16-byte aligned address and returns that address.
  3. It adds the handler's `sa_mask` to the thread's signal mask, and the signal itself unless `SA_NODEFER` is set. The mask saved in the frame is the one from before this step.
  4. It applies `SA_RESETHAND`.
- If the frame cannot be written because the stack is not mapped or not writable, the process ends with `SIGSEGV`.

**`SYS_rt_sigreturn(frame)`** sets the thread's signal mask from `frame->uc.uc_sigmask`, sets its alternate stack from `frame->uc.uc_stack` as `sigaltstack` would for a thread whose stack pointer is `frame->uc.uc_mcontext.sp` ([10.4](#104-the-alternate-stack)), and returns 0. A handler may edit either field to change what it returns to. A `uc_stack` that `sigaltstack` would refuse is ignored, as Linux ignores it: so a handler on the alternate stack can change it for code it returns to that is not on it, and one that returns to code on it cannot. An unreadable frame ends the process with `SIGSEGV`.

Rules:

- **Handlers nest.** A handler's own loops and syscalls poll too.
- **A handler that leaves through `siglongjmp` or `longjmp`** never reaches `rt_sigreturn`. The jump restores `sig_depth` ([section 11](#11-non-local-jumps-and-exceptions)), and `siglongjmp` restores the signal mask with `rt_sigprocmask`, as on Linux.
- **The handler type must match `SA_SIGINFO`.** Calling a one-argument function with three arguments is a mistyped indirect call and ends the process with `SIGSEGV`.
- **A handler may be RV64 code.** The call goes through the gate like any other.
- **`sigsuspend`, `rt_sigtimedwait`, `ppoll`, `pselect6` and `epoll_pwait`** swap the mask inside the kernel. The mask saved in the frame is the caller's original mask.
- **`fork` inside a handler** is refused ([8.3](#83-when-fork-is-refused)).

### 10.4 The alternate stack

`sigaltstack` works as on Linux. The kernel decides whether the thread is on its alternate stack by comparing a stack pointer with the registered range: the `sp` passed to `SYS_sigdeliver` during delivery, and the thread's `__stack_pointer` global inside `sigaltstack` itself (for an `ecall` of RV64 code, the code's `sp`: [12.4](#124-system-calls-from-rv64-code)). No counter is involved, so a `siglongjmp` off the alternate stack leaves nothing stale.

The kernel keeps each thread's alternate stack as `sigaltstack` set it, flags included, and that is what a signal frame's `uc_stack` holds, as on Linux: `ss_flags` is the flags the program passed (0, or `SS_AUTODISARM`), never `SS_ONSTACK`, and `SS_DISABLE` with a null stack only once the stack was disabled. `sigaltstack` reports the old stack as Linux does instead: `SS_DISABLE` when there is none and `SS_ONSTACK` on it. A program starts with zeros, a new thread with `SS_DISABLE`, and a forked child with its parent's. `execve` and `SYS_spawn` keep the flags and drop the stack, which was memory of the program before. A stack set with `SS_AUTODISARM` is disabled by the delivery of any signal, and the return from the handler sets it again from the frame.

### 10.5 Structures and constants

```c
struct __submilli_sigframe {        /* 400 bytes, 16-byte aligned */
    uint64_t   handler;    /*   0: a function pointer */
    uint32_t   flags;      /*   8: the handler's sa_flags, SA_SIGINFO by its type */
    int32_t    signo;      /*  12 */
    uint64_t   reserved[2];/*  16: zero */
    siginfo_t  info;       /*  32: 128 bytes, Linux layout */
    ucontext_t uc;         /* 160: 232 bytes */
};                         /* 392, padded to 400 */

typedef struct {                    /* 64 bytes */
    unsigned long sp;              /*  0: the sp passed to SYS_sigdeliver */
    unsigned long pc;              /*  8: a fault of RV64 code: its pc; otherwise 0 */
    unsigned long fault_address;   /* 16: si_addr of a fault; otherwise 0 */
    unsigned long __reserved[5];   /* 24: [0] is rv64_regs, [1] is a64_regs, the rest 0 */
} mcontext_t;

typedef struct __ucontext {         /* 232 bytes */
    unsigned long      uc_flags;    /*   0: 0 */
    struct __ucontext *uc_link;     /*   8: null */
    stack_t            uc_stack;    /*  16: the alternate stack, 24 bytes */
    sigset_t           uc_sigmask;  /*  40: 128 bytes; the kernel uses the first 8 */
    mcontext_t         uc_mcontext; /* 168 */
} ucontext_t;
```

| Constant | Value |
|---|---:|
| `MINSIGSTKSZ` | 2048 |
| `SIGSTKSZ` | 8192 |
| `SIG_DFL`, `SIG_IGN`, `SIG_ERR` | 0, 1, −1 |
| restart code | −512 |

- **`pc`, `fault_address` and `__reserved[0]`** have a meaning only in the frame of a fault of RV64 code ([12.8](#128-faults-in-rv64-code)): the address of the faulting instruction, the address the fault is for (as `si_addr`), and `rv64_regs`, the address of a 256-byte block `uint64_t gregs[32]` in riscv64 Linux's `__gregs` order: `gregs[0]` is `pc`, `gregs[i]` is `x<i>` for `i` from 1 to 31. In every other frame they are 0, except that `fault_address` is the `si_addr` of a fault `SYS_sigfault` raised ([5.3](#53-imports-that-are-not-linux-syscalls)).
- **`__reserved[1]`** (`a64_regs`) is the same for a fault of AArch64 code ([12.9](#129-aarch64-code)): the address of a 272-byte block, arm64 Linux's `struct user_pt_regs`. `rv64_regs` is 0 in that frame, and `a64_regs` is 0 in every other.

`struct sigaction` as passed to `rt_sigaction` is Linux's generic one: handler, flags, restorer, 8-byte mask. The restorer is ignored.

- **`flags`** is the handler's `sa_flags`, except `SA_SIGINFO`, which says how libc calls the handler: with the signal number only, or with `&info` and `&uc` after it. A native ABI does not care which, and programs rely on it: Node.js installs its SIGINT and SIGTERM handler, which takes three arguments, as `sa_sigaction` without `SA_SIGINFO`. A WebAssembly indirect call of the wrong type traps. So the host looks the handler up in the function table and sets `SA_SIGINFO` if it is `(i32, i64, i64) -> ()`, clears it if it is `(i32) -> ()`, and leaves it as `sigaction` gave it for any other value. A handler of three arguments installed without `SA_SIGINFO` therefore gets a real `info` and `uc`, as it would from Linux on x86-64.

---

## 11. Non-local jumps and exceptions

- `setjmp`, `longjmp` and C++ exceptions compile to Wasm exception handling. Code is built with `-fwasm-exceptions`, `-mllvm -wasm-enable-sjlj` and the `exnref` instruction form.
- Two exception tags exist, each with one `i64` parameter: `__c_longjmp` and `__cpp_exception`. In a dynamically linked process every module imports them from `env`, and the kernel provides one tag per name per process.
- An exception that nothing catches ends the process with `SIGABRT`.
- A `longjmp` across RV64 frames works: the interpreter's frames are discarded as the exception passes ([12.3](#123-jumps-below-dyn_base)).

`jmp_buf` is four 8-byte words:

| Word | Content |
|---:|---|
| 0 | identity of the function invocation that called `setjmp` |
| 1 | the label to resume at |
| 2 | `sig_depth` at the time of `setjmp`. **v2.** |
| 3 | reserved |

- `setjmp` stores the current `sig_depth`; `longjmp` writes it back to the kernel block before it throws. This is what keeps `sig_depth` right when a handler is left by a jump.
- `sigjmp_buf` is musl's: a `jmp_buf`, a flag word, and a 128-byte signal mask.

---

## 12. Dynamic code

**v2.** Memory mapped with `PROT_EXEC` holds **AArch64 (A64)** machine code, little-endian, using the AAPCS64 calling convention ([12.9](#129-aarch64-code)). The kernel executes it with a memory-safe interpreter and hot-region tier against the process's linear memory.

*(Historical note: WasmOS originally supported RV64GC dynamic code as well; RV64 support was removed in SUB-2718. Sections 12.1–12.8 retain the general gate/fork/counts specification; section 12.9 specifies the AArch64 contract.)*

### 12.1 The gate

`postlink` replaces every `call_indirect` and `return_call_indirect` on the function table with a call to a **gate**, one gate per distinct signature. The gate has the signature's parameters followed by the `i64` target:

```wat
(func $gate_i_jji (param i64 i64 i32) (param $target i64) (result i32)
  local.get $target
  i64.const 0x1000000            ;; DYN_BASE
  i64.ge_u
  if                             ;; RV64 code
    local.get 0  local.get 1  local.get 2
    local.get $target
    return_call $dyncall_i_jji   ;; the import submilli.dyncall_i_jji
  end
  local.get 0  local.get 1  local.get 2
  local.get $target
  return_call_indirect (type $i_jji))
```

- **Both branches are tail calls**, so a gate leaves no frame. A site that was `return_call_indirect` becomes `return_call $gate` and still runs in constant stack.
- **A gate reads only its target.** That is the one argument a caller passes again unchanged when it repeats a call during rewind ([8.1](#81-the-sequence)), so a gate needs no fork instrumentation of its own.
- The import has the gate's own type: the parameters, then the target, then the result.
- **Import names.** `dyncall_`, the result letter, `_`, then one letter per parameter. The letters are `i` (`i32`), `j` (`i64`), `f` (`f32`), `d` (`f64`), and `v` for no result or no parameters. `void f(void)` is `dyncall_v_v`; `int f(long, long, int)` is `dyncall_i_jji`.
- **A signature with any other type, or more than one result**, has no bridge. Its gate executes `unreachable` for a target at or above `DYN_BASE`, and the process ends with `SIGILL`.
- libc and every library are gated like everything else, so a callback passed to `qsort`, `pthread_create` or `sigaction` may be RV64 code.
- `postlink` recognises the gates it wrote, so running it on its own output changes nothing.
- **The kernel binds an import by its type**, not by its name: the last parameter is the target, the ones before it and the result are bridged as [12.2](#122-the-bridge-convention) says. An import whose type has no bridge ends the process with `SIGILL` when it is called; `postlink` writes none.
- **A call through the import** runs the code at the target until it returns to the sentinel. The low bit of the target is dropped, as `jalr` does. A target below `DYN_BASE` is `SIGSEGV`: a gate never passes one, and nothing there is executable.
- **Calls into RV64 code nest**, because the code can call back out ([12.3](#123-jumps-below-dyn_base)). A thread may have 128 of them at a time; one more is `SIGSEGV`.

### 12.2 The bridge convention

The bridge is defined on Wasm signatures, in both directions: a call from WebAssembly into RV64 code ([12.1](#121-the-gate)), and a call from RV64 code to a WebAssembly function ([12.3](#123-jumps-below-dyn_base)). The table is written for a call into RV64 code; a call out has the same places, and the notes below it say what the kernel reads and writes there.

| Item | Rule |
|---|---|
| integer and pointer parameters | `a0` to `a7`, in order. A 32-bit value is sign-extended. |
| floating-point parameters | `fa0` to `fa7`, in order. An `f32` is NaN-boxed. Once those eight are used, a floating-point parameter is passed as an integer would be: its bits in the next of `a0` to `a7`. |
| parameters that find no register | on the stack, in 8-byte slots, in order, the first at `sp`. A slot holds what a register would: a 32-bit integer sign-extended, an `f32` NaN-boxed. |
| result | `a0` for an integer, `fa0` for a floating-point value. A 32-bit integer is the low half of `a0`. An `f32` that is not NaN-boxed in `fa0` is the canonical NaN, as it is to any instruction that reads it. |
| `sp` | the thread's `__stack_pointer`, less the stack parameters, rounded down to a multiple of 16. RV64 code and Wasm code share one C stack, 16-byte aligned at every crossing. |
| `ra` on entry | 1, the **return sentinel** |
| other registers on entry | zero. The floating-point control register is zero: round to nearest, no flags. |

On a call out:

- **A 32-bit argument is the low half** of its integer register or stack slot. What is above it is not looked at: the caller need not have sign-extended an integer, and LP64D leaves the upper half of a single passed there undefined.
- **A single in a float register** that is not NaN-boxed is the canonical NaN, as for a result.
- **The result** is written as an argument is on the way in: a 32-bit integer sign-extended in `a0`, a single NaN-boxed in `fa0`. A function without a result leaves both registers as they were.
- **The callee's `__stack_pointer`** is the code's `sp`, rounded down to a multiple of 16, so its frames are below everything the code has on the stack. When the callee has returned, `__stack_pointer` is again what the WebAssembly caller of the code left in it.

For scalar prototypes this is the RISC-V LP64D convention, so an unmodified riscv64 code generator works. That is why a ninth floating-point parameter goes to an integer register before it goes to the stack: LP64D does so. Aggregates passed by value and variadic arguments follow the Wasm C ABI instead: by pointer, and through an argument buffer. A code generator ported to this target has to produce that.

What that means for a C prototype, as the compiler lowers it (libffi's port is the first to implement all of it):

| In the C prototype | In the Wasm signature, and so in the registers |
|---|---|
| a struct, union or `_Complex` value as a parameter | one pointer. The caller makes a copy and passes its address; the callee may change it. |
| a struct or union whose only member is one scalar, at any depth of nesting | that scalar |
| a struct with no members | nothing |
| `long double` as a parameter | two `i64`: the low half, then the high half |
| a struct, union, `_Complex` or `long double` result | no result. The caller passes the address for it as an extra first parameter. A struct with one scalar member is returned as that scalar. |
| the arguments after the last named parameter of a variadic function | one pointer, after the named parameters, to a buffer that holds them in order |

- **In the argument buffer** each argument takes an 8-byte slot aligned to 8, in order. A `long double` takes 16 bytes aligned to 16. An integer narrower than 64 bits is sign-extended to 64 bits, whatever its type, as a register holds it under LP64D, so a callee may read an `int` argument as a `long`, as C code written for 64-bit Linux does (`syscall`, `fcntl`, `ioctl`, `prctl`). A `float` is passed as a `double`, as C promotes it, and an aggregate as a pointer to a copy. A struct with one scalar member lies there as that scalar would; a `float` member fills the low 4 bytes of its slot, and the rest is undefined.
- **Before ABI 2.2** each argument took only its own size, aligned to it and to at least 4, so an `int` took 4 bytes, and `syscall(SYS_tgkill, pid, tid, sig)` handed the kernel `pid` and `tid` as one argument. A binary built for 2.1 runs on a 2.2 kernel; code built for 2.1 and code built for 2.2 must not call each other's variadic functions.
- **A call with no variadic arguments** still passes the pointer, to 16 zero bytes, never null ([section 3](#3-address-space)).
- **Narrow integers** are extended to 32 bits by whoever produces them: the caller for a parameter, the callee for a result.

### 12.3 Jumps below `DYN_BASE`

RV64 code leaves the interpreter by jumping to a value below `DYN_BASE` with `jalr`, `c.jr` or `c.jalr`. A `jal` or a branch whose target is below `DYN_BASE` has the same effect.

- **The low bit of such a target is kept.** RISC-V clears the low bit of every `jalr` target. Here that happens only when the target is at or above `DYN_BASE`. Below it, the value is a function-table index or the sentinel and is used as computed, so odd indices are callable.

| Target | Effect |
|---|---|
| 1 | return to the Wasm caller, with the result in `a0` or `fa0` |
| a table index holding a function | call that function, with arguments taken from the registers and the stack according to its signature ([12.2](#122-the-bridge-convention)). Execution then continues at the address in `ra`, with the result in `a0` or `fa0`, exactly as if the callee had executed `ret`. |
| 0, an empty slot, or beyond the table | `SIGSEGV` |
| a function whose signature has no bridge | `SIGILL` |

- **The table** is the function table of the process: the one a statically linked module exports, or the one a position-independent module imports. In a module with neither, every index is beyond the table.
- **A jump that leaves `ra` alone is a tail call.** With the sentinel still in `ra`, the function's result is returned to the WebAssembly caller of the code.
- Across a call out, the callee-saved registers and `sp` are preserved. The other registers are undefined afterwards.
- **A call out is a nested entry into WebAssembly.** It counts against the same bound as calls into RV64 code ([12.1](#121-the-gate)): code and functions that call each other without end reach it, and the process ends with `SIGSEGV`. A trap in the callee ends the process as it would without RV64 code in between.
- **An exception passes through RV64 code.** When a function the code called throws and does not catch, as `longjmp` and a C++ `throw` do ([section 11](#11-non-local-jumps-and-exceptions)), the exception goes on to the WebAssembly functions above the code, as if those had called the function themselves.
  - The RV64 frames in between are discarded. Their code does not go on and nothing of it runs for the exception: RV64 code has no landing pads, as native code that a `longjmp` crosses on Linux has none that run. The frames no longer count against the bound of [12.1](#121-the-gate).
  - The function that catches finds `__stack_pointer` as it was when it called the code, not where the code or the thrower had it. Compiled code sets the global from its own frame when it catches, so it does not depend on this.
  - With the function between them catching, the code above it is not affected: it gets the function's result and goes on with its registers and its stack.
  - An exception that nothing above the code catches ends the process with `SIGABRT`.
  - RV64 code neither throws nor catches. It can call a function that throws, and it cannot be the target of a `longjmp`: `setjmp` exists only in compiled WebAssembly code.
- Stack parameters that are not in readable memory are `SIGSEGV`.
- Fetching an instruction from memory that is not executable is `SIGSEGV`. So is a load from memory that is not readable and a store to memory that is not writable; the code's own pages are writable only if it mapped them so.
- An instruction outside the supported set is `SIGILL`, `ebreak` is `SIGTRAP`, and an `lr`, `sc` or `amo*` at an address that is not a multiple of its size is `SIGBUS`.
- A fault of a load, a store, a fetch, an atomic or an illegal instruction goes to the process's handler if it has one that can run ([12.8](#128-faults-in-rv64-code)). Otherwise, and for every other of these signals, the default action applies ([10.1](#101-what-the-kernel-does-itself)): the process ends, and no handler runs.
- RV64 code does not keep the CPU. A loop that never returns is preempted like any other code, and `SIGKILL` ends it. That holds for a loop that only calls out or only makes system calls too.

### 12.4 System calls from RV64 code

`ecall` takes the syscall number from `a7` and arguments from `a0` to `a5`, and returns in `a0`. No other register changes. The numbers are the same table as [section 5](#5-system-calls), and the call is the one `linux.SYS__syscall` makes with that number: it blocks, ends the thread or the process, and fails as that one does.

- The imports of [5.3](#53-imports-that-are-not-linux-syscalls) have no number and cannot be called.
- The number is all 64 bits of `a7`. One the table does not have returns `-ENOSYS`.
- **After the call, the kernel does what libc's wrapper does** ([5.5](#55-the-restart-code)): if `signal_pending` is set it runs the handlers, and if the call returned the restart code it makes it again, with the same number and arguments. RV64 code never sees the restart code. A call that a handler without `SA_RESTART` interrupted returns `-EINTR` after the handler has run.
- **Handlers run on the code's stack.** The kernel calls `__submilli_signal_poll` ([10.2](#102-polling-and-engine-safepoints)) as it calls a table entry ([12.3](#123-jumps-below-dyn_base)): with `__stack_pointer` at the code's `sp` rounded down to a multiple of 16, which is the `sp` the signal frame records, and put back afterwards. The same happens when a time slice of RV64 code ends with a handled signal waiting, so a loop that never makes a call is interrupted too. The hart is not in the frame and no handler can change it: the code goes on where it stopped.
- **A handler may leave through `siglongjmp` or `longjmp`** ([10.3](#103-delivery)). The exception passes the poll and then the code, by the rule of [12.3](#123-jumps-below-dyn_base): the code does not go on, and a call the handler interrupted is not made again. What the jump leaves behind is what it leaves anywhere: `longjmp` restores `sig_depth`, and the signal stays blocked unless `siglongjmp` restores the mask.
- **Without a poll**, in a program that neither exports `__submilli_signal_poll` nor loads a libc that does, no handler runs inside RV64 code. A call a signal interrupts then returns `-EINTR`, also where the handler has `SA_RESTART`.
- `sigaltstack` compares the code's `sp` with the alternate stack, not the `__stack_pointer` of the WebAssembly code that called it ([10.4](#104-the-alternate-stack)).
- `clone` without `CLONE_VM` forks, subject to [8.3](#83-when-fork-is-refused). The `ecall` returns the child's pid in the parent and 0 in the child, and like any other it changes no register but `a0` ([12.6](#126-fork-and-dynamic-code)).
- **Open flags are riscv64's.** riscv64 takes its open flags from `asm-generic/fcntl.h`; this ABI takes aarch64's, which numbers four of them differently. An `ecall` of `openat`, `openat2` (the `flags` of `struct open_how`) or `fcntl` with `F_SETFL` passes riscv64's, and `fcntl` with `F_GETFL` returns riscv64's. The kernel translates them (`wasmos_abi::riscv64`):

  | Flag | riscv64 | This ABI |
  |---|---|---|
  | `O_DIRECT` | `040000` | `0200000` |
  | `O_LARGEFILE` | `0100000` | `0400000` |
  | `O_DIRECTORY` | `0200000` | `040000` |
  | `O_NOFOLLOW` | `0400000` | `0100000` |

  Every other open flag has the same bit on both, `__O_TMPFILE` included, so `O_TMPFILE` (`__O_TMPFILE | O_DIRECTORY`) translates with `O_DIRECTORY`. Without the translation, the `O_LARGEFILE` musl adds to every open would be `O_NOFOLLOW`, and no path through a symlink would open. The `flags:` line of `/proc/<pid>/fdinfo/<fd>` is text and stays in this ABI's numbers.
- **Everything else is the same.** Both architectures take the syscall table, the structures (`struct stat`, `statfs`, `flock`, `epoll_event`, `termios`, `stack_t`), the `fcntl` commands, the `mmap` and `PROT_*` flags, the signal numbers, `SA_*` flags, ioctl numbers and socket constants from `asm-generic`; aarch64's additions (`SA_RESTORER`, `PROT_BTI`, `PROT_MTE`) are bits riscv64 code does not pass. The exception is `struct sigaction`: riscv64's has no `sa_restorer`, but `rt_sigaction` from an `ecall` takes this ABI's ([10.5](#105-structures-and-constants)), as `linux.SYS__syscall` does. A translated executable converts it ([16.3](#163-system-calls)).
- **A call out takes this ABI's numbers.** A WebAssembly function the code calls ([12.3](#123-jumps-below-dyn_base)), libc's `open` or `fcntl` among them, was compiled against this ABI's headers, and the bridge passes its arguments without knowing what they mean. Code that calls libc passes libc's constants.

### 12.5 What RV64 code sees

| Interface | Value |
|---|---|
| `riscv_flush_icache` (259) | must be called after writing code, as on Linux, with the range that was written; `end <= start` is every address. Flags other than 0 and `SYS_RISCV_FLUSH_ICACHE_LOCAL` fail with `EINVAL`. Code that has run for long is translated to native code, and a store over it is seen at the next call of this for its range, the next `fence.i`, or the next change of its mapping or protection. Until then the old code may run. Code that is still interpreted runs as memory holds it without any of them ([`arch.md` 8.8](arch.md#88-code-changes), [8.13](arch.md#813-generated-code-translated-when-hot)). |
| `riscv_hwprobe` (258) | reports IMA, F, D, C, V, Zba, Zbb and Zbs, with fast misaligned scalar accesses; see below |
| `AT_HWCAP` | `0x20112D` |
| `/proc/cpuinfo` | `isa : rv64imafdcv_zicsr_zifencei_zba_zbb_zbs` for every CPU |
| `uname -m` | `wasm64` |
| `cycle`, `time`, `instret` (CSRs `0xc00`..`0xc02`) | each reads `CLOCK_MONOTONIC` in nanoseconds: there is no count of cycles or instructions. A write to one is an illegal instruction, as on hardware. The same holds in a RISC-V executable ([16](#16-risc-v-executables)), where the Go runtime's `cputicks` is `rdtime`. |

**`riscv_hwprobe`.** Every CPU gives the same answers, so any CPU set that names an online CPU gets them, and the null set of size 0 means all CPUs; a set that names none fails with `EINVAL`. `flags` must be 0: `RISCV_HWPROBE_WHICH_CPUS` fails with `EINVAL`, as on Linux before 6.9.

| Key | Value |
|---|---|
| `MVENDORID`, `MARCHID`, `MIMPID` (0–2) | 0 |
| `BASE_BEHAVIOR` (3) | `IMA` |
| `IMA_EXT_0` (4) | `FD` \| `C` \| `V` \| `ZBA` \| `ZBB` \| `ZBS` |
| `CPUPERF_0` (5), `MISALIGNED_SCALAR_PERF` (9) | `MISALIGNED_FAST` |
| `ZICBOZ_BLOCK_SIZE` (6) | 0 |
| `HIGHEST_VIRT_ADDRESS` (7) | `TASK_SIZE` − 1 |
| `TIME_CSR_FREQ` (8) | 1,000,000,000: `time` counts nanoseconds |
| any other | the key becomes −1 and the value 0 |

**Floating point.** F and D behave as RISC-V specifies, with two exceptions. They are the ones WebAssembly makes, so RV64 code computes as the WebAssembly code around it does:

| | RISC-V | Here |
|---|---|---|
| Rounding | the mode in the instruction, or in `frm` | to nearest, ties to even, for every arithmetic instruction. Only a conversion from floating point to an integer obeys the mode in the instruction (`rtz`, `rdn`, `rup`, `rmm`); its dynamic mode is to nearest too. |
| Exception flags | accrued in `fflags` | never set by an instruction |

`fflags`, `frm` and `fcsr` can be read and written, and hold what was last written. So `fesetround` succeeds and `fegetround` returns the mode that was set, but results stay rounded to nearest, and `fetestexcept` reports nothing.

**Vectors.** V is the vector extension 1.0 with `VLEN` = 128 (`vlenb` 16) and `ELEN` = 64: every instruction of it, the loads and stores of every kind (fault-only-first included), and the CSRs `vstart`, `vxsat`, `vxrm`, `vcsr`, `vl`, `vtype` and `vlenb`. The specification leaves some choices to an implementation; these are made:

| | Here |
|---|---|
| tail- and mask-agnostic elements | left undisturbed |
| `vl` for an AVL between VLMAX and 2·VLMAX | VLMAX |
| floating point | single and double only (no Zvfh): an instruction at SEW 8 or 16 is illegal. Rounded to nearest, ties to even, except the `rtz` conversions and `vfncvt.rod`; no flags in `fflags`; the canonical NaN for every NaN produced, as for F and D |
| `vfrec7.v`, `vfrsqrt7.v` | the specification's tables |
| a fault in a load | the destination is unchanged and the instruction is not complete. A fault-only-first load faults only at element 0 and otherwise sets `vl` to the element that faulted |
| a fault in a store | the elements before the faulting one are written and `vstart` names it. A whole-register store (`vs<n>r.v`) and a mask store (`vsm.v`) are written whole or not at all |

A thread starts with `vtype.vill` set and the registers zero, and a vector instruction other than `vset*`, a whole-register move (`vmv<n>r.v`), load (`vl<n>r.v`) or store (`vs<n>r.v`) faults with `SIGILL` until a `vset*` has made a valid `vtype`. The interpreter and the translator ([16.9](#169-vectors)) execute vectors with the same code.

Everything else is exact: singles are NaN-boxed, `fmin` and `fmax` treat a NaN as RISC-V does, conversions to integers saturate, and **the NaN an arithmetic instruction produces is the canonical one** (`0x7fc00000`, `0x7ff8000000000000`). A result therefore does not depend on the host the kernel runs on. The same holds for a RISC-V executable ([16](#16-risc-v-executables)): interpreted and translated code give every floating-point instruction the same result, bit for bit.

### 12.6 Fork and dynamic code

A module linked with `--dyncall-may-fork` has every gate treated as a `fork` call site, and the `DYNCALL_MAY_FORK` flag. The option belongs to the linker: `wasm-ld --dyncall-may-fork`, or `-Wl,--dyncall-may-fork` through the compiler driver. The linker sets the flag in the header it writes, and `postlink` instruments any module that arrives with it. `postlink` takes the same option directly, for a module linked without it.

`postlink` sets `FORK_FROM_TABLE` on any module in which a function that can reach `fork` is in the function table, which is the condition under which RV64 code could reach `fork` at all. The kernel's rule is in [8.3](#83-when-fork-is-refused).

**What RV64 code sees of a `fork`** is what C code sees: the function it called, or its own `ecall`, returns once in each process. Every integer, floating-point and vector register, `fcsr`, the vector CSRs and the memory are in the child what they were in the parent, except the result of the `fork`.

**How.** RV64 code cannot be instrumented, so the kernel saves and restores it. The sequence of [8.1](#81-the-sequence) passes through an RV64 frame like this:

1. **Unwind.** A function the code called returns with `state` *unwinding*, or an `ecall` of the code forked. The kernel pushes one **record** on the frame buffer, at `frame_buf_top`, and returns from the gate import. The result of the import is unspecified; the instrumented caller of the gate does not use it.
2. **Rewind.** The instrumented caller calls the gate again with the original target. The import finds `state` *rewinding*, ignores its arguments, and pops the record. If the code was waiting for a function, the kernel calls that table entry again, and the code goes on when it returns. If the code had made the `ecall`, the kernel sets `state` to *running* and the `ecall` returns `fork_result`, as the code around `linux.SYS_fork` does.

- **The record** holds the program counter, the integer, floating-point and vector registers, `fcsr`, the vector CSRs, and what the code was waiting for. It is 1104 bytes, and its format is private to the kernel. A thread can have 128 RV64 frames ([12.1](#121-the-gate)), so their records take at most 138 KiB of the frame buffer.
- **`__stack_pointer`** follows the rule of [8.1](#81-the-sequence) here too. When a function the code called comes back unwinding, the kernel does not put the global back, and when it calls the function again it does not set it. The value for the caller of the code is in the record, and the global gets it when the function finally returns.
- **A function can fork more than once** before it returns to the code. Each time the code's frame is saved again and the call is made again.
- **If the record does not fit** in the frame buffer, the process ends with `SIGILL`, as for a frame ([8.1](#81-the-sequence)). So does a gate import that is entered while `state` is *rewinding* and finds no record on top of the frame buffer: the frames are out of step, which a correctly instrumented program cannot cause.
- **An RV64 frame that unwinds is no longer counted** against the 128, and is counted again when the thread comes back into it.

### 12.7 Counts

**v2.** `/proc/<pid>/dyncall` says what a process has done in RV64 code since it started. It is a wasmos file; Linux has none like it. One line per count, a name, a space and a decimal number:

```text
entries 4
instructions 54
callouts 1
ecalls 1
translated 0
regions 0
region_calls 0
translate_us 0
```

| Name | Counts |
|---|---|
| `entries` | calls into RV64 code through a gate ([12.1](#121-the-gate)). A call that a `fork` takes out of the code and back in ([12.6](#126-fork-and-dynamic-code)) is one. |
| `instructions` | instructions the interpreter completed. A jump below `DYN_BASE` and an `ecall` are among them; an instruction that ended the process is not. |
| `callouts` | jumps below `DYN_BASE` that called a function-table entry ([12.3](#123-jumps-below-dyn_base)). A call made again when a `fork` rewinds is not counted again. |
| `ecalls` | `ecall`s ([12.4](#124-system-calls-from-rv64-code)) |
| `translated` | the part of `instructions` that ran as translated code ([`arch.md` 8.13](arch.md#813-generated-code-translated-when-hot)) |
| `regions` | pieces of the code that were translated for this process. One that was dropped because its code changed stays counted. |
| `region_calls` | times the kernel started translated code. Translated code that goes on in other translated code is not one, so this is far below the calls the code makes. |
| `translate_us` | microseconds spent translating, in the process's own time |

- **`instructions` is the same number with the translating tier and without it:** an instruction counts once, however it ran. The one exception is translated code that a fault leaves in the middle of a block: the block counts whole. A reader that knows four names must skip the others; more may follow.

- **A call is counted when it returns** to the WebAssembly code that made it, or leaves through a `fork`, an exception or the end of the process. A call that is still running, such as the one a program reads the file from, is not in the counts yet.
- All threads of the process count together. A new process starts at zero, a forked child included; `execve` does not reset them.
- The numbers only grow. A count that reaches 2⁶⁴ − 1 stays there.
- A program reads them before and after the work it measures; the cost of reading is that of any small file in `/proc`. It is how a benchmark finds the instructions it ran (arch-plan M4-15).

### 12.8 Faults in RV64 code

**v2.** A fault of RV64 code is delivered to a handler as a page fault is on Linux: the handler sees the code's registers, may change them, and the code goes on from what it leaves. A WebAssembly engine's trap handler relies on it to send generated code from a faulting access to its landing pad.

| Fault | Signal | `si_code` | `si_addr` |
|---|---|---|---|
| a load or store of memory the code may not use that way, a fetch from memory that is not executable | `SIGSEGV` | `SEGV_MAPERR` (1) if no mapping covers the address, `SEGV_ACCERR` (2) if one does | the address the instruction was refused at |
| an `lr`, `sc` or `amo*` at a misaligned address | `SIGBUS` | `BUS_ADRALN` (1) | that address |
| an instruction outside the supported set | `SIGILL` | `ILL_ILLOPC` (1) | the instruction's address |

- **A handler takes the fault** if the process has one for the signal, not `SIG_DFL` or `SIG_IGN`, the thread does not block the signal, and a poll exists ([12.4](#124-system-calls-from-rv64-code)). Otherwise the process ends exactly as without one ([12.3](#123-jumps-below-dyn_base)), as Linux does when it forces a fault signal that is blocked or ignored.
- **The register block.** The kernel writes the code's registers in a 256-byte block below the code's `sp`, aligned to 16: `uint64_t gregs[32]`, riscv64 Linux's `__gregs`, `pc` first and then `x1` to `x31`. If the block cannot be written there, the process ends as without a handler. The floating-point and vector registers are not in it and are not changed.
- **Delivery.** The signal is pending for the faulting thread, and the kernel calls the poll with `__stack_pointer` at the block, so the signal frame goes below it, or on the alternate stack. `SYS_sigdeliver` delivers the fault before any other pending signal, as Linux delivers a synchronous signal first. In its frame `uc_mcontext.pc` is the address of the faulting instruction, `fault_address` is `si_addr`, and `__reserved[0]` (`rv64_regs`) is the address of the block ([10.5](#105-structures-and-constants)).
- **Return.** When the poll returns, `pc` and `x1` to `x31` are loaded from the block, and the code goes on there. A handler that changed nothing makes the instruction fault again, as on Linux. One that set `gregs[0]` elsewhere continues the code at that address; a value below `DYN_BASE` is a jump there ([12.3](#123-jumps-below-dyn_base)).
- **A handler may leave through `siglongjmp`** ([12.4](#124-system-calls-from-rv64-code)): the code does not go on.
- A fault the poll did not deliver ends the process as without a handler.
- `ebreak`, a jump to address 0, a call of an empty table slot and a call below `DYN_BASE` through a gate take their default action, as before.
- `/proc/<pid>/dyncall` does not count the faulting instruction ([12.7](#127-counts)).

### 12.9 AArch64 code

**v2.** AArch64 (`EM_AARCH64`, 183) is the sole dynamic-code instruction set:

| Call | Does |
|---|---|
| `prctl(PR_SET_DYNCODE_ARCH, machine)` | `PR_SET_DYNCODE_ARCH` is `0x534d4c01`. Accepts `EM_AARCH64` (183) and returns 0; anything else returns `EINVAL`. |
| `prctl(PR_GET_DYNCODE_ARCH)` | `0x534d4c02`. Always returns `EM_AARCH64` (183). |

- Linux has no such option: there the machine is the machine. The numbers are outside the range Linux assigns.

With `EM_AARCH64`, memory mapped with `PROT_EXEC` holds **A64** code, little-endian: the base instructions, floating point and Advanced SIMD, the LSE atomics and CRC32, as [18.1](#181-what-is-accepted) lists for an executable. Sections 12.1 to 12.8 apply with these differences.

**The gate** ([12.1](#121-the-gate)) is the same gate: the instruction set is not in the function pointer or the module. A target that is not a multiple of four is `SIGBUS` at the first instruction.

**The bridge convention** ([12.2](#122-the-bridge-convention)) for scalars is the procedure call standard of the architecture (AAPCS64) as Linux uses it:

| | Register or place |
|---|---|
| Integer parameters, in order | `x0` to `x7` |
| Floating-point parameters, in order | `v0` to `v7`, the value in the low bits and zero above |
| A parameter that finds no register of its kind | an 8-byte slot on the stack, in parameter order, the first at `sp` |
| Result | `x0`, or the low bits of `v0` |
| Return address | `x30`, which holds 1 (`DYN_RETURN_SENTINEL`) on entry from a gate |
| `sp` on entry | a multiple of 16, at the first stack parameter if there is one |

- A float does not travel in a general register when the eight of its kind are used, as it does on RV64: it goes on the stack.
- A 32-bit value is passed with zero above it, and only its low 32 bits are read where the kernel reads one (a result, an argument of a call out). Code that needs it sign-extended extends it.
- Every register the convention does not name is zero on entry from a gate. `x19` to `x28` and the low halves of `v8` to `v15` are not saved for the code: the WebAssembly caller keeps nothing in them.
- The kernel pushes no frame of its own. The code returns with `ret` to the address in `x30`, or by a `br` to it.

**Branches below `DYN_BASE`** ([12.3](#123-jumps-below-dyn_base)) are `b`, `bl`, `br`, `blr` and `ret` to such an address. The function-table entry with that index is called with the arguments its own type says, taken from the places above, its result goes to `x0` or `v0`, and the code goes on at the address in `x30`. So `blr` is a call, and `br` with the caller's `x30` still in place is a tail call. Address 1 returns to the gate. Address 0 and an empty entry end the process with `SIGSEGV`; `brk` ends it with `SIGTRAP`.

**System calls** ([12.4](#124-system-calls-from-rv64-code)) are `svc #0`: the number in `x8`, the arguments in `x0` to `x5`, the result in `x0`. The numbers are those of this ABI, which are arm64 Linux's, and so are the structures: nothing is converted, which the flags of `open` and `struct sigaction` are for RV64 code. Signal handlers run at the same points as for RV64 code.

**What the code sees** ([12.5](#125-what-rv64-code-sees)): `CTR_EL0` says a cache line is 64 bytes for instructions and for data. `ic ivau` has to be executed for every line of code that was written since the code in it last ran, as the architecture requires; `mprotect` of the range has the same effect. Code that is changed without either may run as it was before. `dc zva` zeroes 64 bytes. `cntvct_el0` and `cntfrq_el0` are a monotonic counter and its frequency. `tpidr_el0` is a register of the code's own and zero on entry from a gate. The feature registers that can be read are those of [18.11](#1811-what-a-program-is-told-about-the-machine).

**Fork** ([12.6](#126-fork-and-dynamic-code)) works under AArch64 frames as under RV64 ones, with the same `--dyncall-may-fork` and the same limits. A frame of the interpreter takes more of the frame buffer than an RV64 one, 832 bytes for its registers: the thirty-two SIMD registers are 128 bits each.

**Counts** ([12.7](#127-counts)) are the same file and names; `ecalls` counts `svc`s.

**Faults** ([12.8](#128-faults-in-rv64-code)):

| Fault | Signal | `si_code` | `si_addr` |
|---|---|---|---|
| a load or store of memory the code may not use that way, a fetch from memory that is not executable | `SIGSEGV` | `SEGV_MAPERR` (1) or `SEGV_ACCERR` (2) | the address the instruction was refused at |
| an acquire/release, exclusive or atomic access at a misaligned address, a branch to an address that is not a multiple of four | `SIGBUS` | `BUS_ADRALN` (1) | that address |
| an instruction outside the supported set | `SIGILL` | `ILL_ILLOPC` (1) | the instruction's address |

- **The register block** is 272 bytes below the code's `sp`, aligned to 16: arm64 Linux's `struct user_pt_regs`, `uint64_t regs[31]` for `x0` to `x30`, then `sp`, `pc` and `pstate`. `pstate` has the condition flags in bits 31 to 28 and zero elsewhere. The SIMD registers are not in it and are not changed.
- In the signal frame `uc_mcontext.pc` is the address of the faulting instruction, `fault_address` is `si_addr`, and `__reserved[1]` (`a64_regs`) is the address of the block ([10.5](#105-structures-and-constants)).
- When the handler returns, `x0` to `x30`, `sp`, `pc` and the flags are loaded from the block and the code goes on there. A handler that changed nothing makes the instruction fault again. One that set `pc` elsewhere continues there; a value below `DYN_BASE` is a branch there.
- Everything else is as in 12.8: which handler takes a fault, what ends the process, `siglongjmp` out of the handler.

A translated `linux/aarch64` executable generates code under other rules, those of its own machine ([18.12](#1812-code-generated-at-run-time)).

---

## 13. Dynamic linking

A dynamically linked process is a position-independent main program plus shared libraries, each a separate module. All of them share one memory, one function table, one `__stack_pointer`, one kernel-block global and one set of exception tags. **The kernel is the dynamic linker.**

### 13.1 Module requirements

A position-independent module carries the standard `dylink.0` custom section: the size and alignment of its data and of its table segment, the libraries it needs, its run paths, and flags for weak imports and TLS exports. It imports:

| Import | Meaning |
|---|---|
| `submilli.memory`, `env.__indirect_function_table` | the shared memory and table |
| `env.__memory_base`, `env.__table_base` | immutable `i64` globals: where the kernel placed this module's data and its table segment |
| `env.__stack_pointer`, `submilli.__kernel_block` | the shared mutable globals |
| `env.<function>` | a function another module defines |
| `GOT.mem.<symbol>` | a mutable `i64` global holding the address of a data symbol |
| `GOT.func.<symbol>` | a mutable `i64` global holding the table index of a function |
| `env.__c_longjmp`, `env.__cpp_exception` | the shared tags |

It may export the linker-generated functions `__wasm_apply_data_relocs`, `__wasm_call_ctors`, `__wasm_init_tls` and `__wasm_apply_global_tls_relocs`, and the globals `__tls_base`, `__tls_size` and `__tls_align`.

### 13.2 Loading

At `execve` the kernel loads the main program and, breadth first, every library it needs.

- **Search order** for a name without a slash: the run paths of the module that needs it (with `$ORIGIN` expanded), then `LD_LIBRARY_PATH`, then `/lib`, `/usr/lib`, `/usr/local/lib`.
- **Placement.** Each module gets a data range in the address space and a range of table slots. The table never grows to `DYN_BASE` entries; a load that would need more fails.
- **Symbol resolution.** A symbol resolves to the first definition in this order: the main program, then the libraries in load order. A weak import that nothing defines resolves to 0.
- **Relocation.** The kernel fills the `GOT` globals and calls each module's `__wasm_apply_data_relocs`.
- **Thread-local storage.** The kernel allocates a TLS block per thread for each library that has thread-local data and calls that library's `__wasm_init_tls` ([7.2](#72-per-thread-state)).
- **Constructors are run by libc, not by the kernel.** During start-up libc calls `SYS_dlopen` with a null path. The kernel returns the constructors of every loaded module that have not run yet, dependencies first, and libc calls them.

### 13.3 What version 2 changes for libraries

- Libraries are gated ([12.1](#121-the-gate)) like any module, and polled at engine safepoints ([10.2](#102-polling-and-engine-safepoints)). Every position-independent module other than libc imports `env.__submilli_signal_poll` (`postlink` appends the import when absent), which the kernel binds directly to libc's definition.
- Libraries reach the kernel block through `submilli.__kernel_block`, as before; statically linked programs now do the same.
- `fork` across libraries follows [8.2](#82-what-postlink-instruments) and [8.3](#83-when-fork-is-refused).

### 13.4 Run-time loading

| Import | Parameters | Result |
|---|---|---|
| `SYS_dlopen` | `i64` path, `i32` flags, `i64` constructor buffer, `i64` its capacity in entries, `i64` error buffer, `i64` its size | a handle greater than 0; otherwise 0 or a negative value |
| `SYS_dlsym` | `i64` handle, `i64` name, `i64` address of the result, `i64` error buffer, `i64` its size | 0, or a negative value |
| `SYS_dlclose` | `i64` handle | 0, or a negative value for an invalid handle |
| `SYS_dladdr` | `i64` address, `i64` address of a `Dl_info` | greater than 0 when the address belongs to a loaded module |

- **Flags** are musl's: `RTLD_LAZY` 1, `RTLD_NOW` 2, `RTLD_NOLOAD` 4, `RTLD_GLOBAL` 256, `RTLD_NODELETE` 4096.
- **Handles.** 1 is the main program. `SYS_dlsym` also accepts `RTLD_DEFAULT` (0) and `RTLD_NEXT` (−1).
- **`SYS_dlclose` never unloads.** It checks the handle and returns. Constructors run once and destructors run at exit.
- **The constructor buffer** is an array of 8-byte words. The kernel writes the number of constructors to word 0 and their function pointers to the following words, in the order libc must call them.
- **The error buffer** receives a NUL-terminated message when the call fails. That includes a path the kernel cannot use as a name: file names are UTF-8, so a path that is not names no file, and the message reports it as missing with its bytes as given.
- **`SYS_dlsym`** writes the symbol's value to the result address: a data address, or a function pointer.

---

## 14. Versioning

| Change | What is raised |
|---|---|
| a built binary would misbehave on a new kernel, or the reverse | the major version. The kernel supports one major version at a time. |
| something is added that an older kernel cannot run | the minor version. A kernel rejects a minor version higher than its own. |
| a new syscall | nothing. Imports resolve by name ([5.2](#52-how-imports-resolve)). |
| a new field at the end of `submilli_spawn_args` | nothing. The structure carries its size. |

- Packages, the package index and images carry the ABI major version, and a package of one major version cannot be installed into an image of another.
- Toolchain and packages are consumed by digest.

---

## 15. Backtraces and symbolication

WebAssembly call frames live outside guest linear memory, so libc (`backtrace` / `backtrace_symbols` / `libunwind`), Rust (`RUST_BACKTRACE=1`), and Python (`faulthandler`) capture and symbolize live call stacks through two synthetic imports:

```wat
(import "linux" "SYS_backtrace"           (func (param i64 i32 i32) (result i64)))
(import "linux" "SYS_backtrace_symbolize" (func (param i64 i64 i64) (result i64)))
```

- **`SYS_backtrace(out_pcs, max_frames, skip_frames)`** captures up to `max_frames` (capped at `256`) call-stack frame PC tokens for the calling thread, skipping the innermost `skip_frames` frames, and writes them as little-endian `u64` values to `out_pcs`. Returns the number of frames written, or the total available frame depth when `max_frames == 0`. Negative `max_frames` or `skip_frames` returns `-EINVAL`; an invalid `out_pcs` returns `-EFAULT`.
- **Wasm frame PC tokens** have bit 63 set (`0x8000_0000_0000_0000`), distinguishing them from linear-memory RV64 PCs (`< TASK_SIZE`, bit 63 clear). Bit 62 indicates a `func_index` fallback when no address map is present; bits `55..48` hold the DWARF inline frame index (`0` = innermost); bits `47..32` hold the per-process module ID (`0` = main executable, `1..` = loaded DSO); bits `31..0` hold the byte offset in the `.wasm` module (or `func_index`).
- **`SYS_backtrace_symbolize(pc, out_buf, out_cap)`** resolves `pc` into a 48-byte `struct submilli_backtrace_sym` header followed by NUL-terminated UTF-8 strings (`module`, demangled `symbol`, source `file`) inside caller-provided `out_buf[..out_cap]` with zero guest allocations (async-signal-safe). Passing `out_cap == 0` returns the total required byte count; `0 < out_cap < 48` returns `-EINVAL`; unknown `pc` returns `-ENOENT`.

```c
struct submilli_backtrace_sym {
    uint32_t size;           /*  0: 48 */
    uint32_t flags;          /*  4: bit 0 = HAS_DWARF, bit 1 = INLINED, bit 2 = TRUNCATED */
    uint64_t module_offset;  /*  8: byte offset in .wasm module (0 if unavailable) */
    uint64_t func_offset;    /* 16: byte offset from function start (0 if unavailable) */
    uint32_t func_index;     /* 24: Wasm function index */
    uint32_t line;           /* 28: 1-based DWARF line (0 if unknown) */
    uint32_t column;         /* 32: 1-based DWARF column (0 if unknown) */
    uint32_t module_off;     /* 36: byte offset in out_buf to NUL-terminated module path (0 if absent) */
    uint32_t symbol_off;     /* 40: byte offset in out_buf to NUL-terminated demangled symbol (0 if absent) */
    uint32_t file_off;       /* 44: byte offset in out_buf to NUL-terminated source file (0 if absent) */
};
```

---

## 16. RISC-V executables (removed)

*(Removed in SUB-2718: `linux/riscv64` ELF execution is no longer supported; `execve` / `SYS_spawn` reject `EM_RISCV` binaries with `ENOEXEC`. See [section 18](#18-aarch64-executables) for the supported `linux/aarch64` ELF contract. The remainder of this section is kept for historical reference and shared ELF linking layout details referenced by section 18.)*

This section is the contract for such a program. It replaces sections 2 and 4 for it; everything else applies through the translated module.

### 16.1 What is accepted

`execve`, `SYS_spawn` and a `#!` line accept a file that starts with the ELF magic, is `ELFCLASS64`, little-endian, `ET_EXEC` or `ET_DYN`, and has `e_machine = EM_RISCV` (243). Such a file needs no `submilli.target` section. It runs if all of these hold; otherwise the call fails with `ENOEXEC`:

- **Linking.** A static or static-PIE executable, or one that names a dynamic linker in `PT_INTERP` ([16.10](#1610-dynamically-linked-executables)). An `ET_DYN` image is loaded at 64 KiB; an `ET_EXEC` image where it was linked.
- **RV64GCV** (IMAFDCV with `Zicsr` and `Zifencei`), LP64D. An instruction outside it traps with `SIGILL` when reached. Floating point rounds to nearest and sets no exception flags, and vectors are as in [12.5](#125-what-rv64-code-sees).
- Every `PT_LOAD` segment lies at or above 64 KiB and below 1 TiB, and the entry point is in executable code.
- The code has at most 995,904 functions, the limit of the engine less the module's own. A function with an indirect jump the translator cannot explain counts twice.
- The code needs at most sixteen function tables ([16.2](#162-the-module)). One table stands for up to 256 MiB of code, so that is 4 GiB of code that lies together; code in separate places needs more tables the further apart they are.
- The executable segments hold no more bytes than the file has: no part of the file is code at two addresses.

An ELF file for any other machine is not an executable.

### 16.2 The module

The translated module is an ordinary ABI v2 static image with the header `major 2, minor 2, profile 0, flags FORK_INSTRUMENTED`.

| | |
|---|---|
| Imports | `submilli.memory`, `submilli.__kernel_block`, `submilli.__rv64_vector` ([16.9](#169-vectors)), and `linux.SYS_*` as below. Every module imports `SYS_mprotect`, `SYS_mmap`, `SYS_munmap`, `SYS_madvise`, `SYS__syscall`, `SYS_rt_sigaction`, `SYS_rt_sigreturn`, `SYS_sigdeliver`, `SYS_sigfault`, `SYS_thread_clone` and `SYS_clock_gettime` (for the counter CSRs, [12.5](#125-what-rv64-code-sees)), whatever the program calls. No dyncall gates, no `env` imports. |
| Exports | `_start` and `__submilli_thread_start` ([16.8](#168-threads)); `__stack_pointer` (`sp`, `x2`) and `__tls_base` (`tp`, `x4`); the whole register file as mutable globals `rv64.x1`..`rv64.x31`, `rv64.f0`..`rv64.f31`, `rv64.fcsr`, `rv64.pc`, `rv64.reserved_addr`, `rv64.reserved_value`, `rv64.child_sp`, and `rv64.vstate` ([16.9](#169-vectors)). No `__submilli_signal_poll` ([16.6](#166-signals)). |
| Tables | one slot per sixteen bytes of code, and two slots after the last code: the address a signal handler returns to, and the one an executable makes a system call of generated code at ([18.12](#1812-code-generated-at-run-time)). A slot holds the first function that starts in its sixteen bytes, or the function that contains them if none does, and a function entered with an address of its neighbour in the same slot passes it on. One table stands for code that lies together: the empty slots between its pieces are at most 1 MiB of addresses, counted over all tables of the module. Code across a wider gap has a table of its own, and so has what one table cannot hold: a table has fewer than `DYN_BASE` slots, which is 256 MiB of code. A call of an address no table has traps as a call outside a table does (`SIGSEGV`). No table is exported. |
| Data | passive segments only, copied in by `_start` |

Guest addresses are linear-memory addresses, unchanged: a pointer in the program is the address the kernel sees.

### 16.3 System calls

riscv64 Linux uses the generic syscall numbers this ABI is built on, so an `ecall` is one import call with `a0`..`a5` as arguments and the result in `a0`.

- **An `ecall` whose number is a constant calls the typed import** `linux.SYS_<name>`, with each argument narrowed to the import's parameter type. The number is constant when the last write to `a7` before the `ecall`, in straight-line code, loads an immediate, which is how libc's own wrappers are compiled. The generated code still compares `a7` with that constant, because an `ecall` can be entered on its own (a restarted call, [16.6](#166-signals)), and takes the next path when they differ.
- **Any other `ecall` calls `linux.SYS__syscall`** ([5.3](#53-imports-that-are-not-linux-syscalls)): libc's `syscall()` function and its cancellation-point wrapper take the number as an argument. The number can be `clone`'s, so `syscall(SYS_clone, SIGCHLD, 0)` is a `fork`, as on Linux, and the generated code treats every such call as one that may have created a process ([16.5](#165-fork)).
- A syscall the kernel does not implement returns `-ENOSYS`, as on Linux.

Differences a program can observe, beyond those of [section 5.4](#54-differences-from-linux):

| Call | Behaviour |
|---|---|
| `clone` with `CLONE_VM \| CLONE_VFORK` and without `CLONE_THREAD` | creates a process as `fork` does, and the child starts on the stack the call names. The child's memory is a copy: its stores are not seen by the parent, and the parent is not held until the child calls `execve` or `_exit`. musl's `posix_spawn`, `system` and `popen` are built on this call and report the child's failure through a pipe, so they behave as on Linux. |
| `clone3` | as for a WebAssembly program ([5.4](#54-differences-from-linux)). A call that names a stack for the child fails with `ENOSYS`, so a C library that tries `clone3` first for its `vfork`-style call repeats it with `clone`. |
| `clone` with `CLONE_THREAD` | makes a thread ([16.8](#168-threads)). The flags must include `CLONE_VM`, `CLONE_FS` and `CLONE_SIGHAND`, or the call fails with `EINVAL`. Linux requires only `CLONE_VM` and `CLONE_SIGHAND`, and gives a thread without `CLONE_FS` a working directory of its own; the kernel has one per process. Without `CLONE_FILES` the thread gets a descriptor table of its own, as on Linux. A null stack is the creator's stack pointer, as on Linux. |
| `rt_sigaction` | takes riscv64's `struct sigaction` (handler, flags, 8-byte mask; no restorer), which the module converts to and from the kernel's ([10.5](#105-structures-and-constants)). A pointer that is not readable or writable ends the process with `SIGSEGV` where Linux returns `EFAULT`. |
| `rt_sigreturn` | takes no argument, as on Linux: the frame is the one at `sp` ([16.6](#166-signals)). |
| `openat`, `openat2`, `fcntl` | take riscv64's open flags and return them from `F_GETFL`; the kernel translates the four that this ABI numbers differently ([12.4](#124-system-calls-from-rv64-code)). The `flags:` of `/proc/<pid>/fdinfo/<fd>` are this ABI's. |

### 16.4 Process start

`_start` copies the image into memory, makes the page below the stack inaccessible, and jumps to the ELF entry point with `sp` at the argument block of [section 4](#4-process-start) and every other register zero.

- The auxiliary vector also has `AT_PHDR` (3), `AT_PHENT` (4) and `AT_PHNUM` (5) when the program headers are part of a loaded segment. libc finds the thread-local storage template and the exception tables through them.
- `AT_PAGESZ` is 65536 for a statically linked executable. A libc that reads the page size at run time, as musl does on riscv64, works; one built for a fixed 4 KiB page does not. A dynamically linked executable is told 4096 ([16.10](#1610-dynamically-linked-executables)).
- The main stack is 8 MiB, placed above the image. An overflow ends the process with `SIGSEGV`.
- The null page (below 64 KiB) can be neither read nor written: a load from it faults too, unlike in a WebAssembly program (`arch.md` 6.2).

### 16.5 Fork

There is no frame buffer and no `postlink` step. Between two functions the program's whole state is its registers, which are globals, and its memory, and `fork` copies both.

1. The kernel sets the state to *unwinding* and returns from the system call.
2. Generated code checks the state after every `ecall` that may have created a process: `clone`, `clone3`, and every `ecall` whose number is only known at run time. Seeing *unwinding*, it returns to its caller, and so does each caller, until `_start` returns to the kernel. The address to continue at is in `rv64.pc`.
3. The kernel copies the process and calls the thread's entry in both: `_start`, or `__submilli_thread_start` if the thread that called `fork` was made by `clone`. Seeing *rewinding*, the entry sets the state to *running*, puts `fork_result` in `a0`, and continues at `rv64.pc`.

[Section 8.3](#83-when-fork-is-refused) applies, except for its second row: `fork` works inside a signal handler, as on Linux. The module never raises `sig_depth`, because a handler leaves nothing on the native stack either ([16.6](#166-signals)).

### 16.6 Signals

The program's libc knows nothing of `signal_pending`, `SYS_sigdeliver` or the frame of [section 10](#10-signals). The translated module does that part, and what the program sees is what Linux does on riscv64.

**Where a signal is taken.** At the places of [10.2](#102-polling-and-engine-safepoints):

| Place | What the generated code does |
|---|---|
| after every `ecall` | checks `signal_pending` and the restart code |
| at loop headers and function entries | nothing on the fast path. When the engine's preemption check finds a poll requested, it branches to code of the function that stores the registers the function holds and delivers |

**Delivery.** The module calls `SYS_sigdeliver(sp)`. The kernel chooses the signal and the stack and writes its frame ([10.5](#105-structures-and-constants)). Directly below it the module writes Linux's riscv64 `struct rt_sigframe`: 1088 bytes, or 1664 for a thread that has vector state ([16.9](#169-vectors)):

| Offset | Size | Field |
|---:|---:|---|
| 0 | 128 | `siginfo_t` |
| 128 | 8 | `uc_flags`: 0 |
| 136 | 8 | `uc_link`: null |
| 144 | 24 | `uc_stack`: the alternate stack |
| 168 | 128 | `uc_sigmask`: the mask to return to in the first 8 bytes, then zeros |
| 304 | 256 | `uc_mcontext.__gregs`: `pc`, then `x1`..`x31` |
| 560 | 256 | `uc_mcontext.__fpregs`: `f0`..`f31` |
| 816 | 4 | `fcsr` |
| 1076 | 4 | zero |
| 1080 | 8 | the header of what follows: zero (`END`) when the thread has no vector state; otherwise `RISCV_V_MAGIC` (`0x53465457`) and the size 568 |
| 1088 | 48 | with vector state, `struct __riscv_v_ext_state`: `vstart`, `vl`, `vtype`, `vcsr`, `vlenb`, and `datap`, the address of the registers below |
| 1136 | 512 | `v0`..`v31` |
| 1648 | 8 | zero (`END`) |

The handler then runs with `a0` the signal number, `a1` the `siginfo`, `a2` the `ucontext`, `sp` the frame, and `ra` an address that is not code. All three arguments are passed whether or not the handler was installed with `SA_SIGINFO`.

**Return.** A handler that returns jumps to that address, and the module does what `rt_sigreturn` does; a handler may also issue `rt_sigreturn` itself. The frame is the one at `sp`, and its size is the one the header at 1080 says. The signal mask comes from `uc_sigmask`, and **every register is loaded from the frame**, `pc` included, the vector registers and CSRs from `datap` and `__riscv_v_ext_state` when the frame has them. A handler that changes them in its `ucontext` changes where and with what the interrupted code continues, which is how the Go runtime preempts a goroutine. If another signal is deliverable under the restored mask, it is delivered before the interrupted code continues.

**Restart.** When a system call returns the restart code ([5.5](#55-the-restart-code)), the frame's `pc` is the address of the `ecall` and its `a0` is the call's first argument, so the call is made again when the handler returns. The restart code never reaches the program.

**No nesting on the native stack.** Delivery and return only change registers; the handler runs from the same loop as all other guest code. `siglongjmp` out of a handler therefore needs nothing from the module, and `fork` in a handler works ([16.5](#165-fork)).

**A null pointer.** A load, store, `lr` or `amo` whose address is in the null page raises `SIGSEGV` with `si_code` `SEGV_MAPERR` and `si_addr` the address, and a handler runs with `pc` at the faulting instruction and every register as it was before it. That is how the Go runtime turns a nil dereference into a panic. The generated code tests the address before the access and asks the kernel with `SYS_sigfault` ([5.3](#53-imports-that-are-not-linux-syscalls)); without a handler, or with the signal blocked, the access is made and the process ends with `SIGSEGV`. One test covers every access through the same value of a base register in a block, so an access at an offset that reaches into the null page from a pointer just above it is not raised to a handler: it ends the process.

Differences from Linux:

- Any other signal caused by a fault takes its default action ([10.1](#101-what-the-kernel-does-itself)), so a handler for `SIGSEGV`, `SIGBUS`, `SIGILL` or `SIGFPE` runs only for a null pointer.
- Two frames go on the stack, 1488 bytes together, or 2064 for a thread with vector state. `MINSIGSTKSZ` is 2048, as on Linux; like Linux on a machine with V, a handler of a thread that has used vectors needs more, and the kernel does not report it in `AT_MINSIGSTKSZ`.
- `rt_sigreturn` does not apply a `uc_stack` that the handler changed.
- A fault in a vector instruction always takes the default action, even in the null page.

### 16.7 Backtraces

A crash report and `SYS_backtrace` show one frame per RISC-V function, named from the ELF symbol table (`sub_<address>` in a stripped file). If the file has DWARF, frames carry the source file and line of the RISC-V instruction.

### 16.8 Threads

A program makes a thread as it does on Linux: `clone` with `CLONE_THREAD`. Its libc knows nothing of `SYS_thread_clone` or `__submilli_thread_start` ([section 7](#7-threads)); the translated module is both sides of that interface.

**What the new thread starts with** is what Linux gives it: every register of the thread that called `clone`, integer and floating-point, except

- `a0`, which is 0;
- `sp`, which is the stack the call named, or the creator's `sp` if that is null;
- `tp`, which is the call's `tls` argument if `CLONE_SETTLS` is set. Without the flag the thread keeps its creator's `tp`, which is how the Go runtime makes a thread.

It continues at the instruction after the `ecall`, with no vector state, as on Linux ([16.9](#169-vectors)). Nothing is written to the new stack: a caller may leave data below the stack pointer it passes and read it back in the new thread.

**How.** Each thread has its own values of the module's globals ([7.2](#72-per-thread-state)), so the register file of the new thread is a different set of globals and the registers travel through memory.

1. The module maps one page with `SYS_mmap`, marks it `MADV_DONTFORK` with `SYS_madvise`, and writes the registers into it. A `fork` by another thread before the new one has run leaves the page out of the child, where that thread does not exist.

   | Offset | Size | Field |
   |---:|---:|---|
   | 0 | 8 | the address to continue at |
   | 8 | 24 | zero. The word at 16 is the one the kernel reads ([7.1](#71-creating-a-thread)), and zero there means it has no TLS block to initialise |
   | 32 | 256 | integer registers: `x`*n* at 32 + 8·*n*. `a0`, `sp` and `tp` hold the new thread's values |
   | 288 | 256 | `f0`..`f31` |
   | 544 | 8 | `fcsr` |

2. It calls `SYS_thread_clone(flags, stack, ptid, page, ctid)` with the flags unchanged and the new thread's `sp` as the stack. The kernel stores the thread id for `CLONE_PARENT_SETTID` and `CLONE_CHILD_SETTID`, and for `CLONE_CHILD_CLEARTID` clears the word and wakes its waiters when the thread exits. If the call fails, the module unmaps the page and `clone` returns the error.
3. In the new thread, `__submilli_thread_start(page)` loads the registers, unmaps the page with `SYS_munmap`, and enters guest code. `sp` is not loaded: the kernel has set it.

A thread ends with `exit`, as on Linux. `fork` in a thread works as in the main thread ([16.5](#165-fork)).

**Atomic instructions.** `lr`, `sc` and the `amo` instructions are each one atomic operation of the host, and a thread is preempted only between two instructions. The reservation an `lr` makes belongs to its thread. It ends at the next `sc`, and wherever another thread could have run in between: a system call, a signal handler, a function call, the start of a loop iteration. An `sc` therefore fails if any other thread ran since the `lr`, whether or not the word still holds the value that was loaded. The sequences compilers generate have none of these between the two instructions and are not affected.

Differences from Linux:

- `clone` can fail with `ENOMEM` when the page cannot be mapped.
- An `lr` and `sc` with a function call or a loop between them never succeeds. Linux gives no guarantee for such a sequence; on most hardware it succeeds when nothing interferes.
- Threads of one process do not run in parallel ([section 7](#7-threads)).

### 16.9 Vectors

The vector registers are not globals. A thread's vector state is 544 bytes of its memory: `v0`..`v31` (512 bytes), then `vtype`, `vl`, `vstart` and `vcsr`, eight bytes each. The global `rv64.vstate` holds its address, and zero while the thread has none.

- **First use.** The first vector instruction of a thread maps one page with `SYS_mmap` and starts the state with `vtype.vill` set, as Linux gives a thread vector state when it first uses V. If the page cannot be mapped, the process ends with `SIGILL`, as on Linux.
- **Each instruction**, and each access of a vector CSR, is a call of `submilli.__rv64_vector(state, word, x1, x2, f1)`: the address of the state, the instruction word, and the scalar registers it reads (`rs1`, `rs2`, and the raw bits of float register `rs1`; zero where it reads none). The kernel executes it on the vector unit of the interpreter, over the process memory and its permissions, and returns the value of the scalar register it writes: `vl` for `vset*`, the element for `vmv.x.s`, `vcpop.m` and `vfirst.m`, the raw bits for `vfmv.f.s`, the old value for a CSR. A CSR access is passed as the `csrr*` instruction, with its source operand in `x1`. A fault ends the process: an illegal instruction with `SIGILL`, a refused access with `SIGSEGV`.
- **The state is the program's memory**, read and written as such, so `fork` copies it with the rest. Whatever the program writes there is made valid when it is next read: an impossible `vtype` is `vill`, `vl` at most VLMAX, and `vstart` and `vcsr` keep only bits that exist.
- **A new thread** starts with `rv64.vstate` zero. An instance of the module that ran another thread before unmaps that thread's page first.
- **A signal handler** gets the vector context in its frame ([16.6](#166-signals)), and its return loads it back.

Differences from Linux:

- The state is in the program's memory, where a stray store can reach it, and the page of a thread that exits stays mapped until another thread reuses its instance.
- Linux may discard the vector registers across a system call; here they keep their values.

---

### 16.10 Dynamically linked executables

An executable with a `PT_INTERP` is linked the way it is on Linux: by the dynamic linker it names. The kernel loads the executable and that one file. The linker then maps the libraries, relocates them, resolves their symbols and runs their constructors, with the same system calls it makes on Linux; `dlopen` is the linker's too. The executable, the linker and every library are the files a distribution ships. Alpine Linux's (musl) are test fixtures, and Debian's (glibc) run as well.

What the kernel adds is the code. Each file's code is translated on its own, into a module that is compiled once and cached under the file's contents, and the modules of a process are bound into one program ([`arch.md` 8.14](arch.md#814-dynamically-linked-risc-v-executables)). None of that is visible to the program except as listed here.

**Start.**

- The file `PT_INTERP` names is read at `execve`. If it is missing the call fails as the open would (`ENOENT`), and if it is not something a linker can be (below) with `ENOEXEC`.
- The linker is loaded in the `mmap` region, its segments where the file puts them from a base the kernel chooses. The executable is loaded as in [16.4](#164-process-start).
- The process starts at the linker's entry point, with the stack and registers of 16.4. The auxiliary vector also has `AT_BASE` (7), the linker's base, and `AT_ENTRY` (9), the executable's entry point; `AT_PHDR`, `AT_PHENT` and `AT_PHNUM` describe the executable.
- `AT_PAGESZ` is 4096.

**An object** is what a linker maps: a shared library, the linker itself, or a position-independent executable given to a linker run as a command. Its code is bound when the linker maps it, by a private `mmap` of the file with `PROT_EXEC`. The file must be `ET_DYN` and meet [16.1](#161-what-is-accepted) apart from the entry point, which a library need not have, and it must have no relocations in its code (`DT_TEXTREL`, or `DF_TEXTREL` in `DT_FLAGS`): the code is translated from the file, not from memory. A file that does not qualify is mapped all the same, as data: a jump into it is a jump to an address without code (`SIGSEGV`).

- Code is found by where the file is mapped: the file offset and address of the `mmap` say where the file's address 0 is. Mapping one file at two bases gives two copies of its code, as on Linux.
- The file is read by the path it was opened with, when its code is mapped. A file replaced between its `open` and its `mmap` is bound as the new file.
- Bytes written into a mapped file's code afterwards are not executed: the translation is of the file. Nor does a RISC-V executable run code it generates at run time: a jump to an address that no module has code for is `SIGSEGV` ([16.2](#162-the-module)).
- `munmap` of a library's code does not unbind it. A jump to an address whose library was unmapped runs the library's code against whatever is mapped there now, where Linux raises `SIGSEGV`; mapping another file's code over the addresses replaces the binding.

**A dynamic linker run as a command** (`/lib/ld-musl-riscv64.so.1 PROGRAM`, which is what `ldd` runs) is an executable like any other, and the program it maps is bound as an object. The kernel takes an `ET_DYN` executable without a `PT_INTERP` to be one if its dynamic section has a `DT_SONAME`; a static-PIE executable has none.

**Pages are 4 KiB** for these processes: a distribution's files are linked for that, and segments of a library with different contents and protection meet inside one 64 KiB page of the kernel. The mapping calls therefore take addresses, lengths and file offsets that are multiples of 4 KiB. Memory is still mapped, protected and charged by the kernel's 64 KiB page, which shows in these ways:

| Call | Difference from Linux |
|---|---|
| `mmap` without `MAP_FIXED` | returns a multiple of 64 KiB, and the mapping's last kernel page is charged whole |
| `mmap` with `MAP_FIXED` | the kernel pages the range touches are mapped anew; what a neighbour in the same kernel page held is kept, and the page has the access of both. `MAP_FIXED_NOREPLACE` fails with `EEXIST` only if a 4 KiB page of the range is in use |
| `MAP_SHARED` | a fixed address or a file offset that is not a multiple of 64 KiB is `EINVAL` |
| `munmap` | a kernel page is freed when the last 4 KiB page of it is unmapped. Until then an unmapped part can still be read and written |
| `mprotect` | on part of a kernel page it can add access and cannot remove it. A guard page narrower than 64 KiB does not guard; thread stacks that overflow by less than that are not caught |
| `madvise` | applies to the kernel pages the range covers whole. `MADV_DONTNEED` also zeroes the rest of the range if it is private, anonymous and writable |
| `mremap` | of a mapping that does not start on a multiple of 64 KiB, or to a fixed address that is not one: `ENOMEM`. Callers fall back to `mmap` and a copy |

A statically linked executable keeps 64 KiB pages. `execve` gives the new image the pages of its own kind, and a `fork` child has its parent's.

**Threads, `fork`, signals** are as in the rest of this section. A thread, a signal handler and a `fork` child see every object bound in the process, including ones opened after it started. Thread-local storage is the libc's own business: `tp` is a register.

**The modules.** A translated executable with a `PT_INTERP`, or one that is a linker itself, additionally exports the table `rv64.directory`, the function `rv64.arrive` and the global `rv64.sigreturn`. An object's module imports the memory, the kernel block, the register file (the globals of [16.2](#162-the-module), from the module `rv64` under their names without the prefix), `rv64.sigreturn` and `rv64.directory`, and exports `rv64.arrive` and `rv64.bias`. It has no data segments and no `_start`. The names are fixed for the kernel's use (`wasmos_rv64_aot::link`); nothing else can import them.

## 17. System V IPC

Shared memory segments, message queues and semaphore sets, with Linux's calls, numbers, flags and errors. They are per OS: every process of the OS sees the same identifiers, and nothing outside it does. Every process runs as root, so the access mode of an object is recorded and reported but never refuses anything.

### 17.1 Structures and identifiers

The structures are the asm-generic LP64 ones, the same on wasm64 and riscv64 (`wasmos_abi::wire`):

| Structure | Size | Fields (offset) |
|---|---|---|
| `struct ipc64_perm` | 48 | `key` (0), `uid` (4), `gid` (8), `cuid` (12), `cgid` (16), `mode` (20), 16-bit `seq` (24) |
| `struct shmid64_ds` | 112 | `shm_perm` (0), `shm_segsz` (48), `shm_atime` (56), `shm_dtime` (64), `shm_ctime` (72), `shm_cpid` (80), `shm_lpid` (84), `shm_nattch` (88) |
| `struct msqid64_ds` | 120 | `msg_perm` (0), `msg_stime` (48), `msg_rtime` (56), `msg_ctime` (64), `msg_cbytes` (72), `msg_qnum` (80), `msg_qbytes` (88), `msg_lspid` (96), `msg_lrpid` (100) |
| `struct semid64_ds` | 88 | `sem_perm` (0), `sem_otime` (48), `sem_ctime` (56), `sem_nsems` (64) |
| `struct sembuf` | 6 | `sem_num` (0), `sem_op` (2), `sem_flg` (4) |

- An identifier is `seq * 32768 + index`, as in Linux. `seq` advances with every object made, so the identifier of a removed object does not name the next one in its slot.
- A `*ctl` command may carry `IPC_64` (`0x100`); it is ignored. musl for wasm64 does not set it.
- `semctl`'s fourth argument is the `union semun` as one 64-bit value: a pointer, or for `SETVAL` an `int` in its low 32 bits.
- The time fields are seconds of `CLOCK_REALTIME`.

Limits, reported by `IPC_INFO` and enforced:

| Limit | Value | Limit | Value |
|---|---|---|---|
| `SHMMIN` .. `SHMMAX` | 1 .. 64 GiB | `MSGMAX` (one message) | 8192 |
| `SHMMNI` (segments) | 4096 | `MSGMNB` (default `msg_qbytes`) | 16384 |
| `SHMALL` (pages, 64 KiB) | 2^24 | `MSGMNI` (queues) | 32000 |
| `SEMMSL` (per set) | 32000 | `SEMMNI` (sets) | 32000 |
| `SEMOPM` (per `semop`) | 500 | `SEMVMX` (value) | 32767 |

Besides these, a segment, a queued message and a semaphore set are charged to the OS's memory budget (`arch.md` 6.3) while they exist. A charge the budget cannot take fails the call with `ENOMEM`; it never ends the OS.

### 17.2 Shared memory

A segment is a shared object (`arch.md` 11.1) of its size rounded up to whole 64 KiB pages, zero-filled, made by `shmget`.

- **`shmat`** maps the whole object `MAP_SHARED`, with `PROT_READ | PROT_WRITE`, `PROT_READ` under `SHM_RDONLY`, and `PROT_EXEC` added by `SHM_EXEC` (which, as for any mapping, needs an address at or above `DYN_BASE` to run code, [12](#12-dynamic-code)). A null address lets the kernel choose. Otherwise the address must be a multiple of `SHMLBA`, which is the kernel page, 64 KiB, not the 4096 of `<sys/shm.h>`; `SHM_RND` rounds it down. A mapping already there is an error (`EINVAL`) unless `SHM_REMAP` is given. A read-only attachment can never be made writable with `mprotect` (`EACCES`).
- **An attachment is a mapping like any other.** `fork` gives the child the same pages, `execve` and exit take them away, and `mprotect`, `munmap`, `mremap` and process-shared futexes work on it as on `MAP_SHARED | MAP_ANONYMOUS` memory.
- **`shmdt(addr)`** unmaps the attachment that starts at `addr`: the mappings of the segment at the offset of their distance from `addr`, up to the segment's size. `EINVAL` if there is none.
- **`shm_nattch`** is the number of mappings of the segment, as in Linux: an attachment split in two by `mprotect` counts twice.
- **`IPC_RMID`** frees the key at once (`shm_perm.key` reads `IPC_PRIVATE` and `shm_perm.mode` has `SHM_DEST`) and the segment when its last mapping goes. Until then `shmat` and `shmctl` still accept its identifier, as Linux does.
- `SHM_LOCK` and `SHM_UNLOCK` only set and clear `SHM_LOCKED` in the mode: nothing is ever paged out. `SHM_HUGETLB` and `SHM_NORESERVE` are accepted and change nothing.
- `shmctl` also takes `IPC_STAT`, `IPC_SET` (owner and the low nine mode bits), `IPC_INFO`, `SHM_INFO`, `SHM_STAT` and `SHM_STAT_ANY`.

### 17.3 Message queues

A message is `long mtype` (8 bytes, at least 1) followed by its text.

- **`msgsnd`** waits while the queue's bytes plus the message's, or its message count plus one, would exceed `msg_qbytes`; with `IPC_NOWAIT` it fails with `EAGAIN`. `IPC_SET` may set `msg_qbytes` to any value.
- **`msgrcv`** takes the first message (`msgtyp` 0), the first of type `msgtyp` (above 0), the first of any other type (above 0 with `MSG_EXCEPT`), or the first of the lowest type not above `-msgtyp` (below 0). A longer message than `msgsz` fails with `E2BIG` and stays queued, unless `MSG_NOERROR` truncates it. With nothing to take it waits, or fails with `ENOMSG` under `IPC_NOWAIT`. `MSG_COPY` (with `IPC_NOWAIT`) copies the message at position `msgtyp` and leaves it queued.
- `msgctl` takes `IPC_STAT`, `IPC_SET`, `IPC_RMID`, `IPC_INFO`, `MSG_INFO`, `MSG_STAT` and `MSG_STAT_ANY`.

### 17.4 Semaphores

- **`semop` and `semtimedop`** apply all of their operations or none. One that cannot proceed waits until a value of the set changes and tries the whole list again; `IPC_NOWAIT` on the operation that would wait fails the call with `EAGAIN`, and so does the end of `semtimedop`'s relative timeout. A value past `SEMVMX` is `ERANGE`, a `sem_num` past the set `EFBIG`, more than `SEMOPM` operations `E2BIG`.
- **`GETNCNT` and `GETZCNT`** count the threads waiting on that semaphore, for an increase or for zero: the operation a waiting call is stopped at, as in Linux.
- **`SEM_UNDO`** adjustments belong to the process, are not inherited by `fork`, survive `execve`, and are applied when the process exits, each value kept within `0..=SEMVMX`. `SETVAL` and `SETALL` discard the adjustments of the semaphores they set.
- `semctl` takes `GETVAL`, `GETPID`, `GETNCNT`, `GETZCNT`, `GETALL`, `SETVAL`, `SETALL`, `IPC_STAT`, `IPC_SET`, `IPC_RMID`, `IPC_INFO`, `SEM_INFO`, `SEM_STAT` and `SEM_STAT_ANY`.

**Waiting.** A `msgsnd`, `msgrcv` or `semop` that waits is interrupted by a caught signal with `EINTR` and is not restarted, whatever `SA_RESTART` says, as on Linux. If its queue or set is removed meanwhile, it fails with `EIDRM`.

## 18. AArch64 executables

The kernel runs `linux/aarch64` ELF executables the way it runs `linux/riscv64` ones ([section 16](#16-risc-v-executables)): statically or dynamically linked programs built for Linux with an unmodified toolchain and libc, translated ahead of time into a module of this ABI. Nothing is interpreted, with one exception that a program cannot see ([18.9](#189-floating-point-and-advanced-simd)), and no part of the program is ever expressed as WebAssembly. The design is in [`arch.md` 8.15](arch.md#815-aarch64-executables).

This section is the contract for such a program. It replaces sections 2 and 4 for it. Section 16 is its model: each subsection below says what is the same as its counterpart there and what differs.

### 18.1 What is accepted

`execve`, `SYS_spawn` and a `#!` line accept a file that starts with the ELF magic, is `ELFCLASS64`, little-endian, `ET_EXEC` or `ET_DYN`, and has `e_machine = EM_AARCH64` (183). It needs no `submilli.target` section. The conditions of [16.1](#161-what-is-accepted) on linking, segments, the number of functions (at most 995,904), tables and code size hold unchanged; a file that does not meet them is `ENOEXEC`.

**The instruction set is ARMv8.0-A, A64 only**, with floating point, Advanced SIMD, CRC32 and the LSE atomics (ARMv8.1). `AT_HWCAP` says so, and so do the feature registers ([18.4](#184-process-start)).

- An instruction outside it traps with `SIGILL` when reached: SVE and SME, half-precision arithmetic, the cryptographic extensions, `sqrdmlah`, dot products, pointer-authenticated loads (`ldraa`), RCPC other than `ldapr`, and everything later.
- The instructions of the hint space do nothing, as on a processor without their extension: pointer authentication (`paciasp`, `autiasp`, `xpaclri`), branch target identification (`bti`), `yield`, `wfe`, `wfi`. A program built with `-mbranch-protection` runs; its return addresses are not signed.
- `brk` raises `SIGTRAP` with `si_code` `TRAP_BRKPT`, and `udf` and every other undefined word raise `SIGILL` with `si_code` `ILL_ILLOPC`, with `si_addr` and `pc` at the instruction; a handler runs if one is installed and not blocked ([18.6](#186-signals)).
- AArch32 does not exist: there is no `ET_EXEC` for `EM_ARM` and no way to enter it.

### 18.2 The module

As [16.2](#162-the-module), with the header `major 2, minor 2, profile 0, flags FORK_INSTRUMENTED`.

| | |
|---|---|
| Imports | `submilli.memory`, `submilli.__kernel_block`, `submilli.__a64_exec` ([18.9](#189-floating-point-and-advanced-simd)), `submilli.__a64_resume` ([18.6](#186-signals)), `submilli.__a64_generated` ([18.12](#1812-code-generated-at-run-time)), and `linux.SYS_*`. Every module imports `SYS_mprotect`, `SYS_mmap`, `SYS_munmap`, `SYS_madvise`, `SYS__syscall`, `SYS_rt_sigreturn`, `SYS_sigdeliver`, `SYS_sigfault`, `SYS_thread_clone` and `SYS_clock_gettime` (for the counter, [18.4](#184-process-start)), whatever the program calls. |
| Exports | `_start` and `__submilli_thread_start`; `__stack_pointer` (`sp`) and `__tls_base` (`TPIDR_EL0`); the whole register file as mutable globals: `a64.x0`..`a64.x30`, `a64.sp`, `a64.nzcv` (the flags in bits 31..28), `a64.fpcr`, `a64.fpsr`, `a64.tpidr`, `a64.pc`, `a64.reserved_addr`, `a64.reserved_value`, `a64.reserved_value2`, `a64.child_sp`, `a64.vstate`, all `i64`, and `a64.v0`..`a64.v31`, which are `v128`; `a64.signal`, which writes the frame of a signal for the registers in the globals and returns the handler's address, and `a64.svc`, an immutable `i64`: the address whose slot makes the `svc` at `a64.pc` with the registers in the globals and goes on after it; both for generated code ([18.12](#1812-code-generated-at-run-time)). No `__submilli_signal_poll`. |
| Tables | as in 16.2: one slot per sixteen bytes of code, which is four instructions |
| Data | passive segments only, copied in by `_start` |

Guest addresses are linear-memory addresses, unchanged.

**Atomic instructions.** The acquire loads and release stores (`ldar`, `ldlar`, `ldapr`, `stlr`, `stllr` and their byte and halfword forms), the exclusive loads and stores (`ldxr`, `stxr`, their byte, halfword, pair and acquire/release forms), `cas`, `casp`, `swp` and the `ld<op>` instructions are each one ordered atomic operation of the host, and a thread is preempted only between two instructions.

- An exclusive load records its address and the value it read. The exclusive store succeeds if its address is that one and the memory still holds that value, compared and written in one step.
- The reservation belongs to its thread. It ends at the next exclusive store, at `clrex`, and wherever another thread could have run in between: a system call, a signal handler, a function call, the start of a loop iteration.
- An access of these instructions at an address that is not a multiple of its size raises `SIGBUS`. Hardware allows some of them.
- A pair of 64-bit registers (`ldxp`, `stxp`, `casp` of X registers) is read and written as two words. It is atomic for the threads of the process, which run one at a time, and not for another process that shares the memory.

Differences from Linux: an exclusive load and store with a function call or a loop between them never succeeds, and a store between them by the thread itself that puts the same value back is not noticed.

### 18.3 System calls

AArch64 Linux uses the generic syscall numbers and the structure layouts this ABI is built on ([section 1](#1-target-and-data-model)), so `svc #0` is one import call with the number in `x8`, `x0`..`x5` as arguments and the result in `x0`. The immediate of the `svc` is not looked at.

The rules of [16.3](#163-system-calls) on typed imports and `linux.SYS__syscall` hold with `x8` for `a7`. So do its differences for `clone` and `clone3`. Two rows of its table do not apply: `rt_sigaction` takes the kernel's own `struct sigaction`, and the open flags are the kernel's own, so neither is converted. `rt_sigreturn` takes no argument.

### 18.4 Process start

As [16.4](#164-process-start): `_start` copies the image into memory and jumps to the ELF entry point with `sp` at the argument block and every other register zero. The stack, the null page and the page size (65536 for a static executable, 4096 for a dynamically linked one) are as there.

- `AT_HWCAP` (16) is `0x183`: `HWCAP_FP`, `HWCAP_ASIMD`, `HWCAP_CRC32` and `HWCAP_ATOMICS`. There is no `AT_HWCAP2`.
- `mrs` reads `NZCV`, `FPCR`, `FPSR` and `TPIDR_EL0`, which `msr` writes; `TPIDRRO_EL0` (zero); `CTR_EL0` and `DCZID_EL0` (cache lines and the block of `dc zva` are 64 bytes); `MIDR_EL1`, `MPIDR_EL1`, `REVIDR_EL1` and the feature registers `ID_AA64*_EL1`, which Linux emulates for user code and which say what `AT_HWCAP` says. Any other system register is `SIGILL`.
- `CNTVCT_EL0` and `CNTPCT_EL0` read `CLOCK_MONOTONIC` in nanoseconds, and `CNTFRQ_EL0` is 1,000,000,000.
- `dc zva` zeroes its block; `dmb` and `dsb` are memory barriers of the host, ordering loads and stores across threads and shared mappings; `ic ivau` invalidates generated code ([18.12](#1812-code-generated-at-run-time)). The remaining cache and pipeline instructions (`dc cvac`, `dc cvau`, `dc cvap`, `dc cvadp`, `dc civac`, `isb`, `sb`) do nothing: there is no data cache or instruction pipeline to flush.

### 18.5 Fork

As [16.5](#165-fork). Generated code checks the state after every `svc` that may have created a process, the address to continue at is in `a64.pc`, and the entry puts `fork_result` in `x0`. `fork` works inside a signal handler.

### 18.6 Signals

The translated module takes signals at the places of [16.6](#166-signals) and delivers them itself. What the program sees is what Linux does on arm64.

**Delivery.** The module calls `SYS_sigdeliver(sp)`, and the kernel writes its frame ([10.5](#105-structures-and-constants)). Below it the module writes a frame record of 16 bytes (the interrupted `x29` and `x30`, as Linux does, for unwinders) and Linux's arm64 `struct rt_sigframe`, 4688 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 128 | `siginfo_t` |
| 128 | 8 | `uc_flags`: 0 |
| 136 | 8 | `uc_link`: null |
| 144 | 24 | `uc_stack`: the alternate stack |
| 168 | 128 | `uc_sigmask`: the mask to return to in the first 8 bytes, then zeros |
| 304 | 8 | `fault_address`: for `SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE` and `SIGTRAP` the `si_addr` of the `siginfo`; zero for any other signal, where Linux leaves the address of the last fault |
| 312 | 248 | `regs`: `x0`..`x30` |
| 560 | 8 | `sp` |
| 568 | 8 | `pc` |
| 576 | 8 | `pstate`: the flags in bits 31..28 |
| 592 | 8 | the header of `struct fpsimd_context`: `FPSIMD_MAGIC` (`0x46508001`) and the size 528 |
| 600 | 8 | `fpsr`, `fpcr`, four bytes each |
| 608 | 512 | `v0`..`v31` |
| 1120 | 8 | a header of zeros, which ends the records |

The handler runs with `x0` the signal number, `x1` the `siginfo`, `x2` the `ucontext`, `sp` the frame, `x29` the frame record, and `x30` an address that is not code. All three arguments are passed whether or not the handler was installed with `SA_SIGINFO`. `SA_RESTORER` is accepted and the restorer is not used: a handler returns to the module's address.

**Return.** A handler that returns jumps to that address, and the module does what `rt_sigreturn` does; a handler may also issue `rt_sigreturn` itself. The frame is the one at `sp`. The signal mask comes from `uc_sigmask` and the alternate stack from `uc_stack`, set for the `sp` of the frame ([10.3](#103-delivery)), and every general register, `sp`, `pc` and the flags are loaded from the frame. The floating-point registers, `FPSR` and `FPCR` are loaded if the record at 592 still has its magic, and keep their values otherwise. A handler that changes its `ucontext` changes where and with what the interrupted code continues.

**Restart**, **no nesting on the native stack** and **faults.** A restarted system call is made again with `pc` at the `svc` and `x0` the first argument. Any synchronous memory or alignment fault — a load, store, exclusive or atomic access to an unmapped address (`SEGV_MAPERR`, null page or otherwise), an access to a protected page (`SEGV_ACCERR`, such as `mprotect(PROT_READ)` write barriers, `PROT_NONE` guard pages, or a stack overflow), a jump to unmapped or non-executable code (`SIGSEGV`), or a misaligned acquire/release, exclusive or atomic access (`SIGBUS` with `BUS_ADRALN`) — raises its signal for a handler if one is installed and not blocked (and for a host call-stack overflow during deep recursion, when `SA_ONSTACK` has an active alternate stack, matching Linux). That holds for compiled code, arm64 native own code, shared libraries, and SIMD loads and stores alike. The handler runs with `pc` at the faulting instruction, `si_addr` and `fault_address` at the faulting address, and every register (general, `sp`, flags, `FPCR`/`FPSR`, and `v0`..`v31`) as before the instruction. A handler may leave via `siglongjmp`, return to the faulting instruction (for example after `mprotect` or repairing a register, or with `SA_RESETHAND`), advance `pc` past it, or redirect `pc` elsewhere: an address in the middle of a translated block is stepped by `submilli.__a64_resume` on the reference executor until execution reaches a block start or another signal.

**`brk` and illegal instructions.** `brk` raises `SIGTRAP` with `si_code` `TRAP_BRKPT`, and `udf` and every other undefined word raise `SIGILL` with `si_code` `ILL_ILLOPC`, both with `si_addr`, `fault_address` and `pc` at the trapping instruction and every register as before it. If a handler is installed and not blocked it runs; leaving through `siglongjmp`, redirecting `pc` to a function start, advancing `pc` past the instruction, or returning to it (for example with `SA_RESETHAND`) all continue as on Linux. Without a handler, or when blocked or ignored, the process ends with `SIGTRAP` or `SIGILL`.

Differences from Linux:

- Two frames go on the stack, 5104 bytes together. `MINSIGSTKSZ` is 5120 on arm64, so an alternate stack of the minimum size holds them.
- `rt_sigreturn` ignores records of the frame other than `fpsimd_context`.
- `pstate` has the flags and nothing else; the bits a handler sets there besides the flags are dropped.

### 18.7 Backtraces

As [16.7](#167-backtraces): one frame per function of the executable, named from the ELF symbol table (`sub_<address>` in a stripped file), with the source file and line of the instruction if the file has DWARF. With native code ([18.13](#1813-native-code-on-an-arm64-host)) the frames are the same.

### 18.8 Threads

As [16.8](#168-threads): `clone` with `CLONE_THREAD` becomes `SYS_thread_clone`, and the new thread starts with every register of its creator, general, SIMD and status, except

- `x0`, which is 0;
- `sp`, which is the stack the call named (`x1`), or the creator's `sp` if that is null;
- `TPIDR_EL0`, which is the call's `tls` argument (`x3`) if `CLONE_SETTLS` is set.

The arguments are in Linux's order for arm64: flags, stack, parent tid, tls, child tid. The registers travel in an 832-byte snapshot at offset 512 of the creator's kernel-block page, which the kernel copies to the same offset of the new thread's kernel-block page before the creator resumes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | the address to continue at |
| 8 | 24 | zero ([16.8](#168-threads)) |
| 32 | 248 | `x0`..`x30`: `x`*n* at 32 + 8·*n*, with `x0` zero |
| 288 | 32 | `NZCV`, `FPCR`, `FPSR`, `TPIDR_EL0`, eight bytes each |
| 320 | 512 | `v0`..`v31` |

`__submilli_thread_start(boot)` loads them and enters guest code; `sp` is the kernel's to set, and the snapshot goes away with the new thread's kernel block on exit. The differences from Linux of 16.8 hold.

### 18.9 Floating point and Advanced SIMD

`v0`..`v31` are globals of 128 bits. The scalar floating-point instructions, the CRC32 instructions (`crc32b/h/w/x` and `crc32cb/h/w/x`), and loads, stores and moves of SIMD registers are compiled. So are all integer Advanced SIMD instructions (except reciprocal estimates `urecpe`/`ursqrte`) and single/double floating-point Advanced SIMD instructions: lane arithmetic (including byte products, polynomial products, saturating arithmetic, halving add/sub, bit counts/reverse, and by-element forms), comparisons, bitwise selects, shifts by an immediate or by a register (including rounding, saturating, widening, narrowing, and shift-inserts), rounding (`frint*` except ties-away), float/integer and widening/narrowing conversions (`scvtf`, `ucvtf`, `fcvt*s`, `fcvt*u`, `fcvtl`, `fcvtn`, including scalar SIMD forms), pairwise operations and reductions (including `saddlp`/`uaddlp`/`sadalp`/`uadalp` and `addhn`/`subhn`), integer widening and narrowing moves, permutations, table lookups, moves between vector and general registers, constants, and loads and stores of structures (`ld1` to `ld4`, `st1` to `st4`, their one-lane forms, and `ld1r` to `ld4r`). `wasmos_aarch64::simd::form` is the list.

**Every other Advanced SIMD instruction** (reciprocal estimates, fixed-point conversions, ties-away rounding, half-precision conversions, and `fmulx`) **is executed by the kernel**, one at a time, on the same executor the translator is tested against: `submilli.__a64_exec(state, word, x1, x2) -> i64`.

- `state` is the address of a page of the thread's memory, 16 bytes per register. The module stores the registers the instruction reads there before the call and loads the ones it writes after it. The page holds nothing between two instructions. The first such instruction of a thread maps it with `SYS_mmap`; `a64.vstate` holds its address. If it cannot be mapped the process ends.
- `word` is the instruction, and `x1` and `x2` the general registers it reads (`Rn` and `Rm`; zero where it reads none). The result is the general register it writes, or the base register after a load or store with writeback.
- A load or store goes through the process memory and its permissions. One that faults raises `SIGSEGV`, and no register and no memory has changed. A compiled load or store of SIMD registers faults as any other access of translated code ([18.6](#186-signals)): no register has changed, and a store made of more than one host store (`stp` of two `q` registers, `st1` to `st4` of more than one register or chunk) that crosses into a page it may not write can have written what is before that page, as on a processor. A pair of up to 16 bytes is one host store and writes nothing.

**The floating-point model** is one a result does not depend on the host for:

- Arithmetic rounds to nearest, ties to even, whatever `FPCR` says. The instructions that name their rounding (`frintp`, `fcvtzs` and the like) use it.
- An arithmetic result that is a NaN is the default NaN (`0x7fc00000`, `0x7ff8000000000000`), as with `FPCR.DN` set. Moves, loads, stores, selects, `fabs` and `fneg` keep a NaN's bits.
- No flag is set in `FPSR`, the saturation flag `QC` included, and no exception traps. `FPCR` and `FPSR` are registers a program can write and read back.
- Denormals are computed, never flushed.

Differences from Linux: `fesetround` has no effect, a NaN's payload is not propagated through arithmetic, `fetestexcept` reports nothing, and a saturating SIMD instruction leaves `QC` clear.

### 18.10 Dynamically linked executables

As [16.10](#1610-dynamically-linked-executables), all of it: the program's own dynamic linker links it (`/lib/ld-musl-aarch64.so.1` in Alpine's files, which are test fixtures), each file's code is a module of its own that is compiled once and cached under the file's contents, pages are 4 KiB with the differences listed there, and a linker run as a command is an executable. The modules are bound under the names of 16.10 with `a64` for `rv64`.

- A process has one instruction set. `execve` of a file whose `PT_INTERP` names a file for another machine fails with `ENOEXEC`, and a file of another machine that a linker maps with `PROT_EXEC` is mapped and not bound: a jump into it runs what its pages hold as AArch64 code ([18.12](#1812-code-generated-at-run-time)), which is `SIGILL` at the first word that is no instruction.
- A dynamically linked AArch64 executable runs code it generates at run time, as a statically linked one does ([18.12](#1812-code-generated-at-run-time)).

### 18.11 What a program is told about the machine

`AT_HWCAP` and the feature registers describe the instruction set above. `uname` and `/proc/cpuinfo` are the OS's ([`arch.md` 12.7](arch.md#127-system-information)) and do not depend on the executable that asks.

### 18.12 Code generated at run time

An AArch64 program, dynamically or statically linked, may write AArch64 instructions into memory it mapped with `PROT_EXEC` and jump to them, as on Linux. Nothing has to be declared: the process is an AArch64 process, `PR_SET_DYNCODE_ARCH` ([12.9](#129-aarch64-code)) is neither needed nor looked at, and there are no gates and no bridge. Generated code and the program's own code share one register file and one stack and call each other with `bl`, `blr`, `br` and `ret`.

- **Which addresses.** Any page the process has mapped executable that is not the code of the executable or of a file the dynamic linker mapped, including pages a program maps with `MAP_FIXED` next to a library's code, in the same 64 KiB. A file's code is its executable sections, rounded out to 16 bytes, with the space between sections that lie close together (1 MiB in all) and 32 bytes after the last: generated code put there is not reached, and a jump to it is `SIGSEGV`. A module that is jumped to with an address it has no code for passes it to `submilli.__a64_generated(pc) -> pc`, the host's function for generated code. In a statically linked executable that is any address outside its code, and its code is all the process has.
- **Instructions** are the set of [18.1](#181-what-is-accepted); another word is `SIGILL`. Exclusive loads and stores, the LSE atomics and Advanced SIMD work as in the program's own code.
- **The instruction cache.** `ic ivau` has to be executed for every 64-byte line of generated code that was changed since it last ran, as the architecture requires and as `__clear_cache` does. `mprotect` of the range has the same effect. Code changed without either may run as it was.
- **System calls.** `svc #0` from generated code is a system call like any other, `clone`, `clone3` and `rt_sigreturn` included: generated code can make a thread, `fork`, and return from a handler with its own `svc`, as on Linux. The child of a `fork` and a new thread go on after the `svc`, in the generated code, with the registers it had.
- **Signals.** A signal that arrives while generated code runs is delivered with the frame of [18.6](#186-signals): the handler's `ucontext_t` has every register of the interrupted code, the SIMD registers included, with `pc` in the generated code, and returning from the handler continues from the frame as the handler left it.
- **Faults** of generated code are the signals of [12.9](#129-aarch64-code)'s table, with the same frame: `uc_mcontext.regs`, `sp`, `pc` and `pstate` are those of the faulting instruction, exactly, and `fault_address` is `si_addr`. A handler that changes `pc` continues there; one that leaves through `siglongjmp` continues in the program. There is no separate register block. `brk` is `SIGTRAP` with `TRAP_BRKPT`.
- **Threads and `fork`.** Every thread may run generated code. A `fork`, from the program's own code or from generated code, gives a child that has the generated code and can run it.
- **`/proc/<pid>/dyncall`** ([12.7](#127-counts)) counts what generated code did: `entries` is the times control went from the program's code into generated code, a return into it included.

### 18.13 Native code on an arm64 host

On an arm64 host the kernel can run an executable's code as the processor's own instructions instead of compiling it again ([`arch.md` 8.17](arch.md#817-aarch64-code-reused-on-arm64-hosts)). It does so for every executable and every library and dynamic linker it maps, unless its environment has `WASMOS_A64_NATIVE=0`. Everything in this section 18 holds either way: the same instructions are accepted, with the same results, and system calls, signals, threads, `fork`, out-of-range stack pointers (SUB-2743) and generated code are as described. What differs:

- **Where a signal or the end of a time slice is taken.** At the same kinds of place as in compiled code, by a read of a page and not a comparison ([10.2](#102-polling-and-engine-safepoints)). An innermost loop the translator can prove short (at most 65,536 instructions executed, with no call and no system call) has no check of its own. A program can tell neither except by timing.
- **A fault** in such code gives a handler the registers the program had at the faulting instruction, as compiled code does ([18.6](#186-signals)): the kernel reads them back from the processor's registers at the fault.
- **Exclusive loads and stores** are the host processor's. A store may fail where the kernel's own would not, because the processor lost its reservation, as it may on any arm64 machine; a program that tries again sees nothing of it.
- **`AT_HWCAP` on Armv8.0 hosts.** When running as own code on an arm64 processor without Armv8.1 LSE atomics, `AT_HWCAP` clears `HWCAP_ATOMICS` (`0x083`) so programs built with outline atomics use their Armv8.0 exclusive-pair path in own code; any LSE instruction executed directly still runs via compiled fallback.

## Appendix A: Changes from version 1

| Area | Version 1 | Version 2 | Plan issue |
|---|---|---|---|
| Syscall import module | `wali` | `linux` | M0-02 |
| Target header | major 1; 8-bit flags at offset 9; one flag | major 2; 32-bit flags at offset 12; three flags | M0-02, M0-03, M0-20 |
| Default features | never applied by the compiler driver | atomics, tail calls, SIMD, extended constants, exceptions on by default | M0-05 |
| Red zone | 128 bytes below the stack pointer used by leaf functions | none | M0-05 |
| Main stack | after the data | first in the image, above page 0 | M0-05 |
| Atomics | compiled away; libc compare-and-swap was a load and a store | Wasm atomic instructions | M0-05, M0-06 |
| Kernel block | a thread-local array in libc; found through an exported offset | allocated by the kernel; found through `submilli.__kernel_block` in every link mode | M0-02, M0-07, M0-13 |
| Kernel block fields | `sig_depth` absent | `sig_depth` at offset 40 | M0-02, M0-09 |
| Fork frame buffer | 512 KiB per thread at creation | allocated at the thread's first `fork` | M3-07 |
| Signals | the kernel called `__submilli_signal_deliver` from host code | `signal_pending`, `SYS_sigdeliver`, a kernel-built frame, `rt_sigreturn(frame)`, engine-safepoint polls, the restart code | M0-09, M0-11, M0-20 |
| `ucontext_t`, `mcontext_t` | arm64's | compact ([10.5](#105-structures-and-constants)) | M0-09 |
| `jmp_buf` | words 2 and 3 unused | word 2 holds `sig_depth` | M0-09 |
| Indirect calls | plain `call_indirect` | gated; `submilli.dyncall_<sig>` | M0-12 |
| Process creation | everything is `fork`; `SYS_vfork` existed | `SYS_spawn`; `SYS_vfork` removed; every call through `SYS__syscall` may fork | M0-02, M0-14 |
| Dynamic code | not implemented | RV64GCV; syscalls 258 and 259; `AT_HWCAP`; `/proc/<pid>/dyncall` | M0-13, M4 |
| `submilli.yield` | imported | removed | M0-02 |
| Guest `memory.grow` | possible | rejected at link time; fails at run time | M0-07, M0-13 |
| Page size in checks | 4 KiB alignment on a 64 KiB page | 64 KiB throughout | M3-01 |
| `PROT_EXEC` | not restricted | only at or above `DYN_BASE` | M4-06 |
| Null page & empty varargs | page 0 readable; empty varargs passed null | page 0 unmapped (`SIGSEGV` on loads and stores); empty varargs pass a zeroed stack slot (ABI 2.1) | M3-10 |
| Variadic arguments | each in its own size, an `int` in 4 bytes | each in an 8-byte slot, integers sign-extended to 64 bits (ABI 2.2, [12.2](#122-the-bridge-convention)) | M4-17 |

## Appendix B: Open points

| # | Point | Decided by |
|---|---|---|
| 1 | The frame buffer is a fixed size, and a `fork` from a very deep stack ends the process. A buffer that grows would need the instrumented code to ask the kernel for more. | experience with real programs |
| 2 | `POSIX_SPAWN_SETSCHEDPARAM` and `SETSCHEDULER` are rejected. | first program that needs them |
| 3 | Whether the size of the main stack should follow `RLIMIT_STACK` instead of being fixed at link time. The kernel sets `__stack_pointer` before `_start`, so this can change without rebuilding binaries. | M3 |

Settled by measurement on 2026-11-28 (`spikes/poll-gate-cost`; extra instructions executed, on rewritten v1 binaries, macOS arm64):

- **Loop polls use engine safepoints (M0-20); compiled-in polls (M0-10) and `SIGNAL_POLLS` are dropped.** Compiled-in polls cost +15.1% on busybox (+24.7% worst) and +1.5% on Python with the flag in memory, +6.6% at a fixed address, +6.0% in an imported global, and +3.8% in a defined global. Calling `__submilli_signal_poll` from the cold slow path of the engine's epoch check (Wasmtime's, when this was measured) leaves the fast path untouched (−4.5% average / +0.4% worst on busybox, +0.6% on Python) with no host frame under the handler. Re-measured on the v2 packages in M5-09 ([10.2](#102-polling-and-engine-safepoints)): under 2% on arm64, but +3.5% on busybox and +7.9% on Python in CPU time on Linux x86-64 (M5-10). Jumping out of a handler back into the very function it interrupted remains limited to sites already covered by a `try_table` ([10.2](#102-polling-and-engine-safepoints)); lifting that limit would need compiler-emitted polls.
- **The gate is accepted as specified.** It costs 1.2% on busybox on average, 9% on `sort`, where nearly all the work is comparison callbacks, and 2.2% on Python. If that ever matters, the engine could inline the gates.
