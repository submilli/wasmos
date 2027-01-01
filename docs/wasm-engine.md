# The Wasm engine

Status: written 2026-12-31 with the first step of the engine (SUB-2931, under SUB-2930), and changed with SUB-2934 (`memory64`, tail calls, the atomic instructions), SUB-2933 (the small proposals: mutable globals, sign extension, saturating conversions, multi-value, extended constants, bulk memory, reference types), SUB-2935 (fixed-width 128-bit SIMD), SUB-2937 (what an embedder needs beyond WebAssembly: bodies that are not Wasm, thread-scoped globals, safepoints, what a trap says of its fault, redirected faults, a memory provider and a limiter, a code cache), and SUB-2936 (exception handling, for references that stay in the function that caught them). What this document describes as built is in `crates/wasm-compile` and `crates/wasm-engine` and is tested; what it describes as left room for is marked so. `wasmos-vm` does not use the engine yet: it runs on Wasmtime until the engine has what the kernel needs. This document is changed by the issue that changes the engine, not reviewed ahead of it.

| Topic | Section |
|---|---|
| What the engine is, and is not | [1](#1-what-it-is) |
| The module model, and what a module has beyond WebAssembly | [2](#2-the-module-model) |
| The contract between compiled code and the runtime | [3](#3-the-contract) |
| The embedding API, stores and handles | [4](#4-the-embedding-api) |
| Compiling, linking, publishing code; the code cache; bodies that are not Wasm | [5](#5-from-a-binary-to-code-that-runs) |
| Threads | [6](#6-threads) |
| Traps and exceptions | [7](#7-traps) |
| Where `unsafe` is | [8](#8-unsafe) |
| Tests: the specification's suite, upstream, traps | [9](#9-tests) |
| The crates and their boundaries | [10](#10-the-crates) |
| What is left room for | [11](#11-what-is-left-room-for) |
| Hosts | [12](#12-hosts) |

---

## 1. What it is

A WebAssembly engine of our own: it validates a module, compiles it with Cranelift, and runs it. It is small because it does one thing in one way. There is one compiler and no interpreter, one way to lay a memory out, one calling convention, and no component model, no WASI, no async runtime and no pooling allocator.

It knows nothing of WasmOS. Its names are the specification's (`Module`, `Instance`, `Memory`, `Trap`), and it depends on no other crate of this workspace. What WasmOS needs from an engine that WebAssembly does not have is asked of it through its API, as things any embedder could want: a function whose body is not Wasm, a global with a value for each thread, a thread that can be made to yield, poll or stop, a trap that says where the thread was, a memory the embedder provides, a compiled module in a file. Each is a mechanism an embedder switches on (§2.1), and none has a name of WasmOS's. A module with none switched on is compiled and run exactly as before: the specification's suite is run both ways (§9.1).

Two properties are in it from the start, because they cannot be added later without changing everything:

- **Compiled code runs on a stack of the engine's own.** A call into a module can be suspended from inside a host function and resumed later, by any host thread. That is what lets one host thread run many guests, and a guest block without a host thread blocking.
- **Nothing assumes one host thread.** A store is not an exclusive borrow. Two threads of one store may run at the same time on two host threads; whether they do is the embedder's choice.

What it runs is WebAssembly 1.0 (the MVP), the seven small proposals of SUB-2933 (mutable globals, sign extension, non-trapping float-to-int conversions, multi-value, extended constants, bulk memory, and reference types), `memory64` (memories and tables indexed by `i64`, §3.4), tail calls (§3.3), the atomic instructions of the threads proposal (§3.4), fixed-width 128-bit SIMD (SUB-2935), and exception handling in its `exnref` form (tags, `throw`, `throw_ref`, `try_table`; §7.6), of which it has the part where a reference to an exception stays in the function that caught it (§2.3). Every other proposal (including relaxed SIMD and the older exception instructions `try`, `catch`, `rethrow` and `delegate`) is off, and a module that uses one is refused when it is compiled. So is a memory declared `shared`, which is the other half of the threads proposal and waits for SUB-2939.

## 2. The module model

`ModuleDesc` (`crates/wasm-compile/src/module.rs`) is what a module declares, in the index spaces of the specification: imports come first in each space, then what the module defines.

| Part | What is kept |
|---|---|
| types | every function type, in order |
| imports | module name, name, and what is imported (function by type index, table, memory, global, tag by type index) |
| functions | the type index of each, imported ones first |
| tables, memories, globals | the type of each, imported ones first; for a defined global its initialiser |
| tags | the type index of each, imported ones first: a function type without results, whose parameters are the values an exception with the tag carries |
| exports | name, kind, index |
| start | the function's index, if there is one |
| element and data segments | active, passive, or declarative; the table or memory and offset expression when active; function indices, constant expressions, or bytes |

A constant expression (`ConstExpr`) is a sequence of `ConstOp` instructions: the four numeric constants, `v128.const`, `global.get` of an immutable global, `ref.null`, `ref.func`, and `i32`/`i64` `add`/`sub`/`mul` (extended constants).

One thing is derived: the set of **escaping functions**, those named by an export, the start function, a global initializer, or any element segment (active, passive, or declarative). Only they can be called through a reference or from outside, so only they get a function record (§3.3).

### 2.1 What a module has beyond WebAssembly

`ModuleDesc::extensions` (`Extensions`) is everything a module can have that the specification does not, and it is empty unless an embedder asked:

| Extension | What it says | Section |
|---|---|---|
| `thread_globals` | which of the module's mutable globals, imported or defined, have a value for each thread | §3.8 |
| `poll` | the function compiled code calls at a safepoint when a poll was asked for | §3.7 |
| `unpolled` | the functions whose entry runs no poll | §3.7 |

For a Wasm binary the embedder names them in `ModuleOptions` (`options.rs`): every mutable global the module defines, imported globals by module and name, the poll by the name of an export or of an imported function, the unpolled functions by export name. A name the module does not have asks for nothing, and a poll that is not of type `[] -> []` is none; only an immutable global named as thread-scoped is an error. Everything else an embedder switches on is the engine's (`Config`) or a store's (`StoreOptions`), and is listed where it is described: safepoints and the safepoint page (§3.7), what a trap captures (§7.4), source locations (§7.4), the cap on nested entries (§6.6), a memory provider and a limiter (§4.6).

Extensions are part of what is compiled. They are decided when the module is compiled, not when it is instantiated, because compiled code differs: a thread-scoped global is read from another place. The issue had the embedder say which globals are thread-scoped for an instance; it says so for the module, and every instance of it is the same.

### 2.2 Where a description comes from

From a Wasm binary, by the parser (`parse.rs`), which fills a `ModuleDesc` in and after which nothing reads the binary. Or from the embedder, which makes the structure itself and gives the bodies of its functions some other way (§5.5). A description the embedder made is as untrusted as a binary: `ModuleDesc::validate` (`validate.rs`) checks what the parser's validator would have (the imports against the index spaces and their counts, every type index, the limits, at most one memory, the type of every constant expression, exports that are unique, the start function's type, that a tag's type has no results, the segments, the restriction of §2.3, and that the extensions name mutable globals and a poll of the right type), and a description that fails is a `CompileError`.

A function type has an identifier that is the same across the whole engine: `Engine` interns every type it compiles (`engine.rs`). An indirect call compares two identifiers and nothing else, and so works between modules.

### 2.3 References to exceptions

The engine has exception handling with one restriction: **a reference to an exception (`exnref`) may be the type of a local, and of a block's parameters and results, and of nothing else.** A module that has one in a global, a table (or an element segment), the parameters or results of a function it defines or imports, or the parameters of a tag is refused when it is compiled, with an error of its own kind, `CompileError::ExceptionEscapes`, that names the place. `ModuleDesc::restriction` (`validate.rs`) is the check, for a binary and for a description an embedder made; for a binary it is reported only after everything else was validated, so a module that is invalid is invalid, whatever else it is. A function type that is only the type of a block may have one. What an embedder makes is held to the same: `Global::new`, `Table::new`, `Tag::new` and `Func::new` refuse such a type with the same error.

So a reference never leaves the function that caught it: it cannot be passed, returned, stored or thrown as a value. That is what lets the engine keep exceptions without counting references, without stack maps and without a collector (§7.6): an exception is needed for as long as the frame that caught it is there, and a frame is an address on the thread's stack.

It is what compilers need. `setjmp` and `longjmp`, and C++ exceptions, compile to `try_table` with a reference caught into a local and thrown again at the end of the function (a cleanup that goes on unwinding), and to clauses that take a tag's values. Checked on binaries of the toolchain the engine is for: a `busybox` and a `longjmp` test, which are C (8 functions and 1 hold a reference, in a local and as a block's result), and a C++ program with destructors, nested handlers, a rethrow, `std::exception_ptr` and a `longjmp`, at `-O0` and `-O2` (13 functions and 11; up to 11 such locals in one; block results of `exnref` and of `i64 exnref`, the latter through a function type that is only a block's). All four compile, and none has a reference anywhere else. The rest of the proposal is SUB-2940 (§11).

## 3. The contract

Compiled code and the runtime are written by two crates, and agree on what is where through one file, `crates/wasm-compile/src/layout.rs`. The compiler reads an offset from it when it writes a load, and the runtime reads the same offset when it fills a context in.

### 3.1 The calling convention

A compiled function is

```
fn(instance context, thread context, parameters... [, return_area]) -> result?
```

in Cranelift's `Tail` convention on every host. The convention is an internal one, so it is the same whatever the host's own is, and it is the one in which `return_call` is a jump. Both contexts are addresses. Functions with zero or one result return in registers; because Cranelift's `Tail` convention does not spill excess return values to the stack, any function with more than one result takes a caller-provided `return_area` pointer (an array of `VALUE_SLOT`-byte slots) as its final parameter and returns nothing in registers. A multi-value tail call forwards its own `return_area` pointer directly without allocating a new frame. Every function of every module has this shape, imported functions and host functions included, so a call never has to know what it is calling.

The host never calls such a function directly and is never called by one directly. Between the two conventions are trampolines (§3.5).

### 3.2 The thread context

One per `Thread`, an array of 8-byte words. Compiled code knows the first nine:

| Offset | Word | Use |
|---|---|---|
| 0 | stack limit | The lowest address the stack pointer may go to. Every function compares against it on entry, and traps with `StackExhausted` below it. |
| 8 | fuel | Reserved: a counter that nothing reads yet (§11). |
| 16 | entry stack pointer | Of the innermost call from the host into compiled code. |
| 24 | entry frame pointer | Of the same call. |
| 32 | entry program counter | Where that call continues if the code it called traps. |
| 40 | epoch address | The address of the engine's epoch counter (§3.7). The same for every thread of the engine, and never changes. |
| 48 | deadline | The epoch at which the thread stops at a safepoint: all ones for never, zero while something is asked of the thread (§3.7). |
| 56 | globals | The address of the thread's block of thread-scoped globals (§3.8). Never changes. |
| 64 | safepoint page | The address of the thread's safepoint page, or zero if threads have none (§3.7). Never changes. |

The thread context is the parameter Cranelift is told is the `VMContext`, which is what lets its prologue load the stack limit from offset 0. The runtime keeps more after these words (`ThreadState` in `thread_state.rs` is `#[repr(C)]` and starts with them).

The three entry words are a stack: an entry trampoline saves the old values in its own frame, writes its own, and puts the old ones back when the call returns or traps. So a host function that calls back into a module nests correctly, and a trap always unwinds to the innermost entry.

### 3.3 The instance context

One per instance, an array whose shape `InstanceLayout` computes from the module:

| Part | Entry | Holds |
|---|---|---|
| header | 16 bytes | the address of the runtime's table of builtins; a word the runtime keeps for itself |
| type identifiers | 8 bytes each | the engine-wide identifier of each type of the module |
| imported functions | 24 bytes | the code address, the context to call it with, and the function record address |
| tables | 16 bytes | the address of element 0, the address of the length word |
| memories | 16 bytes | the address of byte 0, the address of the length word (in bytes) |
| imported globals | 8 bytes | the address of the global's cell |
| defined globals | 16 bytes | the cell itself |
| function records | 32 bytes | one per escaping function |
| tags | 8 bytes | the identity of each tag of the module, imported ones first (§7.6) |

A **global** is a 16-byte cell, aligned to 16, so that a 128-bit value will fit without the layout changing. A global the module defines is in its context; an imported one is reached through its address, which is the cell in the exporting instance or one the embedder made. A thread-scoped global has no cell in any instance: the same word of the context holds where its cell is in a thread's block (§3.8).

A **function record** is what a function reference is the address of: code address, context, type identifier. A table element is such an address, or 0 for none. `call_indirect` compares the index (of 32 or 64 bits, as the table's type says, and never cut to fewer) with the table's length (`UndefinedElement`), loads the element and tests it for 0 (`UninitializedElement`), compares the record's type identifier with the one the instance has for the type it expects (`IndirectCallTypeMismatch`), and calls the record's code with the record's context. A host function has a record of the same shape, whose code is a host trampoline and whose context is the host function itself.

The length of a table or a memory is not in the context but behind an address in it, because a table or memory can be shared by instances and its length is one fact. A table reserves virtual address space up to its maximum (capped at `MAX_ELEMENTS`), so its base address never moves when `table.grow` commits additional pages and publishes the new length atomically.

A **tail call** (`return_call`, `return_call_indirect`) is the same call with Cranelift's `return_call` in place of `call`: the callee takes the caller's frame and returns to the caller's caller. Because every function has the one shape of §3.1, the callee can be anything a call can go to (a function of the module, of another instance with that instance's context, a host function's trampoline), and a callee with more arguments than its caller takes the room for them and gives it back. A chain of tail calls is therefore as deep as one call: `tail_calls.rs` runs chains of millions in a stack that holds a few thousand frames, and finds the stack limit exactly where it is without them. Nothing else had to change. The stack limit is compared in the callee's prologue like in any function; the checks of a table element are made by the function that makes the tail call, before it gives its frame up, so they trap in it; and a trap does not walk frames (§3.5), so it does not care which are gone.

The **builtins** (`layout::builtin`) are `memory.grow`, `memory.copy`, `memory.fill`, `memory.init`, `data.drop`, `table.grow`, `table.fill`, `table.copy`, `table.init`, `elem.drop`, the slow half of a safepoint (§3.7), and the three of exceptions (§7.6): making one, saying that a frame holds a reference to one, and leaving a frame with one. Builtins are called in the host's C convention through the table the header points at, with the two contexts as their first arguments. The bulk memory helpers check a range against the memory's length before they touch it, so they never fault in host code, and touch a memory the embedder provides only through its provider (§4.6). Builtins that can trap return a non-zero status and compiled code traps immediately after.

### 3.4 Memory

There is one strategy. A memory is a **reservation** of address space that never moves, then a **guard** that is never accessible. Of the reservation, what is within the memory's current length can be read and written and the rest cannot. Growing makes more of it accessible and changes the length word; the base stays, so compiled code loads it once per function and nothing has to be told when a memory grows.

| Index | Reservation | Guard |
|---|---|---|
| `i32` | 4 GiB, which is everything the index can name | `Config::memory_guard`, by default 4 GiB + 64 KiB |
| `i64` | `Config::memory64_reservation`, by default 16 GiB; a power of two | the same |

A memory indexed by `i64` can grow to its reservation and no further, whatever maximum it declares: `memory.grow` past it answers -1, as for any memory the host has no room for, and a module whose memory starts larger than the reservation is not instantiated (`Error::Resource`). The reservation is one number for the engine, not one per memory, so that a memory made by one module or by the embedder is one that any module of the engine can import.

**Every access goes through one function**, `FuncEnv::address` in `crates/wasm-compile/src/translate/env.rs`: it is given the memory, the index, the constant offset and the size of the access, and returns the address. There is no other way to make an address of guest memory in the translator, and an architecture guard checks that the loads, the stores and the atomic operations use what it returns (§10). This is the sandbox, and everything a later issue adds about memory (a shared memory, pages the embedder has protected, a memory that moves) goes into this function.

It has two forms, and chooses by the offset:

- **`offset + size` is within the guard: nothing is compared with the memory's length.** The index is extended with zeros to 64 bits. An `i32` index cannot name a byte past its 4 GiB. An `i64` index can name anything, so it is compared with the reservation and **clamped**: `index > reservation ? reservation + pad : index`, where `pad` is a constant smaller than the access, and 0 unless the offset is not a multiple of the access's size (below). Then base, index and offset are added. Whatever the index was, the access now lies inside the reservation or the guard (with a pad, this form is taken only if `offset + size + pad` is within the guard), so one past the memory's length lands on a page that is not accessible, the processor faults, and the fault is a trap (§7.2). The clamp depends on the index, and on the offset only where that is not a multiple of the access's size, so the compiler makes it once for the accesses to the aligned fields of one structure, and the offset is folded into each instruction's address. This is the check of our Wasmtime fork (`bounds_checks.rs`, the case of a memory that does not move and has a reservation). As there, the clamp is a conditional move that speculation cannot skip (`select_spectre_guard`), so the access is bounded speculatively as well.
- **Otherwise the access is compared with the memory's length first**, and the trap is explicit: `index + offset + size > length`. For an `i64` index the sum can pass 2^64, and each addition traps if it does, so an index cannot bring the sum back around to the start of the memory. This is also the form a memory that could move, or had no reservation, would take: it assumes nothing but the length.

With the defaults the first form is every access whose offset is below 4 GiB, which in practice is every access.

**What the first form assumes of a memory** is the `MemoryPlan` (`layout.rs`), and it is checked where a memory is given to the engine, not in compiled code:

1. The reservation is exactly the one the plan says for the memory's index type. Compiled code clamps to that number.
2. It is a power of two of at least 64 KiB (4 GiB for `i32`). Its end is then a page boundary on every host, which is where the guard has to start.
3. The guard after it is at least `Config::memory_guard`, the largest `offset + size` that compiled code leaves to it.
4. Nothing in the reservation past the memory's length, and nothing in the guard, is accessible; and the memory never moves.

`Engine::new` refuses a configuration whose plan is not one (1 to 3; `Error::Arguments`), before anything is compiled. `MemoryData::new`, the one place a memory is made, asks `MemoryPlan::admits` about the mapping it is about to make, so a memory that compiled code could be wrong about does not exist; a memory that comes from the embedder's provider (§4.6) is asked there too, about the layout the provider says it has, and is refused if the plan does not admit it. 4 is what a `Mapping` is, and for a provider's memory the provider's promise.

A store across the end of a memory has to write nothing. The engine relies on the processor for that: the end of a memory is a page boundary, and a store that crosses into a page that is not accessible faults before any byte is written. That holds on x86-64. The arm64 architecture allows a processor to have written the bytes of the accessible page when it faults on the other; the processors the engine was run on (Apple's, and the Linux arm64 runner of CI) do not, upstream's translator relies on the same, and `traps.rs`, `bounds.rs` and `memory_trap.wast` test it on each host. If a processor is found that does write them, the fix is a probe of the store's last byte before the store, in the one function above.

**The atomic instructions** of the threads proposal (`translate/atomics.rs`) are the host's atomic operations: a load, a store, a read-modify-write and a compare-exchange of 1, 2, 4 or 8 bytes, sequentially consistent, and `atomic.fence` a full barrier. They are the same on any memory: nothing about them needs the memory to be declared shared, and two threads of a store that use them on one memory get what the instructions promise (`atomics.rs` counts with them from eight host threads). An atomic access has one more check than another: its address has to be a multiple of its size, or it traps with `UnalignedAtomic`. That is tested first, on the index and the low bits of the offset, as the specification orders it; then the address is made by `FuncEnv::address` like any other. Being aligned, an atomic access never crosses a page.

The address has to stay aligned when the index is clamped, and that is what the `pad` of the clamp is for. The test says that the index and the offset are a multiple of the size together; if the offset is not one by itself, neither is the index, and the reservation, which is one, in the index's place would give an address that is not aligned. `pad` is what brings the offset up to the next multiple of the size (for 2, 4 and 8 bytes), so the clamped address is aligned as the one it replaces was. On arm64 an atomic instruction at an address that is not aligned raises an alignment fault before the fault of the page, and Windows reports that one without an address (`STATUS_DATATYPE_MISALIGNMENT`), which the engine cannot make a trap of. The pad is given to every access of those sizes, atomic or not, since it costs nothing where it is not needed. `bounds.rs` makes such accesses on every host.

A memory declared `shared` is refused when a module is compiled, so every memory is one that is not shared, and of such a memory the specification says: `memory.atomic.wait32` and `wait64` trap (`ExpectedSharedMemory`), since nothing could wake them, and `memory.atomic.notify` wakes nobody and returns 0. Both look at their address first, as an access of 4 or 8 bytes there would, and trap like one if it is not aligned or outside the memory. Shared memories, and a `wait` that blocks, are SUB-2939.

The host reads and writes a memory through `Memory::read` and `Memory::write`, which check the range against the length and copy. The engine hands out no slice of guest memory: with more than one thread there is no moment at which a `&mut [u8]` of it would be true.

Spectre: a bounds check that is a fault needs no mitigation, and the clamp of an `i64` index is one. The explicit comparison with a memory's length and the table bounds check are not hardened against speculation; §11 says where that would go.

### 3.5 Trampolines

Two per function type, compiled once by the engine the first time the type is called or given to a host function (`crates/wasm-compile/src/trampoline.rs`).

The **entry trampoline** is what the host calls:

```
fn(code, context, thread context, values) -> status        (the host's C convention)
```

`values` is an array of 16-byte slots, arguments in and results out. It saves the three entry words of the thread context, writes its own stack pointer, frame pointer and the address of its trap handler block, loads the arguments, calls `code`, stores the results and returns 0. The call is a Cranelift `try_call`, and the address it records is that of the handler block: when a trap is taken, the thread is made to continue there with the stack pointer and frame pointer of this frame, and the trampoline puts the entry words back and returns 1.

The **host trampoline** is the code of a host function's record. Compiled code calls it like any function. It stores the arguments into an array on its own frame and calls the shim the host function's context names:

```
fn(host function, thread context, values, frame pointer) -> status        (the host's C convention)
```

If the status is not 0, the host function returned an error or panicked, and the trampoline executes a trap with the code `Host`. From there it is a trap like any other: the thread unwinds to the entry trampoline, and the runtime finds the error (or the panic, which it resumes on the embedder's side) where the shim left it in the thread. The frame pointer is the trampoline's own, and is what the shim needs if the error is an exception: that one is thrown from the trampoline's frame, to whoever called the host function (§7.6).

No frame of compiled code is ever unwound by the host's unwinder, and no Rust frame is ever skipped by a trap or by an exception: a trap goes from compiled code to the entry trampoline with only compiled frames and host trampolines between, and an exception goes to a handler of compiled code or to the entry trampoline the same way.

### 3.6 How a trap is recognised

Compiled code traps by faulting, at an address the compiler recorded. There are three kinds of site, and Cranelift records the program counter of each with its trap code:

- an instruction that is not one (`ud2`, `udf`), reached by a branch: `unreachable`, a failed check of a table index, a type, a stack limit, a conversion;
- an access to memory that may be out of bounds;
- a division on x86-64, which faults on a zero divisor by itself.

The compiler returns the sites with the code (`Code::traps`). When code is published, its sites go into a process-wide table by address. A fault whose program counter is in that table is a trap; any other fault is not the engine's, and is passed on. §7 has the handler.

### 3.7 Safepoints

A safepoint is a place where compiled code can be asked something: the start of every function and the start of every loop's body. Every path through compiled code that does not end reaches one again and again. The translator calls `FuncEnv::safepoint` (`translate/env/state.rs`) at each. With `Config::safepoints` off, which is the default, that function emits nothing, and the only check there is, the stack limit, is in the prologue. With it on, a safepoint is:

```
epoch    = load [load thread.epoch_address]      ; the address is loaded once per function
deadline = load thread.deadline
if epoch >= deadline: slow
```

Two loads and a compare, with everything else out of line in a block marked cold. (The issue asks for a load and a compare. A deadline that is compared with a counter every thread shares needs the counter, which is a second load; the design with one word per thread, which some other host thread decrements, needs a registry of threads and a lock in the ticker. The second load is of a line every thread reads and only the ticker writes.)

The **epoch** is a counter of the engine (`Engine::increment_epoch`), which an embedder advances from a timer. A thread's **deadline** is an epoch (`Thread::yield_after(Some(ticks))`, or `None` for never, which is how a thread starts). The deadline word holds it, except while something is asked of the thread, when it holds zero, so that the one comparison finds both.

The **slow half** is a builtin (`ThreadState::at_safepoint` in `safepoint.rs`), which answers what compiled code does next:

| What was asked | What happens |
|---|---|
| a trap (`ThreadHandle::request_trap`) | The call ends with the trap `Interrupted`. |
| the deadline passed, or a yield (`ThreadHandle::request_yield`) | The thread switches off its stack inside the builtin, and `start` or `resume` returns `Progress::Yielded`. Resumed, on any host thread, it goes on where it was. A deadline is for once: after it fired the thread has none until the embedder sets the next. |
| a poll (`ThreadHandle::request_poll`) | Compiled code runs the poll action of the function it is in: a call of the module's poll function (`Extensions::poll`, named by the embedder, §2.1), or for a body that takes the poll itself a jump to a block of its own (§5.5). |

A `ThreadHandle` is how another host thread asks; it holds nothing alive. Whoever asks sets a flag and then zeroes the deadline word; the thread, at a safepoint, puts its deadline back into the word and then takes the flags. In either order of the two a request is seen: at worst a safepoint finds the word zero and no flag, and goes on.

A poll is a call like any other. Inside a `try_table` it has that `try_table`'s handler (§7.6), so a poll function that throws is caught by the code that was running when the poll was asked for: that is how a program leaves a loop from a function that was called at the embedder's request (`exceptions.rs`).

The poll function does not poll itself, and a function named `unpolled` runs no poll at its entry (its loops do): that is for the functions that run before a thread is ready for one. A poll that is asked for where nothing can run it (a module without a poll function, an unpolled entry) is not lost and not an error: it stays asked, and every safepoint takes the slow half until one can run it.

**A safepoint by a fault.** A body given as machine code (§5.5) need not compare anything. With `Config::safepoint_page`, every thread has a page whose address is in its context, which can be read unless something is asked of the thread (a poll, a yield, a trap; not a deadline, which only the comparison finds). Such code reads the page where it wants a safepoint, lists that instruction as a redirected fault (§7.5), and in the stub the fault goes to calls the slow half, which makes the page readable again before it looks at what was asked. `tests/faults.rs` does exactly this.

Fuel (§11) would be one more check at the same places.

### 3.8 Thread-scoped globals

A thread-scoped global has a value for each thread of its store, not one for the instance. Compiled code reads it from the thread it runs on: the word of the instance context that would hold the global's cell (or, for an import, the cell's address) holds the **offset** of the global's cell in a thread's block, and the address of the block is a word of the thread context (§3.2). An access is two more loads than one of an ordinary global, both of words that never change, and a switch between threads writes nothing.

Which globals are thread-scoped is the embedder's to say: mutable globals of a module (`Extensions::thread_globals`, §2.1), and globals it defines for a store itself (`Global::new_thread_scoped`). A store gives each a place in the block, the same for every thread; a block has room for `Config::thread_globals` of them (4096 by default), as address space that is committed as it is used. An import has to agree: a module that reads an import from the thread can be given only a thread-scoped global, and one that reads a cell only an ordinary one (`Error::Link` otherwise), because the two are read differently.

A thread starts with each global's **initial value**: the initialiser of the module that defines it, or what the embedder gave. A global that is made while threads live is written into each of their blocks at once, so a thread made before a module was instantiated finds its globals initialised. The embedder sets a thread's values before it first runs and reads them after it stops (`Thread::global`, `Thread::set_global`, `Caller::global`, `Caller::set_global`), or copies all of them from another thread (`Thread::copy_globals_from`). `Global::get` and `Global::set` on such a global are the initial value: what a thread made from now on starts with. A start function runs on the thread the module was instantiated on, and what it writes to such a global is that thread's.

**The one place this differs from instances of their own.** If every thread had an instance of its own, a function reference would carry its instance, and a call through a table would run on the values of the thread whose instance the function is of. Here there is one instance: a function reference in a shared table runs on the values of the thread that calls it. `thread_globals.rs` has two threads call the same table element and read different values.

## 4. The embedding API

`crates/wasm-engine/src/lib.rs`. Everything is `Send` and `Sync` except `Thread` and `Caller`, which are `Send`: one host thread uses a thread at a time, and any host thread may be the next.

### 4.1 `Engine` and `Module`

`Engine::new(&Config)` makes a compiler for the host's processor and the tables an engine shares: interned types and their trampolines. `Config` is the memory guard and the reservation of a memory indexed by `i64` (§3.4), the size of a thread's stack and how much of it is kept for the host (§6.2), `baseline`, which compiles for the least processor of the architecture and exists so that tests reach the code an old x86-64 gets, and what an embedder switches on for the whole engine: `safepoints` and `safepoint_page` (§3.7), `thread_globals`, the room of a thread's block (§3.8), `entry_depth` (§6.6), `locations` and `capture` (§7.4).

`Module::new(&engine, bytes)` validates, compiles, links and publishes (§5). `Module::with_options` does the same with the extensions the embedder names (§2.1), `Module::from_desc` compiles a module that is described by a structure (§5.5), and `Module::save` and `Module::load` are the code cache (§5.4). `Module::id()` is a number no other module of the process has, which a frame of a trap names its module by. A `Module` is the code at an address, shared by every instance of it in every store of the engine, and freed when the last of them is gone. `imports()` and `exports()` give names and types.

### 4.2 Values and types

`Val` is `I32`, `I64`, `F32`, `F64`, `V128(u128)`, `FuncRef(Option<Func>)`, `ExternRef(Option<ExternRef>)`, and `ExnRef`; a float is carried as its bits, so a NaN goes through the host unchanged, a `v128` is carried as its 128 little-endian bits, and `ExternRef` is an opaque non-zero 64-bit word with no allocation or collector. `ExnRef` is the null reference to an exception and there is no other: no embedder is ever given a reference (§2.3), and what it is given of an exception is an `Exception` (§7.6). The variant is there so that every value type has a value. `FuncType`, `TableType`, `MemoryType`, `GlobalType`, `Limits`, `RefType` are the specification's. A table's or a memory's type has its limits, as 64-bit numbers, and the type of its index (`AddrType`: `I32` or `I64`); `Memory::size` and `grow`, and `Table::size`, `grow`, `get` and `set`, count in 64 bits for both.

### 4.3 `Store` and handles

A `Store` owns everything that is instantiated in it: instances, the functions, tables, memories and globals they define, and those the embedder makes (`Func::new`, `Memory::new`, ...). It is cheap to clone and every clone is the same store. It is not an exclusive borrow: every method of the API takes `&Store`, and the objects of a store are reached under a lock that is held only while one is looked up, never while code runs. `Store::with(&engine, StoreOptions)` makes one whose memories are the embedder's or whose allocations the embedder decides (§4.6).

Compiled code holds addresses: of a memory's first byte, of a function record, of a global's cell. None is counted. They are valid for one reason: **a store frees nothing while it lives**, and code runs only on a `Thread`, which holds its store. When the last clone of a store and its last thread are dropped, everything in it is freed together: the memories' reservations, the contexts, and each module's code if no other store uses the module.

What the embedder holds is a **handle**: `Func`, `Table`, `Memory`, `Global`, `Tag`, `Instance`. A handle is two numbers, the store's and an index into that store's objects of that kind. It is `Copy`, holds nothing alive, and is checked every time it is used: against a store it is not of, it is `Error::WrongStore`. Store numbers come from a counter of the process and are never reused, so a handle cannot be taken for one of a later store. After its store is gone a handle is a number that matches nothing.

A handle to an instance names the instance's context and what it is linked to. A handle to a function names a code address, a context and a record; for a function an instance defines, all three are inside that instance. The same function reached twice (exported, and read from a table) gives the same handle.

**Releasing from a live store** is not built, and the design leaves room for it (§11): a store that releases a module and its instances while it lives, on the embedder's word that nothing refers to them, with the compiled code freed.

- A handle gains a third number, a generation, and each slot of a store has one. Releasing empties the slot and raises its generation, so every handle to what was released is **stale**: its generation no longer matches, and using it is an error (`Error::Stale`), never a use of what took the slot's place. The check is where `WrongStore` is checked now; nothing else about handles changes.
- What makes a handle stale is therefore exactly the release of the object it names: the instance itself, and with it every function and global the instance defines (their slots name the instance) and every table and memory it defines and does not export to an instance that stays.
- What a handle cannot protect is an address in compiled code. A function of a released instance may be in a table that stays, or imported by an instance that stays; a thread may be suspended in its code. The engine can find some of these by looking (every element of a table that stays is an address, and a record of a released instance lies inside that instance's context, as `InstanceData::holds` already tests; a suspended thread knows which entry it is in), and release will refuse on what it finds. The rest is the embedder's word, as the issue says: a host function that kept a handle finds it stale; a raw address is not the embedder's to hold.
- Instances that refer to each other are released together, as one call.
- The code of a module is freed when the last instance of it in any store is released and the embedder's last `Module` is dropped, as now; its trap sites leave the process's table first (§5.3).

### 4.4 Instantiation

`Instance::new(&store, &module, imports, &mut thread)`, with the imports in the module's order. The steps are the specification's, and a failure leaves the store as it was up to the step that can no longer be undone:

1. Each import is matched by kind and type: a function by its type identifier, a table by its element type, index type and limits, a memory by its index type and limits (at least as large now, and bounded at least as tightly), a global by type and mutability, a tag by its type, which has to be the same. A mismatch is `Error::Link`.
2. Tables and memories the module defines are made, the context is filled in (with function records written before evaluating defined global initializers), element segments are evaluated, and each tag the module defines becomes a new tag of the store.
3. The instance is put into the store.
4. Active element segments are applied in order, each dropped after it succeeds (`TableOutOfBounds` traps on an out-of-bounds segment, leaving earlier segments applied), followed by active data segments in order (`MemoryOutOfBounds` traps on an out-of-bounds segment). Declarative element segments start dropped; passive segments stay live until `elem.drop` / `data.drop`.
5. The start function runs, on the thread that was given. If it traps the error is the trap, and the instance stays in the store, because its functions may already be in a table another instance uses.

### 4.5 Host functions and `Caller`

`Func::new(&store, ty, |caller, args, results| ...)`. The closure is `Send + Sync`: it can be called on any host thread, by two threads at once. It is given the **calling thread** as a `Caller`:

- `caller.store()`, to reach memories and other objects by handle;
- `caller.call(func, args)`, to call back into a module on the same thread and stack;
- `caller.suspend()`, to give the host thread back (§6.3).

- `caller.instantiate(&module, imports)`, to add a module to the store while it runs, with its start function on this thread (§5.5);
- `caller.global` and `set_global` for the thread's values of thread-scoped globals (§3.8), `caller.yield_after` and `caller.handle()` (§3.7).

It returns `Ok(())`, a `Trap` of its own, or any error (`Error::host`), which comes out of the outermost `Thread::call` as it is. An `Error::Exception` it returns is the exception: it is thrown where the host function was called, and the code that called it can catch it (§7.6). A panic in it is caught at the boundary, carried past the compiled frames as a trap, and resumed on the embedder's side.

### 4.6 What an embedder takes over from a store

`StoreOptions` (`provider.rs`) has two traits, both optional.

**`MemoryProvider`: who provides a memory.** `new_memory(type, layout)` is asked for every memory of the store, a module's and one the embedder makes, with the layout compiled code assumes (the reservation and the guard of §3.4), and answers a `LinearMemory`: its base, its reservation and guard, its length, and how to grow it. `MemoryData::new` asks `MemoryPlan::admits` about what it was given, and refuses a memory of another layout (`Error::Arguments`): that check is the engine's, and what it cannot check (that nothing past the length is accessible, that the memory never moves) is the provider's promise.

Compiled code reads and writes such a memory directly, as any memory. **The engine never does, except through the provider**: `memory.copy`, `memory.fill`, `memory.init`, a data segment and `Memory::read` and `write` call `LinearMemory::read`, `write`, `fill` and `copy_within`, each of which answers whether the whole range may be touched. So a provider that protects pages inside a memory, or takes a lock around an access, decides what the engine's own accesses see; a range it refuses is `MemoryOutOfBounds` in a bulk instruction and an error from the API. `memory.grow` asks `grow_to`, and the length word compiled code reads is changed after the provider has grown.

**`Limiter`: who is asked before the engine allocates for a store.** `allow(what, bytes)` for an instance (its context and what it keeps of its segments), a table at the length it starts with, a table's growth, and a thread's stack. A refusal is `Error::Resource`, or for a table that grows the -1 of `table.grow`. A store frees nothing while it lives but a thread's stack, so what was allowed is given back (`release`) in two places: a stack with its thread, everything else with the store; and at once for what then was not made (an instance whose table was refused). Memories are not the limiter's: whoever wants to bound them provides them.

## 5. From a binary to code that runs

### 5.1 Validate and translate

`wasmparser` parses and validates, with the features of `parse::FEATURES`: the MVP, `MUTABLE_GLOBAL`, `SIGN_EXTENSION`, `SATURATING_FLOAT_TO_INT`, `MULTI_VALUE`, `EXTENDED_CONST`, `BULK_MEMORY`, `REFERENCE_TYPES`, `MEMORY64`, `TAIL_CALL`, `THREADS`, `SIMD` and `EXCEPTIONS`, and every other proposal off (including `RELAXED_SIMD` and `LEGACY_EXCEPTIONS`). Three things the parser then accepts are refused by hand: a compact group of imports and a memory declared `shared` (which `THREADS` brings with the atomic instructions), because they are of proposals the engine does not have, and a reference to an exception that leaves its function (§2.3).

Each function is validated and translated in one pass, operator by operator: the validator is given the operator, then the translator is. The translator (`crates/wasm-compile/src/translate/`) is upstream's `cranelift-wasm`-style translation, cut to this engine's profile and contract: a stack of SSA values and a stack of control frames (`stack.rs`, `control.rs`), numeric instructions with the traps the specification gives them (`numeric.rs`), memory instructions including SIMD loads and stores (`memory.rs`), the atomic ones (`atomics.rs`), fixed-width 128-bit SIMD (`simd/`: constants, lanes, shuffles, integer and floating-point lane ops, canonicalizing `v128` to `I8X16` at every local, global, call, return, `select`, and block boundary), `throw`, `throw_ref` and `try_table` (`exceptions.rs`, §7.6), and everything that touches the contract in `FuncEnv` (`env.rs`, `env/calls.rs` for calls and tail calls, `env/bulk.rs` for references, tables, and bulk memory, and `env/exceptions.rs` for what compiled code does with an exception): globals, tables, the memory address, the safepoint.

The compile crate has no `unsafe` and never runs what it makes. Its input is untrusted: every size is checked, and an error is a `CompileError`, never a panic.

### 5.2 Compile and link

Functions are compiled in parallel, on as many threads as the host has processors, each worker with a Cranelift context it reuses. The order of the result does not depend on which worker compiled what.

`link.rs` lays the bodies out in one text, in the module's order and at the alignment the processor wants, and resolves the calls between them: a call to a function of the module is a relative call, written once the distance is known. A call to an imported function goes through the instance context and needs no relocation.

On x86-64 a call reaches 2 GiB either way, and a text that needs more is refused (`CompileError::TooLarge`). On arm64 `bl` and `b` reach 128 MiB, and there are programs with more code than that, so a call that goes further goes through a **veneer** (`link/veneers.rs`): four instructions and a distance, 20 bytes, that go on to a target anywhere in the text. They change `x16` and `x17`, which the procedure call standard leaves to a linker for this, and nothing else. Veneers stand in islands between two bodies, or after the last, where nothing falls into them. The text is laid out in one pass: a call waits until its target is placed, and before each body the calls that could not wait until after it are settled, each directly if its target is known to be in reach, through a veneer to the same target if one is in reach, or through a new one. So a text shorter than the reach has no veneer, an island has at most one for each target, and the result depends on the bodies and their order only. An island is never inside a body, so a single body longer than the reach can have a call with no place for a veneer: that is `TooLarge` (SUB-2948).

The linker is ours and not Cranelift's (`TextSectionBuilder`), which does the same for upstream: that one panics where a call cannot be made to reach, and here the input is untrusted; it takes no other reach, which the tests need; and it makes a veneer for each call, not for each target. `Config::force_veneers` sends every call through a veneer, for the tests (§9).

What cannot be resolved without an address is one kind of thing: a **libcall**, a function of the runtime that compiled code calls where the processor has no instruction (rounding, on an x86-64 without SSE4.1). The text holds an 8-byte slot for each, and the artifact lists them (`Code::libcalls`).

The result is an `Artifact`: the module's description, the layout of its context, the text, the offset of each function, the trap sites, and what only some modules have: the calls that have a handler (§7.6), redirections (§7.5) and source locations (§7.4). It is plain data. Nothing in it is an address yet, which is what lets it be stored and loaded again (§5.4).

### 5.3 Publish

`code.rs`: map the text readable and writable, copy it, write the address of each libcall into its slot, make the mapping readable and executable, flush the instruction cache, and only then enter the trap sites into the process's table (§7.2). A page is never writable and executable at once. Dropping a module removes its sites from the table and then unmaps.

The instruction cache matters on arm64: on Linux the engine runs the `dc cvau` / `ic ivau` sequence with `dsb` and `isb` itself, on macOS it calls `sys_icache_invalidate`, on Windows `FlushInstructionCache`.

### 5.4 The code cache

`Module::save(writer)` (or `save_to(path)`) writes a compiled module, and `Module::load(&engine, path)` makes a module of such a file without compiling (`cache.rs`, `serialize.rs`). The file is a header of six 64-bit words (a magic number, the engine's fingerprint, the length of the description, the offset and the length of the text, a sum of the description), the description (`Artifact::encode`: everything of the artifact but its text), zeros up to a multiple of 64 KiB, and the text.

- **The fingerprint** (`Engine::fingerprint`) is a hash of the build of both crates (`build.rs` of each hashes its sources and manifest), the target, every Cranelift setting, and the settings of the engine that change what compiled code is (the memory plan, `baseline`, `safepoints`, `locations`). Settings of the runtime alone (a stack's size, what a trap captures) are not in it. A file with another fingerprint, or that is not such a file at all, is a **miss, not an error**: `load` returns `Ok(None)` and the embedder compiles. A file with the right fingerprint that is cut short or whose description does not match its sum is an error.
- **The text is mapped, not read**, on Linux and macOS: privately, so the addresses of the libcalls are written into the mapping and never reach the file, then made executable. The pages of the text that hold no libcall slot stay shared with the file and with every other process that maps it. The file must not be written while a module of it lives; replace it by renaming a new one over it. On Windows the engine does not map files yet and reads the text into memory of its own; the module is the same, and only the copy is not saved.
- The description is decoded and validated as one an embedder made (§2.2), and the data segments in it are copied out of the file; what is not copied is the code.
- **A file that is loaded is trusted as native code is.** The fingerprint keeps the engine from running code that assumes another layout. It is not a signature: the engine does not and cannot check that the code is what it would have compiled, and whoever can write the file can run anything in the process. Where the files are kept, and who may write there, is the embedder's to decide.

### 5.5 Bodies that are not WebAssembly

`Module::from_desc(&engine, desc, &source)` compiles a module whose description the embedder made (§2.2) and whose function bodies come from a `FunctionSource` (`body.rs`, `jobs.rs`), in parallel like any other. The source is asked for each function twice at most.

**First for finished machine code** (`machine_code`): a buffer, its alignment, its trap sites, its relocations to other functions of the module (`call` and `jmp` on x86-64, `bl` and `b` on arm64, which the linker resolves; on arm64 possibly through a veneer, so a body must not expect `x16` or `x17` to keep its value across such a branch, nor pass anything to the target in them: §5.2), its redirections (§7.5) and its source locations. It is told what it needs to write such code (`MachineCx`): the target and Cranelift's settings for it, the function's signature in the convention of §3.1, the module, the layout of the instance context (where the globals, memories, tables and imported functions are), the memory plan, and whether safepoints are on; the offsets of a thread's context are the constants of `layout::thread`. **The engine does not check such a body; that it is safe is the embedder's to say.** It has to do by itself what a compiled function does for the engine: keep the chain of frame pointers, give every instruction that can fault a trap site, stay above the stack limit, reach a safepoint in every loop, and touch guest memory only inside a memory's reservation and guard.

**Otherwise as Cranelift IR** (`body`), through a `BodyCx`: the builder, positioned after the engine's safepoint of the entry, and a facade that does what a Wasm body can do without saying where anything is:

| | |
|---|---|
| `params`, `return_` | the function's parameters, and returning its results in the convention |
| `heap_addr` | the address of an access to a memory, from `FuncEnv::address` (§3.4), with the flags a load or store of it carries |
| `global_get`, `global_set` | a global, thread-scoped or not |
| `call`, `return_call`, `call_indirect`, `return_call_indirect` | calls, with the checks of an indirect one |
| `loop_header`, `loop_header_with_poll`, `entry_poll` | the safepoint of a loop; for a function that `takes_poll`, the block control goes to when a poll is asked for, at a loop and at the entry |
| `memory_init` | `memory.init` of a passive data segment |
| `trap_unreachable`, `stack_limit`, `set_srcloc` | the `unreachable` trap, the thread's stack limit, the source location of what is built next (§7.4) |

A source that builds IR has the builder, so it is as trusted as one that gives machine code; the facade is there so that it need not know the layout, and so that an access it makes through `heap_addr` is bounded by the same function as every other. A body whose blocks do not all end, or that calls with the wrong number of arguments, is a `CompileError::Body`.

**At run time.** Nothing above needs the store to be idle. A host function can compile a module (`Module::from_desc` or `Module::new`) and add it to the store it was called from with `Caller::instantiate`, which runs the start function on the calling thread; the instance's functions are the store's from then on. That is how code that was generated while a program runs becomes code of its store (`custom_bodies.rs`).

## 6. Threads

### 6.1 What a thread is

A `Thread` is a stack and a thread context. It belongs to one store, and runs any function of that store. It is not a host thread: it is run *by* a host thread, for as long as a call lasts or until the call suspends.

### 6.2 The stack

Each thread has its own (`crates/wasm-engine/src/stack/`), of `Config::stack_size` (2 MiB by default), made when the thread first runs.

- On Linux and macOS it is a mapping with a guard below it, and the switch is a few instructions that exchange the callee-saved registers and the stack pointer (`stack/x86_64.rs`, `stack/aarch64.rs`).
- On Windows a stack has to be one the system knows: it keeps the bounds of the running stack in the thread's block and checks them to unwind and to dispatch an exception. So a stack is a fiber, and the system switches (`stack/windows.rs`).

The **stack limit** in the thread context is the stack's low end plus `Config::host_stack` (512 KiB by default, at least 64 KiB). Compiled code never goes below it: the prologue of every function compares, and traps with `StackExhausted`. What is left below is what a host function has to run in when it is called at the deepest point, and what the fault handler runs in. A trap, not a guard page, is how a stack ends; the guard is for a host function that uses more than it was left.

Every entry into compiled code on a thread (a call, a host function calling back, a start function) is on the same stack and under the same limit, so recursion through the host is bounded like any other.

### 6.3 Calling, suspending, resuming

```
thread.call(func, args) -> Result<Vec<Val>, Error>          run to the end
thread.start(func, args) -> Result<Progress, Error>         run until it returns, suspends or yields
thread.resume() -> Result<Progress, Error>                  continue a suspended call
Progress::{Returned(values), Suspended, Yielded}
```

`Caller::suspend()` in a host function switches back to the host thread's own stack, and `start` or `resume` returns `Suspended`. The frames of the call (compiled code, trampolines, the host function) stay on the thread's stack. `resume` switches back, and `suspend` returns `Ok(())` in the host function. `resume` may be called on another host thread than the one that suspended: `Thread` is `Send`, and `threads.rs` moves one between host threads at every step.

A thread that stops at a safepoint (§3.7) is the same to `resume`, and says `Yielded` so that the embedder can tell a thread that waits for something from one that was only made to give the host thread back.

`Thread::call` resumes at once whenever the call suspends or yields, for an embedder that has nothing else to run. A thread that is suspended takes no other call (`Error::Busy`).

Dropping a suspended thread ends its call: the thread is resumed once with a mark that it is going, `suspend` returns `Error::Cancelled`, every host function the thread calls from then on returns the same, a safepoint it had yielded at or reaches ends the call, and the frames unwind by the ordinary way of a trap. The destructors of a host function's locals run. The stack is freed when nothing is on it.

### 6.4 What a host function may hold across `suspend`

A host function that calls `suspend` may continue on another host thread. Rust cannot see that, so it is a rule for whoever writes one: **nothing that belongs to a host thread may be alive across `suspend`**. That is a guard of a `std::sync::Mutex` (which must be unlocked by the thread that locked it), a reference into a thread-local, and anything that is not `Send`. What the engine keeps on the stack is free of all three. An embedder that never moves a thread between host threads has nothing to mind.

### 6.5 In parallel

Two threads of one store can run on two host threads at the same time: `threads.rs` runs eight. The store's lock is held only to look an object up. A table element, a global's cell and a memory's length are read and written as atomics by the runtime, and by compiled code as plain loads and stores, which on every host the engine runs on are whole for an aligned word.

What the engine does not yet do for parallel threads is the subject of SUB-2939: a memory that two threads use at once is an ordinary memory here, with the data races of one except where the module uses the atomic instructions (§3.4), which are atomic on any memory; no thread can wait for another (`memory.atomic.wait` traps); and `memory.grow` from two threads is serialised by the memory's lock. Whether an embedder runs threads in parallel is its choice; nothing in the engine forces one host thread, and nothing promises more than the above.

### 6.6 Calls back from a host function

`Caller::call` runs a function on the calling thread, on the same stack, below the frames of the host function. The callee is compiled code like any other: it can call host functions that suspend, and it can yield at a safepoint, with the host function's frames and the outer compiled frames all still on the stack; resumed, on any host thread, everything returns through them (`embedder.rs`). So §6.4 holds for every host function that calls back, not only for one that calls `suspend`.

All of it shares one stack budget (§6.2), and the nesting has a cap of its own, `Config::entry_depth`, by default 128: one more entry into compiled code inside that many is the trap `StackExhausted`. The cap is there because frames of the host are not measured: a host function's frame is as large as its author made it, and 128 of them have to fit in what the stack limit leaves free only once.

## 7. Traps

### 7.1 What comes out

`Error::Trap(Trap)`, where a `Trap` has a `code()`, the program counter of the instruction that trapped (`pc()`), what the engine was asked to capture (§7.4), and, for an access outside a memory that the processor caught, a `fault_address()`: **the address is a field, as an offset from the start of the memory**, not text. An access that was refused by a comparison with the memory's length (§3.4: its offset was past the guard) has no address, because no access was made. In a memory indexed by `i64`, an index past the memory's reservation is clamped to it before the access, so the address such a trap has is the reservation's size plus the offset (and the pad of §3.4, where the offset is not a multiple of the access's size), not the index plus the offset: the trap is right and the address says where the access was made.

| Code | When |
|---|---|
| `Unreachable` | `unreachable` |
| `MemoryOutOfBounds` | a load or store outside the memory |
| `IntegerDivideByZero` | division or remainder by zero |
| `IntegerOverflow` | `INT_MIN / -1`; a float too large for the integer it is truncated to |
| `InvalidConversionToInteger` | truncating a NaN |
| `UndefinedElement` | `call_indirect` or `return_call_indirect` past the end of the table |
| `UninitializedElement` | the same of an element that holds nothing |
| `IndirectCallTypeMismatch` | the same of a function of another type |
| `StackExhausted` | the stack limit |
| `UnalignedAtomic` | an atomic access, `wait` or `notify` at an address that is not a multiple of its size |
| `ExpectedSharedMemory` | `memory.atomic.wait32` or `wait64` on a memory that is not shared, which is every memory for now |
| `TableOutOfBounds` | `table.get`, `table.set`, `table.fill`, `table.copy`, `table.init`, or an active element segment past the end of the table |
| `Interrupted` | the embedder asked for a trap at a safepoint (§3.7) |
| `NullException` | `throw_ref` of the null reference |
| `Host` | never seen by the embedder: how a host function's error, a trap a safepoint raises, and an exception nothing caught cross compiled frames |

An exception that nothing catches is not a trap. It is `Error::Exception(Exception)`, with the tag and the values (§7.6).

### 7.2 The fault handler

One per process, installed when the first engine is made (`sys/signals.rs`, `sys/veh.rs`).

On Linux and macOS it is a signal handler for `SIGSEGV`, `SIGBUS`, `SIGILL` and `SIGFPE`. `SIGBUS` is handled as `SIGSEGV` on both: macOS reports an access to a protected page as it, and on Linux it is what an access to a page of a mapped file past the file's end is, which a memory an embedder provides can be. On Windows it is a vectored exception handler. Either reads the program counter and the kind of fault from the context the system gives it and asks `traphandler::on_fault`, which is safe code and the same on every host:

1. Is the program counter a site of published code? If it is the `from` of a redirection, the thread continues at its `to` and nothing else is done (§7.5). If it is not a trap site either, the fault is not ours.
2. Is a thread of the engine running on this host thread? (A thread-local, set while one is switched to.) If not, the fault is not ours.
3. If the fault is an access, the site must be one of `MemoryOutOfBounds` and the address must be inside the reservation of a memory; the offset from that memory's base is the fault address. An access fault anywhere else, at a site that is not a memory access, is not ours.
4. The trap is recorded in the thread, with what the engine captures of the thread as it is now (§7.4), and the handler is told where the thread continues: the program counter, stack pointer and frame pointer in the thread context's entry words.

The handler writes those three registers into the context (for a redirection the program counter alone) and returns, and the system resumes the thread in the entry trampoline's handler block (§3.5). A fault that is not ours goes to the handler that was installed before the engine's, or to the default, so a crash of the host is still a crash.

The two tables the handler reads (code and its trap sites, memories and their reservations) are process-wide, because a fault says an address and nothing else. They are written under a lock when a module is published or dropped and a memory is made or freed, and read by the handler on a thread that was running compiled code and so holds neither lock.

### 7.3 After a trap

The thread is as it was before the call: the stack is empty, the entry words are those of the caller, and the thread can be called again. Memory, globals and tables keep what the code wrote before it trapped, as the specification says.

### 7.4 What a trap says of its fault

Always: the code, the program counter, and the fault address where there is one (§7.1). On request (`Config::capture`, for the whole engine):

- **`registers`**: every register of the thread at the fault (`Trap::registers`): the program counter, the stack pointer, the flags (`pstate`, `rflags`), the general registers (`x0` to `x30`; `rax` to `r15` in the order of their numbers) and the vector registers (`v0` to `v31`; `xmm0` to `xmm15`).
- **`frames`** and **`stack_words`**: the frames of compiled code that were on the stack, innermost first, up to that many (`Trap::frames`). A `Frame` has its program counter (the faulting instruction for the innermost, the return address for the others), stack pointer and frame pointer, the module (`Module::id`), the function's index in it and the offset into the function, the source location of the instruction, and the words of the frame from its stack pointer up to the frame pointer and return address its callee's prologue pushed, as many as there was room for over all frames.

The walk is by the chain of frame pointers, which every compiled function keeps (§5.2) and a body of machine code has to (§5.5), from the faulting frame up to the entry trampoline the trap unwinds to. So the frames are those of the innermost entry: compiled code below a host function that called back is not in them. A trap a host function raises, and one a safepoint raises, are taken where the compiled code that called them was, and have its frames.

It all has to be taken **inside the fault handler**, because when the handler returns the thread continues in its entry trampoline and the frames are gone. Nothing can be allocated there, and there is little stack: a signal is delivered on the host thread's alternate stack where it has one, which on Linux arm64 with musl is 12 KiB of which the kernel's own frame takes 4.7. So a thread of an engine that captures is made with the room (`capture.rs`), as atomics the handler stores into, one register at a time from the host's context (`Machine`), never a register file by value; the handler reads the stack only through `Suspender::peek`, which answers for an aligned address inside the stack of the coroutine this host thread is running and for nothing else; and the trap is made from the buffers afterwards, in ordinary code, which is also where a program counter is looked up in the table of published code.

**Source locations.** A body can record where each of its instructions came from: a body of IR with `BodyCx::set_srcloc`, one of machine code with `MachineCode::locations`, and a Wasm body, with `Config::locations` on, records the offset of each operator in the binary. They are kept with the module's code, cost memory for every module, and are off by default.

The registers and the words of every frame are what an embedder needs to say exactly where a thread was when it stopped. What it does with them is its own: the engine does not copy a thread.

### 7.5 Faults that are not traps

A body of machine code can list **redirections** (`MachineCode::redirects`): pairs of offsets in the body. A fault at the first, of any kind, is not a trap: the handler sets the program counter to the second and returns, with every other register and the stack as they were. Nothing is recorded and nothing unwinds; the code at the second offset, a stub of the same function, decides what the fault meant. That is how such code reaches a safepoint by reading a page (§3.7), and how it can try an access that may fault. Redirections are looked up before trap sites, and only code whose author said so has any: a Wasm body never does.

### 7.6 Exceptions

**Tags.** A `Tag` is an object of a store, like a global: `Tag::new(&store, type)`, or one for each tag a module defines, made when the module is instantiated, so that two instances of one module have two tags. A tag is imported by its type and is then the tag it was given. Compiled code knows a tag by its **identity**, a word that is never zero and that no other tag of the store has, which the instance context holds for each tag of the module (§3.3). Matching a clause is comparing two words.

**An exception** is, to compiled code, the address of a block of words the thread owns (`layout::exception`): the identity of its tag, then its values in 16-byte slots. Zero is the null reference. `throw` asks the runtime for a block (`EXCEPTION_NEW`) and writes the values itself; a clause reads them itself.

**Catching is compiled code** (`translate/exceptions.rs`). A `try_table` has one block that every exception raised inside it comes to, its *landing*. There the clauses are tried in order: a clause with a tag compares the exception's tag word with the instance's for that tag and, if they are the same, loads the values and branches to its label; `catch_all` branches; a clause by reference also passes the address. What no clause takes goes to the landing of the `try_table` around this one, or leaves the function. A `throw` inside a `try_table` of its own function jumps to that landing. A call inside one, direct, indirect or of a poll (§3.7), is a Cranelift `try_call` whose one handler is the landing, so every register is given up at the call and the landing needs only the stack pointer, the frame pointer and the exception. A tail call is not a call in this sense, and a trap is not an exception: no clause takes either.

**Leaving a function is the runtime's** (`unwind.rs`, safe code). The compiler lists, for every call that has a handler, the offset it returns to, the offset of the handler and how far below the frame pointer the stack pointer is there (`Code::handlers`), and the process's table of published code keeps the list (`registry::handler_at`). `EXCEPTION_UNWIND` walks the frames above the one that is left, by frame pointer: the return address of each is looked up, and the first that has a handler is where the thread continues, with that frame's pointers and the exception's address in the register the handler reads. The words of a frame are read through `Suspender::peek`, which checks them against the thread's stack. The continuation itself is a few instructions of assembly, the same on every system of an architecture (`stack/jump.rs`), the one thing about exceptions that is `unsafe`; `wasmtime-internal-unwinder` is not used. Every frame that is walked has to keep the chain of frame pointers, which compiled code does and a body of machine code has to (§5.5).

**Nothing caught it** when the walk reaches the entry trampoline (its frame pointer is an entry word, §3.2). The exception is taken out of the thread as an `Exception` (its `Tag` and its values), and the thread continues in the entry trampoline's handler as for a trap, so the call returns `Error::Exception`. WasmOS ends the process for it; another embedder may do otherwise.

**Across a host function.** The walk never passes a frame of the host. Compiled code that throws under a host function is an entry of its own (§6.6), so its exception comes back to the host function as the error of `Caller::call`. A host function that returns that error throws it on: the shim makes it an exception of the thread again and walks from the host trampoline's frame, which is why the trampoline passes its frame pointer (§3.5). A host function that returns something else has ended the exception, and one that returns an `Exception` it made (`Exception::new(&store, tag, values)`) throws. `exceptions.rs` has all three.

**How long an exception is kept.** A thread keeps its exceptions in a list (`exception.rs`), each with the frame pointer of the function that holds a reference to it, or none for one that is on its way to a handler. A reference cannot leave its function (§2.3), a stack grows down, and a frame below the one that is running has returned. So, with no counting:

- at every `throw`, and whenever an exception leaves a frame or a call from the host returns, the exceptions of frames that have returned are freed, and those no frame holds (they were caught by their values);
- a clause that takes a reference says so (`EXCEPTION_HOLD`), with the function's frame pointer and a list of the references the function still has: the values of its locals of that type. What the frame held before and is not on the list is freed. That keeps a loop that catches by reference, which is what a C++ `catch` in a loop is, at two exceptions instead of one for each turn.
- The list can be given only if the function's references are all in its locals. A value on the operand stack under the clause's label that could be one (any 64-bit integer: the translator keeps no types), or more than sixteen such locals, and the clause says only that the frame holds the exception: nothing of the frame's is freed until it returns. None of the binaries of §2.3 has such a clause.

`Thread::exceptions_kept` and `Caller::exceptions_kept` say how many there are; `exceptions.rs` uses them to test all of the above.

## 8. `unsafe`

The compile crate has none: the workspace's lints forbid it there.

The runtime crate cannot avoid it. It denies `unsafe_code` for the crate and allows it for three modules by name, with the lints of `wasmos-hostmem`: a `// SAFETY:` comment on every block, one unsafe operation per block, a documented contract on every `unsafe fn`.

| Module | What is unsafe in it | What the rest of the crate gets |
|---|---|---|
| `sys/` | `mmap`/`VirtualAlloc` and protection, mapping a file, reading and writing mapped memory, the signal or exception handler and the registers in its context (read, all of them, for a trap that captures; written, three for a trap and one for a redirection), the instruction cache | `Mapping`: a range the engine owns, whose every read and write is checked against what was made accessible. `install_fault_handler`, which calls safe code with the interrupted thread as a `Machine` |
| `stack/` | The switch between stacks (naked functions in assembly on Unix, fibers on Windows), the first frame of a new stack, reading a word of the running stack, and the jump to the handler of an exception (`jump.rs`, assembly on every host) | `Coroutine::resume`, `Suspender::suspend`, and `Suspender::peek`, which checks the address and the caller |
| `entry.rs` | Calling an entry trampoline by address; being called by compiled code (a host function's shim, the runtime builtins) and turning the addresses it passes back into what the runtime put there; continuing in a handler the safe walk found (§7.6), from the two functions that can: the shim and the builtin that leaves a frame, neither holding anything that has to be dropped | `invoke`, which takes a `FuncData` and slices of values |

Everything else (stores, handles, instantiation, threads, the decision whether a fault is a trap, the tables the handler reads) is safe code. The list of files is in `crates/vm/tests/architecture_guards_engine.rs`, and a file with `unsafe` that is not on it fails the build's tests.

What the safe API cannot check is stated where it is: §6.4 (what a host function holds across `suspend`), and that compiled code is trusted to be what the compiler made. Nothing verifies the machine code; the sandbox is the translator, which is why its memory access is one function. Three things an embedder can hand the engine are trusted in the same way and are safe only on its word: a body of its own, as machine code or as IR (§5.5), a file of the code cache (§5.4), and a memory of its provider's, of which the engine checks the layout and not the pages (§4.6). None of them needs `unsafe` to hand over, which is why each says so in its documentation.

## 9. Tests

### 9.1 The specification's suite

`crates/wasm-engine/tests/testsuite/` is a copy of [`WebAssembly/testsuite`](https://github.com/WebAssembly/testsuite) (the specification's `test/core`, and the suites of the proposals that are not merged), at the commit the manifest names, never edited. `crates/wasm-engine/tests/spec/README.md` says how it was copied and how to move to a newer commit.

The runner (`tests/spec/`) reads a script with the `wast` crate and honours every directive: `module` (text, binary, quoted, definitions and instances of them), `register`, `invoke`, `assert_return` (with NaN patterns), `assert_trap`, `assert_exception`, `assert_exhaustion`, `assert_invalid`, `assert_malformed`, `assert_unlinkable`.

**One manifest** (`tests/spec/manifest.txt`) says which features the engine has, which sub-issue brings each one it lacks, which are outside what the engine will ever run, and which features each script needs. From that:

- A script **runs** as soon as the engine has every feature it needs, and then every directive in it has to pass. A directive that cannot run is named in the manifest by file and line with its reason (`skip`); all are about the text parser of the runner and not about the engine: text it accepts that the specification's own parser refuses, and 44 directives of one proposal's script that give a malformed name section as bytes, which the parser passes on and the engine does not read.
- A script that needs a feature a sub-issue brings is **waiting**, and is counted under that issue. Each later issue changes `waits SUB-…` to `has` and does nothing else here.
- A script that is about a feature **outside the profile** (GC, typed function references, multi-memory, relaxed SIMD, the legacy exception instructions, and the proposals that are not yet merged) does not run.
- For a script that does not run, the engine must still **refuse** what it cannot run: every module of the script that is valid in the script and invalid for the features the engine has is given to the engine, which has to refuse it when it is compiled. Accepting one fails the test.
- Many scripts are not about such a feature and still touch one: since GC and multi-memory were merged into the specification, `table.wast`, `global.wast`, `elem.wast`, `data.wast` and `linking.wast` each have some modules with typed references or a second memory. Leaving those scripts out for good would leave tables and linking untested. So the manifest says of such a script which outside features its modules may need (`part`), and the script runs with the rest: each such module is given to the engine, which has to refuse it, the directives about it do not run, and the run counts them. A module that was refused could have written to the tables and memories of the instances it imports from, so every instance that exists at that point is left out from there on.
- **The restriction on references to exceptions** (§2.3) is applied by directive, not by script. A module the engine refuses with `ExceptionEscapes` is treated as one outside the profile is, and it and every directive about it are named in the manifest (`restricted <file>:<line>`). The list is exact both ways: a named directive that runs fails the test, and so does one the restriction keeps out that is not named. It has one line, a module of `try_table.wast` with three functions that return a reference, which nothing else in the script is about; SUB-2940 empties it. (`cast.wast` and `ref_null.wast` have such modules too, and are outside the profile for what else they need.)
- A script the manifest does not list fails the test, and so does a script it lists that is gone. Nothing is skipped without a line that says why.

The test prints the three counts (passed, waiting by issue, outside the profile) and the commit. It runs in CI on every host. With exception handling: 200 scripts pass (63,380 directives; 49 skipped by the manifest, 486 about modules outside the profile, 1 about a module the restriction refuses), 4 wait for SUB-2939, and 93 are outside the profile, with 312 modules refused in the scripts that do not run. The twelve scripts exception handling brought are 635 of those directives: `throw.wast` (13), `throw_ref.wast` (22), `try_table.wast` (66), `tag.wast` (5, and 10 about tags whose types are recursive or subtypes, which is GC), and eight that only needed a tag to exist (`imports.wast`, `linking.wast`, `legacy/no_standard_eh.wast`, which checks that the older instructions are refused, and scripts of names and imports). The four scripts of the older instructions themselves cannot be read by the runner's parser; that the engine refuses those instructions is tested in `exceptions.rs`.

Three scripts have modules whose main body also uses a feature outside the profile (`return_call.wast` and `return_call_indirect.wast` have one function returning a typed function reference) or waiting (`proposals/threads/atomic.wast` declares a `shared` memory for SUB-2939). `tests/spec/partial.rs` runs these three scripts **for the part the engine has**, with the text changed in memory and the files as upstream has them; what is taken out is named in that file, line by line:

| Script | Taken out | Directives that pass |
|---|---|---|
| `return_call.wast` | the two functions of "result subtyping" (typed function reference), and the one directive that invokes them | 52 |
| `return_call_indirect.wast` | the table for "result subtyping", and the one directive that invokes it | 83 |
| `proposals/threads/atomic.wast` | the word `shared` from the first module; the second module, which expects a `wait` on a shared memory to time out, and its four directives | 292 |

Every cut has to be needed: each script is also run with one cut at a time left in, and that run has to fail. So when an issue brings what a cut was made for, the test fails and names the cut to take out, and the part that runs grows. These runs are not counted among the scripts that pass: the manifest's count is of whole scripts.

`tests/testsuite-1.0/` is the same suite as it was when WebAssembly 1.0 became a Recommendation, with its own manifest. All 73 scripts run; its skipped directives are each a place where the specification itself changed since 1.0 (e.g. `memory64`, multi-value, multiple tables, and bulk-memory segment-out-of-bounds traps) and the manifest says which for each.

### 9.2 Against upstream

`fuzz/` has a harness that generates modules with `wasm-smith` (of WebAssembly 1.0 with the small proposals, `memory64`, tail calls, the atomic instructions, 128-bit SIMD and exception handling on; a memory of either index type is at most four pages, and there are up to four tables and four tags), runs each in this engine and in unpatched upstream Wasmtime, and compares: whether the module compiles, whether it instantiates, and for every function, called with generated arguments, the results bit for bit (or nullness for references), the trap, or the exception nothing caught, by which of the module's tags it has and its values bit for bit, and afterwards the contents of the memory, the slot nullness of every table, and the value of every global (mutable and immutable). The modules import host functions, a global and a tag, so calls out to the host and a host function that traps are compared too. `wasm-smith` puts a reference to an exception wherever a reference can be, so about half of what it generates is outside the restriction of §2.3: this engine refuses such a module with `ExceptionEscapes`, which the harness tells from any other refusal by the error's kind and not by its text, upstream has only to compile it, and the input is counted. Of 3,000 inputs of the harness's test, 1,422 are such, 1,498 are instantiated in both, and their 5,273 calls end alike, 24 of them in an exception. A call that exhausts the stack in either engine ends the comparison of that module, since the two need not have the same depth; a chain of tail calls exhausts it in neither, and the harness's tests run chains of millions in both. `wasm-smith` puts atomic instructions on any memory, and declares a quarter of the memories `shared`; the harness takes that word out of the module, so the atomic instructions are compared on memories that are not shared, `wait` and `notify` included. The two engines differ in one place, which the comparison allows and a test pins: a `wait` or `notify` whose index and offset together overflow the index type and are not aligned is `UnalignedAtomic` here, as the specification orders the checks, and out of bounds upstream, which adds the two first. It is a test of the fuzz crate (`cargo test --manifest-path fuzz/Cargo.toml --lib`, on made-up inputs) and a libFuzzer target (`wasm_diff`, run by `scripts/run-fuzz.py`). On arm64 the same inputs are compared again with every call between two functions of this engine's through a veneer (§5.2). Upstream is a dependency of that harness only; `fuzz/` is outside the workspace, and an architecture guard checks that nothing of Wasmtime is among the engine's dependencies.

### 9.3 Each trap, on each host

`crates/wasm-engine/tests/traps.rs` raises every trap of §7.1 and checks the code and the fault address; `threads.rs` and `api.rs` test §6 and §4, `memory64.rs` the 64-bit index of memories and tables and the reservation, `tail_calls.rs`, `atomics.rs`, `simd.rs` and `exceptions.rs` what their names say. The last has what the suite cannot: an exception that nothing catches, with its tag and values; one that crosses a host function, caught above it, not caught, and ended by it; a host function that throws; tags imported by type and distinct for each instance; a poll that throws into the `try_table` it was asked in; every place the restriction refuses; the older instructions refused; and how many exceptions a thread keeps. They run on every host in CI, because what differs between hosts is how a fault reaches the engine, which is most of what can go wrong.

`bounds.rs` is the test of §3.4's one function: **an access outside a memory is a trap at every offset a module can name**. It makes every kind of access (load, store, SIMD loads/stores including 16-byte vector accesses and lane accesses, the four atomic ones, `wait`, `notify`) of every size, at offsets and indices on both sides of each edge the function knows (the memory's length, the guard, the reservation, 2^32, 2^64), for a memory of each index type, before and after it grows, under each layout a configuration gives: the default, a guard of one page, no guard, a reservation the memory fills, a large one. Each of millions of calls has to end as the specification says, which knows none of those edges: a trap if `index + offset + size` is past the length, the access otherwise; with the fault address where the access was made, or none where it was compared; and the memory afterwards holding what the stores that did not trap wrote, and nothing else.

`large_code.rs` is a module of 448 MiB of code, the size of the largest we know of, on every host: published as any other, with calls and a tail call from its first function to its last, to its middle and back. The linker's own tests (`crates/wasm-compile/src/link/tests.rs`) link small bodies with a reach of a few hundred bytes and follow every call through the text, which needs no arm64 host.

### 9.4 Each mechanism an embedder switches on

Each of SUB-2937's mechanisms has a test file of the engine's own, which uses no crate of WasmOS and runs on every host:

| File | What it tests |
|---|---|
| `safepoints.rs` | A deadline that yields, at an entry and in a loop, resumed on other host threads; a loop that never ends, stopped from another host thread; the poll function called by name, once for each request, never from itself, not at an unpolled entry; a trap that was asked for; and that without `Config::safepoints` compiled code looks at nothing. |
| `thread_globals.rs` | A value for each thread; set before a thread runs, read after, copied between threads; the initial value, also for a thread made before the global; an importing module and a function reference in a shared table on the calling thread's values; that a thread-scoped global links only with an import that says so. |
| `custom_bodies.rs` | A described module with bodies of IR doing everything the facade has, bodies of machine code with a trap site and a relocation, a body that takes the poll itself, descriptions and bodies that are wrong, and a host function that compiles a module and adds it to the running store. |
| `faults.rs` | The program counter and address of a trap; the registers (a value of each kind that was live at the fault is found in them), the frames with module, function and source location, and the words of each frame, which chain to the next; a fault that is redirected to its stub; and machine code that reaches a safepoint by reading the thread's page. |
| `embedder.rs` | A provider's memory used by compiled code and by the engine through the provider, with a range the provider refuses; a memory of another layout refused; the limiter asked for each kind, refusing, and given everything back; nested calls back up to the cap, on one stack budget, with a callee that suspends and yields. |
| `cache.rs` | A module saved, loaded and run, with traps, libcalls, segments and a start function; a miss for another build or other settings; an error for a damaged file; extensions kept. |

The machine code in these tests is made by Cranelift, used by the test as an embedder would use a code generator of its own (`tests/common/`), so the same test runs on both architectures.

That **a module with none of it switched on behaves as the specification says** is the suite of §9.1 as it always ran. The suite also runs a third time with safepoints, the safepoint page, source locations and capture all on, and has to pass the same directives: what an embedder switches on for the engine changes nothing a module can observe. On arm64 it runs once more with every call between two functions through a veneer (§5.2).

## 10. The crates

| Crate | What | Depends on |
|---|---|---|
| `wasmos-wasm-compile` (`crates/wasm-compile`) | The module model and its extensions, validation, translation, bodies that are not Wasm, compilation, linking, trampolines, the layout contract, an artifact as bytes. No `unsafe`. Never runs code. | `cranelift-codegen`, `cranelift-frontend`, `cranelift-native`, `wasmparser` |
| `wasmos-wasm-engine` (`crates/wasm-engine`) | The runtime and the embedding API. | `wasmos-wasm-compile`; `libc` on Unix, `windows-sys` on Windows |

The split is the one between what can be safe and what cannot, and between what an ahead-of-time compiler would need and what only a process that runs code needs.

Neither depends on another crate of the workspace, nor on any part of Wasmtime, nor on anything patched: every dependency is a published crate as published. (Cranelift itself depends on `wasmtime-internal-core`, a crate of support code; that one name is the exception the guard states.) `crates/vm/tests/architecture_guards_engine.rs` checks all of this on the resolved dependency graph, with the list of files that may hold `unsafe`, the single function that addresses guest memory, and that the copies of the suite are kept byte for byte.

The workspace's rules hold in both: no file over 500 lines, no `unwrap`, `expect`, `panic!`, indexing or unchecked arithmetic outside tests.

## 11. What is left room for

None of this is built. Each is a place the design already has.

| What | Where it goes |
|---|---|
| Fuel | The word at offset 8 of the thread context, checked at the safepoints (§3.7). |
| Releasing a module and its instances from a live store (SUB-2943) | A generation in handles and slots (§4.3). |
| The rest of exception handling: a reference to an exception in a global, a table, a function's type or a tag's (SUB-2940) | `ModuleDesc::restriction` is the one place that refuses them; the manifest's `restricted` lines name what then runs (§9.1). A reference that outlives its frame needs a way to know when it is dead, which the list of §7.6 does not have. |
| Shared memories, and `wait` and `notify` that block (SUB-2939) | `parse.rs` refuses the declaration; `translate/atomics.rs` has the two instructions as what they are on a memory that is not shared. The atomic accesses are already the host's. |
| A memory that moves | `FuncEnv::address` and `MemoryPlan` (§3.4): it takes the compared form. |
| Mapping the code cache on Windows | `sys/windows.rs` (`map_file`), which answers that it does not, so the text is read (§5.4). |
| A registers or frames capture that differs by thread or by trap | `Config::capture` is the engine's; the room is made with each thread (§7.4). |
| Spectre hardening (SUB-2944) | The explicit bounds comparisons in `FuncEnv`: of an access with a memory's length (the form of §3.4 that compares), and of a table index. |
| A single function body longer than 128 MiB on arm64 (SUB-2948) | Places for islands inside a body, in `link/veneers.rs` (§5.2). |

## 12. Hosts

Linux, macOS and Windows, on x86-64 (requiring SSE4.1, including SSE3 and SSSE3; `Engine::new` refuses to start on an x86-64 processor without them unless `Config::baseline` is set) and arm64 (where AdvSIMD/NEON is baseline). What is specific to a host is in `sys/` and `stack/`:

| | Linux | macOS | Windows |
|---|---|---|---|
| Memory | `mmap`, `mprotect` | `mmap`, `mprotect` | `VirtualAlloc`, `VirtualProtect` |
| Faults | signals | signals (`SIGBUS` for protection) | vectored exception handler |
| Stacks | mapping and assembly switch | mapping and assembly switch | fibers |
| Instruction cache (arm64) | cache maintenance instructions | `sys_icache_invalidate` | `FlushInstructionCache` |
| Registers at a fault | `ucontext_t`; the vector registers from `fpregs` (x86-64) or the `fpsimd` record (arm64) | `ucontext_t` | `CONTEXT` |
| Code cache | text mapped from the file | text mapped from the file | text read |

On macOS the engine maps code writable, then executable, without `MAP_JIT`; a process under the hardened runtime without the entitlement for unsigned executable memory cannot publish code, and gets `Error::Resource`.

CI runs the engine's tests, the two suites and the comparison with upstream among them, on all six (job `wasm-engine` of `.github/workflows/ci.yml`).
