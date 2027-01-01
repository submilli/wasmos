# The Wasm engine

Status: written 2026-12-31 with the first step of the engine (SUB-2931, under SUB-2930), and changed with SUB-2934 (`memory64`, tail calls, the atomic instructions), SUB-2933 (the small proposals: mutable globals, sign extension, saturating conversions, multi-value, extended constants, bulk memory, reference types), and SUB-2935 (fixed-width 128-bit SIMD). What this document describes as built is in `crates/wasm-compile` and `crates/wasm-engine` and is tested; what it describes as left room for is marked so. `wasmos-vm` does not use the engine yet: it runs on Wasmtime until the engine has what the kernel needs. This document is changed by the issue that changes the engine, not reviewed ahead of it.

| Topic | Section |
|---|---|
| What the engine is, and is not | [1](#1-what-it-is) |
| The module model | [2](#2-the-module-model) |
| The contract between compiled code and the runtime | [3](#3-the-contract) |
| The embedding API, stores and handles | [4](#4-the-embedding-api) |
| Compiling, linking, publishing code | [5](#5-from-a-binary-to-code-that-runs) |
| Threads | [6](#6-threads) |
| Traps | [7](#7-traps) |
| Where `unsafe` is | [8](#8-unsafe) |
| Tests: the specification's suite, upstream, traps | [9](#9-tests) |
| The crates and their boundaries | [10](#10-the-crates) |
| What is left room for | [11](#11-what-is-left-room-for) |
| Hosts | [12](#12-hosts) |

---

## 1. What it is

A WebAssembly engine of our own: it validates a module, compiles it with Cranelift, and runs it. It is small because it does one thing in one way. There is one compiler and no interpreter, one way to lay a memory out, one calling convention, and no component model, no WASI, no async runtime and no pooling allocator.

It knows nothing of WasmOS. Its names are the specification's (`Module`, `Instance`, `Memory`, `Trap`), and it depends on no other crate of this workspace. What WasmOS needs from an engine that WebAssembly does not have (memory whose pages the kernel protects, a thread frozen in the middle of a call and continued in another process) is to be asked of it through its API, by later issues, as things any embedder could want.

Two properties are in it from the start, because they cannot be added later without changing everything:

- **Compiled code runs on a stack of the engine's own.** A call into a module can be suspended from inside a host function and resumed later, by any host thread. That is what lets one host thread run many guests, and a guest block without a host thread blocking.
- **Nothing assumes one host thread.** A store is not an exclusive borrow. Two threads of one store may run at the same time on two host threads; whether they do is the embedder's choice.

What it runs is WebAssembly 1.0 (the MVP), the seven small proposals of SUB-2933 (mutable globals, sign extension, non-trapping float-to-int conversions, multi-value, extended constants, bulk memory, and reference types), `memory64` (memories and tables indexed by `i64`, §3.4), tail calls (§3.3), the atomic instructions of the threads proposal (§3.4), and fixed-width 128-bit SIMD (SUB-2935). Every other proposal (including relaxed SIMD) is off, and a module that uses one is refused when it is compiled. So is a memory declared `shared`, which is the other half of the threads proposal and waits for SUB-2939.

## 2. The module model

`ModuleDesc` (`crates/wasm-compile/src/module.rs`) is what a module declares, in the index spaces of the specification: imports come first in each space, then what the module defines.

| Part | What is kept |
|---|---|
| types | every function type, in order |
| imports | module name, name, and what is imported (function by type index, table, memory, global) |
| functions | the type index of each, imported ones first |
| tables, memories, globals | the type of each, imported ones first; for a defined global its initialiser |
| exports | name, kind, index |
| start | the function's index, if there is one |
| element and data segments | active, passive, or declarative; the table or memory and offset expression when active; function indices, constant expressions, or bytes |

A constant expression (`ConstExpr`) is a sequence of `ConstOp` instructions: the four numeric constants, `v128.const`, `global.get` of an immutable global, `ref.null`, `ref.func`, and `i32`/`i64` `add`/`sub`/`mul` (extended constants).

One thing is derived: the set of **escaping functions**, those named by an export, the start function, a global initializer, or any element segment (active, passive, or declarative). Only they can be called through a reference or from outside, so only they get a function record (§3.3).

A function type has an identifier that is the same across the whole engine: `Engine` interns every type it compiles (`engine.rs`). An indirect call compares two identifiers and nothing else, and so works between modules.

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

One per `Thread`, an array of 8-byte words. Compiled code knows the first five:

| Offset | Word | Use |
|---|---|---|
| 0 | stack limit | The lowest address the stack pointer may go to. Every function compares against it on entry, and traps with `StackExhausted` below it. |
| 8 | fuel | Reserved: a counter that nothing reads yet (§11). |
| 16 | entry stack pointer | Of the innermost call from the host into compiled code. |
| 24 | entry frame pointer | Of the same call. |
| 32 | entry program counter | Where that call continues if the code it called traps. |

The thread context is the parameter Cranelift is told is the `VMContext`, which is what lets its prologue load the stack limit from offset 0. The runtime keeps more after these words (`ThreadState` in `thread.rs` is `#[repr(C)]` and starts with them).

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

A **global** is a 16-byte cell, aligned to 16, so that a 128-bit value will fit without the layout changing. A global the module defines is in its context; an imported one is reached through its address, which is the cell in the exporting instance or one the embedder made.

A **function record** is what a function reference is the address of: code address, context, type identifier. A table element is such an address, or 0 for none. `call_indirect` compares the index (of 32 or 64 bits, as the table's type says, and never cut to fewer) with the table's length (`UndefinedElement`), loads the element and tests it for 0 (`UninitializedElement`), compares the record's type identifier with the one the instance has for the type it expects (`IndirectCallTypeMismatch`), and calls the record's code with the record's context. A host function has a record of the same shape, whose code is a host trampoline and whose context is the host function itself.

The length of a table or a memory is not in the context but behind an address in it, because a table or memory can be shared by instances and its length is one fact. A table reserves virtual address space up to its maximum (capped at `MAX_ELEMENTS`), so its base address never moves when `table.grow` commits additional pages and publishes the new length atomically.

A **tail call** (`return_call`, `return_call_indirect`) is the same call with Cranelift's `return_call` in place of `call`: the callee takes the caller's frame and returns to the caller's caller. Because every function has the one shape of §3.1, the callee can be anything a call can go to (a function of the module, of another instance with that instance's context, a host function's trampoline), and a callee with more arguments than its caller takes the room for them and gives it back. A chain of tail calls is therefore as deep as one call: `tail_calls.rs` runs chains of millions in a stack that holds a few thousand frames, and finds the stack limit exactly where it is without them. Nothing else had to change. The stack limit is compared in the callee's prologue like in any function; the checks of a table element are made by the function that makes the tail call, before it gives its frame up, so they trap in it; and a trap does not walk frames (§3.5), so it does not care which are gone.

The **builtins** (`layout::builtin`) are `memory.grow`, `memory.copy`, `memory.fill`, `memory.init`, `data.drop`, `table.grow`, `table.fill`, `table.copy`, `table.init`, and `elem.drop`. Builtins are called in the host's C convention through the table the header points at, with the two contexts as their first arguments. Bulk memory helpers ask `MemoryData::may_read` / `may_write` before touching memory so they never fault in host code (the hook point for the embedder's memory-provider trait). Builtins that can trap return a non-zero status and compiled code traps immediately after.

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

`Engine::new` refuses a configuration whose plan is not one (1 to 3; `Error::Arguments`), before anything is compiled. `MemoryData::new`, the one place a memory is made, asks `MemoryPlan::admits` about the mapping it is about to make, so a memory that compiled code could be wrong about does not exist; when a memory comes from the embedder (pages it protects, §11), that is where it will be asked too. 4 is what a `Mapping` is.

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
fn(host function, thread context, values) -> status        (the host's C convention)
```

If the status is not 0, the host function returned an error or panicked, and the trampoline executes a trap with the code `Host`. From there it is a trap like any other: the thread unwinds to the entry trampoline, and the runtime finds the error (or the panic, which it resumes on the embedder's side) where the shim left it in the thread.

No frame of compiled code is ever unwound by the host's unwinder, and no Rust frame is ever skipped by a trap: a trap goes from compiled code to the entry trampoline with only compiled frames and host trampolines between.

### 3.6 How a trap is recognised

Compiled code traps by faulting, at an address the compiler recorded. There are three kinds of site, and Cranelift records the program counter of each with its trap code:

- an instruction that is not one (`ud2`, `udf`), reached by a branch: `unreachable`, a failed check of a table index, a type, a stack limit, a conversion;
- an access to memory that may be out of bounds;
- a division on x86-64, which faults on a zero divisor by itself.

The compiler returns the sites with the code (`Code::traps`). When code is published, its sites go into a process-wide table by address. A fault whose program counter is in that table is a trap; any other fault is not the engine's, and is passed on. §7 has the handler.

### 3.7 Safepoints

A safepoint is a place where compiled code can be asked something: the start of every function and the start of every loop's body. Every path through compiled code that does not end reaches one again and again. The translator calls `FuncEnv::safepoint` at each, and in this step that function emits nothing: the only check there is, the stack limit, is in the prologue.

It is where later checks go: fuel (load the counter from the thread context, subtract, trap or call out when it is spent) and a request to stop (a word of the thread context another host thread can set).

## 4. The embedding API

`crates/wasm-engine/src/lib.rs`. Everything is `Send` and `Sync` except `Thread` and `Caller`, which are `Send`: one host thread uses a thread at a time, and any host thread may be the next.

### 4.1 `Engine` and `Module`

`Engine::new(&Config)` makes a compiler for the host's processor and the tables an engine shares: interned types and their trampolines. `Config` is the memory guard and the reservation of a memory indexed by `i64` (§3.4), the size of a thread's stack and how much of it is kept for the host (§6.2), and `baseline`, which compiles for the least processor of the architecture and exists so that tests reach the code an old x86-64 gets.

`Module::new(&engine, bytes)` validates, compiles, links and publishes (§5). A `Module` is the code at an address, shared by every instance of it in every store of the engine, and freed when the last of them is gone. `imports()` and `exports()` give names and types.

### 4.2 Values and types

`Val` is `I32`, `I64`, `F32`, `F64`, `V128(u128)`, `FuncRef(Option<Func>)`, and `ExternRef(Option<ExternRef>)`; a float is carried as its bits, so a NaN goes through the host unchanged, a `v128` is carried as its 128 little-endian bits, and `ExternRef` is an opaque non-zero 64-bit word with no allocation or collector. `FuncType`, `TableType`, `MemoryType`, `GlobalType`, `Limits`, `RefType` are the specification's. A table's or a memory's type has its limits, as 64-bit numbers, and the type of its index (`AddrType`: `I32` or `I64`); `Memory::size` and `grow`, and `Table::size`, `grow`, `get` and `set`, count in 64 bits for both.

### 4.3 `Store` and handles

A `Store` owns everything that is instantiated in it: instances, the functions, tables, memories and globals they define, and those the embedder makes (`Func::new`, `Memory::new`, ...). It is cheap to clone and every clone is the same store. It is not an exclusive borrow: every method of the API takes `&Store`, and the objects of a store are reached under a lock that is held only while one is looked up, never while code runs.

Compiled code holds addresses: of a memory's first byte, of a function record, of a global's cell. None is counted. They are valid for one reason: **a store frees nothing while it lives**, and code runs only on a `Thread`, which holds its store. When the last clone of a store and its last thread are dropped, everything in it is freed together: the memories' reservations, the contexts, and each module's code if no other store uses the module.

What the embedder holds is a **handle**: `Func`, `Table`, `Memory`, `Global`, `Instance`. A handle is two numbers, the store's and an index into that store's objects of that kind. It is `Copy`, holds nothing alive, and is checked every time it is used: against a store it is not of, it is `Error::WrongStore`. Store numbers come from a counter of the process and are never reused, so a handle cannot be taken for one of a later store. After its store is gone a handle is a number that matches nothing.

A handle to an instance names the instance's context and what it is linked to. A handle to a function names a code address, a context and a record; for a function an instance defines, all three are inside that instance. The same function reached twice (exported, and read from a table) gives the same handle.

**Releasing from a live store** is not built, and the design leaves room for it (§11): a store that releases a module and its instances while it lives, on the embedder's word that nothing refers to them, with the compiled code freed.

- A handle gains a third number, a generation, and each slot of a store has one. Releasing empties the slot and raises its generation, so every handle to what was released is **stale**: its generation no longer matches, and using it is an error (`Error::Stale`), never a use of what took the slot's place. The check is where `WrongStore` is checked now; nothing else about handles changes.
- What makes a handle stale is therefore exactly the release of the object it names: the instance itself, and with it every function and global the instance defines (their slots name the instance) and every table and memory it defines and does not export to an instance that stays.
- What a handle cannot protect is an address in compiled code. A function of a released instance may be in a table that stays, or imported by an instance that stays; a thread may be suspended in its code. The engine can find some of these by looking (every element of a table that stays is an address, and a record of a released instance lies inside that instance's context, as `InstanceData::holds` already tests; a suspended thread knows which entry it is in), and release will refuse on what it finds. The rest is the embedder's word, as the issue says: a host function that kept a handle finds it stale; a raw address is not the embedder's to hold.
- Instances that refer to each other are released together, as one call.
- The code of a module is freed when the last instance of it in any store is released and the embedder's last `Module` is dropped, as now; its trap sites leave the process's table first (§5.3).

### 4.4 Instantiation

`Instance::new(&store, &module, imports, &mut thread)`, with the imports in the module's order. The steps are the specification's, and a failure leaves the store as it was up to the step that can no longer be undone:

1. Each import is matched by kind and type: a function by its type identifier, a table by its element type, index type and limits, a memory by its index type and limits (at least as large now, and bounded at least as tightly), a global by type and mutability. A mismatch is `Error::Link`.
2. Tables and memories the module defines are made, the context is filled in (with function records written before evaluating defined global initializers), and element segments are evaluated.
3. The instance is put into the store.
4. Active element segments are applied in order, each dropped after it succeeds (`TableOutOfBounds` traps on an out-of-bounds segment, leaving earlier segments applied), followed by active data segments in order (`MemoryOutOfBounds` traps on an out-of-bounds segment). Declarative element segments start dropped; passive segments stay live until `elem.drop` / `data.drop`.
5. The start function runs, on the thread that was given. If it traps the error is the trap, and the instance stays in the store, because its functions may already be in a table another instance uses.

### 4.5 Host functions and `Caller`

`Func::new(&store, ty, |caller, args, results| ...)`. The closure is `Send + Sync`: it can be called on any host thread, by two threads at once. It is given the **calling thread** as a `Caller`:

- `caller.store()`, to reach memories and other objects by handle;
- `caller.call(func, args)`, to call back into a module on the same thread and stack;
- `caller.suspend()`, to give the host thread back (§6.3).

It returns `Ok(())`, a `Trap` of its own, or any error (`Error::host`), which comes out of the outermost `Thread::call` as it is. A panic in it is caught at the boundary, carried past the compiled frames as a trap, and resumed on the embedder's side.

## 5. From a binary to code that runs

### 5.1 Validate and translate

`wasmparser` parses and validates, with the features of `parse::FEATURES`: the MVP, `MUTABLE_GLOBAL`, `SIGN_EXTENSION`, `SATURATING_FLOAT_TO_INT`, `MULTI_VALUE`, `EXTENDED_CONST`, `BULK_MEMORY`, `REFERENCE_TYPES`, `MEMORY64`, `TAIL_CALL`, `THREADS` and `SIMD`, and every other proposal off (including `RELAXED_SIMD`). Two things the parser then accepts are refused by hand, because they are of proposals the engine does not have: a compact group of imports, and a memory declared `shared` (which `THREADS` brings with the atomic instructions).

Each function is validated and translated in one pass, operator by operator: the validator is given the operator, then the translator is. The translator (`crates/wasm-compile/src/translate/`) is upstream's `cranelift-wasm`-style translation, cut to this engine's profile and contract: a stack of SSA values and a stack of control frames (`stack.rs`, `control.rs`), numeric instructions with the traps the specification gives them (`numeric.rs`), memory instructions including SIMD loads and stores (`memory.rs`), the atomic ones (`atomics.rs`), fixed-width 128-bit SIMD (`simd/`: constants, lanes, shuffles, integer and floating-point lane ops, canonicalizing `v128` to `I8X16` at every local, global, call, return, `select`, and block boundary), and everything that touches the contract in `FuncEnv` (`env.rs`, `env/calls.rs` for calls and tail calls, and `env/bulk.rs` for references, tables, and bulk memory): globals, tables, the memory address, the safepoint.

The compile crate has no `unsafe` and never runs what it makes. Its input is untrusted: every size is checked, and an error is a `CompileError`, never a panic.

### 5.2 Compile and link

Functions are compiled in parallel, on as many threads as the host has processors, each worker with a Cranelift context it reuses. The order of the result does not depend on which worker compiled what.

`link.rs` lays the bodies out in one text, in the module's order and at the alignment the processor wants, and resolves the calls between them: a call to a function of the module is a relative call, written once the distance is known. On arm64 a direct call reaches 128 MiB either way, and a module whose code is larger than that is refused (`CompileError::TooLarge`) for now; a veneer is the fix when a module needs it. A call to an imported function goes through the instance context and needs no relocation.

What cannot be resolved without an address is one kind of thing: a **libcall**, a function of the runtime that compiled code calls where the processor has no instruction (rounding, on an x86-64 without SSE4.1). The text holds an 8-byte slot for each, and the artifact lists them (`Code::libcalls`).

The result is an `Artifact`: the module's description, the layout of its context, the text, the offset of each function, the trap sites. It is plain data. Nothing in it is an address yet, which is what will let it be stored and loaded again.

### 5.3 Publish

`code.rs`: map the text readable and writable, copy it, write the address of each libcall into its slot, make the mapping readable and executable, flush the instruction cache, and only then enter the trap sites into the process's table (§7.2). A page is never writable and executable at once. Dropping a module removes its sites from the table and then unmaps.

The instruction cache matters on arm64: on Linux the engine runs the `dc cvau` / `ic ivau` sequence with `dsb` and `isb` itself, on macOS it calls `sys_icache_invalidate`, on Windows `FlushInstructionCache`.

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
thread.start(func, args) -> Result<Progress, Error>         run until it returns or suspends
thread.resume() -> Result<Progress, Error>                  continue a suspended call
Progress::{Returned(values), Suspended}
```

`Caller::suspend()` in a host function switches back to the host thread's own stack, and `start` or `resume` returns `Suspended`. The frames of the call (compiled code, trampolines, the host function) stay on the thread's stack. `resume` switches back, and `suspend` returns `Ok(())` in the host function. `resume` may be called on another host thread than the one that suspended: `Thread` is `Send`, and `threads.rs` moves one between host threads at every step.

`Thread::call` resumes at once whenever the call suspends, for an embedder that has nothing else to run. A thread that is suspended takes no other call (`Error::Busy`).

Dropping a suspended thread ends its call: the thread is resumed once with a mark that it is going, `suspend` returns `Error::Cancelled`, every host function the thread calls from then on returns the same, and the frames unwind by the ordinary way of a trap. The destructors of a host function's locals run. The stack is freed when nothing is on it.

### 6.4 What a host function may hold across `suspend`

A host function that calls `suspend` may continue on another host thread. Rust cannot see that, so it is a rule for whoever writes one: **nothing that belongs to a host thread may be alive across `suspend`**. That is a guard of a `std::sync::Mutex` (which must be unlocked by the thread that locked it), a reference into a thread-local, and anything that is not `Send`. What the engine keeps on the stack is free of all three. An embedder that never moves a thread between host threads has nothing to mind.

### 6.5 In parallel

Two threads of one store can run on two host threads at the same time: `threads.rs` runs eight. The store's lock is held only to look an object up. A table element, a global's cell and a memory's length are read and written as atomics by the runtime, and by compiled code as plain loads and stores, which on every host the engine runs on are whole for an aligned word.

What the engine does not yet do for parallel threads is the subject of SUB-2939: a memory that two threads use at once is an ordinary memory here, with the data races of one except where the module uses the atomic instructions (§3.4), which are atomic on any memory; no thread can wait for another (`memory.atomic.wait` traps); and `memory.grow` from two threads is serialised by the memory's lock. Whether an embedder runs threads in parallel is its choice; nothing in the engine forces one host thread, and nothing promises more than the above.

## 7. Traps

### 7.1 What comes out

`Error::Trap(Trap)`, where a `Trap` has a `code()` and, for an access outside a memory that the processor caught, a `fault_address()`: **the address is a field, as an offset from the start of the memory**, not text. An access that was refused by a comparison with the memory's length (§3.4: its offset was past the guard) has no address, because no access was made. In a memory indexed by `i64`, an index past the memory's reservation is clamped to it before the access, so the address such a trap has is the reservation's size plus the offset (and the pad of §3.4, where the offset is not a multiple of the access's size), not the index plus the offset: the trap is right and the address says where the access was made.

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
| `Host` | never seen by the embedder: how a host function's error crosses compiled frames |

### 7.2 The fault handler

One per process, installed when the first engine is made (`sys/signals.rs`, `sys/veh.rs`).

On Linux and macOS it is a signal handler for `SIGSEGV`, `SIGBUS` (macOS reports an access to a protected page as this), `SIGILL` and `SIGFPE`. On Windows it is a vectored exception handler. Either reads the program counter and the kind of fault from the context the system gives it and asks `traphandler::on_fault`, which is safe code and the same on every host:

1. Is a thread of the engine running on this host thread? (A thread-local, set while one is switched to.) If not, the fault is not ours.
2. Is the program counter a trap site of published code? If not, it is not ours.
3. If the fault is an access, the site must be one of `MemoryOutOfBounds` and the address must be inside the reservation of a memory; the offset from that memory's base is the fault address. An access fault anywhere else, at a site that is not a memory access, is not ours.
4. The trap is recorded in the thread, and the handler is told where the thread continues: the program counter, stack pointer and frame pointer in the thread context's entry words.

The handler writes those three registers into the context and returns, and the system resumes the thread in the entry trampoline's handler block (§3.5). A fault that is not ours goes to the handler that was installed before the engine's, or to the default, so a crash of the host is still a crash.

The two tables the handler reads (code and its trap sites, memories and their reservations) are process-wide, because a fault says an address and nothing else. They are written under a lock when a module is published or dropped and a memory is made or freed, and read by the handler on a thread that was running compiled code and so holds neither lock.

### 7.3 After a trap

The thread is as it was before the call: the stack is empty, the entry words are those of the caller, and the thread can be called again. Memory, globals and tables keep what the code wrote before it trapped, as the specification says.

## 8. `unsafe`

The compile crate has none: the workspace's lints forbid it there.

The runtime crate cannot avoid it. It denies `unsafe_code` for the crate and allows it for three modules by name, with the lints of `wasmos-hostmem`: a `// SAFETY:` comment on every block, one unsafe operation per block, a documented contract on every `unsafe fn`.

| Module | What is unsafe in it | What the rest of the crate gets |
|---|---|---|
| `sys/` | `mmap`/`VirtualAlloc` and protection, reading and writing mapped memory, the signal or exception handler and the registers in its context, the instruction cache | `Mapping`: a range the engine owns, whose every read and write is checked against what was made accessible. `install_fault_handler`, which calls safe code |
| `stack/` | The switch between stacks (naked functions in assembly on Unix, fibers on Windows), the first frame of a new stack | `Coroutine::resume` and `Suspender::suspend` |
| `entry.rs` | Calling an entry trampoline by address; being called by compiled code (a host function's shim, the runtime builtins) and turning the addresses it passes back into what the runtime put there | `invoke`, which takes a `FuncData` and slices of values |

Everything else (stores, handles, instantiation, threads, the decision whether a fault is a trap, the tables the handler reads) is safe code. The list of files is in `crates/vm/tests/architecture_guards_engine.rs`, and a file with `unsafe` that is not on it fails the build's tests.

What the safe API cannot check is stated where it is: §6.4 (what a host function holds across `suspend`), and that compiled code is trusted to be what the compiler made. Nothing verifies the machine code; the sandbox is the translator, which is why its memory access is one function.

## 9. Tests

### 9.1 The specification's suite

`crates/wasm-engine/tests/testsuite/` is a copy of [`WebAssembly/testsuite`](https://github.com/WebAssembly/testsuite) (the specification's `test/core`, and the suites of the proposals that are not merged), at the commit the manifest names, never edited. `crates/wasm-engine/tests/spec/README.md` says how it was copied and how to move to a newer commit.

The runner (`tests/spec/`) reads a script with the `wast` crate and honours every directive: `module` (text, binary, quoted, definitions and instances of them), `register`, `invoke`, `assert_return` (with NaN patterns), `assert_trap`, `assert_exhaustion`, `assert_invalid`, `assert_malformed`, `assert_unlinkable`.

**One manifest** (`tests/spec/manifest.txt`) says which features the engine has, which sub-issue brings each one it lacks, which are outside what the engine will ever run, and which features each script needs. From that:

- A script **runs** as soon as the engine has every feature it needs, and then every directive in it has to pass. A directive that cannot run is named in the manifest by file and line with its reason; there are two, both about the text parser of the runner and not about the engine.
- A script that needs a feature a sub-issue brings is **waiting**, and is counted under that issue. Each later issue changes `waits SUB-…` to `has` and does nothing else here.
- A script that is about a feature **outside the profile** (GC, typed function references, multi-memory, relaxed SIMD, the legacy exception instructions, and the proposals that are not yet merged) does not run.
- For a script that does not run, the engine must still **refuse** what it cannot run: every module of the script that is valid in the script and invalid for the features the engine has is given to the engine, which has to refuse it when it is compiled. Accepting one fails the test.
- Many scripts are not about such a feature and still touch one: since GC and multi-memory were merged into the specification, `table.wast`, `global.wast`, `elem.wast`, `data.wast` and `linking.wast` each have some modules with typed references or a second memory. Leaving those scripts out for good would leave tables and linking untested. So the manifest says of such a script which outside features its modules may need (`part`), and the script runs with the rest: each such module is given to the engine, which has to refuse it, the directives about it do not run, and the run counts them. A module that was refused could have written to the tables and memories of the instances it imports from, so every instance that exists at that point is left out from there on.
- A script the manifest does not list fails the test, and so does a script it lists that is gone. Nothing is skipped without a line that says why.

The test prints the three counts (passed, waiting by issue, outside the profile) and the commit. It runs in CI on every host.

Three scripts have modules whose main body also uses a feature outside the profile (`return_call.wast` and `return_call_indirect.wast` have one function returning a typed function reference) or waiting (`proposals/threads/atomic.wast` declares a `shared` memory for SUB-2939). `tests/spec/partial.rs` runs these three scripts **for the part the engine has**, with the text changed in memory and the files as upstream has them; what is taken out is named in that file, line by line:

| Script | Taken out | Directives that pass |
|---|---|---|
| `return_call.wast` | the two functions of "result subtyping" (typed function reference), and the one directive that invokes them | 52 |
| `return_call_indirect.wast` | the table for "result subtyping", and the one directive that invokes it | 83 |
| `proposals/threads/atomic.wast` | the word `shared` from the first module; the second module, which expects a `wait` on a shared memory to time out, and its four directives | 292 |

Every cut has to be needed: each script is also run with one cut at a time left in, and that run has to fail. So when an issue brings what a cut was made for, the test fails and names the cut to take out, and the part that runs grows. These runs are not counted among the scripts that pass: the manifest's count is of whole scripts.

`tests/testsuite-1.0/` is the same suite as it was when WebAssembly 1.0 became a Recommendation, with its own manifest. All 73 scripts run; its skipped directives are each a place where the specification itself changed since 1.0 (e.g. `memory64`, multi-value, multiple tables, and bulk-memory segment-out-of-bounds traps) and the manifest says which for each.

### 9.2 Against upstream

`fuzz/` has a harness that generates modules with `wasm-smith` (of WebAssembly 1.0 with the small proposals, `memory64`, tail calls, the atomic instructions and 128-bit SIMD on; a memory of either index type is at most four pages and up to four tables), runs each in this engine and in unpatched upstream Wasmtime, and compares: whether the module compiles, whether it instantiates, and for every function, called with generated arguments, the results bit for bit (or nullness for references) or the trap, and afterwards the contents of the memory, the slot nullness of every table, and the value of every global (mutable and immutable). The modules import host functions and a global, so calls out to the host and a host function that traps are compared too. A call that exhausts the stack in either engine ends the comparison of that module, since the two need not have the same depth; a chain of tail calls exhausts it in neither, and the harness's tests run chains of millions in both. `wasm-smith` puts atomic instructions on any memory, and declares a quarter of the memories `shared`; the harness takes that word out of the module, so the atomic instructions are compared on memories that are not shared, `wait` and `notify` included. The two engines differ in one place, which the comparison allows and a test pins: a `wait` or `notify` whose index and offset together overflow the index type and are not aligned is `UnalignedAtomic` here, as the specification orders the checks, and out of bounds upstream, which adds the two first. It is a test of the fuzz crate (`cargo test --manifest-path fuzz/Cargo.toml --lib`, on made-up inputs) and a libFuzzer target (`wasm_diff`, run by `scripts/run-fuzz.py`). Upstream is a dependency of that harness only; `fuzz/` is outside the workspace, and an architecture guard checks that nothing of Wasmtime is among the engine's dependencies.

### 9.3 Each trap, on each host

`crates/wasm-engine/tests/traps.rs` raises every trap of §7.1 and checks the code and the fault address; `threads.rs` and `api.rs` test §6 and §4, `memory64.rs` the 64-bit index of memories and tables and the reservation, `tail_calls.rs`, `atomics.rs`, and `simd.rs` what their names say. They run on every host in CI, because what differs between hosts is how a fault reaches the engine, which is most of what can go wrong.

`bounds.rs` is the test of §3.4's one function: **an access outside a memory is a trap at every offset a module can name**. It makes every kind of access (load, store, SIMD loads/stores including 16-byte vector accesses and lane accesses, the four atomic ones, `wait`, `notify`) of every size, at offsets and indices on both sides of each edge the function knows (the memory's length, the guard, the reservation, 2^32, 2^64), for a memory of each index type, before and after it grows, under each layout a configuration gives: the default, a guard of one page, no guard, a reservation the memory fills, a large one. Each of millions of calls has to end as the specification says, which knows none of those edges: a trap if `index + offset + size` is past the length, the access otherwise; with the fault address where the access was made, or none where it was compared; and the memory afterwards holding what the stores that did not trap wrote, and nothing else.

## 10. The crates

| Crate | What | Depends on |
|---|---|---|
| `wasmos-wasm-compile` (`crates/wasm-compile`) | The module model, validation, translation, compilation, linking, trampolines, the layout contract. No `unsafe`. Never runs code. | `cranelift-codegen`, `cranelift-frontend`, `cranelift-native`, `wasmparser` |
| `wasmos-wasm-engine` (`crates/wasm-engine`) | The runtime and the embedding API. | `wasmos-wasm-compile`; `libc` on Unix, `windows-sys` on Windows |

The split is the one between what can be safe and what cannot, and between what an ahead-of-time compiler would need and what only a process that runs code needs.

Neither depends on another crate of the workspace, nor on any part of Wasmtime, nor on anything patched: every dependency is a published crate as published. (Cranelift itself depends on `wasmtime-internal-core`, a crate of support code; that one name is the exception the guard states.) `crates/vm/tests/architecture_guards_engine.rs` checks all of this on the resolved dependency graph, with the list of files that may hold `unsafe`, the single function that addresses guest memory, and that the copies of the suite are kept byte for byte.

The workspace's rules hold in both: no file over 500 lines, no `unwrap`, `expect`, `panic!`, indexing or unchecked arithmetic outside tests.

## 11. What is left room for

None of this is built. Each is a place the design already has.

| What | Where it goes |
|---|---|
| Fuel | The word at offset 8 of the thread context, checked at the safepoints (§3.7). |
| Stopping a thread from outside | A word of the thread context, read at the safepoints. |
| Releasing a module and its instances from a live store (SUB-2943) | A generation in handles and slots (§4.3). |
| Exception handling (SUB-2936) | The validator's features and the translator; the manifest moves its scripts to `has`. |
| Shared memories, and `wait` and `notify` that block (SUB-2939) | `parse.rs` refuses the declaration; `translate/atomics.rs` has the two instructions as what they are on a memory that is not shared. The atomic accesses are already the host's. |
| Pages the embedder protects, a memory the embedder gives, a memory that moves | `FuncEnv::address` and `MemoryPlan` (§3.4): the embedder's memory is asked `MemoryPlan::admits`, and a memory that moves takes the compared form. |
| Freezing a thread and continuing it elsewhere, what the kernel needs for `fork` (SUB-2937) | A thread's stack is the engine's own mapping and its registers are saved in one place. |
| Storing compiled code | An `Artifact` holds no address (§5.2). |
| Spectre hardening (SUB-2944) | The explicit bounds comparisons in `FuncEnv`: of an access with a memory's length (the form of §3.4 that compares), and of a table index. |
| Code larger than 128 MiB on arm64 (SUB-2942, before the cutover) | Veneers in `link.rs`. |

## 12. Hosts

Linux, macOS and Windows, on x86-64 (requiring SSE4.1, including SSE3 and SSSE3; `Engine::new` refuses to start on an x86-64 processor without them unless `Config::baseline` is set) and arm64 (where AdvSIMD/NEON is baseline). What is specific to a host is in `sys/` and `stack/`:

| | Linux | macOS | Windows |
|---|---|---|---|
| Memory | `mmap`, `mprotect` | `mmap`, `mprotect` | `VirtualAlloc`, `VirtualProtect` |
| Faults | signals | signals (`SIGBUS` for protection) | vectored exception handler |
| Stacks | mapping and assembly switch | mapping and assembly switch | fibers |
| Instruction cache (arm64) | cache maintenance instructions | `sys_icache_invalidate` | `FlushInstructionCache` |

On macOS the engine maps code writable, then executable, without `MAP_JIT`; a process under the hardened runtime without the entitlement for unsigned executable memory cannot publish code, and gets `Error::Resource`.

CI runs the engine's tests, the two suites and the comparison with upstream among them, on all six (job `wasm-engine` of `.github/workflows/ci.yml`).
