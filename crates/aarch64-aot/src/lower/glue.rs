//! The functions of a translated module that are not guest code: process entry, the loop that
//! keeps guest code running, and the target of jumps to nowhere.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64};
use cranelift_codegen::ir::{self, InstBuilder, MemFlagsData, Value};
use cranelift_frontend::Variable;
use wasmos_abi::kernel_block;
use wasmos_abi::syscalls::WasmScalar;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::{indirect, Layout, SyscallImport, UNWOUND};
use crate::envelope::PAGE;

/// Kernel block fields (`docs/abi.md` §6), in the types the code generator takes them in.
pub(super) const KB_STATE: u32 = kernel_block::STATE_OFFSET as u32;
pub(super) const KB_SIGNAL_PENDING: u32 = kernel_block::SIGNAL_PENDING_OFFSET as u32;
const KB_FORK_RESULT: u32 = kernel_block::FORK_RESULT_OFFSET as u32;
const STATE_RUNNING: i64 = kernel_block::STATE_RUNNING as i64;
pub(super) const STATE_UNWINDING: i64 = kernel_block::STATE_UNWINDING as i64;
pub(super) const STATE_REWINDING: i64 = kernel_block::STATE_REWINDING as i64;

const PROT_NONE: i64 = 0;

/// Auxiliary vector entries that describe an ELF image.
const AT_PHDR: i64 = 3;
const AT_PHENT: i64 = 4;
const AT_PHNUM: i64 = 5;
const AT_ENTRY: i64 = 9;

/// `_start()`: the entry the kernel calls for a new process, and again after a `fork`.
pub fn start_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout, segments: &[(u64, u32)]) -> WasmResult<()> {
    let Some(state) = kernel_block_load(cx, I32, KB_STATE)? else { return Ok(()) };
    let rewinding = cx.builder.ins().icmp_imm_u(IntCC::Equal, state, STATE_REWINDING);
    let after_fork = cx.builder.create_block();
    let first_start = cx.builder.create_block();
    cx.builder.set_cold_block(after_fork);
    cx.builder.ins().brif(rewinding, after_fork, &[], first_start, &[]);

    cx.builder.switch_to_block(after_fork);
    rewind(cx, layout)?;

    cx.builder.switch_to_block(first_start);
    for (index, &(vaddr, len)) in segments.iter().enumerate() {
        let dst = cx.builder.ins().iconst(I64, vaddr as i64);
        let src = cx.builder.ins().iconst(I32, 0);
        let len = cx.builder.ins().iconst(I32, i64::from(len));
        cx.memory_init(Layout::MEMORY, index as u32, dst, src, len)?;
    }
    if let Some(mprotect) = layout.mprotect {
        // A stack overflow has to fault, not run into the image below (`docs/abi.md` §3).
        let guard = cx.builder.ins().iconst(I64, layout.stack_guard as i64);
        let len = cx.builder.ins().iconst(I64, PAGE as i64);
        let none = cx.builder.ins().iconst(I32, PROT_NONE);
        cx.call(mprotect.func, &[guard, len, none])?;
    }
    let mut described = Vec::new();
    if let Some(phdr) = layout.phdr {
        described.extend([(AT_PHDR, phdr.addr), (AT_PHENT, phdr.entry_size), (AT_PHNUM, phdr.count)]);
    }
    // A dynamic linker runs first, from the address the kernel left in `a64.pc`, and it
    // jumps to the program's own entry point when it is done: it needs to be told where.
    let entry = if layout.interp {
        described.push((AT_ENTRY, layout.entry));
        cx.global_get(Layout::PC)?
    } else {
        cx.builder.ins().iconst(I64, layout.entry as i64)
    };
    if !described.is_empty() {
        describe_image(cx, &described)?;
    }
    cx.return_call(layout.enter_func, &[entry])?;
    cx.builder.seal_all_blocks();
    Ok(())
}

/// `fork` step 5 (`docs/abi.md` §8.1): the kernel has called the thread's entry again, in both
/// processes. All there is to restore is already in the globals and in memory, so rewinding
/// is one jump to the saved address with `fork`'s result in `x0`. Ends the block.
pub(super) fn rewind(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some((addr, flags)) = kernel_block_field(cx, KB_STATE, 4)? else { return Ok(()) };
    let running = cx.builder.ins().iconst(I32, STATE_RUNNING);
    cx.builder.ins().store(flags, running, addr, 0);
    let Some(result) = kernel_block_load(cx, I64, KB_FORK_RESULT)? else { return Ok(()) };
    cx.global_set(Layout::x_global(0), result)?;
    // The child of a `vfork`-style `clone` starts on the stack the call named.
    let child_sp = cx.global_get(Layout::CHILD_SP)?;
    let zero = cx.builder.ins().iconst(I64, 0);
    cx.global_set(Layout::CHILD_SP, zero)?;
    let is_child = cx.builder.ins().icmp(IntCC::Equal, result, zero);
    let sp = cx.global_get(Layout::SP)?;
    let on_child_stack = cx.builder.ins().select(is_child, child_sp, zero);
    let moved = cx.builder.ins().icmp(IntCC::NotEqual, on_child_stack, zero);
    let new_sp = cx.builder.ins().select(moved, child_sp, sp);
    cx.global_set(Layout::SP, new_sp)?;
    let pc = cx.global_get(Layout::PC)?;
    cx.return_call(layout.enter_func, &[pc])
}

/// Calls the typed import `import` with `args`, each narrowed to the type the import takes.
/// `None`: the call was lowered to a trap.
pub(super) fn call_import(cx: &mut ForeignCx<'_, '_, '_>, import: SyscallImport, args: &[Value]) -> WasmResult<Option<Value>> {
    let args: Vec<Value> = args
        .iter()
        .zip(import.params)
        .map(|(&value, param)| match param {
            WasmScalar::I64 => value,
            WasmScalar::I32 => cx.builder.ins().ireduce(I32, value),
        })
        .collect();
    Ok(cx.call(import.func, &args)?.and_then(|results| results.first().copied()))
}

/// Adds `entries` to the auxiliary vector of the argument block at `sp` (`docs/abi.md` §4).
///
/// The kernel describes a process, not an ELF file: it has no program headers to report. The
/// AArch64 libc looks for them (for the thread-local storage template, and to relocate a
/// position-independent executable), and the translator is the one that knows where they are.
/// Everything below the vector's terminator moves down to make room, `sp` with it.
fn describe_image(cx: &mut ForeignCx<'_, '_, '_>, entries: &[(i64, u64)]) -> WasmResult<()> {
    let room = (entries.len() as i64).saturating_mul(16);
    let old_sp = cx.global_get(Layout::SP)?;
    // Find the terminator: past `argc`, `argv` and its null, `envp` and its null.
    let cursor = cx.builder.declare_var(I64);
    let first_arg = cx.builder.ins().iadd_imm_s(old_sp, 8);
    cx.builder.def_var(cursor, first_arg);
    for (step, then_skip) in [(8, 8), (8, 8), (16, 0)] {
        skip_to_zero(cx, cursor, step);
        let at = cx.builder.use_var(cursor);
        let next = cx.builder.ins().iadd_imm_s(at, then_skip);
        cx.builder.def_var(cursor, next);
    }
    let terminator = cx.builder.use_var(cursor);

    // Move `[old_sp, terminator)` down, lowest word first.
    let from = cx.builder.declare_var(I64);
    cx.builder.def_var(from, old_sp);
    let head = cx.builder.create_block();
    let body = cx.builder.create_block();
    let moved = cx.builder.create_block();
    cx.builder.ins().jump(head, &[]);
    cx.builder.switch_to_block(head);
    let at = cx.builder.use_var(from);
    let more = cx.builder.ins().icmp(IntCC::UnsignedLessThan, at, terminator);
    cx.builder.ins().brif(more, body, &[], moved, &[]);
    cx.builder.switch_to_block(body);
    let word = load_word(cx, at);
    let to = cx.builder.ins().iadd_imm_s(at, room.saturating_neg());
    store_word(cx, to, word);
    let next = cx.builder.ins().iadd_imm_s(at, 8);
    cx.builder.def_var(from, next);
    cx.builder.ins().jump(head, &[]);
    cx.builder.switch_to_block(moved);

    // The new entries take the freed slots right below the terminator.
    for (&(key, value), below) in entries.iter().zip((1..=entries.len() as i64).rev()) {
        let slot = cx.builder.ins().iadd_imm_s(terminator, below.saturating_mul(-16));
        let key = cx.builder.ins().iconst(I64, key);
        store_word(cx, slot, key);
        let slot = cx.builder.ins().iadd_imm_s(slot, 8);
        let value = cx.builder.ins().iconst(I64, value as i64);
        store_word(cx, slot, value);
    }
    let new_sp = cx.builder.ins().iadd_imm_s(old_sp, room.saturating_neg());
    cx.global_set(Layout::SP, new_sp)
}

/// Advances `cursor` by `step` until the word it points at is zero.
fn skip_to_zero(cx: &mut ForeignCx<'_, '_, '_>, cursor: Variable, step: i64) {
    let head = cx.builder.create_block();
    let body = cx.builder.create_block();
    let done = cx.builder.create_block();
    cx.builder.ins().jump(head, &[]);
    cx.builder.switch_to_block(head);
    let at = cx.builder.use_var(cursor);
    let word = load_word(cx, at);
    cx.builder.ins().brif(word, body, &[], done, &[]);
    cx.builder.switch_to_block(body);
    let next = cx.builder.ins().iadd_imm_s(at, step);
    cx.builder.def_var(cursor, next);
    cx.builder.ins().jump(head, &[]);
    cx.builder.switch_to_block(done);
}

fn load_word(cx: &mut ForeignCx<'_, '_, '_>, addr: Value) -> Value {
    load(cx, I64, addr, 0)
}

fn store_word(cx: &mut ForeignCx<'_, '_, '_>, addr: Value, word: Value) {
    store(cx, addr, 0, word);
}

/// Loads a `ty` from guest address `addr + offset`, through the engine's bounds check.
pub(super) fn load(cx: &mut ForeignCx<'_, '_, '_>, ty: ir::Type, addr: Value, offset: u32) -> Value {
    match cx.heap_addr(Layout::MEMORY, addr, offset, ty.bytes() as u8) {
        Some((native, flags)) => cx.builder.ins().load(ty, flags, native, 0),
        None => {
            unreachable_value(cx);
            cx.builder.ins().iconst(I64, 0)
        }
    }
}

/// Stores `value` at guest address `addr + offset`, through the engine's bounds check.
pub(super) fn store(cx: &mut ForeignCx<'_, '_, '_>, addr: Value, offset: u32, value: Value) {
    let size = cx.builder.func.dfg.value_type(value).bytes() as u8;
    match cx.heap_addr(Layout::MEMORY, addr, offset, size) {
        Some((native, flags)) => {
            cx.builder.ins().store(flags, value, native, 0);
        }
        None => {
            unreachable_value(cx);
        }
    }
}

/// After a bounds check that always fails: a trap ended the block, and what follows is dead.
fn unreachable_value(cx: &mut ForeignCx<'_, '_, '_>) -> Value {
    let dead = cx.builder.create_block();
    cx.builder.switch_to_block(dead);
    cx.builder.ins().iconst(I64, 0)
}

/// The native address and access flags of a kernel block field of the running thread.
fn kernel_block_field(cx: &mut ForeignCx<'_, '_, '_>, offset: u32, size: u8) -> WasmResult<Option<(Value, MemFlagsData)>> {
    let block = cx.global_get(Layout::KERNEL_BLOCK)?;
    Ok(cx.heap_addr(Layout::MEMORY, block, offset, size))
}

pub(super) fn kernel_block_load(cx: &mut ForeignCx<'_, '_, '_>, ty: ir::Type, offset: u32) -> WasmResult<Option<Value>> {
    let field = kernel_block_field(cx, offset, ty.bytes() as u8)?;
    Ok(field.map(|(addr, flags)| cx.builder.ins().load(ty, flags, addr, 0)))
}

/// `__a64_enter(pc)`: calls the function containing `pc`, then the one containing the
/// address it returns, and so on. The process ends through a trap raised by `exit`; the only
/// return is the `fork` unwind, back to the kernel through `_start`.
pub fn enter_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let pc_var = cx.builder.declare_var(I64);
    let Some(&first) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    cx.builder.def_var(pc_var, first);
    let body = cx.builder.create_block();
    cx.builder.ins().jump(body, &[]);
    cx.builder.switch_to_block(body);
    let pc = cx.builder.use_var(pc_var);
    let unwound = cx.builder.ins().icmp_imm_u(IntCC::Equal, pc, UNWOUND as i64);
    let leave = cx.builder.create_block();
    let step = cx.builder.create_block();
    cx.builder.set_cold_block(leave);
    cx.builder.ins().brif(unwound, leave, &[], step, &[]);
    cx.builder.switch_to_block(leave);
    cx.return_(&[]);
    cx.builder.switch_to_block(step);
    // Native code checks for preemption and signals where it can go round without end,
    // and coming back here is one such way that it does not see.
    let results = match layout.native {
        Some(native) => {
            let polled = cx.call(native.compiled(crate::native::Helper::Poll), &[pc])?;
            let Some(&pc) = polled.as_ref().and_then(|results| results.first()) else { return Ok(()) };
            cx.call(native.run(), &[pc])?
        }
        None => indirect::call_at(cx, layout, None, pc)?,
    };
    if let Some(&next) = results.as_ref().and_then(|results| results.first()) {
        cx.builder.def_var(pc_var, next);
        cx.builder.ins().jump(body, &[]);
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// Receives control for an address in code that no function covers.
pub fn unknown_function(cx: &mut ForeignCx<'_, '_, '_>) -> WasmResult<()> {
    if let Some(&pc) = cx.params().first() {
        cx.global_set(Layout::PC, pc)?;
    }
    cx.trap_unreachable();
    Ok(())
}

/// With native code: what that code calls where compiled code has the engine's preemption
/// check, with the address it is at. The check is this function's own, at its entry, and
/// what it finds is a signal to deliver (`signal`): then the address that comes back is the
/// handler's.
pub fn poll_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&pc) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    cx.return_(&[pc]);
    if let Some(poll) = cx.entry_poll() {
        cx.builder.set_cold_block(poll);
        cx.builder.switch_to_block(poll);
        cx.return_call(layout.signals.deliver_func, &[pc])?;
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// `__a64_fault_resume(pc)`: entry point for a replacement fiber after a trapping guest
/// instruction whose fault signal was queued for a handler (`docs/abi.md` §18.6). Delivers
/// the queued signal through `__a64_signal(pc)` and tail-calls `__a64_enter(handler)` so the
/// fiber can later unwind for `fork` or exit identically to `_start`.
pub fn fault_resume_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&pc) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let Some(handler) = cx.call(layout.signals.deliver_func, &[pc])?.and_then(|results| results.first().copied()) else {
        return Ok(());
    };
    cx.return_call(layout.enter_func, &[handler])?;
    cx.builder.seal_all_blocks();
    Ok(())
}
