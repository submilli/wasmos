//! From a guest address that is only known at run time to the function that contains it.
//!
//! The module's function tables hold a function for every [`SLOT_BYTES`] of code
//! (`crate::tables`). With one table, which is every executable whose code is in one place, an
//! indirect call is the engine's `call_indirect` on the slot of the address, once the address
//! is known to have one. With several, it is a call of `__a64_route`, which finds the table
//! first.
//!
//! A dynamically linked process has code in several modules: the executable, the dynamic
//! linker, and each library the linker maps (`docs/arch.md` §8.14). They share one more
//! table, the **directory**, which has a slot for every [`DIRECTORY_BYTES`] of the address
//! space and holds `__a64_arrive` of the module whose code is there. So an address outside
//! the caller's own table is reached in three steps: `__a64_route` of the caller, the
//! directory, and `__a64_arrive` of the module that has it, which is that module's table
//! lookup. An address inside the caller's own table takes the one step it always did.
//!
//! A slot of the directory stands for 64 KiB, and a module's code need not fill them: a
//! program can map pages of its own into the rest and write code there (`docs/abi.md`
//! §18.12). So `__a64_arrive` asked for an address that none of its tables has passes it on
//! to `submilli.__a64_generated`, the host function that runs generated code, which decides
//! by the address whether there is any.
//!
//! A statically linked executable has no directory, and runs generated code too: an address
//! outside its tables goes to the same import, through `__a64_route`. With one table that is
//! a test of the slot before the table is used, as with a directory.
//!
//! [`SLOT_BYTES`]: crate::tables::SLOT_BYTES
//! [`DIRECTORY_BYTES`]: crate::tables::DIRECTORY_BYTES

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::I64;
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::{ForeignCx, ForeignRets};

use super::Layout;
use crate::tables::{TableSpan, DIRECTORY_SHIFT, SLOT_SHIFT};

/// The value of the module's bias global, for a function that is not guest code and so has
/// not read it at its entry. `None` in an executable.
fn bias(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<Option<Value>> {
    layout.bias_global.map(|global| cx.global_get(global)).transpose()
}

/// The slot of `span` that stands for the address `pc`. Past the table's end for an address
/// outside it, below the table's start included: the subtraction wraps.
fn slot(cx: &mut ForeignCx<'_, '_, '_>, span: TableSpan, bias: Option<Value>, pc: Value) -> Value {
    let offset = match bias {
        Some(bias) => {
            let base = cx.builder.ins().iadd_imm_s(bias, span.base as i64);
            cx.builder.ins().isub(pc, base)
        }
        None => cx.builder.ins().iadd_imm_s(pc, (span.base as i64).wrapping_neg()),
    };
    cx.builder.ins().ushr_imm_u(offset, i64::from(SLOT_SHIFT))
}

/// Whether `slot` is one of `span`'s.
fn has_slot(cx: &mut ForeignCx<'_, '_, '_>, span: TableSpan, slot: Value) -> Value {
    let slots = cx.builder.ins().iconst(I64, span.slots as i64);
    cx.builder.ins().icmp(IntCC::UnsignedLessThan, slot, slots)
}

/// Calls the function that contains the address `pc`, with `pc` as its argument. An address
/// that is no code is the host's, which runs generated code there or raises the fault.
/// `None`: the call was lowered to a trap.
pub(super) fn call_at(
    cx: &mut ForeignCx<'_, '_, '_>,
    layout: &Layout,
    bias: Option<Value>,
    pc: Value,
) -> WasmResult<Option<ForeignRets>> {
    if let Some(native) = layout.native {
        return cx.call(native.enter(), &[pc]);
    }
    match layout.tables.as_slice() {
        &[span] => {
            // This module's own code is one step away; `__a64_route` has every other address.
            let slot = slot(cx, span, bias, pc);
            let near = has_slot(cx, span, slot);
            let here = cx.builder.create_block();
            let elsewhere = cx.builder.create_block();
            let after = cx.builder.create_block();
            cx.builder.append_block_param(after, I64);
            cx.builder.ins().brif(near, here, &[], elsewhere, &[]);
            cx.builder.switch_to_block(here);
            let first = |results: Option<ForeignRets>| results.and_then(|results| results.first().copied());
            if let Some(resumed_at) = first(cx.call_indirect(layout.first_table, layout.guest_type, slot, &[pc])?) {
                cx.builder.ins().jump(after, &[resumed_at.into()]);
            }
            cx.builder.switch_to_block(elsewhere);
            if let Some(resumed_at) = first(cx.call(layout.route_func, &[pc])?) {
                cx.builder.ins().jump(after, &[resumed_at.into()]);
            }
            cx.builder.switch_to_block(after);
            Ok(cx.builder.block_params(after).first().map(|&resumed_at| ForeignRets::from_slice(&[resumed_at])))
        }
        _ => cx.call(layout.route_func, &[pc]),
    }
}

/// The tail-call form of [`call_at`]. Ends the block.
pub(super) fn jump_at(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout, bias: Option<Value>, pc: Value) -> WasmResult<()> {
    if let Some(native) = layout.native {
        return cx.return_call(native.enter(), &[pc]);
    }
    match layout.tables.as_slice() {
        &[span] => {
            let slot = slot(cx, span, bias, pc);
            let near = has_slot(cx, span, slot);
            let here = cx.builder.create_block();
            let elsewhere = cx.builder.create_block();
            cx.builder.ins().brif(near, here, &[], elsewhere, &[]);
            cx.builder.switch_to_block(here);
            cx.return_call_indirect(layout.first_table, layout.guest_type, slot, &[pc])?;
            cx.builder.switch_to_block(elsewhere);
            cx.return_call(layout.route_func, &[pc])
        }
        _ => cx.return_call(layout.route_func, &[pc]),
    }
}

/// Continues in the function this module's tables hold for `pc`, if one of the first
/// `tested` tables stands for it; otherwise falls through, in a new block.
fn own_tables(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout, bias: Option<Value>, pc: Value, tested: usize) -> WasmResult<()> {
    for (table, &span) in (layout.first_table..).zip(layout.tables.iter().take(tested)) {
        let slot = slot(cx, span, bias, pc);
        let here = has_slot(cx, span, slot);
        let found = cx.builder.create_block();
        let other = cx.builder.create_block();
        cx.builder.ins().brif(here, found, &[], other, &[]);
        cx.builder.switch_to_block(found);
        cx.return_call_indirect(table, layout.guest_type, slot, &[pc])?;
        cx.builder.switch_to_block(other);
    }
    Ok(())
}

/// `__a64_arrive(pc)`: continues in the function this module's tables hold for `pc`, or in
/// generated code for an address outside them. What the directory holds for the module's
/// code, and what a module with more than one table and no directory calls where one with a
/// single table uses the table directly.
pub fn arrive_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    match layout.native {
        Some(native) => to_native(cx, native),
        None => arrive(cx, layout),
    }
}

/// With native code: the address is looked up there first, and comes back to
/// [`fallback_function`] if that code has nothing for it.
fn to_native(cx: &mut ForeignCx<'_, '_, '_>, native: crate::native::Funcs) -> WasmResult<()> {
    match cx.params().first() {
        Some(&pc) => cx.return_call(native.enter(), &[pc])?,
        None => cx.trap_unreachable(),
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// What the native code calls for an address it has no code for, or code it leaves to the
/// compiled function: what `__a64_route` is in a module without native code.
///
/// Most guest functions of such a module have no compiled body, only one that traps
/// (`Native::runs_compiled`): an address that reaches one of those is no instruction the
/// program can be entered at, and the saved address says which it was. Not of the `svc` slot:
/// `a64.pc` holds the address of the `svc` its function makes (`syscall::svc_function`).
pub fn fallback_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    if let Some(&pc) = cx.params().first() {
        let saved = cx.global_get(Layout::PC)?;
        let is_svc = cx.builder.ins().icmp_imm_u(IntCC::Equal, pc, layout.svc_addr as i64);
        let pc = cx.builder.ins().select(is_svc, saved, pc);
        cx.global_set(Layout::PC, pc)?;
    }
    route(cx, layout)
}

fn arrive(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&pc) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let bias = bias(cx, layout)?;
    own_tables(cx, layout, bias, pc, layout.tables.len())?;
    // No table has the address. The directory sent it here because it is in the same 64 KiB
    // as this module's code; the host runs what is there if that is generated code, and
    // raises the fault a jump to no code is if it is not.
    cx.return_call(layout.generated_import, &[pc])?;
    cx.builder.seal_all_blocks();
    Ok(())
}

/// `__a64_route(pc)`: continues in the function that contains `pc`: one of this module's,
/// or, through the directory, another module's. An address the directory has no module for
/// traps, as a call of an empty table slot does.
pub fn route_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    match layout.native {
        Some(native) => to_native(cx, native),
        None => route(cx, layout),
    }
}

fn route(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(directory) = layout.directory else {
        return arrive(cx, layout);
    };
    let Some(&pc) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let bias = bias(cx, layout)?;
    own_tables(cx, layout, bias, pc, layout.tables.len())?;
    let page = cx.builder.ins().ushr_imm_u(pc, i64::from(DIRECTORY_SHIFT));
    if layout.native.is_some() {
        own_slots(cx, layout, page, pc)?;
    }
    cx.global_set(Layout::PC, pc)?;
    cx.return_call_indirect(directory, layout.guest_type, page, &[pc])?;
    cx.builder.seal_all_blocks();
    Ok(())
}

/// In a module with native code, which is built for where it is (its bias is zero): an
/// address in a slot of the directory that the module's code is in, and in none of its
/// tables, is generated code's. The directory would send it to `__a64_arrive` here, which
/// gives it to the native code, which comes back here.
fn own_slots(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout, page: Value, pc: Value) -> WasmResult<()> {
    for span in &layout.tables {
        let first = span.base >> DIRECTORY_SHIFT;
        let last = span.end().saturating_sub(1) >> DIRECTORY_SHIFT;
        let from_first = cx.builder.ins().iadd_imm_s(page, (first as i64).wrapping_neg());
        let count = cx.builder.ins().iconst(I64, last.saturating_sub(first) as i64);
        let inside = cx.builder.ins().icmp(IntCC::UnsignedLessThanOrEqual, from_first, count);
        let generated = cx.builder.create_block();
        let other = cx.builder.create_block();
        cx.builder.ins().brif(inside, generated, &[], other, &[]);
        cx.builder.switch_to_block(generated);
        cx.return_call(layout.generated_import, &[pc])?;
        cx.builder.switch_to_block(other);
    }
    Ok(())
}
