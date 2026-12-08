//! From a guest address that is only known at run time to the function that contains it.
//!
//! The module's function tables hold a function for every [`SLOT_BYTES`] of code
//! (`crate::tables`). With one table, which is every executable whose code is in one place, an
//! indirect call is the engine's `call_indirect` on the slot of the address. With several, it
//! is a call of `__rv64_route`, which finds the table first.
//!
//! [`SLOT_BYTES`]: crate::tables::SLOT_BYTES

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::I64;
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::{ForeignCx, ForeignRets};

use super::Layout;
use crate::tables::{TableSpan, SLOT_SHIFT};

/// The slot of `span` that stands for the address `pc`. Past the table's end for an address
/// outside it, below the table's start included: the subtraction wraps.
fn slot(cx: &mut ForeignCx<'_, '_, '_>, span: TableSpan, pc: Value) -> Value {
    let offset = cx.builder.ins().iadd_imm_s(pc, (span.base as i64).wrapping_neg());
    cx.builder.ins().ushr_imm_u(offset, i64::from(SLOT_SHIFT))
}

/// Calls the function that the tables hold for the address `pc`, with `pc` as its argument.
/// An address no table has a function for traps. `None`: the call was lowered to a trap.
pub(super) fn call_at(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout, pc: Value) -> WasmResult<Option<ForeignRets>> {
    match layout.tables.as_slice() {
        &[span] => {
            let slot = slot(cx, span, pc);
            cx.call_indirect(0, layout.guest_type, slot, &[pc])
        }
        _ => cx.call(layout.route_func, &[pc]),
    }
}

/// The tail-call form of [`call_at`]. Ends the block.
pub(super) fn jump_at(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout, pc: Value) -> WasmResult<()> {
    match layout.tables.as_slice() {
        &[span] => {
            let slot = slot(cx, span, pc);
            cx.return_call_indirect(0, layout.guest_type, slot, &[pc])
        }
        _ => cx.return_call(layout.route_func, &[pc]),
    }
}

/// `__rv64_route(pc)`: continues in the function the tables hold for `pc`. What a module with
/// more than one table calls where one with a single table uses the table directly.
pub fn route_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&pc) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let Some((&last, before)) = layout.tables.split_last() else {
        cx.trap_unreachable();
        return Ok(());
    };
    for (table, &span) in (0u32..).zip(before) {
        let slot = slot(cx, span, pc);
        let slots = cx.builder.ins().iconst(I64, span.slots as i64);
        let here = cx.builder.ins().icmp(IntCC::UnsignedLessThan, slot, slots);
        let found = cx.builder.create_block();
        let other = cx.builder.create_block();
        cx.builder.ins().brif(here, found, &[], other, &[]);
        cx.builder.switch_to_block(found);
        cx.return_call_indirect(table, layout.guest_type, slot, &[pc])?;
        cx.builder.switch_to_block(other);
    }
    // The last table takes every other address, without a test: one between the tables or
    // outside them all is outside this one too, and traps as an address outside the table
    // of a module with a single table does.
    let slot = slot(cx, last, pc);
    cx.return_call_indirect(before.len() as u32, layout.guest_type, slot, &[pc])?;
    cx.builder.seal_all_blocks();
    Ok(())
}
