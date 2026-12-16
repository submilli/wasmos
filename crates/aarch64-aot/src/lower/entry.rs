//! How a guest function is entered: at its start, at another of its blocks, or with an
//! address that is not its own.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{InstBuilder, Value};
use cranelift_frontend::Switch;
use wasmtime_environ::WasmResult;

use super::{Layout, Lower};
use crate::flow::Flow;
use crate::program::{Block, Term};
use crate::tables::{self, Handoff};

impl Lower<'_, '_, '_, '_> {
    /// Entry: the function's start is the fast path. Any other address inside the function
    /// goes through the dispatch block, which also serves indirect jumps inside the function.
    /// An address outside it arrived through a table slot that holds this function and
    /// stands for another's code too, and goes on to that one.
    pub(super) fn entry(&mut self, index: usize, blocks: &[Block], flow: &Flow) -> WasmResult<()> {
        let Some(&pc) = self.cx.params().first() else {
            self.cx.trap_unreachable();
            return Ok(());
        };
        let Some(first) = self.ir_block(self.func.start) else {
            self.cx.trap_unreachable();
            return Ok(());
        };
        if let Some(global) = self.layout.bias_global {
            self.bias = Some(self.cx.global_get(global)?);
        }
        self.drop_reservation()?;
        // The host stack grows by calls, and a function that makes none adds one frame.
        if blocks.iter().any(|block| matches!(block.term, Term::Call { .. })) {
            self.unwind_if_deep(pc);
        }
        let start = self.addr(self.func.start);
        let at_start = self.cx.builder.ins().icmp(IntCC::Equal, pc, start);
        let fast = self.cx.builder.create_block();
        let slow = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(slow);
        self.cx.builder.ins().brif(at_start, fast, &[], slow, &[]);

        self.cx.builder.switch_to_block(fast);
        self.reload(flow.live_in(0))?;
        self.cx.builder.ins().jump(first, &[]);

        // Not the start. Before anything is loaded: an address outside the function needs
        // none of its registers.
        self.cx.builder.switch_to_block(slow);
        let offset = self.cx.builder.ins().isub(pc, start);
        let size = self.func.end.saturating_sub(self.func.start);
        let inside = self.cx.builder.ins().icmp_imm_u(IntCC::UnsignedLessThan, offset, size as i64);
        let inner = self.cx.builder.create_block();
        let outside = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(outside);
        self.cx.builder.ins().brif(inside, inner, &[], outside, &[]);

        self.cx.builder.switch_to_block(inner);
        self.reload(flow.live_dispatch)?;
        self.cx.builder.def_var(self.dispatch_pc, pc);
        self.cx.builder.ins().jump(self.dispatch, &[]);

        // Only the start of a block is a target, so the cases are the blocks, not the
        // instructions: an edge for every instruction, and with it a stub of register moves,
        // would make the code several times the size of the guest's.
        // `Switch` compares its way to sparse cases and keeps a jump table for dense runs.
        // Everything that jumps here has checked that the address is inside the function.
        let unknown = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(unknown);
        self.cx.builder.switch_to_block(self.dispatch);
        let target = self.cx.builder.use_var(self.dispatch_pc);
        let start = self.addr(self.func.start);
        let offset = self.cx.builder.ins().isub(target, start);
        let mut switch = Switch::new();
        for block in blocks {
            if let Some(ir_block) = self.ir_block(block.start) {
                switch.set_entry(u128::from(block.start.saturating_sub(self.func.start)), ir_block);
            }
        }
        switch.emit(self.cx.builder, offset, unknown);

        // An address inside the function that starts no block. The register file is up to
        // date on every path here (the entry has changed nothing, and an indirect jump stores
        // before it dispatches), so the function's enter-anywhere copy can take over if it
        // has one. Otherwise, `__a64_resume` steps the code on the reference executor until
        // it reaches a block start (or a fault/signal), covering fault handlers that return
        // to the faulting instruction or the one after it (`docs/abi.md` §18.6).
        self.cx.builder.switch_to_block(unknown);
        let target = self.cx.builder.use_var(self.dispatch_pc);
        match self.prog.map_or(Err(0), |prog| prog.twins.binary_search(&index)) {
            Ok(ordinal) if !self.twin => {
                self.cx.return_call(self.layout.first_twin_func.saturating_add(ordinal as u32), &[target])?;
            }
            _ => {
                self.cx.return_call(self.layout.resume_func, &[target])?;
            }
        }

        self.cx.builder.switch_to_block(outside);
        self.hand_on(index, pc)
    }

    /// Passes an address outside the function to the function whose it is, if this one holds
    /// the table slot of that address (`tables`). The enter-anywhere copy is in no table.
    /// Ends the block.
    fn hand_on(&mut self, index: usize, pc: Value) -> WasmResult<()> {
        let handoffs = match self.prog {
            Some(prog) if !self.twin => tables::handoffs(&prog.functions, index),
            _ => Vec::new(),
        };
        for Handoff { from, until, to } in handoffs {
            let len = until.saturating_sub(from) as i64;
            let from = self.addr(from);
            let offset = self.cx.builder.ins().isub(pc, from);
            let theirs = self.cx.builder.ins().icmp_imm_u(IntCC::UnsignedLessThan, offset, len);
            let hand = self.cx.builder.create_block();
            let rest = self.cx.builder.create_block();
            self.cx.builder.ins().brif(theirs, hand, &[], rest, &[]);
            self.cx.builder.switch_to_block(hand);
            self.cx.return_call(self.layout.first_guest_func.saturating_add(to as u32), &[pc])?;
            self.cx.builder.switch_to_block(rest);
        }
        self.nowhere(pc)
    }

    /// Ends the block, and the process, for an address that is no instruction.
    fn nowhere(&mut self, pc: Value) -> WasmResult<()> {
        self.cx.global_set(Layout::PC, pc)?;
        self.cx.trap_unreachable();
        Ok(())
    }
}
