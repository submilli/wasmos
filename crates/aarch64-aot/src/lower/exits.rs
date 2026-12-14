//! The ways out of a guest function that do not go to another guest function: returning an
//! address to the caller, and leaving for `__a64_signal`.
//!
//! The engine gives every return its own epilogue, which restores the callee-saved registers
//! and the frame: eight instructions or so. A function has one of these exits after every
//! call (for a callee that came back elsewhere), every `svc` and every signal poll, so
//! they were a good part of its code. Each kind is one block per function instead, which
//! the places that use it jump to with the address.

use cranelift_codegen::ir::types::I64;
use cranelift_codegen::ir::{self, InstBuilder, Value};
use wasmtime_environ::WasmResult;

use super::Lower;

/// The shared exit blocks of a function, created on first use.
#[derive(Default)]
pub(super) struct Exits {
    ret: Option<ir::Block>,
    signal: Option<ir::Block>,
    /// In a region: returns a value to the loop that runs regions (`region`).
    stop: Option<ir::Block>,
}

impl Lower<'_, '_, '_, '_> {
    /// Returns `pc` to the caller: the address execution continues at. In a region, goes on
    /// at `pc` in whatever the table of regions has for it. Ends the block.
    pub(super) fn exit(&mut self, pc: Value) {
        let block = match self.exits.ret {
            Some(block) => block,
            None => {
                let block = self.exit_block();
                self.exits.ret = Some(block);
                block
            }
        };
        self.cx.builder.ins().jump(block, &[pc.into()]);
    }

    /// Leaves the function for `__a64_signal(pc)`, with every register in the register file.
    /// Execution continues at the address that returns: in a handler, or at `pc` again if no
    /// signal was waiting after all. Ends the block.
    pub(super) fn leave_to_signal(&mut self, pc: Value) -> WasmResult<()> {
        let block = match self.exits.signal {
            Some(block) => block,
            None => {
                let block = self.exit_block();
                self.exits.signal = Some(block);
                block
            }
        };
        self.cx.builder.ins().jump(block, &[pc.into()]);
        Ok(())
    }

    /// In a region: returns `value` to the loop that runs regions. Ends the block.
    pub(super) fn stop(&mut self, value: Value) {
        let block = match self.exits.stop {
            Some(block) => block,
            None => {
                let block = self.exit_block();
                self.exits.stop = Some(block);
                block
            }
        };
        self.cx.builder.ins().jump(block, &[value.into()]);
    }

    fn exit_block(&mut self) -> ir::Block {
        let block = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(block);
        self.cx.builder.append_block_param(block, I64);
        block
    }

    /// Fills in the exit blocks the function used. Last: the other blocks that are filled in
    /// at the end (polls, the fault block) leave through them.
    pub(super) fn fill_exits(&mut self) -> WasmResult<()> {
        if let Some(block) = self.exits.ret {
            self.cx.builder.switch_to_block(block);
            if let Some(&pc) = self.cx.builder.block_params(block).first() {
                match self.hart {
                    Some(_) => self.region_continue(pc)?,
                    None => self.cx.return_(&[pc]),
                }
            }
        }
        if let Some(block) = self.exits.stop {
            self.cx.builder.switch_to_block(block);
            if let Some(&value) = self.cx.builder.block_params(block).first() {
                self.region_return(value);
            }
        }
        if let Some(block) = self.exits.signal {
            self.cx.builder.switch_to_block(block);
            if let Some(&pc) = self.cx.builder.block_params(block).first() {
                self.cx.return_call(self.layout.signals.deliver_func, &[pc])?;
            }
        }
        Ok(())
    }
}
