//! The ways out of a guest function that do not go to another guest function: returning an
//! address to the caller, leaving for `__a64_signal`, and dropping every frame on the host
//! stack (`unwind_if_deep`).
//!
//! The engine gives every return its own epilogue, which restores the callee-saved registers
//! and the frame: eight instructions or so. A function has one of these exits after every
//! call (for a callee that came back elsewhere), every `svc` and every signal poll, so
//! they were a good part of its code. Each kind is one block per function instead, which
//! the places that use it jump to with the address.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::I64;
use cranelift_codegen::ir::{self, InstBuilder, Value};
use wasmtime_environ::WasmResult;

use super::{Lower, UNWOUND};

/// How much of the host stack a function that calls needs above the engine's limit when it
/// is entered, or it drops every frame instead (`unwind_if_deep`): enough for what it calls
/// before the next such function, which is one function that calls nothing and the module's
/// own functions on the way to it. Small beside the least stack a thread has, so that a
/// function entered with nothing on the host stack below it always goes on.
const RESERVE: i64 = 32 << 10;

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

    /// At the entry of a function that calls, at `pc`, with every register in the register
    /// file. A program that leaves calls without returning from them (`longjmp`, a handler's
    /// `siglongjmp`, a `catch`) leaves their frames on the host stack, and goes on making
    /// calls. When the host stack is within [`RESERVE`] of the engine's limit, the function
    /// returns `pc` instead: every frame below gives it back too, and `__a64_enter` goes on at
    /// `pc` with nothing on the host stack. A frame whose call is still to return loses
    /// nothing by it: its return then reaches its function through `__a64_enter` as well.
    pub(super) fn unwind_if_deep(&mut self, pc: Value) {
        let Some(limit) = self.cx.stack_limit() else { return };
        let sp = self.cx.builder.ins().get_stack_pointer(I64);
        let floor = self.cx.builder.ins().iadd_imm_s(limit, RESERVE);
        let deep = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, sp, floor);
        let (check, unwind, on) = (self.cx.builder.create_block(), self.cx.builder.create_block(), self.cx.builder.create_block());
        self.cx.builder.set_cold_block(check);
        self.cx.builder.set_cold_block(unwind);
        self.cx.builder.ins().brif(deep, check, &[], on, &[]);
        // Returned, the address a program jumps to must not read as the `fork` unwind.
        self.cx.builder.switch_to_block(check);
        let unwound = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, pc, UNWOUND as i64);
        self.cx.builder.ins().brif(unwound, on, &[], unwind, &[]);
        self.cx.builder.switch_to_block(unwind);
        self.exit(pc);
        self.cx.builder.switch_to_block(on);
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
