//! Globals and safepoints: the state compiled code reads that is not a memory or a table
//! (`docs/wasm-engine.md` §3.2, §3.7, §3.8).

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{self, types, InstBuilder, Value};
use cranelift_frontend::FunctionBuilder;

use super::{fixed, plain, value_type, FuncEnv, LAYOUT};
use crate::error::CompileError;
use crate::layout::{builtin, safepoint, thread, GlobalPlace};
use crate::trap::TrapCode;

/// What a safepoint does when the embedder asked for a poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Poll {
    /// Nothing: the request waits for a safepoint that can run one.
    None,
    /// Calls this function of the module, of type `[] -> []`, and goes on.
    Call(u32),
    /// Jumps to this block of the function, which takes no parameters.
    Block(ir::Block),
}

impl FuncEnv<'_> {
    /// The address of a global's cell, as a base and an offset, and its type.
    fn global_place(
        &self,
        b: &mut FunctionBuilder<'_>,
        global: u32,
    ) -> Result<(Value, i32, ir::Type), CompileError> {
        let ty = usize::try_from(global)
            .ok()
            .and_then(|global| self.desc.globals.get(global))
            .ok_or(CompileError::Internal("a global the module does not have"))?;
        let ty = value_type(ty.content);
        Ok(match self.layout.global(global).ok_or(LAYOUT)? {
            GlobalPlace::Inline(offset) => (self.vmctx, offset, ty),
            GlobalPlace::Indirect(offset) => (self.field(b, offset), 0, ty),
            // The cell is in the block of the thread the code runs on, at a place the
            // instance was given. Neither word changes, so a function reads each once.
            GlobalPlace::Thread(offset) => {
                let place = self.field(b, offset);
                let cells = b.ins().load(self.ptr, fixed(), self.thread, thread::GLOBALS);
                (b.ins().iadd(cells, place), 0, ty)
            }
        })
    }

    /// `global.get`.
    pub(crate) fn global_get(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        global: u32,
    ) -> Result<Value, CompileError> {
        let (base, offset, ty) = self.global_place(b, global)?;
        Ok(b.ins().load(ty, plain(), base, offset))
    }

    /// `global.set`.
    pub(crate) fn global_set(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        global: u32,
        value: Value,
    ) -> Result<(), CompileError> {
        let (base, offset, _) = self.global_place(b, global)?;
        b.ins().store(plain(), value, base, offset);
        Ok(())
    }

    /// The stack limit of the thread: the stack pointer stays above it.
    pub(crate) fn stack_limit(&self, b: &mut FunctionBuilder<'_>) -> Value {
        b.ins().load(self.ptr, plain(), self.thread, thread::STACK_LIMIT)
    }

    /// A safepoint: the start of a function or of a loop's body (`docs/wasm-engine.md` §3.7).
    ///
    /// With safepoints off nothing is emitted. With them on, the fast path is the engine's
    /// epoch compared with the thread's deadline word: two loads, of which the compiler
    /// keeps the address of the first, and a branch that is not taken. The rest is out of
    /// line: a call of the runtime, which yields, asks for the poll or says to stop, and
    /// then what `poll` says.
    pub(crate) fn safepoint(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        poll: Poll,
    ) -> Result<(), CompileError> {
        if !self.safepoints {
            return Ok(());
        }
        let epoch_at = b.ins().load(self.ptr, fixed(), self.thread, thread::EPOCH);
        let epoch = b.ins().load(types::I64, plain(), epoch_at, 0);
        let deadline = b.ins().load(types::I64, plain(), self.thread, thread::DEADLINE);
        let due = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, epoch, deadline);
        let slow = b.create_block();
        let next = b.create_block();
        b.set_cold_block(slow);
        b.ins().brif(due, slow, &[], next, &[]);
        b.seal_block(slow);

        b.switch_to_block(slow);
        let can_poll = b.ins().iconst(types::I32, i64::from(poll != Poll::None));
        let results =
            self.call_builtin(b, builtin::SAFEPOINT, &[types::I32], &[types::I32], &[can_poll])?;
        let status = results.first().copied().ok_or(LAYOUT)?;
        let stop = b.ins().icmp_imm_s(IntCC::Equal, status, i64::from(safepoint::TRAP));
        // What ends the call is in the thread, as when a host function fails.
        b.ins().trapnz(stop, TrapCode::Host.to_ir());
        match poll {
            Poll::None => {
                b.ins().jump(next, &[]);
            }
            Poll::Call(func) => {
                let run = b.create_block();
                b.set_cold_block(run);
                b.ins().brif(status, run, &[], next, &[]);
                b.seal_block(run);
                b.switch_to_block(run);
                self.call(b, func, &[])?;
                b.ins().jump(next, &[]);
            }
            Poll::Block(block) => {
                b.ins().brif(status, block, &[], next, &[]);
            }
        }
        b.seal_block(next);
        b.switch_to_block(next);
        Ok(())
    }
}
