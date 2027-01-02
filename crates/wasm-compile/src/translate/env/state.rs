//! Globals and safepoints: the state compiled code reads that is not a memory or a table
//! (`docs/wasm-engine.md` §3.2, §3.7, §3.8).

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{self, types, InstBuilder, Value};
use cranelift_codegen::isa::CallConv;
use cranelift_frontend::FunctionBuilder;

use super::calls::handled;
use super::{fixed, plain, value_type, FuncEnv, LAYOUT};
use crate::error::CompileError;
use crate::layout::{safepoint, thread, GlobalPlace};
use crate::module::ConstOp;
use crate::trap::TrapCode;
use crate::types::ValType;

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
            // One that is a known distance after another is reached from that one's
            // place, so a function that uses many of them reads one place, and none if
            // the module says which cell it is.
            GlobalPlace::Thread(offset) => {
                let cells = b.ins().load(self.ptr, fixed(), self.thread, thread::GLOBALS);
                if let Some(at) = self.layout.thread_fixed(global) {
                    return Ok((cells, at, ty));
                }
                let (offset, ahead) = self.layout.thread_run(global).unwrap_or((offset, 0));
                let place = self.field(b, offset);
                (b.ins().iadd(cells, place), ahead, ty)
            }
        })
    }

    /// `global.get`.
    pub(crate) fn global_get(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        global: u32,
    ) -> Result<Value, CompileError> {
        if let Some(constant) = self.constant_global(b, global) {
            return Ok(constant);
        }
        let (base, offset, ty) = self.global_place(b, global)?;
        Ok(b.ins().load(ty, plain(), base, offset))
    }

    /// The value of a global that is known where the module is compiled: one the module
    /// defines, that nothing can change, and whose initial value is a number. Code that
    /// finds its data at a base the module gives as such a global is then compiled for
    /// that base, and a loop reads nothing for it.
    ///
    /// Not a thread-scoped one, whose value is the thread's.
    fn constant_global(&self, b: &mut FunctionBuilder<'_>, global: u32) -> Option<Value> {
        let index = usize::try_from(global).ok()?;
        let ty = self.desc.globals.get(index).filter(|ty| !ty.mutable)?;
        if matches!(self.layout.global(global)?, GlobalPlace::Thread(_)) {
            return None;
        }
        let defined = index.checked_sub(usize::try_from(self.desc.imported_globals).ok()?)?;
        let [op] = self.desc.global_inits.get(defined)?.ops.as_slice() else { return None };
        Some(match (*op, ty.content) {
            (ConstOp::I32Const(value), ValType::I32) => b.ins().iconst(types::I32, i64::from(value)),
            (ConstOp::I64Const(value), ValType::I64) => b.ins().iconst(types::I64, value),
            (ConstOp::F32Const(bits), ValType::F32) => b.ins().f32const(ir::immediates::Ieee32::with_bits(bits)),
            (ConstOp::F64Const(bits), ValType::F64) => b.ins().f64const(ir::immediates::Ieee64::with_bits(bits)),
            _ => return None,
        })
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
    /// clock compared with the thread's word of when it looks next: a load, of an address
    /// the compiler keeps, and a branch that is not taken. The word is read where the
    /// function starts, which is its first safepoint, and kept: the clock passes whatever
    /// a function kept once there is something to find. The rest is out of line: the word
    /// read again, since a function this one called may have looked, and only if the
    /// clock has reached that too a call of the runtime, which yields, asks for the poll
    /// or says to stop, and then what `poll` says.
    ///
    /// That call preserves every register (`Compiler::safepoint_call`), so what is alive
    /// across a safepoint stays where it is and the function saves nothing for it. It runs
    /// the poll function too, when that is a function with a record in the instance: a
    /// call made here would be an ordinary one, and cost the function what the other was
    /// made not to. Inside a `try_table` the call has its handler, as the poll had.
    pub(crate) fn safepoint(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        poll: Poll,
    ) -> Result<(), CompileError> {
        if !self.safepoints {
            return Ok(());
        }
        let word = |b: &mut FunctionBuilder<'_>, thread| {
            b.ins().load(types::I64, plain(), thread, thread::DEADLINE)
        };
        let clock_at = b.ins().load(self.ptr, fixed(), self.thread, thread::EPOCH);
        let clock = b.ins().load(types::I64, plain(), clock_at, 0);
        let slow = b.create_block();
        let next = b.create_block();
        b.set_cold_block(slow);
        let kept = match self.looks_at {
            // What the function kept may be old.
            Some(kept) => {
                let again = b.create_block();
                b.set_cold_block(again);
                let looks_at = b.use_var(kept);
                let due = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, clock, looks_at);
                b.ins().brif(due, again, &[], next, &[]);
                b.seal_block(again);
                b.switch_to_block(again);
                let looks_at = word(b, self.thread);
                b.def_var(kept, looks_at);
                let due = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, clock, looks_at);
                b.ins().brif(due, slow, &[], next, &[]);
                kept
            }
            None => {
                let kept = b.declare_var(types::I64);
                self.looks_at = Some(kept);
                let looks_at = word(b, self.thread);
                b.def_var(kept, looks_at);
                let due = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, clock, looks_at);
                b.ins().brif(due, slow, &[], next, &[]);
                kept
            }
        };
        b.seal_block(slow);

        b.switch_to_block(slow);
        let can_poll = b.ins().iconst(types::I32, i64::from(poll != Poll::None));
        let sig = match self.safepoint_sig {
            Some(sig) => sig,
            None => {
                let mut sig = ir::Signature::new(CallConv::PreserveAll);
                let ptr = ir::AbiParam::new(self.ptr);
                sig.params.extend([ptr, ptr, ir::AbiParam::new(types::I32), ptr]);
                let sig = b.import_signature(sig);
                self.safepoint_sig = Some(sig);
                sig
            }
        };
        // What the slow half runs itself, and what is left for here.
        let (record, poll, runs_poll) = match poll {
            Poll::Call(func) if self.has_record(func) => (self.ref_func(b, func)?, Poll::None, true),
            _ => (b.ins().iconst(self.ptr, 0), poll, false),
        };
        // Read here and not once for the function: nothing of this is on the fast path.
        let slow_half = b.ins().load(self.ptr, plain(), self.thread, thread::SAFEPOINT_CALL);
        let args = [self.vmctx, self.thread, can_poll, record];
        match self.landing.filter(|_| runs_poll) {
            None => {
                b.ins().call_indirect(sig, slow_half, &args);
            }
            // What the poll function throws is caught where the code was.
            Some(landing) => {
                let (table, after, _) = handled(b, sig, landing)?;
                b.ins().try_call_indirect(slow_half, &args, table);
                b.set_cold_block(after);
                b.seal_block(after);
                b.switch_to_block(after);
            }
        }
        let status = b.ins().load(types::I32, plain(), self.thread, thread::SAFEPOINT_ANSWER);
        let stop = b.ins().icmp_imm_s(IntCC::Equal, status, i64::from(safepoint::TRAP));
        // What ends the call is in the thread, as when a host function fails.
        b.ins().trapnz(stop, TrapCode::Host.to_ir());
        // The runtime wrote the word for the clock it found.
        let looks_at = word(b, self.thread);
        b.def_var(kept, looks_at);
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
