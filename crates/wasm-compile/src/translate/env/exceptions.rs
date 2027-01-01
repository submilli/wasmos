//! Exceptions as compiled code has them: a word that is the address of an exception the
//! thread keeps, or zero (`docs/wasm-engine.md` §7.6).
//!
//! Compiled code makes one through the runtime and writes its values itself, compares its
//! tag and reads its values itself when it catches, and goes to the runtime again for the
//! two things it cannot do: leave the frame, and say that the frame now holds a reference.

use cranelift_codegen::ir::{
    types, Block, BlockArg, InstBuilder, StackSlotData, StackSlotKind, Value,
};
use cranelift_frontend::FunctionBuilder;

use super::{fixed, slot_mem, value_type, FuncEnv, LAYOUT};
use crate::error::CompileError;
use crate::layout::{builtin, exception, VALUE_SLOT};
use crate::translate::simd::canonicalize_v128;
use crate::trap::TrapCode;
use crate::types::FuncType;

const NO_TAG: CompileError = CompileError::Internal("a tag the module does not have");

/// Where value `index` of an exception is.
fn value_offset(index: usize) -> Result<i32, CompileError> {
    u32::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(VALUE_SLOT))
        .and_then(|offset| offset.checked_add(exception::HEADER))
        .and_then(|offset| i32::try_from(offset).ok())
        .ok_or(CompileError::TooLarge("a tag's type"))
}

impl FuncEnv<'_> {
    /// The type of the module's tag `tag`: its parameters are what an exception carries.
    pub(crate) fn tag_type(&self, tag: u32) -> Result<&FuncType, CompileError> {
        self.desc.tag_type(tag).ok_or(NO_TAG)
    }

    /// The identity of the module's tag `tag` in this instance.
    fn tag_identity(&self, b: &mut FunctionBuilder<'_>, tag: u32) -> Result<Value, CompileError> {
        let at = self.layout.tag(tag).ok_or(LAYOUT)?;
        Ok(b.ins().load(types::I64, fixed(), self.vmctx, at))
    }

    /// `throw`, up to where the exception exists: a new one of `tag` with `values`.
    pub(crate) fn exception_new(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        tag: u32,
        values: &[Value],
    ) -> Result<Value, CompileError> {
        let identity = self.tag_identity(b, tag)?;
        let fp = b.ins().get_frame_pointer(self.ptr);
        let params = [types::I64, self.ptr];
        let made =
            self.call_builtin(b, builtin::EXCEPTION_NEW, &params, &[self.ptr], &[identity, fp])?;
        let exn = made.first().copied().ok_or(LAYOUT)?;
        // The runtime has no such tag: what is wrong is in the thread.
        b.ins().trapz(exn, TrapCode::Host.to_ir());
        for (index, value) in values.iter().enumerate() {
            let value = canonicalize_v128(b, *value);
            b.ins().store(slot_mem(), value, exn, value_offset(index)?);
        }
        Ok(exn)
    }

    /// Whether the exception at `exn` was thrown with the module's tag `tag`.
    pub(crate) fn exception_is(
        &self,
        b: &mut FunctionBuilder<'_>,
        exn: Value,
        tag: u32,
    ) -> Result<Value, CompileError> {
        let thrown = b.ins().load(types::I64, slot_mem(), exn, exception::TAG);
        let wanted = self.tag_identity(b, tag)?;
        Ok(b.ins().icmp(cranelift_codegen::ir::condcodes::IntCC::Equal, thrown, wanted))
    }

    /// The values of the exception at `exn`, which was thrown with the module's tag `tag`.
    pub(crate) fn exception_values(
        &self,
        b: &mut FunctionBuilder<'_>,
        exn: Value,
        tag: u32,
    ) -> Result<Vec<Value>, CompileError> {
        let mut values = Vec::new();
        for (index, ty) in self.tag_type(tag)?.params().iter().enumerate() {
            values.push(b.ins().load(value_type(*ty), slot_mem(), exn, value_offset(index)?));
        }
        Ok(values)
    }

    /// Says that this frame holds a reference to the exception at `exn` from now on.
    /// `roots` is every other reference to an exception the frame has, or `None` if that
    /// cannot be listed here.
    pub(crate) fn exception_hold(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        exn: Value,
        roots: Option<&[Value]>,
    ) -> Result<(), CompileError> {
        let fp = b.ins().get_frame_pointer(self.ptr);
        let (at, count) = match roots {
            None => (b.ins().iconst(self.ptr, 0), -1),
            Some([]) => (b.ins().iconst(self.ptr, 0), 0),
            Some(roots) => {
                let count = i32::try_from(roots.len()).map_err(|_| LAYOUT)?;
                let bytes = count.unsigned_abs().checked_mul(8).ok_or(LAYOUT)?;
                // One list for the function: every clause of it writes the same locals.
                let slot = match self.roots {
                    Some((slot, size)) if size >= bytes => slot,
                    _ => {
                        let data = StackSlotData::new(StackSlotKind::ExplicitSlot, bytes, 3);
                        let slot = b.create_sized_stack_slot(data);
                        self.roots = Some((slot, bytes));
                        slot
                    }
                };
                for (index, root) in (0i32..).zip(roots) {
                    b.ins().stack_store(self.ptr, *root, slot, index.saturating_mul(8));
                }
                (b.ins().stack_addr(self.ptr, slot, 0), count)
            }
        };
        let count = b.ins().iconst(types::I32, i64::from(count));
        let params = [self.ptr, self.ptr, self.ptr, types::I32];
        self.call_builtin(b, builtin::EXCEPTION_HOLD, &params, &[], &[exn, fp, at, count])?;
        Ok(())
    }

    /// The exception at `exn` goes on from here: to `landing`, the `try_table` of this
    /// function that the code is in, or out of the function. The block ends here.
    pub(crate) fn raise(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        exn: Value,
        landing: Option<Block>,
    ) -> Result<(), CompileError> {
        if let Some(landing) = landing {
            b.ins().jump(landing, &[BlockArg::Value(exn)]);
            return Ok(());
        }
        let fp = b.ins().get_frame_pointer(self.ptr);
        let params = [self.ptr, self.ptr];
        self.call_builtin(b, builtin::EXCEPTION_UNWIND, &params, &[], &[exn, fp])?;
        // The runtime found no way on, which is a bug of the engine's: what it is, is in
        // the thread.
        b.ins().trap(TrapCode::Host.to_ir());
        Ok(())
    }
}
