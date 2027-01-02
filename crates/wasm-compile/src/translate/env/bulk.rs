//! Bulk memory, table and reference instructions (`docs/wasm-engine.md` §3.3, §3.4).

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{types, InstBuilder, Value};
use cranelift_frontend::FunctionBuilder;

use super::{plain, FuncEnv, LAYOUT};
use crate::error::CompileError;
use crate::layout::{builtin, imported_func};
use crate::trap::TrapCode;
use crate::types::AddrType;

fn copy_len_addr(dst: AddrType, src: AddrType) -> AddrType {
    if dst == AddrType::I64 && src == AddrType::I64 {
        AddrType::I64
    } else {
        AddrType::I32
    }
}

impl FuncEnv<'_> {
    /// Whether the instance has a record of the function, which [`FuncEnv::ref_func`]
    /// gives the address of.
    pub(crate) fn has_record(&self, func: u32) -> bool {
        self.desc.is_imported_func(func) || self.layout.func_ref(func).is_some()
    }

    /// `ref.func`: the address of the function's record, either loaded from the imported
    /// function entry or computed as an offset into this instance's context.
    pub(crate) fn ref_func(
        &self,
        b: &mut FunctionBuilder<'_>,
        func: u32,
    ) -> Result<Value, CompileError> {
        if self.desc.is_imported_func(func) {
            let slot = self.layout.imported_func(func).ok_or(LAYOUT)?;
            let offset = slot.checked_add(imported_func::RECORD).ok_or(LAYOUT)?;
            return Ok(self.field(b, offset));
        }
        let offset = self.layout.func_ref(func).ok_or(LAYOUT)?;
        Ok(b.ins().iadd_imm_s(self.vmctx, i64::from(offset)))
    }

    fn table_slot_address(
        &self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        index: Value,
    ) -> Result<Value, CompileError> {
        let addr = self.table_addr(table)?;
        let slot = self.layout.table(table).ok_or(LAYOUT)?;
        let base = self.field(b, slot);
        let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
        let length = b.ins().load(self.ptr, plain(), length_at, 0);
        let index = self.widen(b, addr, index);
        let outside = b.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, index, length);
        b.ins().trapnz(outside, TrapCode::TableOutOfBounds.to_ir());
        let scaled = b.ins().ishl_imm_u(index, 3);
        Ok(b.ins().iadd(base, scaled))
    }

    /// `table.get`.
    pub(crate) fn table_get(
        &self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        index: Value,
    ) -> Result<Value, CompileError> {
        let element = self.table_slot_address(b, table, index)?;
        Ok(b.ins().load(self.ptr, plain(), element, 0))
    }

    /// `table.set`.
    pub(crate) fn table_set(
        &self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        index: Value,
        value: Value,
    ) -> Result<(), CompileError> {
        let element = self.table_slot_address(b, table, index)?;
        b.ins().store(plain(), value, element, 0);
        Ok(())
    }

    /// `table.size`.
    pub(crate) fn table_size(
        &self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
    ) -> Result<Value, CompileError> {
        let slot = self.layout.table(table).ok_or(LAYOUT)?;
        let length_at = self.field(b, slot.checked_add(8).ok_or(LAYOUT)?);
        let length = b.ins().load(self.ptr, plain(), length_at, 0);
        Ok(match self.table_addr(table)? {
            AddrType::I32 => b.ins().ireduce(types::I32, length),
            AddrType::I64 => length,
        })
    }

    /// `table.grow`.
    pub(crate) fn table_grow(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        init: Value,
        delta: Value,
    ) -> Result<Value, CompileError> {
        let addr = self.table_addr(table)?;
        let table_idx = b.ins().iconst(types::I32, i64::from(table));
        let delta = self.widen(b, addr, delta);
        let results = self.call_builtin(
            b,
            builtin::TABLE_GROW,
            &[types::I32, types::I64, types::I64],
            &[types::I64],
            &[table_idx, delta, init],
        )?;
        let old = results.first().copied().ok_or(LAYOUT)?;
        Ok(match addr {
            AddrType::I32 => b.ins().ireduce(types::I32, old),
            AddrType::I64 => old,
        })
    }

    /// `table.fill`.
    pub(crate) fn table_fill(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        dst: Value,
        val: Value,
        len: Value,
    ) -> Result<(), CompileError> {
        let addr = self.table_addr(table)?;
        let table_idx = b.ins().iconst(types::I32, i64::from(table));
        let dst = self.widen(b, addr, dst);
        let len = self.widen(b, addr, len);
        let results = self.call_builtin(
            b,
            builtin::TABLE_FILL,
            &[types::I32, types::I64, types::I64, types::I64],
            &[types::I32],
            &[table_idx, dst, val, len],
        )?;
        let status = results.first().copied().ok_or(LAYOUT)?;
        b.ins().trapnz(status, TrapCode::TableOutOfBounds.to_ir());
        Ok(())
    }

    /// `table.copy`.
    pub(crate) fn table_copy(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        dst_table: u32,
        src_table: u32,
        dst: Value,
        src: Value,
        len: Value,
    ) -> Result<(), CompileError> {
        let dst_addr = self.table_addr(dst_table)?;
        let src_addr = self.table_addr(src_table)?;
        let len_addr = copy_len_addr(dst_addr, src_addr);
        let dst_idx = b.ins().iconst(types::I32, i64::from(dst_table));
        let src_idx = b.ins().iconst(types::I32, i64::from(src_table));
        let dst = self.widen(b, dst_addr, dst);
        let src = self.widen(b, src_addr, src);
        let len = self.widen(b, len_addr, len);
        let results = self.call_builtin(
            b,
            builtin::TABLE_COPY,
            &[types::I32, types::I32, types::I64, types::I64, types::I64],
            &[types::I32],
            &[dst_idx, src_idx, dst, src, len],
        )?;
        let status = results.first().copied().ok_or(LAYOUT)?;
        b.ins().trapnz(status, TrapCode::TableOutOfBounds.to_ir());
        Ok(())
    }

    /// `table.init`.
    pub(crate) fn table_init(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        table: u32,
        elem_index: u32,
        dst: Value,
        src: Value,
        len: Value,
    ) -> Result<(), CompileError> {
        let addr = self.table_addr(table)?;
        let table_idx = b.ins().iconst(types::I32, i64::from(table));
        let seg_idx = b.ins().iconst(types::I32, i64::from(elem_index));
        let dst = self.widen(b, addr, dst);
        let results = self.call_builtin(
            b,
            builtin::TABLE_INIT,
            &[types::I32, types::I32, types::I64, types::I32, types::I32],
            &[types::I32],
            &[table_idx, seg_idx, dst, src, len],
        )?;
        let status = results.first().copied().ok_or(LAYOUT)?;
        b.ins().trapnz(status, TrapCode::TableOutOfBounds.to_ir());
        Ok(())
    }

    /// `elem.drop`.
    pub(crate) fn elem_drop(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        elem_index: u32,
    ) -> Result<(), CompileError> {
        let seg_idx = b.ins().iconst(types::I32, i64::from(elem_index));
        self.call_builtin(b, builtin::ELEM_DROP, &[types::I32], &[], &[seg_idx])?;
        Ok(())
    }

    /// `memory.copy`.
    pub(crate) fn memory_copy(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        dst_mem: u32,
        src_mem: u32,
        dst: Value,
        src: Value,
        len: Value,
    ) -> Result<(), CompileError> {
        let dst_addr = self.memory_addr(dst_mem)?;
        let src_addr = self.memory_addr(src_mem)?;
        let len_addr = copy_len_addr(dst_addr, src_addr);
        let dst_idx = b.ins().iconst(types::I32, i64::from(dst_mem));
        let src_idx = b.ins().iconst(types::I32, i64::from(src_mem));
        let dst = self.widen(b, dst_addr, dst);
        let src = self.widen(b, src_addr, src);
        let len = self.widen(b, len_addr, len);
        let results = self.call_builtin(
            b,
            builtin::MEMORY_COPY,
            &[types::I32, types::I32, types::I64, types::I64, types::I64],
            &[types::I32],
            &[dst_idx, src_idx, dst, src, len],
        )?;
        let status = results.first().copied().ok_or(LAYOUT)?;
        b.ins().trapnz(status, TrapCode::MemoryOutOfBounds.to_ir());
        Ok(())
    }

    /// `memory.fill`.
    pub(crate) fn memory_fill(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        mem: u32,
        dst: Value,
        val: Value,
        len: Value,
    ) -> Result<(), CompileError> {
        let addr = self.memory_addr(mem)?;
        let mem_idx = b.ins().iconst(types::I32, i64::from(mem));
        let dst = self.widen(b, addr, dst);
        let len = self.widen(b, addr, len);
        let results = self.call_builtin(
            b,
            builtin::MEMORY_FILL,
            &[types::I32, types::I64, types::I32, types::I64],
            &[types::I32],
            &[mem_idx, dst, val, len],
        )?;
        let status = results.first().copied().ok_or(LAYOUT)?;
        b.ins().trapnz(status, TrapCode::MemoryOutOfBounds.to_ir());
        Ok(())
    }

    /// `memory.init`.
    pub(crate) fn memory_init(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        mem: u32,
        data_index: u32,
        dst: Value,
        src: Value,
        len: Value,
    ) -> Result<(), CompileError> {
        let addr = self.memory_addr(mem)?;
        let mem_idx = b.ins().iconst(types::I32, i64::from(mem));
        let seg_idx = b.ins().iconst(types::I32, i64::from(data_index));
        let dst = self.widen(b, addr, dst);
        let results = self.call_builtin(
            b,
            builtin::MEMORY_INIT,
            &[types::I32, types::I32, types::I64, types::I32, types::I32],
            &[types::I32],
            &[mem_idx, seg_idx, dst, src, len],
        )?;
        let status = results.first().copied().ok_or(LAYOUT)?;
        b.ins().trapnz(status, TrapCode::MemoryOutOfBounds.to_ir());
        Ok(())
    }

    /// `data.drop`.
    pub(crate) fn data_drop(
        &mut self,
        b: &mut FunctionBuilder<'_>,
        data_index: u32,
    ) -> Result<(), CompileError> {
        let seg_idx = b.ins().iconst(types::I32, i64::from(data_index));
        self.call_builtin(b, builtin::DATA_DROP, &[types::I32], &[], &[seg_idx])?;
        Ok(())
    }
}
