//! System registers and `dc zva`.
//!
//! `NZCV`, `FPCR`, `FPSR` and `TPIDR_EL0` are the thread's own and live in its register
//! file. The counters read the OS's monotonic clock (`clock_gettime`) in nanoseconds, the
//! frequency `CNTFRQ_EL0` reports; the reference executor reads the same through
//! `Bus::time`. Every other register user code may read is a constant
//! (`wasmos_aarch64::decode::sysreg`).

use cranelift_codegen::ir::types::I64;
use cranelift_codegen::ir::InstBuilder;
use wasmos_abi::kernel_block;
use wasmos_aarch64::decode::sysreg::{self, SysReg, FPCR_MASK, FPSR_MASK, NZCV_MASK, ZVA_BYTES};
use wasmtime_environ::WasmResult;

use super::glue::{call_import, load};
use super::{Layout, Lower};
use crate::decode::{Inst, Op};

/// `CLOCK_MONOTONIC`.
const MONOTONIC: u64 = 1;
/// A `struct timespec` in the kernel block's scratch area, which the thread's own code owns.
const TIMESPEC: u32 = kernel_block::SCRATCH_OFFSET as u32;
const _: () = assert!(kernel_block::SCRATCH_BYTES >= 16);
const NANOS_PER_SECOND: i64 = 1_000_000_000;

impl Lower<'_, '_, '_, '_> {
    /// After an instruction that was lowered to a trap: a fresh, unreachable block to go on
    /// in.
    pub(super) fn after_trap(&mut self) {
        let dead = self.cx.builder.create_block();
        self.cx.builder.switch_to_block(dead);
    }

    /// `mrs` and `msr`.
    pub(super) fn system_register(&mut self, inst: &Inst) -> WasmResult<()> {
        let global = match inst.imm {
            SysReg::FPCR => Some((Layout::FPCR, FPCR_MASK)),
            SysReg::FPSR => Some((Layout::FPSR, FPSR_MASK)),
            SysReg::TPIDR_EL0 => Some((Layout::TPIDR, u64::MAX)),
            _ => None,
        };
        if inst.op == Op::Msr {
            let value = self.x(inst.rd);
            match (inst.imm, global) {
                (SysReg::NZCV, _) => {
                    let flags = self.cx.builder.ins().band_imm_s(value, NZCV_MASK as i64);
                    self.set_flags_value(flags);
                }
                (_, Some((global, mask))) => {
                    let kept = if mask == u64::MAX { value } else { self.cx.builder.ins().band_imm_s(value, mask as i64) };
                    match self.hart {
                        Some(hart) => hart.set_thread_register(self.cx, global, kept),
                        None => self.cx.global_set(global, kept)?,
                    }
                }
                // The decoder lets no other register through.
                _ => {
                    self.cx.trap_unreachable();
                    self.after_trap();
                }
            }
            return Ok(());
        }
        let value = match (inst.imm, global) {
            (SysReg::NZCV, _) => self.flags_value(),
            (_, Some((global, _))) => match self.hart {
                Some(hart) => hart.thread_register(self.cx, global),
                None => self.cx.global_get(global)?,
            },
            (register, _) if sysreg::is_counter(register) => self.counter()?,
            (register, _) => match sysreg::constant(register) {
                Some(value) => self.iconst(value),
                None => {
                    self.cx.trap_unreachable();
                    self.after_trap();
                    self.iconst(0)
                }
            },
        };
        self.set_x(inst.rd, value);
        Ok(())
    }

    /// The monotonic clock, in nanoseconds.
    fn counter(&mut self) -> WasmResult<cranelift_codegen::ir::Value> {
        let Some(import) = self.layout.clock_gettime else {
            self.cx.trap_unreachable();
            self.after_trap();
            return Ok(self.iconst(0));
        };
        let block = self.cx.global_get(Layout::KERNEL_BLOCK)?;
        let timespec = self.cx.builder.ins().iadd_imm_s(block, i64::from(TIMESPEC));
        let clock = self.iconst(MONOTONIC);
        // The monotonic clock cannot fail, and the scratch area is always mapped.
        call_import(self.cx, import, &[clock, timespec])?;
        let seconds = load(self.cx, I64, timespec, 0);
        let nanos = load(self.cx, I64, timespec, 8);
        let scaled = self.cx.builder.ins().imul_imm_s(seconds, NANOS_PER_SECOND);
        Ok(self.cx.builder.ins().iadd(scaled, nanos))
    }

    /// `dc zva`: zeroes the block of [`ZVA_BYTES`] that contains the address.
    pub(super) fn zero_block(&mut self, inst: &Inst) -> WasmResult<()> {
        let addr = self.x(inst.rd);
        let block = self.cx.builder.ins().band_imm_s(addr, !(ZVA_BYTES as i64).wrapping_sub(1));
        let (native, flags) = self.native(block, 0, ZVA_BYTES as u8);
        let zero = self.iconst(0);
        for offset in (0..ZVA_BYTES as i32).step_by(8) {
            self.cx.builder.ins().store(flags, zero, native, offset);
        }
        Ok(())
    }
}
