//! Instructions the reference executor runs (`docs/abi.md` §18.9).
//!
//! Advanced SIMD is a few hundred instructions, of which translated code compiles the ones
//! programs run most (`simd`), and a handful of scalar ones are rare enough not to be worth
//! code of their own here (CRC32, half precision, fixed point, rounding with ties away).
//! Translated code executes the rest on the executor the interpreter is: it calls the imported `submilli.__a64_exec` with the instruction, and the two ways of
//! running a program cannot differ.
//!
//! The SIMD registers such an instruction reads travel in a page of the thread's memory, at
//! the address in `a64.vstate`: sixteen bytes a register, in order. The call's arguments are
//! that address, the instruction, and the general registers its `Rn` and `Rm` fields name
//! where it reads them; its result is what the instruction writes to the general register
//! `Rd`. Only the registers the decoder says the instruction reads are stored to the page,
//! and only the ones it writes are loaded back. A fault in the instruction ends the process.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64, I8X16};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmtime_environ::{WasmError, WasmResult};
use wasmtime_internal_cranelift::ForeignCx;

use super::glue::call_import;
use super::{Layout, Lower};
use crate::decode::{vbit, xbit, Inst, Mode, Op, ZR};
use crate::envelope::PAGE;

const PROT_READ_WRITE: i64 = 3;
const MAP_PRIVATE_ANONYMOUS: i64 = 0x22;
/// The lowest value of a failed system call, read as unsigned: `-4095`.
const FIRST_ERROR: i64 = -4095;
const _: () = assert!(wasmos_aarch64::simd::Vregs::STATE_BYTES as u64 <= PAGE);

/// `__a64_state() -> address`: maps the page a thread's SIMD registers travel in, on the
/// first instruction of the thread that needs it. A thread that cannot have it ends.
pub fn state_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(mmap) = layout.threads.mmap else {
        cx.trap_unreachable();
        return Ok(());
    };
    let zero = cx.builder.ins().iconst(I64, 0);
    let len = cx.builder.ins().iconst(I64, PAGE as i64);
    let prot = cx.builder.ins().iconst(I64, PROT_READ_WRITE);
    let flags = cx.builder.ins().iconst(I64, MAP_PRIVATE_ANONYMOUS);
    let no_fd = cx.builder.ins().iconst(I64, -1);
    if let Some(page) = call_import(cx, mmap, &[zero, len, prot, flags, no_fd, zero])? {
        let failed = cx.builder.ins().icmp_imm_s(IntCC::UnsignedGreaterThanOrEqual, page, FIRST_ERROR);
        let mapped = cx.builder.create_block();
        let refused = cx.builder.create_block();
        cx.builder.set_cold_block(refused);
        cx.builder.ins().brif(failed, refused, &[], mapped, &[]);
        cx.builder.switch_to_block(refused);
        cx.trap_unreachable();
        cx.builder.switch_to_block(mapped);
        cx.global_set(Layout::VSTATE, page)?;
        cx.return_(&[page]);
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// With native code: what that code calls for `ic ivau`, `(addr) -> 0`, telling the host
/// that generated code in the cache line at `addr` changed (`docs/arch.md` §8.16, §8.17).
pub fn ic_ivau_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&addr) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let zero = cx.builder.ins().iconst(I64, 0);
    // `ic ivau, x0`: `submilli.__a64_exec` inspects only `Op::IcIvau` and `x1` (`addr`).
    let word = cx.builder.ins().iconst(I32, i64::from(0xd50b_7520_u32 as i32));
    if cx.call(layout.exec_func, &[zero, word, addr, zero])?.is_some() {
        cx.return_(&[zero]);
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// Whether translated code runs `inst` on the reference executor ([`Lower::execute`]). A
/// region of generated code has no executor to call and does not contain such an
/// instruction: the interpreter runs it (`crate::region::translates`).
pub fn on_executor(inst: &Inst) -> bool {
    match inst.op {
        Op::Crc32 | Op::Crc32c => true,
        // What `Lower::simd` does not compile.
        Op::SimdV | Op::SimdFromX | Op::SimdToX | Op::SimdLoad | Op::SimdStore => {
            wasmos_aarch64::simd::form(inst.word).is_none()
        }
        _ => super::fp::rare(inst),
    }
}

impl Lower<'_, '_, '_, '_> {
    /// The address of the thread's page for SIMD registers, mapped on first use.
    fn state(&mut self) -> WasmResult<Value> {
        let current = self.cx.global_get(Layout::VSTATE)?;
        let ready = self.cx.builder.create_block();
        let state = self.cx.builder.append_block_param(ready, I64);
        let allocate = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(allocate);
        self.cx.builder.ins().brif(current, ready, &[current.into()], allocate, &[]);

        self.cx.builder.switch_to_block(allocate);
        match self.cx.call(self.layout.state_func, &[])?.and_then(|results| results.first().copied()) {
            Some(page) => {
                self.cx.builder.ins().jump(ready, &[page.into()]);
            }
            None => self.cx.trap_unreachable(),
        }
        self.cx.builder.switch_to_block(ready);
        Ok(state)
    }

    /// `ic ivau`: the code in the cache line at the register's address changed. Translated
    /// code does not change, but what the process generated and the host translated from that
    /// line does (`docs/arch.md` §8.16), so the host is told, with the same call and no page
    /// of SIMD registers.
    pub(super) fn invalidate_line(&mut self, inst: &Inst) -> WasmResult<()> {
        if self.hart.is_some() {
            return Err(WasmError::Unsupported("ic ivau in a region of generated code".to_string()));
        }
        let addr = self.x(inst.rd);
        let zero = self.iconst(0);
        let word = self.cx.builder.ins().iconst(I32, i64::from(inst.word as i32));
        if self.cx.call(self.layout.exec_func, &[zero, word, addr, zero])?.is_none() {
            self.after_trap();
        }
        Ok(())
    }

    /// Runs `inst` on the reference executor.
    pub(super) fn execute(&mut self, inst: &Inst) -> WasmResult<()> {
        if self.hart.is_some() {
            return Err(WasmError::Unsupported(format!("{:?} in a region of generated code", inst.op)));
        }
        let (uses, defs) = inst.uses_defs();
        let is_mem = matches!(inst.op, Op::SimdLoad | Op::SimdStore);
        let zero = self.iconst(0);
        let x1 = if uses & xbit(inst.rn) != 0 { self.x(inst.rn) } else { zero };
        let x2 = if uses & xbit(inst.rm) != 0 { self.x(inst.rm) } else { zero };
        let state = self.state()?;
        for reg in (0..32u8).filter(|&reg| uses & vbit(reg) != 0) {
            let value = self.v(reg);
            let (addr, flags) = self.native(state, u32::from(reg).wrapping_mul(16), 16);
            self.cx.builder.ins().store(flags, value, addr, 0);
        }
        let word = self.cx.builder.ins().iconst(I32, i64::from(inst.word as i32));
        let results = self.cx.call(self.layout.exec_func, &[state, word, x1, x2])?;
        let Some(out) = results.and_then(|results| results.first().copied()) else {
            self.after_trap();
            return Ok(());
        };
        for reg in (0..32u8).filter(|&reg| defs & vbit(reg) != 0) {
            let (addr, flags) = self.native(state, u32::from(reg).wrapping_mul(16), 16);
            let value = self.cx.builder.ins().load(I8X16, flags, addr, 0);
            self.set_v(reg, value);
        }
        // A load or store of structures steps its base register itself.
        if is_mem && inst.mode == Mode::Post {
            let step = if inst.rm == ZR { self.iconst(inst.imm as u64) } else { x2 };
            let stepped = self.cx.builder.ins().iadd(x1, step);
            self.set_x(inst.rn, stepped);
        } else if defs & xbit(inst.rd) != 0 && !is_mem {
            self.set_x(inst.rd, out);
        }
        Ok(())
    }
}
