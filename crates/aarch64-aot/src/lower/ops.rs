//! One instruction that does not end a block.

use cranelift_codegen::ir::InstBuilder;
use wasmtime_environ::WasmResult;

use super::Lower;
use crate::decode::{Inst, Op};

impl Lower<'_, '_, '_, '_> {
    /// A non-terminator instruction.
    ///
    /// The match has no wildcard arm on purpose: the decoder is shared with the reference
    /// executor, and an instruction added to it must be given a meaning here too.
    pub(super) fn inst(&mut self, pc: u64, inst: &Inst) -> WasmResult<()> {
        use Op::*;
        match inst.op {
            Add | Adds | Sub | Subs => self.add_sub(inst),
            Adc | Adcs | Sbc | Sbcs => self.carry(inst),
            And | Ands | Orr | Eor | Bic | Bics | Orn | Eon => self.logical(inst),
            MovImm => {
                let value = self.iconst(inst.imm as u64);
                self.set_x(inst.rd, value);
            }
            Movk => self.move_keep(inst),
            Sbfm | Bfm | Ubfm => self.bitfield(inst),
            Adr => {
                let value = self.addr(pc.wrapping_add(inst.imm as u64));
                self.set_x(inst.rd, value);
            }
            // The page of the instruction, wherever it is loaded: an object is loaded at a
            // multiple of the page size.
            Adrp => {
                let value = self.addr((pc & !0xfff).wrapping_add(inst.imm as u64));
                self.set_x(inst.rd, value);
            }
            Extr | Lslv | Lsrv | Asrv | Rorv | Udiv | Sdiv | Smulh | Umulh => self.two_source(inst),
            Madd | Msub | Smaddl | Smsubl | Umaddl | Umsubl => self.multiply(inst),
            Rbit | Rev16 | Rev32 | Rev | Clz | Cls => self.one_source(inst),
            Csel | Csinc | Csinv | Csneg => self.conditional_select(inst),
            Ccmn | Ccmp => self.conditional_compare(inst),
            // Hints and instruction-stream barriers that change no architectural state.
            Nop => {}
            Dmb | Dsb => {
                self.cx.builder.ins().fence();
            }
            IcIvau => self.invalidate_line(inst)?,
            Clrex => self.drop_reservation()?,
            Mrs | Msr => self.system_register(inst)?,
            DcZva => self.zero_block(inst)?,
            Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV => self.load_store(pc, inst)?,
            Ldar | Stlr | Ldxr | Stxr | Ldxp | Stxp | Cas | Casp | Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax
            | Ldsmin | Ldumax | Ldumin => self.atomic(inst)?,
            Fmov | Fabs | Fneg | Fsqrt | Fcvt | Frint | Fadd | Fsub | Fmul | Fdiv | Fnmul | Fmax | Fmin | Fmaxnm
            | Fminnm | Fmadd | Fmsub | Fnmadd | Fnmsub | Fcmp | Fccmp | Fcsel | FmovImm | Scvtf | Ucvtf | Fcvts
            | Fcvtu | FmovToInt | FmovFromInt => self.float(inst)?,
            // Advanced SIMD that has a form of its own (`simd`), and on the reference executor
            // what has not (`slow`).
            SimdV | SimdFromX | SimdToX | SimdLoad | SimdStore => self.simd(inst)?,
            Crc32 | Crc32c => self.crc32(inst),
            // These end a block and are lowered as its terminator (`control`).
            B | Bl | Bcond | Cbz | Cbnz | Tbz | Tbnz | Br | Blr | Ret | Svc | Brk | Illegal => {}
        }
        Ok(())
    }
}
