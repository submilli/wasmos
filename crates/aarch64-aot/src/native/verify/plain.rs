//! Guest arithmetic/SIMD instruction checks and memory-op classification for the verifier.

use wasmos_aarch64::decode::{xbit, Inst, Mode, Op};

use super::state::{First, Second, State};
use super::{Owned, Refused, Verifier, Why};

/// `NZCV`, as `mrs` and `msr` name it.
const NZCV: i64 = 0x5a10;

/// Whether execution goes on behind an instruction, and where it branches to with what.
pub(super) type Flow = (bool, Option<(u32, State)>);

impl Verifier<'_> {
    pub(super) fn accesses(&self, inst: &Inst) -> bool {
        use Op::*;
        let pairs = matches!(inst.op, Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV);
        let ordered = matches!(inst.op, Ldar | Stlr | Ldxr | Stxr | Ldxp | Stxp);
        let lse = matches!(inst.op, Cas | Casp | Swp | Ldadd | Ldclr | Ldeor | Ldset)
            || matches!(inst.op, Ldsmax | Ldsmin | Ldumax | Ldumin);
        pairs || ordered || (self.host.lse && lse) || matches!(inst.op, SimdLoad | SimdStore)
    }

    /// What is known of the code's two registers after `inst` wrote what it writes.
    pub(super) fn computed(&self, inst: &Inst, state: &mut State) {
        let (_, defs) = inst.uses_defs();
        if defs & xbit(self.owned.t0) != 0 {
            state.first = First::Anything;
        }
        if defs & xbit(self.owned.t1) != 0 {
            state.second = Second::Anything;
        }
    }

    /// An instruction of the guest's: one that computes with registers, and with none of
    /// the host's.
    pub(super) fn plain(&self, at: u32, inst: &Inst, state: &mut State) -> Result<Flow, Refused> {
        use Op::*;
        let Owned { t0, t1, .. } = self.owned;
        let (uses, defs) = inst.uses_defs();
        let allowed = match inst.op {
            Add | Adds | Sub | Subs | Adc | Adcs | Sbc | Sbcs => true,
            And | Ands | Orr | Eor | Bic | Bics | Orn | Eon => true,
            MovImm | Movk | Sbfm | Bfm | Ubfm | Extr => true,
            Lslv | Lsrv | Asrv | Rorv | Udiv | Sdiv => true,
            Madd | Msub | Smaddl | Smsubl | Umaddl | Umsubl | Smulh | Umulh => true,
            Rbit | Rev16 | Rev32 | Rev | Clz | Cls => true,
            Csel | Csinc | Csinv | Csneg | Ccmn | Ccmp | Crc32 | Crc32c => true,
            Fmov | Fabs | Fneg | Fsqrt | Fcvt | Frint => true,
            Fadd | Fsub | Fmul | Fdiv | Fnmul | Fmax | Fmin | Fmaxnm | Fminnm => true,
            Fmadd | Fmsub | Fnmadd | Fnmsub | Fcmp | Fccmp | Fcsel | FmovImm => true,
            Scvtf | Ucvtf | Fcvts | Fcvtu | FmovToInt | FmovFromInt => true,
            SimdV | SimdFromX | SimdToX | Clrex | Dmb | Dsb => true,
            // An address of this code, for the code's own use.
            Adr | Adrp => inst.rd == t0 || inst.rd == t1,
            // The flags are the guest's; every other system register is the host's.
            Mrs | Msr => inst.imm == NZCV,
            // Everything that reaches memory or branches was tried before this, and the
            // rest asks something of the host.
            Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV => false,
            Ldar | Stlr | Ldxr | Stxr | Ldxp | Stxp | Cas | Casp => false,
            Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => false,
            SimdLoad | SimdStore => false,
            B | Bl | Bcond | Cbz | Cbnz | Tbz | Tbnz | Br | Blr | Ret => false,
            Svc | Brk | Nop | DcZva | IcIvau | Illegal => false,
        };
        if !allowed {
            return Self::refuse(at, Why::Instruction);
        }
        if (uses | defs) & self.hosts() != 0 {
            return Self::refuse(at, Why::Register);
        }
        // From an entry of the table to the code it stands for, and past the flag in it.
        let code = match (state.first, state.second) {
            (First::EntryUnframed, Second::Slot) if Self::reg(inst, Add, t0, t1, t0) => Some(First::CodeUnframed),
            (First::EntryFramed, Second::Slot) if Self::reg(inst, Add, t0, t1, t0) => Some(First::CodeFlagged),
            (First::CodeFlagged, _) if Self::imm(inst, Sub, t0, t0, 1) => Some(First::CodeFramed),
            _ => None,
        };
        let cut = inst.op == And
            && inst.sf
            && inst.mode == Mode::Imm
            && inst.rd == t0
            && inst.imm as u64 & !self.host.space() == 0;
        self.computed(inst, state);
        if let Some(code) = code {
            state.first = code;
        } else if cut {
            state.first = First::Offset;
        }
        Ok((true, None))
    }
}
