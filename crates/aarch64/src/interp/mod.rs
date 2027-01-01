//! The executor: fetch, decode, execute, until an event.

mod atomic;
mod cache;
mod float;
mod heat;
pub(crate) mod int;
mod mem;

use crate::bus::Bus;
use crate::cpu::Cpu;
use crate::decode::sysreg::{self, SysReg, ZVA_BYTES};
use crate::decode::{decode_word, Inst, Mode, Op, INST_BYTES, LR, ZR};
use crate::simd::{self, SimdFault};
use int::{holds, width};

pub use cache::{run_cached, run_profiled, DecodeCache};
pub use heat::Heat;
pub use int::{CRC32C_POLY, CRC32_POLY};

/// Why an instruction could not be executed. Nothing it would have changed has changed, and
/// `Cpu::pc` is its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Not an instruction the executor executes (`SIGILL`).
    Illegal,
    /// The instruction's own bytes are not in executable memory (`SIGSEGV`).
    Fetch { addr: u64 },
    /// It reads memory that is not readable (`SIGSEGV`).
    Load { addr: u64 },
    /// It writes memory that is not writable (`SIGSEGV`). An exclusive store or an atomic
    /// operation that may not both read and write is one.
    Store { addr: u64 },
    /// An exclusive or atomic access at an address that is not a multiple of its size, or an
    /// instruction at an address that is not a multiple of four (`SIGBUS`). Other loads and
    /// stores may be misaligned.
    Misaligned { addr: u64 },
}

/// Why [`run`] returned. Each one leaves the thread in a state `run` can be called on again
/// once the caller has dealt with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The budget is used up. `Cpu::pc` is the next instruction.
    Budget,
    /// An `svc`. The number is in `x8` and the arguments in `x0`..`x5`; `Cpu::pc` is past the
    /// instruction, which is where a system call returns to.
    Svc,
    /// A `brk`. `Cpu::pc` is its address.
    Brk,
    /// Control went to `target`, an address below `Cpu::code_base`, which is now `Cpu::pc`:
    /// the code returned to whoever entered it, or called something that is not AArch64 code.
    Outside { target: u64 },
    /// Only from [`run_profiled`]: the block at `Cpu::pc` has run for long enough that its
    /// caller should decide what to do with it, or has a translation. Nothing of it has run.
    Hot,
    Fault(Fault),
}

/// Executes at most `budget` instructions, starting at `Cpu::pc`, and says why it stopped.
/// `Cpu::instret` counts the instructions that completed.
///
/// Returning drops the reservation of an exclusive load: whatever the caller does next,
/// another thread may run, so an exclusive store after `run` is called again fails.
pub fn run<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, budget: u64) -> Event {
    let event = run_until_event(cpu, bus, budget);
    cpu.drop_reservation();
    event
}

/// Executes `word` as the instruction at `Cpu::pc`, without fetching it: what translated
/// code does with an instruction it has no code of its own for (`docs/abi.md` §18.9). The
/// reservation is the caller's to keep or drop.
///
/// # Errors
///
/// The [`Event`] [`run`] would have returned for the instruction; nothing has changed then.
pub fn step<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, word: u32) -> Result<(), Event> {
    let next = execute(cpu, bus, cpu.pc(), &decode_word(word))?;
    cpu.retire(next);
    Ok(())
}

fn run_until_event<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, budget: u64) -> Event {
    let mut left = budget;
    loop {
        let pc = cpu.pc();
        if pc < cpu.code_base() {
            return Event::Outside { target: pc };
        }
        if left == 0 {
            return Event::Budget;
        }
        left = left.saturating_sub(1);
        if pc & 3 != 0 {
            return Event::Fault(Fault::Misaligned { addr: pc });
        }
        let mut word = [0_u8; 4];
        if let Err(refused) = bus.fetch(pc, &mut word) {
            return Event::Fault(Fault::Fetch { addr: refused.addr });
        }
        let inst = decode_word(u32::from_le_bytes(word));
        match execute(cpu, bus, pc, &inst) {
            Ok(next) => cpu.retire(next),
            Err(event) => return event,
        }
    }
}

/// A taken branch to `target`. Backward jumps drop the reservation, as do calls and returns:
/// these are where translated code drops it, at a loop header, a function's entry and after
/// a call.
fn jump(cpu: &mut Cpu, pc: u64, target: u64) -> u64 {
    if target <= pc {
        cpu.drop_reservation();
    }
    target
}

/// Executes `inst`, which is at `pc`, and returns the address of the next instruction.
///
/// The match has no wildcard arm on purpose: the decoder is shared with the ahead-of-time
/// translator, and an instruction added to it must be given a meaning here too.
#[rustfmt::skip]
fn execute<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, pc: u64, inst: &Inst) -> Result<u64, Event> {
    use Op::*;
    let sf = inst.sf;
    let (n, m) = (cpu.x(inst.rn), cpu.x(inst.rm));
    let next = pc.wrapping_add(INST_BYTES);
    let target = pc.wrapping_add(inst.imm as u64);
    let value = match inst.op {
        Add | Adds | Sub | Subs => {
            let second = int::operand(inst, m);
            let (result, flags) = match inst.op {
                Add | Adds => int::add_with_carry(n, second, false, sf),
                _ => int::add_with_carry(n, !second, true, sf),
            };
            if matches!(inst.op, Adds | Subs) {
                cpu.set_flags(flags);
            }
            result
        }
        Adc | Adcs | Sbc | Sbcs => {
            let carry = cpu.flags() & int::C != 0;
            let second = if matches!(inst.op, Adc | Adcs) { m } else { !m };
            let (result, flags) = int::add_with_carry(n, second, carry, sf);
            if matches!(inst.op, Adcs | Sbcs) {
                cpu.set_flags(flags);
            }
            result
        }
        And | Ands | Orr | Eor | Bic | Bics | Orn | Eon => {
            let second = int::operand(inst, m);
            let result = width(match inst.op {
                And | Ands => n & second,
                Bic | Bics => n & !second,
                Orr => n | second,
                Orn => n | !second,
                Eor => n ^ second,
                _ => n ^ !second,
            }, sf);
            if matches!(inst.op, Ands | Bics) {
                cpu.set_flags(int::logic_flags(result, sf));
            }
            result
        }
        MovImm => inst.imm as u64,
        Movk => {
            let at = u32::from(inst.amount);
            width((cpu.x(inst.rd) & !(0xffff_u64.wrapping_shl(at))) | (inst.imm as u64).wrapping_shl(at), sf)
        }
        Sbfm | Bfm | Ubfm => {
            int::bitfield(inst.op, cpu.x(inst.rd), n, inst.amount.into(), inst.flags.into(), sf)
        }
        Extr => int::extr(n, m, inst.amount.into(), sf),
        Adr => target,
        Adrp => (pc & !0xfff).wrapping_add(inst.imm as u64),
        // A shift by a register takes its amount modulo the width.
        Lslv | Lsrv | Asrv | Rorv => {
            let amount = (m as u32) & if sf { 63 } else { 31 };
            let kind = match inst.op {
                Lslv => crate::decode::Shift::Lsl,
                Lsrv => crate::decode::Shift::Lsr,
                Asrv => crate::decode::Shift::Asr,
                _ => crate::decode::Shift::Ror,
            };
            int::shift(n, kind, amount, sf)
        }
        Udiv => int::udiv(n, m, sf),
        Sdiv => int::sdiv(n, m, sf),
        Madd => width(cpu.x(inst.ra).wrapping_add(n.wrapping_mul(m)), sf),
        Msub => width(cpu.x(inst.ra).wrapping_sub(n.wrapping_mul(m)), sf),
        Smaddl | Smsubl | Umaddl | Umsubl => {
            let product = match inst.op {
                Smaddl | Smsubl => (i64::from(n as i32).wrapping_mul(i64::from(m as i32))) as u64,
                _ => (n & 0xffff_ffff).wrapping_mul(m & 0xffff_ffff),
            };
            match inst.op {
                Smaddl | Umaddl => cpu.x(inst.ra).wrapping_add(product),
                _ => cpu.x(inst.ra).wrapping_sub(product),
            }
        }
        Smulh => int::smulh(n, m),
        Umulh => int::umulh(n, m),
        Rbit if sf => n.reverse_bits(),
        Rbit => u64::from((n as u32).reverse_bits()),
        Rev16 => width(int::rev16(n), sf),
        Rev32 => (n.swap_bytes()).rotate_left(32),
        Rev if sf => n.swap_bytes(),
        Rev => u64::from((n as u32).swap_bytes()),
        Clz if sf => u64::from(n.leading_zeros()),
        Clz => u64::from((n as u32).leading_zeros()),
        Cls => int::cls(n, sf),
        Csel | Csinc | Csinv | Csneg => {
            if holds(inst.cond, cpu.flags()) {
                width(n, sf)
            } else {
                width(match inst.op {
                    Csel => m,
                    Csinc => m.wrapping_add(1),
                    Csinv => !m,
                    _ => m.wrapping_neg(),
                }, sf)
            }
        }
        Ccmn | Ccmp => {
            let flags = if holds(inst.cond, cpu.flags()) {
                let second = int::operand(inst, m);
                match inst.op {
                    Ccmn => int::add_with_carry(n, second, false, sf).1,
                    _ => int::add_with_carry(n, !second, true, sf).1,
                }
            } else {
                inst.flags
            };
            cpu.set_flags(flags);
            return Ok(next);
        }
        Crc32 => u64::from(int::crc(n as u32, m, inst.size, CRC32_POLY)),
        Crc32c => u64::from(int::crc(n as u32, m, inst.size, CRC32C_POLY)),

        B => return Ok(jump(cpu, pc, target)),
        Bl => {
            cpu.drop_reservation();
            cpu.set_x(LR, next);
            return Ok(target);
        }
        Bcond => return Ok(if holds(inst.cond, cpu.flags()) { jump(cpu, pc, target) } else { next }),
        Cbz | Cbnz => {
            let zero = width(cpu.x(inst.rd), sf) == 0;
            return Ok(if zero == matches!(inst.op, Cbz) { jump(cpu, pc, target) } else { next });
        }
        Tbz | Tbnz => {
            let clear = cpu.x(inst.rd).wrapping_shr(inst.amount.into()) & 1 == 0;
            return Ok(if clear == matches!(inst.op, Tbz) { jump(cpu, pc, target) } else { next });
        }
        Br | Ret => {
            cpu.drop_reservation();
            return Ok(n);
        }
        Blr => {
            cpu.drop_reservation();
            cpu.set_x(LR, next);
            return Ok(n);
        }
        Svc => {
            cpu.retire(next);
            return Err(Event::Svc);
        }
        Brk => return Err(Event::Brk),

        Nop | IcIvau => return Ok(next),
        Dmb | Dsb => {
            bus.fence();
            return Ok(next);
        }
        Clrex => {
            cpu.drop_reservation();
            return Ok(next);
        }
        Mrs => match inst.imm {
            SysReg::NZCV => cpu.nzcv(),
            SysReg::FPCR => cpu.fpcr(),
            SysReg::FPSR => cpu.fpsr(),
            SysReg::TPIDR_EL0 => cpu.tpidr(),
            register if sysreg::is_counter(register) => bus.time(),
            register => sysreg::constant(register).ok_or(Event::Fault(Fault::Illegal))?,
        },
        Msr => {
            let value = cpu.x(inst.rd);
            match inst.imm {
                SysReg::NZCV => cpu.set_nzcv(value),
                SysReg::FPCR => cpu.set_fpcr(value),
                SysReg::FPSR => cpu.set_fpsr(value),
                SysReg::TPIDR_EL0 => cpu.set_tpidr(value),
                _ => return Err(Event::Fault(Fault::Illegal)),
            }
            return Ok(next);
        }
        DcZva => {
            let block = cpu.x(inst.rd) & !(ZVA_BYTES.wrapping_sub(1));
            bus.store(block, &[0; ZVA_BYTES as usize])
                .map_err(|refused| Event::Fault(Fault::Store { addr: refused.addr }))?;
            return Ok(next);
        }

        Ldr | Ldrs | Str | Ldp | Ldpsw | Stp | LdrV | StrV | LdpV | StpV => {
            mem::execute(cpu, bus, pc, inst)?;
            return Ok(next);
        }
        Ldar | Stlr | Ldxr | Stxr | Ldxp | Stxp | Cas | Casp
        | Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => {
            atomic::execute(cpu, bus, inst)?;
            return Ok(next);
        }

        Fmov | Fabs | Fneg | Fsqrt | Fcvt | Frint
        | Fadd | Fsub | Fmul | Fdiv | Fnmul | Fmax | Fmin | Fmaxnm | Fminnm
        | Fmadd | Fmsub | Fnmadd | Fnmsub | Fcmp | Fccmp | Fcsel | FmovImm
        | Scvtf | Ucvtf | FmovFromInt => {
            float::execute(cpu, inst);
            return Ok(next);
        }
        Fcvts | Fcvtu | FmovToInt => float::to_general(cpu, inst),

        SimdV | SimdFromX | SimdToX | SimdLoad | SimdStore => {
            let result = simd::execute(inst.word, cpu.vregs_mut(), n, bus).map_err(|fault| match fault {
                SimdFault::Illegal => Event::Fault(Fault::Illegal),
                SimdFault::Load(refused) => Event::Fault(Fault::Load { addr: refused.addr }),
                SimdFault::Store(refused) => Event::Fault(Fault::Store { addr: refused.addr }),
            })?;
            if matches!(inst.mode, Mode::Post) {
                let step = if inst.rm == ZR { inst.imm as u64 } else { m };
                cpu.set_x(inst.rn, n.wrapping_add(step));
            }
            if !matches!(inst.op, SimdToX) {
                return Ok(next);
            }
            result
        }

        Illegal => return Err(Event::Fault(Fault::Illegal)),
    };
    cpu.set_x(inst.rd, value);
    Ok(next)
}
