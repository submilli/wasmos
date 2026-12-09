//! The interpreter: fetch, decode, execute, until an event.

mod atomic;
mod cache;
mod heat;
pub(crate) mod float;
mod int;

use crate::bus::{Bus, BusFault};
use crate::cpu::Cpu;
use crate::decode::{decode, Inst, Op};
use crate::vector::{Scalars, VFault};
use int::sext32;

pub use cache::{run_cached, run_profiled, DecodeCache};
pub use heat::Heat;

/// Why an instruction could not be executed. Nothing it would have changed has changed, and
/// `Cpu::pc` is its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Not an instruction the interpreter executes (`SIGILL`).
    Illegal,
    /// The instruction's own bytes are not in executable memory (`SIGSEGV`).
    Fetch { addr: u64 },
    /// It reads memory that is not readable (`SIGSEGV`).
    Load { addr: u64 },
    /// It writes memory that is not writable (`SIGSEGV`). An `sc` or `amo*` that may not
    /// both read and write is one, as on RISC-V.
    Store { addr: u64 },
    /// An `lr`, `sc` or `amo*` at an address that is not a multiple of its size (`SIGBUS`).
    /// Other loads and stores may be misaligned.
    Misaligned { addr: u64 },
}

/// Why [`run`] returned. Each one leaves the hart in a state `run` can be called on again
/// once the caller has dealt with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The budget is used up. `Cpu::pc` is the next instruction.
    Budget,
    /// An `ecall`. The number is in `a7` and the arguments in `a0`..`a5`; `Cpu::pc` is past
    /// the instruction, which is where a system call returns to.
    Ecall,
    /// An `ebreak`. `Cpu::pc` is its address.
    Ebreak,
    /// Control went to `target`, an address below `Cpu::code_base`, which is now `Cpu::pc`:
    /// the code returned to whoever entered it, or called something that is not RISC-V code.
    Outside { target: u64 },
    Fault(Fault),
    /// Only from [`run_profiled`]: the block that starts at `Cpu::pc` has run long enough to
    /// be worth translating, or has a translation ([`Heat`]). Nothing of it ran.
    Hot,
}

/// Executes at most `budget` instructions, starting at `Cpu::pc`, and says why it stopped.
/// `Cpu::instret` counts the instructions that completed.
///
/// Returning drops the reservation of an `lr`: whatever the caller does next, another thread
/// may run, so an `sc` after `run` is called again fails.
pub fn run<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, budget: u64) -> Event {
    let event = run_until_event(cpu, bus, budget);
    cpu.drop_reservation();
    event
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
        let inst = match fetch(bus, pc) {
            Ok((inst, _)) => inst,
            Err(fault) => return Event::Fault(fault),
        };
        match execute(cpu, bus, pc, &inst) {
            Ok(next) => cpu.retire(next),
            Err(event) => return event,
        }
    }
}

/// Reads and decodes the instruction at `pc`. The second half of a 32-bit instruction is
/// fetched only when the first half asks for it, so a 16-bit instruction can be the last
/// thing in executable memory.
///
/// Also returns the bytes read; those past `Inst::len` are zero.
fn fetch<B: Bus + ?Sized>(bus: &mut B, pc: u64) -> Result<(Inst, [u8; 4]), Fault> {
    let fault = |refused: BusFault| Fault::Fetch { addr: refused.addr };
    let mut bytes = [0_u8; 4];
    let (low, high) = bytes.split_at_mut(2);
    bus.fetch(pc, low).map_err(fault)?;
    if low.first().is_some_and(|byte| byte & 3 == 3) {
        bus.fetch(pc.wrapping_add(2), high).map_err(fault)?;
    }
    let inst = decode(&bytes).ok_or(Fault::Illegal)?;
    Ok((inst, bytes))
}

fn load<B: Bus + ?Sized>(bus: &mut B, addr: u64, size: usize) -> Result<u64, Event> {
    let mut bytes = [0_u8; 8];
    // `size` is 1, 2, 4 or 8.
    let buf = bytes.get_mut(..size).ok_or(Event::Fault(Fault::Illegal))?;
    bus.load(addr, buf).map_err(|refused| Event::Fault(Fault::Load { addr: refused.addr }))?;
    Ok(u64::from_le_bytes(bytes))
}

fn store<B: Bus + ?Sized>(bus: &mut B, addr: u64, value: u64, size: usize) -> Result<(), Event> {
    let bytes = value.to_le_bytes();
    let buf = bytes.get(..size).ok_or(Event::Fault(Fault::Illegal))?;
    bus.store(addr, buf).map_err(|refused| Event::Fault(Fault::Store { addr: refused.addr }))
}

/// Executes `inst`, which is at `pc`, and returns the address of the next instruction.
///
/// The match has no wildcard arm on purpose: the decoder is shared with the ahead-of-time
/// translator, and an instruction added to it must be given a meaning here too.
#[rustfmt::skip]
fn execute<B: Bus + ?Sized>(cpu: &mut Cpu, bus: &mut B, pc: u64, inst: &Inst) -> Result<u64, Event> {
    use Op::*;
    let (a, b, imm) = (cpu.x(inst.rs1), cpu.x(inst.rs2), inst.imm as u64);
    let (a32, b32, imm32) = (a as u32, b as u32, imm as u32);
    let next = pc.wrapping_add(u64::from(inst.len));
    let value = match inst.op {
        Lui => imm,
        Auipc => pc.wrapping_add(imm),

        // Calls, returns and backward jumps drop the reservation (`atomic`): these are where
        // translated code drops it, at a function's entry, after a call and at a loop header.
        Jal => {
            let target = pc.wrapping_add(imm);
            if inst.rd != 0 || target <= pc {
                cpu.drop_reservation();
            }
            cpu.set_x(inst.rd, next);
            return Ok(target);
        }
        Jalr => {
            // RISC-V clears the low bit of the target. Below the code base the value is not
            // an address and is kept as computed (`docs/arch.md` §8.3).
            let target = a.wrapping_add(imm);
            let target = if target >= cpu.code_base() { target & !1 } else { target };
            cpu.drop_reservation();
            cpu.set_x(inst.rd, next);
            return Ok(target);
        }
        Beq | Bne | Blt | Bge | Bltu | Bgeu => {
            let taken = match inst.op {
                Beq => a == b,
                Bne => a != b,
                Blt => (a as i64) < (b as i64),
                Bge => (a as i64) >= (b as i64),
                Bltu => a < b,
                _ => a >= b,
            };
            if !taken {
                return Ok(next);
            }
            let target = pc.wrapping_add(imm);
            if target <= pc {
                cpu.drop_reservation();
            }
            return Ok(target);
        }

        Lb => load(bus, a.wrapping_add(imm), 1)? as i8 as u64,
        Lbu => load(bus, a.wrapping_add(imm), 1)?,
        Lh => load(bus, a.wrapping_add(imm), 2)? as i16 as u64,
        Lhu => load(bus, a.wrapping_add(imm), 2)?,
        Lw => sext32(load(bus, a.wrapping_add(imm), 4)? as u32),
        Lwu => load(bus, a.wrapping_add(imm), 4)?,
        Ld => load(bus, a.wrapping_add(imm), 8)?,
        Sb | Sh | Sw | Sd => {
            let size = match inst.op {
                Sb => 1,
                Sh => 2,
                Sw => 4,
                _ => 8,
            };
            store(bus, a.wrapping_add(imm), b, size)?;
            return Ok(next);
        }

        // A shift takes its amount modulo the operand width, which is what `wrapping_shl` and
        // `wrapping_shr` do.
        Addi => a.wrapping_add(imm),
        Slti => u64::from((a as i64) < (imm as i64)),
        Sltiu => u64::from(a < imm),
        Xori => a ^ imm,
        Ori => a | imm,
        Andi => a & imm,
        Slli => a.wrapping_shl(imm32),
        Srli => a.wrapping_shr(imm32),
        Srai => (a as i64).wrapping_shr(imm32) as u64,
        Add => a.wrapping_add(b),
        Sub => a.wrapping_sub(b),
        Sll => a.wrapping_shl(b32),
        Slt => u64::from((a as i64) < (b as i64)),
        Sltu => u64::from(a < b),
        Xor => a ^ b,
        Srl => a.wrapping_shr(b32),
        Sra => (a as i64).wrapping_shr(b32) as u64,
        Or => a | b,
        And => a & b,

        Addiw => sext32(a32.wrapping_add(imm32)),
        Slliw => sext32(a32.wrapping_shl(imm32)),
        Srliw => sext32(a32.wrapping_shr(imm32)),
        Sraiw => sext32((a32 as i32).wrapping_shr(imm32) as u32),
        Addw => sext32(a32.wrapping_add(b32)),
        Subw => sext32(a32.wrapping_sub(b32)),
        Sllw => sext32(a32.wrapping_shl(b32)),
        Srlw => sext32(a32.wrapping_shr(b32)),
        Sraw => sext32((a32 as i32).wrapping_shr(b32) as u32),

        Mul => a.wrapping_mul(b),
        Mulh => int::mulh(a, b),
        Mulhsu => int::mulhsu(a, b),
        Mulhu => int::mulhu(a, b),
        Div => int::div(a, b),
        Divu => int::divu(a, b),
        Rem => int::rem(a, b),
        Remu => int::remu(a, b),
        Mulw => sext32(a32.wrapping_mul(b32)),
        Divw => sext32(int::divw(a32, b32)),
        Divuw => sext32(int::divuw(a32, b32)),
        Remw => sext32(int::remw(a32, b32)),
        Remuw => sext32(int::remuw(a32, b32)),

        AddUw => u64::from(a32).wrapping_add(b),
        Sh1Add => b.wrapping_add(a << 1),
        Sh2Add => b.wrapping_add(a << 2),
        Sh3Add => b.wrapping_add(a << 3),
        Sh1AddUw => b.wrapping_add(u64::from(a32) << 1),
        Sh2AddUw => b.wrapping_add(u64::from(a32) << 2),
        Sh3AddUw => b.wrapping_add(u64::from(a32) << 3),
        SlliUw => u64::from(a32).wrapping_shl(imm32),

        Andn => a & !b,
        Orn => a | !b,
        Xnor => !(a ^ b),
        Clz => u64::from(a.leading_zeros()),
        Clzw => u64::from(a32.leading_zeros()),
        Ctz => u64::from(a.trailing_zeros()),
        Ctzw => u64::from(a32.trailing_zeros()),
        Cpop => u64::from(a.count_ones()),
        Cpopw => u64::from(a32.count_ones()),
        Max => (a as i64).max(b as i64) as u64,
        Maxu => a.max(b),
        Min => (a as i64).min(b as i64) as u64,
        Minu => a.min(b),
        SextB => a as i8 as i64 as u64,
        SextH => a as i16 as i64 as u64,
        ZextH => a & 0xffff,
        Rol => a.rotate_left(b32 & 63),
        Rolw => sext32(a32.rotate_left(b32 & 31)),
        Ror => a.rotate_right(b32 & 63),
        Rori => a.rotate_right(imm32 & 63),
        Roriw => sext32(a32.rotate_right(imm32 & 31)),
        Rorw => sext32(a32.rotate_right(b32 & 31)),
        OrcB => int::orc_b(a),
        Rev8 => a.swap_bytes(),

        Bclr => a & !1_u64.wrapping_shl(b32),
        Bclri => a & !1_u64.wrapping_shl(imm32),
        Bext => a.wrapping_shr(b32) & 1,
        Bexti => a.wrapping_shr(imm32) & 1,
        Binv => a ^ 1_u64.wrapping_shl(b32),
        Binvi => a ^ 1_u64.wrapping_shl(imm32),
        Bset => a | 1_u64.wrapping_shl(b32),
        Bseti => a | 1_u64.wrapping_shl(imm32),

        // One hart: nothing to order. What `run_cached` keeps decoded is checked against
        // memory before it is used, so `fence.i` has nothing to make visible either; the
        // cached loop still drops the cache on it (`cache`, `docs/arch.md` §8.8).
        Fence | FenceI => return Ok(next),
        Ecall => {
            cpu.retire(next);
            return Err(Event::Ecall);
        }
        Ebreak => return Err(Event::Ebreak),
        Csrrw | Csrrs | Csrrc | Csrrwi | Csrrsi | Csrrci => float::csr(cpu, bus, inst)?,

        Lr => atomic::lr(cpu, bus, inst)?,
        Sc => atomic::sc(cpu, bus, inst)?,
        AmoSwap | AmoAdd | AmoXor | AmoAnd | AmoOr | AmoMin | AmoMax | AmoMinu | AmoMaxu => {
            atomic::amo(cpu, bus, inst)?
        }

        Fl | Fs | Fmadd | Fmsub | Fnmsub | Fnmadd | Fadd | Fsub | Fmul | Fdiv | Fsqrt
        | Fsgnj | Fsgnjn | Fsgnjx | Fmin | Fmax | FcvtToInt | FcvtFromInt | FcvtFloat
        | FmvToInt | FmvFromInt | Feq | Flt | Fle | Fclass => {
            float::execute(cpu, bus, inst)?;
            return Ok(next);
        }

        Vsetvli | Vsetivli | Vsetvl | Vv | Vx | Vf | VtoX | VtoF | Vload | Vstore => {
            let scalars = Scalars { x1: a, x2: b, f1: cpu.f(inst.rs1) };
            let out = cpu.vregs_mut().execute(inst, scalars, bus).map_err(|fault| Event::Fault(match fault {
                VFault::Illegal => Fault::Illegal,
                VFault::Load { addr } => Fault::Load { addr },
                VFault::Store { addr } => Fault::Store { addr },
            }))?;
            match inst.op {
                VtoF => cpu.set_f(inst.rd, out),
                Vsetvli | Vsetivli | Vsetvl | VtoX => cpu.set_x(inst.rd, out),
                _ => {}
            }
            return Ok(next);
        }

        Illegal => return Err(Event::Fault(Fault::Illegal)),
    };
    cpu.set_x(inst.rd, value);
    Ok(next)
}
