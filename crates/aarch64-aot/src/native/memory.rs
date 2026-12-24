//! A load or store.
//!
//! The guest's address is never the host's. The host address is the guest's, cut to the
//! size of the address space, plus where the memory is: two instructions, and what they
//! give is inside the memory whatever the guest's address was, also while the processor
//! is still guessing how the test beside them comes out. That test says whether the
//! guest's address is one a process can have at all: less the null page, it must be below
//! the size of the address space, which one subtraction and one shift say for both ends
//! without the flags. It is made once in a block for the value of a base register.
//!
//! Then the access is made as the instruction makes it, at the register with the host
//! address: an offset of the instruction stays, and reaches only the pages around the
//! memory that are never mapped. The next access through the same base register finds that
//! register still set and is one instruction, as it is in the guest.
//!
//! The stack pointer is the exception: the register it lives in holds the host address
//! all the time (`Home::Stack`), so an access through it is the guest's instruction with
//! another register, and there is nothing to test. The price is paid where the stack
//! pointer is used as a number, and where it is written: the test is made there, and a
//! stack pointer that is no address of the process is a fault where it is set (`value`).
//!
//! An address that fails the test is a fault a handler can take (`docs/abi.md` §18.6).
//! Any other fault is the engine's trap at the access, as in compiled code.

use wasmos_aarch64::encode::{self, asm, After, Field};

use super::buffer::Trap;
use super::emit::{Emit, Held, Stub, DRIFT};
use super::stats::Skip;
use super::inst::tested;
use crate::decode::sysreg::ZVA_BYTES;
use crate::decode::{xbit, Inst, Mode, Op, Reg, SP};

impl Emit<'_> {
    /// Leaves in `t0` the host address of the guest address in host register `guest`,
    /// which is the value of guest register `from` if that is one; the access adds
    /// `offset` to it. Uses `t1`. With `align`, the address is of the last multiple of
    /// that before it.
    fn host_address(&mut self, pc: u64, guest: u8, from: Option<Reg>, offset: i64, align: u64) -> Result<(), Skip> {
        let (t0, t1, mem) = (self.regs.t0, self.regs.t1, self.regs.mem);
        let bits = self.host.address_bits;
        let known = from.is_some_and(|reg| self.checked & tested(xbit(reg)) != 0);
        if !known {
            let at = self.code.label();
            self.code.emit(asm::sub_imm(t1, guest, super::NULL_PAGES, true));
            self.code.emit(asm::lsr(t1, t1, bits as u8));
            self.jump_if_not_zero(t1, at);
            self.later(Stub::Fault { at, pc, guest, offset });
        }
        // The memory starts at a multiple of anything `align` is.
        let within = self.host.space() & !align.saturating_sub(1);
        self.code.emit(asm::and_imm(t0, guest, within).ok_or(Skip::Rewrite)?);
        self.code.emit(asm::add_reg(t0, mem, t0));
        Ok(())
    }

    pub(super) fn access(&mut self, pc: u64, inst: &Inst) -> Result<(), Skip> {
        let (mut plain, after, _) = encode::access(inst).ok_or(Skip::Rewrite)?;
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        // Written back to a register the access also moves: nothing a compiler emits.
        let general = matches!(inst.op, Op::Ldr | Op::Ldrs | Op::Str | Op::Ldp | Op::Ldpsw | Op::Stp);
        if general && after != After::Nothing && (xbit(plain.rd) | xbit(plain.ra)) & xbit(inst.rn) != 0 {
            return Err(Skip::Memory);
        }
        let based = !matches!(inst.mode, Mode::Literal | Mode::Extended);
        // The stack pointer is a host address already.
        let stack = (based && inst.rn == SP).then(|| self.regs.stack());
        // What `t0` still holds from the last access, if it was at the same registers.
        let key = match inst.mode {
            Mode::Literal => None,
            Mode::Extended => Some(Held::Indexed { rn: inst.rn, rm: inst.rm, extend: inst.shift, amount: inst.amount }),
            _ => Some(Held::Base(inst.rn)),
        };
        let held = self.held.filter(|&(held, _)| Some(held) == key);
        match (held.and_then(|(_, moved)| encode::shifted(&plain, moved)), inst.mode) {
            _ if stack.is_some() => {}
            (Some(shifted), _) => plain = shifted,
            // A constant address is tested here, when the code is built.
            (None, Mode::Literal) => {
                let address = pc.wrapping_add(inst.imm as u64);
                if address < super::NULL_PAGE || address >> self.host.address_bits != 0 {
                    return Err(Skip::Memory);
                }
                self.held = None;
                self.mov(t0, address);
                // Not needed for the address, which was tested: it is what says so to
                // whoever reads this code (`verify`).
                self.code.emit(asm::and_imm(t0, t0, self.host.space()).ok_or(Skip::Rewrite)?);
                self.code.emit(asm::add_reg(t0, self.regs.mem, t0));
            }
            (None, Mode::Extended) => {
                self.held = None;
                let (rn, rm) = (self.read(inst.rn, t0), self.read(inst.rm, t1));
                self.code.emit(asm::add_ext(t0, rn, rm, inst.shift & 7, inst.amount));
                self.host_address(pc, t0, None, 0, 1)?;
                self.held = key.map(|key| (key, 0));
            }
            (None, _) => {
                self.held = None;
                let rn = self.read(inst.rn, t0);
                self.host_address(pc, rn, Some(inst.rn), plain.imm, 1)?;
                self.held = key.map(|key| (key, 0));
            }
        }
        // If this SP-based writeback access would exceed `DRIFT`, settle before emitting the
        // access so a bailout resumes at `pc` without re-executing the memory operation.
        if stack.is_some() {
            if let After::Add(by) = after {
                if let Ok(size) = u32::try_from(by.unsigned_abs()) {
                    if size <= DRIFT && self.drift.saturating_add(size) > DRIFT {
                        self.stack_settled(pc);
                    }
                }
            }
        }
        match stack {
            Some(stack) => self.renamed(&plain, Some((Field::Rn, stack)), &[t0, t1], true)?,
            // One register is left to stand in for what lives in the frame, and a pair may
            // name two of those.
            None => match self.renamed(&plain, Some((Field::Rn, t0)), &[t1], true) {
                Ok(()) => {}
                Err(why) => self.halves(&plain, why)?,
            },
        }
        // A load into a register of the address: what `t0` holds is no longer that.
        if key.is_some_and(|key| plain.uses_defs().1 & key.regs() != 0) {
            self.held = None;
        }

        let moved = match after {
            After::Nothing => Some(0),
            After::Add(by) if stack.is_some() && by.unsigned_abs() <= u64::from(DRIFT) => {
                self.stack_moved(by)?;
                Some(0)
            }
            After::Add(by) => {
                let (from, to) = (self.read(inst.rn, t0), self.place(inst.rn, t0));
                let size = u16::try_from(by.unsigned_abs()).ok().filter(|&size| size < 4096).ok_or(Skip::Memory)?;
                self.code.emit(if by < 0 { asm::sub_imm(to, from, size, false) } else { asm::add_imm(to, from, size, false) });
                self.written(inst.rn, t0);
                // In the frame, the register went through `t0`.
                self.regs.host(inst.rn).map(|_| by)
            }
            After::AddReg(index) => {
                let (from, by, to) = (self.read(inst.rn, t0), self.read(index, t1), self.place(inst.rn, t0));
                self.code.emit(asm::add_reg(to, from, by));
                self.written(inst.rn, t0);
                None
            }
        };
        // The register is `moved` further past the address in `t0` than it was.
        self.held = match (self.held, moved) {
            (Some((reg, before)), Some(moved)) => before.checked_add(moved).map(|now| (reg, now)),
            _ => None,
        };
        if based && stack.is_none() {
            self.checked |= tested(xbit(inst.rn));
        }
        Ok(())
    }

    /// The pair `plain` at the host address in `t0`, as two accesses: what is done with a
    /// pair of registers that both live in the frame. The one that loads the base register
    /// is the last, so that a fault leaves the instruction as it was to run again; a fault
    /// in the second leaves the first made, as the processor may.
    fn halves(&mut self, plain: &Inst, fallback: Skip) -> Result<(), Skip> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let [low, high] = encode::halves(plain).ok_or(fallback)?;
        let loads_base = plain.op != Op::Stp && low.rd == plain.rn;
        for half in if loads_base { [high, low] } else { [low, high] } {
            self.renamed(&half, Some((Field::Rn, t0)), &[t1], true)?;
        }
        Ok(())
    }

    /// `dc zva`: zeroes the block of [`ZVA_BYTES`] that contains the address. The host's
    /// own instruction may zero another size.
    pub(super) fn zero_block(&mut self, pc: u64, inst: &Inst) -> Result<(), Skip> {
        let t0 = self.regs.t0;
        let rn = self.read(inst.rd, t0);
        self.host_address(pc, rn, Some(inst.rd), 0, ZVA_BYTES)?;
        for offset in (0..ZVA_BYTES as i16).step_by(16) {
            self.code.trap(Trap::Memory);
            self.code.emit(asm::stp(asm::Index::Offset, asm::ZR, asm::ZR, t0, offset));
        }
        self.checked |= tested(xbit(inst.rd));
        Ok(())
    }
}
