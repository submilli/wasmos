//! Lock-free `clock_gettime` fast path inside the `Helper::Syscall` thunk (`docs/arch.md` §8.17).
//!
//! When an `svc` enters `Thunk(Helper::Syscall)` with `x8 == SYS_clock_gettime` (113) and a
//! wall or monotonic clock ID in `w0` (`{0, 1, 4, 5, 6, 7, 8, 9, 11}`), this sequence skips
//! spilling the register file to Wasm globals, skips switching `FPCR` (the fast clock host
//! function is pure integer), and calls `Callee::ClockGettime` directly with only host
//! caller-saved registers (`x0..x17`, `NZCV`, `q0..q31`) saved on the host stack. Any other
//! syscall or clock ID (CPU clocks, negative dynamic clocks, invalid IDs) branches to the
//! regular syscall path untouched.

use wasmos_aarch64::decode::sysreg::SysReg;
use wasmos_aarch64::encode::asm;
use wasmos_abi::syscalls::nr;

use super::{ARG, ARG2, CALLER, RESULT, Thunk, VMCTX};
use crate::decode::INST_BYTES;
use crate::native::buffer::Callee;
use crate::native::plan::Home;
use crate::native::slot;

/// Bitmask of wall and monotonic Linux clock IDs in `0..16` that read `Os::clock` lock-free:
/// `CLOCK_REALTIME` (0), `CLOCK_MONOTONIC` (1), `CLOCK_MONOTONIC_RAW` (4),
/// `CLOCK_REALTIME_COARSE` (5), `CLOCK_MONOTONIC_COARSE` (6), `CLOCK_BOOTTIME` (7),
/// `CLOCK_REALTIME_ALARM` (8), `CLOCK_BOOTTIME_ALARM` (9), `CLOCK_TAI` (11).
const FAST_CLOCK_MASK: u16 =
    (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 11);

/// Temporary host-stack save area for the fast path:
/// - `0..144`:   `x0..x17` (9 pairs × 16 bytes)
/// - `144..160`: `NZCV` (8 bytes) + padding (8 bytes)
/// - `160..672`: `q0..q31` (16 pairs × 32 bytes)
const FAST_FRAME: u16 = 672;
const NZCV_OFFSET: u16 = 144;
const Q_BASE: i16 = 160;

impl Thunk<'_> {
    /// Emits the fast `clock_gettime` prefix for `Helper::Syscall`, assuming the helper record
    /// is already pushed (`[sp]` holds `x30`) and `slot::ARG` holds the guest `svc` PC.
    ///
    /// On miss, falls through to the bound `slow` label with all guest registers, `NZCV`,
    /// `FPCR`, `sp`, and `slot::ARG` unchanged.
    pub(super) fn fast_clock_gettime(&mut self) -> Option<()> {
        if matches!(self.regs.home(0), Home::Base(_)) {
            return Some(());
        }
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let slow = self.code.label();

        // 1. Check guest x8 == SYS_clock_gettime (113) without modifying NZCV.
        let sys_clock = u16::try_from(nr::CLOCK_GETTIME).ok()?;
        match self.regs.home(8) {
            Home::Reg(r8) => self.code.emit(asm::sub_imm(t1, r8, sys_clock, false)),
            Home::Frame(n) => {
                self.slot_load(t1, slot::GUEST.checked_add(n)?);
                self.code.emit(asm::sub_imm(t1, t1, sys_clock, false));
            }
            Home::Base(b) => {
                self.code.emit(asm::sub_reg(t1, b, self.regs.mem));
                self.code.emit(asm::sub_imm(t1, t1, sys_clock, false));
            }
            Home::Stack(_) => return None,
        }
        self.code.cbz(true, true, t1, slow);

        // 2. Load zero-extended guest w0 (clk_id) into t1 and test membership in FAST_CLOCK_MASK.
        match self.regs.home(0) {
            Home::Reg(r0) => self.code.emit(asm::and_imm(t1, r0, 0xffff_ffff)?),
            Home::Frame(n) => {
                self.slot_load(t1, slot::GUEST.checked_add(n)?);
                self.code.emit(asm::and_imm(t1, t1, 0xffff_ffff)?);
            }
            Home::Base(_) | Home::Stack(_) => return None,
        }
        self.code.emit(asm::lsr(t0, t1, 4));
        self.code.cbz(true, true, t0, slow);
        self.code.emit(asm::movz(t0, FAST_CLOCK_MASK, 0));
        self.code.emit(asm::lsr_reg(t0, t0, t1));
        self.code.tbz(false, t0, 0, slow);

        // 3. Save host caller-saved x0..x17, NZCV, and q0..q31 on the host stack.
        self.code.emit(asm::sub_imm(asm::SP, asm::SP, FAST_FRAME, false));
        for pair in 0..9_u8 {
            let r0 = pair.saturating_mul(2);
            let off = i16::from(pair).saturating_mul(16);
            self.code.emit(asm::stp(asm::Index::Offset, r0, r0.saturating_add(1), asm::SP, off));
        }
        self.code.emit(asm::mrs(t0, SysReg::NZCV));
        self.code.emit(asm::str(t0, asm::SP, NZCV_OFFSET));
        for pair in 0..16_u8 {
            let q0 = pair.saturating_mul(2);
            let off = Q_BASE.saturating_add(i16::from(pair).saturating_mul(32));
            self.code.emit(asm::stp_q(asm::Index::Offset, q0, q0.saturating_add(1), asm::SP, off));
        }

        // 4. Populate engine call args (x2=vmctx, x3=vmctx, x4=clk_id, x5=tp_ptr) and call.
        if ARG != t1 {
            self.code.emit(asm::mov_reg(ARG, t1));
        }
        self.load_saved_guest_x(ARG2, 1)?;
        self.slot_load(VMCTX, slot::VMCTX);
        self.code.emit(asm::mov_reg(CALLER, VMCTX));
        self.code.call(Callee::ClockGettime);

        // 5. Place syscall return value (`RESULT` = x2) into guest x0's home.
        match self.regs.home(0) {
            Home::Reg(r0) if r0 < 18 => {
                self.code.emit(asm::str(RESULT, asm::SP, u16::from(r0).saturating_mul(8)));
            }
            Home::Reg(r0) => self.code.emit(asm::mov_reg(r0, RESULT)),
            Home::Frame(n) => self.slot_store(RESULT, slot::GUEST.checked_add(n)?),
            Home::Base(_) | Home::Stack(_) => return None,
        }

        // 6. Restore q0..q31, NZCV, and x0..x17, tear down frame, return pc + 4 in t0.
        for pair in 0..16_u8 {
            let q0 = pair.saturating_mul(2);
            let off = Q_BASE.saturating_add(i16::from(pair).saturating_mul(32));
            self.code.emit(asm::ldp_q(asm::Index::Offset, q0, q0.saturating_add(1), asm::SP, off));
        }
        self.code.emit(asm::ldr(RESULT, asm::SP, NZCV_OFFSET));
        self.code.emit(asm::msr(SysReg::NZCV, RESULT));
        for pair in 0..9_u8 {
            let r0 = pair.saturating_mul(2);
            let off = i16::from(pair).saturating_mul(16);
            self.code.emit(asm::ldp(asm::Index::Offset, r0, r0.saturating_add(1), asm::SP, off));
        }
        self.code.emit(asm::add_imm(asm::SP, asm::SP, FAST_FRAME, false));
        self.slot_load(t0, slot::ARG);
        self.code.emit(asm::add_imm(t0, t0, u16::try_from(INST_BYTES).ok()?, false));
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::RET);

        self.code.bind(slow);
        Some(())
    }

    /// Loads guest register `guest` into `dst` after `x0..x17` have been saved to `[sp, #0..144]`.
    /// May clobber `VMCTX` (`x2`) if `guest` is `Home::Base(_)`.
    fn load_saved_guest_x(&mut self, dst: u8, guest: u8) -> Option<()> {
        match self.regs.home(guest) {
            Home::Reg(r) if r < 18 => {
                self.code.emit(asm::ldr(dst, asm::SP, u16::from(r).saturating_mul(8)));
            }
            Home::Reg(r) => {
                if dst != r {
                    self.code.emit(asm::mov_reg(dst, r));
                }
            }
            Home::Frame(n) => self.slot_load(dst, slot::GUEST.checked_add(n)?),
            Home::Base(b) => {
                if b < 18 {
                    self.code.emit(asm::ldr(dst, asm::SP, u16::from(b).saturating_mul(8)));
                } else if dst != b {
                    self.code.emit(asm::mov_reg(dst, b));
                }
                let mem = self.regs.mem;
                if mem < 18 {
                    self.code.emit(asm::ldr(VMCTX, asm::SP, u16::from(mem).saturating_mul(8)));
                } else {
                    self.code.emit(asm::mov_reg(VMCTX, mem));
                }
                self.code.emit(asm::sub_reg(dst, dst, VMCTX));
            }
            Home::Stack(_) => return None,
        }
        Some(())
    }
}
