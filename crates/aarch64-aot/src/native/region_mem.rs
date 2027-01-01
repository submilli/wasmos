//! Memory-access and page-crossing `whole_store` emission for native own-code regions
//! (`native::region`).

use wasmos_aarch64::decode::sysreg::ZVA_BYTES;
use wasmos_aarch64::decode::{xbit, Inst, Mode, Op, Reg};
use wasmos_aarch64::encode::{self, asm, After, Field};

use super::buffer::Trap;
use super::inst::tested;
use super::memory::{Held, required_align};
use super::region::{RegionEmit, RegionStub};
use super::region_plan::RegionNotBuilt;
use super::stats::Skip;
use super::{NULL_PAGE, NULL_PAGES};

/// Maximum guest offset allowed for `whole_store` page-crossing probes (`stp q` max is 1008).
const MAX_PROBE_OFFSET: i64 = 1024;

impl RegionEmit<'_> {
    fn host_address(
        &mut self,
        pc: u64,
        guest: u8,
        from: Option<Reg>,
        align: u64,
        must_align: u64,
    ) -> Result<(), RegionNotBuilt> {
        let (t0, t1) = (self.plan.t0, self.plan.t1);
        let mem = self.plan.mem.ok_or(RegionNotBuilt::Layout)?;
        let known = must_align <= 1 && from.is_some_and(|reg| self.checked & tested(xbit(reg)) != 0);
        if !known {
            let at = self.code.label();
            self.code.emit(asm::sub_imm(t1, guest, NULL_PAGES, true));
            if must_align > 1 {
                let bad = (!self.host.space()) | must_align.wrapping_sub(1);
                self.code.emit(asm::and_imm(t1, t1, bad).ok_or(RegionNotBuilt::Skip(Skip::Rewrite))?);
            } else {
                self.code.emit(asm::lsr(t1, t1, self.host.address_bits as u8));
            }
            self.code.cbz(true, true, t1, at);
            self.stubs.push(RegionStub::Trap { at, pc });
        }
        let within = self.host.space() & !align.saturating_sub(1);
        self.code.emit(asm::and_imm(t0, guest, within).ok_or(RegionNotBuilt::Skip(Skip::Rewrite))?);
        self.code.emit(asm::add_reg(t0, mem, t0));
        Ok(())
    }

    pub(super) fn emit_zero_block(&mut self, pc: u64, inst: &Inst) -> Result<(), RegionNotBuilt> {
        let t0 = self.plan.t0;
        let rn = self.read_reg(inst.rd, t0)?;
        self.host_address(pc, rn, Some(inst.rd), ZVA_BYTES, 1)?;
        for offset in (0..ZVA_BYTES as i16).step_by(16) {
            self.code.trap(Trap::Memory);
            self.code.emit(asm::stp(asm::Index::Offset, asm::ZR, asm::ZR, t0, offset));
        }
        self.checked |= tested(xbit(inst.rd));
        Ok(())
    }

    pub(super) fn emit_access(&mut self, pc: u64, inst: &Inst) -> Result<(), RegionNotBuilt> {
        let (mut plain, after, _) = encode::access(inst).ok_or(RegionNotBuilt::Skip(Skip::Rewrite))?;
        let (t0, t1) = (self.plan.t0, self.plan.t1);
        let req_align = required_align(inst.op, inst.size);
        let general = matches!(inst.op, Op::Ldr | Op::Ldrs | Op::Str | Op::Ldp | Op::Ldpsw | Op::Stp);
        if general && after != After::Nothing && (xbit(plain.rd) | xbit(plain.ra)) & xbit(inst.rn) != 0 {
            return Err(RegionNotBuilt::Skip(Skip::Memory));
        }
        let probe_bytes = whole_store_bytes(&plain);
        let key = match inst.mode {
            Mode::Literal => None,
            Mode::Extended => Some(Held::Indexed { rn: inst.rn, rm: inst.rm, extend: inst.shift, amount: inst.amount }),
            _ => Some(Held::Base(inst.rn)),
        };
        let held = self.held.filter(|&(h, _)| req_align == 1 && Some(h) == key);
        let shifted = held
            .and_then(|(_, moved)| encode::shifted(&plain, moved))
            .filter(|s| probe_bytes.is_none() || s.imm.abs() <= MAX_PROBE_OFFSET);

        match (shifted, inst.mode) {
            (Some(s), _) => plain = s,
            (None, Mode::Literal) => {
                let address = pc.wrapping_add(inst.imm as u64);
                self.held = None;
                if address < NULL_PAGE || address >> self.host.address_bits != 0 {
                    self.code.trap(Trap::Memory);
                    self.code.emit(asm::UDF);
                    return Ok(());
                }
                let mem = self.plan.mem.ok_or(RegionNotBuilt::Layout)?;
                self.mov(t0, address);
                self.code.emit(asm::and_imm(t0, t0, self.host.space()).ok_or(RegionNotBuilt::Skip(Skip::Rewrite))?);
                self.code.emit(asm::add_reg(t0, mem, t0));
            }
            (None, Mode::Extended) => {
                self.held = None;
                let rn = self.read_reg(inst.rn, t0)?;
                let rm = self.read_reg(inst.rm, t1)?;
                self.code.emit(asm::add_ext(t0, rn, rm, inst.shift & 7, inst.amount));
                self.host_address(pc, t0, None, 1, 1)?;
                self.held = key.map(|k| (k, 0));
            }
            (None, _) => {
                self.held = None;
                let rn = self.read_reg(inst.rn, t0)?;
                self.host_address(pc, rn, Some(inst.rn), 1, req_align)?;
                self.held = key.map(|k| (k, 0));
            }
        }

        if let Some(bytes) = probe_bytes {
            self.emit_whole_store_check(pc, plain.imm, bytes)?;
        }

        match self.renamed(&plain, Some((Field::Rn, t0)), &[t1], true) {
            Ok(()) => {}
            Err(RegionNotBuilt::Skip(Skip::FrameRegs)) if plain.op == Op::Stp => {
                let [low, high] = encode::halves(&plain).ok_or(RegionNotBuilt::Skip(Skip::FrameRegs))?;
                for half in [low, high] {
                    self.renamed(&half, Some((Field::Rn, t0)), &[t1], true)?;
                }
            }
            Err(err) => return Err(err),
        }

        if key.is_some_and(|k| plain.uses_defs().1 & k.regs() != 0) {
            self.held = None;
        }

        let moved = match after {
            After::Nothing => Some(0),
            After::Add(by) => {
                let size = u16::try_from(by.unsigned_abs())
                    .ok()
                    .filter(|&s| s < 4096)
                    .ok_or(RegionNotBuilt::Skip(Skip::Memory))?;
                let from = self.read_reg(inst.rn, t1)?;
                let to = self.plan.host(inst.rn).unwrap_or(t1);
                self.code.emit(if by < 0 {
                    asm::sub_imm(to, from, size, false)
                } else {
                    asm::add_imm(to, from, size, false)
                });
                self.write_from(inst.rn, to)?;
                Some(by)
            }
            After::AddReg(index) => {
                let from = self.read_reg(inst.rn, t0)?;
                let by = self.read_reg(index, t1)?;
                let to = self.plan.host(inst.rn).unwrap_or(t0);
                if to == t0 {
                    self.held = None;
                }
                self.code.emit(asm::add_reg(to, from, by));
                self.write_from(inst.rn, to)?;
                None
            }
        };
        self.held = match (self.held, moved) {
            (Some((k, before)), Some(m)) => before.checked_add(m).map(|now| (k, now)),
            _ => None,
        };
        if !matches!(inst.mode, Mode::Literal | Mode::Extended) {
            self.checked |= tested(xbit(inst.rn));
        }
        Ok(())
    }

    /// Before a multi-element store (`Stp`, `StpV`, `SimdStore`): if `[t0 + offset, t0 + offset + bytes)`
    /// crosses a 64 KiB page boundary, jump to a cold stub that probes both pages with `stsetb wzr`
    /// (when the host has Armv8.1 LSE) or traps to the interpreter (without LSE).
    fn emit_whole_store_check(&mut self, pc: u64, offset: i64, bytes: u16) -> Result<(), RegionNotBuilt> {
        let (t0, t1) = (self.plan.t0, self.plan.t1);
        if offset.abs() > MAX_PROBE_OFFSET || !(2..=64).contains(&bytes) {
            return Err(RegionNotBuilt::Skip(Skip::Memory));
        }
        let mask = asm::and_imm(t1, t1, wasmos_abi::PAGE_SIZE.wrapping_sub(1)).ok_or(RegionNotBuilt::Layout)?;
        if offset == 0 {
            self.code.emit(asm::and_imm(t1, t0, wasmos_abi::PAGE_SIZE.wrapping_sub(1)).ok_or(RegionNotBuilt::Layout)?);
        } else if offset > 0 {
            self.code.emit(asm::add_imm(t1, t0, offset as u16, false));
            self.code.emit(mask);
        } else {
            self.code.emit(asm::sub_imm(t1, t0, offset.unsigned_abs() as u16, false));
            self.code.emit(mask);
        }
        self.code.emit(asm::add_imm(t1, t1, bytes.saturating_sub(1), false));
        if self.host.lse {
            let (at, back) = (self.code.label(), self.code.label());
            self.emit_tbz(true, t1, 16, at);
            self.code.bind(back);
            self.stubs.push(RegionStub::Probe { at, back, pc, offset, bytes });
        } else {
            let at = self.code.label();
            self.emit_tbz(true, t1, 16, at);
            self.stubs.push(RegionStub::Trap { at, pc });
        }
        Ok(())
    }
}

/// Byte width of a multi-element store that needs a page-crossing `whole_store` check, or `None`.
fn whole_store_bytes(plain: &Inst) -> Option<u16> {
    match plain.op {
        Op::Stp | Op::StpV => Some(2_u16.checked_shl(u32::from(plain.size))?),
        Op::SimdStore => {
            let bytes = u16::try_from(wasmos_aarch64::simd::transfer_bytes(plain.word)).ok()?;
            (bytes > 1).then_some(bytes)
        }
        _ => None,
    }
}
