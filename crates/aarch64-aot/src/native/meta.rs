//! Compact register-map metadata appended to a module's native own-code body (`docs/arch.md`
//! §8.17).
//!
//! When a memory instruction in native arm64 own code traps, the host's CPU registers and the
//! top of the entry thunk's frame hold the exact guest architectural state (`Arm64TrapRegs` +
//! `FrameStack::frame_top`). This metadata records where each guest register lives — both the
//! module's canonical [`Regs`] plan and any borrowing loops ([`Loan`]) — right inside the
//! compiled module's `.text` tail so fault recovery works identically on cold compiles and
//! warm `.cwasm` cache hits.

use wasmos_aarch64::Cpu;
use wasmos_aarch64::decode::SP;
use wasmos_aarch64::decode::sysreg::{FPCR_MASK, FPSR_MASK, NZCV_MASK};

use super::emit::Region;
use super::plan::{Home, Loan, Regs};
use super::slot;

/// Trailer magic word (`"A64M"` in little-endian).
const MAGIC: u32 = 0x4d34_3641;
/// Format version tag.
const VERSION: u32 = 3;

/// A borrowing loop's guest PC range and register loans (`native::lend`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LentRegion {
    pub from: u64,
    pub to: u64,
    pub loans: Vec<Loan>,
}

/// Decoded register-map and safepoint metadata of one native own-code module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegMap {
    pub canon: Regs,
    pub regions: Vec<LentRegion>,
    /// Sorted `(site_offset, stub_offset)` byte offsets within `Callee::Code`.
    pub safepoints: Vec<(u32, u32)>,
}

fn encode_home(home: Home) -> u8 {
    match home {
        Home::Reg(host) => host & 0x3f,
        Home::Frame(n) => 0x40 | (n & 0x3f),
        Home::Stack(host) => 0x80 | (host & 0x3f),
        Home::Base(host) => 0xc0 | (host & 0x3f),
    }
}

fn decode_home(byte: u8) -> Option<Home> {
    let val = byte & 0x3f;
    match byte & 0xc0 {
        0x00 => Some(Home::Reg(val)),
        0x40 => Some(Home::Frame(val)),
        0x80 => Some(Home::Stack(val)),
        0xc0 => Some(Home::Base(val)),
        _ => None,
    }
}

/// Encodes `canon`, borrowing loops `lent`, and safepoint redirect pairs into 32-bit words
/// with a self-delimiting trailer `(payload_words, MAGIC)`.
#[must_use]
pub(super) fn encode(canon: &Regs, lent: &[Vec<Region>], safepoints: &[(u32, u32)]) -> Vec<u32> {
    let mut words = Vec::new();
    words.push(VERSION);

    let mut hdr = [0_u8; 36];
    for reg in 0..31_u8 {
        if let Some(slot) = hdr.get_mut(usize::from(reg)) {
            *slot = encode_home(canon.home(reg));
        }
    }
    hdr[31] = encode_home(canon.home(SP));
    hdr[32] = canon.mem;
    hdr[33] = canon.t0;
    hdr[34] = canon.t1;
    for chunk in hdr.as_chunks::<4>().0 {
        words.push(u32::from_le_bytes(*chunk));
    }

    let regions: Vec<&Region> = lent.iter().flat_map(|r| r.iter()).collect();
    words.push(u32::try_from(regions.len()).unwrap_or(u32::MAX));
    for region in regions {
        words.push((region.from & 0xffff_ffff) as u32);
        words.push((region.from >> 32) as u32);
        words.push((region.to & 0xffff_ffff) as u32);
        words.push((region.to >> 32) as u32);
        words.push(u32::try_from(region.loans.len()).unwrap_or(u32::MAX));
        for loan in &region.loans {
            let packed = u32::from(loan.host)
                | (u32::from(loan.slot) << 8)
                | (u32::from(loan.park) << 16);
            words.push(packed);
        }
    }

    words.push(u32::try_from(safepoints.len()).unwrap_or(u32::MAX));
    for &(site, stub) in safepoints {
        words.push(site);
        words.push(stub);
    }

    let payload_words = u32::try_from(words.len()).unwrap_or(0);
    words.push(payload_words);
    words.push(MAGIC);
    words
}

/// Decodes a [`RegMap`] from the tail of a `Callee::Code` function's bytes in `module.text()`.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<RegMap> {
    let len = bytes.len();
    if len < 8 || !len.is_multiple_of(4) {
        return None;
    }
    let read_u32 = |at: usize| -> Option<u32> {
        let slice: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(u32::from_le_bytes(slice))
    };
    if read_u32(len.checked_sub(4)?)? != MAGIC {
        return None;
    }
    let payload_words = usize::try_from(read_u32(len.checked_sub(8)?)?).ok()?;
    let payload_bytes = payload_words.checked_mul(4)?;
    let start = len.checked_sub(8)?.checked_sub(payload_bytes)?;
    let mut cursor = start;
    let mut next_u32 = || -> Option<u32> {
        let v = read_u32(cursor)?;
        cursor = cursor.checked_add(4)?;
        Some(v)
    };
    if next_u32()? != VERSION {
        return None;
    }
    let mut hdr = [0_u8; 36];
    for chunk in hdr.as_chunks_mut::<4>().0 {
        *chunk = next_u32()?.to_le_bytes();
    }
    let mut home = [Home::Frame(0); 32];
    for (dst, &byte) in home.iter_mut().zip(&hdr[..32]) {
        *dst = decode_home(byte)?;
    }
    let canon = Regs::from_parts(home, hdr[32], hdr[33], hdr[34]);

    let count = usize::try_from(next_u32()?).ok()?;
    let mut regions = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let from_lo = u64::from(next_u32()?);
        let from_hi = u64::from(next_u32()?);
        let to_lo = u64::from(next_u32()?);
        let to_hi = u64::from(next_u32()?);
        let n_loans = usize::try_from(next_u32()?).ok()?;
        let mut loans = Vec::with_capacity(n_loans.min(32));
        for _ in 0..n_loans {
            let packed = next_u32()?;
            loans.push(Loan {
                host: (packed & 0xff) as u8,
                slot: ((packed >> 8) & 0xff) as u8,
                park: ((packed >> 16) & 0xff) as u8,
            });
        }
        regions.push(LentRegion {
            from: from_lo | (from_hi << 32),
            to: to_lo | (to_hi << 32),
            loans,
        });
    }
    let sp_count = usize::try_from(next_u32()?).ok()?;
    let max_pairs = len.checked_div(8)?;
    if sp_count > max_pairs {
        return None;
    }
    let mut safepoints = Vec::with_capacity(sp_count);
    for _ in 0..sp_count {
        let site = next_u32()?;
        let stub = next_u32()?;
        safepoints.push((site, stub));
    }
    if cursor != len.checked_sub(8)? {
        return None;
    }
    Some(RegMap { canon, regions, safepoints })
}

impl RegMap {
    /// The active [`Regs`] mapping at guest address `pc`, accounting for any borrowing loop.
    #[must_use]
    pub fn regs_at(&self, pc: u64) -> Regs {
        match self.regions.iter().find(|r| r.from <= pc && pc <= r.to) {
            Some(region) => self.canon.apply_loans(&region.loans),
            None => self.canon.clone(),
        }
    }
}

/// Reconstructs the guest [`Cpu`] state from a trapping arm64 own-code frame's host registers
/// and the top words below `fp` (`FrameStack::frame_top`).
#[must_use]
pub fn recover_cpu(
    regs: &Regs,
    pc: u64,
    host_x: &[u64; 31],
    pstate: u64,
    host_v: &[u128; 32],
    fp: usize,
    frame_top: Option<(usize, &[usize])>,
) -> Option<Cpu> {
    let (top_base, top_words) = frame_top?;
    let word_bytes = core::mem::size_of::<usize>();
    let read_slot = |slot_idx: u8| -> Option<u64> {
        let down = usize::from(slot_idx).checked_add(1)?.checked_mul(8)?;
        let addr = fp.checked_sub(down)?;
        let rel = addr.checked_sub(top_base)?;
        if !rel.is_multiple_of(word_bytes) {
            return None;
        }
        top_words.get(rel.checked_div(word_bytes)?).map(|&w| w as u64)
    };
    let read_host = |reg: u8| -> Option<u64> { host_x.get(usize::from(reg)).copied() };
    let mem_base = read_host(regs.mem)?;

    let mut cpu = Cpu::new(0);
    cpu.set_pc(pc);
    for reg in 0..31_u8 {
        let val = match regs.home(reg) {
            Home::Reg(h) => read_host(h)?,
            Home::Frame(n) => read_slot(slot::GUEST.checked_add(n)?)?,
            Home::Stack(h) | Home::Base(h) => read_host(h)?.wrapping_sub(mem_base),
        };
        cpu.set_x(reg, val);
    }
    let sp = match regs.home(SP) {
        Home::Stack(h) | Home::Base(h) => read_host(h)?.wrapping_sub(mem_base),
        Home::Reg(h) => read_host(h)?,
        Home::Frame(n) => read_slot(slot::GUEST.checked_add(n)?)?,
    };
    cpu.set_x(SP, sp);
    cpu.set_nzcv(pstate & NZCV_MASK);
    cpu.set_fpcr(read_slot(slot::FPCR)? & FPCR_MASK);
    cpu.set_fpsr(read_slot(slot::FPSR)? & FPSR_MASK);
    cpu.set_tpidr(read_slot(slot::TPIDR)?);
    for (reg, &val) in host_v.iter().enumerate() {
        cpu.vregs_mut().set(reg as u8, val);
    }
    Some(cpu)
}

#[cfg(test)]
#[allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_recover_with_borrowing_loop() {
        let mut counts = [1000_u64; 31];
        counts[3] = 0;
        counts[4] = 0;
        let canon = Regs::assign_with_base(&counts, Some(28));
        assert!(matches!(canon.home(28), Home::Base(_)));
        let mut uses = [50_u64; 31];
        uses[3] = 900;
        uses[27] = 0;
        let (local, loans) = canon.lend(&uses, 100);
        assert!(!loans.is_empty());
        let region = Region { from: 0x2000, to: 0x2040, regs: local.clone(), loans: loans.clone() };

        let encoded = encode(&canon, &[vec![region]], &[(0x10, 0x80), (0x40, 0x9c)]);
        let mut bytes: Vec<u8> = vec![0xaa, 0xbb, 0xcc, 0xdd];
        for w in &encoded {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let decoded = decode(&bytes).unwrap_or_else(|| panic!("decode failed"));
        assert_eq!(decoded.canon, canon);
        assert_eq!(decoded.safepoints, vec![(0x10, 0x80), (0x40, 0x9c)]);
        assert_eq!(decoded.regs_at(0x1000), canon);
        assert_eq!(decoded.regs_at(0x2010), local);

        // Simulate a trapping frame inside the borrowing loop.
        let mut host_x = [0_u64; 31];
        let mem_base = 0x1_0000_0000_u64;
        host_x[usize::from(local.mem)] = mem_base;
        host_x[usize::from(local.stack())] = mem_base + 0x104_fff0;
        let fp = 0x7fff_0000_usize;
        let top_words_count = 32_usize;
        let top_base = fp - top_words_count * core::mem::size_of::<usize>();
        let mut top = vec![0_usize; top_words_count];
        let mut set_slot = |slot_idx: u8, val: u64| {
            let addr = fp - (usize::from(slot_idx) + 1) * 8;
            let idx = (addr - top_base) / core::mem::size_of::<usize>();
            if let Some(cell) = top.get_mut(idx) {
                *cell = val as usize;
            }
        };
        set_slot(slot::FPCR, 0x0200_0000);
        set_slot(slot::FPSR, 0x0000_0010);
        set_slot(slot::TPIDR, 0xdead_beef);
        for reg in 0..31_u8 {
            let val = 0x5000 + u64::from(reg);
            match local.home(reg) {
                Home::Reg(h) => host_x[usize::from(h)] = val,
                Home::Frame(n) => set_slot(slot::GUEST + n, val),
                Home::Stack(h) | Home::Base(h) => host_x[usize::from(h)] = mem_base + val,
            }
        }
        let mut host_v = [0_u128; 32];
        for (i, v) in host_v.iter_mut().enumerate() {
            *v = 0xabcd_0000_0000_0000_u128 | (i as u128);
        }
        let cpu = recover_cpu(&local, 0x2010, &host_x, 0xa000_0000, &host_v, fp, Some((top_base, &top)))
            .unwrap_or_else(|| panic!("recover_cpu failed"));
        assert_eq!(cpu.pc(), 0x2010);
        assert_eq!(cpu.x(SP), 0x104_fff0);
        assert_eq!(cpu.nzcv(), 0xa000_0000);
        assert_eq!(cpu.fpcr(), 0x0200_0000);
        assert_eq!(cpu.fpsr(), 0x0000_0010);
        assert_eq!(cpu.tpidr(), 0xdead_beef);
        for reg in 0..31_u8 {
            assert_eq!(cpu.x(reg), 0x5000 + u64::from(reg), "x{reg}");
        }
        for reg in 0..32_u8 {
            assert_eq!(cpu.vregs().get(reg), host_v[usize::from(reg)], "v{reg}");
        }
    }
}
