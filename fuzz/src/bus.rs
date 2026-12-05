//! Deterministic permission-ranged [`Bus`] for fuzzing `run` and `run_cached`.

use std::ops::Range;

use wasmos_rv64::{Bus, BusFault, Cpu};
use wasmos_rv64::vector::Vregs;

use crate::{check, Cursor};

pub(crate) const MEM_SIZE: usize = 0x2000;

/// Guest RAM with independent `exec`, `read`, and `write` ranges, deterministic clock ticks,
/// optional bounded `compare_exchange` contention, and a rolling trace hash of non-fetch
/// bus operations (`load`, `store`, `compare_exchange`, `time`).
#[derive(Clone, Debug)]
pub(crate) struct FuzzBus {
    base: u64,
    bytes: Vec<u8>,
    pub(crate) exec: Range<u64>,
    pub(crate) read: Range<u64>,
    pub(crate) write: Range<u64>,
    now: u64,
    tick: u64,
    /// Number of remaining synthetic `compare_exchange` contention events.
    contend_budget: u8,
    trace_hash: u64,
}

impl FuzzBus {
    pub(crate) fn new(base: u64, size: usize, now: u64, tick: u64, contend_budget: u8) -> Self {
        let end = base.saturating_add(u64::try_from(size).unwrap_or(0));
        let whole = base..end;
        Self {
            base,
            bytes: vec![0; size],
            exec: whole.clone(),
            read: whole.clone(),
            write: whole,
            now,
            tick,
            contend_budget,
            trace_hash: 0xcbf2_9ce4_8422_2325,
        }
    }

    pub(crate) fn end(&self) -> u64 {
        self.base.saturating_add(u64::try_from(self.bytes.len()).unwrap_or(0))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) const fn trace_hash(&self) -> u64 {
        self.trace_hash
    }

    fn record(&mut self, tag: u64, addr: u64, val: u64) {
        let mixed = tag
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(addr.rotate_left(17))
            .wrapping_add(val.rotate_left(31));
        self.trace_hash = (self.trace_hash ^ mixed).wrapping_mul(0x0100_0000_01b3);
    }

    pub(crate) fn poke_offset(&mut self, offset: usize, src: &[u8]) {
        let len = src.len().min(self.bytes.len().saturating_sub(offset));
        let end = offset.saturating_add(len);
        if let (Some(dst), Some(slice)) = (self.bytes.get_mut(offset..end), src.get(..len)) {
            dst.copy_from_slice(slice);
        }
    }

    pub(crate) fn set_subrange(base: u64, size: usize, lo_raw: u16, hi_raw: u16) -> Range<u64> {
        let cap = u64::try_from(size).unwrap_or(0);
        if cap == 0 {
            return base..base;
        }
        let a = u64::from(lo_raw) & (cap.saturating_sub(1));
        let b = u64::from(hi_raw) & (cap.saturating_sub(1));
        let (lo, hi) = if a <= b { (a, b.saturating_add(1)) } else { (b, a.saturating_add(1)) };
        base.saturating_add(lo)..base.saturating_add(hi.min(cap))
    }

    fn span(&self, allowed: &Range<u64>, addr: u64, len: usize) -> Result<Range<usize>, BusFault> {
        let mapped_end = self.end();
        let low = allowed.start.max(self.base);
        let high = allowed.end.min(mapped_end);
        if addr < low || addr >= high {
            return Err(BusFault { addr });
        }
        let len64 = u64::try_from(len).map_err(|_| BusFault { addr: high })?;
        match addr.checked_add(len64) {
            Some(end) if end <= high => {
                let start = usize::try_from(addr.saturating_sub(self.base))
                    .map_err(|_| BusFault { addr })?;
                Ok(start..start.saturating_add(len))
            }
            _ => Err(BusFault { addr: high }),
        }
    }
}

impl Bus for FuzzBus {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let span = self.span(&self.exec, addr, buf.len())?;
        let slice = self.bytes.get(span).ok_or(BusFault { addr })?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.record(1, addr, u64::try_from(buf.len()).unwrap_or(0));
        let span = self.span(&self.read, addr, buf.len())?;
        let slice = self.bytes.get(span).ok_or(BusFault { addr })?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.record(2, addr, u64::try_from(bytes.len()).unwrap_or(0));
        let span = self.span(&self.write, addr, bytes.len())?;
        let dst = self.bytes.get_mut(span).ok_or(BusFault { addr })?;
        dst.copy_from_slice(bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        let len = new.len();
        check(matches!(len, 4 | 8) && old.len() == len, "compare_exchange width must be 4 or 8");
        let align = u64::try_from(len).unwrap_or(8);
        check(addr.is_multiple_of(align), "compare_exchange address must be aligned");
        self.record(3, addr, align);

        self.span(&self.read, addr, len)?;
        let span = self.span(&self.write, addr, len)?;
        let held = self.bytes.get_mut(span).ok_or(BusFault { addr })?;

        // Bounded contention: flip one byte before comparison at most `contend_budget` times
        // so `amo*` retry loops (`Some(found) => old = found`) are exercised and still finish.
        if self.contend_budget > 0 {
            self.contend_budget = self.contend_budget.saturating_sub(1);
            if let Some(first) = held.first_mut() {
                *first ^= 1;
            }
        }

        if held == old {
            held.copy_from_slice(new);
            Ok(true)
        } else {
            old.copy_from_slice(held);
            Ok(false)
        }
    }

    fn time(&mut self) -> u64 {
        let cur = self.now;
        self.now = self.now.wrapping_add(self.tick);
        self.record(4, cur, self.tick);
        cur
    }
}

/// Seeds a [`Cpu`] with arbitrary scalar, FP, CSR, and vector state from `cur`.
pub(crate) fn arbitrary_cpu(cur: &mut Cursor<'_>, code_base: u64, start_pc: u64) -> Cpu {
    let mut cpu = Cpu::new(code_base);
    cpu.set_pc(start_pc);
    cpu.set_fcsr(cur.u32());

    // Populate a subset of integer and float registers from fuzzer bytes; leave others zero or
    // edge values so both zero-register and extreme arithmetic paths trigger frequently.
    let active_mask = cur.u32();
    for r in 1_u8..32 {
        if (active_mask >> u32::from(r)) & 1 != 0 {
            cpu.set_x(r, cur.u64());
        }
        if (active_mask.rotate_left(13) >> u32::from(r)) & 1 != 0 {
            cpu.set_f(r, cur.u64());
        }
    }

    let mut vbytes = [0_u8; Vregs::STATE_BYTES];
    if cur.u8() & 3 == 0 {
        cur.fill(&mut vbytes);
    } else {
        // Fill just v0..v3 + CSR tail so short fuzzer inputs aren't consumed entirely by Vregs.
        if let Some(prefix) = vbytes.get_mut(..64) {
            cur.fill(prefix);
        }
        if let Some(csrs) = vbytes.get_mut(Vregs::VTYPE_OFFSET..) {
            cur.fill(csrs);
        }
    }
    let vregs = Vregs::from_bytes(&vbytes);
    // `from_bytes` sanitizes arbitrary bytes into a valid architectural state; round-tripping
    // that sanitized state must be idempotent.
    let roundtrip = Vregs::from_bytes(&vregs.to_bytes());
    check(roundtrip == vregs, "Vregs::from_bytes(to_bytes) must be idempotent");
    *cpu.vregs_mut() = vregs;
    cpu
}
