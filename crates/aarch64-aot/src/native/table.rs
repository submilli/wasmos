//! From a guest address to its code: the table, and what is shared by every function.

use wasmos_aarch64::encode::{self, asm};

use super::buffer::{Callee, Code, Helper, Label};
use super::emit::Emit;
use super::far::{From, Via};
use super::{slot, NotBuilt};
use crate::decode::Op;
use crate::program::Block;

/// Most gap bytes absorbed into one table span across the whole module: 64 KiB.
/// Keeps ordinary multi-section binaries (`.init`/`.plt`/`.text`/`.fini`) in one span
/// without letting holes between far-apart segments inflate the table.
pub(super) const MAX_GAP_BYTES: u64 = 1 << 16;
/// Most disjoint table spans a module's own code may have (`tables::MAX_TABLES` is 16;
/// headroom allows splitting a span whose power-of-two window would otherwise reach the next).
pub(super) const MAX_SPANS: usize = 32;
/// Most table entries across all spans of a module: 64M entries (256 MiB). Holes between
/// spans do not count; emitted code is already bounded to ±128 MiB by AArch64 `b`/`bl`.
pub(super) const MAX_TABLE_WORDS: u64 = 1 << 26;

/// One contiguous dispatch table span and the labels of the blocks inside it.
pub(super) struct TableSpan {
    /// Guest address of entry 0 (4-byte aligned).
    pub base: u64,
    /// Number of real instruction slots covered (`1..=(1 << bits)`).
    pub words: u64,
    /// `log2` of the table's entry count (`bits >= 1`).
    pub bits: u32,
    /// Label of this span's table in the data section.
    pub label: Label,
    /// The label of the block that starts at each instruction from `base`.
    pub blocks: Vec<Option<Label>>,
    /// The same for whoever comes from outside the block's function: another label where
    /// the function borrows registers.
    pub outer: Vec<Option<Label>>,
}

/// Planned layout of one dispatch table span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SpanSpec {
    /// Guest address of entry 0 (4-byte aligned).
    pub base: u64,
    /// Number of real instruction slots covered (`1..=(1 << bits)`).
    pub words: u64,
    /// `log2` of the table's entry count (`bits >= 1`, so `mask = ((1 << bits) - 1) << 2`
    /// is always a valid AArch64 logical immediate).
    pub bits: u32,
}

impl SpanSpec {
    pub(super) const fn table_words(self) -> u64 {
        1_u64 << self.bits
    }

    pub(super) const fn window_end(self) -> u64 {
        self.base.saturating_add(self.table_words().saturating_mul(4))
    }
}

/// Plans disjoint power-of-two table spans covering `exec_ranges` without paying for holes.
///
/// Adjacent ranges whose gap fits in [`MAX_GAP_BYTES`] (and does not exceed the module's
/// code size when larger than one 4 KiB page) are merged so ordinary executables stay in a
/// single span. Every resulting span has `bits >= 1` and a power-of-two window
/// `[base, base + (1 << bits) * 4)` strictly disjoint from all other spans.
pub(super) fn plan_spans(exec_ranges: &[(u64, u64)]) -> Result<Vec<SpanSpec>, NotBuilt> {
    let total_code = exec_ranges
        .iter()
        .map(|&(start, end)| end.saturating_sub(start))
        .fold(0_u64, u64::saturating_add);
    if total_code == 0 {
        return Err(NotBuilt::NoCode);
    }

    let mut merged: Vec<(u64, u64)> = Vec::new();
    let mut gap_budget = MAX_GAP_BYTES;
    for &(start, end) in exec_ranges {
        if end <= start {
            continue;
        }
        match merged.last_mut() {
            Some(last) => {
                let gap = start.saturating_sub(last.1);
                if gap <= gap_budget && (gap <= 4096 || gap <= total_code) {
                    gap_budget = gap_budget.saturating_sub(gap);
                    last.1 = last.1.max(end);
                } else {
                    merged.push((start, end));
                }
            }
            None => merged.push((start, end)),
        }
    }

    let mut spans: Vec<SpanSpec> = Vec::new();
    let mut total_table_words = 0_u64;
    let mut prev_window_end = 0_u64;
    for (idx, &(start, end)) in merged.iter().enumerate() {
        let next_start = merged.get(idx.saturating_add(1)).map_or(u64::MAX, |&(s, _)| s);
        // Page-align down when it fits in a 1-instruction shifted `sub_imm` (< 16 MiB),
        // stays clear of the previous span's window, and adds no more padding than code.
        let aligned = start & !0xfff;
        let can_align = aligned >= prev_window_end
            && aligned < (1 << 24)
            && start.saturating_sub(aligned) <= end.saturating_sub(start);
        let mut cur_base = if can_align { aligned } else { start };
        while cur_base < end {
            let rem_words = end.saturating_sub(cur_base) / 4;
            if rem_words == 0 {
                break;
            }
            let pow2_words = rem_words.next_power_of_two().max(2);
            let pow2_bytes = pow2_words.saturating_mul(4);
            let (words, bits) = if cur_base.saturating_add(pow2_bytes) <= next_start {
                (rem_words, pow2_words.trailing_zeros())
            } else {
                // `next_start > end` implies at least 1 word of gap, so `pow2_words >= 4`
                // and `chunk = pow2_words / 2` satisfies `2 <= chunk < rem_words`.
                let chunk = pow2_words / 2;
                (chunk, chunk.trailing_zeros())
            };
            let spec = SpanSpec { base: cur_base, words, bits };
            if spans.len() >= MAX_SPANS {
                return Err(NotBuilt::TooManySpans { count: spans.len().saturating_add(1) });
            }
            total_table_words = total_table_words.saturating_add(spec.table_words());
            if total_table_words > MAX_TABLE_WORDS {
                return Err(NotBuilt::TableTooLarge { bytes: total_table_words.saturating_mul(4) });
            }
            prev_window_end = spec.window_end();
            cur_base = cur_base.saturating_add(words.saturating_mul(4));
            spans.push(spec);
        }
    }
    if spans.is_empty() {
        return Err(NotBuilt::NoCode);
    }
    Ok(spans)
}

impl Emit<'_> {
    /// The start of the code: where it is entered with an address in `t0`.
    /// The frame is the entry thunk's, whose module's helpers it is to call.
    pub(super) fn preamble(&mut self) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let (range, entry, framed, nofar) = (self.code.label(), self.code.label(), self.code.label(), self.code.label());
        self.code.near(t1, self.shared.helpers);
        self.code.emit(asm::stur(t1, 29, slot::offset(slot::HELPERS)));
        self.code.emit(asm::stur(t0, 29, slot::offset(slot::ARG)));
        self.lookup_all(range, entry, true)?;
        self.code.tbz(true, t0, 0, framed);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::br(t0));
        if self.linked {
            self.code.bind(entry);
            self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
            self.code.b(nofar);
            self.code.bind(range);
            self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
            self.far(From::Jump, nofar);
        } else {
            self.code.bind(range);
            self.code.bind(entry);
            self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        }
        self.code.bind(nofar);
        self.call_helper(Helper::Fallback, Via::Tail);
        self.code.bind(framed);
        self.under_frame();
        Some(())
    }

    /// With an entry of the table in `t0` and its address in `t1`, for code that needs a
    /// frame: puts one under it and jumps to it.
    fn under_frame(&mut self) {
        let (t0, t1, full) = (self.regs.t0, self.regs.t1, self.code.label());
        // Which address it is, for when the record finds the stack used up.
        self.code.emit(asm::stur(t1, 29, slot::offset(slot::ARG)));
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::sub_imm(t0, t0, 1, false));
        self.push_record(full);
        self.code.emit(asm::br(t0));
        self.code.bind(full);
        let spans: Vec<(Label, u64, u32)> = self.spans.iter().map(|s| (s.label, s.base, s.bits)).collect();
        for (idx, (label, base, bits)) in spans.iter().copied().enumerate() {
            self.code.emit(asm::ldur(t1, 29, slot::offset(slot::ARG)));
            self.code.address(t0, label);
            self.code.emit(asm::sub_reg(t0, t1, t0));
            if idx.saturating_add(1) < spans.len() {
                let next = self.code.label();
                self.code.emit(asm::lsr(t1, t0, bits.saturating_add(2) as u8));
                self.code.cbz(true, true, t1, next);
                self.add_const(t0, t0, base, t1);
                self.code.b(self.shared.reset);
                self.code.bind(next);
            } else {
                self.add_const(t0, t0, base, t1);
                self.code.b(self.shared.reset);
            }
        }
    }

    /// What every function uses, after the last of them: everything that branches here
    /// branches forward, which is what lets a reader of the code know what the registers
    /// hold on arrival (`verify`).
    pub(super) fn shared(&mut self) {
        let t1 = self.regs.t1;
        self.code.bind(self.shared.mid);
        self.under_frame();

        self.code.bind(self.shared.call_out);
        self.code.emit(asm::stp(asm::Index::Pre, 30, self.regs.link(), asm::SP, -16));
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::eor_reg(t1, t1, self.regs.t0));
        self.code.emit(asm::RET);

        // Back in the function that entered the code, with the host stack as that left it.
        self.code.bind(self.shared.reset);
        self.code.emit(asm::sub_imm(asm::SP, 29, slot::FRAME, false));
        self.code.emit(asm::ldur(30, 29, slot::offset(slot::RETURN)));
        self.code.emit(asm::RET);

        // Same, for leaving own code with an out-of-range guest stack pointer in `slot::ADDR`.
        for bail in [self.shared.bail_framed, self.shared.bail_unframed] {
            self.code.bind(bail);
            self.code.emit(asm::sub_imm(asm::SP, 29, slot::FRAME, false));
            self.code.emit(asm::ldur(30, 29, slot::offset(slot::BAIL)));
            self.code.emit(asm::RET);
        }
    }

    /// From an address less `spans[span_idx].base`, in `t0`, to its entry: leaves the
    /// entry in `t0` and the entry's own address, which it counts from, in `t1`. Goes to
    /// `range` for an address this span's table has no entry for, with `t0` unchanged, and
    /// to `entry` for one whose entry says no block starts there.
    pub(super) fn lookup_span(&mut self, span_idx: usize, range: Label, entry: Label) -> Option<()> {
        let span = self.spans.get(span_idx)?;
        self.lookup_table(span.label, span.bits, range, entry)
    }

    /// Looks up an offset in `t0` in the power-of-two table at `table` (`1 << bits` entries).
    pub(super) fn lookup_table(&mut self, table: Label, bits: u32, range: Label, entry: Label) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        // An address that is not a multiple of four has its low bits on top after this.
        self.code.emit(asm::ror(t1, t0, 2));
        self.code.emit(asm::lsr(t1, t1, bits as u8));
        self.jump_if_not_zero(t1, range);
        // Nothing past the table is read while the test is still being guessed.
        let mask = 1_u64.checked_shl(bits)?.wrapping_sub(1) << 2;
        self.code.emit(asm::and_imm(t0, t0, mask)?);
        self.code.address(t1, table);
        self.code.emit(asm::add_reg(t1, t1, t0));
        self.code.emit(encode::single(Op::Ldrs, 2, true, t0, t1, 0)?);
        self.jump_if_zero(t0, entry);
        Some(())
    }

    /// Looks up a raw guest address in `t0` across every span of this module.
    ///
    /// When `spans.len() > 1`, saves the raw guest address in `slot::ARG` unless `saved_arg`
    /// is already true, so `range` and `entry` can reload it from `slot::ARG`. When
    /// `spans.len() == 1`, matches [`Self::lookup_span`] directly without touching `slot::ARG`.
    pub(super) fn lookup_all(&mut self, range: Label, entry: Label, saved_arg: bool) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        if self.spans.len() == 1 {
            let base = self.spans.first()?.base;
            self.sub_const(t0, t0, base, t1);
            return self.lookup_span(0, range, entry);
        }
        if !saved_arg {
            self.code.emit(asm::stur(t0, 29, slot::offset(slot::ARG)));
        }
        let hit = self.code.label();
        let count = self.spans.len();
        for idx in 0..count {
            if idx > 0 {
                self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
            }
            let base = self.spans.get(idx)?.base;
            self.sub_const(t0, t0, base, t1);
            if idx.saturating_add(1) < count {
                let next = self.code.label();
                self.lookup_span(idx, next, entry)?;
                self.code.b(hit);
                self.code.bind(next);
            } else {
                self.lookup_span(idx, range, entry)?;
            }
        }
        self.code.bind(hit);
        Some(())
    }

    /// The two places a single-span look-up goes to when it finds nothing, leaving the
    /// guest address that was looked up in `t0`.
    pub(super) fn missed(&mut self, span_idx: usize, range: Label, entry: Label) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let (label, base) = self.spans.get(span_idx).map_or((range, 0), |s| (s.label, s.base));
        self.code.bind(entry);
        self.code.address(t0, label);
        self.code.emit(asm::sub_reg(t0, t1, t0));
        self.code.bind(range);
        self.add_const(t0, t0, base, t1);
    }

    /// The two places [`Self::lookup_all`] goes to when it finds nothing, leaving the
    /// guest address in `t0`.
    pub(super) fn missed_all(&mut self, range: Label, entry: Label) {
        if self.spans.len() == 1 {
            self.missed(0, range, entry);
            return;
        }
        self.code.bind(entry);
        self.code.bind(range);
        self.code.emit(asm::ldur(self.regs.t0, 29, slot::offset(slot::ARG)));
    }

    /// [`Self::missed`], for single-span code that goes on in another module's code at an
    /// address the table does not reach (`far`), entering it as `from`: an address the table
    /// reaches is this module's, and goes to `nofar` as one no module has. The registers are
    /// given back on the way to either.
    pub(super) fn missed_far(&mut self, span_idx: usize, range: Label, entry: Label, from: From, nofar: Label) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let (label, base) = self.spans.get(span_idx).map_or((range, 0), |s| (s.label, s.base));
        self.code.bind(entry);
        self.code.address(t0, label);
        self.code.emit(asm::sub_reg(t0, t1, t0));
        self.add_const(t0, t0, base, t1);
        self.give_back();
        self.code.b(nofar);
        self.code.bind(range);
        self.add_const(t0, t0, base, t1);
        self.give_back();
        self.far(from, nofar);
    }

    /// The tables: one contiguous power-of-two table per span, in order. For every
    /// instruction in a span, how far the code of the block that starts there is from the
    /// entry, or zero. Bit 0 says the code needs a frame.
    pub(super) fn table(&mut self, all: &[Vec<Block>]) {
        self.code.data();
        let mut flags: Vec<Vec<u32>> = self.spans.iter().map(|s| vec![0_u32; s.blocks.len()]).collect();
        for (index, function) in all.iter().enumerate() {
            let framed = self.framed.get(index).copied().unwrap_or(true);
            for block in function.iter().skip(1) {
                if let Some((si, at)) = self.locate(block.start) {
                    if let Some(flag) = flags.get_mut(si).and_then(|f| f.get_mut(at)) {
                        *flag = u32::from(framed);
                    }
                }
            }
        }
        let mut starts: Vec<Vec<Option<Label>>> = self.spans.iter().map(|s| vec![None; s.blocks.len()]).collect();
        for (func, &entry) in self.program.functions.iter().zip(&self.entries) {
            if let Some((si, at)) = self.locate(func.start) {
                if let Some(start) = starts.get_mut(si).and_then(|s| s.get_mut(at)) {
                    *start = Some(entry);
                }
            }
        }
        for (si, span) in self.spans.iter().enumerate() {
            self.code.bind(span.label);
            for at in 0..(1_usize << span.bits) {
                let pc = span.base.saturating_add((at as u64).saturating_mul(4));
                if self.table_excluded.contains(&pc) {
                    self.code.emit(0);
                    continue;
                }
                let body = span.outer.get(at).copied().flatten();
                let start = starts.get(si).and_then(|s| s.get(at)).copied().flatten();
                let flag = flags.get(si).and_then(|f| f.get(at)).copied().unwrap_or(0);
                match (start, body) {
                    (Some(entry), Some(_)) => self.code.distance(entry, 0),
                    (None, Some(body)) => self.code.distance(body, flag),
                    _ => self.code.emit(0),
                }
            }
        }
        // Emit function-local dispatch tables for threaded-dispatch functions (`checked_dispatch`).
        for (index, checks) in self.checked_loops.iter().enumerate() {
            let Some(spec) = &checks.dispatch else { continue };
            let Some(label) = self.local_tables.get(index).copied().flatten() else { continue };
            let framed = u32::from(self.framed.get(index).copied().unwrap_or(true));
            self.code.bind(label);
            for at in 0..(1_usize << spec.bits) {
                let pc = spec.base.saturating_add((at as u64).saturating_mul(4));
                if spec.members.contains(&pc) {
                    if let Some(body) = self.block_label(pc) {
                        self.code.distance(body, framed);
                        continue;
                    }
                }
                self.code.emit(0);
            }
        }
    }
}

/// Code that has nothing of the program: whatever address it is entered with, compiled
/// code runs.
pub(super) fn nothing() -> super::Blob {
    let mut code = Code::default();
    code.tail(Callee::Thunk(Helper::Fallback));
    code.finish().unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod span_tests {
    use super::*;

    #[test]
    fn single_range_and_small_gaps_collapse_to_one_span() {
        let spans = plan_spans(&[(0x40_0200, 0x40_5000)]).unwrap_or_default();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].base, 0x40_0000);
        assert!(spans[0].bits >= 1);

        // Two sections separated by 16 bytes merge into one span.
        let merged = plan_spans(&[(0x5c10, 0x73f0), (0x7400, 0xb1ad4)]).unwrap_or_default();
        assert_eq!(merged.len(), 1);
    }

    #[test]
    fn large_hole_produces_disjoint_spans_with_no_hole_cost() {
        let spans = plan_spans(&[(0x101_1620, 0x101_6cd4), (0x500_0000, 0x500_003c)]).unwrap_or_default();
        assert_eq!(spans.len(), 2);
        let total_words: u64 = spans.iter().map(|s| s.table_words()).sum();
        assert!(total_words <= 16_384, "total table words should be tiny, got {total_words}");
        assert!(spans[0].window_end() <= spans[1].base);

        // 1 GiB hole between two 4-byte segments: tiny 16-byte total table.
        let huge_hole = plan_spans(&[(0x40_0000, 0x40_0004), (0x4040_0000, 0x4040_0004)]).unwrap_or_default();
        assert_eq!(huge_hole.len(), 2);
        assert_eq!(huge_hole.iter().map(|s| s.table_words()).sum::<u64>(), 4);
    }

    #[test]
    fn overlapping_power_of_two_window_splits_cleanly_without_overlap() {
        // Range 0 is 1 MiB + 4 bytes (next pow2 = 2 MiB -> would reach 0x60_0000),
        // Range 1 starts at 0x52_0000 (128 KiB gap > MAX_GAP_BYTES).
        let spans = plan_spans(&[(0x40_0000, 0x50_0004), (0x52_0000, 0x52_1000)]).unwrap_or_default();
        assert_eq!(spans.len(), 3, "{spans:?}");
        for pair in spans.windows(2) {
            assert!(pair[0].window_end() <= pair[1].base, "overlap: {pair:?}");
        }
    }

    #[test]
    fn bounds_too_many_spans_and_table_size() {
        let many: Vec<(u64, u64)> = (0..=MAX_SPANS as u64).map(|i| (0x40_0000 + i * 0x10_0000, 0x40_0004 + i * 0x10_0000)).collect();
        assert!(matches!(plan_spans(&many), Err(NotBuilt::TooManySpans { .. })));

        let huge = plan_spans(&[(0x40_0000, 0x40_0000 + (300 << 20))]);
        assert!(matches!(huge, Err(NotBuilt::TableTooLarge { .. })));
    }
}
