//! Dispatch-table span planning and per-function local table planning.

use std::collections::BTreeSet;

use super::buffer::{Code, Label};
use super::checked::FuncChecks;
use super::NotBuilt;
use crate::decode::Reg;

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

/// One contiguous base-relative dispatch table span (`(target - table_start) | framed` per
/// 4-byte guest slot) and the labels of the blocks inside it.
pub(super) struct TableSpan {
    /// Guest address of entry 0 (4-byte aligned).
    pub base: u64,
    /// Number of real instruction slots covered (`1..=(1 << bits)`).
    pub words: u64,
    /// `log2` of the table's entry count (`bits >= 1`).
    pub bits: u32,
    /// Label of this span's table in `words[code..]`.
    pub label: Label,
    /// The label of the block that starts at each instruction from `base`.
    pub blocks: Vec<Option<Label>>,
    /// The same for whoever comes from outside the block's function: another label where
    /// the function borrows registers.
    pub outer: Vec<Option<Label>>,
}

/// Per-function local dispatch table for a `checked_dispatch` threaded-dispatch function.
#[derive(Clone, Debug)]
pub(super) struct LocalTable {
    /// Guest address of entry 0 (4-byte aligned).
    pub base: u64,
    /// `log2` of entry count (`bits >= 1`).
    pub bits: u32,
    /// Label of the table in `words[code..]`.
    pub label: Label,
    /// Per-table miss stub with the same record state as its function.
    pub miss: Label,
    /// Member block PCs populated in this local table.
    pub members: BTreeSet<u64>,
    /// Guest register shared by every `br` in this function, if uniform (so `miss` can read
    /// it directly without needing a hot-path store to `slot::ARG`).
    pub br_reg: Option<Reg>,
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
        let size = end.saturating_sub(start);
        // Align base down to cut `sub_const` cost without inflating the table past `size`:
        // - `0` when the first span starts within 64 KiB (e.g. Go `.text` at `0x10000`) -> 0 insts;
        // - 4 KiB-aligned below 16 MiB -> 1-instruction shifted `sub_imm`;
        // - 64 KiB-aligned below 4 GiB -> 2-instruction `movz + sub` instead of `movz + movk + sub`.
        let aligned_4k = start & !0xfff;
        let aligned_64k = start & !0xffff;
        let mut cur_base = if prev_window_end == 0 && start <= (1 << 16) && start <= size {
            0
        } else if aligned_4k >= prev_window_end && aligned_4k < (1 << 24) && start.saturating_sub(aligned_4k) <= size {
            aligned_4k
        } else if aligned_64k >= prev_window_end
            && (aligned_64k >> 32) == 0
            && start.saturating_sub(aligned_64k) <= size
        {
            aligned_64k
        } else {
            start
        };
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

/// Plans per-function local dispatch tables for `checked_dispatch` functions.
pub(super) fn plan_local_tables(checks: &[FuncChecks], code: &mut Code) -> Vec<Option<LocalTable>> {
    checks
        .iter()
        .map(|fc| {
            let spec = fc.dispatch.as_ref()?;
            Some(LocalTable {
                base: spec.base,
                bits: spec.bits,
                label: code.label(),
                miss: code.label(),
                members: spec.members.clone(),
                br_reg: spec.br_reg,
            })
        })
        .collect()
}

/// Conservative check for whether the finished blob fits comfortably inside `adr`'s ±1 MiB range.
pub(super) fn is_small_blob(sizes: &[u32], spans: &[TableSpan], local_tables: &[Option<LocalTable>]) -> bool {
    let func_words: u64 = sizes.iter().map(|&s| u64::from(s)).sum();
    let span_words: u64 = spans.iter().map(|s| 1_u64 << s.bits).sum();
    let local_words: u64 = local_tables.iter().flatten().map(|lt| 1_u64 << lt.bits).sum();
    func_words
        .saturating_mul(2)
        .saturating_add(span_words)
        .saturating_add(local_words)
        .saturating_add(8192)
        < 200_000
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

        let merged = plan_spans(&[(0x5c10, 0x73f0), (0x7400, 0xb1ad4)]).unwrap_or_default();
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].base, 0);

        let go = plan_spans(&[(0x1_0000, 0x22_0000)]).unwrap_or_default();
        assert_eq!(go.len(), 1);
        assert_eq!(go[0].base, 0);
    }

    #[test]
    fn large_hole_produces_disjoint_spans_with_no_hole_cost() {
        let spans = plan_spans(&[(0x101_1620, 0x101_6cd4), (0x500_0000, 0x500_003c)]).unwrap_or_default();
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].base, 0x101_0000);
        let total_words: u64 = spans.iter().map(|s| s.table_words()).sum();
        assert!(total_words <= 16_384, "total table words should be tiny, got {total_words}");
        assert!(spans[0].window_end() <= spans[1].base);

        let huge_hole = plan_spans(&[(0x40_0000, 0x40_0004), (0x4040_0000, 0x4040_0004)]).unwrap_or_default();
        assert_eq!(huge_hole.len(), 2);
        assert_eq!(huge_hole.iter().map(|s| s.table_words()).sum::<u64>(), 4);
    }

    #[test]
    fn overlapping_power_of_two_window_splits_cleanly_without_overlap() {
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
