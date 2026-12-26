//! From a guest address to its code: base-relative dispatch tables, and what is shared by every function.

use wasmos_aarch64::encode::asm;

use super::buffer::{Callee, Code, Helper, Label};
use super::emit::Emit;
use super::far::{From, Via};
use super::slot;
use crate::program::Block;

pub(super) use super::table_plan::{
    is_small_blob, plan_local_tables, plan_spans, LocalTable, SpanSpec, TableSpan,
};

impl Emit<'_> {
    /// Emits a 1-instruction load of `table`'s address into `rd`: `adr` for small blobs
    /// (< 1 MiB, zero padding), or 4 KiB-aligned `adrp` for larger blobs.
    pub(super) fn table_addr(&mut self, rd: u8, table: Label) {
        if self.small_blob {
            self.code.near(rd, table);
        } else {
            self.code.page(rd, table);
        }
    }

    /// Looks up guest address `src` in base-relative table `table` covering
    /// `[base, base + (1 << bits) * 4)`, leaving the signed 32-bit offset in `t0` and
    /// `&table[0]` in `t1`, or branching to `range` on range/alignment miss.
    ///
    /// When `base` is aligned to the table window (`base & (mask | 3) == 0`), the range check
    /// runs exclusively in `t1` so `and t0, src, #mask` starts immediately from `src` in
    /// parallel with the base subtraction and leaves `src` untouched on miss.
    pub(super) fn lookup_data(
        &mut self,
        src: u8,
        base: u64,
        table: Label,
        bits: u32,
        range: Label,
    ) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let mask = 1_u64.checked_shl(bits)?.wrapping_sub(1) << 2;
        if base & (mask | 3) == 0 {
            if base == 0 {
                self.code.emit(asm::and_imm(t1, src, !mask)?);
            } else {
                self.sub_const(t1, src, base, t1);
                self.code.emit(asm::and_imm(t1, t1, !mask)?);
            }
            self.jump_if_not_zero(t1, range);
            self.code.emit(asm::and_imm(t0, src, mask)?);
        } else {
            self.sub_const(t0, src, base, t1);
            self.code.emit(asm::and_imm(t1, t0, !mask)?);
            self.jump_if_not_zero(t1, range);
            self.code.emit(asm::and_imm(t0, t0, mask)?);
        }
        self.table_addr(t1, table);
        self.code.emit(asm::ldrsw_index(t0, t1, t0));
        Some(())
    }

    /// Looks up raw guest address in `t0` across all spans (saving raw address in `slot::ARG`
    /// unless `saved_arg`), leaving `(entry, &table[0])` in `(t0, t1)` on hit or branching to
    /// `range` with raw guest address in `slot::ARG`.
    pub(super) fn lookup_all(&mut self, range: Label, saved_arg: bool) -> Option<()> {
        let t0 = self.regs.t0;
        if !saved_arg {
            self.code.emit(asm::stur(t0, 29, slot::offset(slot::ARG)));
        }
        let hit = self.code.label();
        let count = self.spans.len();
        for idx in 0..count {
            if idx > 0 {
                self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
            }
            let (base, label, bits) = self.spans.get(idx).map(|s| (s.base, s.label, s.bits))?;
            if idx.saturating_add(1) < count {
                let next = self.code.label();
                self.lookup_data(t0, base, label, bits, next)?;
                self.code.b(hit);
                self.code.bind(next);
            } else {
                self.lookup_data(t0, base, label, bits, range)?;
            }
        }
        self.code.bind(hit);
        Some(())
    }

    /// The start of the code: where it is entered with an address in `t0`.
    /// The frame is the entry thunk's, whose module's helpers it is to call.
    pub(super) fn preamble(&mut self) -> Option<()> {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        let (range, framed, nofar) = (self.code.label(), self.code.label(), self.code.label());
        self.code.near(t1, self.shared.helpers);
        self.code.emit(asm::stur(t1, 29, slot::offset(slot::HELPERS)));
        self.code.emit(asm::stur(t0, 29, slot::offset(slot::ARG)));
        self.lookup_all(range, true)?;
        self.code.tbz(true, t0, 0, framed);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::br(t0));
        self.code.bind(range);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        if self.linked {
            self.far(From::Jump, nofar);
        }
        self.code.bind(nofar);
        self.call_helper(Helper::Fallback, Via::Tail);
        self.code.bind(framed);
        self.code.emit(asm::add_reg(t0, t1, t0));
        self.code.emit(asm::sub_imm(t0, t0, 1, false));
        self.code.b(self.shared.mid);
        Some(())
    }

    /// What every function uses, after the last of them: everything that branches here
    /// branches forward, which is what lets a reader of the code know what the registers
    /// hold on arrival (`verify`).
    pub(super) fn shared(&mut self) {
        let (t0, t1) = (self.regs.t0, self.regs.t1);
        // Puts a frame under a framed target already in `t0` (`First::CodeFramed`), with
        // the exact guest PC in `slot::ARG` for overflow or `miss_framed`.
        let full = self.code.label();
        self.code.bind(self.shared.mid);
        self.push_record(full);
        self.code.emit(asm::br(t0));
        self.code.bind(full);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.code.b(self.shared.reset);

        // Framed miss target for every empty / excluded slot in all span tables: entered in
        // `Record::Framed` with exact guest PC in `slot::ARG`.
        self.code.bind(self.shared.miss_framed);
        self.code.emit(asm::ldur(t0, 29, slot::offset(slot::ARG)));
        self.call_helper(Helper::Fallback, Via::Call);
        self.code.emit(asm::ldp(asm::Index::Post, 30, t1, asm::SP, 16));
        self.code.emit(asm::eor_reg(t1, t1, t0));
        self.code.emit(asm::RET);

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
        // When a `Home::Base` register is active, its guest value is placed in `t1` for `bail`.
        for bail in [self.shared.bail_framed, self.shared.bail_unframed] {
            self.code.bind(bail);
            if let Some((_, base_host)) = self.canon.base() {
                self.code.emit(asm::sub_reg(t1, base_host, self.regs.mem));
            }
            self.code.emit(asm::sub_imm(asm::SP, 29, slot::FRAME, false));
            self.code.emit(asm::ldur(30, 29, slot::offset(slot::BAIL)));
            self.code.emit(asm::RET);
        }
        // Same, when `Home::Base` itself bailed out (its exact guest value is already in `t1`).
        for bail in [self.shared.bail_base_framed, self.shared.bail_base_unframed] {
            self.code.bind(bail);
            self.code.emit(asm::sub_imm(asm::SP, 29, slot::FRAME, false));
            self.code.emit(asm::ldur(30, 29, slot::offset(slot::BAIL)));
            self.code.emit(asm::RET);
        }
    }

    /// Emits all base-relative dispatch tables after `words[code..]`: one power-of-two table
    /// per span, followed by `checked_dispatch` local tables. Every slot holds a non-zero
    /// signed 32-bit byte offset from its table's start, with bit 0 = framed flag; empty and
    /// excluded span slots point to `shared.miss_framed` (bit 0 = 1) so no `cbz` is needed.
    pub(super) fn table(&mut self, all: &[Vec<Block>]) {
        if !self.small_blob {
            self.code.align_page(asm::UDF);
        }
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
            if si > 0 && !self.small_blob {
                self.code.align_page(0);
            }
            self.code.bind(span.label);
            for at in 0..(1_usize << span.bits) {
                let pc = span.base.saturating_add((at as u64).saturating_mul(4));
                if self.table_excluded.contains(&pc) {
                    self.code.offset_from(span.label, self.shared.miss_framed, 1);
                    continue;
                }
                let body = span.outer.get(at).copied().flatten();
                let start = starts.get(si).and_then(|s| s.get(at)).copied().flatten();
                let flag = flags.get(si).and_then(|f| f.get(at)).copied().unwrap_or(0);
                match (start, body) {
                    (Some(entry), Some(_)) => self.code.offset_from(span.label, entry, 0),
                    (None, Some(body)) => self.code.offset_from(span.label, body, flag),
                    _ => self.code.offset_from(span.label, self.shared.miss_framed, 1),
                }
            }
        }
        // Emit function-local dispatch tables for threaded-dispatch functions (`checked_dispatch`).
        for (index, lt_opt) in self.local_tables.clone().iter().enumerate() {
            let Some(lt) = lt_opt else { continue };
            if !self.small_blob {
                self.code.align_page(0);
            }
            let framed = u32::from(self.framed.get(index).copied().unwrap_or(true));
            self.code.bind(lt.label);
            for at in 0..(1_usize << lt.bits) {
                let pc = lt.base.saturating_add((at as u64).saturating_mul(4));
                let target = if lt.members.contains(&pc) { self.block_label(pc) } else { None };
                self.code.offset_from(lt.label, target.unwrap_or(lt.miss), framed);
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
