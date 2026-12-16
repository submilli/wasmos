//! The module's function tables: which addresses they cover and what each slot holds.
//!
//! An indirect call or jump knows only a guest address, and has to reach the function that
//! contains it. A table gives that in one step: slot `(pc - base) / SLOT_BYTES` holds a
//! function. The function it holds is not always the one that contains `pc`, because a slot
//! stands for [`SLOT_BYTES`] bytes of code and two functions can meet inside them:
//!
//! - a slot holds **the first function that starts in its bytes**, so a call of a function's
//!   first instruction, which is what nearly every indirect call is, arrives in one step;
//! - a slot in which no function starts holds the function that contains its bytes;
//! - the function a slot holds, entered with an address of the slot that is not its own,
//!   passes it to the function that contains it ([`handoffs`]): one that starts later in the
//!   slot, or the one before it, when the address is in the slot's bytes before its start.
//!
//! So an address reaches its function in one step, or in two when a function starts earlier
//! in the same slot or (for an address inside a function) later in it. With sixteen bytes a
//! slot the second step is taken for no function of a Go executable, whose functions are
//! aligned to sixteen bytes, and for a few in a hundred of a C one.
//!
//! One table covers code that lies together: the empty slots between its pieces come out of
//! an allowance of [`GAP_SLOTS`] for the whole module. Code across a wider gap, or more than
//! a table may hold, gets a table of its own, and the module then finds the table for an
//! address in `__rv64_route` (`lower::indirect`).

use crate::program::Function;
use crate::Error;

/// A slot stands for `1 << SLOT_SHIFT` bytes of code.
pub const SLOT_SHIFT: u32 = 4;
pub const SLOT_BYTES: u64 = 1 << SLOT_SHIFT;
/// The slots after the last code that stand for none: [`Tables::return_addr`] and
/// [`Tables::svc_addr`].
pub const EXTRA_SLOTS: u64 = 2;
/// The kernel allows a table fewer than `DYN_BASE` slots (`docs/abi.md` §12).
pub const MAX_TABLE_SLOTS: u64 = wasmos_abi::DYN_BASE.saturating_sub(1);
/// Empty slots a module's tables may have between pieces of code, all together: 1 MiB of
/// addresses. A piece of code shares the table of the code before it when the gap between
/// them fits in what is left of this. An empty slot costs the process eight bytes, where a
/// second table costs every indirect call a step; and without a limit on them a file of a few
/// bytes of code, spread out, could ask for tables of any size.
pub const GAP_SLOTS: u64 = (1 << 20) >> SLOT_SHIFT;
/// A module has at most this many tables. With [`GAP_SLOTS`] they bound the slots a file can
/// ask for by its size: one per sixteen bytes of its code, and a fixed number more.
pub const MAX_TABLES: usize = 16;
/// A slot of the directory stands for `1 << DIRECTORY_SHIFT` bytes of the address space: the
/// kernel's page, so that what a dynamic linker maps for one object and for the next never
/// share a slot (`lower::indirect`, `docs/abi.md` §16.10).
pub const DIRECTORY_SHIFT: u32 = 16;
pub const DIRECTORY_BYTES: u64 = 1 << DIRECTORY_SHIFT;
/// Most slots written by one element segment; the engine's parser allows ten million.
const MAX_SEGMENT_SLOTS: usize = 1 << 22;

/// One table: slot `i` stands for the addresses `base + i * SLOT_BYTES` up to the next slot's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableSpan {
    /// A multiple of [`SLOT_BYTES`].
    pub base: u64,
    pub slots: u64,
}

impl TableSpan {
    /// The first address after the table's.
    pub const fn end(&self) -> u64 {
        self.base.saturating_add(self.slots.saturating_mul(SLOT_BYTES))
    }
}

/// The tables of a module, in address order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tables {
    pub spans: Vec<TableSpan>,
    /// The return address a signal handler is given: the slot after the last code, which
    /// stands for no code and holds the function that leaves a handler.
    pub return_addr: u64,
    /// The slot after it, the last of the last table: it holds the function that makes the
    /// `svc` of code the process generated (`lower::svc_function`).
    pub svc_addr: u64,
}

impl Tables {
    /// Lays out tables over `exec_ranges`, which are sorted and disjoint.
    pub fn plan(exec_ranges: &[(u64, u64)]) -> Result<Self, Error> {
        Self::plan_with(exec_ranges, MAX_TABLE_SLOTS)
    }

    fn plan_with(exec_ranges: &[(u64, u64)], max_slots: u64) -> Result<Self, Error> {
        // Runs of slots, as `(first, end)` slot numbers counted from address 0.
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut gap_slots = GAP_SLOTS;
        for &(start, end) in exec_ranges {
            if end <= start {
                continue;
            }
            let first = start >> SLOT_SHIFT;
            let after = (end.saturating_sub(1) >> SLOT_SHIFT).saturating_add(1);
            match runs.last_mut() {
                Some(last) if first.saturating_sub(last.1) <= gap_slots => {
                    gap_slots = gap_slots.saturating_sub(first.saturating_sub(last.1));
                    last.1 = last.1.max(after);
                }
                _ => runs.push((first, after)),
            }
        }
        // Two more slots after the last code: the address a signal handler returns to, and the
        // one generated code makes its `svc` at.
        let Some(last) = runs.last_mut() else {
            return Err(Error::Malformed("no executable code".into()));
        };
        let return_slot = last.1;
        last.1 = last.1.saturating_add(EXTRA_SLOTS);

        let mut spans = Vec::new();
        for (mut first, end) in runs {
            while first < end {
                let slots = end.saturating_sub(first).min(max_slots.max(1));
                if spans.len() == MAX_TABLES {
                    return Err(Error::Unsupported("code in more separate places than a module has tables for"));
                }
                spans.push(TableSpan { base: first << SLOT_SHIFT, slots });
                first = first.saturating_add(slots);
            }
        }
        let return_addr = return_slot << SLOT_SHIFT;
        Ok(Self { spans, return_addr, svc_addr: return_addr.saturating_add(SLOT_BYTES) })
    }

    /// The table and slot that stand for `addr`.
    pub fn slot_of(&self, addr: u64) -> Option<(usize, u64)> {
        let table = self.spans.partition_point(|span| span.base <= addr).checked_sub(1)?;
        let span = self.spans.get(table)?;
        let slot = addr.checked_sub(span.base)? >> SLOT_SHIFT;
        (slot < span.slots).then_some((table, slot))
    }
}

/// What the slots of `span` hold, as runs of consecutive slots: the first slot of the run and,
/// for each slot, an index into `functions` (sorted by address and disjoint). A slot in no
/// run stands for no code and stays empty, so a jump there faults.
pub fn contents(span: TableSpan, functions: &[Function]) -> Vec<(u64, Vec<u32>)> {
    contents_with(span, functions, MAX_SEGMENT_SLOTS)
}

fn contents_with(span: TableSpan, functions: &[Function], max_run: usize) -> Vec<(u64, Vec<u32>)> {
    let first_slot = span.base >> SLOT_SHIFT;
    let end_slot = first_slot.saturating_add(span.slots);
    let mut runs: Vec<(u64, Vec<u32>)> = Vec::new();
    // The first slot (counted from address 0) that has not been given a function, and
    // whether the function in the slot before it starts there.
    let mut next = first_slot;
    let mut starts_there = false;
    let from = functions.partition_point(|func| func.end <= span.base);
    for (index, func) in functions.iter().enumerate().skip(from) {
        if func.start >= span.end() || func.end <= func.start {
            break;
        }
        let Ok(index) = u32::try_from(index) else { break };
        let start_slot = func.start >> SLOT_SHIFT;
        let last_slot = func.end.saturating_sub(1) >> SLOT_SHIFT;
        let mut slot = start_slot.max(first_slot);
        if slot < next {
            // The slot the function before this one ended in. The first function to start
            // in a slot has it.
            if slot == start_slot && !starts_there {
                if let Some(held) = runs.last_mut().and_then(|(_, run)| run.last_mut()) {
                    *held = index;
                }
                starts_there = true;
            }
            slot = next;
        }
        while slot <= last_slot && slot < end_slot {
            match runs.last_mut() {
                Some((_, run)) if slot == next && run.len() < max_run => run.push(index),
                _ => runs.push((slot.saturating_sub(first_slot), vec![index])),
            }
            starts_there = slot == start_slot;
            slot = slot.saturating_add(1);
            next = slot;
        }
    }
    runs
}

/// Addresses a function passes on when it is entered with one: `from` up to `until` belong
/// to `functions[to]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handoff {
    pub from: u64,
    pub until: u64,
    pub to: usize,
}

/// What `functions[index]` passes on. Only the function a slot holds has anything to pass on:
/// the slot's bytes that belong to the functions starting after it there, then the bytes
/// before its own start, which belong to the function before it. Each is passed to the
/// function that contains it, so no address takes more than one step after its slot.
pub fn handoffs(functions: &[Function], index: usize) -> Vec<Handoff> {
    let Some(func) = functions.get(index) else { return Vec::new() };
    let slot_start = func.start >> SLOT_SHIFT << SLOT_SHIFT;
    let slot_end = slot_start.saturating_add(SLOT_BYTES);
    let prev = index.checked_sub(1).and_then(|prev| Some((prev, functions.get(prev)?)));
    if prev.is_some_and(|(_, prev)| prev.start >= slot_start) {
        // An earlier function starts in the slot and holds it.
        return Vec::new();
    }
    let mut out: Vec<Handoff> = functions
        .iter()
        .enumerate()
        .skip(index.saturating_add(1))
        .take_while(|(_, mate)| mate.start < slot_end)
        .map(|(to, mate)| Handoff { from: mate.start, until: mate.end.min(slot_end), to })
        .collect();
    if let Some((to, prev)) = prev {
        let until = prev.end.min(func.start);
        if until > slot_start {
            out.push(Handoff { from: slot_start, until, to });
        }
    }
    out
}

#[cfg(test)]
mod tests;
