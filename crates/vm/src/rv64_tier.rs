//! What a process holds of the translating tier for generated code (`docs/arch.md` §8.13),
//! RV64 here and AArch64 with `crate::aarch64_tier` (§8.16): the regions that were translated, by the addresses they can be entered at, and the
//! counts of what the interpreter ran, which decide what is translated next.
//!
//! The loop that runs the regions is `dyncall::tier`. This file is the state, which the
//! memory layer also reaches: a range that is unmapped or changes its protection takes the
//! regions in it away (`ProcMem::protect_pages`, `discard_pages`).
//!
//! **Regions run one into the next.** The process has a table of functions, one slot for
//! each of [`TABLE_SLOTS`] hashes of an address, and a region that ends at an address goes on
//! in the function its slot holds. Every slot holds one: a region that can be entered there,
//! or the function that returns the address to `dyncall::tier`. A region checks the address
//! it is called with, so a slot may hold the region of another address with the same hash.
//! What a slot may not hold is a region whose code may have changed: such a region is taken
//! out of the table ([`Tier::flush`], [`Tier::invalidate`]) and is compared with memory
//! before it is put back. The table itself needs the Store, so the slots to give back are
//! kept here until `dyncall::tier` next runs a region.
//!
//! **A Store never gives a module back.** A region is a module instance in the process's
//! Store, and stays there until the process ends, also when its code is long gone. So the
//! number of regions a process may ever translate is a limit that is only spent
//! (`StoreResourceLimits::regions`); when it is used up, new code stays on the interpreter.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use wasmos_rv64_aot::region;
use wasmtime::{Engine, Func, Module, Table};

use crate::state::StoreResourceLimits;

/// Most instructions in one region. A region is compiled as one function, and the compiler's
/// time grows faster than the function does.
pub(crate) const REGION_INSTS: usize = 256;

/// Slots in a process's table of regions: a power of two. Two entries whose addresses share
/// a slot cannot both be reached from other regions at once; the active one claims the slot.
pub(crate) const TABLE_SLOTS: u32 = 1 << 16;

/// Most translated regions the host keeps for other processes to use.
const KEPT_MODULES: usize = 16_384;

/// What the tier's state needs of an instruction set: where its interpreter counts, and how
/// its regions are named in the table.
pub(crate) trait Isa {
    /// The interpreter's counts of what it ran.
    type Heat;
    /// One less than the source location of a region's first instruction.
    const SRCLOC_BASE: u32;

    fn heat(threshold: u32) -> Self::Heat;
    /// The slot of the table of regions that stands for `pc`.
    fn slot(pc: u64) -> u32;
    fn translated(heat: &mut Self::Heat, pc: u64);
    fn cool(heat: &mut Self::Heat, pc: u64);
    fn clear(heat: &mut Self::Heat);
    /// The code the program told the interpreter has changed since this was last asked, as
    /// `[start, end)`, or with `end <= start` any of it. `seen` is the tier's to keep between
    /// two calls.
    fn flushed(heat: &mut Self::Heat, seen: &mut u64) -> Option<(u64, u64)>;
}

/// RV64 code. Its interpreter counts each `fence.i`, which names no range.
pub(crate) struct Rv64;

impl Isa for Rv64 {
    type Heat = wasmos_rv64::Heat;
    const SRCLOC_BASE: u32 = region::SRCLOC_BASE;

    fn heat(threshold: u32) -> Self::Heat {
        wasmos_rv64::Heat::new(threshold)
    }
    fn slot(pc: u64) -> u32 {
        region::slot(pc, TABLE_SLOTS)
    }
    fn translated(heat: &mut Self::Heat, pc: u64) {
        heat.translated(pc);
    }
    fn cool(heat: &mut Self::Heat, pc: u64) {
        heat.cool(pc);
    }
    fn clear(heat: &mut Self::Heat) {
        heat.clear();
    }
    fn flushed(heat: &mut Self::Heat, seen: &mut u64) -> Option<(u64, u64)> {
        let now = heat.generation();
        (std::mem::replace(seen, now) != now).then_some((0, 0))
    }
}

/// Compiled regions, shared by every process of the host: one that runs the same code at the
/// same addresses (a `fork` child, another `node`) instantiates the module instead of
/// compiling it again. The key says everything the code was generated from.
#[derive(Default)]
pub(crate) struct RegionModules {
    modules: Mutex<HashMap<[u8; 32], Module>>,
    /// The module every process instantiates once for its table of regions.
    linkage: Mutex<Option<Module>>,
}

impl RegionModules {
    pub(crate) fn get(&self, key: &[u8; 32]) -> Option<Module> {
        self.modules.lock().unwrap_or_else(PoisonError::into_inner).get(key).cloned()
    }

    /// The module with the table of regions and the function for a slot without one.
    pub(crate) fn linkage(&self, engine: &Engine) -> Option<Module> {
        let mut linkage = self.linkage.lock().unwrap_or_else(PoisonError::into_inner);
        if linkage.is_none() {
            *linkage = Module::new(engine, region::linkage(TABLE_SLOTS)).ok();
        }
        linkage.clone()
    }

    /// Keeps `module`. When the table is full it is emptied first: a module that a Store
    /// uses stays alive through that Store.
    pub(crate) fn keep(&self, key: [u8; 32], module: &Module) {
        let mut modules = self.modules.lock().unwrap_or_else(PoisonError::into_inner);
        if modules.len() >= KEPT_MODULES {
            modules.clear();
        }
        modules.insert(key, module.clone());
    }
}

/// A translated region in this process.
pub(crate) struct Region {
    pub(crate) module: Module,
    pub(crate) func: Func,
    /// The bytes it was translated from: the address of each run of them.
    pub(crate) code: Vec<(u64, Box<[u8]>)>,
    pub(crate) entries: Vec<u64>,
    /// Instruction addresses in lowering order (`srcloc == 2 + i`).
    pub(crate) pcs: Box<[u64]>,
    /// Whether `code` is what memory held when the program last said its code changed. A
    /// region that is not fresh is in no slot of the table, and is compared with memory
    /// before it runs again.
    pub(crate) fresh: bool,
}

impl Region {
    fn overlaps(&self, addr: u64, end: u64) -> bool {
        self.code.iter().any(|(start, bytes)| {
            let stop = start.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            *start < end && addr < stop
        })
    }
}

/// What the regions of a process share: the table they continue through, and the function
/// for a slot none of them has.
#[derive(Clone, Copy)]
pub(crate) struct Links {
    pub(crate) table: Table,
    pub(crate) miss: Func,
}

/// What `dyncall::tier` has to write to the table before a region runs.
pub(crate) struct Unlink {
    /// Every slot goes back to the miss function.
    pub(crate) all: bool,
    /// Otherwise, these do.
    pub(crate) slots: Vec<u32>,
}

/// What the tier did in one process, apart from running code: that is counted with the call
/// into the code that ran it (`DyncallCounts::translated`, `region_calls`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TierCounts {
    /// Regions compiled for this process.
    pub(crate) compiled: u64,
    /// Regions taken from another process's compilation.
    pub(crate) shared: u64,
    /// Regions given up because their code changed or was unmapped.
    pub(crate) dropped: u64,
    /// Hot blocks left to the interpreter because the process had used up its regions.
    pub(crate) refused: u64,
    /// Microseconds spent translating and compiling.
    pub(crate) compile_micros: u64,
}

pub(crate) struct Tier<I: Isa = Rv64> {
    heat: I::Heat,
    /// What [`Isa::flushed`] keeps between two calls.
    seen: u64,
    /// Most regions this process may translate; never refunded.
    limit: usize,
    made: usize,
    regions: Vec<Option<Region>>,
    by_entry: HashMap<u64, usize>,
    /// Every region's code lies in `[low, high)`; `low >= high` when there is none.
    low: u64,
    high: u64,
    links: Option<Links>,
    /// For each slot of the table, one more than the region whose function it is to hold, or
    /// zero for the miss function. Empty until there is a table.
    owners: Vec<u32>,
    /// Slots that no longer have the owner the table has for them.
    unlink: Vec<u32>,
    unlink_all: bool,
    pub(crate) counts: TierCounts,
    /// `counts` when they were last taken for the process's totals.
    taken: TierCounts,
}

impl<I: Isa> Tier<I> {
    pub(crate) fn new(limits: &StoreResourceLimits) -> Self {
        Self {
            heat: I::heat(limits.region_heat),
            seen: 0,
            limit: limits.regions,
            made: 0,
            regions: Vec::new(),
            by_entry: HashMap::new(),
            low: u64::MAX,
            high: 0,
            links: None,
            owners: Vec::new(),
            unlink: Vec::new(),
            unlink_all: false,
            counts: TierCounts::default(),
            taken: TierCounts::default(),
        }
    }

    /// What the counts grew by since this was last called.
    pub(crate) fn take_counts(&mut self) -> TierCounts {
        let (now, before) = (self.counts, self.taken);
        self.taken = now;
        TierCounts {
            compiled: now.compiled.saturating_sub(before.compiled),
            shared: now.shared.saturating_sub(before.shared),
            dropped: now.dropped.saturating_sub(before.dropped),
            refused: now.refused.saturating_sub(before.refused),
            compile_micros: now.compile_micros.saturating_sub(before.compile_micros),
        }
    }

    pub(crate) const fn enabled(&self) -> bool {
        self.limit > 0
    }

    /// Whether the process may translate another region.
    pub(crate) const fn has_room(&self) -> bool {
        self.made < self.limit
    }

    /// Translates nothing more and runs nothing translated: the table could not be kept
    /// right.
    pub(crate) fn give_up(&mut self) {
        self.limit = 0;
        self.regions.clear();
        self.by_entry.clear();
        I::clear(&mut self.heat);
    }

    pub(crate) fn heat_mut(&mut self) -> &mut I::Heat {
        &mut self.heat
    }

    pub(crate) const fn links(&self) -> Option<Links> {
        self.links
    }

    /// Takes the process's table, every slot of which holds the miss function.
    pub(crate) fn set_links(&mut self, links: Links) {
        self.links = Some(links);
        self.owners = vec![0; usize::try_from(TABLE_SLOTS).unwrap_or(0)];
    }

    /// The region that can be entered at `pc`.
    pub(crate) fn find(&self, pc: u64) -> Option<(usize, &Region)> {
        let index = *self.by_entry.get(&pc)?;
        Some((index, self.regions.get(index)?.as_ref()?))
    }

    /// Region `index`, if it has not been given up.
    pub(crate) fn find_index(&self, index: usize) -> Option<&Region> {
        self.regions.get(index)?.as_ref()
    }

    /// Resolves a trapping `module` + `module_offset` (`srcloc`) back to its guest `pc`.
    pub(crate) fn fault_pc(&self, module: &Module, offset: usize) -> Option<u64> {
        let base = usize::try_from(I::SRCLOC_BASE).ok()?.saturating_add(1);
        let index = offset.checked_sub(base)?;
        self.regions
            .iter()
            .flatten()
            .find(|region| Module::same(&region.module, module))
            .and_then(|region| region.pcs.get(index).copied())
    }

    /// Region `index` was compared with memory and is what memory holds. Returns the slots
    /// of the table to set to its function: its primary `head` always, and any secondary
    /// entries whose slot is free.
    pub(crate) fn link(&mut self, index: usize) -> Vec<u32> {
        let Some(Some(region)) = self.regions.get_mut(index) else { return Vec::new() };
        region.fresh = true;
        let owner = u32::try_from(index).map_or(0, |index| index.saturating_add(1));
        if owner == 0 {
            return Vec::new();
        }
        let mut slots = Vec::new();
        for (ord, &entry) in region.entries.iter().enumerate() {
            let slot = I::slot(entry);
            if let Some(held) = self.owners.get_mut(usize::try_from(slot).unwrap_or(usize::MAX)) {
                if (*held == 0 || ord == 0) && *held != owner {
                    *held = owner;
                    slots.push(slot);
                }
            }
        }
        slots
    }

    /// Promotes `pc` (an entry of fresh region `index` that missed the table due to a slot
    /// collision) into `REGIONS_TABLE` so future transitions stay in compiled code.
    pub(crate) fn promote_entry(&mut self, index: usize, pc: u64) -> Option<u32> {
        let owner = u32::try_from(index).ok()?.checked_add(1)?;
        let slot = I::slot(pc);
        let held = self.owners.get_mut(usize::try_from(slot).ok()?)?;
        if *held == owner {
            return None;
        }
        *held = owner;
        Some(slot)
    }

    /// Takes region `index` out of the table.
    fn unlink(&mut self, index: usize) {
        let Some(Some(region)) = self.regions.get(index) else { return };
        let owner = u32::try_from(index).map_or(0, |index| index.saturating_add(1));
        for &entry in &region.entries {
            let slot = I::slot(entry);
            if let Some(held) = self.owners.get_mut(usize::try_from(slot).unwrap_or(usize::MAX)) {
                if *held == owner && owner != 0 {
                    *held = 0;
                    self.unlink.push(slot);
                }
            }
        }
    }

    /// The slots to give back to the miss function now, if any. What the interpreter was told
    /// about changed code (`fence.i`, `ic ivau`) is acted on here: it could only note it.
    pub(crate) fn take_unlink(&mut self) -> Option<Unlink> {
        if let Some((start, end)) = I::flushed(&mut self.heat, &mut self.seen) {
            self.flush(start, end);
        }
        if !self.unlink_all && self.unlink.is_empty() {
            return None;
        }
        let all = std::mem::take(&mut self.unlink_all);
        let mut slots = std::mem::take(&mut self.unlink);
        // A slot that was given to another region since stays that region's.
        slots.retain(|&slot| self.owners.get(usize::try_from(slot).unwrap_or(usize::MAX)) == Some(&0));
        Some(Unlink { all, slots })
    }

    /// Adds a region, not yet in the table, and makes the interpreter stop at its entries.
    /// An entry another region already has stays that one's.
    pub(crate) fn insert(&mut self, region: Region) -> usize {
        let index = self.regions.len();
        for (start, bytes) in &region.code {
            self.low = self.low.min(*start);
            self.high = self.high.max(start.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX)));
        }
        for &entry in &region.entries {
            self.by_entry.entry(entry).or_insert(index);
            I::translated(&mut self.heat, entry);
        }
        self.regions.push(Some(region));
        self.made = self.made.saturating_add(1);
        index
    }

    /// Gives up region `index`: its entries run on the interpreter again, from a count of
    /// zero. Its instance stays in the Store, and the place it took is not given back.
    pub(crate) fn drop_region(&mut self, index: usize) {
        self.unlink(index);
        let Some(region) = self.regions.get_mut(index).and_then(Option::take) else { return };
        for entry in region.entries {
            if self.by_entry.get(&entry) == Some(&index) {
                self.by_entry.remove(&entry);
                I::cool(&mut self.heat, entry);
            }
        }
        self.counts.dropped = self.counts.dropped.saturating_add(1);
    }

    fn overlapping(&self, addr: u64, end: u64) -> Vec<usize> {
        if end <= self.low || addr >= self.high {
            return Vec::new();
        }
        self.regions
            .iter()
            .enumerate()
            .filter(|(_, region)| region.as_ref().is_some_and(|region| region.overlaps(addr, end)))
            .map(|(index, _)| index)
            .collect()
    }

    /// Gives up every region with a byte in `[addr, addr + len)`: the range was unmapped or
    /// its protection changed.
    pub(crate) fn invalidate(&mut self, addr: u64, len: u64) {
        for index in self.overlapping(addr, addr.saturating_add(len)) {
            self.drop_region(index);
        }
    }

    /// The program said the code in `[start, end)` changed, or with `end <= start` that any
    /// of it may have (`riscv_flush_icache`, `fence.i`). Every region with a byte there
    /// leaves the table and is compared with memory before it next runs.
    pub(crate) fn flush(&mut self, start: u64, end: u64) {
        if end > start {
            for index in self.overlapping(start, end) {
                self.unlink(index);
                if let Some(Some(region)) = self.regions.get_mut(index) {
                    region.fresh = false;
                }
            }
            return;
        }
        for region in self.regions.iter_mut().flatten() {
            region.fresh = false;
        }
        self.owners.fill(0);
        self.unlink.clear();
        self.unlink_all = true;
    }
}
