//! Code a translated AArch64 process generates at run time (`docs/arch.md` §8.16): where in
//! its address space such code may be, and what a jump there runs.
//!
//! The process's code directory holds, for each 64 KiB, the entry of the module whose code is
//! mapped there (`elf_link`). Where the process maps executable pages that no module has code
//! for, what a code generator writes and what a file no translation exists for holds, the
//! slot gets one host function instead, [`ElfDynamic::enter`]: it runs the instructions the
//! pages hold on the interpreter and the tier of generated code (`dyncall::a64::elf`). So a
//! jump from translated code into generated code needs nothing new in the translation: it is
//! a jump through the directory, like one into a library. A slot can hold both, a module's
//! code and pages of the program's own after it: the module's entry then passes an address it
//! has no code for on to the same host function (`submilli.__a64_generated`).
//!
//! A statically linked executable has no directory: its jumps go to its own tables, and one to
//! an address none of them has goes to the same host function, through the same import. Each
//! of its threads has an instance of its own, and with it a register file and a signal
//! function of its own ([`Frames::Own`]).
//!
//! Where generated code may be is kept here ([`CodeMap`]), by address, because the
//! interpreter must not run a module's code: it fetches instructions only from the slots that
//! executable pages were made in, and never from a module's code, and a jump out of them goes
//! back to translated code.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use wasmos_aarch64_aot::link;
use wasmtime::{AsContext, AsContextMut, Func, Global, Module, ModuleExport, Ref, Store, Table};

use crate::dyn_code::{elf_of, with_code};
use crate::elf_image::DIRECTORY_SHIFT;
use crate::state::StoreData;

/// What a slot that generated code may be in is charged in a process without a directory:
/// what it is in a directory, one function reference.
const SLOT_CHARGE: u64 = 8;

/// What a process of translated AArch64 code runs generated code with.
#[derive(Clone)]
pub(crate) struct ElfDynamic {
    /// The directory of the process's code. `None` in a statically linked executable.
    pub(crate) directory: Option<Table>,
    /// `(pc) -> pc`: runs the generated code at `pc` until it leaves for translated code.
    pub(crate) enter: Func,
    /// The register file and the signal function of the thread that runs the code.
    pub(crate) frames: Frames,
    /// Where generated code may be fetched from.
    code: Arc<CodeMap>,
}

/// Where the register file of a thread is, its executable's `__a64_signal`, `(pc) -> pc`, and
/// the address the executable makes an `svc` of generated code at (`link::SVC`).
#[derive(Clone)]
pub(crate) enum Frames {
    /// One for every thread: the threads of a dynamically linked process share their
    /// instances (`elf_link`). Register `i` is global `i` of the executable.
    Shared { signal: Func, svc: u64, registers: Arc<[Global]> },
    /// What the instance of the calling thread exports: each thread of a statically linked
    /// executable has one of its own. Register `link::REGISTERS.start + i` is export `i`.
    Own { signal: ModuleExport, svc: ModuleExport, registers: Arc<[ModuleExport]> },
}

/// Where generated code may be in a translated process: the slots of the directory that pages
/// were made executable in, less the code of every module bound into the process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CodeMap {
    /// Slots of the directory a jump reaches `enter` from: directly, or through the entry of
    /// the module whose code is also there.
    slots: BTreeSet<u64>,
    /// The modules' code, as `start -> end`: disjoint, and neither touching another.
    modules: BTreeMap<u64, u64>,
}

impl CodeMap {
    /// Whether `addr` is in a module's code.
    pub(crate) fn in_module(&self, addr: u64) -> bool {
        self.modules.range(..=addr).next_back().is_some_and(|(_, &end)| addr < end)
    }

    /// Whether `addr` is where generated code may be, not a module's.
    pub(crate) fn holds(&self, addr: u64) -> bool {
        self.slots.contains(&(addr >> DIRECTORY_SHIFT)) && !self.in_module(addr)
    }

    /// The first byte of `[addr, addr + len)` where generated code may not be.
    pub(crate) fn first_outside(&self, addr: u64, len: u64) -> Option<u64> {
        let last = addr.saturating_add(len.saturating_sub(1));
        let no_slot = (addr >> DIRECTORY_SHIFT..=last >> DIRECTORY_SHIFT)
            .find(|slot| !self.slots.contains(slot))
            .map(|slot| addr.max(slot << DIRECTORY_SHIFT));
        let module = if self.in_module(addr) {
            Some(addr)
        } else {
            self.modules.range(addr..=last).next().map(|(&start, _)| start)
        };
        no_slot.into_iter().chain(module).min()
    }

    /// The modules' code is `ranges` now, as `(start, end)` in any order.
    fn set_modules(&mut self, ranges: impl IntoIterator<Item = (u64, u64)>) {
        let mut ranges: Vec<(u64, u64)> = ranges.into_iter().filter(|(start, end)| start < end).collect();
        ranges.sort_unstable();
        self.modules.clear();
        let mut open: Option<(u64, u64)> = None;
        for (start, end) in ranges {
            open = match open {
                Some((first, last)) if start <= last => Some((first, last.max(end))),
                Some((first, last)) => {
                    self.modules.insert(first, last);
                    Some((start, end))
                }
                None => Some((start, end)),
            };
        }
        if let Some((first, last)) = open {
            self.modules.insert(first, last);
        }
    }

    /// The slots that executable pages were made in.
    pub(crate) fn slots(&self) -> impl Iterator<Item = u64> + '_ {
        self.slots.iter().copied()
    }
}

impl ElfDynamic {
    /// A dynamically linked process's: its directory, and the executable's registers.
    pub(crate) fn linked(directory: Table, enter: Func, frames: Frames) -> Self {
        Self { directory: Some(directory), enter, frames, code: Arc::default() }
    }

    /// Where generated code may be fetched from.
    pub(crate) const fn code(&self) -> &Arc<CodeMap> {
        &self.code
    }

    /// Whether `addr` is where generated code may be, not a module's.
    pub(crate) fn holds(&self, addr: u64) -> bool {
        self.code.holds(addr)
    }

    fn change(&mut self, f: impl FnOnce(&mut CodeMap)) {
        f(Arc::make_mut(&mut self.code));
    }
}

/// Gives `store`, the process of a statically linked executable of translated AArch64 code
/// that is `module` and has its code at `code`, what runs the code it generates. Nothing for
/// a module without the exports for it, which is no such executable.
pub(crate) fn run_static(store: &mut Store<StoreData>, module: &Module, code: &[(u64, u64)]) {
    let mut map = CodeMap::default();
    map.set_modules(code.iter().copied());
    give_static(store, module, map);
}

/// What a `fork` child of a statically linked executable needs to run its parent's generated
/// code: where the parent had it. `None` for a process that runs none, or is not static.
pub(crate) fn static_snapshot(store: &impl AsContext<Data = StoreData>) -> Option<Arc<CodeMap>> {
    elf_of(store).filter(|elf| elf.directory.is_none()).map(|elf| Arc::clone(elf.code()))
}

/// [`run_static`] for a `fork` child, with what its parent had (`static_snapshot`): its slots
/// are claimed, and charged, again.
pub(crate) fn restore_static(store: &mut Store<StoreData>, module: &Module, parent: &CodeMap) {
    let code = CodeMap { slots: BTreeSet::new(), modules: parent.modules.clone() };
    give_static(store, module, code);
    cover_slots(store, parent.slots());
}

fn give_static(store: &mut Store<StoreData>, module: &Module, code: CodeMap) {
    let export = |name: &str| module.get_export_index(&format!("{}.{name}", link::MODULE));
    let (Some(signal), Some(svc)) = (export(link::SIGNAL), export(link::SVC)) else { return };
    let registers: Option<Arc<[ModuleExport]>> =
        link::REGISTERS.map(|global| export(&link::register_name(global))).collect();
    let Some(registers) = registers else { return };
    let enter = crate::dyncall::bind_a64_elf(store);
    let elf = ElfDynamic { directory: None, enter, frames: Frames::Own { signal, svc, registers }, code: Arc::new(code) };
    with_code(store, |code| code.set_elf(elf));
}

/// Makes a jump to `slot` of the directory reach `enter`: the slot gets it if it holds
/// nothing, and one that holds a module's entry passes addresses that module has no code for
/// on to it. The directory grows to have the slot; where it cannot, a jump there traps as it
/// did. A process without a directory reaches `enter` from every address its tables do not
/// have, and the slot is charged as one of a directory is (`StoreBudgetLimiter::table_growing`).
fn claim(store: &mut impl AsContextMut<Data = StoreData>, directory: Option<Table>, enter: Func, slot: u64) -> bool {
    let Some(directory) = directory else {
        return store.as_context_mut().data_mut().limiter_mut().hold(SLOT_CHARGE, "generated_code_slot");
    };
    let size = directory.size(&mut *store);
    if slot >= size {
        let more = slot.saturating_sub(size).saturating_add(1);
        if directory.grow(&mut *store, more, Ref::Func(None)).is_err() {
            return false;
        }
    }
    match directory.get(&mut *store, slot) {
        Some(Ref::Func(None)) => directory.set(&mut *store, slot, Ref::Func(Some(enter))).is_ok(),
        Some(Ref::Func(Some(_))) => true,
        _ => false,
    }
}

/// The process has executable pages at `[addr, addr + len)` now. Where the directory has no
/// module's code for them, a jump there runs what they hold. Nothing in a process that is
/// not one of translated AArch64 code.
pub(crate) fn cover(store: &mut impl AsContextMut<Data = StoreData>, addr: u64, len: u64) {
    let Some(last) = len.checked_sub(1).and_then(|more| addr.checked_add(more)) else { return };
    cover_slots(store, addr >> DIRECTORY_SHIFT..=last >> DIRECTORY_SHIFT);
}

/// [`cover`] for slots of the directory: the ones a `fork` child has from its parent.
pub(crate) fn cover_slots(store: &mut impl AsContextMut<Data = StoreData>, slots: impl IntoIterator<Item = u64>) {
    let Some(elf) = elf_of(&*store) else { return };
    let (directory, enter, held) = (elf.directory, elf.enter, Arc::clone(elf.code()));
    let claimed: Vec<u64> = slots
        .into_iter()
        .filter(|slot| !held.slots.contains(slot))
        .filter(|&slot| claim(store, directory, enter, slot))
        .collect();
    if claimed.is_empty() {
        return;
    }
    with_code(store, |code| {
        if let Some(elf) = code.elf_mut() {
            elf.change(|map| map.slots.extend(claimed));
        }
    });
}

/// The directory's slots `first..=last` were emptied, because the module whose code was there
/// is gone: the ones that executable pages were made in reach `enter` again.
pub(crate) fn refill(store: &mut impl AsContextMut<Data = StoreData>, first: u64, last: u64) {
    let Some(elf) = elf_of(&*store) else { return };
    let (directory, enter) = (elf.directory, elf.enter);
    let slots: Vec<u64> = elf.code.slots.range(first..=last).copied().collect();
    for slot in slots {
        claim(store, directory, enter, slot);
    }
}

/// The code of the process's modules is `ranges` now: generated code is never fetched there.
pub(crate) fn set_modules(
    store: &mut impl AsContextMut<Data = StoreData>,
    ranges: impl IntoIterator<Item = (u64, u64)>,
) {
    with_code(store, |code| {
        if let Some(elf) = code.elf_mut() {
            elf.change(|map| map.set_modules(ranges));
        }
    });
}

#[cfg(test)]
#[path = "elf_dyn_tests.rs"]
mod tests;
