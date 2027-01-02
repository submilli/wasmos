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
use wasmos_wasm_engine::{Extern, Func, Global, Table, ThreadCell, Val};

use crate::dyn_code::{elf_of, with_code};
use crate::elf_image::DIRECTORY_SHIFT;
use crate::fault::VmResult;
use crate::proc_store::{Cx, Store};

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

/// How generated code reaches the registers of the thread that runs it, and the two things
/// it asks of the executable. The registers are globals of a thread, so these are the same
/// for every thread of the process.
#[derive(Clone)]
pub(crate) struct Frames {
    /// `a64.signal`: delivers what is pending to the thread.
    pub(crate) signal: Func,
    /// `a64.svc`: the address the executable makes a system call of its own at.
    pub(crate) svc: u64,
    /// Global `i` of the executable for each `i` below the end of the register file.
    pub(crate) registers: Arc<[Global]>,
    /// Where a thread has its value of each of them, for the ones that are thread-scoped:
    /// found once, because the whole file is read and written at every entry of the host.
    pub(crate) cells: Arc<[Option<ThreadCell>]>,
}

impl Frames {
    pub(crate) fn new(store: &Store, signal: Func, svc: u64, registers: Vec<Global>) -> Self {
        Self { signal, svc, cells: cells_of(store, &registers), registers: registers.into() }
    }
}

/// The cell of each of `registers` that has one.
pub(crate) fn cells_of(store: &wasmos_wasm_engine::Store, registers: &[Global]) -> Arc<[Option<ThreadCell>]> {
    registers.iter().map(|global| global.thread_cell(store).ok().flatten()).collect()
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

/// Lets the statically linked executable in `store` run code it generates: `code` is where
/// its own code is, which the interpreter never runs. The executable is the store's one
/// instance ([`crate::state::StoreData::main_instance`]).
pub(crate) fn run_static(store: &Store, kernel_block: Option<Global>, code: &[(u64, u64)]) -> VmResult<()> {
    let mut map = CodeMap::default();
    map.set_modules(code.iter().copied());
    give_static(store, kernel_block, map)
}

/// What a `fork` carries of a static executable's generated code to the child.
pub(crate) fn static_snapshot(store: &Store) -> Option<Arc<CodeMap>> {
    elf_of(store, |elf| elf.directory.is_none().then(|| Arc::clone(elf.code()))).flatten()
}

/// [`run_static`] in the child of a `fork`, with the slots the parent's generated code had.
pub(crate) fn restore_static(store: &Store, kernel_block: Option<Global>, parent: &CodeMap) -> VmResult<()> {
    let code = CodeMap { slots: BTreeSet::new(), modules: parent.modules.clone() };
    give_static(store, kernel_block, code)?;
    cover_slots(store, parent.slots());
    Ok(())
}

fn give_static(store: &Store, kernel_block: Option<Global>, code: CodeMap) -> VmResult<()> {
    let Some(exe) = store.data().main_instance() else { return Ok(()) };
    let export = |name: &str| exe.export(store, &format!("{}.{name}", link::MODULE)).ok().flatten();
    let global = |name: &str| match export(name) {
        Some(Extern::Global(global)) => Some(global),
        _ => None,
    };
    let (Some(Extern::Func(signal)), Some(svc)) = (export(link::SIGNAL), global(link::SVC)) else { return Ok(()) };
    // The address of the `svc` slot is the same for every thread.
    let Some(svc) = svc.get(store).ok().and_then(|svc| svc.i64()).map(i64::cast_unsigned) else { return Ok(()) };
    // Global 0 is the kernel block the executable imports; the registers follow it.
    let registers: Option<Vec<Global>> =
        kernel_block.into_iter().map(Some).chain(link::REGISTERS.map(|reg| global(&link::register_name(reg)))).collect();
    let Some(registers) = registers.filter(|all| all.len() == link::REGISTERS.end as usize) else { return Ok(()) };
    let enter = crate::dyncall::bind_a64_elf(store)?;
    let frames = Frames::new(store, signal, svc, registers);
    let elf = ElfDynamic { directory: None, enter, frames, code: Arc::new(code) };
    with_code(store, |code| code.set_elf(elf));
    Ok(())
}

/// Makes slot `slot` of the process's directory lead to generated code, if nothing of a
/// module's is there. Without a directory the slot is only counted against the process.
fn claim(cx: &impl Cx, directory: Option<Table>, enter: Func, slot: u64) -> bool {
    let Some(directory) = directory else {
        return cx.data().limiter().hold(SLOT_CHARGE, "generated_code_slot");
    };
    let store = cx.engine_store();
    let Ok(size) = directory.size(store) else { return false };
    if slot >= size {
        let more = slot.saturating_sub(size).saturating_add(1);
        if !matches!(directory.grow(store, more, Val::FuncRef(None)), Ok(Some(_))) {
            return false;
        }
    }
    match directory.get(store, slot) {
        Ok(Val::FuncRef(None)) => directory.set(store, slot, Val::FuncRef(Some(enter))).is_ok(),
        Ok(Val::FuncRef(Some(_))) => true,
        _ => false,
    }
}

/// Pages of `[addr, addr + len)` became executable: code a process generates may be there.
pub(crate) fn cover(cx: &impl Cx, addr: u64, len: u64) {
    let Some(last) = len.checked_sub(1).and_then(|more| addr.checked_add(more)) else { return };
    cover_slots(cx, addr >> DIRECTORY_SHIFT..=last >> DIRECTORY_SHIFT);
}

/// [`cover`] by the directory's slots.
pub(crate) fn cover_slots(cx: &impl Cx, slots: impl IntoIterator<Item = u64>) {
    let Some((directory, enter, held)) = elf_of(cx, |elf| (elf.directory, elf.enter, Arc::clone(elf.code()))) else {
        return;
    };
    let claimed: Vec<u64> = slots
        .into_iter()
        .filter(|slot| !held.slots.contains(slot))
        .filter(|&slot| claim(cx, directory, enter, slot))
        .collect();
    if claimed.is_empty() {
        return;
    }
    with_code(cx, |code| {
        if let Some(elf) = code.elf_mut() {
            elf.change(|map| map.slots.extend(claimed));
        }
    });
}

/// Slots `first..=last` of the directory lost a module's entry: those that hold generated
/// code lead to it again.
pub(crate) fn refill(cx: &impl Cx, first: u64, last: u64) {
    let Some((directory, enter, slots)) =
        elf_of(cx, |elf| (elf.directory, elf.enter, elf.code.slots.range(first..=last).copied().collect::<Vec<u64>>()))
    else {
        return;
    };
    for slot in slots {
        claim(cx, directory, enter, slot);
    }
}

/// Says where the modules' code is now.
pub(crate) fn set_modules(cx: &impl Cx, ranges: impl IntoIterator<Item = (u64, u64)>) {
    with_code(cx, |code| {
        if let Some(elf) = code.elf_mut() {
            elf.change(|map| map.set_modules(ranges));
        }
    });
}

#[cfg(test)]
#[path = "elf_dyn_tests.rs"]
mod tests;
