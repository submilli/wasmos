//! Code a translated AArch64 process generates at run time (`docs/arch.md` §8.16): where in
//! its address space such code may be, and what a jump there runs.
//!
//! The process's code directory holds, for each 64 KiB, the entry of the module whose code is
//! mapped there (`elf_link`). Where the process maps executable pages that no module has code
//! for, what a code generator writes and what a file no translation exists for holds, the
//! slot gets one host function instead, [`ElfDynamic::enter`]: it runs the instructions the
//! pages hold on the interpreter and the tier of generated code (`dyncall::a64::elf`). So a
//! jump from translated code into generated code needs nothing new in the translation: it is
//! a jump through the directory, like one into a library.
//!
//! Which slots hold that function is kept here, because the interpreter must not run a
//! module's code: it fetches instructions only from these slots, and a jump out of them goes
//! back to translated code.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use wasmtime::{AsContextMut, Func, Global, Ref, Table};

use crate::dyn_code::{elf_of, with_code};
use crate::elf_image::DIRECTORY_SHIFT;
use crate::state::StoreData;

/// What a process of translated AArch64 code runs generated code with.
#[derive(Clone)]
pub(crate) struct ElfDynamic {
    /// The directory of the process's code.
    pub(crate) directory: Table,
    /// `(pc) -> pc`: runs the generated code at `pc` until it leaves for translated code.
    pub(crate) enter: Func,
    /// The executable's `__a64_signal`: `(pc) -> pc`.
    pub(crate) signal: Func,
    /// The register file: global `i` of the executable.
    pub(crate) registers: Arc<[Global]>,
    /// The slots of the directory that hold `enter`.
    slots: Arc<BTreeSet<u64>>,
}

impl ElfDynamic {
    pub(crate) fn new(directory: Table, enter: Func, signal: Func, registers: Arc<[Global]>) -> Self {
        Self { directory, enter, signal, registers, slots: Arc::default() }
    }

    /// The slots generated code may be fetched from.
    pub(crate) const fn slots(&self) -> &Arc<BTreeSet<u64>> {
        &self.slots
    }

    /// Whether `addr` is where generated code may be, not a module's.
    pub(crate) fn holds(&self, addr: u64) -> bool {
        self.slots.contains(&(addr >> DIRECTORY_SHIFT))
    }

    fn change(&mut self, f: impl FnOnce(&mut BTreeSet<u64>)) {
        f(Arc::make_mut(&mut self.slots));
    }
}

/// Makes `slot` of the directory hold `enter`, if it holds nothing. The directory grows to
/// have the slot; where it cannot, a jump there traps as it did.
fn claim(store: &mut impl AsContextMut<Data = StoreData>, directory: Table, enter: Func, slot: u64) -> bool {
    let size = directory.size(&mut *store);
    if slot >= size {
        let more = slot.saturating_sub(size).saturating_add(1);
        if directory.grow(&mut *store, more, Ref::Func(None)).is_err() {
            return false;
        }
    }
    let empty = matches!(directory.get(&mut *store, slot), Some(Ref::Func(None)));
    empty && directory.set(&mut *store, slot, Ref::Func(Some(enter))).is_ok()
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
    let (directory, enter, held) = (elf.directory, elf.enter, Arc::clone(elf.slots()));
    let claimed: Vec<u64> = slots
        .into_iter()
        .filter(|slot| !held.contains(slot))
        .filter(|&slot| claim(store, directory, enter, slot))
        .collect();
    if claimed.is_empty() {
        return;
    }
    with_code(store, |code| {
        if let Some(elf) = code.elf_mut() {
            elf.change(|slots| slots.extend(claimed));
        }
    });
}

/// The directory's slots `first..=last` were given to a module's code, or to nothing: they
/// do not hold `enter` any more.
pub(crate) fn release(store: &mut impl AsContextMut<Data = StoreData>, first: u64, last: u64) {
    with_code(store, |code| {
        let Some(elf) = code.elf_mut() else { return };
        if elf.slots.range(first..=last).next().is_some() {
            elf.change(|slots| slots.retain(|slot| !(first..=last).contains(slot)));
        }
    });
}
