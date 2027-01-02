//! The frames of a backtrace as a report shows them (`docs/arch.md` §8.17, SUB-2737).
//!
//! The engine gives one frame for each function of compiled code on the stack. A report
//! shows those that are in a module of the process: the engine's own code between them (the
//! trampoline of a host function) is nobody's.
//!
//! Native code is one function of the module for the whole program, and its thunks and
//! helpers are a few more, so the engine's frames of it name none of the guest's functions.
//! Its words carry the source location of the guest instruction they were built from, as
//! compiled code's do, which names the instruction a frame is at; and the frames of the
//! code and of its thunks carry their host stack, whose records are the calls the code is
//! in (`wasmos_aarch64_aot::native::frames`). A frame of the code becomes the guest
//! function it is in, followed by the callers that its records and the trap's link register
//! name; a thunk's frame and a helper's become the callers they hold.

#![forbid(unsafe_code)]

use wasmos_aarch64_aot::native::{Callee, Role, frames};
use wasmos_wasm_engine::{Frame, code_at};

use crate::backtrace::ProcessModuleEntry;
use crate::symbols::ModuleSymbols;

/// A frame a report shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shown {
    /// The module the frame is in, by the engine's number for it.
    pub(crate) module: Option<u64>,
    /// The function of the engine's frame, by its index in the module.
    func: Option<u32>,
    /// The source location of the instruction the frame is at.
    pub(crate) location: Option<u32>,
    /// The guest's function the frame is in, for a frame of native code.
    guest: Option<u32>,
}

impl Shown {
    fn of(frame: &Frame) -> Self {
        Self { module: frame.module, func: frame.func, location: frame.location, guest: None }
    }

    fn function(&self) -> Option<u32> {
        self.guest.or(self.func)
    }

    /// The function of the frame, by its index in its module.
    pub(crate) fn func_index(&self) -> u32 {
        self.function().unwrap_or(0)
    }

    /// The name of the frame's function, as its module's file has it.
    pub(crate) fn func_name<'s>(&self, symbols: Option<&'s ModuleSymbols>) -> Option<&'s str> {
        symbols?.func_name(self.function()?)
    }

    /// How far into its function the frame is, by the source location of its instruction.
    pub(crate) fn func_offset(&self, symbols: Option<&ModuleSymbols>) -> Option<u64> {
        symbols?.func_offset(self.function()?, self.location)
    }
}

/// A module of the process that has native code: the guest's functions, by where they start.
struct Table<'a> {
    id: u64,
    symbols: &'a ModuleSymbols,
    funcs: Vec<(u64, u32)>,
}

impl<'a> Table<'a> {
    fn of(entry: &'a ProcessModuleEntry) -> Option<Self> {
        let symbols = ModuleSymbols::of(&entry.module).filter(|symbols| symbols.own_code())?;
        let theirs = |name: &str| name.starts_with("__a64_") || name.ends_with("$any");
        let mut funcs: Vec<(u64, u32)> =
            symbols.funcs().filter(|(_, name, _)| !theirs(name)).map(|(func, _, start)| (start, func)).collect();
        funcs.sort_unstable();
        Some(Self { id: entry.module.id(), symbols, funcs })
    }

    /// What the function `func` of the module is to its native code, if anything.
    fn role(&self, func: u32) -> Option<Role> {
        self.symbols.func_name(func).and_then(Role::named)
    }

    /// The guest's function the instruction at `location` is in.
    fn at(&self, location: u32) -> Option<u32> {
        let after = self.funcs.partition_point(|(start, _)| *start <= u64::from(location));
        after.checked_sub(1).and_then(|index| self.funcs.get(index)).map(|(_, func)| *func)
    }
}

/// The frame of native code a host return address `ret` is behind, in whichever of the
/// process's modules in `tables` has it: in a dynamically linked process the code of one
/// module calls another's directly, and the engine's frames name only some of them
/// (`docs/arch.md` §8.17).
fn caller(tables: &[Table<'_>], ret: u64) -> Option<Shown> {
    let place = code_at(ret.checked_sub(4)?)?;
    let table = tables.iter().find(|table| Some(table.id) == place.module)?;
    if table.role(place.func?) != Some(Role::Callee(Callee::Code)) {
        return None;
    }
    let guest = table.at(place.location?)?;
    Some(Shown { module: place.module, func: place.func, location: place.location, guest: Some(guest) })
}

/// The frames a report shows for the engine's `frames`, innermost first. `link` is the link
/// register where the innermost frame trapped, on a host that has one. `modules` is every
/// module loaded in the process, so a return address into one that has no frame of the
/// engine's is resolved as well (a library that called the executable's code, or was
/// jumped through).
pub(crate) fn shown(frames: &[Frame], modules: &[ProcessModuleEntry], link: Option<u64>) -> Vec<Shown> {
    let tables: Vec<Table<'_>> = modules.iter().filter_map(Table::of).collect();
    let mut out = Vec::with_capacity(frames.len());
    for (depth, frame) in frames.iter().enumerate() {
        let Some(id) = frame.module else { continue };
        let table = tables.iter().find(|table| table.id == id);
        let role = table.zip(frame.func).and_then(|(table, func)| table.role(func));
        let (Some(table), Some(role)) = (table, role) else {
            out.push(Shown::of(frame));
            continue;
        };
        let code = role == Role::Callee(Callee::Code);
        let mut here = None;
        if code || role.is_entry() {
            here = frame.location.filter(|_| code).and_then(|location| table.at(location));
            out.push(Shown { guest: here, ..Shown::of(frame) });
        }
        // A helper's frame is how the code asked for what it did; its caller says where.
        if !role.keeps_records() {
            continue;
        }
        let (Ok(sp), Ok(fp)) = (usize::try_from(frame.sp), usize::try_from(frame.fp)) else { continue };
        let words: Vec<usize> = frame.words.iter().map_while(|&word| usize::try_from(word).ok()).collect();
        let returns: Vec<u64> = frames::returns(sp, fp, &words).map(|ret| ret as u64).collect();
        // At a trap in a function that keeps no frame, its caller is in the link register
        // and in no record; in any other, the register is the function's own return from a
        // call it made, or what its first record holds as well.
        let link = link.filter(|link| depth == 0 && code && returns.first() != Some(link));
        // The same function is one of the same module: another module's has the index too.
        let same = |shown: &Shown| shown.module == Some(id) && shown.guest == here;
        if let Some(shown) = link.and_then(|link| caller(&tables, link)).filter(|shown| !same(shown)) {
            out.push(shown);
        }
        out.extend(returns.into_iter().filter_map(|ret| caller(&tables, ret)));
    }
    out
}
