//! The guest's frames in a backtrace of native code (`docs/arch.md` §8.17, SUB-2737).
//!
//! Native code is one function of the module for the whole program, and its thunks and
//! helpers are a few more, so the engine's frames of it name none of the guest's
//! functions. Its words carry the source location of the guest instruction they were built
//! from, as compiled code's do, which names the instruction a frame is at; and the frames of
//! the code and of its thunks carry their host stack, whose records are the calls the code
//! is in (`wasmos_aarch64_aot::native::frames`). A frame of the code becomes the guest
//! function it is in, followed by the callers that its records and the trap's link register
//! name; a thunk's frame and a helper's become the callers they hold.

#![forbid(unsafe_code)]

use std::ops::Deref;

use wasmos_aarch64_aot::native::{Callee, Role, frames};
use wasmtime::{FrameInfo, Module};

use crate::backtrace::ProcessModuleEntry;

/// A function of the guest's, as a report names a frame in it.
#[derive(Clone, Debug)]
pub(crate) struct Guest {
    pub(crate) index: u32,
    pub(crate) name: String,
    /// Its first instruction's offset in the module (`FrameInfo::module_offset`).
    start: usize,
}

/// The engine's frame, or one read off the host stack.
pub(crate) enum Info<'a> {
    Engine(&'a FrameInfo),
    Read(FrameInfo),
}

impl Deref for Info<'_> {
    type Target = FrameInfo;

    fn deref(&self) -> &FrameInfo {
        match self {
            Self::Engine(info) => info,
            Self::Read(info) => info,
        }
    }
}

/// A frame of a report.
pub(crate) struct Shown<'a> {
    pub(crate) info: Info<'a>,
    /// The guest's function the frame is in, for one of the native code.
    pub(crate) guest: Option<Guest>,
}

impl Shown<'_> {
    pub(crate) fn func_index(&self) -> u32 {
        self.guest.as_ref().map_or_else(|| self.info.func_index(), |guest| guest.index)
    }

    pub(crate) fn func_name(&self) -> Option<&str> {
        match &self.guest {
            Some(guest) => Some(&guest.name),
            None => self.info.func_name(),
        }
    }

    pub(crate) fn func_offset(&self) -> Option<usize> {
        match &self.guest {
            Some(guest) => self.info.module_offset().and_then(|at| at.checked_sub(guest.start)),
            None => self.info.func_offset(),
        }
    }
}

/// The guest's functions of a module, by where they start.
struct Table {
    module: Module,
    funcs: Vec<Guest>,
}

impl Table {
    fn of(module: &Module) -> Self {
        let mut funcs: Vec<Guest> = module
            .functions()
            .filter_map(|func| {
                let name = func.name?;
                let theirs = name.starts_with("__a64_") || name.ends_with("$any");
                (!theirs).then_some(Guest { index: func.index.as_u32(), name, start: func.module_offset? })
            })
            .collect();
        funcs.sort_by_key(|func| func.start);
        Self { module: module.clone(), funcs }
    }

    fn at(&self, offset: usize) -> Option<&Guest> {
        let after = self.funcs.partition_point(|func| func.start <= offset);
        after.checked_sub(1).and_then(|index| self.funcs.get(index))
    }
}

fn is_code(info: &FrameInfo) -> bool {
    info.func_name().and_then(Role::named) == Some(Role::Callee(Callee::Code))
}

/// The frame of native code a host return address `ret` is behind, in whichever of the
/// process's modules in `tables` has it: in a dynamically linked process the code of one
/// module calls another's directly, without putting every intermediate module in the
/// engine's backtrace (`docs/arch.md` §8.17).
fn caller(tables: &[Table], ret: usize) -> Option<Shown<'static>> {
    let at = ret.checked_sub(4)?;
    tables.iter().find_map(|table| {
        let text = table.module.text();
        let at = at.checked_sub(text.as_ptr() as usize).filter(|&at| at < text.len())?;
        let info = table.module.frame_info(at).filter(is_code)?;
        let guest = table.at(info.module_offset()?)?.clone();
        Some(Shown { info: Info::Read(info), guest: Some(guest) })
    })
}

/// The frames a report shows for the engine's `frames`, the youngest first.
///
/// `modules` holds every module loaded in the process so host return addresses into caller
/// or callee shared libraries can be resolved even when those modules do not appear in the
/// engine's own backtrace (for instance a `brk` thunk belonging to the executable called
/// from a shared library, or an executable/library jumped through directly).
pub(crate) fn shown<'a>(frames: &'a [FrameInfo], modules: &[ProcessModuleEntry]) -> Vec<Shown<'a>> {
    let mut tables: Vec<Table> = Vec::new();
    for frame in frames.iter().filter(|frame| frame.func_name().and_then(Role::named).is_some()) {
        if !tables.iter().any(|table| Module::same(&table.module, frame.module())) {
            tables.push(Table::of(frame.module()));
        }
    }
    if !tables.is_empty() {
        for entry in modules {
            if !tables.iter().any(|table| Module::same(&table.module, &entry.module)) {
                tables.push(Table::of(&entry.module));
            }
        }
    }
    let mut out = Vec::with_capacity(frames.len());
    for frame in frames {
        let Some(role) = frame.func_name().and_then(Role::named) else {
            out.push(Shown { info: Info::Engine(frame), guest: None });
            continue;
        };
        let module = frame.module();
        let Some(table) = tables.iter().find(|table| Module::same(&table.module, module)) else { continue };
        let code = role == Role::Callee(Callee::Code);
        let mut here = None;
        if code || role.is_entry() {
            let guest = frame.module_offset().filter(|_| code).and_then(|offset| table.at(offset)).cloned();
            here = guest.as_ref().map(|guest| guest.index);
            out.push(Shown { info: Info::Engine(frame), guest });
        }
        // A helper's frame is how the code asked for what it did; its caller says where.
        let Some(stack) = frame.stack().filter(|_| role.keeps_records()) else { continue };
        let caller = |ret: usize| caller(&tables, ret);
        let returns: Vec<usize> = frames::returns(stack.sp(), stack.fp(), stack.words()).collect();
        // At a trap in a function that keeps no frame, its caller is in the link register
        // and in no record; in any other, the register is the function's own return from a
        // call it made, or what its first record holds as well.
        if let Some(link) = stack.link().filter(|&link| code && returns.first() != Some(&link)) {
            let same_func = |shown: &Shown<'_>| {
                Module::same(shown.info.module(), module) && Some(shown.func_index()) == here
            };
            if let Some(shown) = caller(link).filter(|shown| !same_func(shown)) {
                out.push(shown);
            }
        }
        out.extend(returns.into_iter().filter_map(caller));
    }
    out
}
