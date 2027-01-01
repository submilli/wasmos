//! What the fault handler needs to know of the process: where compiled code is and which
//! of its instructions can trap, and where guest memories are (`docs/wasm-engine.md` §7.2).
//!
//! Both tables are process-wide, because a fault says only an address. They are read inside
//! the fault handler, by a thread that was running compiled code and so holds neither lock.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use wasmos_wasm_compile::{Handler, Location, Redirect, TrapCode, TrapSite};

/// What is known of a range of published code.
#[derive(Default)]
pub(crate) struct CodeInfo {
    /// Every trap site, sorted by offset.
    pub(crate) traps: Vec<TrapSite>,
    /// Every redirection, sorted by the offset of the fault.
    pub(crate) redirects: Vec<Redirect>,
    /// The module the code is of, and the first function it defines; `None` for code of
    /// the engine's own.
    pub(crate) module: Option<(u64, u32)>,
    /// The offset of each function the module defines, in order.
    pub(crate) funcs: Vec<u32>,
    /// The source locations that were recorded, sorted by offset.
    pub(crate) locations: Vec<Location>,
    /// The calls that have a handler, sorted by the offset they return to.
    pub(crate) handlers: Vec<Handler>,
}

struct CodeRegion {
    start: usize,
    info: Arc<CodeInfo>,
}

/// Code regions by the address one past their end.
static CODE: RwLock<BTreeMap<usize, CodeRegion>> = RwLock::new(BTreeMap::new());

/// Guest memories, reservation and guard together, by the address one past their end.
static MEMORIES: RwLock<BTreeMap<usize, usize>> = RwLock::new(BTreeMap::new());

/// Records published code and what is known of it.
pub(crate) fn register_code(start: usize, len: usize, info: Arc<CodeInfo>) {
    let end = start.saturating_add(len);
    let mut code = CODE.write().unwrap_or_else(PoisonError::into_inner);
    code.insert(end, CodeRegion { start, info });
}

/// Forgets code that is about to be unmapped.
pub(crate) fn unregister_code(start: usize, len: usize) {
    let end = start.saturating_add(len);
    let mut code = CODE.write().unwrap_or_else(PoisonError::into_inner);
    code.remove(&end);
}

/// The code `pc` is in, and how far into it.
fn region_of(pc: usize) -> Option<(Arc<CodeInfo>, usize, u32)> {
    let code = CODE.read().unwrap_or_else(PoisonError::into_inner);
    let (_, region) = code.range(pc.checked_add(1)?..).next()?;
    let offset = u32::try_from(pc.checked_sub(region.start)?).ok()?;
    Some((Arc::clone(&region.info), region.start, offset))
}

/// What a fault at an instruction of compiled code means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Site {
    /// A trap: the thread continues in its entry trampoline.
    Trap(TrapCode),
    /// Not a trap: the thread continues at this address, with nothing unwound.
    Redirect(usize),
}

/// What a fault at `pc` means, if `pc` is an instruction of compiled code that was listed
/// as one that can fault.
pub(crate) fn site_at(pc: usize) -> Option<Site> {
    let (info, start, offset) = region_of(pc)?;
    if let Ok(at) = info.redirects.binary_search_by_key(&offset, |redirect| redirect.from) {
        let to = usize::try_from(info.redirects.get(at)?.to).ok()?;
        return start.checked_add(to).map(Site::Redirect);
    }
    let site = info.traps.binary_search_by_key(&offset, |site| site.offset).ok()?;
    info.traps.get(site).map(|site| Site::Trap(site.code))
}

/// If the call that returns to `ret` has a handler: its address, and how far below its
/// function's frame pointer the stack pointer is while it runs. Not for the fault handler:
/// it is asked when an exception leaves a frame.
pub(crate) fn handler_at(ret: usize) -> Option<(usize, usize)> {
    let (info, start, offset) = region_of(ret)?;
    let at = info.handlers.binary_search_by_key(&offset, |site| site.ret).ok()?;
    let site = info.handlers.get(at)?;
    let handler = start.checked_add(usize::try_from(site.handler).ok()?)?;
    Some((handler, usize::try_from(site.frame).ok()?))
}

/// Where an address of code is in its module.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) module: Option<u64>,
    pub(crate) func: Option<u32>,
    pub(crate) offset: Option<u32>,
    pub(crate) location: Option<u32>,
}

/// The module, function and source location of the code at `pc`. Not for the fault
/// handler: it is asked when a trap is made.
pub(crate) fn describe(pc: usize) -> Option<Place> {
    let (info, _, offset) = region_of(pc)?;
    let Some((module, first)) = info.module else { return Some(Place::default()) };
    // The function is the last that starts at or before the offset.
    let after = info.funcs.partition_point(|start| *start <= offset);
    let defined = after.checked_sub(1);
    let start = defined.and_then(|defined| info.funcs.get(defined)).copied();
    let func = defined.and_then(|defined| u32::try_from(defined).ok()?.checked_add(first));
    let next = info.locations.partition_point(|location| location.start <= offset);
    let location = next.checked_sub(1).and_then(|at| info.locations.get(at));
    let location = location.filter(|location| offset < location.end).map(|location| location.loc);
    let offset = start.and_then(|start| offset.checked_sub(start));
    Some(Place { module: Some(module), func, offset, location })
}

/// Records a guest memory: every address an access of compiled code can fault at.
pub(crate) fn register_memory(start: usize, len: usize) {
    let end = start.saturating_add(len);
    MEMORIES.write().unwrap_or_else(PoisonError::into_inner).insert(end, start);
}

/// Forgets a memory that is about to be unmapped.
pub(crate) fn unregister_memory(start: usize, len: usize) {
    let end = start.saturating_add(len);
    MEMORIES.write().unwrap_or_else(PoisonError::into_inner).remove(&end);
}

/// If `address` is in the reservation or the guard of a guest memory: how far it is from
/// that memory's byte 0.
pub(crate) fn memory_offset(address: usize) -> Option<u64> {
    let memories = MEMORIES.read().unwrap_or_else(PoisonError::into_inner);
    let (_, start) = memories.range(address.checked_add(1)?..).next()?;
    u64::try_from(address.checked_sub(*start)?).ok()
}
