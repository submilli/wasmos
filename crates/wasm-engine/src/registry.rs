//! What the fault handler needs to know of the process: where compiled code is and which
//! of its instructions can trap, and where guest memories are (`docs/wasm-engine.md` §7.2).
//!
//! Both tables are process-wide, because a fault says only an address. They are read inside
//! the fault handler, by a thread that was running compiled code and so holds neither lock.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use wasmos_wasm_compile::{TrapCode, TrapSite};

struct CodeRegion {
    start: usize,
    /// Sorted by offset.
    traps: Arc<[TrapSite]>,
}

/// Code regions by the address one past their end.
static CODE: RwLock<BTreeMap<usize, CodeRegion>> = RwLock::new(BTreeMap::new());

/// Guest memories, reservation and guard together, by the address one past their end.
static MEMORIES: RwLock<BTreeMap<usize, usize>> = RwLock::new(BTreeMap::new());

/// Records published code and the places in it that can trap.
pub(crate) fn register_code(start: usize, len: usize, traps: Arc<[TrapSite]>) {
    let end = start.saturating_add(len);
    let mut code = CODE.write().unwrap_or_else(PoisonError::into_inner);
    code.insert(end, CodeRegion { start, traps });
}

/// Forgets code that is about to be unmapped.
pub(crate) fn unregister_code(start: usize, len: usize) {
    let end = start.saturating_add(len);
    let mut code = CODE.write().unwrap_or_else(PoisonError::into_inner);
    code.remove(&end);
}

/// The trap the instruction at `pc` stands for, if `pc` is a trap site of compiled code.
pub(crate) fn trap_at(pc: usize) -> Option<TrapCode> {
    let code = CODE.read().unwrap_or_else(PoisonError::into_inner);
    let (_, region) = code.range(pc.checked_add(1)?..).next()?;
    let offset = u32::try_from(pc.checked_sub(region.start)?).ok()?;
    let site = region.traps.binary_search_by_key(&offset, |site| site.offset).ok()?;
    region.traps.get(site).map(|site| site.code)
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
