//! A memory: a reservation of address space that never moves
//! (`docs/wasm-engine.md` §3.4).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_wasm_compile::layout::MemoryPlan;
use wasmos_wasm_compile::{AddrType, Limits, MemoryType, PAGE_SIZE};

use crate::error::Error;
use crate::registry;
use crate::store::{Handle, Store};
use crate::sys::{self, Mapping};

/// A memory of a store.
pub(crate) struct MemoryData {
    /// The memory's reservation and the guard after it. What is accessible is the memory's
    /// length from the start; an access anywhere else in it faults, and the fault is the
    /// trap.
    mapping: Mapping,
    /// The length in bytes. Compiled code reads it through its address, for `memory.size`
    /// and where an access has to be compared.
    length: AtomicU64,
    /// The most pages it may have: its declared maximum, or what its reservation holds if
    /// that is less.
    max: u64,
    /// The maximum it was declared with.
    declared_max: Option<u64>,
    /// The type of its indices.
    addr: AddrType,
    /// Taken to grow.
    growing: Mutex<()>,
}

impl MemoryData {
    /// A memory of type `ty`, laid out as `plan` says, which is what compiled code of the
    /// engine assumes of every memory it is given (`docs/wasm-engine.md` §3.4). This is
    /// where that is checked: a memory whose layout the plan does not admit is not made.
    pub(crate) fn new(ty: &MemoryType, plan: MemoryPlan) -> Result<Self, Error> {
        let too_large = || Error::Internal("a memory reservation the host cannot address");
        let bytes = |len: u64| usize::try_from(len).map_err(|_| too_large());
        let reservation = plan.reservation(ty.addr);
        let guard = sys::round_to_pages(bytes(plan.guard)?).ok_or_else(too_large)?;
        let admitted =
            u64::try_from(guard).is_ok_and(|guard| plan.admits(ty.addr, reservation, guard));
        // The end of the reservation is where the guard starts, so it is a page boundary.
        let page = u64::try_from(sys::page_size()).unwrap_or(u64::MAX);
        if !admitted || !reservation.is_multiple_of(page) {
            let guard = plan.guard;
            return Err(Error::Arguments(format!(
                "a memory of {reservation:#x} bytes and a guard of {guard:#x}: not one compiled \
                 code can use"
            )));
        }
        let Limits { min, max } = ty.limits;
        if min > ty.max_pages() || max.is_some_and(|max| min > max || max > ty.max_pages()) {
            return Err(Error::Arguments("a memory larger than its maximum".to_string()));
        }
        let room = reservation / PAGE_SIZE;
        if ty.limits.min > room {
            let why = format!("a memory of {} pages in a reservation of {room}", ty.limits.min);
            return Err(Error::Resource(std::io::Error::new(std::io::ErrorKind::OutOfMemory, why)));
        }
        let max = ty.limits.max.unwrap_or(room).min(room);
        let length = ty.limits.min.saturating_mul(PAGE_SIZE);
        let whole = bytes(reservation)?.checked_add(guard).ok_or_else(too_large)?;
        let mapping = Mapping::reserve(whole)?;
        mapping.grow_accessible(bytes(length)?)?;
        registry::register_memory(mapping.base(), mapping.len());
        Ok(Self {
            mapping,
            length: AtomicU64::new(length),
            max,
            declared_max: ty.limits.max,
            addr: ty.addr,
            growing: Mutex::new(()),
        })
    }

    /// The address of byte 0.
    pub(crate) fn base(&self) -> usize {
        self.mapping.base()
    }

    /// The address of the word that holds the length in bytes.
    pub(crate) fn length_address(&self) -> usize {
        self.length.as_ptr() as usize
    }

    /// The length in bytes.
    pub(crate) fn len(&self) -> u64 {
        self.length.load(Ordering::Acquire)
    }

    /// The length in pages.
    pub(crate) fn pages(&self) -> u64 {
        self.len() / PAGE_SIZE
    }

    /// The type the memory has now: its length, the maximum it was declared with, and the
    /// type of its indices.
    pub(crate) fn ty(&self) -> MemoryType {
        let limits = Limits { min: self.pages(), max: self.declared_max };
        MemoryType { limits, addr: self.addr }
    }

    /// Grows by `delta` pages and returns the length before, in pages. `None`, with nothing
    /// changed, past the maximum, past the reservation, or when the host has no memory for
    /// it.
    pub(crate) fn grow(&self, delta: u64) -> Option<u64> {
        let _growing = self.growing.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.pages();
        let new = old.checked_add(delta).filter(|new| *new <= self.max)?;
        let bytes = new.checked_mul(PAGE_SIZE)?;
        // The pages are accessible before the length says so: code that sees the new
        // length never finds a page of it missing.
        self.mapping.grow_accessible(usize::try_from(bytes).ok()?).ok()?;
        self.length.store(bytes, Ordering::Release);
        Some(old)
    }

    /// Whether every byte of `offset..offset + len` can be read without faulting. The
    /// engine's own memory answers from its length; a memory whose pages the embedder
    /// protects will ask its provider here.
    pub(crate) fn may_read(&self, offset: u64, len: u64) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= self.len())
    }

    /// Whether every byte of `offset..offset + len` can be written without faulting.
    pub(crate) fn may_write(&self, offset: u64, len: u64) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= self.len())
    }

    /// Copies out of the memory. `None` unless the whole range is inside it.
    pub(crate) fn read(&self, offset: u64, bytes: &mut [u8]) -> Option<()> {
        self.mapping.read(usize::try_from(offset).ok()?, bytes)
    }

    /// Copies into the memory. `None`, with nothing written, unless the whole range is
    /// inside it.
    pub(crate) fn write(&self, offset: u64, bytes: &[u8]) -> Option<()> {
        self.mapping.write(usize::try_from(offset).ok()?, bytes)
    }

    /// `memory.copy`: checks both ranges before touching memory, then copies with overlap
    /// handled when `self` and `src_mem` are the same memory.
    pub(crate) fn copy_from(&self, dst: u64, src_mem: &MemoryData, src: u64, len: u64) -> bool {
        if !src_mem.may_read(src, len) || !self.may_write(dst, len) {
            return false;
        }
        if len == 0 {
            return true;
        }
        let (Ok(dst), Ok(src), Ok(len)) =
            (usize::try_from(dst), usize::try_from(src), usize::try_from(len))
        else {
            return false;
        };
        self.mapping.copy_from(dst, &src_mem.mapping, src, len).is_some()
    }

    /// `memory.fill`: checks the range before touching memory, then fills with `byte`.
    pub(crate) fn fill(&self, dst: u64, byte: u8, len: u64) -> bool {
        if !self.may_write(dst, len) {
            return false;
        }
        if len == 0 {
            return true;
        }
        let (Ok(dst), Ok(len)) = (usize::try_from(dst), usize::try_from(len)) else {
            return false;
        };
        self.mapping.fill(dst, byte, len).is_some()
    }

    /// `memory.init`: checks both ranges before touching memory, then copies from `data`.
    pub(crate) fn init(&self, dst: u64, data: &[u8], src: u32, len: u32) -> bool {
        let Some(src_end) = u64::from(src).checked_add(u64::from(len)) else {
            return false;
        };
        if src_end > u64::try_from(data.len()).unwrap_or(u64::MAX)
            || !self.may_write(dst, u64::from(len))
        {
            return false;
        }
        if len == 0 {
            return true;
        }
        let (Ok(dst), Ok(src), Ok(end)) =
            (usize::try_from(dst), usize::try_from(src), usize::try_from(src_end))
        else {
            return false;
        };
        let Some(slice) = data.get(src..end) else {
            return false;
        };
        self.mapping.write(dst, slice).is_some()
    }
}

impl Drop for MemoryData {
    fn drop(&mut self) {
        registry::unregister_memory(self.mapping.base(), self.mapping.len());
    }
}

/// A handle to a memory of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Memory(pub(crate) Handle);

impl Memory {
    /// A new memory, zeroed, of the type's minimum. A minimum that the engine's reservation
    /// for a memory cannot hold is [`Error::Resource`].
    pub fn new(store: &Store, ty: MemoryType) -> Result<Self, Error> {
        let plan = store.engine().compiler().memory_plan();
        let data = Arc::new(MemoryData::new(&ty, plan)?);
        store.add_memory(data).map(Self)
    }

    /// The type of the memory as it is now.
    pub fn ty(&self, store: &Store) -> Result<MemoryType, Error> {
        Ok(store.memory(self.0)?.ty())
    }

    /// The size in pages.
    pub fn size(&self, store: &Store) -> Result<u64, Error> {
        Ok(store.memory(self.0)?.pages())
    }

    /// Grows by `delta` pages and returns the size before, or `None` if it cannot grow
    /// that far: past its maximum, or past what the engine reserves for a memory
    /// ([`Config::memory64_reservation`](crate::Config::memory64_reservation) for one
    /// indexed by `i64`).
    pub fn grow(&self, store: &Store, delta: u64) -> Result<Option<u64>, Error> {
        Ok(store.memory(self.0)?.grow(delta))
    }

    /// Copies `bytes.len()` bytes from `offset` out of the memory. An error, with nothing
    /// read, unless the whole range is inside the memory.
    pub fn read(&self, store: &Store, offset: u64, bytes: &mut [u8]) -> Result<(), Error> {
        let outside = || Error::Arguments("a range outside the memory".to_string());
        store.memory(self.0)?.read(offset, bytes).ok_or_else(outside)
    }

    /// Copies `bytes` into the memory at `offset`. An error, with nothing written, unless
    /// the whole range is inside the memory.
    pub fn write(&self, store: &Store, offset: u64, bytes: &[u8]) -> Result<(), Error> {
        let outside = || Error::Arguments("a range outside the memory".to_string());
        store.memory(self.0)?.write(offset, bytes).ok_or_else(outside)
    }
}
