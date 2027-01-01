//! A memory: a reservation of address space that never moves
//! (`docs/wasm-engine.md` §3.4).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_wasm_compile::layout::MemoryPlan;
use wasmos_wasm_compile::{AddrType, Limits, MemoryType, PAGE_SIZE};

use crate::error::Error;
use crate::provider::{LinearMemory, MemoryLayout, MemoryProvider};
use crate::registry;
use crate::store::{Handle, Store};
use crate::sys::{self, Mapping};

/// Where the bytes of a memory are.
enum Backing {
    /// In a mapping of the engine's: the memory's reservation and the guard after it. What
    /// is accessible is the memory's length from the start; an access anywhere else in it
    /// faults, and the fault is the trap.
    Own(Mapping),
    /// With the embedder, which gave the memory (`docs/wasm-engine.md` §4.6). The engine
    /// reaches its bytes only through it.
    Given(Box<dyn LinearMemory>),
}

/// A memory of a store.
pub(crate) struct MemoryData {
    backing: Backing,
    /// The address of byte 0, and the bytes from there to the end of the guard: what the
    /// fault handler knows as this memory.
    base: usize,
    span: usize,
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

fn too_large() -> Error {
    Error::Internal("a memory reservation the host cannot address")
}

fn bytes(len: u64) -> Result<usize, Error> {
    usize::try_from(len).map_err(|_| too_large())
}

impl MemoryData {
    /// A memory of type `ty`, laid out as `plan` says, which is what compiled code of the
    /// engine assumes of every memory it is given (`docs/wasm-engine.md` §3.4). This is
    /// where that is checked, for a memory the engine makes and for one `provider` gives:
    /// a memory whose layout the plan does not admit is not made.
    pub(crate) fn new(
        ty: &MemoryType,
        plan: MemoryPlan,
        provider: Option<&Arc<dyn MemoryProvider>>,
    ) -> Result<Self, Error> {
        let Limits { min, max } = ty.limits;
        if min > ty.max_pages() || max.is_some_and(|max| min > max || max > ty.max_pages()) {
            return Err(Error::Arguments("a memory larger than its maximum".to_string()));
        }
        let reservation = plan.reservation(ty.addr);
        let room = reservation / PAGE_SIZE;
        if min > room {
            let why = format!("a memory of {min} pages in a reservation of {room}");
            return Err(Error::Resource(std::io::Error::new(std::io::ErrorKind::OutOfMemory, why)));
        }
        let (backing, base, guard, length) = match provider {
            Some(provider) => {
                let layout = MemoryLayout { reservation, guard: plan.guard };
                let given = provider.new_memory(ty, layout)?;
                let (base, guard, length) = (given.base(), given.guard(), given.byte_size());
                let reserved = given.reservation();
                (Backing::Given(given), base, guard, (reserved == reservation).then_some(length))
            }
            None => {
                let guard = sys::round_to_pages(bytes(plan.guard)?).ok_or_else(too_large)?;
                let whole = bytes(reservation)?.checked_add(guard).ok_or_else(too_large)?;
                let mapping = Mapping::reserve(whole)?;
                let length = min.saturating_mul(PAGE_SIZE);
                mapping.grow_accessible(bytes(length)?)?;
                let base = mapping.base();
                (Backing::Own(mapping), base, guard as u64, Some(length))
            }
        };
        // What compiled code was told of every memory, asked of this one. A memory's first
        // byte is not at address zero, which a null reference is.
        let length = length.filter(|length| {
            plan.admits(ty.addr, reservation, guard)
                && base != 0
                && length.is_multiple_of(PAGE_SIZE)
                && (min.saturating_mul(PAGE_SIZE)..=reservation).contains(length)
        });
        let span = bytes(reservation)?.checked_add(bytes(guard)?);
        let span = span.filter(|span| base.checked_add(*span).is_some());
        let (Some(length), Some(span)) = (length, span) else {
            let guard = plan.guard;
            return Err(Error::Arguments(format!(
                "a memory of {reservation:#x} bytes and a guard of {guard:#x}: not one compiled \
                 code can use"
            )));
        };
        registry::register_memory(base, span);
        Ok(Self {
            backing,
            base,
            span,
            length: AtomicU64::new(length),
            max: max.unwrap_or(room).min(room),
            declared_max: max,
            addr: ty.addr,
            growing: Mutex::new(()),
        })
    }

    /// The address of byte 0.
    pub(crate) fn base(&self) -> usize {
        self.base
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
    /// changed, past the maximum, past the reservation, or when the host or the memory's
    /// provider has no memory for it.
    pub(crate) fn grow(&self, delta: u64) -> Option<u64> {
        let _growing = self.growing.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.pages();
        let new = old.checked_add(delta).filter(|new| *new <= self.max)?;
        let bytes = new.checked_mul(PAGE_SIZE)?;
        // The pages are accessible before the length says so: code that sees the new
        // length never finds a page of it missing.
        match &self.backing {
            Backing::Own(mapping) => mapping.grow_accessible(usize::try_from(bytes).ok()?).ok()?,
            Backing::Given(_) if delta == 0 => {}
            Backing::Given(given) => given.grow_to(bytes).then_some(())?,
        }
        self.length.store(bytes, Ordering::Release);
        Some(old)
    }

    /// Whether `offset..offset + len` is inside the memory. A memory of the embedder's can
    /// still refuse a range that is: its provider is asked when the range is touched.
    fn inside(&self, offset: u64, len: u64) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= self.len())
    }

    /// Copies out of the memory. `None` unless the whole range is inside it and may be
    /// read.
    pub(crate) fn read(&self, offset: u64, bytes: &mut [u8]) -> Option<()> {
        if !self.inside(offset, bytes.len() as u64) {
            return None;
        }
        match &self.backing {
            Backing::Own(mapping) => mapping.read(usize::try_from(offset).ok()?, bytes),
            Backing::Given(given) => given.read(offset, bytes).then_some(()),
        }
    }

    /// Copies into the memory. `None`, with nothing written, unless the whole range is
    /// inside it and may be written.
    pub(crate) fn write(&self, offset: u64, bytes: &[u8]) -> Option<()> {
        if !self.inside(offset, bytes.len() as u64) {
            return None;
        }
        match &self.backing {
            Backing::Own(mapping) => mapping.write(usize::try_from(offset).ok()?, bytes),
            Backing::Given(given) => given.write(offset, bytes).then_some(()),
        }
    }

    /// `memory.copy`: checks both ranges before touching memory, then copies with overlap
    /// handled when `self` and `src_mem` are the same memory.
    pub(crate) fn copy_from(&self, dst: u64, src_mem: &MemoryData, src: u64, len: u64) -> bool {
        if !src_mem.inside(src, len) || !self.inside(dst, len) {
            return false;
        }
        if len == 0 {
            return true;
        }
        if let (Backing::Own(to), Backing::Own(from)) = (&self.backing, &src_mem.backing) {
            let (Ok(dst), Ok(src), Ok(len)) =
                (usize::try_from(dst), usize::try_from(src), usize::try_from(len))
            else {
                return false;
            };
            return to.copy_from(dst, from, src, len).is_some();
        }
        if let (Backing::Given(given), true) = (&self.backing, std::ptr::eq(self, src_mem)) {
            return given.copy_within(dst, src, len);
        }
        // Two memories of which one is the embedder's: through a buffer, a piece at a time.
        let mut buffer = vec![0u8; usize::try_from(len.min(PAGE_SIZE)).unwrap_or(0)];
        let mut done = 0u64;
        while done < len {
            let left = usize::try_from(len.saturating_sub(done)).unwrap_or(usize::MAX);
            let piece = left.min(buffer.len());
            let Some(piece) = buffer.get_mut(..piece) else { return false };
            let (from, to) = (src.saturating_add(done), dst.saturating_add(done));
            if src_mem.read(from, piece).is_none() || self.write(to, piece).is_none() {
                return false;
            }
            done = done.saturating_add(piece.len() as u64);
        }
        true
    }

    /// `memory.fill`: checks the range before touching memory, then fills with `byte`.
    pub(crate) fn fill(&self, dst: u64, byte: u8, len: u64) -> bool {
        if !self.inside(dst, len) {
            return false;
        }
        if len == 0 {
            return true;
        }
        match &self.backing {
            Backing::Own(mapping) => {
                let (Ok(dst), Ok(len)) = (usize::try_from(dst), usize::try_from(len)) else {
                    return false;
                };
                mapping.fill(dst, byte, len).is_some()
            }
            Backing::Given(given) => given.fill(dst, byte, len),
        }
    }

    /// `memory.init`: checks both ranges before touching memory, then copies from `data`.
    pub(crate) fn init(&self, dst: u64, data: &[u8], src: u32, len: u32) -> bool {
        let Some(src_end) = u64::from(src).checked_add(u64::from(len)) else {
            return false;
        };
        if src_end > u64::try_from(data.len()).unwrap_or(u64::MAX)
            || !self.inside(dst, u64::from(len))
        {
            return false;
        }
        if len == 0 {
            return true;
        }
        let (Ok(src), Ok(end)) = (usize::try_from(src), usize::try_from(src_end)) else {
            return false;
        };
        let Some(slice) = data.get(src..end) else {
            return false;
        };
        self.write(dst, slice).is_some()
    }
}

impl Drop for MemoryData {
    fn drop(&mut self) {
        registry::unregister_memory(self.base, self.span);
    }
}

/// A handle to a memory of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Memory(pub(crate) Handle);

impl Memory {
    /// A new memory, zeroed, of the type's minimum, from the store's provider if it has
    /// one. A minimum that the engine's reservation for a memory cannot hold is
    /// [`Error::Resource`].
    pub fn new(store: &Store, ty: MemoryType) -> Result<Self, Error> {
        let plan = store.engine().compiler().memory_plan();
        let data = Arc::new(MemoryData::new(&ty, plan, store.memory_provider())?);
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
