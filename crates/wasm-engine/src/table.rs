//! A table of references (`docs/wasm-engine.md` §3.3).
//!
//! A table reserves virtual address space up to its maximum (capped at [`MAX_ELEMENTS`]) so
//! that its base address never moves when it grows. Growing commits more pages, fills the new
//! slots, and publishes the new length atomically.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use wasmos_wasm_compile::{AddrType, CompileError, Limits, RefType, TableType};

use crate::error::Error;
use crate::provider::{Allocation, Ledger};
use crate::store::{Handle, Store};
use crate::sys::{self, Mapping};
use crate::val::Val;

/// The most elements one table can hold in this engine.
const MAX_ELEMENTS: u64 = 10_000_000;

/// A table of a store. An element is a 64-bit reference word (a function record address for
/// `funcref`, an opaque word for `externref`, or 0 for null).
pub(crate) struct TableData {
    /// Reserved address space for `max * 8` bytes, rounded up to host pages. `None` when
    /// `max == 0`.
    mapping: Option<Mapping>,
    /// The number of elements. Compiled code reads it through its address.
    length: AtomicU64,
    /// The most elements this table can grow to: `declared_max` capped at `MAX_ELEMENTS`.
    max: u64,
    /// The maximum the table was declared with.
    declared_max: Option<u64>,
    /// The element reference type.
    element: RefType,
    /// The type of its indices.
    addr: AddrType,
    /// Taken to grow.
    growing: Mutex<()>,
    /// Who is asked before the table grows, and what it allowed for the table as it was
    /// made and for its growth.
    ledger: Arc<Ledger>,
    allowed: [AtomicU64; 2],
}

impl Drop for TableData {
    fn drop(&mut self) {
        let [made, grown] = &self.allowed;
        self.ledger.release(Allocation::Table, made.load(Ordering::Acquire));
        self.ledger.release(Allocation::TableGrowth, grown.load(Ordering::Acquire));
    }
}

impl TableData {
    /// A table of `ty` with every element `init`, if the store's limiter allows it.
    pub(crate) fn new(ty: &TableType, init: u64, ledger: &Arc<Ledger>) -> Result<Self, Error> {
        let Limits { min, max } = ty.limits;
        let addr_max = ty.max_elements();
        if min > addr_max || max.is_some_and(|max| min > max || max > addr_max) {
            return Err(Error::Arguments("a table larger than its maximum".to_string()));
        }
        if min > MAX_ELEMENTS {
            let why = format!("a table of {min} elements exceeds limit {MAX_ELEMENTS}");
            return Err(Error::Resource(std::io::Error::new(std::io::ErrorKind::OutOfMemory, why)));
        }
        let charge = ledger.charge(Allocation::Table, min.saturating_mul(8))?;
        let effective_max = max.unwrap_or(MAX_ELEMENTS).min(MAX_ELEMENTS);
        let mapping = if effective_max == 0 {
            None
        } else {
            let too_large = || Error::Internal("a table reservation the host cannot address");
            let reserve = effective_max
                .checked_mul(8)
                .and_then(|bytes| usize::try_from(bytes).ok())
                .and_then(sys::round_to_pages)
                .ok_or_else(too_large)?;
            let mapping = Mapping::reserve(reserve)?;
            if min > 0 {
                let commit = min
                    .checked_mul(8)
                    .and_then(|bytes| usize::try_from(bytes).ok())
                    .and_then(sys::round_to_pages)
                    .ok_or_else(too_large)?;
                mapping.grow_accessible(commit)?;
                if init != 0 {
                    for index in 0..min {
                        let offset = usize::try_from(index)
                            .ok()
                            .and_then(|i| i.checked_mul(8))
                            .ok_or_else(too_large)?;
                        mapping.store_u64(offset, init).ok_or_else(too_large)?;
                    }
                }
            }
            Some(mapping)
        };
        charge.keep();
        Ok(Self {
            mapping,
            length: AtomicU64::new(min),
            max: effective_max,
            declared_max: max,
            element: ty.element,
            addr: ty.addr,
            growing: Mutex::new(()),
            ledger: Arc::clone(ledger),
            allowed: [AtomicU64::new(min.saturating_mul(8)), AtomicU64::new(0)],
        })
    }

    /// The address of element 0. Never moves.
    pub(crate) fn base(&self) -> usize {
        self.mapping.as_ref().map_or(8, Mapping::base)
    }

    /// The address of the word that holds the number of elements.
    pub(crate) fn length_address(&self) -> usize {
        self.length.as_ptr() as usize
    }

    /// The number of elements.
    pub(crate) fn len(&self) -> u64 {
        self.length.load(Ordering::Acquire)
    }

    pub(crate) fn ty(&self) -> TableType {
        TableType {
            element: self.element,
            limits: Limits { min: self.len(), max: self.declared_max },
            addr: self.addr,
        }
    }

    /// The raw reference word in element `index`, 0 for null.
    pub(crate) fn get(&self, index: u64) -> Option<u64> {
        if index >= self.len() {
            return None;
        }
        let offset = usize::try_from(index).ok()?.checked_mul(8)?;
        self.mapping.as_ref()?.load_u64(offset)
    }

    /// Puts a raw reference word, or 0 for null, into element `index`.
    pub(crate) fn set(&self, index: u64, value: u64) -> Option<()> {
        if index >= self.len() {
            return None;
        }
        let offset = usize::try_from(index).ok()?.checked_mul(8)?;
        self.mapping.as_ref()?.store_u64(offset, value)
    }

    /// Grows the table by `delta` elements initialized to `init`, returning the old size, or
    /// `None` if it cannot grow that far.
    pub(crate) fn grow(&self, delta: u64, init: u64) -> Option<u64> {
        let _growing = self.growing.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.len();
        let new = old.checked_add(delta).filter(|new| *new <= self.max)?;
        if delta > 0 {
            let asked = delta.saturating_mul(8);
            let charge = self.ledger.charge(Allocation::TableGrowth, asked).ok()?;
            let mapping = self.mapping.as_ref()?;
            let bytes = new.checked_mul(8).and_then(|b| usize::try_from(b).ok())?;
            let committed = sys::round_to_pages(bytes)?;
            mapping.grow_accessible(committed).ok()?;
            if init != 0 {
                for index in old..new {
                    let offset = usize::try_from(index).ok()?.checked_mul(8)?;
                    mapping.store_u64(offset, init)?;
                }
            }
            self.length.store(new, Ordering::Release);
            charge.keep();
            if let Some(grown) = self.allowed.get(1) {
                grown.fetch_add(asked, Ordering::AcqRel);
            }
        }
        Some(old)
    }

    /// `table.fill`: checks bounds before writing anything.
    pub(crate) fn fill(&self, dst: u64, value: u64, len: u64) -> bool {
        if !dst.checked_add(len).is_some_and(|end| end <= self.len()) {
            return false;
        }
        for i in 0..len {
            if self.set(dst.saturating_add(i), value).is_none() {
                return false;
            }
        }
        true
    }

    /// `table.copy`: checks both bounds before writing anything, and handles overlap when
    /// copying within the same table.
    pub(crate) fn copy(&self, dst: u64, src_table: &TableData, src: u64, len: u64) -> bool {
        if !dst.checked_add(len).is_some_and(|end| end <= self.len())
            || !src.checked_add(len).is_some_and(|end| end <= src_table.len())
        {
            return false;
        }
        if std::ptr::eq(self, src_table) && dst > src {
            let mut remaining = len;
            while remaining > 0 {
                remaining = remaining.saturating_sub(1);
                let Some(val) = src_table.get(src.saturating_add(remaining)) else {
                    return false;
                };
                if self.set(dst.saturating_add(remaining), val).is_none() {
                    return false;
                }
            }
        } else {
            for i in 0..len {
                let Some(val) = src_table.get(src.saturating_add(i)) else {
                    return false;
                };
                if self.set(dst.saturating_add(i), val).is_none() {
                    return false;
                }
            }
        }
        true
    }

    /// `table.init`: checks both bounds before writing anything.
    pub(crate) fn init(&self, dst: u64, elems: &[u64], src: u32, len: u32) -> bool {
        let Some(src_end) = u64::from(src).checked_add(u64::from(len)) else {
            return false;
        };
        if src_end > u64::try_from(elems.len()).unwrap_or(u64::MAX)
            || !dst.checked_add(u64::from(len)).is_some_and(|end| end <= self.len())
        {
            return false;
        }
        if len == 0 {
            return true;
        }
        let (Ok(src), Ok(end)) = (usize::try_from(src), usize::try_from(src_end)) else {
            return false;
        };
        let Some(slice) = elems.get(src..end) else {
            return false;
        };
        for (i, &val) in slice.iter().enumerate() {
            let Some(i) = u64::try_from(i).ok() else {
                return false;
            };
            if self.set(dst.saturating_add(i), val).is_none() {
                return false;
            }
        }
        true
    }
}

impl TableData {
    /// `table.init` from a list of what `reference` makes a reference of, with no list of
    /// the references in between. Checks the bounds before writing anything; `None` if
    /// something of the list has no reference.
    pub(crate) fn init_with<T: Copy>(
        &self,
        dst: u64,
        items: &[T],
        reference: impl Fn(T) -> Option<u64>,
    ) -> Option<bool> {
        let len = u64::try_from(items.len()).ok()?;
        if !dst.checked_add(len).is_some_and(|end| end <= self.len()) {
            return Some(false);
        }
        let Some(mapping) = self.mapping.as_ref() else {
            return Some(items.is_empty());
        };
        let offset = usize::try_from(dst).ok()?.checked_mul(8)?;
        mapping.store_words(offset, items, reference)?;
        Some(true)
    }
}

/// A handle to a table of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Table(pub(crate) Handle);

impl Table {
    /// A new table of the type's minimum, every element initialized to `init`.
    pub fn new(store: &Store, ty: TableType, init: Val) -> Result<Self, Error> {
        if ty.element == RefType::ExnRef {
            return Err(Error::Compile(CompileError::ExceptionEscapes("a table")));
        }
        if init.ty() != ty.element.val_type() {
            return Err(Error::Arguments(format!(
                "a {} for a table of {}",
                init.ty(),
                ty.element
            )));
        }
        let bits = init.to_bits_in(store)?;
        store.add_table(Arc::new(TableData::new(&ty, bits, store.ledger())?)).map(Self)
    }

    /// The type of the table as it is now.
    pub fn ty(&self, store: &Store) -> Result<TableType, Error> {
        Ok(store.table(self.0)?.ty())
    }

    /// The number of elements.
    pub fn size(&self, store: &Store) -> Result<u64, Error> {
        Ok(store.table(self.0)?.len())
    }

    /// The element at `index`.
    pub fn get(&self, store: &Store, index: u64) -> Result<Val, Error> {
        let outside = || Error::Arguments("an element outside the table".to_string());
        let data = store.table(self.0)?;
        let bits = data.get(index).ok_or_else(outside)?;
        Val::from_bits_in(store, data.ty().element.val_type(), bits)
    }

    /// Sets element `index` to `value`.
    pub fn set(&self, store: &Store, index: u64, value: Val) -> Result<(), Error> {
        let outside = || Error::Arguments("an element outside the table".to_string());
        let data = store.table(self.0)?;
        let element = data.ty().element;
        if value.ty() != element.val_type() {
            return Err(Error::Arguments(format!("a {} for a table of {element}", value.ty())));
        }
        let bits = value.to_bits_in(store)?;
        data.set(index, bits).ok_or_else(outside)
    }

    /// Sets the `len` elements from `index` on to `value`, or none of them if they are not
    /// all inside the table.
    pub fn fill(&self, store: &Store, index: u64, value: Val, len: u64) -> Result<(), Error> {
        let data = store.table(self.0)?;
        let element = data.ty().element;
        if value.ty() != element.val_type() {
            return Err(Error::Arguments(format!("a {} for a table of {element}", value.ty())));
        }
        let bits = value.to_bits_in(store)?;
        if data.fill(index, bits, len) {
            Ok(())
        } else {
            Err(Error::Arguments("elements outside the table".to_string()))
        }
    }

    /// Grows the table by `delta` elements initialized to `init`, returning the old size, or
    /// `None` if it cannot grow that far.
    pub fn grow(&self, store: &Store, delta: u64, init: Val) -> Result<Option<u64>, Error> {
        let data = store.table(self.0)?;
        let element = data.ty().element;
        if init.ty() != element.val_type() {
            return Err(Error::Arguments(format!("a {} for a table of {element}", init.ty())));
        }
        let bits = init.to_bits_in(store)?;
        Ok(data.grow(delta, bits))
    }
}
