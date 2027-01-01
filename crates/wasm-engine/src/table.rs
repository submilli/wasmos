//! A table of function references (`docs/wasm-engine.md` §3.3).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use wasmos_wasm_compile::{AddrType, Limits, TableType};

use crate::error::Error;
use crate::func::Func;
use crate::store::{Handle, Store};

/// The most elements a table can have: what the validator allows a module to declare.
const MAX_ELEMENTS: u64 = 10_000_000;

/// A table of a store. An element is the address of a function's record, or 0 for none.
pub(crate) struct TableData {
    elements: Box<[AtomicU64]>,
    /// The number of elements. Compiled code reads it through its address.
    length: AtomicU64,
    declared_max: Option<u64>,
    /// The type of its indices.
    addr: AddrType,
}

impl TableData {
    pub(crate) fn new(ty: &TableType) -> Result<Self, Error> {
        let Limits { min, max } = ty.limits;
        if min > MAX_ELEMENTS || max.is_some_and(|max| min > max) {
            return Err(Error::Arguments("a table larger than a table can be".to_string()));
        }
        let elements: Box<[AtomicU64]> = (0..min).map(|_| AtomicU64::new(0)).collect();
        Ok(Self { elements, length: AtomicU64::new(min), declared_max: max, addr: ty.addr })
    }

    /// The address of element 0.
    pub(crate) fn base(&self) -> usize {
        self.elements.as_ptr() as usize
    }

    /// The address of the word that holds the number of elements.
    pub(crate) fn length_address(&self) -> usize {
        self.length.as_ptr() as usize
    }

    /// The number of elements.
    pub(crate) fn len(&self) -> u64 {
        u64::try_from(self.elements.len()).unwrap_or(u64::MAX)
    }

    pub(crate) fn ty(&self) -> TableType {
        TableType { limits: Limits { min: self.len(), max: self.declared_max }, addr: self.addr }
    }

    /// The record address in element `index`, 0 for none.
    pub(crate) fn get(&self, index: u64) -> Option<usize> {
        let element = self.elements.get(usize::try_from(index).ok()?)?;
        usize::try_from(element.load(Ordering::Acquire)).ok()
    }

    /// Puts a record address, or 0, into element `index`.
    pub(crate) fn set(&self, index: u64, record: usize) -> Option<()> {
        let element = self.elements.get(usize::try_from(index).ok()?)?;
        element.store(u64::try_from(record).ok()?, Ordering::Release);
        Some(())
    }
}

/// A handle to a table of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Table(pub(crate) Handle);

impl Table {
    /// A new table of the type's minimum, every element empty.
    pub fn new(store: &Store, ty: TableType) -> Result<Self, Error> {
        store.add_table(Arc::new(TableData::new(&ty)?)).map(Self)
    }

    /// The type of the table as it is now.
    pub fn ty(&self, store: &Store) -> Result<TableType, Error> {
        Ok(store.table(self.0)?.ty())
    }

    /// The number of elements.
    pub fn size(&self, store: &Store) -> Result<u64, Error> {
        Ok(store.table(self.0)?.len())
    }

    /// The function in element `index`, if there is one.
    pub fn get(&self, store: &Store, index: u64) -> Result<Option<Func>, Error> {
        let outside = || Error::Arguments("an element outside the table".to_string());
        let record = store.table(self.0)?.get(index).ok_or_else(outside)?;
        if record == 0 {
            return Ok(None);
        }
        if let Some(handle) = store.func_by_record(record) {
            return Ok(Some(Func(handle)));
        }
        // A function an instance put there, which nothing has asked for a handle to yet.
        let instance = store
            .instance_with_record(record)
            .ok_or(Error::Internal("a table element that is no function of the store"))?;
        instance.func_at_record(store, record).map(Some)
    }

    /// Puts a function, or nothing, into element `index`.
    pub fn set(&self, store: &Store, index: u64, func: Option<Func>) -> Result<(), Error> {
        let outside = || Error::Arguments("an element outside the table".to_string());
        let record = match func {
            Some(func) => store.func(func.0)?.record,
            None => 0,
        };
        store.table(self.0)?.set(index, record).ok_or_else(outside)
    }
}
