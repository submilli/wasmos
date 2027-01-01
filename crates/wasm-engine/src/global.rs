//! A global: one cell (`docs/wasm-engine.md` §3.3).

use std::sync::{Arc, Weak};

use wasmos_wasm_compile::GlobalType;

use crate::context::Pair;
use crate::error::Error;
use crate::instance::InstanceData;
use crate::store::{Handle, Store};
use crate::val::Val;

/// A global of a store.
pub(crate) struct GlobalData {
    ty: GlobalType,
    cell: Cell,
}

/// Where a global's value is.
enum Cell {
    /// The embedder made the global; the cell is its own.
    Own(Box<Pair>),
    /// An instance defines the global; the cell is in its context. The store keeps the
    /// instance for as long as it keeps this, so the reference is weak only to make no
    /// cycle.
    Inline {
        instance: Weak<InstanceData>,
        offset: i32,
    },
}

impl GlobalData {
    pub(crate) fn own(ty: GlobalType, [lo, hi]: [u64; 2]) -> Self {
        let cell = Box::new(Pair::default());
        let [w0, w1] = &cell.0;
        w0.store(lo, std::sync::atomic::Ordering::Release);
        w1.store(hi, std::sync::atomic::Ordering::Release);
        Self { ty, cell: Cell::Own(cell) }
    }

    pub(crate) fn inline(ty: GlobalType, instance: &Arc<InstanceData>, offset: i32) -> Self {
        Self { ty, cell: Cell::Inline { instance: Arc::downgrade(instance), offset } }
    }

    pub(crate) fn ty(&self) -> GlobalType {
        self.ty
    }

    /// The address of the cell, which an instance that imports the global is given.
    pub(crate) fn address(&self) -> Option<usize> {
        match &self.cell {
            Cell::Own(cell) => Some(std::ptr::from_ref::<Pair>(cell) as usize),
            Cell::Inline { instance, offset } => instance.upgrade()?.context().address_of(*offset),
        }
    }

    pub(crate) fn get_cell(&self) -> Option<[u64; 2]> {
        match &self.cell {
            Cell::Own(cell) => {
                let [w0, w1] = &cell.0;
                Some([
                    w0.load(std::sync::atomic::Ordering::Acquire),
                    w1.load(std::sync::atomic::Ordering::Acquire),
                ])
            }
            Cell::Inline { instance, offset } => instance.upgrade()?.context().get_pair(*offset),
        }
    }

    pub(crate) fn set_cell(&self, [lo, hi]: [u64; 2]) -> Option<()> {
        match &self.cell {
            Cell::Own(cell) => {
                let [w0, w1] = &cell.0;
                w0.store(lo, std::sync::atomic::Ordering::Release);
                w1.store(hi, std::sync::atomic::Ordering::Release);
                Some(())
            }
            Cell::Inline { instance, offset } => {
                instance.upgrade()?.context().set_pair(*offset, [lo, hi])
            }
        }
    }
}

/// A handle to a global of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Global(pub(crate) Handle);

impl Global {
    /// A new global with a value of its type.
    pub fn new(store: &Store, ty: GlobalType, value: Val) -> Result<Self, Error> {
        if value.ty() != ty.content {
            return Err(Error::Arguments(format!("a {} for a global of {}", value.ty(), ty.content)));
        }
        let cell = value.to_cell_in(store)?;
        store.add_global(Arc::new(GlobalData::own(ty, cell))).map(Self)
    }

    /// The type of the global.
    pub fn ty(&self, store: &Store) -> Result<GlobalType, Error> {
        Ok(store.global(self.0)?.ty())
    }

    /// The value.
    pub fn get(&self, store: &Store) -> Result<Val, Error> {
        let data = store.global(self.0)?;
        let cell = data.get_cell().ok_or(Error::Internal("a global without its instance"))?;
        Val::from_cell_in(store, data.ty().content, cell)
    }

    /// Changes the value of a mutable global.
    pub fn set(&self, store: &Store, value: Val) -> Result<(), Error> {
        let data = store.global(self.0)?;
        let ty = data.ty();
        if !ty.mutable {
            return Err(Error::Arguments("the global is immutable".to_string()));
        }
        if value.ty() != ty.content {
            return Err(Error::Arguments(format!("a {} for a global of {}", value.ty(), ty.content)));
        }
        let cell = value.to_cell_in(store)?;
        data.set_cell(cell).ok_or(Error::Internal("a global without its instance"))
    }
}
