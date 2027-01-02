//! A global: one cell (`docs/wasm-engine.md` §3.3).

use std::sync::{Arc, Weak};

use wasmos_wasm_compile::{CompileError, GlobalType, ValType};

use crate::cells::Cells;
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
    /// The global is thread-scoped: each thread of the store has a cell, at this place of
    /// its block (`docs/wasm-engine.md` §3.8).
    Scoped(u32),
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

    pub(crate) fn scoped(ty: GlobalType, slot: u32) -> Self {
        Self { ty, cell: Cell::Scoped(slot) }
    }

    pub(crate) fn ty(&self) -> GlobalType {
        self.ty
    }

    /// The place of a thread-scoped global in a thread's block, or `None` for a global
    /// that has one cell.
    pub(crate) fn slot(&self) -> Option<u32> {
        match &self.cell {
            Cell::Scoped(slot) => Some(*slot),
            Cell::Own(_) | Cell::Inline { .. } => None,
        }
    }

    /// What an instance that imports the global is given for it: the address of its
    /// cell, or for a thread-scoped one how far its cell is into a thread's block.
    pub(crate) fn address(&self) -> Option<u64> {
        match &self.cell {
            Cell::Own(cell) => Some(std::ptr::from_ref::<Pair>(cell) as u64),
            Cell::Inline { instance, offset } => {
                Some(instance.upgrade()?.context().address_of(*offset)? as u64)
            }
            Cell::Scoped(slot) => Some(Cells::offset(*slot)),
        }
    }

    /// The value; of a thread-scoped global, the one a new thread starts with.
    pub(crate) fn get_cell(&self, store: &Store) -> Option<[u64; 2]> {
        match &self.cell {
            Cell::Scoped(slot) => store.scoped_initial(*slot),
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

    pub(crate) fn set_cell(&self, store: &Store, [lo, hi]: [u64; 2]) -> Option<()> {
        match &self.cell {
            Cell::Scoped(slot) => store.set_scoped_initial(*slot, [lo, hi]),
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

/// Where every thread of a store has its value of one thread-scoped global of numbers
/// ([`Global::thread_cell`]). The value is two 64-bit words: a number of up to 64 bits is
/// the low bits of the first, and a vector is both, low half first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadCell {
    /// The store the global is of.
    pub(crate) store: u64,
    pub(crate) slot: u32,
}

/// A handle to a global of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Global(pub(crate) Handle);

impl Global {
    /// A new global with a value of its type.
    pub fn new(store: &Store, ty: GlobalType, value: Val) -> Result<Self, Error> {
        if ty.content.is_exception() {
            return Err(Error::Compile(CompileError::ExceptionEscapes("a global")));
        }
        if value.ty() != ty.content {
            return Err(Error::Arguments(format!("a {} for a global of {}", value.ty(), ty.content)));
        }
        let cell = value.to_cell_in(store)?;
        store.add_global(Arc::new(GlobalData::own(ty, cell))).map(Self)
    }

    /// A new thread-scoped global: every thread of the store has a value of its own, which
    /// starts as `value` (`docs/wasm-engine.md` §3.8). Only a module that names the import
    /// as thread-scoped can import it.
    pub fn new_thread_scoped(store: &Store, ty: GlobalType, value: Val) -> Result<Self, Error> {
        if value.ty() != ty.content || !ty.mutable {
            let why = format!("a {} for a thread-scoped global of {}", value.ty(), ty.content);
            return Err(Error::Arguments(why));
        }
        let slot = store.add_scoped(value.to_cell_in(store)?)?;
        store.add_global(Arc::new(GlobalData::scoped(ty, slot))).map(Self)
    }

    /// The cell of a thread-scoped global of numbers: what a thread's value of it is read
    /// and written through with no lookup ([`Thread::cell`](crate::Thread::cell)), for an
    /// embedder that does so often. `None` for a global that is not thread-scoped, or that
    /// holds references, whose bits are not an embedder's to write.
    pub fn thread_cell(&self, store: &Store) -> Result<Option<ThreadCell>, Error> {
        let data = store.global(self.0)?;
        let numbers = matches!(
            data.ty().content,
            ValType::I32 | ValType::I64 | ValType::F32 | ValType::F64 | ValType::V128
        );
        Ok(data.slot().filter(|_| numbers).map(|slot| ThreadCell { store: store.id(), slot }))
    }

    /// Whether each thread of the store has a value of its own for the global.
    pub fn is_thread_scoped(&self, store: &Store) -> Result<bool, Error> {
        Ok(store.global(self.0)?.slot().is_some())
    }

    /// The type of the global.
    pub fn ty(&self, store: &Store) -> Result<GlobalType, Error> {
        Ok(store.global(self.0)?.ty())
    }

    /// The value. For a thread-scoped global, the value a new thread starts with; a
    /// thread's own is [`Thread::global`](crate::Thread::global).
    pub fn get(&self, store: &Store) -> Result<Val, Error> {
        let data = store.global(self.0)?;
        let cell = data.get_cell(store).ok_or(Error::Internal("a global without its instance"))?;
        Val::from_cell_in(store, data.ty().content, cell)
    }

    /// Changes the value of a mutable global. For a thread-scoped global, the value a
    /// thread made from now on starts with.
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
        data.set_cell(store, cell).ok_or(Error::Internal("a global without its instance"))
    }
}
