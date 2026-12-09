//! Non-owning handles to shared objects, and objects charged as stored data: what a System V
//! segment needs (`docs/arch.md` §11.1; `docs/arch-plan.md` M6-10).
//!
//! A segment marked for removal is gone once its last attachment is: the IPC table then holds
//! only a [`WeakSharedObjectRef`], so the object, its host pages and its budget charge go with
//! the last VMA that maps it.

#![forbid(unsafe_code)]

use std::sync::{Arc, Weak};

use wasmos_abi::Errno;

use super::{SharedMemObject, SharedObjectRef, SharedObjectTable};
use crate::budget::MemoryBudget;
use crate::mm::is_page_aligned;

/// A [`SharedObjectRef`] that does not keep the object alive.
#[derive(Clone, Debug)]
pub struct WeakSharedObjectRef(Weak<SharedMemObject>);

impl WeakSharedObjectRef {
    /// The object, if anything still holds it.
    #[must_use]
    pub fn upgrade(&self) -> Option<SharedObjectRef> {
        self.0.upgrade().map(SharedObjectRef)
    }

    /// Strong references left: the number of VMAs and other owners of the object.
    #[must_use]
    pub fn strong_count(&self) -> usize {
        self.0.strong_count()
    }
}

impl SharedObjectRef {
    /// A handle to this object that does not keep it alive.
    #[must_use]
    pub fn downgrade(&self) -> WeakSharedObjectRef {
        WeakSharedObjectRef(Arc::downgrade(&self.0))
    }
}

impl SharedObjectTable {
    /// Creates a zero-filled object of `size` bytes charged to `budget` as stored data
    /// (`MemoryBudget::try_reserve`): a budget that cannot hold it answers `ENOMEM` and never
    /// ends the OS (`docs/arch.md` §6.4).
    pub fn create_stored(&self, size: u64, budget: &Arc<MemoryBudget>) -> Result<SharedObjectRef, Errno> {
        if size == 0 || !is_page_aligned(size) {
            return Err(Errno::Einval);
        }
        let guard = budget.try_reserve(size)?;
        let backing = self.provider.create(size)?;
        Ok(self.wrap_backing(size, backing, Some(guard)))
    }
}
