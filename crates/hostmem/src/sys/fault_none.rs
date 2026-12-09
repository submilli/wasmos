//! Hosts without the fault repair of `fault.rs`: no host file can be mapped there, so there is
//! nothing to register and nothing to repair.

use std::io;
use std::ptr::NonNull;

/// Marks the calling thread as inside a data access of this crate. Nothing reads it here.
#[derive(Debug)]
pub(crate) struct AccessScope;

impl AccessScope {
    pub(crate) const fn enter() -> Self {
        Self
    }

    pub(crate) const fn repaired() -> usize {
        0
    }
}

/// Never constructed: [`FaultSlot::register`] always refuses.
#[derive(Debug)]
pub(crate) struct FaultSlot;

impl FaultSlot {
    /// # Safety
    ///
    /// None: nothing is registered.
    pub(super) unsafe fn register(
        _start: NonNull<u8>,
        _table: NonNull<u8>,
        _table_len: usize,
        _shift: usize,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "host files are mapped on Linux and macOS only",
        ))
    }

    pub(crate) const fn take_repairs(&self) -> usize {
        0
    }

    pub(crate) const fn has_repairs(&self) -> bool {
        false
    }
}
