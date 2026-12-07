//! Error type shared by every `hostmem` entry point.

use std::fmt;
use std::io;

use crate::access::{Access, PageState};

/// Why a `hostmem` operation was refused or failed.
///
/// Every variant except [`HostMemError::Host`] is a range or state check that failed before any
/// host call was made, so the reservation is unchanged.
#[derive(Debug)]
pub enum HostMemError {
    /// The requested reservation geometry is not representable.
    InvalidSpec(&'static str),
    /// `offset` or `len` is not a multiple of the reservation's page size.
    Unaligned {
        offset: usize,
        len: usize,
        page_size: usize,
    },
    /// `[offset, offset + len)` overflows or does not lie inside the reservation.
    OutOfRange {
        offset: usize,
        len: usize,
        size: usize,
    },
    /// `[offset, offset + len)` overflows or does not lie inside the shared object.
    ObjectOutOfRange {
        offset: usize,
        len: usize,
        size: usize,
    },
    /// `SharedObject::grow` was asked to shrink a shared object (`docs/arch.md` I10, §11.4).
    CannotShrink {
        current: usize,
        requested: usize,
    },
    /// `commit` or `map_shared` found a page that is already backed (at byte `offset`).
    AlreadyCommitted { offset: usize },
    /// `protect` found a page that is not backed (at byte `offset`).
    NotCommitted { offset: usize },
    /// `unmap_shared` found a page that does not map a shared object (at byte `offset`).
    NotMapped { offset: usize },
    /// An atomic word operation at `offset` is not aligned to the `align`-byte word size.
    MisalignedAtomic { offset: usize, align: usize },
    /// `check_access` found a page without the required access. `offset` is the first byte of
    /// the checked range that lacks it.
    AccessDenied {
        offset: usize,
        required: Access,
        actual: PageState,
    },
    /// `check_exec` found a page the guest may not execute, or `set_exec` a page that cannot
    /// be made executable because it is not readable. `offset` is the first such byte.
    NotExecutable { offset: usize },
    /// The host refused the operation (for example `ENOMEM` from `mmap` or `mprotect`).
    Host {
        op: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for HostMemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec(why) => write!(f, "invalid reservation spec: {why}"),
            Self::Unaligned {
                offset,
                len,
                page_size,
            } => write!(
                f,
                "range (offset {offset:#x}, len {len:#x}) is not aligned to the {page_size:#x}-byte page"
            ),
            Self::OutOfRange { offset, len, size } => write!(
                f,
                "range (offset {offset:#x}, len {len:#x}) is outside the {size:#x}-byte reservation"
            ),
            Self::ObjectOutOfRange { offset, len, size } => write!(
                f,
                "range (offset {offset:#x}, len {len:#x}) is outside the {size:#x}-byte shared object"
            ),
            Self::CannotShrink { current, requested } => write!(
                f,
                "shared object cannot shrink from {current:#x} to {requested:#x} bytes"
            ),
            Self::AlreadyCommitted { offset } => {
                write!(f, "page at offset {offset:#x} is already committed")
            }
            Self::NotCommitted { offset } => {
                write!(f, "page at offset {offset:#x} is not committed")
            }
            Self::NotMapped { offset } => {
                write!(f, "page at offset {offset:#x} does not map a shared object")
            }
            Self::MisalignedAtomic { offset, align } => {
                write!(f, "atomic access at offset {offset:#x} is not aligned to {align} bytes")
            }
            Self::AccessDenied {
                offset,
                required,
                actual,
            } => write!(
                f,
                "offset {offset:#x} requires {required:?} access but the page is {actual:?}"
            ),
            Self::NotExecutable { offset } => {
                write!(f, "offset {offset:#x} is not on an executable page")
            }
            Self::Host { op, source } => write!(f, "host {op} failed: {source}"),
        }
    }
}

impl std::error::Error for HostMemError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host { source, .. } => Some(source),
            _ => None,
        }
    }
}
