//! Publishing code: from the bytes the compiler made to memory that can be executed
//! (`docs/wasm-engine.md` §5.3).

use std::sync::Arc;

use wasmos_wasm_compile::{Code, TrapSite};

use crate::error::Error;
use crate::libcalls;
use crate::registry;
use crate::sys::{self, Mapping};

/// Code at an address, executable and registered with the fault handler. Dropping it
/// unmaps it, so whoever holds an address into it has to hold this too.
pub(crate) struct CodeMemory {
    mapping: Mapping,
    len: usize,
}

impl CodeMemory {
    /// Copies the code into new memory, writes the addresses of the libcalls it names,
    /// makes it executable and tells the fault handler where its trap sites are.
    pub(crate) fn publish(code: &Code) -> Result<Self, Error> {
        let len = code.text.len();
        let pages = sys::round_to_pages(len.max(1)).ok_or(Error::Internal("code too large"))?;
        let mapping = Mapping::reserve(pages)?;
        mapping.grow_accessible(pages)?;
        let fits = Error::Internal("a libcall site outside the code");
        mapping.write(0, &code.text).ok_or(Error::Internal("code outside its mapping"))?;
        for site in &code.libcalls {
            let offset = usize::try_from(site.offset).map_err(|_| Error::Internal("offset"))?;
            if offset.checked_add(8).is_none_or(|end| end > len) {
                return Err(fits);
            }
            let address = libcalls::address(site.libcall) as u64;
            mapping.write(offset, &address.to_le_bytes()).ok_or(Error::Internal("libcall"))?;
        }
        mapping.make_executable()?;
        let traps: Arc<[TrapSite]> = code.traps.as_slice().into();
        registry::register_code(mapping.base(), len, traps);
        Ok(Self { mapping, len })
    }

    /// The address of the byte at `offset` of the code.
    pub(crate) fn address(&self, offset: u32) -> Option<usize> {
        let offset = usize::try_from(offset).ok().filter(|offset| *offset < self.len)?;
        self.mapping.base().checked_add(offset)
    }
}

impl Drop for CodeMemory {
    fn drop(&mut self) {
        registry::unregister_code(self.mapping.base(), self.len);
    }
}
