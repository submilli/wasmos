//! Publishing code: from the bytes the compiler made to memory that can be executed
//! (`docs/wasm-engine.md` §5.3).

use std::sync::Arc;

use wasmos_wasm_compile::{Code, LibcallSite};

use crate::error::Error;
use crate::libcalls;
use crate::registry::{self, CodeInfo};
use crate::sys::{self, Mapping};

/// Code at an address, executable and registered with the fault handler. Dropping it
/// unmaps it, so whoever holds an address into it has to hold this too.
pub(crate) struct CodeMemory {
    mapping: Mapping,
    len: usize,
}

/// Writes the addresses of the libcalls the code names.
fn write_libcalls(mapping: &Mapping, len: usize, sites: &[LibcallSite]) -> Result<(), Error> {
    for site in sites {
        let offset = usize::try_from(site.offset).map_err(|_| Error::Internal("offset"))?;
        if offset.checked_add(8).is_none_or(|end| end > len) {
            return Err(Error::Internal("a libcall site outside the code"));
        }
        let address = libcalls::address(site.libcall) as u64;
        mapping.write(offset, &address.to_le_bytes()).ok_or(Error::Internal("libcall"))?;
    }
    Ok(())
}

impl CodeMemory {
    /// Copies the code into new memory, writes the addresses of the libcalls it names,
    /// makes it executable and tells the fault handler what `info` says of it.
    pub(crate) fn publish(code: &Code, info: Arc<CodeInfo>) -> Result<Self, Error> {
        let len = code.text.len();
        let pages = sys::round_to_pages(len.max(1)).ok_or(Error::Internal("code too large"))?;
        let mapping = Mapping::reserve(pages)?;
        mapping.grow_accessible(pages)?;
        mapping.write(0, &code.text).ok_or(Error::Internal("code outside its mapping"))?;
        Self::finish(mapping, len, &code.libcalls, info)
    }

    /// Takes code that is in a mapping already, such as one of a file.
    pub(crate) fn adopt(
        mapping: Mapping,
        len: usize,
        libcalls: &[LibcallSite],
        info: Arc<CodeInfo>,
    ) -> Result<Self, Error> {
        if len > mapping.len() {
            return Err(Error::Internal("code outside its mapping"));
        }
        Self::finish(mapping, len, libcalls, info)
    }

    fn finish(
        mapping: Mapping,
        len: usize,
        libcalls: &[LibcallSite],
        info: Arc<CodeInfo>,
    ) -> Result<Self, Error> {
        write_libcalls(&mapping, len, libcalls)?;
        mapping.make_executable()?;
        registry::register_code(mapping.base(), len, info);
        Ok(Self { mapping, len })
    }

    /// How many bytes the code has.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The bytes of the code.
    pub(crate) fn text(&self) -> Option<Vec<u8>> {
        let mut text = vec![0; self.len];
        self.mapping.read(0, &mut text)?;
        Some(text)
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
