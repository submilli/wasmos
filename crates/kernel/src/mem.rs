//! Safe, copy-in / copy-out guest linear memory abstraction (`GuestMemory` & `VecGuestMem`).
//!
//! Upholds `docs/arch.md` §5.3 and Invariant I6 ("Kernel code never holds a reference into
//! guest memory. It copies in and copies out through `GuestMem`.") while inverting the dependency
//! between kernel syscall handlers and Wasmtime's `Memory` / `Caller`.

use wasmos_abi::{Errno, GuestAddr, PAGE_SIZE};

pub const MAX_CSTR_SCAN_BYTES: usize = 4_096;
pub const MAX_STR_VEC_LEN: usize = 4_096;

/// Abstract guest address-space accessor used by all kernel syscall and signal handlers.
pub trait GuestMemory {
    /// Current accessible byte length of the guest linear memory.
    fn mem_len(&self) -> u64;

    /// Copies `dst.len()` bytes starting at guest `addr` into `dst`, or returns `Errno::Efault`.
    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno>;

    /// Copies `src` into guest memory starting at `addr`, or returns `Errno::Efault`.
    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno>;

    /// Grows linear memory by `delta_pages` 64 KiB Wasm pages (`Errno::Enomem` on budget/cap failure).
    fn grow_pages(&mut self, delta_pages: u64) -> Result<(), Errno>;

    /// Validates `[addr, addr + len)` against `mem_len()` without allocating.
    fn validate_range(&self, addr: u64, len: u64) -> Result<u64, Errno> {
        GuestAddr::new(addr).validate_range(len, self.mem_len())
    }

    /// Allocates and reads `len` bytes from guest `addr` after bounds checking.
    fn read_bytes(&self, addr: u64, len: u64) -> Result<Vec<u8>, Errno> {
        let _ = self.validate_range(addr, len)?;
        let len_usize = usize::try_from(len).map_err(|_| Errno::Efault)?;
        let mut buf = vec![0_u8; len_usize];
        self.read_into(addr, &mut buf)?;
        Ok(buf)
    }

    /// Reads a fixed-size byte array `[u8; N]` from guest `addr`.
    fn read_array<const N: usize>(&self, addr: u64) -> Result<[u8; N], Errno>
    where
        Self: Sized,
    {
        let mut out = [0_u8; N];
        self.read_into(addr, &mut out)?;
        Ok(out)
    }

    fn read_u32(&self, addr: u64) -> Result<u32, Errno> {
        let mut out = [0_u8; 4];
        self.read_into(addr, &mut out)?;
        Ok(u32::from_le_bytes(out))
    }

    fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), Errno> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    fn read_i32(&self, addr: u64) -> Result<i32, Errno> {
        let mut out = [0_u8; 4];
        self.read_into(addr, &mut out)?;
        Ok(i32::from_le_bytes(out))
    }

    fn write_i32(&mut self, addr: u64, val: i32) -> Result<(), Errno> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    fn read_u64(&self, addr: u64) -> Result<u64, Errno> {
        let mut out = [0_u8; 8];
        self.read_into(addr, &mut out)?;
        Ok(u64::from_le_bytes(out))
    }

    fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), Errno> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    fn read_i64(&self, addr: u64) -> Result<i64, Errno> {
        let mut out = [0_u8; 8];
        self.read_into(addr, &mut out)?;
        Ok(i64::from_le_bytes(out))
    }

    fn write_i64(&mut self, addr: u64, val: i64) -> Result<(), Errno> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    /// Zeroes `[addr, addr + len)` in bounded chunks inside the current memory bounds.
    fn zero_range(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        if len == 0 {
            return Ok(());
        }
        let limit = self.mem_len();
        if addr >= limit {
            return Ok(());
        }
        let avail = limit.saturating_sub(addr);
        let to_zero = len.min(avail);
        let zeros = [0_u8; 4096];
        let mut cur = addr;
        let mut rem = to_zero;
        while rem > 0 {
            let step_u64 = rem.min(4096);
            let step = usize::try_from(step_u64).unwrap_or(0);
            if let Some(chunk) = zeros.get(..step) {
                self.write_bytes(cur, chunk)?;
            }
            cur = cur.saturating_add(step_u64);
            rem = rem.saturating_sub(step_u64);
        }
        Ok(())
    }

    /// Reads a NUL-terminated UTF-8 string (up to 4096 bytes) without holding a guest slice.
    fn read_cstr(&self, addr: u64) -> Result<String, Errno> {
        if addr == 0 {
            return Err(Errno::Efault);
        }
        let limit = self.mem_len();
        if addr >= limit {
            return Err(Errno::Efault);
        }
        let avail = usize::try_from(limit.saturating_sub(addr)).unwrap_or(MAX_CSTR_SCAN_BYTES);
        let scan_len = avail.min(MAX_CSTR_SCAN_BYTES);
        if scan_len == 0 {
            return Err(Errno::Efault);
        }
        let mut buf = vec![0_u8; scan_len];
        self.read_into(addr, &mut buf)?;
        let nul_pos = buf.iter().position(|&b| b == 0).ok_or(Errno::Efault)?;
        let slice = buf.get(..nul_pos).ok_or(Errno::Efault)?;
        String::from_utf8(slice.to_vec()).map_err(|_| Errno::Einval)
    }

    /// Reads a NULL-terminated array of `u64` C-string pointers (`argv` / `envp`).
    fn read_str_vec(&self, vec_ptr: u64) -> Result<Vec<String>, Errno> {
        let mut out = Vec::new();
        for idx in 0..MAX_STR_VEC_LEN {
            let off = u64::try_from(idx)
                .unwrap_or(0)
                .checked_mul(8)
                .and_then(|d| vec_ptr.checked_add(d))
                .ok_or(Errno::Efault)?;
            let elem_ptr = self.read_u64(off)?;
            if elem_ptr == 0 {
                return Ok(out);
            }
            out.push(self.read_cstr(elem_ptr)?);
        }
        Err(Errno::E2big)
    }
}

/// Pure-Rust byte-vector guest memory for fast, Wasmtime-free kernel handler unit tests.
pub struct VecGuestMem {
    data: Vec<u8>,
    max_bytes: u64,
}

impl VecGuestMem {
    #[must_use]
    pub fn new(initial_bytes: usize) -> Self {
        Self {
            data: vec![0_u8; initial_bytes],
            max_bytes: 64 << 20,
        }
    }

    #[must_use]
    pub fn with_max_bytes(initial_bytes: usize, max_bytes: u64) -> Self {
        Self {
            data: vec![0_u8; initial_bytes],
            max_bytes,
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Convenience helper for tests: writes a NUL-terminated string at `addr`.
    pub fn put_cstr(&mut self, addr: u64, s: &str) -> Result<(), Errno> {
        let mut raw = Vec::with_capacity(s.len().saturating_add(1));
        raw.extend_from_slice(s.as_bytes());
        raw.push(0);
        self.write_bytes(addr, &raw)
    }
}

impl GuestMemory for VecGuestMem {
    fn mem_len(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(0)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let end = self.validate_range(addr, len_u64)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let src = self.data.get(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        let end = self.validate_range(addr, len_u64)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let dst = self.data.get_mut(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn grow_pages(&mut self, delta_pages: u64) -> Result<(), Errno> {
        let add_bytes = delta_pages.checked_mul(PAGE_SIZE).ok_or(Errno::Enomem)?;
        let new_len_u64 = self
            .mem_len()
            .checked_add(add_bytes)
            .ok_or(Errno::Enomem)?;
        if new_len_u64 > self.max_bytes {
            return Err(Errno::Enomem);
        }
        let new_len = usize::try_from(new_len_u64).map_err(|_| Errno::Enomem)?;
        self.data.resize(new_len, 0);
        Ok(())
    }
}

/// Non-growable slice-backed [`GuestMemory`] view (e.g. from `Memory::data_and_store_mut`).
pub struct SliceGuestMem<'a>(pub &'a mut [u8]);

impl GuestMemory for SliceGuestMem<'_> {
    fn mem_len(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap_or(0)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let end = self.validate_range(addr, len_u64)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let src = self.0.get(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        let end = self.validate_range(addr, len_u64)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let dst = self.0.get_mut(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn grow_pages(&mut self, _delta_pages: u64) -> Result<(), Errno> {
        Err(Errno::Enomem)
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn vec_guest_mem_enforces_bounds_cstr_strvec_and_page_growth() {
        let mut m = VecGuestMem::with_max_bytes(65_536, 131_072);
        assert_eq!(m.read_cstr(0), Err(Errno::Efault));
        assert_eq!(m.read_u64(65_532), Err(Errno::Efault));

        assert_eq!(m.put_cstr(0x100, "/bin/echo"), Ok(()));
        assert_eq!(m.put_cstr(0x120, "hello"), Ok(()));
        assert_eq!(m.write_u64(0x200, 0x100), Ok(()));
        assert_eq!(m.write_u64(0x208, 0x120), Ok(()));
        assert_eq!(m.write_u64(0x210, 0), Ok(()));

        assert_eq!(
            m.read_str_vec(0x200),
            Ok(vec!["/bin/echo".to_string(), "hello".to_string()])
        );

        assert_eq!(m.grow_pages(1), Ok(()));
        assert_eq!(m.mem_len(), 131_072);
        assert_eq!(m.grow_pages(1), Err(Errno::Enomem));
    }
}
