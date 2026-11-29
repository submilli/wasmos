//! In-memory (`VecGuestMem`) and slice-backed (`SliceGuestMem`) [`super::GuestMem`] implementations.

use std::collections::BTreeMap;

use wasmos_abi::{Errno, GuestAddr, PAGE_SHIFT, PAGE_SIZE};

use super::{GuestMem, PagePerm};

/// Pure-Rust byte-vector guest memory for Wasmtime-free kernel handler unit tests (`docs/arch.md` §5.2).
pub struct VecGuestMem {
    data: Vec<u8>,
    max_bytes: u64,
    page_perms: BTreeMap<u64, PagePerm>,
}

impl VecGuestMem {
    #[must_use]
    pub fn new(initial_bytes: usize) -> Self {
        Self::with_max_bytes(initial_bytes, 64 << 20)
    }

    #[must_use]
    pub fn with_max_bytes(initial_bytes: usize, max_bytes: u64) -> Self {
        Self {
            data: vec![0_u8; initial_bytes],
            max_bytes,
            page_perms: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Sets the simulated read/write permission of 64 KiB guest page `page_idx`.
    pub fn set_page_perm(&mut self, page_idx: u64, perm: PagePerm) {
        if perm == PagePerm::RW {
            self.page_perms.remove(&page_idx);
        } else {
            self.page_perms.insert(page_idx, perm);
        }
    }

    /// Convenience helper for tests: writes a NUL-terminated string at `addr`.
    pub fn put_cstr(&mut self, addr: u64, s: &str) -> Result<(), Errno> {
        let mut raw = Vec::with_capacity(s.len().saturating_add(1));
        raw.extend_from_slice(s.as_bytes());
        raw.push(0);
        self.write_bytes(addr, &raw)
    }
}

impl GuestMem for VecGuestMem {
    fn mem_len(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(0)
    }

    fn check_access(&self, addr: u64, len: u64, write: bool) -> Result<u64, Errno> {
        let end = GuestAddr::new(addr).validate_range(len, self.mem_len())?;
        if len > 0 && !self.page_perms.is_empty() {
            let first_page = addr >> PAGE_SHIFT;
            let last_page = end.saturating_sub(1) >> PAGE_SHIFT;
            for page in first_page..=last_page {
                let perm = self.page_perms.get(&page).copied().unwrap_or(PagePerm::RW);
                if !perm.read || (write && !perm.write) {
                    return Err(Errno::Efault);
                }
            }
        }
        Ok(end)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let end = self.check_access(addr, len_u64, false)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let src = self.data.get(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        let end = self.check_access(addr, len_u64, true)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let dst = self.data.get_mut(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn grow_pages(&mut self, delta_pages: u64) -> Result<(), Errno> {
        let add_bytes = delta_pages.checked_mul(PAGE_SIZE).ok_or(Errno::Enomem)?;
        let new_len_u64 = self.mem_len().checked_add(add_bytes).ok_or(Errno::Enomem)?;
        if new_len_u64 > self.max_bytes {
            return Err(Errno::Enomem);
        }
        let new_len = usize::try_from(new_len_u64).map_err(|_| Errno::Enomem)?;
        self.data.resize(new_len, 0);
        Ok(())
    }
}

/// Non-growable slice-backed [`GuestMem`] view (e.g. from `Memory::data_and_store_mut`).
pub struct SliceGuestMem<'a>(pub &'a mut [u8]);

impl GuestMem for SliceGuestMem<'_> {
    fn mem_len(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap_or(0)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let end = self.check_access(addr, len_u64, false)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let src = self.0.get(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        let end = self.check_access(addr, len_u64, true)?;
        let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
        let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
        let dst = self.0.get_mut(s..e).ok_or(Errno::Efault)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn grow_pages(&mut self, _delta_pages: u64) -> Result<(), Errno> {
        Err(Errno::Enomem)
    }

    fn can_grow_inline(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::wire::{Timespec, UtsName};

    use super::*;
    use crate::mem::GuestMemExt;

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

        assert_eq!(m.read_cstr_bounded(0x100, 5), Err(Errno::Efault));
        assert_eq!(
            m.read_str_vec(0x200),
            Ok(vec!["/bin/echo".to_string(), "hello".to_string()])
        );

        assert_eq!(m.grow_pages(1), Ok(()));
        assert_eq!(m.mem_len(), 131_072);
        assert_eq!(m.grow_pages(1), Err(Errno::Enomem));
    }

    #[test]
    fn read_str_vec_allows_long_shell_command_arguments_up_to_arg_single_max() {
        let mut m = VecGuestMem::new(262_144);
        let long_cmd = "a".repeat(12_000);
        assert_eq!(m.put_cstr(0x1000, "/bin/sh"), Ok(()));
        assert_eq!(m.put_cstr(0x1020, "-c"), Ok(()));
        assert_eq!(m.put_cstr(0x2000, &long_cmd), Ok(()));
        assert_eq!(m.write_u64(0x500, 0x1000), Ok(()));
        assert_eq!(m.write_u64(0x508, 0x1020), Ok(()));
        assert_eq!(m.write_u64(0x510, 0x2000), Ok(()));
        assert_eq!(m.write_u64(0x518, 0), Ok(()));

        assert_eq!(
            m.read_str_vec(0x500),
            Ok(vec!["/bin/sh".to_string(), "-c".to_string(), long_cmd])
        );
    }

    #[test]
    fn typed_structs_page_permissions_bounded_caps_and_atomics_work() {
        let mut m = VecGuestMem::new(196_608);
        m.set_page_perm(0, PagePerm::NONE);
        m.set_page_perm(2, PagePerm::RO);

        // Null page (`0`) and `PROT_NONE` page reject both reads and writes with `EFAULT`.
        let ts = Timespec { secs: 9, nsecs: 500 };
        assert_eq!(m.write_struct(0, &ts), Err(Errno::Efault));
        assert_eq!(m.write_opt_struct(0, &ts), Ok(()));
        assert_eq!(m.read_struct::<Timespec>(0x100), Err(Errno::Efault));

        // RW page 1 (`0x1_0000..0x2_0000`) supports typed structs through concrete & `dyn GuestMem`.
        let dyn_mem: &mut dyn GuestMem = &mut m;
        assert_eq!(dyn_mem.write_struct(0x1_1000, &ts), Ok(()));
        assert_eq!(dyn_mem.read_struct::<Timespec>(0x1_1000), Ok(ts));
        let uts = UtsName::wasmos_default();
        assert_eq!(dyn_mem.write_struct(0x1_2000, &uts), Ok(()));
        assert_eq!(dyn_mem.read_struct::<UtsName>(0x1_2000), Ok(uts));

        // Cross-page write into RO page 2 (`0x2_0000`) fails before mutating, while read succeeds.
        assert_eq!(m.write_struct(0x1_fff8, &ts), Err(Errno::Efault));
        assert_eq!(m.read_u64(0x2_0000), Ok(0));
        assert_eq!(m.write_u32(0x2_0000, 1), Err(Errno::Efault));

        // `read_bytes_capped` rejects oversize lengths *before* checking/allocating.
        assert_eq!(
            m.read_bytes_capped(0x1_0000, u64::MAX, 4096, Errno::E2big),
            Err(Errno::E2big)
        );
        assert_eq!(m.read_bytes_clamped(0x1_1000, 1_000_000, 16), Ok(ts.encode().to_vec()));

        // Atomic 32-bit load and compare-exchange enforce 4-byte alignment and permissions.
        assert_eq!(m.atomic_load_u32(0x1_3002), Err(Errno::Einval));
        assert_eq!(m.atomic_cmpxchg_u32(0x1_3001, 0, 1), Err(Errno::Einval));
        assert_eq!(m.atomic_cmpxchg_u32(0x2_0000, 0, 1), Err(Errno::Efault));
        assert_eq!(m.write_u32(0x1_3000, 41), Ok(()));
        assert_eq!(m.atomic_load_u32(0x1_3000), Ok(41));
        assert_eq!(m.atomic_cmpxchg_u32(0x1_3000, 99, 42), Ok(Err(41)));
        assert_eq!(m.atomic_cmpxchg_u32(0x1_3000, 41, 42), Ok(Ok(41)));
        assert_eq!(m.atomic_load_u32(0x1_3000), Ok(42));
    }
}
