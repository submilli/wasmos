//! In-memory (`VecGuestMem`) and slice-backed (`SliceGuestMem`) [`super::GuestMem`] implementations.

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::{Errno, GuestAddr, PAGE_SHIFT, PAGE_SIZE};

use super::{GuestMem, PagePerm};
use crate::mm::{InMemorySharedBacking, SharedObjectBacking, SharedObjectRef, is_page_aligned};

/// Pure-Rust byte-vector guest memory for Wasmtime-free kernel handler unit tests (`docs/arch.md` §5.2).
pub struct VecGuestMem {
    data: Vec<u8>,
    max_bytes: u64,
    page_perms: BTreeMap<u64, PagePerm>,
    shared_pages: BTreeMap<u64, (u64, Arc<dyn SharedObjectBacking>, u64)>,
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
            shared_pages: BTreeMap::new(),
        }
    }

    /// Returns the shared object ID and object-offset mapped at 64 KiB guest `page_idx`, if any.
    #[must_use]
    pub fn shared_page(&self, page_idx: u64) -> Option<(u64, u64)> {
        self.shared_pages.get(&page_idx).map(|(id, _, off)| (*id, *off))
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Sets the simulated permission of 64 KiB guest page `page_idx`.
    pub fn set_page_perm(&mut self, page_idx: u64, perm: PagePerm) {
        if perm == PagePerm::RW {
            self.page_perms.remove(&page_idx);
        } else {
            self.page_perms.insert(page_idx, perm);
        }
    }

    /// The simulated permission of 64 KiB guest page `page_idx` (read-write unless changed).
    #[must_use]
    pub fn page_perm(&self, page_idx: u64) -> PagePerm {
        self.page_perms.get(&page_idx).copied().unwrap_or(PagePerm::RW)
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

    /// A page is executable only once [`Self::set_page_perm`] or `protect_pages` made it so.
    fn check_exec(&self, addr: u64, len: u64) -> Result<u64, Errno> {
        let end = GuestAddr::new(addr).validate_range(len, self.mem_len())?;
        if len > 0 {
            let last_page = end.saturating_sub(1) >> PAGE_SHIFT;
            for page in (addr >> PAGE_SHIFT)..=last_page {
                let perm = self.page_perm(page);
                if !(perm.read && perm.exec) {
                    return Err(Errno::Efault);
                }
            }
        }
        Ok(end)
    }

    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(dst.len()).map_err(|_| Errno::Efault)?;
        let end = self.check_access(addr, len_u64, false)?;
        if self.shared_pages.is_empty() {
            let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
            let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
            let src = self.data.get(s..e).ok_or(Errno::Efault)?;
            dst.copy_from_slice(src);
            return Ok(());
        }
        let mut cur = addr;
        let mut dst_off = 0_usize;
        while cur < end {
            let page = cur >> PAGE_SHIFT;
            let in_page = cur & PAGE_SIZE.saturating_sub(1);
            let step_u64 = (end.saturating_sub(cur)).min(PAGE_SIZE.saturating_sub(in_page));
            let step = usize::try_from(step_u64).map_err(|_| Errno::Efault)?;
            let chunk = dst
                .get_mut(dst_off..dst_off.saturating_add(step))
                .ok_or(Errno::Efault)?;
            if let Some((_, backing, obj_off)) = self.shared_pages.get(&page) {
                let backing = in_mem_backing(backing.as_ref())?;
                backing.read_at(obj_off.saturating_add(in_page), chunk)?;
            } else {
                let s = usize::try_from(cur).map_err(|_| Errno::Efault)?;
                let e = s.checked_add(step).ok_or(Errno::Efault)?;
                let src = self.data.get(s..e).ok_or(Errno::Efault)?;
                chunk.copy_from_slice(src);
            }
            cur = cur.saturating_add(step_u64);
            dst_off = dst_off.saturating_add(step);
        }
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        let len_u64 = u64::try_from(src.len()).map_err(|_| Errno::Efault)?;
        let end = self.check_access(addr, len_u64, true)?;
        if self.shared_pages.is_empty() {
            let s = usize::try_from(addr).map_err(|_| Errno::Efault)?;
            let e = usize::try_from(end).map_err(|_| Errno::Efault)?;
            let dst = self.data.get_mut(s..e).ok_or(Errno::Efault)?;
            dst.copy_from_slice(src);
            return Ok(());
        }
        let mut cur = addr;
        let mut src_off = 0_usize;
        while cur < end {
            let page = cur >> PAGE_SHIFT;
            let in_page = cur & PAGE_SIZE.saturating_sub(1);
            let step_u64 = (end.saturating_sub(cur)).min(PAGE_SIZE.saturating_sub(in_page));
            let step = usize::try_from(step_u64).map_err(|_| Errno::Efault)?;
            let chunk = src
                .get(src_off..src_off.saturating_add(step))
                .ok_or(Errno::Efault)?;
            if let Some((_, backing, obj_off)) = self.shared_pages.get(&page) {
                let backing = in_mem_backing(backing.as_ref())?;
                backing.write_at(obj_off.saturating_add(in_page), chunk)?;
            } else {
                let s = usize::try_from(cur).map_err(|_| Errno::Efault)?;
                let e = s.checked_add(step).ok_or(Errno::Efault)?;
                let dst = self.data.get_mut(s..e).ok_or(Errno::Efault)?;
                dst.copy_from_slice(chunk);
            }
            cur = cur.saturating_add(step_u64);
            src_off = src_off.saturating_add(step);
        }
        Ok(())
    }

    fn atomic_cmpxchg_u32(
        &mut self,
        addr: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, Errno> {
        if (addr & 3) != 0 {
            return Err(Errno::Einval);
        }
        let _ = self.check_access(addr, 4, true)?;
        let page = addr >> PAGE_SHIFT;
        if let Some((_, backing, obj_off)) = self.shared_pages.get(&page) {
            let in_page = addr & PAGE_SIZE.saturating_sub(1);
            return in_mem_backing(backing.as_ref())?.cmpxchg_u32(
                obj_off.saturating_add(in_page),
                expected,
                desired,
            );
        }
        let actual = self.read_u32(addr)?;
        if actual == expected {
            self.write_u32(addr, desired)?;
            Ok(Ok(actual))
        } else {
            Ok(Err(actual))
        }
    }

    fn grow_pages(&mut self, delta_pages: u64) -> Result<(), Errno> {
        let add_bytes = delta_pages.checked_mul(PAGE_SIZE).ok_or(Errno::Enomem)?;
        let new_len_u64 = self.mem_len().checked_add(add_bytes).ok_or(Errno::Enomem)?;
        if new_len_u64 > self.max_bytes {
            return Err(Errno::Enomem);
        }
        let new_len = usize::try_from(new_len_u64).map_err(|_| Errno::Enomem)?;
        let old_pages = self.mem_len().saturating_add(PAGE_SIZE.saturating_sub(1)) >> PAGE_SHIFT;
        self.data.resize(new_len, 0);
        // Like a process memory, growth only raises the bound: the new pages are unmapped.
        for page in old_pages..(new_len_u64 >> PAGE_SHIFT) {
            self.page_perms.insert(page, PagePerm::NONE);
        }
        Ok(())
    }

    fn protect_pages(&mut self, addr: u64, len: u64, perm: PagePerm) -> Result<(), Errno> {
        let end = page_range_end(addr, len, self.mem_len())?;
        for page in (addr >> PAGE_SHIFT)..(end >> PAGE_SHIFT) {
            self.set_page_perm(page, perm);
        }
        Ok(())
    }

    fn discard_pages(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        let end = page_range_end(addr, len, self.mem_len())?;
        zero_slice(&mut self.data, addr, end);
        for page in (addr >> PAGE_SHIFT)..(end >> PAGE_SHIFT) {
            self.shared_pages.remove(&page);
            self.set_page_perm(page, PagePerm::NONE);
        }
        Ok(())
    }

    fn map_shared_pages(
        &mut self,
        addr: u64,
        len: u64,
        object: &SharedObjectRef,
        object_offset: u64,
        perm: PagePerm,
    ) -> Result<(), Errno> {
        let end = page_range_end(addr, len, self.mem_len())?;
        if !is_page_aligned(object_offset)
            || object_offset.checked_add(len).is_none_or(|e| e > object.size())
        {
            return Err(Errno::Einval);
        }
        let _ = in_mem_backing(object.backing())?;
        let backing = object.backing_arc();
        for (idx, page) in ((addr >> PAGE_SHIFT)..(end >> PAGE_SHIFT)).enumerate() {
            let rel = u64::try_from(idx)
                .map_err(|_| Errno::Einval)?
                .saturating_mul(PAGE_SIZE);
            self.shared_pages.insert(
                page,
                (object.id(), Arc::clone(&backing), object_offset.saturating_add(rel)),
            );
            self.set_page_perm(page, perm);
        }
        Ok(())
    }

    fn mirror_shared_pages(
        &mut self,
        addr: u64,
        len: u64,
        object: &SharedObjectRef,
        object_offset: u64,
        perm: PagePerm,
    ) -> Result<(), Errno> {
        let end = page_range_end(addr, len, self.mem_len())?;
        if !is_page_aligned(object_offset)
            || object_offset.checked_add(len).is_none_or(|e| e > object.size())
        {
            return Err(Errno::Einval);
        }
        let _ = in_mem_backing(object.backing())?;
        let backing = object.backing_arc();
        for (idx, page) in ((addr >> PAGE_SHIFT)..(end >> PAGE_SHIFT)).enumerate() {
            let rel = u64::try_from(idx)
                .map_err(|_| Errno::Einval)?
                .saturating_mul(PAGE_SIZE);
            let want_off = object_offset.saturating_add(rel);
            let already = self
                .shared_pages
                .get(&page)
                .is_some_and(|(id, _, off)| *id == object.id() && *off == want_off);
            if !already {
                self.shared_pages
                    .insert(page, (object.id(), Arc::clone(&backing), want_off));
            }
            self.set_page_perm(page, perm);
        }
        Ok(())
    }
}

fn in_mem_backing(backing: &dyn SharedObjectBacking) -> Result<&InMemorySharedBacking, Errno> {
    backing
        .as_any()
        .downcast_ref::<InMemorySharedBacking>()
        .ok_or(Errno::Enosys)
}

/// Validates a page-aligned range against `mem_len` and returns its end.
fn page_range_end(addr: u64, len: u64, mem_len: u64) -> Result<u64, Errno> {
    let mask = PAGE_SIZE.saturating_sub(1);
    if (addr & mask) != 0 || (len & mask) != 0 {
        return Err(Errno::Einval);
    }
    GuestAddr::new(addr).validate_range(len, mem_len)
}

fn zero_slice(data: &mut [u8], start: u64, end: u64) {
    let (Ok(s), Ok(e)) = (usize::try_from(start), usize::try_from(end)) else {
        return;
    };
    if let Some(range) = data.get_mut(s..e) {
        range.fill(0);
    }
}

/// Non-growable slice-backed [`GuestMem`] view without page protection, for tests of the
/// `SyscallControl::GrowMemory` path. A process memory is `wasmos-vm`'s `ProcMem`.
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

    /// A plain slice has no page protection: every page stays readable and writable.
    fn protect_pages(&mut self, addr: u64, len: u64, _perm: PagePerm) -> Result<(), Errno> {
        page_range_end(addr, len, self.mem_len()).map(|_| ())
    }

    fn discard_pages(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        let end = page_range_end(addr, len, self.mem_len())?;
        zero_slice(self.0, addr, end);
        Ok(())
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
    fn read_str_vec_enforces_128k_single_arg_and_2m_combined_arg_max() {
        let mut m = VecGuestMem::new(3 << 20);
        // 1. Exact per-argument boundary: 128 KiB - 1 bytes + NUL fits; 128 KiB + NUL -> E2BIG.
        let max_ok = "a".repeat(wasmos_abi::ARG_SINGLE_MAX_BYTES.saturating_sub(1));
        assert_eq!(m.put_cstr(0x1_0000, &max_ok), Ok(()));
        assert_eq!(m.write_u64(0x1000, 0x1_0000), Ok(()));
        assert_eq!(m.write_u64(0x1008, 0), Ok(()));
        assert_eq!(m.read_str_vec(0x1000), Ok(vec![max_ok]));

        let too_long = "b".repeat(wasmos_abi::ARG_SINGLE_MAX_BYTES);
        assert_eq!(m.put_cstr(0x4_0000, &too_long), Ok(()));
        assert_eq!(m.write_u64(0x1020, 0x4_0000), Ok(()));
        assert_eq!(m.write_u64(0x1028, 0), Ok(()));
        assert_eq!(m.read_str_vec(0x1020), Err(Errno::E2big));

        // 2. Combined `argv` + `envp` across a shared budget: 12 * 100 KiB + 12 * 100 KiB > 2 MiB.
        let chunk = "c".repeat(100 << 10);
        assert_eq!(m.put_cstr(0x8_0000, &chunk), Ok(()));
        let argv_ptr = 0x2000_u64;
        for i in 0_u64..12 {
            assert_eq!(m.write_u64(argv_ptr.saturating_add(i.saturating_mul(8)), 0x8_0000), Ok(()));
        }
        assert_eq!(m.write_u64(argv_ptr.saturating_add(12 * 8), 0), Ok(()));
        let mut total = 0_usize;
        assert_eq!(m.read_str_vec_budgeted(argv_ptr, &mut total).map(|v| v.len()), Ok(12));
        assert_eq!(m.read_str_vec_budgeted(argv_ptr, &mut total), Err(Errno::E2big));

        // 3. More than 4,096 short arguments succeed when total size fits within 2 MiB.
        assert_eq!(m.put_cstr(0x1_0000, "x"), Ok(()));
        let many_ptr = 0x10_0000_u64;
        for i in 0_u64..5_000 {
            assert_eq!(m.write_u64(many_ptr.saturating_add(i.saturating_mul(8)), 0x1_0000), Ok(()));
        }
        assert_eq!(m.write_u64(many_ptr.saturating_add(5_000 * 8), 0), Ok(()));
        assert_eq!(m.read_str_vec(many_ptr).map(|v| v.len()), Ok(5_000));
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
        let uts = crate::uts::Uts::default().utsname();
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
