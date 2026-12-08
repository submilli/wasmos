//! Safe, copy-in / copy-out guest linear memory abstraction (`GuestMem` & `VecGuestMem`).
//!
//! Upholds `docs/arch.md` §5.3 and Invariant I6 ("Kernel code never holds a reference into
//! guest memory. It copies in and copies out through `GuestMem`."):
//! - bounded copy-in and copy-out (sizes capped before any host allocation),
//! - typed reads and writes of ABI structs (`AbiStruct`),
//! - bounded NUL-terminated C-string and string-vector reads,
//! - atomic 32-bit load and compare-exchange for `futex`,
//! - page-permission checks yielding `Errno::Efault` on unmapped or protected pages,
//! - the two operations that mirror the address space into page protection
//!   ([`GuestMem::protect_pages`], [`GuestMem::discard_pages`]; `docs/arch.md` §6.2).

#[path = "mem_abi.rs"]
pub mod abi_struct;
#[path = "mem_vec.rs"]
mod vec_mem;

use wasmos_abi::{ARG_MAX_BYTES, ARG_SINGLE_MAX_BYTES, Errno, GuestAddr, PAGE_SIZE};

use crate::mm::SharedObjectRef;

pub use self::abi_struct::{AbiStruct, ByteArray};
pub use self::vec_mem::{SliceGuestMem, VecGuestMem};
pub use self::GuestMem as GuestMemory;

pub const MAX_CSTR_SCAN_BYTES: usize = 4_096;
pub const MAX_STR_VEC_LEN: usize = ARG_MAX_BYTES / 8;
pub const MAX_COPY_BYTES: usize = 64 << 20;

/// Per-page access permissions consulted by [`GuestMem::check_access`] and
/// [`GuestMem::check_exec`] and set by [`GuestMem::protect_pages`]. A page is never writable or
/// executable without being readable. `exec` means the guest may run RV64 code from the page
/// (`docs/arch.md` §8.1); the host never executes guest memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagePerm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl PagePerm {
    pub const NONE: Self = Self { read: false, write: false, exec: false };
    pub const RO: Self = Self { read: true, write: false, exec: false };
    pub const RW: Self = Self { read: true, write: true, exec: false };
    pub const RX: Self = Self { read: true, write: false, exec: true };
    pub const RWX: Self = Self { read: true, write: true, exec: true };
}

fn read_struct_impl<M: GuestMem + ?Sized, T: AbiStruct>(mem: &M, addr: u64) -> Result<T, Errno> {
    if addr == 0 {
        return Err(Errno::Efault);
    }
    let mut raw = T::Bytes::zeroed();
    mem.read_into(addr, raw.as_mut_slice())?;
    T::from_wire_bytes(&raw)
}

fn write_struct_impl<M: GuestMem + ?Sized, T: AbiStruct>(
    mem: &mut M,
    addr: u64,
    val: &T,
) -> Result<(), Errno> {
    if addr == 0 {
        return Err(Errno::Efault);
    }
    let raw = val.to_wire_bytes();
    mem.write_bytes(addr, raw.as_slice())
}

fn read_cstr_chunked<M: GuestMem + ?Sized>(
    mem: &M,
    addr: u64,
    max_bytes: usize,
    over_err: Errno,
) -> Result<String, Errno> {
    let bytes = read_cstr_bytes_chunked(mem, addr, max_bytes, over_err)?;
    String::from_utf8(bytes).map_err(|_| Errno::Einval)
}

fn read_cstr_bytes_chunked<M: GuestMem + ?Sized>(
    mem: &M,
    addr: u64,
    max_bytes: usize,
    over_err: Errno,
) -> Result<Vec<u8>, Errno> {
    if addr == 0 || max_bytes == 0 {
        return Err(Errno::Efault);
    }
    let limit = mem.mem_len();
    if addr >= limit {
        return Err(Errno::Efault);
    }
    let avail = usize::try_from(limit.saturating_sub(addr)).unwrap_or(max_bytes);
    let hit_cap = avail >= max_bytes;
    let scan_limit = avail.min(max_bytes);
    if scan_limit == 0 {
        return Err(Errno::Efault);
    }
    let mut out = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut scanned: usize = 0;
    while scanned < scan_limit {
        let cur_addr = addr
            .checked_add(u64::try_from(scanned).unwrap_or(u64::MAX))
            .ok_or(Errno::Efault)?;
        // A chunk never crosses a page boundary: the string may end just below a page the
        // caller cannot read, and that page must not be touched to find the terminator.
        let page_rem = PAGE_SIZE.saturating_sub(cur_addr & PAGE_SIZE.saturating_sub(1));
        let step = (scan_limit.saturating_sub(scanned))
            .min(chunk.len())
            .min(usize::try_from(page_rem).unwrap_or(chunk.len()));
        let Some(dst) = chunk.get_mut(..step) else {
            return Err(Errno::Efault);
        };
        mem.read_into(cur_addr, dst)?;
        if let Some(nul_pos) = dst.iter().position(|&b| b == 0) {
            if let Some(prefix) = dst.get(..nul_pos) {
                out.extend_from_slice(prefix);
            }
            return Ok(out);
        }
        out.extend_from_slice(dst);
        scanned = scanned.saturating_add(step);
    }
    Err(if hit_cap { over_err } else { Errno::Efault })
}

/// Abstract guest address-space accessor (`docs/arch.md` §5.3). Never returns a slice into guest memory.
pub trait GuestMem {
    /// Current accessible byte extent of the guest linear memory.
    fn mem_len(&self) -> u64;

    /// Checks that `[addr, addr + len)` lies in bounds and satisfies read (`!write`) or write (`write`)
    /// page permissions, returning `addr + len` or `Errno::Efault`.
    fn check_access(&self, addr: u64, len: u64, _write: bool) -> Result<u64, Errno> {
        GuestAddr::new(addr).validate_range(len, self.mem_len())
    }

    /// Checks that `[addr, addr + len)` lies in bounds on pages the guest may execute, returning
    /// `addr + len` or `Errno::Efault`. This is the check before fetching RV64 instructions.
    /// A memory without page protection has no executable page.
    fn check_exec(&self, _addr: u64, _len: u64) -> Result<u64, Errno> {
        Err(Errno::Efault)
    }

    /// Copies `dst.len()` bytes starting at guest `addr` into `dst`, or returns `Errno::Efault`.
    fn read_into(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno>;

    /// Copies `src` into guest memory starting at `addr`, or returns `Errno::Efault`.
    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno>;

    /// Grows linear memory by `delta_pages` 64 KiB Wasm pages (`Errno::Enomem` on budget/cap failure).
    ///
    /// Growing raises [`Self::mem_len`] and nothing else: the new pages are unmapped until
    /// [`Self::protect_pages`] gives them access.
    fn grow_pages(&mut self, delta_pages: u64) -> Result<(), Errno>;

    /// Gives the pages of `[addr, addr + len)` the access `perm` and keeps what they hold. A
    /// page that holds nothing yet reads as zeros once it has access.
    ///
    /// This is how a mapping reaches the pages behind it (`docs/arch.md` §6.2): after it, a
    /// guest load or store, [`Self::check_access`] and [`Self::check_exec`] agree with `perm`. `addr` and `len` are
    /// multiples of the 64 KiB page and the range lies below [`Self::mem_len`]. Fails with
    /// `Errno::Enomem` when the host cannot back the pages; access is then no wider than it
    /// was or than `perm`, whichever is lower.
    fn protect_pages(&mut self, addr: u64, len: u64, perm: PagePerm) -> Result<(), Errno>;

    /// Throws away what the pages of `[addr, addr + len)` hold, removes all access and gives
    /// their memory back to the host. They read as zeros if they are given access again.
    ///
    /// The range is page aligned and below [`Self::mem_len`], as for [`Self::protect_pages`].
    fn discard_pages(&mut self, addr: u64, len: u64) -> Result<(), Errno>;

    /// Maps `[object_offset, object_offset + len)` of `object` shared over `[addr, addr + len)`
    /// with access `perm`, replacing whatever the range previously held (`docs/arch.md` §11.1,
    /// §11.2).
    fn map_shared_pages(
        &mut self,
        addr: u64,
        len: u64,
        object: &SharedObjectRef,
        object_offset: u64,
        perm: PagePerm,
    ) -> Result<(), Errno> {
        let _ = (addr, len, object, object_offset, perm);
        Err(Errno::Enosys)
    }

    /// Ensures `[addr, addr + len)` maps `object` at `object_offset` with access `perm`, keeping
    /// already-mapped shared pages in place (changing protection only) and mapping any unbacked
    /// pages (`AddressSpace::mirror_range`).
    fn mirror_shared_pages(
        &mut self,
        addr: u64,
        len: u64,
        object: &SharedObjectRef,
        object_offset: u64,
        perm: PagePerm,
    ) -> Result<(), Errno> {
        let _ = (object, object_offset);
        self.protect_pages(addr, len, perm)
    }

    /// The program says the code in `[start, end)` changed, or with `end <= start` that any
    /// of it may have (`riscv_flush_icache`). The interpreter checks what it decoded against
    /// memory before it uses it and needs no telling (`docs/arch.md` §8.8); code that was
    /// translated is only looked at again after this (§8.13).
    fn flush_icache(&mut self, start: u64, end: u64) {
        let _ = (start, end);
    }

    /// Returns `true` when `grow_pages` can grow memory directly while borrowed (e.g. `VecGuestMem`).
    ///
    /// Slice-backed VM views (`SliceGuestMem`) return `false` so memory syscalls yield
    /// `SyscallControl::GrowMemory` to the VM layer before re-entering.
    fn can_grow_inline(&self) -> bool {
        true
    }

    /// Bounded copy-in alias matching `docs/arch.md` §5.3 terminology.
    fn copy_in(&self, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
        self.read_into(addr, dst)
    }

    /// Bounded copy-out alias matching `docs/arch.md` §5.3 terminology.
    fn copy_out(&mut self, addr: u64, src: &[u8]) -> Result<(), Errno> {
        self.write_bytes(addr, src)
    }

    /// Validates `[addr, addr + len)` for read access without allocating.
    fn validate_range(&self, addr: u64, len: u64) -> Result<u64, Errno> {
        self.check_access(addr, len, false)
    }

    /// Caps `len` against `max_bytes` *before* allocating, returning `over_err` when `len > max_bytes`.
    fn read_bytes_capped(
        &self,
        addr: u64,
        len: u64,
        max_bytes: usize,
        over_err: Errno,
    ) -> Result<Vec<u8>, Errno> {
        let n = usize::try_from(len).ok().filter(|&n| n <= max_bytes).ok_or(over_err)?;
        let _ = self.check_access(addr, len, false)?;
        let mut buf = vec![0_u8; n];
        self.read_into(addr, &mut buf)?;
        Ok(buf)
    }

    /// Clamps `len` to `max_chunk` *before* bounds-checking and allocating (for chunked stream I/O).
    fn read_bytes_clamped(&self, addr: u64, len: u64, max_chunk: usize) -> Result<Vec<u8>, Errno> {
        let cap_u64 = u64::try_from(max_chunk).unwrap_or(u64::MAX);
        let clamped = len.min(cap_u64);
        self.read_bytes_capped(addr, clamped, max_chunk, Errno::Efault)
    }

    /// Allocates and reads `len` bytes (capped at [`MAX_COPY_BYTES`]) after bounds/permission checking.
    fn read_bytes(&self, addr: u64, len: u64) -> Result<Vec<u8>, Errno> {
        self.read_bytes_capped(addr, len, MAX_COPY_BYTES, Errno::Efault)
    }

    fn read_u8(&self, addr: u64) -> Result<u8, Errno> {
        let mut out = [0_u8; 1];
        self.read_into(addr, &mut out)?;
        let [b] = out;
        Ok(b)
    }

    fn write_u8(&mut self, addr: u64, val: u8) -> Result<(), Errno> {
        self.write_bytes(addr, &[val])
    }

    fn read_u16(&self, addr: u64) -> Result<u16, Errno> {
        let mut out = [0_u8; 2];
        self.read_into(addr, &mut out)?;
        Ok(u16::from_le_bytes(out))
    }

    fn write_u16(&mut self, addr: u64, val: u16) -> Result<(), Errno> {
        self.write_bytes(addr, &val.to_le_bytes())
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

    /// Atomic 4-byte-aligned 32-bit load for `futex` (`docs/arch.md` §5.3, §9.4).
    fn atomic_load_u32(&self, addr: u64) -> Result<u32, Errno> {
        if (addr & 3) != 0 {
            return Err(Errno::Einval);
        }
        let _ = self.check_access(addr, 4, false)?;
        self.read_u32(addr)
    }

    /// Atomic 4-byte-aligned 32-bit compare-exchange for `futex` (`docs/arch.md` §5.3, §9.4).
    ///
    /// Returns `Ok(Ok(expected))` when the swap succeeds or `Ok(Err(actual))` when the current
    /// word differs from `expected`.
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
        let actual = self.read_u32(addr)?;
        if actual == expected {
            self.write_u32(addr, desired)?;
            Ok(Ok(actual))
        } else {
            Ok(Err(actual))
        }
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
        let to_zero = len.min(limit.saturating_sub(addr));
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

    /// Copies `len` bytes from guest `[src, src + len)` to `[dst, dst + len)` in bounded 4 KiB
    /// stack chunks (Invariant I6/I7: zero heap allocation), safely handling overlaps.
    fn copy_within(&mut self, src: u64, dst: u64, len: u64) -> Result<(), Errno> {
        if len == 0 || src == dst {
            return Ok(());
        }
        let _ = self.check_access(src, len, false)?;
        let _ = self.check_access(dst, len, true)?;
        let mut buf = [0_u8; 4096];
        if dst > src && dst < src.saturating_add(len) {
            let mut rem = len;
            while rem > 0 {
                let step_u64 = rem.min(4096);
                let step = usize::try_from(step_u64).unwrap_or(0);
                rem = rem.saturating_sub(step_u64);
                if let Some(chunk) = buf.get_mut(..step) {
                    self.read_into(src.saturating_add(rem), chunk)?;
                    self.write_bytes(dst.saturating_add(rem), chunk)?;
                }
            }
        } else {
            let mut off = 0_u64;
            while off < len {
                let step_u64 = len.saturating_sub(off).min(4096);
                let step = usize::try_from(step_u64).unwrap_or(0);
                if let Some(chunk) = buf.get_mut(..step) {
                    self.read_into(src.saturating_add(off), chunk)?;
                    self.write_bytes(dst.saturating_add(off), chunk)?;
                }
                off = off.saturating_add(step_u64);
            }
        }
        Ok(())
    }

    /// Reads a NUL-terminated UTF-8 string up to `max_bytes` (including NUL) without holding a slice.
    fn read_cstr_bounded(&self, addr: u64, max_bytes: usize) -> Result<String, Errno> {
        read_cstr_chunked(self, addr, max_bytes, Errno::Efault)
    }

    /// Reads a NUL-terminated string that need not be UTF-8, up to `max_bytes` (including NUL).
    /// For reporting a name [`GuestMem::read_cstr`] refused; the kernel's own names are UTF-8.
    fn read_cstr_bytes_bounded(&self, addr: u64, max_bytes: usize) -> Result<Vec<u8>, Errno> {
        read_cstr_bytes_chunked(self, addr, max_bytes, Errno::Efault)
    }

    /// Reads a NUL-terminated UTF-8 string (up to 4096 bytes) without holding a guest slice.
    fn read_cstr(&self, addr: u64) -> Result<String, Errno> {
        self.read_cstr_bounded(addr, MAX_CSTR_SCAN_BYTES)
    }

    /// Reads a NULL-terminated array of `u64` C-string pointers (`argv` / `envp`) into a shared
    /// `total_bytes` accumulator, enforcing Linux-compatible per-argument
    /// (`ARG_SINGLE_MAX_BYTES`, 128 KiB including NUL) and combined (`ARG_MAX_BYTES`, 2 MiB) caps.
    fn read_str_vec_budgeted(
        &self,
        vec_ptr: u64,
        total_bytes: &mut usize,
    ) -> Result<Vec<String>, Errno> {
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
            let s = read_cstr_chunked(self, elem_ptr, ARG_SINGLE_MAX_BYTES, Errno::E2big)?;
            // Account for string bytes + NUL terminator + 8-byte pointer slot (matching Linux ARG_MAX).
            let entry_bytes = s
                .len()
                .checked_add(1)
                .and_then(|n| n.checked_add(8))
                .ok_or(Errno::E2big)?;
            *total_bytes = total_bytes.checked_add(entry_bytes).ok_or(Errno::E2big)?;
            if *total_bytes > ARG_MAX_BYTES {
                return Err(Errno::E2big);
            }
            out.push(s);
        }
        Err(Errno::E2big)
    }

    /// Reads a NULL-terminated array of `u64` C-string pointers (`argv` / `envp`),
    /// enforcing Linux-compatible per-argument (`ARG_SINGLE_MAX_BYTES`, 128 KiB)
    /// and total (`ARG_MAX_BYTES`, 2 MiB) caps.
    fn read_str_vec(&self, vec_ptr: u64) -> Result<Vec<String>, Errno> {
        let mut total_bytes = 0_usize;
        self.read_str_vec_budgeted(vec_ptr, &mut total_bytes)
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
}

/// Typed generic ABI struct accessors over any [`GuestMem`] (concrete or `dyn GuestMem`).
pub trait GuestMemExt: GuestMem {
    /// Reads and decodes a fixed-size ABI structure from non-null `addr`.
    fn read_struct<T: AbiStruct>(&self, addr: u64) -> Result<T, Errno> {
        read_struct_impl(self, addr)
    }

    /// Encodes and writes a fixed-size ABI structure to non-null `addr`.
    fn write_struct<T: AbiStruct>(&mut self, addr: u64, val: &T) -> Result<(), Errno> {
        write_struct_impl(self, addr, val)
    }

    /// Writes `val` to `addr` when `addr != 0`; no-op when `addr == 0`.
    fn write_opt_struct<T: AbiStruct>(&mut self, addr: u64, val: &T) -> Result<(), Errno> {
        if addr == 0 { Ok(()) } else { write_struct_impl(self, addr, val) }
    }
}

impl<M: GuestMem + ?Sized> GuestMemExt for M {}
