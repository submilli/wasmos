//! Page-range commit, protection, execute-bit, and discard helpers over a [`Reservation`]
//! (`crate::guest_mem`).

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, GuestAddr};
use wasmos_hostmem::{Access, HostMemError, PageState, Reservation};
use wasmos_kernel::mem::PagePerm;

pub(super) const fn access_of(perm: PagePerm) -> Access {
    match (perm.read, perm.write) {
        (_, true) => Access::ReadWrite,
        (true, false) => Access::Read,
        (false, false) => Access::None,
    }
}

/// A host refusal (out of memory, or out of host mappings) is `ENOMEM`, a misaligned atomic word
/// address is `EINVAL`, and anything else is `EFAULT`.
pub(super) fn errno_of(err: &HostMemError) -> Errno {
    match err {
        HostMemError::Host { source, .. } if source.kind() == std::io::ErrorKind::Unsupported => {
            Errno::Enosys
        }
        HostMemError::Host { .. } => Errno::Enomem,
        HostMemError::MisalignedAtomic { .. } => Errno::Einval,
        _ => Errno::Efault,
    }
}

/// Calls `f(offset, len, state)` for each maximal run of pages of `[start, start + len)` that
/// share one state. `start` and `len` are multiples of the reservation's page size.
pub(super) fn for_each_run(
    pages: &Reservation,
    start: usize,
    len: usize,
    f: impl FnMut(usize, usize, PageState) -> Result<(), Errno>,
) -> Result<(), Errno> {
    pages.for_each_run(start, len, f).map_err(|e| errno_of(&e))?
}

/// Gives every page of the range `access`, keeping what committed pages hold. A page that holds
/// nothing is committed (zero-filled) if it gets access and left alone if it gets none. Returns
/// whether any page in the range was already backed before this call.
pub(super) fn set_access(pages: &Reservation, start: usize, len: usize, access: Access) -> Result<bool, Errno> {
    let eff_len = if access == Access::None {
        let hw = pages.committed_high_water();
        let end = start.checked_add(len).ok_or(Errno::Efault)?.min(hw);
        if end <= start {
            return Ok(false);
        }
        end.saturating_sub(start)
    } else {
        len
    };
    let mut had_existing = false;
    for_each_run(pages, start, eff_len, |offset, run, state| {
        let res = match state {
            PageState::Reserved if access == Access::None => Ok(()),
            PageState::Reserved => pages.commit(offset, run, access),
            PageState::Committed(current) | PageState::Shared(current) if current == access => {
                had_existing = true;
                Ok(())
            }
            PageState::Committed(_) | PageState::Shared(_) => {
                had_existing = true;
                pages.protect(offset, run, access)
            }
        };
        res.map_err(|e| errno_of(&e))
    })?;
    Ok(had_existing)
}

/// Records whether the guest may execute the pages of the range. Only committed readable pages
/// can be executable, and [`set_access`] has just made them so when `exec` is set. A range that
/// holds nothing needs no clearing.
pub(super) fn set_exec(pages: &Reservation, start: usize, len: usize, exec: bool) -> Result<(), Errno> {
    let len = if exec {
        len
    } else {
        let end = start.checked_add(len).ok_or(Errno::Efault)?;
        end.min(pages.committed_high_water()).saturating_sub(start)
    };
    if len == 0 {
        return Ok(());
    }
    pages.set_exec(start, len, exec).map_err(|e| errno_of(&e))
}

/// Returns every committed page of the range to the host. A range that holds nothing costs no
/// host call.
pub(super) fn discard(pages: &Reservation, start: usize, len: usize) -> Result<(), Errno> {
    let hw = pages.committed_high_water();
    let end = start.checked_add(len).ok_or(Errno::Efault)?.min(hw);
    if end <= start {
        return Ok(());
    }
    let eff_len = end.saturating_sub(start);
    let mut first: Option<usize> = None;
    let mut last_end = start;
    for_each_run(pages, start, eff_len, |offset, run, state| {
        if matches!(state, PageState::Committed(_) | PageState::Shared(_)) {
            first.get_or_insert(offset);
            last_end = offset.saturating_add(run);
        }
        Ok(())
    })?;
    let Some(first) = first else {
        return Ok(());
    };
    pages
        .decommit(first, last_end.saturating_sub(first))
        .map_err(|e| errno_of(&e))
}

/// The committed runs of `[start, end)` as `(address, length, access)`, lowest first. This is
/// what a process memory holds: everything else reads as zeros and need not be copied.
pub(crate) fn committed_runs(pages: &Reservation, start: u64, end: u64) -> Vec<(u64, u64, Access)> {
    let (Ok(s), Ok(e)) = (usize::try_from(start), usize::try_from(end)) else {
        return Vec::new();
    };
    let e = e.min(pages.committed_high_water());
    if e <= s {
        return Vec::new();
    }
    let mut runs = Vec::new();
    let _ = for_each_run(pages, s, e.saturating_sub(s), |offset, run, state| {
        if let PageState::Committed(access) = state {
            if let (Ok(addr), Ok(len)) = (u64::try_from(offset), u64::try_from(run)) {
                runs.push((addr, len, access));
            }
        }
        Ok(())
    });
    runs
}

/// A page-aligned guest range as reservation offsets, or `EINVAL` / `EFAULT`.
pub(super) fn page_range(pages: &Reservation, addr: u64, len: u64, mem_len: u64) -> Result<(usize, usize), Errno> {
    let mask = u64::try_from(pages.page_size())
        .map_err(|_| Errno::Efault)?
        .saturating_sub(1);
    if (addr & mask) != 0 || (len & mask) != 0 {
        return Err(Errno::Einval);
    }
    let _ = GuestAddr::new(addr).validate_range(len, mem_len)?;
    let start = usize::try_from(addr).map_err(|_| Errno::Efault)?;
    let len = usize::try_from(len).map_err(|_| Errno::Efault)?;
    Ok((start, len))
}
