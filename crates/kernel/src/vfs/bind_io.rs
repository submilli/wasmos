//! File content on host bind mounts: reads and writes through an open [`HostFile`], charged
//! to the memory budget, and the same by guest path for callers that hold no description
//! (`execve`, the loader, writeback of a copied mapping).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;

use super::bind::{BindTable, ResolvedBind, host_mode};
use super::host_fs::{HostAccess, HostEntryKind, HostFile};
use crate::budget::BudgetGuard;

impl BindTable {
    /// Reads `file` whole, charged to the budget: `ENOMEM` when it does not fit.
    pub fn read_all_file_budgeted(
        &self,
        file: &dyn HostFile,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
        let mut prev_cap = None::<u64>;
        for _ in 0..8 {
            let meta = file.metadata()?;
            if meta.is_dir() {
                return Err(Errno::Eisdir);
            }
            let cap = match prev_cap {
                None if matches!(meta.kind, HostEntryKind::Other) && meta.len == 0 => 65_536,
                None => meta.len,
                Some(prev) if meta.len > prev => meta.len,
                Some(prev) => prev.saturating_mul(2).max(4096),
            };
            let mut guard = self.budget.try_reserve(cap)?;
            match file.read_all(cap) {
                Ok(data) => {
                    let actual = u64::try_from(data.len()).map_err(|_| Errno::Enomem)?;
                    if actual > guard.bytes() {
                        let extra = self.budget.try_reserve(actual.saturating_sub(guard.bytes()))?;
                        guard.absorb(extra);
                    } else if guard.bytes() > actual {
                        guard.release_partial(guard.bytes().saturating_sub(actual));
                    }
                    return Ok((data, guard));
                }
                Err(Errno::Enomem) => {
                    drop(guard);
                    prev_cap = Some(cap);
                }
                Err(e) => return Err(e),
            }
        }
        Err(Errno::Enomem)
    }

    /// Reads up to `max_len` bytes of `file` from `offset`, charged to the budget.
    pub fn read_file_at_budgeted(
        &self,
        file: &dyn HostFile,
        offset: u64,
        max_len: usize,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
        let meta = file.metadata()?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        let bounded = if matches!(meta.kind, HostEntryKind::File) {
            let rem = meta.len.saturating_sub(offset);
            usize::try_from(rem).unwrap_or(usize::MAX).min(max_len)
        } else {
            max_len
        };
        let reserve = u64::try_from(bounded).map_err(|_| Errno::Enomem)?;
        let mut guard = self.budget.try_reserve(reserve)?;
        let data = file.read_at(offset, bounded)?;
        let actual = u64::try_from(data.len()).unwrap_or(reserve);
        if guard.bytes() > actual {
            guard.release_partial(guard.bytes().saturating_sub(actual));
        }
        Ok((data, guard))
    }

    /// Writes `data` to `file` at `offset`, or at its end if `append`; `ENOSPC` past `limit`.
    pub fn write_file_at(
        file: &dyn HostFile,
        offset: u64,
        data: &[u8],
        append: bool,
        limit: u64,
    ) -> Result<(usize, u64), Errno> {
        let data_len = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        let pos = if append { file.metadata()?.len } else { offset };
        if pos.checked_add(data_len).ok_or(Errno::Efbig)? > limit {
            return Err(Errno::Enospc);
        }
        file.write_at(offset, data, append, limit)
    }

    /// Opens the file `b` names. A directory is `EISDIR` and a symlink `ELOOP`.
    pub(super) fn open_file_inner(
        b: &ResolvedBind,
        access: HostAccess,
    ) -> Result<Arc<dyn HostFile>, Errno> {
        if b.synthetic_dir {
            return Err(Errno::Eisdir);
        }
        if access.write && b.read_only {
            return Err(Errno::Erofs);
        }
        b.open_file(access)
    }

    /// Opens the file at `norm_path`, following symlinks inside the mount.
    pub fn open_path(&self, norm_path: &str, access: HostAccess) -> Result<Arc<dyn HostFile>, Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = self.resolve_following_inner(norm_path)?.ok_or(Errno::Enoent)?;
        Self::open_file_inner(&b, access)
    }

    /// Writes through `file`, the host file a description or a mapping holds, or by path
    /// for one that holds none.
    pub fn write_held_or_path(
        &self,
        file: Option<&dyn HostFile>,
        norm_path: &str,
        (offset, append): (u64, bool),
        data: &[u8],
        limit: u64,
    ) -> Result<(usize, u64), Errno> {
        match file {
            Some(file) => Self::write_file_at(file, offset, data, append, limit),
            None => self.write_path_at(norm_path, offset, data, append, limit),
        }
    }

    pub fn write_path_at(
        &self,
        norm_path: &str,
        offset: u64,
        data: &[u8],
        append: bool,
        limit: u64,
    ) -> Result<(usize, u64), Errno> {
        let file = self.open_path(norm_path, HostAccess::WRITE)?;
        Self::write_file_at(&*file, offset, data, append, limit)
    }

    pub fn read_path_at_budgeted(
        &self,
        norm_path: &str,
        offset: u64,
        max_len: usize,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
        let file = self.open_path(norm_path, HostAccess::READ)?;
        self.read_file_at_budgeted(&*file, offset, max_len)
    }

    pub fn read_path_all_budgeted(
        &self,
        norm_path: &str,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
        let file = self.open_path(norm_path, HostAccess::READ)?;
        self.read_all_file_budgeted(&*file)
    }

    pub(crate) fn truncate_inner(b: &ResolvedBind, length: u64) -> Result<(), Errno> {
        Self::open_file_inner(b, HostAccess::WRITE)?.set_len(length)
    }

    pub fn truncate_path(&self, norm_path: &str, length: u64) -> Result<(), Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = self.resolve_following_inner(norm_path)?.ok_or(Errno::Enoent)?;
        Self::truncate_inner(&b, length)
    }

    /// Opens `norm_path` with `O_CREAT`, creating it with `mode` (already masked by the
    /// caller's umask) when it is missing. Returns the file when this call created it, open
    /// for `access`, and `None` when it was there already.
    pub(crate) fn ensure_file_inner(
        &self,
        norm_path: &str,
        mode: u32,
        truncate: bool,
        exclusive: bool,
        access: HostAccess,
    ) -> Result<Option<Arc<dyn HostFile>>, Errno> {
        if exclusive {
            if let Some(nf) = self.resolve_nofollow_inner(norm_path)? {
                if nf.is_mount_root || nf.synthetic_dir || nf.metadata().is_ok() {
                    return Err(Errno::Eexist);
                }
                if nf.read_only {
                    return Err(Errno::Erofs);
                }
            }
        }
        let b = self.resolve_following_inner(norm_path)?.ok_or(Errno::Enoent)?;
        if b.synthetic_dir {
            return if exclusive { Err(Errno::Eexist) } else { Err(Errno::Eisdir) };
        }
        let check_rw = || (!b.read_only).then_some(()).ok_or(Errno::Erofs);
        let existing = |truncate: bool| {
            if truncate {
                check_rw()?;
                Self::truncate_inner(&b, 0)?;
            }
            Ok(None)
        };
        match b.metadata() {
            Ok(meta) if meta.is_dir() => Err(Errno::Eisdir),
            Ok(meta) if meta.is_symlink() => Err(Errno::Eloop),
            Ok(_) if exclusive => Err(Errno::Eexist),
            Ok(_) => existing(truncate),
            Err(Errno::Enoent) => {
                check_rw()?;
                let (dir, name) = b.entry()?;
                match dir.create_file(name, host_mode(mode, false), access) {
                    Ok(file) => Ok(Some(file)),
                    // Another creator won the race: an ordinary open of what it made.
                    Err(Errno::Eexist) if !exclusive => existing(truncate),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) fn ensure_file(
        &self,
        norm_path: &str,
        mode: u32,
        truncate: bool,
        exclusive: bool,
    ) -> Result<(), Errno> {
        let _ns = self.ns_write_for(norm_path);
        self.ensure_file_inner(norm_path, mode, truncate, exclusive, HostAccess::WRITE).map(|_| ())
    }
}
