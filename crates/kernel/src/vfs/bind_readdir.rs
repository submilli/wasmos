//! Budgeted host bind-mount `readdir` and `readdir_page_budgeted` with synthetic child mounts.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::PoisonError;

use wasmos_abi::Errno;
use wasmos_abi::linux::{DT_DIR, DT_LNK, DT_REG, DT_UNKNOWN};
use wasmos_abi::wire::DirEntry;

use super::bind::{BindTable, ResolvedBind};
use super::host_fs::{HostEntryKind, HostFile, HostFileMapping};
use super::path::{hash_ino, join_clean};
use crate::budget::BudgetGuard;

const ENTRY_BUDGET_OVERHEAD: u64 = 32;
const MAX_PAGE_ENTRIES: usize = 2048;

fn entry_cost(name: &str) -> u64 {
    u64::try_from(name.len())
        .unwrap_or(u64::MAX)
        .saturating_add(ENTRY_BUDGET_OVERHEAD)
}

fn kind_to_dtype(kind: HostEntryKind) -> u8 {
    match kind {
        HostEntryKind::Dir => DT_DIR,
        HostEntryKind::Symlink => DT_LNK,
        HostEntryKind::File => DT_REG,
        HostEntryKind::Other => DT_UNKNOWN,
    }
}

impl BindTable {
    /// Collects synthetic immediate child directory names under `norm_path` (`"dev"`, `"proc"` at
    /// `"/"`, plus the next path component of any nested bind mount rooted beneath `norm_path`).
    pub(super) fn synthetic_child_dirs(&self, norm_path: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if norm_path == "/" {
            out.insert("dev".to_string());
            out.insert("proc".to_string());
        }
        for b in self.binds.iter() {
            if b.guest_prefix == norm_path || b.guest_prefix == "/" {
                continue;
            }
            let rel = if norm_path == "/" {
                b.guest_prefix.strip_prefix('/')
            } else {
                b.guest_prefix
                    .strip_prefix(norm_path)
                    .and_then(|r| r.strip_prefix('/'))
            };
            if let Some(sub) = rel {
                if let Some(first) = sub.split('/').next().filter(|s| !s.is_empty()) {
                    out.insert(first.to_string());
                }
            }
        }
        out
    }

    fn build_synthetic_prefix(&self, norm_path: &str) -> (Vec<DirEntry>, BTreeSet<String>) {
        let synth_children = self.synthetic_child_dirs(norm_path);
        let mut exclude = synth_children.clone();
        exclude.insert(".".to_string());
        exclude.insert("..".to_string());
        exclude.extend(self.hidden_children(norm_path));

        let mut prefix = Vec::with_capacity(synth_children.len().saturating_add(2));
        prefix.push(DirEntry {
            ino: hash_ino(norm_path),
            dtype: DT_DIR,
            name: ".".to_string(),
        });
        prefix.push(DirEntry {
            ino: 1,
            dtype: DT_DIR,
            name: "..".to_string(),
        });
        for child in synth_children {
            prefix.push(DirEntry {
                ino: hash_ino(&join_clean(norm_path, &child)),
                dtype: DT_DIR,
                name: child,
            });
        }
        (prefix, exclude)
    }

    pub(crate) fn readdir_budgeted_inner(
        &self,
        norm_path: &str,
        b: &ResolvedBind,
    ) -> Result<(Vec<DirEntry>, BudgetGuard), Errno> {
        let (prefix, exclude) = self.build_synthetic_prefix(norm_path);
        let mut guard = self.budget.try_reserve(0)?;
        let mut out = Vec::new();
        for ent in prefix {
            let g = self.budget.try_reserve(entry_cost(&ent.name))?;
            guard.absorb(g);
            out.push(ent);
        }
        if b.synthetic_dir {
            return Ok((out, guard));
        }
        let avail = self.budget.limit().saturating_sub(self.budget.used());
        let cap = usize::try_from(avail / ENTRY_BUDGET_OVERHEAD).unwrap_or(usize::MAX);
        if cap == 0 {
            let (probe, truncated) = self.host_fs.readdir_page(
                &b.host_path,
                &exclude,
                0,
                1,
                avail,
                ENTRY_BUDGET_OVERHEAD,
            )?;
            if truncated || !probe.is_empty() {
                return Err(Errno::Enomem);
            }
            return Ok((out, guard));
        }
        let (items, truncated) = self.host_fs.readdir_page(
            &b.host_path,
            &exclude,
            0,
            cap.saturating_add(1),
            avail,
            ENTRY_BUDGET_OVERHEAD,
        )?;
        if truncated || items.len() > cap {
            return Err(Errno::Enomem);
        }
        for (name, kind) in items {
            let g = self.budget.try_reserve(entry_cost(&name))?;
            guard.absorb(g);
            out.push(DirEntry {
                ino: hash_ino(&join_clean(norm_path, &name)),
                dtype: kind_to_dtype(kind),
                name,
            });
        }
        Ok((out, guard))
    }

    /// Reads a budget-bounded page of directory entries starting at `start_idx`, for
    /// `sys_getdents64` on a directory whose whole listing does not fit the memory budget.
    ///
    /// Each page opens a fresh host directory stream and skips `host_skip` entries rather than
    /// holding an open host `DIR*` across guest syscalls, so an entry removed between pages
    /// shifts the rest and one is missed; the whole listing (`readdir_path_budgeted`) has no
    /// such gap and is what `getdents64` uses when it fits.
    pub fn readdir_page_budgeted(
        &self,
        norm_path: &str,
        start_idx: usize,
        max_bytes: usize,
    ) -> Result<(Vec<DirEntry>, BudgetGuard), Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = self.resolve_following_inner(norm_path)?.ok_or(Errno::Enoent)?;
        if !b.synthetic_dir && !self.host_fs.symlink_metadata(&b.host_path)?.is_dir() {
            return Err(Errno::Enotdir);
        }
        let avail = self.budget.limit().saturating_sub(self.budget.used());
        let budget_cap = usize::try_from(avail / ENTRY_BUDGET_OVERHEAD)
            .unwrap_or(usize::MAX)
            .max(1);
        let want_entries = (max_bytes / 24)
            .saturating_add(1)
            .min(MAX_PAGE_ENTRIES)
            .min(budget_cap);

        let (prefix, exclude) = self.build_synthetic_prefix(&b.guest_path);
        let synth_len = prefix.len();
        let mut guard = self.budget.try_reserve(0)?;
        let mut out = Vec::new();

        if start_idx < synth_len {
            for ent in prefix.into_iter().skip(start_idx).take(want_entries) {
                match self.budget.try_reserve(entry_cost(&ent.name)) {
                    Ok(g) => {
                        guard.absorb(g);
                        out.push(ent);
                    }
                    Err(e) if out.is_empty() => return Err(e),
                    Err(_) => return Ok((out, guard)),
                }
            }
        }
        if b.synthetic_dir || out.len() >= want_entries {
            return Ok((out, guard));
        }
        let host_skip = start_idx.saturating_sub(synth_len);
        let host_want = want_entries.saturating_sub(out.len());
        let rem_avail = self.budget.limit().saturating_sub(self.budget.used());
        let (items, truncated) = self.host_fs.readdir_page(
            &b.host_path,
            &exclude,
            host_skip,
            host_want,
            rem_avail,
            ENTRY_BUDGET_OVERHEAD,
        )?;
        if items.is_empty() && truncated && out.is_empty() {
            return Err(Errno::Enomem);
        }
        for (name, kind) in items {
            match self.budget.try_reserve(entry_cost(&name)) {
                Ok(g) => {
                    guard.absorb(g);
                    out.push(DirEntry {
                        ino: hash_ino(&join_clean(&b.guest_path, &name)),
                        dtype: kind_to_dtype(kind),
                        name,
                    });
                }
                Err(e) if out.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        Ok((out, guard))
    }

    pub(crate) fn read_all_file_budgeted(
        &self,
        file: &mut dyn HostFile,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
        let mut prev_cap = None::<u64>;
        for _ in 0..8 {
            let meta = file.metadata()?;
            if meta.is_dir() {
                return Err(Errno::Eisdir);
            }
            if meta.is_symlink() {
                return Err(Errno::Eloop);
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

    pub(crate) fn read_at_file_budgeted(
        &self,
        file: &mut dyn HostFile,
        offset: u64,
        max_len: usize,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
        let meta = file.metadata()?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        if meta.is_symlink() {
            return Err(Errno::Eloop);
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

    pub(crate) fn open_read_validated(&self, b: &ResolvedBind) -> Result<Option<Box<dyn HostFile>>, Errno> {
        if b.synthetic_dir {
            return Err(Errno::Eisdir);
        }
        let meta = self.host_fs.symlink_metadata(&b.host_path)?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        if meta.is_symlink() {
            return Err(Errno::Eloop);
        }
        self.host_fs.open_read(&b.host_path)
    }

    /// Opens the regular file at `norm_path` for a shared mapping of the file itself
    /// ([`super::host_fs::HostFs::open_mapping`]), for writing too if `writable` and the mount allows it.
    /// `None` for what cannot be mapped that way; the caller then maps a copy.
    pub fn open_mapping(
        &self,
        norm_path: &str,
        writable: bool,
    ) -> Result<Option<HostFileMapping>, Errno> {
        let _ns = self.ns_read_for(norm_path);
        let b = self.resolve_following_inner(norm_path)?.ok_or(Errno::Enoent)?;
        if b.synthetic_dir || self.host_fs.symlink_metadata(&b.host_path)?.kind != HostEntryKind::File {
            return Ok(None);
        }
        self.host_fs.open_mapping(&b.host_path, writable && !b.read_only)
    }

    pub(crate) fn open_write_validated(
        &self,
        b: &ResolvedBind,
        offset: u64,
        data_len: u64,
        append: bool,
        limit: u64,
    ) -> Result<Option<Box<dyn HostFile>>, Errno> {
        if b.synthetic_dir {
            return Err(Errno::Eisdir);
        }
        if b.read_only {
            return Err(Errno::Erofs);
        }
        let cur_len = match self.host_fs.symlink_metadata(&b.host_path) {
            Ok(meta) if meta.is_dir() => return Err(Errno::Eisdir),
            Ok(meta) if meta.is_symlink() => return Err(Errno::Eloop),
            Ok(meta) => meta.len,
            Err(Errno::Enoent) => 0,
            Err(err) => return Err(err),
        };
        let pos = if append { cur_len } else { offset };
        if pos.checked_add(data_len).ok_or(Errno::Efbig)? > limit {
            return Err(Errno::Enospc);
        }
        self.host_fs.open_write(&b.host_path, append)
    }

    pub(crate) fn write_file_at_striped(
        &self,
        host_path: &Path,
        file: &mut dyn HostFile,
        offset: u64,
        data: &[u8],
        append: bool,
        limit: u64,
    ) -> Result<(usize, u64), Errno> {
        let stripe = usize::try_from(hash_ino(&host_path.to_string_lossy())).unwrap_or(0) & 15;
        let _append_guard = if append {
            self.append_locks
                .get(stripe)
                .map(|m| m.lock().unwrap_or_else(PoisonError::into_inner))
        } else {
            None
        };
        file.write_at(offset, data, append, limit)
    }
}
