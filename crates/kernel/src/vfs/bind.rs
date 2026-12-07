//! Sandboxed host bind-mount table (`BindTable`) with component-by-component symlink
//! escape containment (`resolve_in_bind`), namespace `RwLock` serialization, and `MemoryBudget`.

#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use wasmos_abi::Errno;
use wasmos_abi::linux::{S_IFDIR, S_IFLNK, S_IFREG};
use wasmos_abi::wire::KStat;

use super::bind_hidden::HiddenNames;
pub use super::bind_walk::resolve_in_bind;
pub use mode::host_mode;
use super::dev_proc::{DevFs, ProcFs};
use super::host_fs::{HostEntryKind, HostFs};
use super::path::hash_ino;
use super::sysfs::SysFs;
use crate::budget::{BudgetGuard, MemoryBudget};

#[cfg(test)]
#[path = "mem_host_fs.rs"]
pub(crate) mod mem_host_fs;
#[path = "bind_mode.rs"]
mod mode;

/// Host bind mount (`-v /host:/guest[:ro]`).
#[derive(Clone, Debug)]
pub struct BindMount {
    pub guest_prefix: String,
    pub host_root: PathBuf,
    pub read_only: bool,
}

/// Validated bind-mount resolution strictly contained within `bind.host_root`.
#[derive(Clone, Debug)]
pub struct ResolvedBind {
    pub mount_idx: usize,
    pub host_path: PathBuf,
    pub guest_path: String,
    pub read_only: bool,
    pub is_mount_root: bool,
    pub final_is_symlink: bool,
    pub synthetic_dir: bool,
}

#[derive(Clone)]
pub struct BindTable {
    pub(super) host_fs: Arc<dyn HostFs>,
    pub(super) budget: Arc<MemoryBudget>,
    pub(super) binds: Arc<[BindMount]>,
    pub(super) append_locks: Arc<[Mutex<()>; 16]>,
    ns_locks: Arc<[RwLock<()>]>,
    pub(super) hidden: Arc<Mutex<HiddenNames>>,
}

/// `st_dev` of the in-memory filesystems (`KStat::synthetic`).
const SYNTHETIC_DEV: u64 = 1;

/// `st_dev` a bind-mounted host file reports: the host's, moved off the in-memory filesystems'.
const fn guest_dev(host_dev: u64) -> u64 {
    if host_dev == SYNTHETIC_DEV { host_dev | (1 << 62) } else { host_dev }
}

fn prefix_overlaps(a: &str, b: &str) -> bool {
    a == b
        || a == "/"
        || b == "/"
        || b.strip_prefix(a).is_some_and(|r| r.starts_with('/'))
        || a.strip_prefix(b).is_some_and(|r| r.starts_with('/'))
}

impl BindTable {
    pub(crate) fn new(host_fs: Arc<dyn HostFs>, budget: Arc<MemoryBudget>) -> Self {
        Self {
            host_fs,
            budget,
            binds: Arc::from([]),
            append_locks: Arc::new([(); 16].map(|()| Mutex::new(()))),
            ns_locks: Arc::from([]),
            hidden: Arc::default(),
        }
    }

    fn related_mount_indices(&self, paths: &[&str]) -> Vec<usize> {
        let mut out = Vec::new();
        for &p in paths {
            if let Some((_, primary, _)) = self.match_mount(p) {
                for (idx, b) in self.binds.iter().enumerate() {
                    if prefix_overlaps(&b.guest_prefix, &primary.guest_prefix) {
                        out.push(idx);
                    }
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    pub(super) fn ns_read_for(&self, norm_path: &str) -> Vec<RwLockReadGuard<'_, ()>> {
        self.related_mount_indices(&[norm_path])
            .into_iter()
            .filter_map(|i| self.ns_locks.get(i))
            .map(|l| l.read().unwrap_or_else(PoisonError::into_inner))
            .collect()
    }

    pub(super) fn ns_write_for(&self, norm_path: &str) -> Vec<RwLockWriteGuard<'_, ()>> {
        self.ns_write_for_paths(&[norm_path])
    }

    pub(super) fn ns_write_for_pair(
        &self,
        p1: &str,
        p2: &str,
    ) -> Vec<RwLockWriteGuard<'_, ()>> {
        self.ns_write_for_paths(&[p1, p2])
    }

    fn ns_write_for_paths(&self, paths: &[&str]) -> Vec<RwLockWriteGuard<'_, ()>> {
        self.related_mount_indices(paths)
            .into_iter()
            .filter_map(|i| self.ns_locks.get(i))
            .map(|l| l.write().unwrap_or_else(PoisonError::into_inner))
            .collect()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.binds.is_empty()
    }

    /// The host bind mounts, deepest mount point first.
    #[must_use]
    pub fn bind_mounts(&self) -> &[BindMount] {
        &self.binds
    }

    pub(crate) fn add_mount(&mut self, guest_prefix: String, host_root: PathBuf, read_only: bool) {
        let host_root = self.host_fs.canonicalize(&host_root).unwrap_or(host_root);
        self.add_canonical_mount(guest_prefix, host_root, read_only);
    }

    pub(crate) fn add_canonical_mount(
        &mut self,
        guest_prefix: String,
        host_root: PathBuf,
        read_only: bool,
    ) {
        let mut list = self.binds.to_vec();
        list.push(BindMount { guest_prefix, host_root, read_only });
        list.sort_by_key(|a| Reverse(a.guest_prefix.len()));
        let locks: Vec<RwLock<()>> = (0..list.len()).map(|_| RwLock::new(())).collect();
        self.binds = Arc::from(list);
        self.ns_locks = Arc::from(locks);
    }

    pub(crate) fn is_mount_root(&self, norm_path: &str) -> bool {
        self.binds.iter().any(|b| b.guest_prefix == norm_path)
    }

    pub(crate) fn is_mount_or_ancestor(&self, norm_path: &str) -> bool {
        self.binds.iter().any(|b| {
            b.guest_prefix == norm_path
                || (norm_path == "/" && !self.binds.is_empty())
                || b.guest_prefix.strip_prefix(norm_path).is_some_and(|r| r.starts_with('/'))
        })
    }

    pub(crate) fn is_strict_mount_ancestor(&self, norm_path: &str) -> bool {
        !self.is_mount_root(norm_path) && self.is_mount_or_ancestor(norm_path)
    }

    pub(crate) fn matches(&self, norm_path: &str) -> bool {
        self.match_mount(norm_path).is_some()
    }

    pub(super) fn match_mount<'a, 'p>(
        &'a self,
        norm_path: &'p str,
    ) -> Option<(usize, &'a BindMount, &'p str)> {
        if ProcFs::is_proc_path(norm_path)
            || SysFs::is_sys_path(norm_path)
            || DevFs::is_builtin(norm_path)
        {
            return None;
        }
        let is_dev_subpath = norm_path == "/dev" || norm_path.starts_with("/dev/");
        for (idx, b) in self.binds.iter().enumerate() {
            if norm_path == b.guest_prefix {
                return Some((idx, b, ""));
            }
            if b.guest_prefix == "/" {
                if is_dev_subpath {
                    continue;
                }
                if let Some(rel) = norm_path.strip_prefix('/') {
                    return Some((idx, b, rel));
                }
            } else if let Some(rel) =
                norm_path.strip_prefix(&b.guest_prefix).and_then(|r| r.strip_prefix('/'))
            {
                return Some((idx, b, rel));
            }
        }
        None
    }

    pub(crate) fn stat_inner(&self, norm_path: &str, b: &ResolvedBind) -> Result<KStat, Errno> {
        if b.synthetic_dir {
            return Ok(KStat::synthetic(hash_ino(norm_path), S_IFDIR | 0o755, 0, 0, 0));
        }
        let meta = self.host_fs.symlink_metadata(&b.host_path)?;
        let mode = match meta.kind {
            HostEntryKind::Dir => S_IFDIR | (meta.mode & 0o7777),
            HostEntryKind::Symlink => S_IFLNK | 0o777,
            HostEntryKind::File | HostEntryKind::Other => S_IFREG | (meta.mode & 0o7777),
        };
        let mut st = KStat::synthetic(hash_ino(norm_path), mode, meta.len, 0, meta.mtime_sec);
        st.atime_nsec = meta.mtime_nsec;
        st.mtime_nsec = meta.mtime_nsec;
        if meta.ino != 0 {
            // The host's identity, so hard links share an inode and count their links, and a
            // host file never takes the `(st_dev, st_ino)` of an overlay inode.
            st.dev = guest_dev(meta.dev);
            st.ino = meta.ino;
            let nlink = meta.nlink.saturating_sub(self.hidden_links(meta.dev, meta.ino));
            st.nlink = u32::try_from(nlink).unwrap_or(u32::MAX);
        }
        Ok(st)
    }

    pub(crate) fn readlink_inner(&self, b: &ResolvedBind) -> Result<String, Errno> {
        if b.is_mount_root || b.synthetic_dir {
            return Err(Errno::Einval);
        }
        Ok(self.host_fs.readlink(&b.host_path)?.to_string_lossy().into_owned())
    }

    pub(crate) fn read_all_inner(
        &self,
        b: &ResolvedBind,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
        if b.synthetic_dir {
            return Err(Errno::Eisdir);
        }
        let mut prev_cap = None::<u64>;
        for _ in 0..8 {
            let meta = self.host_fs.symlink_metadata(&b.host_path)?;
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
            match self.host_fs.read_all(&b.host_path, cap) {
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

    pub(crate) fn read_at_inner(
        &self,
        b: &ResolvedBind,
        offset: u64,
        max_len: usize,
    ) -> Result<(Vec<u8>, BudgetGuard), Errno> {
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
        let bounded = if matches!(meta.kind, HostEntryKind::File) {
            let rem = meta.len.saturating_sub(offset);
            usize::try_from(rem).unwrap_or(usize::MAX).min(max_len)
        } else {
            max_len
        };
        let reserve = u64::try_from(bounded).map_err(|_| Errno::Enomem)?;
        let mut guard = self.budget.try_reserve(reserve)?;
        let data = self.host_fs.read_at(&b.host_path, offset, bounded)?;
        let actual = u64::try_from(data.len()).unwrap_or(reserve);
        if guard.bytes() > actual {
            guard.release_partial(guard.bytes().saturating_sub(actual));
        }
        Ok((data, guard))
    }

    /// Opens `norm_path` with `O_CREAT`, creating it with `mode` (already masked by the
    /// caller's umask) when it is missing: `Ok(true)` when this call created it.
    pub(crate) fn ensure_file_inner(
        &self,
        norm_path: &str,
        mode: u32,
        truncate: bool,
        exclusive: bool,
    ) -> Result<bool, Errno> {
        if exclusive {
            if let Some(nf) = self.resolve_nofollow_inner(norm_path)? {
                if nf.is_mount_root
                    || nf.synthetic_dir
                    || self.host_fs.symlink_metadata(&nf.host_path).is_ok()
                {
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
        match self.host_fs.symlink_metadata(&b.host_path) {
            Ok(meta) if meta.is_dir() => Err(Errno::Eisdir),
            Ok(meta) if meta.is_symlink() => Err(Errno::Eloop),
            Ok(_) if exclusive => Err(Errno::Eexist),
            Ok(_) if truncate => check_rw().and_then(|()| self.host_fs.create_empty(&b.host_path)).map(|()| false),
            Ok(_) => Ok(false),
            Err(Errno::Enoent) => {
                check_rw()?;
                match self.host_fs.create_file(&b.host_path, host_mode(mode, false)) {
                    Ok(()) => Ok(true),
                    // Another creator won the race: an ordinary open of what it made.
                    Err(Errno::Eexist) if !exclusive && truncate => self.host_fs.create_empty(&b.host_path).map(|()| false),
                    Err(Errno::Eexist) if !exclusive => Ok(false),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) fn write_at_inner(
        &self,
        b: &ResolvedBind,
        offset: u64,
        data: &[u8],
        append: bool,
        limit: u64,
    ) -> Result<(usize, u64), Errno> {
        if b.synthetic_dir {
            return Err(Errno::Eisdir);
        }
        if b.read_only {
            return Err(Errno::Erofs);
        }
        let stripe = usize::try_from(hash_ino(&b.host_path.to_string_lossy())).unwrap_or(0) & 15;
        let _append_guard = if append {
            self.append_locks
                .get(stripe)
                .map(|m| m.lock().unwrap_or_else(PoisonError::into_inner))
        } else {
            None
        };
        let data_len = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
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
        self.host_fs.write_at(&b.host_path, offset, data, append, limit)
    }

    pub(crate) fn truncate_inner(&self, b: &ResolvedBind, length: u64) -> Result<(), Errno> {
        if b.synthetic_dir {
            return Err(Errno::Eisdir);
        }
        if b.read_only {
            return Err(Errno::Erofs);
        }
        let meta = self.host_fs.symlink_metadata(&b.host_path)?;
        if meta.is_dir() {
            return Err(Errno::Eisdir);
        }
        if meta.is_symlink() {
            return Err(Errno::Eloop);
        }
        self.host_fs.truncate(&b.host_path, length)
    }

    pub(super) fn validate_symlink_target(
        &self,
        target: &str,
        _b: &ResolvedBind,
    ) -> Result<(), Errno> {
        if target.is_empty() {
            return Err(Errno::Enoent);
        }
        if target.contains('\0') {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}
