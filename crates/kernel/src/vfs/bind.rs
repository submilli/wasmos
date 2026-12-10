//! The host bind-mount table (`BindTable`): which guest paths are host mounts, what a walk
//! into one resolves to ([`ResolvedBind`]), and namespace `RwLock` serialization.
//!
//! A mount is rooted at a capability the embedder opened ([`BindRoot`]); the kernel holds no
//! host path (`docs/arch.md` §5.4). The walk is `bind_walk.rs`, file I/O `bind_io.rs`,
//! listings `bind_readdir.rs`, and the operations on names `bind_names.rs`.

#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use wasmos_abi::Errno;
use wasmos_abi::linux::{S_IFDIR, S_IFLNK, S_IFREG};
use wasmos_abi::wire::KStat;

use super::bind_names::NameJournal;
pub use mode::host_mode;
use super::dev_proc::{DevFs, ProcFs};
use super::host_fs::{HostAccess, HostDir, HostEntryKind, HostFile, HostMetadata};
use super::path::hash_ino;
use super::sysfs::SysFs;
use crate::budget::MemoryBudget;

#[path = "bind_mode.rs"]
mod mode;

/// What a host mount is rooted at.
#[derive(Clone, Debug)]
pub enum BindRoot {
    /// A directory: the mount is the tree under it.
    Dir(Arc<dyn HostDir>),
    /// One file, by its name in the directory that holds it. The mount is that entry and
    /// nothing else of the directory.
    File { dir: Arc<dyn HostDir>, name: String },
}

/// Host bind mount (`-v /host:/guest[:ro]`).
#[derive(Clone, Debug)]
pub struct BindMount {
    pub guest_prefix: String,
    pub root: BindRoot,
    pub read_only: bool,
}

/// Where a guest path leads inside a bind mount: an entry of an open host directory.
#[derive(Clone, Debug)]
pub struct ResolvedBind {
    pub mount_idx: usize,
    /// The directory that holds the entry, or the mount's root directory itself when `name`
    /// is empty. `None` where the host has no such directory: at and under a directory made
    /// up above a nested mount point.
    pub dir: Option<Arc<dyn HostDir>>,
    /// The entry's name in `dir`. The entry may not exist.
    pub name: String,
    /// The entry itself, when it is a directory the walk went into.
    pub opened: Option<Arc<dyn HostDir>>,
    pub guest_path: String,
    pub read_only: bool,
    pub is_mount_root: bool,
    pub final_is_symlink: bool,
    pub synthetic_dir: bool,
}

impl ResolvedBind {
    /// The directory holding the entry and the entry's name, for an operation on the name.
    /// `ENOENT` where the host has no such directory, `EPERM` for a mount's root directory.
    pub fn entry(&self) -> Result<(&Arc<dyn HostDir>, &str), Errno> {
        let dir = self.dir.as_ref().ok_or(Errno::Enoent)?;
        if self.name.is_empty() {
            return Err(Errno::Eperm);
        }
        Ok((dir, &self.name))
    }

    /// The entry's own metadata (`lstat`).
    pub fn metadata(&self) -> Result<HostMetadata, Errno> {
        let dir = self.dir.as_ref().ok_or(Errno::Enoent)?;
        if self.name.is_empty() { dir.metadata() } else { dir.lookup(&self.name) }
    }

    /// Opens the entry as a directory.
    pub fn open_dir(&self) -> Result<Arc<dyn HostDir>, Errno> {
        if let Some(opened) = &self.opened {
            return Ok(Arc::clone(opened));
        }
        let dir = self.dir.as_ref().ok_or(Errno::Enoent)?;
        if self.name.is_empty() { Ok(Arc::clone(dir)) } else { dir.open_dir(&self.name) }
    }

    /// Opens the entry as a file.
    pub fn open_file(&self, access: HostAccess) -> Result<Arc<dyn HostFile>, Errno> {
        let dir = self.dir.as_ref().ok_or(Errno::Enoent)?;
        if self.name.is_empty() {
            return Err(Errno::Eisdir);
        }
        dir.open_file(&self.name, access)
    }
}

#[derive(Clone)]
pub struct BindTable {
    pub(super) budget: Arc<MemoryBudget>,
    pub(super) binds: Arc<[BindMount]>,
    ns_locks: Arc<[RwLock<()>]>,
    pub(super) journal: Arc<Mutex<NameJournal>>,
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
    pub(crate) fn new(budget: Arc<MemoryBudget>) -> Self {
        Self { budget, binds: Arc::from([]), ns_locks: Arc::from([]), journal: Arc::default() }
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

    pub(crate) fn add_mount(&mut self, guest_prefix: String, root: BindRoot, read_only: bool) {
        let mut list = self.binds.to_vec();
        list.push(BindMount { guest_prefix, root, read_only });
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

    /// Whether `norm_path` is in a mount that is read-only.
    #[must_use]
    pub fn is_read_only(&self, norm_path: &str) -> bool {
        self.match_mount(norm_path).is_some_and(|(_, bind, _)| bind.read_only)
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

    /// What `stat` reports for a host entry with `meta`, named `norm_path` by the guest.
    #[must_use]
    pub fn stat_of(norm_path: &str, meta: HostMetadata) -> KStat {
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
            st.nlink = u32::try_from(meta.nlink).unwrap_or(u32::MAX);
        }
        st
    }

    pub(crate) fn stat_inner(&self, norm_path: &str, b: &ResolvedBind) -> Result<KStat, Errno> {
        if b.synthetic_dir {
            return Ok(KStat::synthetic(hash_ino(norm_path), S_IFDIR | 0o755, 0, 0, 0));
        }
        Ok(Self::stat_of(norm_path, b.metadata()?))
    }

    pub(crate) fn readlink_inner(&self, b: &ResolvedBind) -> Result<String, Errno> {
        if b.is_mount_root || b.synthetic_dir {
            return Err(Errno::Einval);
        }
        let (dir, name) = b.entry()?;
        dir.readlink(name)
    }

    pub(super) fn validate_symlink_target(target: &str) -> Result<(), Errno> {
        if target.is_empty() {
            return Err(Errno::Enoent);
        }
        if target.contains('\0') {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}
