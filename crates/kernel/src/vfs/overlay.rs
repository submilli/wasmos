//! Per-OS Copy-on-Write (`MemoryBudget`) inode-and-dentry overlay filesystem (`OverlayTmpFs`).
//!
//! Directory traversal, listings, and name-based cursors live in `overlay_dir.rs`;
//! `rename` and `RENAME_EXCHANGE` live in `overlay_rename.rs`; making and reaping inodes and
//! directory entries, and what the guest's are charged, in `overlay_make.rs`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::base::{BaseEntry, BaseImage};
use super::inode::{
    Dentry, DentryId, FileContent, Ino, Inode, InodeKind, InodeLocks, ROOT_DENTRY, ROOT_INO,
};
use super::path::split_parent;
use crate::budget::{BudgetGuard, MemoryBudget};
use crate::clock::{Clock, FakeClock};

#[path = "overlay_dir.rs"]
mod dir;
#[path = "overlay_ino.rs"]
mod ino_ops;
#[path = "overlay_make.rs"]
mod make;
#[path = "overlay_path.rs"]
mod path_ops;
#[path = "overlay_rename.rs"]
mod rename;
pub use ino_ops::InodeSharedInfo;
pub(super) use make::Made;
pub use path_ops::OverlayOpen;
pub use rename::{RenameMode, Renamed};

const DEFAULT_MTIME: i64 = 1_700_000_000;
const FIRST_DYNAMIC_INO: Ino = 100;

/// Budgeted Copy-on-Write in-memory filesystem backed by an inode table and directory entries,
/// seeded from an immutable [`BaseImage`].
pub struct OverlayTmpFs {
    pub(super) budget: Arc<MemoryBudget>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) inodes: BTreeMap<Ino, Inode>,
    pub(super) dentries: BTreeMap<DentryId, Dentry>,
    pub(super) locked_by_owner: BTreeMap<u64, BTreeSet<Ino>>,
    pub(super) dropped_fifos: Vec<u32>,
    /// What the inodes and directory entries the guest made are charged (`overlay_make.rs`).
    pub(super) meta_charge: BudgetGuard,
    next_ino: Ino,
    next_dentry: DentryId,
}

impl OverlayTmpFs {
    #[must_use]
    pub fn from_base_image(base: &BaseImage, budget: Arc<MemoryBudget>) -> Self {
        let mut fs = Self {
            meta_charge: budget.reservation(),
            budget,
            // Stopped until the OS gives the VFS its own clock (`Vfs::set_clock`).
            clock: Arc::new(FakeClock::default()),
            inodes: BTreeMap::new(),
            dentries: BTreeMap::new(),
            locked_by_owner: BTreeMap::new(),
            dropped_fifos: Vec::new(),
            next_ino: FIRST_DYNAMIC_INO,
            next_dentry: ROOT_DENTRY.saturating_add(1),
        };
        let ts = (DEFAULT_MTIME, 0);
        fs.dentries.insert(
            ROOT_DENTRY,
            Dentry {
                parent: ROOT_INO,
                name: String::new(),
                ino: ROOT_INO,
                unlinked: false,
                open_refs: 0,
                charged: 0,
            },
        );
        fs.inodes.insert(
            ROOT_INO,
            Inode {
                ino: ROOT_INO,
                mode: 0o755,
                uid: 0,
                gid: 0,
                nlink: 2,
                open_refs: 0,
                atime: ts,
                mtime: ts,
                kind: InodeKind::Dir { self_dentry: ROOT_DENTRY, entries: BTreeMap::new() },
                locks: InodeLocks::default(),
                seals: None,
                charged: 0,
            },
        );
        for (path, entry) in base.iter() {
            fs.seed_entry(path, entry);
        }
        for dir in ["/", "/dev", "/dev/pts", "/dev/shm", "/proc", "/sys", "/tmp"] {
            if fs.lookup_dentry(dir).is_none() {
                let mode = if dir == "/tmp" || dir == "/dev/shm" { 0o1777 } else { 0o755 };
                fs.seed_dir_with_mode(dir, mode, ts);
            }
        }
        fs
    }

    fn seed_entry(&mut self, path: &str, entry: &BaseEntry) {
        if path == "/" {
            if let (Some(root), BaseEntry::Dir { mode, uid, gid, mtime }) =
                (self.inodes.get_mut(&ROOT_INO), entry)
            {
                root.mode = *mode & 0o7777;
                root.uid = *uid;
                root.gid = *gid;
                root.atime = (*mtime, 0);
                root.mtime = (*mtime, 0);
            }
            return;
        }
        let Some((parent_path, name)) = split_parent(path) else { return };
        let parent_ino = self.ensure_dir_chain(parent_path);
        if let BaseEntry::Dir { mode, uid, gid, mtime } = entry {
            if let Some(existing_ino) = self.child_ino(parent_ino, name) {
                if let Some(existing) = self.inodes.get_mut(&existing_ino) {
                    if existing.is_dir() {
                        existing.mode = *mode & 0o7777;
                        existing.uid = *uid;
                        existing.gid = *gid;
                        existing.atime = (*mtime, 0);
                        existing.mtime = (*mtime, 0);
                        return;
                    }
                }
            }
            let _ = self.attach_new_dir(parent_ino, name, *mode, (*uid, *gid), (*mtime, 0), Made::Seeded);
            return;
        }
        let (ts, mode, uid, gid, kind) = match entry {
            BaseEntry::File { mode, uid, gid, mtime, data } => (
                (*mtime, 0),
                *mode & 0o7777,
                *uid,
                *gid,
                InodeKind::File { content: FileContent::Shared(Arc::clone(data)) },
            ),
            BaseEntry::Symlink { target, mtime } => {
                ((*mtime, 0), 0o777, 0, 0, InodeKind::Symlink { target: target.clone() })
            }
            BaseEntry::Dir { .. } => return,
        };
        let _ = self.attach_new_leaf(parent_ino, name, mode, uid, gid, ts, kind, Made::Seeded);
    }

    fn seed_dir_with_mode(&mut self, norm_path: &str, mode: u32, ts: (i64, i64)) {
        if let Some((parent_path, name)) = split_parent(norm_path) {
            let parent_ino = self.ensure_dir_chain(parent_path);
            if self.child_ino(parent_ino, name).is_none() {
                let _ = self.attach_new_dir(parent_ino, name, mode, (0, 0), ts, Made::Seeded);
            }
        }
    }

    /// Seeds an immutable shared file into the overlay without charging the guest's memory budget.
    pub fn seed_readonly_file(&mut self, path: &str, mode: u32, data: Arc<[u8]>) {
        let entry = BaseEntry::File { mode: mode & 0o555, uid: 0, gid: 0, mtime: DEFAULT_MTIME, data };
        self.seed_entry(path, &entry);
    }

    pub fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.clock = clock;
    }

    pub(super) fn now(&self) -> (i64, i64) {
        let d = self.clock.realtime();
        (i64::try_from(d.as_secs()).unwrap_or(i64::MAX), i64::from(d.subsec_nanos()))
    }

    pub(super) fn alloc_ino(&mut self) -> Ino {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        ino
    }

    pub(super) fn alloc_dentry(&mut self) -> DentryId {
        let id = self.next_dentry;
        self.next_dentry = self.next_dentry.saturating_add(1);
        id
    }

    pub(super) fn child_ino(&self, dir_ino: Ino, name: &str) -> Option<Ino> {
        let InodeKind::Dir { entries, .. } = &self.inodes.get(&dir_ino)?.kind else {
            return None;
        };
        let d_id = *entries.get(name)?;
        self.dentries.get(&d_id).map(|d| d.ino)
    }

    pub fn retain_open(&mut self, ino: Ino, dentry: DentryId) {
        if let Some(node) = self.inodes.get_mut(&ino) {
            node.open_refs = node.open_refs.saturating_add(1);
        }
        if let Some(d) = self.dentries.get_mut(&dentry) {
            d.open_refs = d.open_refs.saturating_add(1);
        }
    }

    pub fn release_open(&mut self, ino: Ino, dentry: DentryId) {
        if let Some(d) = self.dentries.get_mut(&dentry) {
            d.open_refs = d.open_refs.saturating_sub(1);
        }
        if let Some(node) = self.inodes.get_mut(&ino) {
            node.open_refs = node.open_refs.saturating_sub(1);
        }
        self.maybe_reap_dentry(dentry);
        self.maybe_reap_inode(ino);
    }

    pub fn drain_dropped_fifos(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.dropped_fifos)
    }

    #[must_use]
    pub fn budget_limit(&self) -> u64 {
        self.budget.limit()
    }

    #[must_use]
    pub fn owned_bytes(&self) -> u64 {
        self.inodes.values().fold(0_u64, |acc, inode| match &inode.kind {
            InodeKind::File { content: FileContent::Owned(bv) } => {
                acc.saturating_add(u64::try_from(bv.len()).unwrap_or(0))
            }
            _ => acc,
        })
    }

    #[must_use]
    pub fn fifo_pipe_id(&self, norm_path: &str) -> Option<u32> {
        let ino = self.lookup_ino(norm_path)?;
        match self.inodes.get(&ino)?.kind {
            InodeKind::Fifo { pipe_id } => Some(pipe_id),
            _ => None,
        }
    }

    #[must_use]
    pub fn contains(&self, norm_path: &str) -> bool {
        self.lookup_dentry(norm_path).is_some()
    }

    #[must_use]
    pub fn is_non_dir(&self, norm_path: &str) -> bool {
        self.lookup_ino(norm_path)
            .and_then(|ino| self.inodes.get(&ino))
            .is_some_and(|n| !n.is_dir())
    }

    #[must_use]
    pub fn inode_is_dir(&self, ino: Ino) -> bool {
        self.inodes.get(&ino).is_some_and(Inode::is_dir)
    }

    #[must_use]
    pub fn inode_summary(&self, ino: Ino) -> Option<(Ino, bool, u32)> {
        let n = self.inodes.get(&ino)?;
        Some((n.ino, n.is_dir(), n.nlink))
    }

    #[must_use]
    pub fn is_memfd_ino(&self, ino: Ino) -> bool {
        self.inodes.get(&ino).is_some_and(|n| n.seals.is_some())
    }

    #[must_use]
    pub fn inode_mount_id(&self, ino: Ino, dentry: DentryId) -> u32 {
        if self.is_memfd_ino(ino) {
            return super::mounts::MEMFD_MOUNT_ID;
        }
        if let Some((path, _)) = self.reconstruct_dentry_path(dentry) {
            if super::is_dev_shm_mount(&path) || super::is_under_dev_shm(&path) {
                return super::mounts::DEVSHM_MOUNT_ID;
            }
        }
        super::mounts::ROOT_MOUNT_ID
    }

    #[must_use]
    pub fn symlink_target(&self, norm_path: &str) -> Option<String> {
        let ino = self.lookup_ino(norm_path)?;
        match &self.inodes.get(&ino)?.kind {
            InodeKind::Symlink { target } => Some(target.clone()),
            _ => None,
        }
    }

    pub fn ensure_dir_chain(&mut self, norm_path: &str) -> Ino {
        let mut cur = ROOT_INO;
        for seg in norm_path.split('/').filter(|s| !s.is_empty()) {
            if let Some(next_ino) = self.child_ino(cur, seg) {
                if self.inode_is_dir(next_ino) {
                    cur = next_ino;
                    continue;
                }
            }
            let made = self.attach_new_dir(cur, seg, 0o755, (0, 0), (DEFAULT_MTIME, 0), Made::Seeded);
            let Ok((new_ino, _)) = made else { return cur };
            cur = new_ino;
        }
        cur
    }
}
