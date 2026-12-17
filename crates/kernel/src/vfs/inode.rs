//! Inode table entries, directory entries (`Dentry`), name-based directory cursors, and per-inode
//! advisory byte-range record locks (`docs/arch.md` §11.5; `docs/arch-plan.md` M6-04).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, F_RDLCK, F_UNLCK, F_WRLCK, S_IFDIR, S_IFIFO,
    S_IFLNK, S_IFREG, S_IFSOCK,
};
use wasmos_abi::wire::KStat;

use super::path::read_slice_at;
use crate::budget::{BudgetGuard, BudgetedVec, MemoryBudget};
use crate::charge::{DIR_STREAM_NAME_BYTES, FILE_LOCK_BYTES};
use crate::event::WaitQueue;
use crate::mm::SharedObjectRef;

/// Overlay/tmpfs inode identifier.
pub type Ino = u64;

/// Overlay/tmpfs directory-entry identifier linking `(parent_dir_ino, name)` to an [`Ino`].
pub type DentryId = u64;

/// Fixed inode number of `"/"` on the root overlay tmpfs.
pub const ROOT_INO: Ino = 1;

/// Fixed directory-entry identifier of `"/"` on the root overlay tmpfs.
pub const ROOT_DENTRY: DentryId = 1;

/// Bounded number of recent `(d_off, entry_name)` pairs cached per open directory stream so
/// `telldir`/`seekdir` resolves exact names even when earlier entries were unlinked, while
/// `rm -r` of arbitrarily large directories uses `O(1)` cursor memory.
const MAX_TELL_CACHE: usize = 128;

/// Backing bytes of a regular file in [`super::OverlayTmpFs`].
pub(crate) enum FileContent {
    Shared(Arc<[u8]>),
    Owned(BudgetedVec),
    /// Promoted on the file's first `MAP_SHARED` mapping (`docs/arch.md` §11.5; M6-05).
    /// `logical_len <= object.size()` always holds; `object` never shrinks (I10).
    Mapped {
        object: SharedObjectRef,
        logical_len: u64,
    },
}

impl FileContent {
    #[must_use]
    pub(crate) fn len_u64(&self) -> u64 {
        match self {
            Self::Shared(arc) => u64::try_from(arc.len()).unwrap_or(u64::MAX),
            Self::Owned(vec) => u64::try_from(vec.len()).unwrap_or(u64::MAX),
            Self::Mapped { logical_len, .. } => *logical_len,
        }
    }

    pub(crate) fn read_range(&self, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        match self {
            Self::Shared(arc) => Ok(read_slice_at(arc, offset, max_len)),
            Self::Owned(vec) => Ok(read_slice_at(vec.as_slice(), offset, max_len)),
            Self::Mapped { object, logical_len } => {
                if offset >= *logical_len || max_len == 0 {
                    return Ok(Vec::new());
                }
                let avail = logical_len.saturating_sub(offset);
                let take = usize::try_from(avail).unwrap_or(usize::MAX).min(max_len);
                let mut buf = Vec::new();
                buf.try_reserve_exact(take).map_err(|_| Errno::Enomem)?;
                buf.resize(take, 0);
                object.read_at(offset, &mut buf)?;
                Ok(buf)
            }
        }
    }

    pub(crate) fn read_all(&self) -> Result<Vec<u8>, Errno> {
        match self {
            Self::Shared(arc) => Ok(arc.to_vec()),
            Self::Owned(vec) => Ok(vec.as_slice().to_vec()),
            Self::Mapped { logical_len, .. } => {
                let len = usize::try_from(*logical_len).map_err(|_| Errno::Enomem)?;
                self.read_range(0, len)
            }
        }
    }

    pub(crate) fn read_shared(&self) -> Result<Arc<[u8]>, Errno> {
        match self {
            Self::Shared(arc) => Ok(Arc::clone(arc)),
            Self::Owned(vec) => Ok(Arc::from(vec.as_slice())),
            Self::Mapped { .. } => self.read_all().map(Arc::from),
        }
    }

    pub(crate) fn truncate_to_zero(&mut self, budget: &Arc<MemoryBudget>) -> Result<(), Errno> {
        match self {
            Self::Shared(_) | Self::Owned(_) => {
                *self = Self::Owned(BudgetedVec::new(Arc::clone(budget)));
                Ok(())
            }
            Self::Mapped { object, logical_len } => {
                if *logical_len > 0 {
                    object.zero_range(0, *logical_len)?;
                    *logical_len = 0;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn make_owned(&mut self, budget: &Arc<MemoryBudget>) -> Result<&mut BudgetedVec, Errno> {
        if let Self::Shared(arc) = self {
            let mut bv = BudgetedVec::new(Arc::clone(budget));
            bv.try_extend_from_slice(arc).map_err(|_| Errno::Enospc)?;
            *self = Self::Owned(bv);
        }
        match self {
            Self::Owned(bv) => Ok(bv),
            Self::Shared(_) | Self::Mapped { .. } => Err(Errno::Eio),
        }
    }
}

/// A single normalized half-open POSIX advisory record lock `[start, end)` (`end == u64::MAX` => EOF).
///
/// `owner` is the descriptor-table identifier (`FdTableId::0`, Linux `fl_owner_t = current->files`),
/// and `pid` is the owning process ID reported in `struct flock`'s `l_pid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileLockEntry {
    pub owner: u64,
    pub pid: i32,
    pub kind: i16,
    pub start: u64,
    pub end: u64,
}

impl FileLockEntry {
    #[must_use]
    pub fn conflicts_with(&self, owner: u64, kind: i16, start: u64, end: u64) -> bool {
        self.owner != owner
            && self.start < end
            && start < self.end
            && (self.kind == F_WRLCK || kind == F_WRLCK)
    }
}

/// Per-inode POSIX advisory record lock list and optional waiter queue.
///
/// A process can hold any number of locks on one file (every second byte, say), so each entry
/// is charged to the OS ([`FILE_LOCK_BYTES`]); `ENOLCK` when the budget cannot hold one more.
#[derive(Debug, Default)]
pub struct InodeLocks {
    entries: Vec<FileLockEntry>,
    waiters: Option<WaitQueue>,
    charge: Option<BudgetGuard>,
}

impl InodeLocks {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn has_waiters(&self) -> bool {
        self.waiters.is_some()
    }

    #[must_use]
    pub fn has_owner(&self, owner: u64) -> bool {
        self.entries.iter().any(|e| e.owner == owner)
    }

    pub fn holder_owners(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries.iter().map(|e| e.owner)
    }

    #[must_use]
    pub fn get_conflict(
        &self,
        owner: u64,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Option<FileLockEntry> {
        self.entries
            .iter()
            .copied()
            .find(|e| e.conflicts_with(owner, kind, start, end))
    }

    pub fn wait_queue(&mut self) -> WaitQueue {
        self.waiters.get_or_insert_with(WaitQueue::new).clone()
    }

    pub fn take_wake_queue(&mut self) -> Option<WaitQueue> {
        if self.entries.is_empty() {
            self.waiters.take()
        } else {
            self.waiters.clone()
        }
    }

    /// The entries as a charge.
    fn cost(entries: usize) -> u64 {
        u64::try_from(entries).unwrap_or(u64::MAX).saturating_mul(FILE_LOCK_BYTES)
    }

    /// Applies `F_RDLCK`, `F_WRLCK`, or `F_UNLCK` for `(owner, pid, [start, end))`.
    /// Returns `Ok(true)` when any existing lock was released or downgraded. The list it
    /// leaves is charged to `budget` first: on `ENOLCK` nothing changed.
    pub fn set_lock(
        &mut self,
        budget: &Arc<MemoryBudget>,
        owner: u64,
        pid: i32,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Result<bool, Errno> {
        if kind != F_UNLCK && self.get_conflict(owner, kind, start, end).is_some() {
            return Err(Errno::Eagain);
        }
        let mut next = Vec::with_capacity(self.entries.len().saturating_add(2));
        let mut released_or_downgraded = false;

        for &e in &self.entries {
            if e.owner != owner || e.end <= start || end <= e.start {
                next.push(e);
                continue;
            }
            if kind == F_UNLCK || (e.kind == F_WRLCK && kind == F_RDLCK) {
                released_or_downgraded = true;
            }
            if e.start < start {
                next.push(FileLockEntry { owner, pid: e.pid, kind: e.kind, start: e.start, end: start });
            }
            if e.end > end {
                next.push(FileLockEntry { owner, pid: e.pid, kind: e.kind, start: end, end: e.end });
            }
        }
        if kind != F_UNLCK {
            next.push(FileLockEntry { owner, pid, kind, start, end });
        }

        next.sort_by_key(|e| (e.owner, e.start, e.end));
        let mut merged: Vec<FileLockEntry> = Vec::with_capacity(next.len());
        for cur in next {
            if let Some(prev) = merged.last_mut() {
                if prev.owner == cur.owner && prev.kind == cur.kind && prev.end >= cur.start {
                    prev.end = prev.end.max(cur.end);
                    continue;
                }
            }
            merged.push(cur);
        }
        self.charge
            .get_or_insert_with(|| budget.reservation())
            .try_resize(Self::cost(merged.len()))
            .map_err(|_| Errno::Enolck)?;
        self.entries = merged;
        Ok(released_or_downgraded)
    }

    /// Releases every lock held by `owner` on this inode (POSIX `close(2)` / descriptor-table exit).
    pub fn release_owner(&mut self, owner: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.owner != owner);
        if let Some(charge) = &mut self.charge {
            charge.shrink(Self::cost(before.saturating_sub(self.entries.len())));
        }
        self.entries.len() != before
    }
}

/// Type-specific payload of an [`Inode`].
pub(crate) enum InodeKind {
    Dir {
        /// This directory's own [`DentryId`] (used to find its parent and live path in `O(depth)`).
        self_dentry: DentryId,
        /// Direct child directory entries keyed by component name in lexical order.
        entries: BTreeMap<String, DentryId>,
    },
    File {
        content: FileContent,
    },
    Symlink {
        target: String,
    },
    Socket,
    Fifo {
        pipe_id: u32,
    },
}

/// One VFS inode in [`super::OverlayTmpFs`].
pub(crate) struct Inode {
    pub ino: Ino,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub open_refs: u32,
    pub atime: (i64, i64),
    pub mtime: (i64, i64),
    pub kind: InodeKind,
    pub locks: InodeLocks,
    /// File seal bitmask (`F_SEAL_*`) for `memfd_create` inodes; `None` for regular VFS inodes.
    pub seals: Option<u32>,
    /// What the inode is charged to the OS's budget and gives back when reaped; 0 for one
    /// the image brought (`overlay_make.rs`).
    pub charged: u32,
}

impl Inode {
    #[must_use]
    pub(crate) const fn is_dir(&self) -> bool {
        matches!(self.kind, InodeKind::Dir { .. })
    }

    #[must_use]
    pub(crate) const fn is_symlink(&self) -> bool {
        matches!(self.kind, InodeKind::Symlink { .. })
    }

    #[must_use]
    pub(crate) const fn dtype(&self) -> u8 {
        match self.kind {
            InodeKind::Dir { .. } => DT_DIR,
            InodeKind::File { .. } => DT_REG,
            InodeKind::Symlink { .. } => DT_LNK,
            InodeKind::Socket => DT_SOCK,
            InodeKind::Fifo { .. } => DT_FIFO,
        }
    }

    #[must_use]
    pub(crate) fn to_kstat(&self) -> KStat {
        let (mode_bits, size) = match &self.kind {
            InodeKind::Dir { .. } => (S_IFDIR | self.mode, 4096_u64),
            InodeKind::File { content } => (S_IFREG | self.mode, content.len_u64()),
            InodeKind::Symlink { target } => {
                (S_IFLNK | 0o777, u64::try_from(target.len()).unwrap_or(0))
            }
            InodeKind::Socket => (S_IFSOCK | self.mode, 0),
            InodeKind::Fifo { .. } => (S_IFIFO | self.mode, 0),
        };
        let mut st = KStat::synthetic(self.ino, mode_bits, size, 0, self.mtime.0);
        // `memfd_create` inodes keep `nlink == 0` for automatic reaping on last close while
        // reporting `st_nlink == 1` to `fstat`, matching Linux's unhashed `shmem` dentry.
        st.nlink = if self.seals.is_some() { 1 } else { self.nlink };
        st.uid = self.uid;
        st.gid = self.gid;
        st.atime_sec = self.atime.0;
        st.atime_nsec = self.atime.1;
        st.mtime_nsec = self.mtime.1;
        st
    }
}

/// Directory entry linking `(parent, name)` to `ino`. Held by its parent directory while linked
/// and by open file descriptions (`open_refs > 0`) so descriptors follow renames in `O(1)` and
/// format ` (deleted)` in `/proc/<pid>/fd` after `unlink` without any hidden directory.
#[derive(Clone, Debug)]
pub(crate) struct Dentry {
    pub parent: Ino,
    pub name: String,
    pub ino: Ino,
    pub unlinked: bool,
    pub open_refs: u32,
    /// What the entry is charged, as [`Inode::charged`].
    pub charged: u32,
}

/// Position of a name-based directory stream over an overlay directory inode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum DirCursor {
    /// Before `"."` (`pos == 0`).
    #[default]
    Dot,
    /// After `"."`, before `".."` (`pos == 1`).
    DotDot,
    /// After `".."`, before the first named child (`pos == 2`).
    Children,
    /// Strictly after `name` in `BTreeMap` lexical order.
    After(String),
    /// Reached end-of-directory; stays at EOF until rewound or sought.
    End,
}

/// Per-open-description directory stream state with a name-based [`DirCursor`] and bounded
/// `telldir`/`seekdir` cookie recall.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirCursorState {
    pub cursor: DirCursor,
    pub pos: u64,
    tell_cache: VecDeque<(u64, String)>,
    /// What `tell_cache` holds, by [`Self::tell_cost`]: at most [`DIR_STREAM_NAME_BYTES`], so
    /// that a stream costs no more than the [`crate::charge::DIR_STREAM_BYTES`] it is charged.
    tell_bytes: usize,
}

impl DirCursorState {
    pub fn rewind(&mut self) {
        self.cursor = DirCursor::Dot;
        self.pos = 0;
        self.tell_cache.clear();
        self.tell_bytes = 0;
    }

    /// What one remembered position takes: its name and the entry around it.
    const fn tell_cost(name: &str) -> usize {
        name.len().saturating_add(32)
    }

    pub fn record_child(&mut self, next_pos: u64, name: &str) {
        self.cursor = DirCursor::After(name.to_string());
        self.pos = next_pos;
        let cost = Self::tell_cost(name);
        while self.tell_cache.len() >= MAX_TELL_CACHE
            || (!self.tell_cache.is_empty()
                && self.tell_bytes.saturating_add(cost) > DIR_STREAM_NAME_BYTES)
        {
            let Some((_, old)) = self.tell_cache.pop_front() else { break };
            self.tell_bytes = self.tell_bytes.saturating_sub(Self::tell_cost(&old));
        }
        // A name the whole cache has no room for is not remembered: `seekdir` then counts.
        if cost <= DIR_STREAM_NAME_BYTES {
            self.tell_bytes = self.tell_bytes.saturating_add(cost);
            self.tell_cache.push_back((next_pos, name.to_string()));
        }
    }

    /// What the remembered positions take now.
    #[must_use]
    pub const fn tell_bytes(&self) -> usize {
        self.tell_bytes
    }

    #[must_use]
    pub fn lookup_tell(&self, target_off: u64) -> Option<&str> {
        self.tell_cache
            .iter()
            .rfind(|(off, _)| *off == target_off)
            .map(|(_, name)| name.as_str())
    }
}
