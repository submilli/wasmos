//! VFS-owned POSIX advisory byte-range record locks (`docs/arch-plan.md` M6-04).
//!
//! Overlay/tmpfs files store their locks directly on [`super::inode::Inode::locks`] inside
//! [`OverlayTmpFs`], indexed per descriptor table (`fl_owner_t`) by `OverlayTmpFs::locked_by_owner`
//! so `close` and exit never scan unlocked inodes. Non-overlay descriptors (host bind mounts,
//! synthetic `/proc` files, pipes/devices) fall back to `Vfs::external_locks` keyed by `(dev, ino)`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::inode::{FileLockEntry, Ino, InodeLocks};
use super::{OverlayTmpFs, Vfs};
use crate::budget::MemoryBudget;
use crate::event::WaitQueue;

/// Identifies the lockable VFS object behind an open file description.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VfsLockKey {
    /// An inode in the overlay/tmpfs inode table (`Inode::locks`).
    Inode(Ino),
    /// A non-overlay object (bind-mounted file `(mount_id, host_ino)`, or `(0, id)`).
    External((u64, u64)),
}

/// Table of [`InodeLocks`] for non-overlay objects (`VfsLockKey::External`).
#[derive(Debug, Default)]
pub struct ExternalLockTable {
    by_key: BTreeMap<(u64, u64), InodeLocks>,
}

impl ExternalLockTable {
    #[must_use]
    pub fn get_conflict(
        &self,
        key: (u64, u64),
        owner: u64,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Option<FileLockEntry> {
        self.by_key.get(&key)?.get_conflict(owner, kind, start, end)
    }

    pub fn set_lock(
        &mut self,
        budget: &Arc<MemoryBudget>,
        key: (u64, u64),
        (owner, pid): (u64, i32),
        kind: i16,
        start: u64,
        end: u64,
    ) -> Result<bool, Errno> {
        let res = self
            .by_key
            .entry(key)
            .or_default()
            .set_lock(budget, owner, pid, kind, start, end);
        if self.by_key.get(&key).is_some_and(|l| l.is_empty() && !l.has_waiters()) {
            self.by_key.remove(&key);
        }
        res
    }

    pub fn wait_queue_for(&mut self, key: (u64, u64)) -> WaitQueue {
        self.by_key.entry(key).or_default().wait_queue()
    }

    pub fn take_wake_queue(&mut self, key: (u64, u64)) -> Option<WaitQueue> {
        let wq = self.by_key.get_mut(&key)?.take_wake_queue();
        if self.by_key.get(&key).is_some_and(|l| l.is_empty() && !l.has_waiters()) {
            self.by_key.remove(&key);
        }
        wq
    }

    pub fn release_for_key(&mut self, key: (u64, u64), owner: u64) -> bool {
        let Some(locks) = self.by_key.get_mut(&key) else {
            return false;
        };
        let released = locks.release_owner(owner);
        if locks.is_empty() && !locks.has_waiters() {
            self.by_key.remove(&key);
        }
        released
    }

    pub fn release_for_owner(&mut self, owner: u64) -> Vec<(u64, u64)> {
        let keys: Vec<(u64, u64)> = self.by_key.keys().copied().collect();
        let mut woken = Vec::new();
        for key in keys {
            if self.release_for_key(key, owner) {
                woken.push(key);
            }
        }
        woken
    }
}

impl OverlayTmpFs {
    #[must_use]
    pub fn get_lock_conflict(
        &self,
        ino: Ino,
        owner: u64,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Option<FileLockEntry> {
        self.inodes.get(&ino)?.locks.get_conflict(owner, kind, start, end)
    }

    pub fn set_inode_lock(
        &mut self,
        ino: Ino,
        owner: u64,
        pid: i32,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Result<bool, Errno> {
        let node = self.inodes.get_mut(&ino).ok_or(Errno::Ebadf)?;
        let woke = node.locks.set_lock(&self.budget, owner, pid, kind, start, end)?;
        let still_holds = node.locks.has_owner(owner);
        if still_holds {
            self.locked_by_owner.entry(owner).or_default().insert(ino);
        } else if let Some(set) = self.locked_by_owner.get_mut(&owner) {
            set.remove(&ino);
            if set.is_empty() {
                self.locked_by_owner.remove(&owner);
            }
        }
        Ok(woke)
    }

    pub fn lock_wait_queue(&mut self, ino: Ino) -> Option<WaitQueue> {
        Some(self.inodes.get_mut(&ino)?.locks.wait_queue())
    }

    pub fn take_lock_wake_queue(&mut self, ino: Ino) -> Option<WaitQueue> {
        self.inodes.get_mut(&ino)?.locks.take_wake_queue()
    }

    pub fn release_inode_locks(&mut self, ino: Ino, owner: u64) -> bool {
        let has_entry = self
            .locked_by_owner
            .get(&owner)
            .is_some_and(|s| s.contains(&ino));
        if !has_entry {
            return false;
        }
        if let Some(set) = self.locked_by_owner.get_mut(&owner) {
            set.remove(&ino);
            if set.is_empty() {
                self.locked_by_owner.remove(&owner);
            }
        }
        self.inodes.get_mut(&ino).is_some_and(|n| n.locks.release_owner(owner))
    }

    pub fn release_all_locks_for_owner(&mut self, owner: u64) -> Vec<Ino> {
        let Some(inos) = self.locked_by_owner.remove(&owner) else {
            return Vec::new();
        };
        let mut woken = Vec::new();
        for ino in inos {
            if self.inodes.get_mut(&ino).is_some_and(|n| n.locks.release_owner(owner)) {
                woken.push(ino);
            }
        }
        woken
    }
}

impl Vfs {
    #[must_use]
    pub fn get_lock_conflict(
        &self,
        key: VfsLockKey,
        owner: u64,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Option<FileLockEntry> {
        match key {
            VfsLockKey::Inode(ino) => self.overlay.get_lock_conflict(ino, owner, kind, start, end),
            VfsLockKey::External(ext) => self.external_locks.get_conflict(ext, owner, kind, start, end),
        }
    }

    pub fn set_lock(
        &mut self,
        key: VfsLockKey,
        owner: u64,
        pid: i32,
        kind: i16,
        start: u64,
        end: u64,
    ) -> Result<bool, Errno> {
        match key {
            VfsLockKey::Inode(ino) => self.overlay.set_inode_lock(ino, owner, pid, kind, start, end),
            VfsLockKey::External(ext) => {
                self.external_locks
                    .set_lock(&self.overlay.budget, ext, (owner, pid), kind, start, end)
            }
        }
    }

    pub fn lock_wait_queue(&mut self, key: VfsLockKey) -> WaitQueue {
        match key {
            VfsLockKey::Inode(ino) => self.overlay.lock_wait_queue(ino).unwrap_or_default(),
            VfsLockKey::External(ext) => self.external_locks.wait_queue_for(ext),
        }
    }

    pub fn take_lock_wake_queue(&mut self, key: VfsLockKey) -> Option<WaitQueue> {
        match key {
            VfsLockKey::Inode(ino) => self.overlay.take_lock_wake_queue(ino),
            VfsLockKey::External(ext) => self.external_locks.take_wake_queue(ext),
        }
    }

    pub fn release_locks_for_key(&mut self, key: VfsLockKey, owner: u64) -> Option<WaitQueue> {
        let released = match key {
            VfsLockKey::Inode(ino) => self.overlay.release_inode_locks(ino, owner),
            VfsLockKey::External(ext) => self.external_locks.release_for_key(ext, owner),
        };
        if released { self.take_lock_wake_queue(key) } else { None }
    }

    pub fn release_all_locks_for_owner(&mut self, owner: u64) -> Vec<WaitQueue> {
        let mut queues = Vec::new();
        for ino in self.overlay.release_all_locks_for_owner(owner) {
            if let Some(wq) = self.overlay.take_lock_wake_queue(ino) {
                queues.push(wq);
            }
        }
        for ext in self.external_locks.release_for_owner(owner) {
            if let Some(wq) = self.external_locks.take_wake_queue(ext) {
                queues.push(wq);
            }
        }
        queues
    }
}
