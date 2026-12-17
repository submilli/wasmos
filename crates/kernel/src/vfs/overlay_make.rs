//! Making and reaping inodes and directory entries of [`OverlayTmpFs`], and what they cost.
//!
//! An inode or a directory entry the guest makes is charged to the OS's memory budget
//! (`charge.rs`; `docs/arch.md` §6.3): a fixed estimate, the entry's name and a symbolic link's
//! target. A filesystem that cannot be charged refuses with `ENOSPC`, as a full one does, before
//! anything changed. Each object remembers what it was charged and gives that back when it is
//! reaped, so one resizable reservation ([`OverlayTmpFs::meta_charge`]) stands for all of them.
//!
//! What the image brought is not charged: the embedder chose it, the guest cannot make more of
//! it, and its content is shared between OSes and uncharged too.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;

use super::OverlayTmpFs;
use crate::charge::{DENTRY_BYTES, INODE_BYTES};
use crate::vfs::inode::{
    Dentry, DentryId, FileContent, Ino, Inode, InodeKind, InodeLocks, ROOT_DENTRY, ROOT_INO,
};

/// Who made an inode or a directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::vfs) enum Made {
    /// The image, or the kernel while it builds the filesystem: not charged, never refused.
    Seeded,
    /// The guest: charged, and the parent directory's modification time moves.
    ByGuest,
}

/// What a directory entry named `name` is charged: the entry holds the name and so does its
/// directory's index.
fn dentry_cost(name: &str) -> u64 {
    let len = u64::try_from(name.len()).unwrap_or(u64::MAX);
    DENTRY_BYTES.saturating_add(len.saturating_mul(2))
}

fn inode_cost(kind: &InodeKind) -> u64 {
    let held = match kind {
        InodeKind::Symlink { target } => u64::try_from(target.len()).unwrap_or(u64::MAX),
        _ => 0,
    };
    INODE_BYTES.saturating_add(held)
}

impl OverlayTmpFs {
    /// Charges `bytes` of filesystem metadata, and returns it as an object records it.
    fn charge_meta(&mut self, made: Made, bytes: u64) -> Result<u32, Errno> {
        if made == Made::Seeded {
            return Ok(0);
        }
        let recorded = u32::try_from(bytes).map_err(|_| Errno::Enospc)?;
        self.meta_charge.try_grow(bytes).map_err(|_| Errno::Enospc)?;
        Ok(recorded)
    }

    fn release_meta(&mut self, bytes: u32) {
        self.meta_charge.shrink(u64::from(bytes));
    }

    /// What the inodes and directory entries the guest made are charged now.
    #[must_use]
    pub fn metadata_charged_bytes(&self) -> u64 {
        self.meta_charge.bytes()
    }

    /// Charges a new inode of `kind` and its entry `name`, or neither.
    fn charge_new(&mut self, made: Made, name: &str, kind: &InodeKind) -> Result<(u32, u32), Errno> {
        let dentry = self.charge_meta(made, dentry_cost(name))?;
        match self.charge_meta(made, inode_cost(kind)) {
            Ok(inode) => Ok((dentry, inode)),
            Err(e) => {
                self.release_meta(dentry);
                Err(e)
            }
        }
    }

    pub(super) fn attach_new_dir(
        &mut self,
        parent_ino: Ino,
        name: &str,
        mode: u32,
        (uid, gid): (u32, u32),
        ts: (i64, i64),
        made: Made,
    ) -> Result<(Ino, DentryId), Errno> {
        let d_id = self.alloc_dentry();
        let kind = InodeKind::Dir { self_dentry: d_id, entries: BTreeMap::new() };
        let ino = self.attach_inode(parent_ino, d_id, name, mode, (uid, gid), ts, kind, made, 2)?;
        if let Some(parent) = self.inodes.get_mut(&parent_ino) {
            parent.nlink = parent.nlink.saturating_add(1);
        }
        Ok((ino, d_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn attach_new_leaf(
        &mut self,
        parent_ino: Ino,
        name: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        ts: (i64, i64),
        kind: InodeKind,
        made: Made,
    ) -> Result<(Ino, DentryId), Errno> {
        let d_id = self.alloc_dentry();
        let ino = self.attach_inode(parent_ino, d_id, name, mode, (uid, gid), ts, kind, made, 1)?;
        Ok((ino, d_id))
    }

    /// Makes an inode of `kind` and links it into `parent_ino` as `name` through entry `d_id`,
    /// replacing an entry of that name. Refused before anything changed.
    #[allow(clippy::too_many_arguments)]
    fn attach_inode(
        &mut self,
        parent_ino: Ino,
        d_id: DentryId,
        name: &str,
        mode: u32,
        (uid, gid): (u32, u32),
        ts: (i64, i64),
        kind: InodeKind,
        made: Made,
        nlink: u32,
    ) -> Result<Ino, Errno> {
        let (dentry_charged, inode_charged) = self.charge_new(made, name, &kind)?;
        if let Some(old_d) = self.detach_child_entry(parent_ino, name) {
            self.mark_dentry_unlinked(old_d);
        }
        let ino = self.alloc_ino();
        self.dentries.insert(
            d_id,
            Dentry {
                parent: parent_ino,
                name: name.to_string(),
                ino,
                unlinked: false,
                open_refs: 0,
                charged: dentry_charged,
            },
        );
        self.inodes.insert(
            ino,
            Inode {
                ino,
                mode: mode & 0o7777,
                uid,
                gid,
                nlink,
                open_refs: 0,
                atime: ts,
                mtime: ts,
                kind,
                locks: InodeLocks::default(),
                seals: None,
                charged: inode_charged,
            },
        );
        if let Some(parent) = self.inodes.get_mut(&parent_ino) {
            if let InodeKind::Dir { entries, .. } = &mut parent.kind {
                entries.insert(name.to_string(), d_id);
            }
            if made == Made::ByGuest {
                parent.mtime = ts;
            }
        }
        Ok(ino)
    }

    /// Links the existing inode `ino` into `parent_ino` as `name`: one more entry, charged.
    pub(super) fn attach_link(
        &mut self,
        parent_ino: Ino,
        name: &str,
        ino: Ino,
        ts: (i64, i64),
    ) -> Result<DentryId, Errno> {
        let charged = self.charge_meta(Made::ByGuest, dentry_cost(name))?;
        let d_id = self.alloc_dentry();
        self.dentries.insert(
            d_id,
            Dentry { parent: parent_ino, name: name.to_string(), ino, unlinked: false, open_refs: 0, charged },
        );
        if let Some(parent) = self.inodes.get_mut(&parent_ino) {
            if let InodeKind::Dir { entries, .. } = &mut parent.kind {
                entries.insert(name.to_string(), d_id);
            }
            parent.mtime = ts;
        }
        Ok(d_id)
    }

    /// Gives entry `d_id` the name `new_name` in `new_parent`, charging what a longer name
    /// takes first and giving back what a shorter one frees. The caller moves the entry between
    /// the directories' indexes.
    pub(super) fn rename_dentry(
        &mut self,
        d_id: DentryId,
        new_parent: Ino,
        new_name: &str,
    ) -> Result<(), Errno> {
        let (old_len, charged) =
            self.dentries.get(&d_id).map(|d| (d.name.len(), d.charged)).ok_or(Errno::Enoent)?;
        let width = |len: usize| u64::try_from(len).unwrap_or(u64::MAX).saturating_mul(2);
        let charged = if new_name.len() > old_len {
            let more = self.charge_meta(Made::ByGuest, width(new_name.len().saturating_sub(old_len)))?;
            charged.saturating_add(more)
        } else {
            let freed = u32::try_from(width(old_len.saturating_sub(new_name.len()))).unwrap_or(u32::MAX);
            let freed = freed.min(charged.saturating_sub(u32::try_from(DENTRY_BYTES).unwrap_or(0)));
            self.release_meta(freed);
            charged.saturating_sub(freed)
        };
        if let Some(d) = self.dentries.get_mut(&d_id) {
            d.parent = new_parent;
            d.name = new_name.to_string();
            d.charged = charged;
        }
        Ok(())
    }

    pub(super) fn detach_child_entry(&mut self, parent_ino: Ino, name: &str) -> Option<DentryId> {
        let parent = self.inodes.get_mut(&parent_ino)?;
        let InodeKind::Dir { entries, .. } = &mut parent.kind else { return None };
        entries.remove(name)
    }

    /// Marks `d_id` unlinked, decrements its target inode's link count (or sets an unlinked
    /// directory's `nlink` to `0` and decrements its parent's `nlink`), and reaps unreferenced objects.
    pub(super) fn mark_dentry_unlinked(&mut self, d_id: DentryId) {
        let Some((ino, parent_ino)) = self.dentries.get_mut(&d_id).map(|d| {
            d.unlinked = true;
            (d.ino, d.parent)
        }) else {
            return;
        };
        let was_dir = if let Some(inode) = self.inodes.get_mut(&ino) {
            if inode.is_dir() {
                inode.nlink = 0;
                true
            } else {
                inode.nlink = inode.nlink.saturating_sub(1);
                false
            }
        } else {
            false
        };
        if was_dir {
            if let Some(parent) = self.inodes.get_mut(&parent_ino) {
                parent.nlink = parent.nlink.saturating_sub(1);
            }
        }
        self.maybe_reap_dentry(d_id);
        self.maybe_reap_inode(ino);
    }

    pub(super) fn maybe_reap_dentry(&mut self, d_id: DentryId) {
        if d_id != ROOT_DENTRY
            && self.dentries.get(&d_id).is_some_and(|d| d.unlinked && d.open_refs == 0)
        {
            if let Some(removed) = self.dentries.remove(&d_id) {
                self.release_meta(removed.charged);
            }
        }
    }

    pub(super) fn maybe_reap_inode(&mut self, ino: Ino) {
        if ino == ROOT_INO {
            return;
        }
        let dead = self.inodes.get(&ino).is_some_and(|n| n.nlink == 0 && n.open_refs == 0);
        if dead {
            if let Some(removed) = self.inodes.remove(&ino) {
                self.release_meta(removed.charged);
                for owner in removed.locks.holder_owners() {
                    if let Some(set) = self.locked_by_owner.get_mut(&owner) {
                        set.remove(&ino);
                        if set.is_empty() {
                            self.locked_by_owner.remove(&owner);
                        }
                    }
                }
                if let InodeKind::Dir { self_dentry, .. } = removed.kind {
                    self.maybe_reap_dentry(self_dentry);
                } else if let InodeKind::Fifo { pipe_id } = removed.kind {
                    self.dropped_fifos.push(pipe_id);
                }
            }
        }
    }

    /// Creates an anonymous, unlinked `memfd_create` inode and its `/memfd:<name>` dentry.
    ///
    /// Both `inode.nlink == 0` and `dentry.unlinked == true` so closing the last open file
    /// description automatically reaps both and releases the budget charge.
    pub fn create_memfd(
        &mut self,
        name: &str,
        mode: u32,
        initial_seals: u32,
    ) -> Result<(Ino, DentryId), Errno> {
        let now = self.now();
        let name = format!("memfd:{name}");
        let content = FileContent::Owned(crate::budget::BudgetedVec::new(Arc::clone(&self.budget)));
        let kind = InodeKind::File { content };
        let (dentry_charged, inode_charged) = self.charge_new(Made::ByGuest, &name, &kind)?;
        let (ino, d_id) = (self.alloc_ino(), self.alloc_dentry());
        self.dentries.insert(
            d_id,
            Dentry { parent: ROOT_INO, name, ino, unlinked: true, open_refs: 0, charged: dentry_charged },
        );
        self.inodes.insert(
            ino,
            Inode {
                ino,
                mode: mode & 0o7777,
                uid: 0,
                gid: 0,
                nlink: 0,
                open_refs: 0,
                atime: now,
                mtime: now,
                kind,
                locks: InodeLocks::default(),
                seals: Some(initial_seals),
                charged: inode_charged,
            },
        );
        Ok((ino, d_id))
    }
}
