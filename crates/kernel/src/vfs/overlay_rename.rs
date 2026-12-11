//! `rename` and `renameat2` on overlay directory entries and inodes, plus the [`Vfs`] entry
//! points that route renames across filesystems (`docs/arch.md` §11.5, §12.5; `docs/arch-plan.md` M6-04).
//!
//! Because open file descriptions hold `(Ino, DentryId)` directly, moving a file or an entire
//! directory tree updates a single [`Dentry`] in `O(1)` without scanning `open_files`, and a
//! replaced open file stays alive in the inode table until its last open description closes
//! without any hidden `/.unlinked/` directory.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::super::inode::{Ino, InodeKind, ROOT_INO};
use super::super::{Vfs, is_dev_shm_mount, is_ro_synth_path, is_under_dev_shm};
use super::OverlayTmpFs;

/// What `renameat2` does with an existing destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RenameMode {
    /// Plain `rename`: replace it.
    #[default]
    Replace,
    /// `RENAME_NOREPLACE`: fail with `EEXIST`.
    NoReplace,
    /// `RENAME_EXCHANGE`: swap the two names; both must exist.
    Exchange,
}

/// Outcome of a `rename` or `renameat2`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Renamed {
    /// Whether any name moved: `false` when old and new already named the same inode.
    pub moved: bool,
}

impl OverlayTmpFs {
    /// Returns `true` if `candidate_dir` is `ancestor_dir` or lies beneath `ancestor_dir`.
    fn dir_is_at_or_under(&self, mut candidate_dir: Ino, ancestor_dir: Ino) -> bool {
        let max_hops = self.inodes.len().saturating_add(1);
        for _ in 0..max_hops {
            if candidate_dir == ancestor_dir {
                return true;
            }
            if candidate_dir == ROOT_INO {
                return false;
            }
            let Some(InodeKind::Dir { self_dentry, .. }) =
                self.inodes.get(&candidate_dir).map(|n| &n.kind)
            else {
                return false;
            };
            let Some(d) = self.dentries.get(self_dentry) else {
                return false;
            };
            if d.unlinked {
                return false;
            }
            candidate_dir = d.parent;
        }
        false
    }

    pub fn rename(&mut self, old_norm: &str, new_norm: &str) -> Result<Renamed, Errno> {
        let (old_parent, old_name) =
            self.resolve_parent_dir(old_norm, Errno::Eperm, Errno::Enotdir)?;
        let (new_parent, new_name) =
            self.resolve_parent_dir(new_norm, Errno::Einval, Errno::Enoent)?;

        let old_d_id = match &self.inodes.get(&old_parent).ok_or(Errno::Enoent)?.kind {
            InodeKind::Dir { entries, .. } => *entries.get(old_name).ok_or(Errno::Enoent)?,
            _ => return Err(Errno::Enotdir),
        };
        let old_ino = self.dentries.get(&old_d_id).map(|d| d.ino).ok_or(Errno::Enoent)?;
        let old_is_dir = self.inodes.get(&old_ino).ok_or(Errno::Enoent)?.is_dir();

        let dst_d_id = match &self.inodes.get(&new_parent).ok_or(Errno::Enoent)?.kind {
            InodeKind::Dir { entries, .. } => entries.get(new_name).copied(),
            _ => return Err(Errno::Enotdir),
        };
        if let Some(d_id) = dst_d_id {
            let dst_ino = self.dentries.get(&d_id).map(|d| d.ino).ok_or(Errno::Enoent)?;
            if dst_ino == old_ino {
                return Ok(Renamed { moved: false });
            }
            let dst_node = self.inodes.get(&dst_ino).ok_or(Errno::Enoent)?;
            match (&dst_node.kind, old_is_dir) {
                (InodeKind::Dir { entries, .. }, true) => {
                    if !entries.is_empty() {
                        return Err(Errno::Enotempty);
                    }
                }
                (InodeKind::Dir { .. }, false) => return Err(Errno::Eisdir),
                (_, true) => return Err(Errno::Enotdir),
                (_, false) => {}
            }
        }
        if old_is_dir && self.dir_is_at_or_under(new_parent, old_ino) {
            return Err(Errno::Einval);
        }

        // The entry takes its new name, and what a longer one costs, before anything moves.
        self.rename_dentry(old_d_id, new_parent, new_name)?;
        let now = self.now();
        let _ = self.detach_child_entry(old_parent, old_name);
        if old_is_dir {
            if let Some(op) = self.inodes.get_mut(&old_parent) {
                op.nlink = op.nlink.saturating_sub(1);
            }
        }
        if let Some(op) = self.inodes.get_mut(&old_parent) {
            op.mtime = now;
        }

        if let Some(replaced_d) = self.detach_child_entry(new_parent, new_name) {
            self.mark_dentry_unlinked(replaced_d);
        }

        if let Some(np) = self.inodes.get_mut(&new_parent) {
            if let InodeKind::Dir { entries, .. } = &mut np.kind {
                entries.insert(new_name.to_string(), old_d_id);
            }
            if old_is_dir {
                np.nlink = np.nlink.saturating_add(1);
            }
            np.mtime = now;
        }
        Ok(Renamed { moved: true })
    }

    /// `renameat2(old_norm, new_norm, RENAME_EXCHANGE)`: swaps two existing directory entries and
    /// their subtrees in `O(1)`. Neither may be an ancestor of the other (`EINVAL`).
    pub fn exchange(&mut self, old_norm: &str, new_norm: &str) -> Result<Renamed, Errno> {
        let (old_parent, old_name) =
            self.resolve_parent_dir(old_norm, Errno::Eperm, Errno::Enotdir)?;
        let (new_parent, new_name) =
            self.resolve_parent_dir(new_norm, Errno::Eperm, Errno::Enotdir)?;

        let old_d_id = match &self.inodes.get(&old_parent).ok_or(Errno::Enoent)?.kind {
            InodeKind::Dir { entries, .. } => *entries.get(old_name).ok_or(Errno::Enoent)?,
            _ => return Err(Errno::Enotdir),
        };
        let new_d_id = match &self.inodes.get(&new_parent).ok_or(Errno::Enoent)?.kind {
            InodeKind::Dir { entries, .. } => *entries.get(new_name).ok_or(Errno::Enoent)?,
            _ => return Err(Errno::Enotdir),
        };
        let old_ino = self.dentries.get(&old_d_id).map(|d| d.ino).ok_or(Errno::Enoent)?;
        let new_ino = self.dentries.get(&new_d_id).map(|d| d.ino).ok_or(Errno::Enoent)?;
        if old_ino == new_ino {
            return Ok(Renamed { moved: false });
        }
        let old_is_dir = self.inodes.get(&old_ino).ok_or(Errno::Enoent)?.is_dir();
        let new_is_dir = self.inodes.get(&new_ino).ok_or(Errno::Enoent)?.is_dir();
        if (old_is_dir && self.dir_is_at_or_under(new_parent, old_ino))
            || (new_is_dir && self.dir_is_at_or_under(old_parent, new_ino))
        {
            return Err(Errno::Einval);
        }

        let now = self.now();
        // The two entries swap names, and with them what each name is charged.
        let old_charged = self.dentries.get(&old_d_id).map_or(0, |d| d.charged);
        let new_charged = self.dentries.get(&new_d_id).map_or(0, |d| d.charged);
        if let Some(d) = self.dentries.get_mut(&old_d_id) {
            d.parent = new_parent;
            d.name = new_name.to_string();
            d.charged = new_charged;
        }
        if let Some(d) = self.dentries.get_mut(&new_d_id) {
            d.parent = old_parent;
            d.name = old_name.to_string();
            d.charged = old_charged;
        }
        if let Some(op) = self.inodes.get_mut(&old_parent) {
            if let InodeKind::Dir { entries, .. } = &mut op.kind {
                entries.insert(old_name.to_string(), new_d_id);
            }
            if old_is_dir && !new_is_dir {
                op.nlink = op.nlink.saturating_sub(1);
            } else if !old_is_dir && new_is_dir {
                op.nlink = op.nlink.saturating_add(1);
            }
            op.mtime = now;
        }
        if let Some(np) = self.inodes.get_mut(&new_parent) {
            if let InodeKind::Dir { entries, .. } = &mut np.kind {
                entries.insert(new_name.to_string(), old_d_id);
            }
            if new_is_dir && !old_is_dir {
                np.nlink = np.nlink.saturating_sub(1);
            } else if !new_is_dir && old_is_dir {
                np.nlink = np.nlink.saturating_add(1);
            }
            np.mtime = now;
        }
        Ok(Renamed { moved: true })
    }
}

impl Vfs {
    /// `renameat2(old_norm, new_norm, mode)` across the filesystems. `/proc`, `/sys`, `/dev`
    /// nodes (`/dev/pts` included) and mount points cannot be renamed (`EPERM`); a rename between
    /// a bind mount and the overlay is `EXDEV`.
    pub fn rename_mode(
        &mut self,
        old_norm: &str,
        new_norm: &str,
        mode: RenameMode,
    ) -> Result<Renamed, Errno> {
        if old_norm == "/"
            || new_norm == "/"
            || is_ro_synth_path(old_norm)
            || is_ro_synth_path(new_norm)
            || self.binds.is_mount_or_ancestor(old_norm)
            || self.binds.is_mount_or_ancestor(new_norm)
        {
            return Err(Errno::Eperm);
        }
        if old_norm == new_norm && mode == RenameMode::Replace {
            return if self.binds.matches(old_norm) {
                self.binds.stat_path(old_norm).map(|_| Renamed { moved: false })
            } else if self.is_dev_node(old_norm) || is_dev_shm_mount(old_norm) {
                Err(Errno::Eperm)
            } else {
                self.overlay.stat(old_norm).map(|_| Renamed { moved: false })
            };
        }
        match (self.binds.matches(old_norm), self.binds.matches(new_norm)) {
            (true, true) => {
                let open = std::collections::BTreeSet::new();
                self.binds.rename_with_mode(old_norm, new_norm, mode, &open)?;
                return Ok(Renamed { moved: old_norm != new_norm });
            }
            (true, false) | (false, true) => return Err(Errno::Exdev),
            (false, false) => {}
        }
        if self.is_dev_node(old_norm)
            || self.is_dev_node(new_norm)
            || is_dev_shm_mount(old_norm)
            || is_dev_shm_mount(new_norm)
        {
            return Err(Errno::Eperm);
        }
        if is_under_dev_shm(old_norm) != is_under_dev_shm(new_norm) {
            return Err(Errno::Exdev);
        }
        match mode {
            RenameMode::Replace => self.overlay.rename(old_norm, new_norm),
            RenameMode::NoReplace => {
                if !self.overlay.contains(old_norm) {
                    return Err(Errno::Enoent);
                }
                if self.overlay.contains(new_norm) {
                    return Err(Errno::Eexist);
                }
                self.overlay.rename(old_norm, new_norm)
            }
            RenameMode::Exchange => self.overlay.exchange(old_norm, new_norm),
        }
    }
}
