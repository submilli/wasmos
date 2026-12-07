//! Path-to-inode traversal, dentry live/display path reconstruction, and path-addressed
//! directory-entry operations on [`super::OverlayTmpFs`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    O_ACCMODE, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_PATH, O_RDWR, O_TRUNC, O_WRONLY,
};
use wasmos_abi::wire::KStat;

use super::OverlayTmpFs;
use super::super::inode::{
    Dentry, DentryId, FileContent, Ino, InodeKind, ROOT_DENTRY, ROOT_INO,
};
use super::super::path::{read_slice_at, split_parent};
use crate::budget::BudgetedVec;

/// Result of opening or creating a path on [`OverlayTmpFs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayOpen {
    Inode {
        ino: Ino,
        dentry: DentryId,
        created: bool,
    },
    Fifo {
        pipe_id: u32,
    },
}

impl OverlayTmpFs {
    /// Walks normalized `norm_path` through directory entries starting at [`ROOT_INO`].
    #[must_use]
    pub fn lookup_dentry(&self, norm_path: &str) -> Option<DentryId> {
        if norm_path == "/" {
            return Some(ROOT_DENTRY);
        }
        let mut cur_ino = ROOT_INO;
        let mut cur_dentry = ROOT_DENTRY;
        for seg in norm_path.split('/').filter(|s| !s.is_empty()) {
            let InodeKind::Dir { entries, .. } = &self.inodes.get(&cur_ino)?.kind else {
                return None;
            };
            let d_id = *entries.get(seg)?;
            let d = self.dentries.get(&d_id)?;
            cur_dentry = d_id;
            cur_ino = d.ino;
        }
        Some(cur_dentry)
    }

    #[must_use]
    pub fn lookup_ino(&self, norm_path: &str) -> Option<Ino> {
        let d_id = self.lookup_dentry(norm_path)?;
        self.dentries.get(&d_id).map(|d| d.ino)
    }

    /// Resolves `(parent_dir_ino, child_name)` for `norm_path`, failing with `root_err` for `"/"`,
    /// `ENOENT` if the parent does not exist or has been unlinked, or `non_dir_err` if the parent
    /// is not a directory.
    pub(super) fn resolve_parent_dir<'p>(
        &self,
        norm_path: &'p str,
        root_err: Errno,
        non_dir_err: Errno,
    ) -> Result<(Ino, &'p str), Errno> {
        let (parent_path, name) = split_parent(norm_path).ok_or(root_err)?;
        if name.is_empty() {
            return Err(root_err);
        }
        let parent_ino = self.lookup_ino(parent_path).ok_or(Errno::Enoent)?;
        let parent = self.inodes.get(&parent_ino).ok_or(Errno::Enoent)?;
        if !parent.is_dir() {
            return Err(non_dir_err);
        }
        if parent.nlink == 0 {
            return Err(Errno::Enoent);
        }
        Ok((parent_ino, name))
    }

    /// Reconstructs `dentry_id`'s current path by walking `parent` pointers up to [`ROOT_INO`],
    /// returning `(path, is_deleted)`.
    #[must_use]
    pub(super) fn reconstruct_dentry_path(&self, dentry_id: DentryId) -> Option<(String, bool)> {
        if dentry_id == ROOT_DENTRY {
            return Some(("/".to_string(), false));
        }
        let d = self.dentries.get(&dentry_id)?;
        let mut deleted = d.unlinked;
        let mut parts = vec![d.name.as_str()];
        let mut cur_dir = d.parent;
        let max_hops = self.inodes.len().saturating_add(1);
        for _ in 0..max_hops {
            if cur_dir == ROOT_INO {
                parts.reverse();
                return Some((format!("/{}", parts.join("/")), deleted));
            }
            let Some(dir_node) = self.inodes.get(&cur_dir) else {
                break;
            };
            if dir_node.nlink == 0 {
                deleted = true;
            }
            let InodeKind::Dir { self_dentry, .. } = dir_node.kind else {
                break;
            };
            let Some(pd) = self.dentries.get(&self_dentry) else {
                break;
            };
            if pd.unlinked {
                deleted = true;
            }
            parts.push(pd.name.as_str());
            cur_dir = pd.parent;
        }
        parts.reverse();
        Some((format!("/{}", parts.join("/")), true))
    }

    /// Current live path of `dentry_id`, or `None` if `dentry_id` or any ancestor was unlinked.
    #[must_use]
    pub fn dentry_live_path(&self, dentry_id: DentryId) -> Option<String> {
        let (path, deleted) = self.reconstruct_dentry_path(dentry_id)?;
        (!deleted).then_some(path)
    }

    /// `/proc/<pid>/fd/<n>` target string for `dentry_id` (appending `" (deleted)"` when unlinked).
    #[must_use]
    pub fn dentry_display_path(&self, dentry_id: DentryId) -> String {
        match self.reconstruct_dentry_path(dentry_id) {
            Some((path, false)) => path,
            Some((path, true)) => format!("{path} (deleted)"),
            None => "/ (deleted)".to_string(),
        }
    }

    /// Parent directory inode and entry name for live `dentry_id` (used by `inotify` hooks).
    #[must_use]
    pub fn dentry_live_parent(&self, dentry_id: DentryId) -> Option<(Ino, String)> {
        if dentry_id == ROOT_DENTRY {
            return None;
        }
        let d = self.dentries.get(&dentry_id)?;
        if d.unlinked {
            return None;
        }
        let parent = self.inodes.get(&d.parent)?;
        if parent.nlink == 0 {
            return None;
        }
        Some((d.parent, d.name.clone()))
    }

    /// Opens or creates `norm_path` in a single atomic lookup.
    pub fn open_at(&mut self, norm_path: &str, flags: i32, mode: u32) -> Result<OverlayOpen, Errno> {
        let creat = (flags & O_CREAT) != 0;
        let excl = (flags & O_EXCL) != 0;
        let nofollow = (flags & O_NOFOLLOW) != 0;
        let is_opath = (flags & O_PATH) != 0;
        let must_dir = (flags & O_DIRECTORY) != 0;
        let acc = flags & O_ACCMODE;
        let wants_write = !is_opath && (acc == O_WRONLY || acc == O_RDWR);
        let trunc = !is_opath && (flags & O_TRUNC) != 0;

        if let Some(d_id) = self.lookup_dentry(norm_path) {
            if creat && excl {
                return Err(Errno::Eexist);
            }
            let ino = self.dentries.get(&d_id).map(|d| d.ino).ok_or(Errno::Enoent)?;
            let now = self.now();
            let budget = Arc::clone(&self.budget);
            let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
            return match &mut node.kind {
                InodeKind::Symlink { .. } if !is_opath => Err(Errno::Eloop),
                InodeKind::Symlink { .. } if must_dir => Err(Errno::Enotdir),
                InodeKind::Symlink { .. } => Ok(OverlayOpen::Inode { ino, dentry: d_id, created: false }),
                InodeKind::Dir { .. } if wants_write || trunc => Err(Errno::Eisdir),
                InodeKind::Dir { .. } => Ok(OverlayOpen::Inode { ino, dentry: d_id, created: false }),
                InodeKind::Fifo { .. } if must_dir => Err(Errno::Enotdir),
                InodeKind::Fifo { pipe_id } if !is_opath => Ok(OverlayOpen::Fifo { pipe_id: *pipe_id }),
                InodeKind::Fifo { .. } => Ok(OverlayOpen::Inode { ino, dentry: d_id, created: false }),
                InodeKind::Socket if must_dir => Err(Errno::Enotdir),
                InodeKind::Socket if !is_opath => Err(Errno::Enxio),
                InodeKind::Socket => Ok(OverlayOpen::Inode { ino, dentry: d_id, created: false }),
                InodeKind::File { .. } if must_dir => Err(Errno::Enotdir),
                InodeKind::File { content } => {
                    let _ = nofollow;
                    if trunc && wants_write {
                        *content = FileContent::Owned(BudgetedVec::new(budget));
                        node.mtime = now;
                    }
                    Ok(OverlayOpen::Inode { ino, dentry: d_id, created: false })
                }
            };
        }
        if !creat || must_dir {
            return Err(Errno::Enoent);
        }
        let (parent_ino, name) = self.resolve_parent_dir(norm_path, Errno::Einval, Errno::Enotdir)?;
        let now = self.now();
        let content = FileContent::Owned(BudgetedVec::new(Arc::clone(&self.budget)));
        let (ino, dentry) = self.attach_new_leaf(
            parent_ino,
            name,
            mode & 0o7777,
            0,
            0,
            now,
            InodeKind::File { content },
            true,
        );
        Ok(OverlayOpen::Inode { ino, dentry, created: true })
    }

    // ---- Path-addressed operations ----

    pub fn stat(&self, norm_path: &str) -> Result<KStat, Errno> {
        self.stat_ino(self.lookup_ino(norm_path).ok_or(Errno::Enoent)?)
    }

    pub fn set_times(
        &mut self,
        norm_path: &str,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> Result<(), Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        self.set_times_ino(ino, atime, mtime)
    }

    pub fn touch_atime_path(&mut self, norm_path: &str) {
        if let Some(ino) = self.lookup_ino(norm_path) {
            self.touch_atime_ino(ino);
        }
    }

    pub fn readlink(&self, norm_path: &str) -> Result<String, Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        match &self.inodes.get(&ino).ok_or(Errno::Enoent)?.kind {
            InodeKind::Symlink { target } => Ok(target.clone()),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_all(&self, norm_path: &str) -> Result<Vec<u8>, Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        match &self.inodes.get(&ino).ok_or(Errno::Enoent)?.kind {
            InodeKind::File { content } => Ok(content.as_slice().to_vec()),
            InodeKind::Dir { .. } => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_shared(&self, norm_path: &str) -> Result<Arc<[u8]>, Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        match &self.inodes.get(&ino).ok_or(Errno::Enoent)?.kind {
            InodeKind::File { content: FileContent::Shared(arc) } => Ok(Arc::clone(arc)),
            InodeKind::File { content } => Ok(Arc::from(content.as_slice())),
            InodeKind::Dir { .. } => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_at(&self, norm_path: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        match &self.inodes.get(&ino).ok_or(Errno::Enoent)?.kind {
            InodeKind::File { content } => Ok(read_slice_at(content.as_slice(), offset, max_len)),
            InodeKind::Dir { .. } => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    pub fn ensure_file(
        &mut self,
        norm_path: &str,
        mode: u32,
        truncate: bool,
        exclusive: bool,
    ) -> Result<(), Errno> {
        if let Some(ino) = self.lookup_ino(norm_path) {
            if exclusive {
                return Err(Errno::Eexist);
            }
            let budget = Arc::clone(&self.budget);
            let now = self.now();
            let node = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
            return match &mut node.kind {
                InodeKind::Dir { .. } => Err(Errno::Eisdir),
                InodeKind::File { content } => {
                    if truncate {
                        *content = FileContent::Owned(BudgetedVec::new(budget));
                        node.mtime = now;
                    }
                    Ok(())
                }
                InodeKind::Socket => Err(Errno::Enxio),
                InodeKind::Fifo { .. } => Ok(()),
                InodeKind::Symlink { .. } => Err(Errno::Eloop),
            };
        }
        let (parent_ino, name) = self.resolve_parent_dir(norm_path, Errno::Einval, Errno::Enotdir)?;
        let now = self.now();
        let content = FileContent::Owned(BudgetedVec::new(Arc::clone(&self.budget)));
        let _ = self.attach_new_leaf(
            parent_ino,
            name,
            mode & 0o7777,
            0,
            0,
            now,
            InodeKind::File { content },
            true,
        );
        Ok(())
    }

    pub fn write_at(
        &mut self,
        norm_path: &str,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, u64), Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        self.write_ino_at(ino, offset, data, append)
    }

    pub fn truncate_file(&mut self, norm_path: &str, length: u64) -> Result<(), Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        self.truncate_ino(ino, length)
    }

    pub fn mkdir(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if self.lookup_dentry(norm_path).is_some() {
            return Err(Errno::Eexist);
        }
        let (parent_ino, name) = self.resolve_parent_dir(norm_path, Errno::Eexist, Errno::Enotdir)?;
        let now = self.now();
        let _ = self.attach_new_dir(parent_ino, name, mode & 0o7777, (0, 0), now, true);
        Ok(())
    }

    /// Creates a new directory entry at `new_norm` hard-linking existing `ino`.
    pub fn link_ino(&mut self, ino: Ino, new_norm: &str) -> Result<(), Errno> {
        if self.inodes.get(&ino).ok_or(Errno::Enoent)?.is_dir() {
            return Err(Errno::Eperm);
        }
        if self.lookup_dentry(new_norm).is_some() {
            return Err(Errno::Eexist);
        }
        let (parent_ino, name) = self.resolve_parent_dir(new_norm, Errno::Eexist, Errno::Enotdir)?;
        let now = self.now();
        {
            let target = self.inodes.get_mut(&ino).ok_or(Errno::Enoent)?;
            if target.nlink == 0 {
                return Err(Errno::Enoent);
            }
            target.nlink = target.nlink.checked_add(1).ok_or(Errno::Emlink)?;
        }
        let d_id = self.alloc_dentry();
        self.dentries.insert(
            d_id,
            Dentry { parent: parent_ino, name: name.to_string(), ino, unlinked: false, open_refs: 0 },
        );
        if let Some(parent) = self.inodes.get_mut(&parent_ino) {
            if let InodeKind::Dir { entries, .. } = &mut parent.kind {
                entries.insert(name.to_string(), d_id);
            }
            parent.mtime = now;
        }
        Ok(())
    }

    pub fn link(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        let ino = self.lookup_ino(old_norm).ok_or(Errno::Enoent)?;
        self.link_ino(ino, new_norm)
    }

    pub fn unlink(&mut self, norm_path: &str, remove_dir: bool) -> Result<(), Errno> {
        if norm_path == "/" {
            return Err(Errno::Eperm);
        }
        let (parent_ino, name) = self.resolve_parent_dir(norm_path, Errno::Eperm, Errno::Enotdir)?;
        let d_id = match &self.inodes.get(&parent_ino).ok_or(Errno::Enoent)?.kind {
            InodeKind::Dir { entries, .. } => *entries.get(name).ok_or(Errno::Enoent)?,
            _ => return Err(Errno::Enotdir),
        };
        let child_ino = self.dentries.get(&d_id).map(|d| d.ino).ok_or(Errno::Enoent)?;
        let child = self.inodes.get(&child_ino).ok_or(Errno::Enoent)?;
        match &child.kind {
            InodeKind::Dir { entries, .. } => {
                if !remove_dir {
                    return Err(Errno::Eisdir);
                }
                if !entries.is_empty() {
                    return Err(Errno::Enotempty);
                }
            }
            _ if remove_dir => return Err(Errno::Enotdir),
            _ => {}
        }
        let now = self.now();
        let _ = self.detach_child_entry(parent_ino, name);
        if let Some(parent) = self.inodes.get_mut(&parent_ino) {
            parent.mtime = now;
        }
        self.mark_dentry_unlinked(d_id);
        Ok(())
    }

    pub fn symlink(&mut self, target: &str, link_norm: &str) -> Result<(), Errno> {
        if self.lookup_dentry(link_norm).is_some() {
            return Err(Errno::Eexist);
        }
        let (parent_ino, name) = self.resolve_parent_dir(link_norm, Errno::Einval, Errno::Enoent)?;
        let now = self.now();
        let _ = self.attach_new_leaf(
            parent_ino,
            name,
            0o777,
            0,
            0,
            now,
            InodeKind::Symlink { target: target.to_string() },
            true,
        );
        Ok(())
    }

    pub fn chmod(&mut self, norm_path: &str, new_mode: u32) -> Result<(), Errno> {
        let ino = self.lookup_ino(norm_path).ok_or(Errno::Enoent)?;
        self.chmod_ino(ino, new_mode)
    }

    pub fn create_fifo(&mut self, norm_path: &str, mode: u32, pipe_id: u32) -> Result<(), Errno> {
        if self.lookup_dentry(norm_path).is_some() {
            return Err(Errno::Eexist);
        }
        let (parent_ino, name) = self.resolve_parent_dir(norm_path, Errno::Einval, Errno::Enoent)?;
        let now = self.now();
        let _ = self.attach_new_leaf(
            parent_ino,
            name,
            mode & 0o7777,
            0,
            0,
            now,
            InodeKind::Fifo { pipe_id },
            true,
        );
        Ok(())
    }

    pub fn create_unix_socket(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if self.lookup_dentry(norm_path).is_some() {
            return Err(Errno::Eaddrinuse);
        }
        let (parent_ino, name) = self.resolve_parent_dir(norm_path, Errno::Einval, Errno::Enoent)?;
        let now = self.now();
        let _ = self.attach_new_leaf(
            parent_ino,
            name,
            mode & 0o7777,
            0,
            0,
            now,
            InodeKind::Socket,
            true,
        );
        Ok(())
    }
}
