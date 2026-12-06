//! Open descriptions of VFS files follow their file across `rename` and `unlink`.
//!
//! A [`OpenFileKind::VfsFile`] names its file by path, so whatever moves a file moves the
//! descriptions that name it: `rename` of the file or of a directory above it, and `unlink` of
//! an open file, which moves it to a hidden name (`/.unlinked/<ino>` on the overlay, a hidden
//! name beside it on a bind mount; see `vfs::bind_hidden`) until its last description closes.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::OpenFileKind;
use crate::state::KernelState;
use crate::vfs::path::rebase_path;

impl KernelState {
    /// Whether an open file description names `path`.
    #[must_use]
    pub fn vfs_path_is_open(&self, path: &str) -> bool {
        self.open_files.values().any(|o| {
            o.ref_count > 0 && matches!(&o.kind, OpenFileKind::VfsFile { path: p, .. } if p == path)
        })
    }

    /// Points the descriptions that name `old`, or a path under it, at the same place under `new`.
    pub fn retarget_vfs_paths(&mut self, old: &str, new: &str) {
        for ofd in self.open_files.values_mut() {
            if let OpenFileKind::VfsFile { path, .. } = &mut ofd.kind {
                if let Some(moved) = rebase_path(path, old, new) {
                    *path = moved;
                }
            }
        }
    }

    /// Records the host inode of the file descriptor `fd` of the active process just opened.
    pub fn note_open_ino(&mut self, fd: i32, ino: u64) {
        let ofd_id = self.active_proc().ok().and_then(|p| p.fds.get(&fd)).map(|e| e.ofd_id);
        if let Some(ofd) = ofd_id.and_then(|id| self.open_files.get_mut(&id)) {
            ofd.ino = ino;
        }
    }

    /// `RENAME_EXCHANGE` of `a` and `b`: descriptions under one now name the same place under
    /// the other.
    pub fn swap_vfs_paths(&mut self, a: &str, b: &str) {
        for ofd in self.open_files.values_mut() {
            if let OpenFileKind::VfsFile { path, .. } = &mut ofd.kind {
                if let Some(moved) = rebase_path(path, a, b).or_else(|| rebase_path(path, b, a)) {
                    *path = moved;
                }
            }
        }
    }

    /// Paths of the bind-mounted files that are open, for a bind operation to keep them.
    #[must_use]
    pub fn open_bind_paths(&self) -> Arc<BTreeSet<String>> {
        if self.vfs.bind_snapshot().is_none() {
            return Arc::default();
        }
        let paths = self.open_files.values().filter_map(|o| match &o.kind {
            OpenFileKind::VfsFile { path, .. } if o.ref_count > 0 && self.vfs.is_bind_path(path) => {
                Some(path.clone())
            }
            _ => None,
        });
        Arc::new(paths.collect())
    }

    /// Applies the moves bind operations made to open files: their descriptions follow, and a
    /// file hidden for descriptions that have closed since is removed.
    pub fn apply_bind_moves(&mut self) {
        for (old, new) in self.vfs.take_bind_moves() {
            self.retarget_vfs_paths(&old, &new);
            if self.vfs.is_bind_hidden(&new) && !self.vfs_path_is_open(&new) {
                self.vfs.purge_bind_hidden(&new);
            }
        }
    }

    /// The last description naming `path` has closed: a hidden file goes away.
    pub(super) fn release_vfs_path(&mut self, path: &str) {
        if path.starts_with("/.unlinked/") {
            if !self.vfs_path_is_open(path) {
                self.vfs.purge_unlinked(path);
            }
        } else if self.vfs.is_bind_hidden(path) && !self.vfs_path_is_open(path) {
            self.vfs.purge_bind_hidden(path);
        }
    }
}
