//! The names and host files of open descriptions of bind-mounted objects.
//!
//! Overlay/tmpfs open descriptions hold `(Ino, DentryId)` directly (`VfsFileTarget::Inode`). A
//! description of a bind-mounted object holds the host file or directory itself
//! ([`OpenFileDesc::host`](super::OpenFileDesc)), which is what its I/O acts on, and beside it
//! the guest path it was opened by (`VfsFileTarget::Path`): the name `/proc/<pid>/fd` shows
//! and paths relative to a directory descriptor start from. That name follows the renames
//! and removals guests make, which bind operations journal (`vfs::bind_names`).

use std::collections::BTreeSet;
use std::sync::Arc;

use super::{OpenFileKind, VfsFileTarget};
use crate::state::KernelState;
use crate::vfs::path::rebase_path;
use crate::vfs::{BindMove, HostDir, HostFile, HostNode};

impl KernelState {
    /// Points bind-mounted descriptions that name `old`, or a path under it, at the same place under `new`.
    pub fn retarget_bind_paths(&mut self, old: &str, new: &str) {
        for ofd in self.open_files.values_mut().filter(|o| !o.unlinked) {
            if let OpenFileKind::VfsFile { target: VfsFileTarget::Path(path), .. } = &mut ofd.kind {
                if let Some(moved) = rebase_path(path, old, new) {
                    *path = moved;
                }
            }
        }
    }

    /// Records what the active process's new descriptor `fd` of a bind-mounted object holds:
    /// the object's host inode and the host file or directory itself.
    pub fn note_open_host(&mut self, fd: i32, ino: u64, node: Option<HostNode>) {
        let ofd_id = self.active_proc().ok().and_then(|p| p.fds.get(&fd)).map(|e| e.ofd_id);
        if let Some(ofd) = ofd_id.and_then(|id| self.open_files.get_mut(&id)) {
            ofd.ino = ino;
            ofd.host = node;
        }
    }

    /// The host object the description `ofd_id` holds.
    #[must_use]
    pub fn ofd_host(&self, ofd_id: u64) -> Option<HostNode> {
        self.open_files.get(&ofd_id).and_then(|o| o.host.clone())
    }

    /// The host file the description `ofd_id` holds.
    #[must_use]
    pub fn ofd_host_file(&self, ofd_id: u64) -> Option<Arc<dyn HostFile>> {
        self.open_files.get(&ofd_id).and_then(|o| o.host.as_ref()).and_then(HostNode::file)
    }

    /// The host directory the description `ofd_id` holds.
    #[must_use]
    pub fn ofd_host_dir(&self, ofd_id: u64) -> Option<Arc<dyn HostDir>> {
        self.open_files.get(&ofd_id).and_then(|o| o.host.as_ref()).and_then(HostNode::dir)
    }

    /// Paths of the bind-mounted files that are open, for a bind operation to journal what
    /// it does to them.
    #[must_use]
    pub fn open_bind_paths(&self) -> Arc<BTreeSet<String>> {
        if self.vfs.bind_snapshot().is_none() {
            return Arc::default();
        }
        let paths = self.open_files.values().filter_map(|o| match &o.kind {
            OpenFileKind::VfsFile { target: VfsFileTarget::Path(path), .. }
                if o.ref_count > 0 && !o.unlinked && self.vfs.is_bind_path(path) =>
            {
                Some(path.clone())
            }
            _ => None,
        });
        Arc::new(paths.collect())
    }

    /// Applies what bind operations did to the names of open files: descriptions follow a
    /// rename, and one whose name was removed is marked so. Their host files are untouched.
    pub fn apply_bind_moves(&mut self) {
        for change in self.vfs.take_bind_moves() {
            match change {
                BindMove::Renamed { old, new } => self.retarget_bind_paths(&old, &new),
                BindMove::Removed(gone) => {
                    for ofd in self.open_files.values_mut() {
                        if matches!(
                            &ofd.kind,
                            OpenFileKind::VfsFile { target: VfsFileTarget::Path(p), .. } if *p == gone
                        ) && ofd.host.is_some()
                        {
                            ofd.unlinked = true;
                        }
                    }
                }
            }
        }
    }
}
