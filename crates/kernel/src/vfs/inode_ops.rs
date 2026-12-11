//! Direct inode- and dentry-addressed entry points on [`Vfs`] (`docs/arch.md` §11.5; M6-04).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::wire::KStat;

use super::inode::{DentryId, DirCursorState, Ino};
use super::overlay::{InodeSharedInfo, OverlayOpen};
use super::{Vfs, check_ro_synth_write, is_dev_shm_mount, is_ro_synth_path};
use crate::mm::{SharedObjectError, SharedObjectRef, SharedObjectTable};

impl Vfs {
    /// Whether `norm_path` lives on the root overlay/tmpfs rather than `/proc`, `/sys`, `/dev`
    /// builtins, or a host bind mount.
    #[must_use]
    pub fn is_overlay_path(&self, norm_path: &str) -> bool {
        !is_ro_synth_path(norm_path)
            && !self.binds.matches(norm_path)
            && !self.is_dev_node(norm_path)
    }

    pub fn open_overlay(
        &mut self,
        norm_path: &str,
        flags: i32,
        mode: u32,
    ) -> Result<OverlayOpen, Errno> {
        self.overlay.open_at(norm_path, flags, mode)
    }

    pub fn create_memfd(&mut self, name: &str, mode: u32, initial_seals: u32) -> Result<(Ino, DentryId), Errno> {
        self.overlay.create_memfd(name, mode, initial_seals)
    }

    #[must_use]
    pub fn is_memfd_ino(&self, ino: Ino) -> bool {
        self.overlay.is_memfd_ino(ino)
    }

    pub fn get_inode_seals(&self, ino: Ino) -> Result<u32, Errno> {
        self.overlay.get_seals_ino(ino)
    }

    pub fn add_inode_seals(&mut self, ino: Ino, seals: u32) -> Result<(), Errno> {
        self.overlay.add_seals_ino(ino, seals)
    }

    #[must_use]
    pub fn inode_shared_object_id(&self, ino: Ino) -> Option<u64> {
        self.overlay.shared_object_id_ino(ino)
    }

    pub fn read_inode_shared(&self, ino: Ino) -> Result<Arc<[u8]>, Errno> {
        self.overlay.read_shared_ino(ino)
    }

    #[must_use]
    pub fn inode_mount_id(&self, ino: Ino, dentry: DentryId) -> u32 {
        self.overlay.inode_mount_id(ino, dentry)
    }

    pub fn retain_open_inode(&mut self, ino: Ino, dentry: DentryId) {
        self.overlay.retain_open(ino, dentry);
    }

    pub fn release_open_inode(&mut self, ino: Ino, dentry: DentryId) {
        self.overlay.release_open(ino, dentry);
    }

    #[must_use]
    pub fn inode_is_dir(&self, ino: Ino) -> bool {
        self.overlay.inode_is_dir(ino)
    }

    #[must_use]
    pub fn inode_summary(&self, ino: Ino) -> Option<(Ino, bool, u32)> {
        self.overlay.inode_summary(ino)
    }

    #[must_use]
    pub fn dentry_live_path(&self, dentry: DentryId) -> Option<String> {
        self.overlay.dentry_live_path(dentry)
    }

    #[must_use]
    pub fn dentry_display_path(&self, dentry: DentryId) -> String {
        self.overlay.dentry_display_path(dentry)
    }

    #[must_use]
    pub fn dentry_live_parent(&self, dentry: DentryId) -> Option<(Ino, String)> {
        self.overlay.dentry_live_parent(dentry)
    }

    pub fn stat_inode(&self, ino: Ino) -> Result<KStat, Errno> {
        self.overlay.stat_ino(ino)
    }

    /// What the inodes and directory entries the guest made in the overlay are charged.
    #[must_use]
    pub fn tmpfs_metadata_bytes(&self) -> u64 {
        self.overlay.metadata_charged_bytes()
    }

    /// The length of overlay file `ino`.
    #[must_use]
    pub fn inode_len(&self, ino: Ino) -> Option<u64> {
        self.overlay.stat_ino(ino).ok().and_then(|st| u64::try_from(st.size).ok())
    }

    pub fn shared_mapping_info_inode(&self, ino: Ino) -> Result<InodeSharedInfo, Errno> {
        self.overlay.shared_mapping_info_ino(ino)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ensure_inode_shared_object(
        &mut self,
        ino: Ino,
        min_backing_size: u64,
        shm: &SharedObjectTable,
        commit_policy: bool,
        request_total_bytes: u64,
        update_atime: bool,
    ) -> Result<SharedObjectRef, SharedObjectError> {
        self.overlay.ensure_shared_object_ino(
            ino,
            min_backing_size,
            shm,
            commit_policy,
            request_total_bytes,
            update_atime,
        )
    }

    pub fn read_inode_at(
        &mut self,
        ino: Ino,
        offset: u64,
        max_len: usize,
        update_atime: bool,
    ) -> Result<Vec<u8>, Errno> {
        self.overlay.read_ino_at(ino, offset, max_len, update_atime)
    }

    pub fn write_inode_at(
        &mut self,
        ino: Ino,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, u64), Errno> {
        self.overlay.write_ino_at(ino, offset, data, append)
    }

    pub fn truncate_inode(&mut self, ino: Ino, length: u64) -> Result<(), Errno> {
        if length > self.overlay.budget_limit() {
            return Err(Errno::Enospc);
        }
        self.overlay.truncate_ino(ino, length)
    }

    pub fn allocate_inode(&mut self, ino: Ino, end: u64) -> Result<(), Errno> {
        if end > self.overlay.budget_limit() {
            return Err(Errno::Enospc);
        }
        self.overlay.allocate_ino(ino, end)
    }

    pub fn chmod_inode(&mut self, ino: Ino, new_mode: u32) -> Result<(), Errno> {
        self.overlay.chmod_ino(ino, new_mode)
    }

    pub fn set_inode_times(
        &mut self,
        ino: Ino,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> Result<(), Errno> {
        self.overlay.set_times_ino(ino, atime, mtime)
    }

    pub fn touch_path_atime(&mut self, norm_path: &str) {
        if self.is_overlay_path(norm_path) {
            self.overlay.touch_atime_path(norm_path);
        }
    }

    pub fn read_dir_inode(
        &mut self,
        dir_ino: Ino,
        state: &mut DirCursorState,
        max_bytes: usize,
        update_atime: bool,
    ) -> Result<Vec<u8>, Errno> {
        self.overlay.read_dir_cursor(dir_ino, state, max_bytes, update_atime)
    }

    pub fn seek_dir_inode(&self, dir_ino: Ino, state: &mut DirCursorState, target_off: u64) {
        self.overlay.seek_dir_cursor(dir_ino, state, target_off);
    }

    /// Creates a hard link at `new_norm` pointing directly to overlay `ino` (used by
    /// `linkat(fd, "", newdirfd, newpath, AT_EMPTY_PATH)` even after `fd`'s original path moved).
    pub fn link_inode(&mut self, ino: Ino, new_norm: &str) -> Result<(), Errno> {
        if new_norm == "/"
            || is_ro_synth_path(new_norm)
            || is_dev_shm_mount(new_norm)
            || self.binds.is_mount_root(new_norm)
        {
            return Err(Errno::Eperm);
        }
        check_ro_synth_write(new_norm)?;
        if self.binds.matches(new_norm) || self.overlay.is_memfd_ino(ino) {
            return Err(Errno::Exdev);
        }
        if self.is_dev_node(new_norm) {
            return Err(Errno::Eperm);
        }
        self.overlay.link_ino(ino, new_norm)
    }
}
