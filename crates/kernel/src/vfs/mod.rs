//! Layered POSIX Virtual Filesystem (`VFS`) routing cleanly across synthetic `/dev` (`DevFs`),
//! `/proc` (`ProcFs`), sandboxed host bind mounts (`HostFs`), and budgeted CoW `OverlayTmpFs`.

#![forbid(unsafe_code)]

pub mod base;
pub mod bind;
pub mod dev_proc;
pub mod host_fs;
pub mod overlay;
pub mod path;

#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod read_tests;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::Arc;

pub use wasmos_abi::linux::{
    DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, DT_UNKNOWN, S_IFBLK, S_IFCHR, S_IFDIR,
    S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
pub use wasmos_abi::wire::{DirEntry, KStat, encode_dirent64};
use wasmos_abi::Errno;

pub use self::base::{BaseEntry, BaseImage};
pub use self::dev_proc::{CharDevice, DevFs, ProcEntrySnapshot, ProcFs, ProcNode, ProcView};
pub use self::host_fs::{BindMount, HostEntryKind, HostFs, HostMetadata, ResolvedBind, StdHostFs};
use self::bind::BindTable;
pub use self::overlay::OverlayTmpFs;
pub use self::path::{MAX_SYMLINKS, join_clean, normalize_lexical, split_parent};
use crate::budget::MemoryBudget;
use crate::clock::Clock;

/// Resolved target of a VFS lookup.
#[derive(Clone, Debug)]
pub enum ResolvedTarget {
    VfsPath(String),
    Fifo(u32),
    CharDev(CharDevice),
    ProcFile(Vec<u8>),
    ProcDir(Vec<DirEntry>),
    ProcSymlink(String),
    HostBind {
        mount_idx: usize,
        host_path: PathBuf,
        read_only: bool,
    },
}

/// Per-VM Virtual Filesystem instance.
pub struct Vfs {
    overlay: OverlayTmpFs,
    binds: BindTable,
}

impl Vfs {
    #[must_use]
    pub fn from_base_image(base: &BaseImage, budget: Arc<MemoryBudget>) -> Self {
        Self::with_host_fs(base, budget, Arc::new(StdHostFs))
    }

    #[must_use]
    pub fn with_host_fs(
        base: &BaseImage,
        budget: Arc<MemoryBudget>,
        host_fs: Arc<dyn HostFs>,
    ) -> Self {
        Self {
            overlay: OverlayTmpFs::from_base_image(base, Arc::clone(&budget)),
            binds: BindTable::new(host_fs, budget),
        }
    }

    pub fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.overlay.set_clock(clock);
    }

    pub fn add_bind_mount(&mut self, guest_path: &str, host_root: PathBuf, read_only: bool) {
        let norm = normalize_lexical(guest_path);
        self.overlay.ensure_dir_chain(&norm);
        self.binds.add_mount(norm, host_root, read_only);
    }

    /// Resolves `(base_dir, raw_path)` following symlinks up to [`MAX_SYMLINKS`].
    pub fn resolve_path(
        &self,
        base_dir: &str,
        raw_path: &str,
        follow_last: bool,
        proc_view: &ProcView,
    ) -> Result<String, Errno> {
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let mut symlinks_followed = 0_usize;
        let initial = if raw_path.starts_with('/') {
            raw_path.to_string()
        } else if base_dir == "/" {
            format!("/{raw_path}")
        } else {
            format!("{base_dir}/{raw_path}")
        };
        self.resolve_loop(&initial, follow_last, proc_view, &mut symlinks_followed)
    }

    fn resolve_loop(
        &self,
        input_path: &str,
        follow_last: bool,
        proc_view: &ProcView,
        symlinks: &mut usize,
    ) -> Result<String, Errno> {
        let parts: Vec<&str> = input_path.split('/').filter(|s| !s.is_empty()).collect();
        let mut cur = String::from("/");

        for (idx, &seg) in parts.iter().enumerate() {
            let is_last = idx.saturating_add(1) == parts.len();
            if seg == "." {
                continue;
            }
            if seg == ".." {
                cur = split_parent(&cur)
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| "/".to_string());
                continue;
            }

            let next = join_clean(&cur, seg);
            let should_follow = !is_last || follow_last;

            if let Some(resolved) = self.binds.resolve_step(&next, should_follow, symlinks)? {
                cur = resolved.guest_path;
                continue;
            }

            if should_follow {
                if let Some(link_target) = self.read_symlink_raw(&next, proc_view) {
                    *symlinks = symlinks.saturating_add(1);
                    if *symlinks > MAX_SYMLINKS {
                        return Err(Errno::Eloop);
                    }
                    let rest = parts.get(idx.saturating_add(1)..).unwrap_or(&[]).join("/");
                    let base = if link_target.starts_with('/') {
                        link_target
                    } else {
                        join_clean(&cur, &link_target)
                    };
                    let combined = if rest.is_empty() {
                        base
                    } else {
                        format!("{base}/{rest}")
                    };
                    return self.resolve_loop(&combined, follow_last, proc_view, symlinks);
                }
            }
            if !is_last && self.is_existing_non_dir(&next, proc_view) {
                return Err(Errno::Enotdir);
            }
            cur = next;
        }
        Ok(cur)
    }

    fn is_existing_non_dir(&self, norm_path: &str, proc_view: &ProcView) -> bool {
        if ProcFs::is_proc_path(norm_path) {
            return matches!(ProcFs::lookup(norm_path, proc_view), Ok(ProcNode::File(_)));
        }
        DevFs::char_device(norm_path).is_some() || self.overlay.is_non_dir(norm_path)
    }

    fn read_symlink_raw(&self, norm_path: &str, proc_view: &ProcView) -> Option<String> {
        ProcFs::traversal_symlink(norm_path, proc_view)
            .or_else(|| DevFs::symlink_target(norm_path))
            .or_else(|| self.overlay.symlink_target(norm_path))
    }

    pub fn lookup(&self, norm_path: &str, proc_view: &ProcView) -> Result<ResolvedTarget, Errno> {
        if ProcFs::is_proc_path(norm_path) {
            return match ProcFs::lookup(norm_path, proc_view)? {
                ProcNode::File(b) => Ok(ResolvedTarget::ProcFile(b)),
                ProcNode::Dir(d) => Ok(ResolvedTarget::ProcDir(d)),
                ProcNode::Symlink(s) => Ok(ResolvedTarget::ProcSymlink(s)),
            };
        }
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            return Ok(ResolvedTarget::HostBind {
                mount_idx: b.mount_idx,
                host_path: b.host_path,
                read_only: b.read_only,
            });
        }
        if let Some(dev) = DevFs::char_device(norm_path) {
            return Ok(ResolvedTarget::CharDev(dev));
        }
        if let Some(pipe_id) = self.overlay.fifo_pipe_id(norm_path) {
            return Ok(ResolvedTarget::Fifo(pipe_id));
        }
        if DevFs::is_builtin(norm_path) || self.overlay.contains(norm_path) {
            return Ok(ResolvedTarget::VfsPath(norm_path.to_string()));
        }
        Err(Errno::Enoent)
    }

    pub fn stat(&self, norm_path: &str, proc_view: &ProcView) -> Result<KStat, Errno> {
        if ProcFs::is_proc_path(norm_path) {
            return ProcFs::stat(norm_path, proc_view);
        }
        if let Some(b) = self.binds.resolve_nofollow(norm_path)? {
            return self.binds.stat(norm_path, &b);
        }
        if DevFs::is_builtin(norm_path) {
            return DevFs::stat(norm_path);
        }
        self.overlay.stat(norm_path)
    }

    pub fn readlink(&self, norm_path: &str, proc_view: &ProcView) -> Result<String, Errno> {
        if ProcFs::is_proc_path(norm_path) {
            return ProcFs::readlink(norm_path, proc_view);
        }
        if let Some(b) = self.binds.resolve_nofollow(norm_path)? {
            return self.binds.readlink(&b);
        }
        if DevFs::is_builtin(norm_path) {
            return DevFs::readlink(norm_path);
        }
        self.overlay.readlink(norm_path)
    }

    pub fn read_all(&self, norm_path: &str, proc_view: &ProcView) -> Result<Vec<u8>, Errno> {
        if ProcFs::is_proc_path(norm_path) {
            return ProcFs::read_all(norm_path, proc_view);
        }
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            return self.binds.read_all(&b);
        }
        if DevFs::is_builtin(norm_path) {
            return DevFs::read_all(norm_path);
        }
        self.overlay.read_all(norm_path)
    }

    /// Reads a file as a shared `Arc<[u8]>`, avoiding a full copy for unmodified base-image files.
    pub fn read_shared(&self, norm_path: &str, proc_view: &ProcView) -> Result<Arc<[u8]>, Errno> {
        if ProcFs::is_proc_path(norm_path) {
            return ProcFs::read_all(norm_path, proc_view).map(Arc::from);
        }
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            return self.binds.read_all(&b).map(Arc::from);
        }
        if DevFs::is_builtin(norm_path) {
            return DevFs::read_all(norm_path).map(Arc::from);
        }
        self.overlay.read_shared(norm_path)
    }

    pub fn read_at(
        &self,
        norm_path: &str,
        offset: u64,
        max_len: usize,
        proc_view: &ProcView,
    ) -> Result<Vec<u8>, Errno> {
        if ProcFs::is_proc_path(norm_path) {
            return ProcFs::read_at(norm_path, offset, max_len, proc_view);
        }
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            return self.binds.read_at(&b, offset, max_len);
        }
        if DevFs::is_builtin(norm_path) {
            return DevFs::read_at(norm_path, offset, max_len);
        }
        self.overlay.read_at(norm_path, offset, max_len)
    }

    pub fn ensure_file(
        &mut self,
        norm_path: &str,
        mode: u32,
        truncate: bool,
        exclusive: bool,
    ) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if self.binds.matches(norm_path) {
            return self.binds.ensure_file(norm_path, truncate, exclusive);
        }
        if DevFs::is_builtin(norm_path) {
            if exclusive {
                return Err(Errno::Eexist);
            }
            if DevFs::char_device(norm_path).is_some() {
                return Ok(());
            }
            if DevFs::symlink_target(norm_path).is_some() {
                return Err(Errno::Eloop);
            }
            return Err(Errno::Eisdir);
        }
        self.overlay.ensure_file(norm_path, mode, truncate, exclusive)
    }

    pub fn write_at(
        &mut self,
        norm_path: &str,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, u64), Errno> {
        if norm_path.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            let limit = self.overlay.budget_limit();
            return self.binds.write_at(&b, offset, data, append, limit);
        }
        if DevFs::is_builtin(norm_path) {
            return Err(Errno::Eisdir);
        }
        self.overlay.write_at(norm_path, offset, data, append)
    }

    pub fn truncate_file(&mut self, norm_path: &str, length: u64) -> Result<(), Errno> {
        if length > self.overlay.budget_limit() {
            return Err(Errno::Enospc);
        }
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            return self.binds.truncate(&b, length);
        }
        if DevFs::is_builtin(norm_path) {
            return Err(Errno::Eisdir);
        }
        self.overlay.truncate_file(norm_path, length)
    }

    pub fn mkdir(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if let Some(b) = self.binds.resolve_nofollow(norm_path)? {
            return self.binds.mkdir(&b, mode);
        }
        if DevFs::is_builtin(norm_path) {
            return Err(Errno::Eexist);
        }
        self.overlay.mkdir(norm_path, mode)
    }

    pub fn unlink(&mut self, norm_path: &str, remove_dir: bool) -> Result<(), Errno> {
        if norm_path == "/"
            || norm_path.starts_with("/proc")
            || norm_path.starts_with("/dev")
            || self.binds.is_mount_root(norm_path)
        {
            return Err(Errno::Eperm);
        }
        if let Some(b) = self.binds.resolve_nofollow(norm_path)? {
            return self.binds.unlink(&b, remove_dir);
        }
        self.overlay.unlink(norm_path, remove_dir)
    }

    /// Moves an open regular VFS file to `/.unlinked/<ino>` until the last `fd` closes.
    pub fn move_to_unlinked(&mut self, norm_path: &str) -> Result<String, Errno> {
        if norm_path == "/"
            || norm_path.starts_with("/proc")
            || norm_path.starts_with("/dev")
            || self.binds.is_mount_root(norm_path)
        {
            return Err(Errno::Eperm);
        }
        if self.binds.matches(norm_path) {
            self.unlink(norm_path, false)?;
            return Err(Errno::Exdev);
        }
        self.overlay.move_to_unlinked(norm_path)
    }

    /// Deletes a hidden `/.unlinked/<ino>` node once its last open file description closes.
    pub fn purge_unlinked(&mut self, hidden_path: &str) {
        self.overlay.purge_unlinked(hidden_path);
    }

    pub fn rename(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        if old_norm == "/"
            || new_norm == "/"
            || old_norm.starts_with("/proc")
            || new_norm.starts_with("/proc")
            || self.binds.is_mount_or_ancestor(old_norm)
            || self.binds.is_mount_or_ancestor(new_norm)
        {
            return Err(Errno::Eperm);
        }
        if old_norm == new_norm {
            return Ok(());
        }
        match (
            self.binds.resolve_nofollow(old_norm)?,
            self.binds.resolve_nofollow(new_norm)?,
        ) {
            (Some(b1), Some(b2)) => return self.binds.rename(&b1, &b2),
            (Some(_), None) | (None, Some(_)) => return Err(Errno::Exdev),
            (None, None) => {}
        }
        if DevFs::is_builtin(old_norm) || DevFs::is_builtin(new_norm) {
            return Err(Errno::Eperm);
        }
        self.overlay.rename(old_norm, new_norm)
    }

    pub fn symlink(&mut self, target: &str, link_norm: &str) -> Result<(), Errno> {
        if link_norm.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if let Some(b) = self.binds.resolve_nofollow(link_norm)? {
            return self.binds.symlink(target, &b);
        }
        if DevFs::is_builtin(link_norm) {
            return Err(Errno::Eexist);
        }
        self.overlay.symlink(target, link_norm)
    }

    pub fn link(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        if old_norm == "/"
            || new_norm == "/"
            || old_norm.starts_with("/proc")
            || new_norm.starts_with("/proc")
            || self.binds.is_mount_root(old_norm)
            || self.binds.is_mount_root(new_norm)
        {
            return Err(Errno::Eperm);
        }
        match (
            self.binds.resolve_nofollow(old_norm)?,
            self.binds.resolve_nofollow(new_norm)?,
        ) {
            (Some(b1), Some(b2)) => return self.binds.link(&b1, &b2),
            (Some(_), None) | (None, Some(_)) => return Err(Errno::Exdev),
            (None, None) => {}
        }
        if DevFs::is_builtin(old_norm) || DevFs::is_builtin(new_norm) {
            return Err(Errno::Eperm);
        }
        self.overlay.link(old_norm, new_norm)
    }

    pub fn chmod(&mut self, norm_path: &str, new_mode: u32) -> Result<(), Errno> {
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            return self.binds.chmod(&b);
        }
        if DevFs::is_builtin(norm_path) {
            return Ok(());
        }
        self.overlay.chmod(norm_path, new_mode)
    }

    pub fn set_times(
        &mut self,
        norm_path: &str,
        atime: Option<(i64, i64)>,
        mtime: Option<(i64, i64)>,
    ) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if let Some(b) = self.binds.resolve_nofollow(norm_path)? {
            return self.binds.chmod(&b);
        }
        if DevFs::is_builtin(norm_path) {
            return Ok(());
        }
        self.overlay.set_times(norm_path, atime, mtime)
    }

    pub fn create_unix_socket(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") || norm_path.starts_with("/dev") {
            return Err(Errno::Eacces);
        }
        if self.binds.matches(norm_path) {
            return Err(Errno::Eopnotsupp);
        }
        self.overlay.create_unix_socket(norm_path, mode)
    }

    pub fn create_fifo(&mut self, norm_path: &str, mode: u32, pipe_id: u32) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") || norm_path.starts_with("/dev") { return Err(Errno::Eacces); }
        if self.binds.matches(norm_path) { return Err(Errno::Eopnotsupp); }
        self.overlay.create_fifo(norm_path, mode, pipe_id)
    }

    pub fn drain_dropped_fifos(&mut self) -> Vec<u32> { self.overlay.drain_dropped_fifos() }

    pub fn readdir(&self, norm_path: &str, proc_view: &ProcView) -> Result<Vec<DirEntry>, Errno> {
        if ProcFs::is_proc_path(norm_path) {
            return ProcFs::readdir(norm_path, proc_view);
        }
        if let Some(b) = self.binds.resolve_following(norm_path)? {
            return self.binds.readdir(norm_path, &b);
        }
        if DevFs::is_builtin(norm_path) {
            let mut entries = DevFs::readdir(norm_path)?;
            for extra in self.overlay.direct_children(norm_path) {
                if !entries.iter().any(|e| e.name == extra.name) {
                    entries.push(extra);
                }
            }
            return Ok(entries);
        }
        self.overlay.readdir(norm_path)
    }
}
