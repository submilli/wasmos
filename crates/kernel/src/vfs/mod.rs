//! Layered POSIX Virtual Filesystem (`VFS`) routing cleanly across synthetic `/dev` (`DevFs`),
//! `/proc` (`ProcFs`), `/sys` (`SysFs`), host bind mounts (`HostDir`, `HostFile`), and budgeted CoW `OverlayTmpFs`.

#![forbid(unsafe_code)]

pub mod async_op;
pub mod base;
pub mod bind;
pub mod bind_io;
pub mod bind_names;
pub mod bind_readdir;
pub mod bind_walk;
pub mod cgroup;
pub mod dev_proc;
pub mod devpts;
pub mod host_fs;
pub mod host_hook;
pub mod host_probe;
pub mod inode;
mod inode_ops;
pub mod locks;
pub mod mem_host_fs;
mod mem_host_fs_map;
mod mem_host_fs_ops;
pub mod mounts;
pub mod overlay;
pub mod path;
pub mod plan;
mod proc_net;
mod proc_sys;
pub mod resolve_scope;
pub mod sysfs;

#[cfg(test)]
mod async_edge_tests;
#[cfg(test)]
mod async_race_tests;
#[cfg(test)]
mod async_round2_io_tests;
#[cfg(test)]
mod async_round2_tests;
#[cfg(test)]
mod async_round3_tests;
#[cfg(test)]
mod async_round4_tests;
#[cfg(test)]
mod async_round5_io_tests;
#[cfg(test)]
mod async_round5_tests;
#[cfg(test)]
mod async_tests;
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod open_names_async_tests;
#[cfg(test)]
mod proc_pid_tests;
#[cfg(test)]
mod read_tests;
#[cfg(test)]
mod tests;

use std::sync::Arc;

pub use wasmos_abi::linux::{
    DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, DT_UNKNOWN, S_IFBLK, S_IFCHR, S_IFDIR,
    S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
pub use wasmos_abi::wire::{DirEntry, KStat, encode_dirent64};
use wasmos_abi::Errno;

pub use self::async_op::{
    BindPathPlan, BindWalkResult, FsAsyncQueue, HostFsResult, OpDoneSignal, PathPlan, PathSeg,
    PendingBindFlush, PendingFsOp, ResolvedTargetPath,
};
pub use self::base::{BaseEntry, BaseImage};
pub use self::bind::BindTable;
pub use self::bind_names::BindMove;
pub use self::dev_proc::{
    CharDevice, DevFs, FdInfo, ProcEntrySnapshot, ProcFs, ProcNode, ProcTunable, ProcView, parse_oom_score_adj,
};
pub use self::devpts::{DevPts, pts_stat};
pub use self::host_fs::{
    BindMount, BindRoot, HostAccess, HostDir, HostEntryKind, HostFile, HostFileId,
    HostFileMapping, HostFilePin, HostFileRef, HostMetadata, HostNode, ResolvedBind, is_entry_name,
};
pub use self::host_hook::{HostOp, hooked, hooked_at};
pub use self::host_probe::{Gate, HostProbe};
pub use self::mem_host_fs::MemHostFs;
pub use self::mem_host_fs_map::MemMapper;
pub use self::inode::{
    DentryId, DirCursor, DirCursorState, FileLockEntry, Ino, InodeLocks, ROOT_DENTRY, ROOT_INO,
};
pub use self::locks::{ExternalLockTable, VfsLockKey};
pub use self::mounts::MountEntry;
pub use self::overlay::{InodeSharedInfo, OverlayOpen, OverlayTmpFs, RenameMode, Renamed};
pub use self::path::{MAX_SYMLINKS, join_clean, normalize_lexical, split_parent};
pub use self::cgroup::CPU_MAX_PERIOD_US;
pub use self::sysfs::SysFs;
use crate::budget::MemoryBudget;
use crate::clock::Clock;

fn check_ro_synth_write(norm_path: &str) -> Result<(), Errno> {
    if SysFs::is_sys_path(norm_path) { return Err(Errno::Erofs); }
    if ProcFs::is_proc_path(norm_path) { return Err(Errno::Eacces); }
    Ok(())
}

fn is_ro_synth_path(norm_path: &str) -> bool {
    ProcFs::is_proc_path(norm_path) || SysFs::is_sys_path(norm_path)
}

pub(super) fn is_dev_shm_mount(norm_path: &str) -> bool {
    norm_path == "/dev/shm"
}

pub(super) fn is_under_dev_shm(norm_path: &str) -> bool {
    norm_path.starts_with("/dev/shm/")
}

fn is_protected_dev_path(norm_path: &str) -> bool {
    (norm_path == "/dev" || norm_path.starts_with("/dev/")) && !is_under_dev_shm(norm_path)
}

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
        read_only: bool,
    },
}

/// Per-VM Virtual Filesystem instance.
pub struct Vfs {
    overlay: OverlayTmpFs,
    binds: BindTable,
    pts: DevPts,
    mounts: Arc<[MountEntry]>,
    pub(crate) external_locks: ExternalLockTable,
}

impl Vfs {
    #[must_use]
    pub fn from_base_image(base: &BaseImage, budget: Arc<MemoryBudget>) -> Self {
        Self {
            overlay: OverlayTmpFs::from_base_image(base, Arc::clone(&budget)),
            binds: BindTable::new(budget),
            pts: DevPts::default(),
            mounts: mounts::build_table(&[]),
            external_locks: ExternalLockTable::default(),
        }
    }

    /// Adds `/dev/pts/<idx>` for a new pseudo-terminal pair.
    pub fn add_pts(&mut self, idx: u32) {
        self.pts.add(idx);
    }

    /// Removes `/dev/pts/<idx>` once its master closes.
    pub fn remove_pts(&mut self, idx: u32) {
        self.pts.remove(idx);
    }

    /// Whether `norm_path` is a `/dev` node: a static one or a live `/dev/pts/<n>`.
    fn is_dev_node(&self, norm_path: &str) -> bool {
        DevFs::is_builtin(norm_path) || self.pts.slave_index(norm_path).is_some()
    }

    /// Seeds an immutable shared file into the overlay (zero-copy `Arc<[u8]>`, uncharged).
    pub fn seed_readonly_file(&mut self, path: &str, mode: u32, data: Arc<[u8]>) {
        self.overlay.seed_readonly_file(&normalize_lexical(path), mode, data);
    }

    pub fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.overlay.set_clock(clock);
    }

    #[must_use]
    pub fn tmpfs_used_bytes(&self) -> u64 {
        self.overlay.owned_bytes()
    }

    /// Mounts what `root` holds at `guest_path`. The root is a capability the embedder
    /// opened: the kernel reaches the host through it and nothing else.
    pub fn add_bind_mount(&mut self, guest_path: &str, root: BindRoot, read_only: bool) {
        let norm = normalize_lexical(guest_path);
        let _ = self.overlay.ensure_dir_chain(&norm);
        self.binds.add_mount(norm, root, read_only);
        self.refresh_mounts();
    }

    /// [`Self::add_bind_mount`] of a directory.
    pub fn add_bind_dir(&mut self, guest_path: &str, dir: Arc<dyn HostDir>, read_only: bool) {
        self.add_bind_mount(guest_path, BindRoot::Dir(dir), read_only);
    }

    pub fn lookup(&self, norm_path: &str, proc_view: &ProcView) -> Result<ResolvedTarget, Errno> {
        let synth = if ProcFs::is_proc_path(norm_path) {
            Some(ProcFs::lookup(norm_path, proc_view)?)
        } else if SysFs::is_sys_path(norm_path) {
            Some(SysFs::lookup(norm_path, proc_view)?)
        } else {
            None
        };
        if let Some(node) = synth {
            return match node {
                ProcNode::File(b) => Ok(ResolvedTarget::ProcFile(b)),
                ProcNode::Dir(d) => Ok(ResolvedTarget::ProcDir(d)),
                ProcNode::Symlink(s) => Ok(ResolvedTarget::ProcSymlink(s)),
            };
        }
        if let Some(b) = self.binds.lookup_bind(norm_path)? {
            return Ok(ResolvedTarget::HostBind { mount_idx: b.mount_idx, read_only: b.read_only });
        }
        if let Some(dev) = DevFs::char_device(norm_path) {
            return Ok(ResolvedTarget::CharDev(dev));
        }
        if let Some(idx) = self.pts.slave_index(norm_path) {
            return Ok(ResolvedTarget::CharDev(CharDevice::PtySlave(idx)));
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
        if ProcFs::is_proc_path(norm_path) { return ProcFs::stat(norm_path, proc_view); }
        if SysFs::is_sys_path(norm_path) { return SysFs::stat(norm_path, proc_view); }
        if self.binds.matches(norm_path) { return self.binds.stat_path(norm_path); }
        if let Some(idx) = self.pts.slave_index(norm_path) { return Ok(pts_stat(idx)); }
        if DevFs::is_builtin(norm_path) { return DevFs::stat(norm_path); }
        self.overlay.stat(norm_path)
    }

    pub fn readlink(&self, norm_path: &str, proc_view: &ProcView) -> Result<String, Errno> {
        if ProcFs::is_proc_path(norm_path) { return ProcFs::readlink(norm_path, proc_view); }
        if SysFs::is_sys_path(norm_path) { return SysFs::readlink(norm_path, proc_view); }
        if self.binds.matches(norm_path) { return self.binds.readlink_path(norm_path); }
        if DevFs::is_builtin(norm_path) { return DevFs::readlink(norm_path); }
        self.overlay.readlink(norm_path)
    }

    pub fn read_all(&self, norm_path: &str, proc_view: &ProcView) -> Result<Vec<u8>, Errno> {
        if ProcFs::is_proc_path(norm_path) { return ProcFs::read_all(norm_path, proc_view); }
        if SysFs::is_sys_path(norm_path) { return SysFs::read_all(norm_path, proc_view); }
        if self.binds.matches(norm_path) { return self.binds.read_path_all_budgeted(norm_path).map(|(v, _)| v); }
        if DevFs::is_builtin(norm_path) { return DevFs::read_all(norm_path); }
        self.overlay.read_all(norm_path)
    }

    /// Reads a file as a shared `Arc<[u8]>`, avoiding a full copy for unmodified base-image files.
    pub fn read_shared(&self, norm_path: &str, proc_view: &ProcView) -> Result<Arc<[u8]>, Errno> {
        if ProcFs::is_proc_path(norm_path) { return ProcFs::read_all(norm_path, proc_view).map(Arc::from); }
        if SysFs::is_sys_path(norm_path) { return SysFs::read_all(norm_path, proc_view).map(Arc::from); }
        if self.binds.matches(norm_path) {
            return self.binds.read_path_all_budgeted(norm_path).map(|(v, _)| Arc::from(v));
        }
        if DevFs::is_builtin(norm_path) { return DevFs::read_all(norm_path).map(Arc::from); }
        self.overlay.read_shared(norm_path)
    }

    pub fn read_at(
        &self,
        norm_path: &str,
        offset: u64,
        max_len: usize,
        proc_view: &ProcView,
    ) -> Result<Vec<u8>, Errno> {
        if ProcFs::is_proc_path(norm_path) { return ProcFs::read_at(norm_path, offset, max_len, proc_view); }
        if SysFs::is_sys_path(norm_path) { return SysFs::read_at(norm_path, offset, max_len, proc_view); }
        if self.binds.matches(norm_path) {
            return self.binds.read_path_at_budgeted(norm_path, offset, max_len).map(|(v, _)| v);
        }
        if DevFs::is_builtin(norm_path) { return DevFs::read_at(norm_path, offset, max_len); }
        self.overlay.read_at(norm_path, offset, max_len)
    }

    pub fn ensure_file(
        &mut self,
        norm_path: &str,
        mode: u32,
        truncate: bool,
        exclusive: bool,
    ) -> Result<(), Errno> {
        if ProcFs::is_writable(norm_path) {
            return if exclusive { Err(Errno::Eexist) } else { Ok(()) };
        }
        check_ro_synth_write(norm_path)?;
        if self.binds.matches(norm_path) {
            return self.binds.ensure_file(norm_path, mode, truncate, exclusive);
        }
        if self.is_dev_node(norm_path) {
            if exclusive {
                return Err(Errno::Eexist);
            }
            if DevFs::char_device(norm_path).is_some() || self.pts.slave_index(norm_path).is_some() {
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
        check_ro_synth_write(norm_path)?;
        if self.binds.matches(norm_path) {
            let limit = self.overlay.budget_limit();
            return self.binds.write_path_at(norm_path, offset, data, append, limit);
        }
        if self.is_dev_node(norm_path) {
            return Err(Errno::Eisdir);
        }
        self.overlay.write_at(norm_path, offset, data, append)
    }

    pub fn truncate_file(&mut self, norm_path: &str, length: u64) -> Result<(), Errno> {
        check_ro_synth_write(norm_path)?;
        if length > self.overlay.budget_limit() {
            return Err(Errno::Enospc);
        }
        if self.binds.matches(norm_path) {
            return self.binds.truncate_path(norm_path, length);
        }
        if self.is_dev_node(norm_path) {
            return Err(Errno::Eisdir);
        }
        self.overlay.truncate_file(norm_path, length)
    }

    /// `fallocate` mode 0: makes the file at least `end` bytes long. The tmpfs backs every
    /// byte of a file, so a range inside it needs nothing. A host bind mount does not
    /// preallocate (`EOPNOTSUPP`, as a Linux filesystem without the operation says).
    pub fn allocate_file(&mut self, norm_path: &str, end: u64) -> Result<(), Errno> {
        check_ro_synth_write(norm_path)?;
        if self.binds.matches(norm_path) || self.is_dev_node(norm_path) {
            return Err(Errno::Eopnotsupp);
        }
        let size = u64::try_from(self.overlay.stat(norm_path)?.size).unwrap_or(0);
        if end <= size {
            return Ok(());
        }
        self.truncate_file(norm_path, end)
    }

    pub fn mkdir(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        check_ro_synth_write(norm_path)?;
        if self.binds.matches(norm_path) {
            return self.binds.mkdir_path(norm_path, mode);
        }
        if self.is_dev_node(norm_path) {
            return Err(Errno::Eexist);
        }
        self.overlay.mkdir(norm_path, mode)
    }

    pub fn unlink(&mut self, norm_path: &str, remove_dir: bool) -> Result<(), Errno> {
        if norm_path == "/"
            || is_ro_synth_path(norm_path)
            || is_protected_dev_path(norm_path)
            || self.binds.is_mount_or_ancestor(norm_path)
        {
            return Err(Errno::Eperm);
        }
        if self.binds.matches(norm_path) {
            return self.binds.unlink_path(norm_path, remove_dir);
        }
        self.overlay.unlink(norm_path, remove_dir)
    }

    pub fn rename(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        self.rename_mode(old_norm, new_norm, RenameMode::Replace).map(|_| ())
    }

    pub fn symlink(&mut self, target: &str, link_norm: &str) -> Result<(), Errno> {
        check_ro_synth_write(link_norm)?;
        if self.binds.matches(link_norm) {
            return self.binds.symlink_path(target, link_norm);
        }
        if self.is_dev_node(link_norm) {
            return Err(Errno::Eexist);
        }
        self.overlay.symlink(target, link_norm)
    }

    pub fn link(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        if old_norm == "/"
            || new_norm == "/"
            || is_ro_synth_path(old_norm)
            || is_ro_synth_path(new_norm)
            || self.binds.is_mount_root(old_norm)
            || self.binds.is_mount_root(new_norm)
        {
            return Err(Errno::Eperm);
        }
        match (self.binds.matches(old_norm), self.binds.matches(new_norm)) {
            (true, true) => return self.binds.link_paths(old_norm, new_norm),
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
        self.overlay.link(old_norm, new_norm)
    }

    pub fn chmod(&mut self, norm_path: &str, new_mode: u32) -> Result<(), Errno> {
        check_ro_synth_write(norm_path)?;
        if self.binds.matches(norm_path) {
            return self.binds.chmod_path(norm_path, new_mode, true);
        }
        if self.is_dev_node(norm_path) {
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
        check_ro_synth_write(norm_path)?;
        if self.binds.matches(norm_path) {
            return self.binds.touch_path(norm_path, false);
        }
        if self.is_dev_node(norm_path) {
            return Ok(());
        }
        self.overlay.set_times(norm_path, atime, mtime)
    }

    pub fn create_unix_socket(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        check_ro_synth_write(norm_path)?;
        if is_protected_dev_path(norm_path) {
            return Err(Errno::Eacces);
        }
        if self.binds.matches(norm_path) {
            return Err(Errno::Eopnotsupp);
        }
        self.overlay.create_unix_socket(norm_path, mode)
    }

    pub fn create_fifo(&mut self, norm_path: &str, mode: u32, pipe_id: u32) -> Result<(), Errno> {
        check_ro_synth_write(norm_path)?;
        if is_protected_dev_path(norm_path) { return Err(Errno::Eacces); }
        if self.binds.matches(norm_path) { return Err(Errno::Eopnotsupp); }
        self.overlay.create_fifo(norm_path, mode, pipe_id)
    }

    pub fn drain_dropped_fifos(&mut self) -> Vec<u32> { self.overlay.drain_dropped_fifos() }

    pub fn readdir(&self, norm_path: &str, proc_view: &ProcView) -> Result<Vec<DirEntry>, Errno> {
        if ProcFs::is_proc_path(norm_path) { return ProcFs::readdir(norm_path, proc_view); }
        if SysFs::is_sys_path(norm_path) { return SysFs::readdir(norm_path, proc_view); }
        if self.binds.matches(norm_path) {
            return self.binds.readdir_path(norm_path);
        }
        if self.pts.slave_index(norm_path).is_some() {
            return Err(Errno::Enotdir);
        }
        if DevFs::is_builtin(norm_path) {
            let mut entries = DevFs::readdir(norm_path)?;
            if norm_path == "/dev/pts" {
                entries.extend(self.pts.entries());
            }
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
