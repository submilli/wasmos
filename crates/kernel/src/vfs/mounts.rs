//! The mount table: what `/proc/<pid>/mountinfo` and `/proc/mounts` list, and the mount ID
//! `/proc/<pid>/fdinfo/<fd>` names for a descriptor (`mnt_id`), which must agree with the first.
//!
//! The in-memory filesystems have fixed IDs; host bind mounts follow, numbered from
//! [`FIRST_BIND_ID`] shortest mount point first, so a parent is listed before its children.
//! Pipes, sockets and anonymous inodes live on internal mounts Linux does not list either.

#![forbid(unsafe_code)]

use std::fmt::Write;
use std::sync::Arc;

use super::bind::BindMount;
use super::path::hash_ino;
use super::{DevFs, ProcFs, SysFs, Vfs, pts_stat};

/// `/`, the overlay tmpfs.
pub const ROOT_MOUNT_ID: u32 = 1;
/// `/proc`.
pub const PROC_MOUNT_ID: u32 = 2;
/// `/dev`.
pub const DEV_MOUNT_ID: u32 = 3;
/// `/dev/pts`.
pub const DEVPTS_MOUNT_ID: u32 = 6;
/// Pipes (unlisted, as Linux's `pipefs`).
pub const PIPEFS_MOUNT_ID: u32 = 7;
/// Sockets (unlisted, as Linux's `sockfs`).
pub const SOCKFS_MOUNT_ID: u32 = 8;
/// `epoll`, `eventfd`, `signalfd`, `timerfd`, `inotify` (unlisted, as Linux's `anon_inodefs`).
pub const ANON_MOUNT_ID: u32 = 9;
/// `/dev/shm`, POSIX shared memory tmpfs.
pub const DEVSHM_MOUNT_ID: u32 = 10;
/// `memfd_create` anonymous tmpfs files (unlisted, as Linux's internal `shm_mnt`).
pub const MEMFD_MOUNT_ID: u32 = 11;
/// The first host bind mount's ID.
pub const FIRST_BIND_ID: u32 = 12;

/// One mounted filesystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEntry {
    pub id: u32,
    pub parent: u32,
    pub point: String,
    pub fstype: &'static str,
    /// Per-mount options (`mountinfo` field 6, `/proc/mounts` field 4).
    pub opts: &'static str,
    /// Superblock options (`mountinfo`'s last field).
    pub super_opts: &'static str,
}

const FIXED: [(u32, u32, &str, &str, &str, &str); 7] = [
    (ROOT_MOUNT_ID, ROOT_MOUNT_ID, "/", "rootfs", "rw", "rw"),
    (PROC_MOUNT_ID, ROOT_MOUNT_ID, "/proc", "proc", "rw,nosuid,nodev,noexec", "rw"),
    (DEV_MOUNT_ID, ROOT_MOUNT_ID, "/dev", "devtmpfs", "rw", "rw"),
    (4, ROOT_MOUNT_ID, "/sys", "sysfs", "ro,nosuid,nodev,noexec", "ro"),
    (5, 4, "/sys/fs/cgroup", "cgroup2", "ro,nosuid,nodev,noexec", "ro"),
    (DEVPTS_MOUNT_ID, DEV_MOUNT_ID, "/dev/pts", "devpts", "rw,nosuid,noexec", "rw,gid=5,mode=620,ptmxmode=666"),
    (DEVSHM_MOUNT_ID, DEV_MOUNT_ID, "/dev/shm", "tmpfs", "rw,nosuid,nodev", "rw"),
];

/// Whether `path` is `point` or lies under it.
fn is_under(path: &str, point: &str) -> bool {
    point == "/" || path == point || path.strip_prefix(point).is_some_and(|r| r.starts_with('/'))
}

/// The ID of the mount `path` is on: the one with the longest mount point above it.
#[must_use]
pub fn mount_id_in(mounts: &[MountEntry], path: &str) -> u32 {
    mounts
        .iter()
        .filter(|m| is_under(path, &m.point))
        .max_by_key(|m| m.point.len())
        .map_or(ROOT_MOUNT_ID, |m| m.id)
}

/// The table for these host bind mounts.
#[must_use]
pub fn build_table(binds: &[BindMount]) -> Arc<[MountEntry]> {
    let mut out: Vec<MountEntry> = FIXED
        .iter()
        .map(|&(id, parent, point, fstype, opts, super_opts)| MountEntry {
            id, parent, point: point.to_string(), fstype, opts, super_opts,
        })
        .collect();
    let mut sorted: Vec<&BindMount> = binds.iter().collect();
    sorted.sort_by(|a, b| a.guest_prefix.len().cmp(&b.guest_prefix.len()).then(a.guest_prefix.cmp(&b.guest_prefix)));
    let mut id = FIRST_BIND_ID;
    for b in sorted {
        let parent = super::path::split_parent(&b.guest_prefix).map_or(ROOT_MOUNT_ID, |(p, _)| mount_id_in(&out, p));
        let (opts, super_opts) = if b.read_only { ("ro", "ro") } else { ("rw", "rw") };
        out.push(MountEntry { id, parent, point: b.guest_prefix.clone(), fstype: "hostfs", opts, super_opts });
        id = id.saturating_add(1);
    }
    Arc::from(out)
}

/// `/proc/<pid>/mountinfo`.
#[must_use]
pub fn render_mountinfo(mounts: &[MountEntry]) -> Vec<u8> {
    let mut s = String::new();
    for m in mounts {
        let _ = writeln!(
            s,
            "{} {} 0:{} / {} {} - {} {} {}",
            m.id, m.parent, m.id, m.point, m.opts, m.fstype, m.fstype, m.super_opts
        );
    }
    s.into_bytes()
}

/// `/proc/mounts`.
#[must_use]
pub fn render_mounts(mounts: &[MountEntry]) -> Vec<u8> {
    let mut s = String::new();
    for m in mounts {
        let _ = writeln!(s, "{} {} {} {} 0 0", m.fstype, m.point, m.fstype, m.opts);
    }
    s.into_bytes()
}

impl Vfs {
    /// The mount table.
    #[must_use]
    pub fn mounts(&self) -> Arc<[MountEntry]> {
        Arc::clone(&self.mounts)
    }

    /// The ID of the mount `norm_path` is on.
    #[must_use]
    pub fn mount_id_of(&self, norm_path: &str) -> u32 {
        mount_id_in(&self.mounts, norm_path)
    }

    /// The inode `stat` gives `norm_path`, found without a [`super::ProcView`] or the host: a
    /// bind-mounted file's is `host_ino` when known, else what the bind table makes up.
    #[must_use]
    pub fn ino_without_view(&self, norm_path: &str, host_ino: u64) -> u64 {
        if self.binds.matches(norm_path) {
            return if host_ino != 0 { host_ino } else { hash_ino(norm_path) };
        }
        if ProcFs::is_proc_path(norm_path) || SysFs::is_sys_path(norm_path) {
            return hash_ino(norm_path);
        }
        if let Some(idx) = self.pts.slave_index(norm_path) {
            return pts_stat(idx).ino;
        }
        if DevFs::is_builtin(norm_path) {
            return DevFs::stat(norm_path).map_or(0, |st| st.ino);
        }
        self.overlay.lookup_ino(norm_path).unwrap_or(0)
    }

    /// The overlay inode `norm_path` names, without following a final symlink: its number,
    /// whether it is a directory, and its link count. `None` for a path on another filesystem
    /// or for nothing, so inotify can tell objects apart without asking the host.
    #[must_use]
    pub fn local_inode(&self, norm_path: &str) -> Option<(u64, bool, u32)> {
        if self.binds.matches(norm_path) || self.is_dev_node(norm_path) || super::is_ro_synth_path(norm_path) {
            return None;
        }
        self.overlay.lookup_ino(norm_path).and_then(|ino| self.overlay.inode_summary(ino))
    }

    pub(super) fn refresh_mounts(&mut self) {
        self.mounts = build_table(self.binds.bind_mounts());
    }
}
