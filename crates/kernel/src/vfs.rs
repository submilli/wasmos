//! Layered POSIX Virtual Filesystem (`VFS`) with Copy-on-Write (`MemoryBudget`),
//! `.tar` / `.tar.gz` / OCI whiteout layer loading, sandboxed host bind mounts,
//! and synthetic `/dev` and `/proc` filesystems.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Component, PathBuf};
use std::sync::Arc;

use flate2::read::GzDecoder;
use wasmos_abi::Errno;

use crate::budget::{BudgetedVec, MemoryBudget};

const MAX_SYMLINKS: usize = 40;

pub const S_IFMT: u32 = 0o170_000;
pub const S_IFSOCK: u32 = 0o140_000;
pub const S_IFLNK: u32 = 0o120_000;
pub const S_IFREG: u32 = 0o100_000;
pub const S_IFBLK: u32 = 0o060_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFIFO: u32 = 0o010_000;

pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

/// Character device kinds exposed under `/dev`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharDevice {
    Null,
    Zero,
    Urandom,
    Tty,
}

impl CharDevice {
    #[must_use]
    pub const fn rdev(self) -> u64 {
        match self {
            Self::Null => (1 << 8) | 3,
            Self::Zero => (1 << 8) | 5,
            Self::Urandom => (1 << 8) | 9,
            Self::Tty => 5 << 8,
        }
    }
}

/// Linux `struct kstat` (128 bytes on `wasm64` / `aarch64`).
#[derive(Clone, Copy, Debug)]
pub struct KStat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: i64,
    pub blksize: i32,
    pub blocks: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

impl KStat {
    #[must_use]
    pub fn synthetic(ino: u64, mode: u32, size: u64, rdev: u64, mtime_sec: i64) -> Self {
        let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
        let blocks = i64::try_from(size.saturating_add(511) / 512).unwrap_or(0);
        let nlink = if (mode & S_IFMT) == S_IFDIR { 2 } else { 1 };
        Self {
            dev: 1,
            ino,
            mode,
            nlink,
            uid: 0,
            gid: 0,
            rdev,
            size: size_i64,
            blksize: 4096,
            blocks,
            mtime_sec,
            mtime_nsec: 0,
        }
    }

    #[must_use]
    pub fn encode(&self) -> [u8; 128] {
        let mut buf = [0_u8; 128];
        let put_u64 = |b: &mut [u8; 128], off: usize, v: u64| {
            if let Some(s) = b.get_mut(off..off.saturating_add(8)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };
        let put_i64 = |b: &mut [u8; 128], off: usize, v: i64| {
            if let Some(s) = b.get_mut(off..off.saturating_add(8)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };
        let put_u32 = |b: &mut [u8; 128], off: usize, v: u32| {
            if let Some(s) = b.get_mut(off..off.saturating_add(4)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };
        let put_i32 = |b: &mut [u8; 128], off: usize, v: i32| {
            if let Some(s) = b.get_mut(off..off.saturating_add(4)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };

        put_u64(&mut buf, 0, self.dev);
        put_u64(&mut buf, 8, self.ino);
        put_u32(&mut buf, 16, self.mode);
        put_u32(&mut buf, 20, self.nlink);
        put_u32(&mut buf, 24, self.uid);
        put_u32(&mut buf, 28, self.gid);
        put_u64(&mut buf, 32, self.rdev);
        put_i64(&mut buf, 48, self.size);
        put_i32(&mut buf, 56, self.blksize);
        put_i64(&mut buf, 64, self.blocks);
        put_i64(&mut buf, 72, self.mtime_sec);
        put_i64(&mut buf, 80, self.mtime_nsec);
        put_i64(&mut buf, 88, self.mtime_sec);
        put_i64(&mut buf, 96, self.mtime_nsec);
        put_i64(&mut buf, 104, self.mtime_sec);
        put_i64(&mut buf, 112, self.mtime_nsec);
        buf
    }

    /// Encodes Linux `struct statx` (256 bytes) for `SYS_statx` (291).
    #[must_use]
    pub fn encode_statx(&self) -> [u8; 256] {
        let mut buf = [0_u8; 256];
        let put_u16 = |b: &mut [u8; 256], off: usize, v: u16| {
            if let Some(s) = b.get_mut(off..off.saturating_add(2)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };
        let put_u32 = |b: &mut [u8; 256], off: usize, v: u32| {
            if let Some(s) = b.get_mut(off..off.saturating_add(4)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };
        let put_u64 = |b: &mut [u8; 256], off: usize, v: u64| {
            if let Some(s) = b.get_mut(off..off.saturating_add(8)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };
        let put_i64 = |b: &mut [u8; 256], off: usize, v: i64| {
            if let Some(s) = b.get_mut(off..off.saturating_add(8)) {
                s.copy_from_slice(&v.to_le_bytes());
            }
        };

        // stx_mask = STATX_BASIC_STATS (0x7ff)
        put_u32(&mut buf, 0, 0x07ff);
        put_u32(&mut buf, 4, u32::try_from(self.blksize).unwrap_or(4096));
        put_u32(&mut buf, 16, self.nlink);
        put_u32(&mut buf, 20, self.uid);
        put_u32(&mut buf, 24, self.gid);
        put_u16(&mut buf, 28, u16::try_from(self.mode & 0xffff).unwrap_or(0));
        put_u64(&mut buf, 32, self.ino);
        put_u64(&mut buf, 40, u64::try_from(self.size.max(0)).unwrap_or(0));
        put_u64(&mut buf, 48, u64::try_from(self.blocks.max(0)).unwrap_or(0));
        // atime (64), btime (80), ctime (96), mtime (112)
        put_i64(&mut buf, 64, self.mtime_sec);
        put_i64(&mut buf, 80, self.mtime_sec);
        put_i64(&mut buf, 96, self.mtime_sec);
        put_i64(&mut buf, 112, self.mtime_sec);
        let rdev_maj = u32::try_from((self.rdev >> 8) & 0xff).unwrap_or(0);
        let rdev_min = u32::try_from(self.rdev & 0xff).unwrap_or(0);
        put_u32(&mut buf, 128, rdev_maj);
        put_u32(&mut buf, 132, rdev_min);
        put_u32(&mut buf, 136, 0);
        put_u32(&mut buf, 140, 1);
        buf
    }
}

/// Directory entry returned by `Vfs::readdir`.
#[derive(Clone, Debug)]
pub struct DirEntry {
    pub ino: u64,
    pub dtype: u8,
    pub name: String,
}

/// Encodes `entries[start_idx..]` into Linux `struct linux_dirent64` records
/// up to `max_bytes`. Returns `(encoded_bytes, next_entry_index)`.
#[must_use]
pub fn encode_dirent64(entries: &[DirEntry], start_idx: usize, max_bytes: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut idx = start_idx;
    while let Some(ent) = entries.get(idx) {
        let name_bytes = ent.name.as_bytes();
        // 19 header bytes + name + NUL, rounded up to 8-byte alignment.
        let unaligned = 19_usize.saturating_add(name_bytes.len()).saturating_add(1);
        let reclen = (unaligned.saturating_add(7)) & !7_usize;
        if out.len().saturating_add(reclen) > max_bytes {
            break;
        }
        let Ok(reclen_u16) = u16::try_from(reclen) else {
            break;
        };
        let next_off = i64::try_from(idx.saturating_add(1)).unwrap_or(i64::MAX);
        out.extend_from_slice(&ent.ino.to_le_bytes());
        out.extend_from_slice(&next_off.to_le_bytes());
        out.extend_from_slice(&reclen_u16.to_le_bytes());
        out.push(ent.dtype);
        out.extend_from_slice(name_bytes);
        let pad = reclen.saturating_sub(19_usize.saturating_add(name_bytes.len()));
        out.resize(out.len().saturating_add(pad), 0);
        idx = idx.saturating_add(1);
    }
    (out, idx)
}

/// Snapshot of one process for `/proc` synthesis.
#[derive(Clone, Debug)]
pub struct ProcEntrySnapshot {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub state: char,
    pub comm: String,
    pub exe: String,
    pub cwd: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub vm_size_bytes: u64,
    pub num_threads: usize,
    pub fds: Vec<i32>,
}

/// Snapshot of system & process state used when reading `/proc`.
#[derive(Clone, Debug)]
pub struct ProcView {
    pub current_pid: i32,
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub uptime_secs: u64,
    pub procs: BTreeMap<i32, ProcEntrySnapshot>,
}

enum FileContent {
    Shared(Arc<[u8]>),
    Owned(BudgetedVec),
}

impl FileContent {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Shared(arc) => arc,
            Self::Owned(vec) => vec.as_slice(),
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn make_owned(&mut self, budget: &Arc<MemoryBudget>) -> Result<&mut BudgetedVec, Errno> {
        if let Self::Shared(arc) = self {
            let mut bv = BudgetedVec::new(Arc::clone(budget));
            bv.try_extend_from_slice(arc)
                .map_err(|_| Errno::Enospc)?;
            *self = Self::Owned(bv);
        }
        match self {
            Self::Owned(bv) => Ok(bv),
            Self::Shared(_) => Err(Errno::Eio),
        }
    }
}

enum VfsNode {
    Dir {
        ino: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: i64,
    },
    File {
        ino: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: i64,
        content: FileContent,
    },
    Symlink {
        ino: u64,
        target: String,
        mtime: i64,
    },
    CharDev {
        ino: u64,
        mode: u32,
        dev: CharDevice,
    },
    Socket {
        ino: u64,
        mode: u32,
        mtime: i64,
    },
}

/// Immutable base rootfs image (`Arc`-sharable across multiple VMs).
#[derive(Clone, Default)]
pub struct BaseImage {
    entries: BTreeMap<String, BaseEntry>,
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub workdir: String,
}

#[derive(Clone)]
pub enum BaseEntry {
    Dir { mode: u32, uid: u32, gid: u32, mtime: i64 },
    File { mode: u32, uid: u32, gid: u32, mtime: i64, data: Arc<[u8]> },
    Symlink { target: String, mtime: i64 },
}

impl BaseImage {
    #[must_use]
    pub fn new() -> Self {
        let mut img = Self {
            entries: BTreeMap::new(),
            env: vec![
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
                "HOME=/root".to_string(),
                "TERM=xterm-256color".to_string(),
            ],
            entrypoint: Vec::new(),
            cmd: vec!["/bin/sh".to_string()],
            workdir: "/".to_string(),
        };
        img.ensure_default_skeleton();
        img
    }

    pub fn ensure_default_skeleton(&mut self) {
        for dir in ["/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/etc", "/root", "/tmp", "/var", "/dev", "/proc"] {
            self.entries.entry(dir.to_string()).or_insert(BaseEntry::Dir {
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
            });
        }
    }

    pub fn insert_dir(&mut self, path: &str, mode: u32) {
        let norm = normalize_lexical(path);
        self.ensure_parent_dirs(&norm);
        self.entries.insert(
            norm,
            BaseEntry::Dir {
                mode: mode & 0o7777,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
            },
        );
    }

    pub fn insert_file(&mut self, path: &str, mode: u32, data: impl Into<Arc<[u8]>>) {
        let norm = normalize_lexical(path);
        self.ensure_parent_dirs(&norm);
        self.entries.insert(
            norm,
            BaseEntry::File {
                mode: mode & 0o7777,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
                data: data.into(),
            },
        );
    }

    pub fn insert_symlink(&mut self, path: &str, target: &str) {
        let norm = normalize_lexical(path);
        self.ensure_parent_dirs(&norm);
        self.entries.insert(
            norm,
            BaseEntry::Symlink {
                target: target.to_string(),
                mtime: 1_700_000_000,
            },
        );
    }

    fn ensure_parent_dirs(&mut self, norm_path: &str) {
        let mut cur = String::new();
        for seg in norm_path.split('/').filter(|s| !s.is_empty()) {
            if !cur.is_empty() {
                self.entries.entry(cur.clone()).or_insert(BaseEntry::Dir {
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: 1_700_000_000,
                });
            }
            cur.push('/');
            cur.push_str(seg);
        }
    }

    /// Applies an uncompressed `.tar` layer (supporting OCI `.wh.` whiteouts).
    pub fn apply_tar_bytes(&mut self, tar_bytes: &[u8]) -> Result<(), String> {
        self.apply_tar_reader(Cursor::new(tar_bytes))
    }

    /// Applies a gzip-compressed `.tar.gz` / `.tgz` layer (supporting OCI whiteouts).
    pub fn apply_targz_bytes(&mut self, gz_bytes: &[u8]) -> Result<(), String> {
        let decoder = GzDecoder::new(Cursor::new(gz_bytes));
        self.apply_tar_reader(decoder)
    }

    /// Applies a zstd-compressed `.tar.zst` layer (supporting OCI whiteouts).
    pub fn apply_tarzst_bytes(&mut self, zst_bytes: &[u8]) -> Result<(), String> {
        let decoder = zstd::stream::read::Decoder::new(Cursor::new(zst_bytes))
            .map_err(|e| e.to_string())?;
        self.apply_tar_reader(decoder)
    }

    /// Auto-detects layer compression (zstd, gzip, or plain tar) from magic bytes / mediaType.
    pub fn apply_layer_auto(&mut self, layer_bytes: &[u8], media_type: &str) -> Result<(), String> {
        if media_type.ends_with("zstd")
            || matches!(layer_bytes.get(..4), Some([0x28, 0xb5, 0x2f, 0xfd]))
        {
            self.apply_tarzst_bytes(layer_bytes)
        } else if media_type.ends_with("gzip")
            || matches!(layer_bytes.get(..2), Some([0x1f, 0x8b]))
        {
            self.apply_targz_bytes(layer_bytes)
        } else {
            self.apply_tar_bytes(layer_bytes)
        }
    }

    pub fn apply_tar_reader<R: Read>(&mut self, reader: R) -> Result<(), String> {
        let mut archive = tar::Archive::new(reader);
        let entries = archive.entries().map_err(|e| e.to_string())?;
        for entry_res in entries {
            let mut entry = entry_res.map_err(|e| e.to_string())?;
            let raw_path = entry.path().map_err(|e| e.to_string())?.into_owned();
            let path_str = raw_path.to_string_lossy();
            let norm = normalize_lexical(&format!("/{path_str}"));

            // Handle OCI whiteouts (`.wh..wh..opq` and `.wh.<name>`)
            if let Some((parent, base)) = split_parent(&norm) {
                if base == ".wh..wh..opq" {
                    let prefix = if parent == "/" {
                        "/".to_string()
                    } else {
                        format!("{parent}/")
                    };
                    let to_remove: Vec<String> = self
                        .entries
                        .keys()
                        .filter(|k| *k != parent && k.starts_with(&prefix))
                        .cloned()
                        .collect();
                    for k in to_remove {
                        self.entries.remove(&k);
                    }
                    continue;
                } else if let Some(target_name) = base.strip_prefix(".wh.") {
                    let victim = join_clean(parent, target_name);
                    let victim_prefix = format!("{victim}/");
                    let to_remove: Vec<String> = self
                        .entries
                        .keys()
                        .filter(|k| *k == &victim || k.starts_with(&victim_prefix))
                        .cloned()
                        .collect();
                    for k in to_remove {
                        self.entries.remove(&k);
                    }
                    continue;
                }
            }

            let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
            let uid = u32::try_from(entry.header().uid().unwrap_or(0)).unwrap_or(0);
            let gid = u32::try_from(entry.header().gid().unwrap_or(0)).unwrap_or(0);
            let mtime = i64::try_from(entry.header().mtime().unwrap_or(1_700_000_000)).unwrap_or(1_700_000_000);
            let entry_type = entry.header().entry_type();

            self.ensure_parent_dirs(&norm);

            if entry_type.is_dir() {
                self.entries.insert(
                    norm,
                    BaseEntry::Dir {
                        mode: if mode == 0 { 0o755 } else { mode },
                        uid,
                        gid,
                        mtime,
                    },
                );
            } else if entry_type.is_symlink() {
                if let Ok(Some(link)) = entry.link_name() {
                    self.entries.insert(
                        norm,
                        BaseEntry::Symlink {
                            target: link.to_string_lossy().into_owned(),
                            mtime,
                        },
                    );
                }
            } else if entry_type.is_hard_link() {
                if let Ok(Some(link)) = entry.link_name() {
                    let target_norm = normalize_lexical(&format!("/{}", link.to_string_lossy()));
                    if let Some(existing) = self.entries.get(&target_norm).cloned() {
                        self.entries.insert(norm, existing);
                    }
                }
            } else if entry_type.is_file() {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
                self.entries.insert(
                    norm,
                    BaseEntry::File {
                        mode: if mode == 0 { 0o644 } else { mode },
                        uid,
                        gid,
                        mtime,
                        data: Arc::from(buf),
                    },
                );
            }
        }
        self.ensure_default_skeleton();
        Ok(())
    }
}

/// Host bind mount (`-v /host:/guest[:ro]`).
#[derive(Clone, Debug)]
pub struct BindMount {
    pub guest_prefix: String,
    pub host_root: PathBuf,
    pub read_only: bool,
}

/// Resolved target of a VFS lookup.
#[derive(Clone, Debug)]
pub enum ResolvedTarget {
    VfsPath(String),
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
    budget: Arc<MemoryBudget>,
    nodes: BTreeMap<String, VfsNode>,
    binds: Vec<BindMount>,
    next_ino: u64,
}

impl Vfs {
    #[must_use]
    pub fn from_base_image(base: &BaseImage, budget: Arc<MemoryBudget>) -> Self {
        let mut vfs = Self {
            budget,
            nodes: BTreeMap::new(),
            binds: Vec::new(),
            next_ino: 100,
        };

        for (path, entry) in &base.entries {
            let ino = vfs.alloc_ino();
            let node = match entry {
                BaseEntry::Dir { mode, uid, gid, mtime } => VfsNode::Dir {
                    ino,
                    mode: *mode,
                    uid: *uid,
                    gid: *gid,
                    mtime: *mtime,
                },
                BaseEntry::File { mode, uid, gid, mtime, data } => VfsNode::File {
                    ino,
                    mode: *mode,
                    uid: *uid,
                    gid: *gid,
                    mtime: *mtime,
                    content: FileContent::Shared(Arc::clone(data)),
                },
                BaseEntry::Symlink { target, mtime } => VfsNode::Symlink {
                    ino,
                    target: target.clone(),
                    mtime: *mtime,
                },
            };
            vfs.nodes.insert(path.clone(), node);
        }

        vfs.install_dev_nodes();
        vfs
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        ino
    }

    fn install_dev_nodes(&mut self) {
        for dir in ["/", "/dev", "/dev/pts", "/proc", "/tmp"] {
            if !self.nodes.contains_key(dir) {
                let ino = self.alloc_ino();
                let mode = if dir == "/tmp" { 0o1777 } else { 0o755 };
                self.nodes.insert(
                    dir.to_string(),
                    VfsNode::Dir {
                        ino,
                        mode,
                        uid: 0,
                        gid: 0,
                        mtime: 1_700_000_000,
                    },
                );
            }
        }
        for (path, dev, mode) in [
            ("/dev/null", CharDevice::Null, 0o666),
            ("/dev/zero", CharDevice::Zero, 0o666),
            ("/dev/urandom", CharDevice::Urandom, 0o666),
            ("/dev/random", CharDevice::Urandom, 0o666),
            ("/dev/tty", CharDevice::Tty, 0o666),
            ("/dev/console", CharDevice::Tty, 0o600),
            ("/dev/pts/0", CharDevice::Tty, 0o620),
        ] {
            let ino = self.alloc_ino();
            self.nodes
                .insert(path.to_string(), VfsNode::CharDev { ino, mode, dev });
        }
        for (link, target) in [
            ("/dev/fd", "/proc/self/fd"),
            ("/dev/stdin", "/proc/self/fd/0"),
            ("/dev/stdout", "/proc/self/fd/1"),
            ("/dev/stderr", "/proc/self/fd/2"),
        ] {
            let ino = self.alloc_ino();
            self.nodes.insert(
                link.to_string(),
                VfsNode::Symlink {
                    ino,
                    target: target.to_string(),
                    mtime: 1_700_000_000,
                },
            );
        }
    }

    pub fn add_bind_mount(&mut self, guest_path: &str, host_root: PathBuf, read_only: bool) {
        let norm = normalize_lexical(guest_path);
        // Ensure mountpoint directory exists in VFS so `/` or parent `readdir` sees it!
        let mut cur = String::new();
        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            if !self.nodes.contains_key(&cur) {
                let ino = self.alloc_ino();
                self.nodes.insert(
                    cur.clone(),
                    VfsNode::Dir {
                        ino,
                        mode: 0o755,
                        uid: 0,
                        gid: 0,
                        mtime: 1_700_000_000,
                    },
                );
            }
        }
        let host_root = fs::canonicalize(&host_root).unwrap_or(host_root);
        self.binds.push(BindMount {
            guest_prefix: norm,
            host_root,
            read_only,
        });
        // Longest-prefix mount wins first.
        self.binds
            .sort_by_key(|a| std::cmp::Reverse(a.guest_prefix.len()));
    }

    /// Resolves `(base_dir, raw_path)` following symlinks up to `MAX_SYMLINKS`.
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
                if let Some((parent, _)) = split_parent(&cur) {
                    cur = parent.to_string();
                } else {
                    cur = "/".to_string();
                }
                continue;
            }

            let next = join_clean(&cur, seg);
            let should_follow = !is_last || follow_last;

            if let Some(resolved) = self.resolve_bind_step(&next, should_follow, symlinks)? {
                cur = resolved.guest_path;
                continue;
            }

            if should_follow {
                if let Some(link_target) = self.read_symlink_raw(&next, proc_view) {
                    *symlinks = symlinks.saturating_add(1);
                    if *symlinks > MAX_SYMLINKS {
                        return Err(Errno::Eloop);
                    }
                    let rest = parts
                        .get(idx.saturating_add(1)..)
                        .unwrap_or(&[])
                        .join("/");
                    let combined = if link_target.starts_with('/') {
                        if rest.is_empty() {
                            link_target
                        } else {
                            format!("{link_target}/{rest}")
                        }
                    } else if rest.is_empty() {
                        join_clean(&cur, &link_target)
                    } else {
                        format!("{}/{rest}", join_clean(&cur, &link_target))
                    };
                    return self.resolve_loop(&combined, follow_last, proc_view, symlinks);
                }
            }
            cur = next;
        }
        Ok(cur)
    }

    fn read_symlink_raw(&self, norm_path: &str, proc_view: &ProcView) -> Option<String> {
        if norm_path == "/proc/self" {
            return Some(format!("/proc/{}", proc_view.current_pid));
        }
        if let Some(rest) = norm_path.strip_prefix("/proc/") {
            let mut comps = rest.split('/');
            if let Some(pid_str) = comps.next() {
                if let Ok(pid) = pid_str.parse::<i32>() {
                    if let Some(p) = proc_view.procs.get(&pid) {
                        match comps.next() {
                            Some("exe") if comps.next().is_none() => return Some(p.exe.clone()),
                            Some("cwd") if comps.next().is_none() => return Some(p.cwd.clone()),
                            _ => {}
                        }
                    }
                }
            }
        }
        if let Some(VfsNode::Symlink { target, .. }) = self.nodes.get(norm_path) {
            return Some(target.clone());
        }
        None
    }

    fn is_mount_root(&self, norm_path: &str) -> bool {
        self.binds.iter().any(|b| b.guest_prefix == norm_path)
    }

    fn is_mount_or_ancestor(&self, norm_path: &str) -> bool {
        self.binds.iter().any(|b| {
            b.guest_prefix == norm_path
                || norm_path == "/"
                || b.guest_prefix
                    .strip_prefix(norm_path)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    fn match_bind_mount<'a>(&'a self, norm_path: &'a str) -> Option<(usize, &'a BindMount, &'a str)> {
        for (idx, b) in self.binds.iter().enumerate() {
            if norm_path == b.guest_prefix {
                return Some((idx, b, ""));
            }
            if b.guest_prefix == "/" {
                if let Some(rel) = norm_path.strip_prefix('/') {
                    return Some((idx, b, rel));
                }
            } else if let Some(rest) = norm_path.strip_prefix(&b.guest_prefix) {
                if let Some(rel) = rest.strip_prefix('/') {
                    return Some((idx, b, rel));
                }
            }
        }
        None
    }

    fn resolve_bind_step(
        &self,
        norm_path: &str,
        follow_last: bool,
        symlinks: &mut usize,
    ) -> Result<Option<ResolvedBind>, Errno> {
        let Some((mount_idx, bind, rel_path)) = self.match_bind_mount(norm_path) else {
            return Ok(None);
        };
        resolve_in_bind(mount_idx, bind, rel_path, follow_last, symlinks).map(Some)
    }

    fn resolve_bind_following(&self, norm_path: &str) -> Result<Option<ResolvedBind>, Errno> {
        let mut symlinks = 0_usize;
        self.resolve_bind_step(norm_path, true, &mut symlinks)
    }

    fn resolve_bind_nofollow(&self, norm_path: &str) -> Result<Option<ResolvedBind>, Errno> {
        let mut symlinks = 0_usize;
        self.resolve_bind_step(norm_path, false, &mut symlinks)
    }

    pub fn lookup(&self, norm_path: &str, proc_view: &ProcView) -> Result<ResolvedTarget, Errno> {
        if norm_path == "/proc" || norm_path.starts_with("/proc/") {
            return lookup_proc(norm_path, proc_view);
        }
        if let Some(b) = self.resolve_bind_following(norm_path)? {
            return Ok(ResolvedTarget::HostBind {
                mount_idx: b.mount_idx,
                host_path: b.host_path,
                read_only: b.read_only,
            });
        }
        match self.nodes.get(norm_path) {
            Some(VfsNode::CharDev { dev, .. }) => Ok(ResolvedTarget::CharDev(*dev)),
            Some(_) => Ok(ResolvedTarget::VfsPath(norm_path.to_string())),
            None => Err(Errno::Enoent),
        }
    }

    pub fn stat(&self, norm_path: &str, proc_view: &ProcView) -> Result<KStat, Errno> {
        if let Some(b) = self.resolve_bind_nofollow(norm_path)? {
            let meta = fs::symlink_metadata(&b.host_path).map_err(io_to_errno)?;
            let mode = if meta.is_dir() {
                S_IFDIR | 0o755
            } else if meta.file_type().is_symlink() {
                S_IFLNK | 0o777
            } else {
                S_IFREG | 0o755
            };
            return Ok(KStat::synthetic(
                hash_ino(norm_path),
                mode,
                meta.len(),
                0,
                1_700_000_000,
            ));
        }
        match self.lookup(norm_path, proc_view)? {
            ResolvedTarget::CharDev(dev) => {
                let (ino, mode) = match self.nodes.get(norm_path) {
                    Some(VfsNode::CharDev { ino, mode, .. }) => (*ino, *mode),
                    _ => (2, 0o666),
                };
                Ok(KStat::synthetic(
                    ino,
                    S_IFCHR | mode,
                    0,
                    dev.rdev(),
                    1_700_000_000,
                ))
            }
            ResolvedTarget::ProcFile(bytes) => Ok(KStat::synthetic(
                hash_ino(norm_path),
                S_IFREG | 0o444,
                u64::try_from(bytes.len()).unwrap_or(0),
                0,
                1_700_000_000,
            )),
            ResolvedTarget::ProcDir(_) => Ok(KStat::synthetic(
                hash_ino(norm_path),
                S_IFDIR | 0o555,
                0,
                0,
                1_700_000_000,
            )),
            ResolvedTarget::ProcSymlink(target) => Ok(KStat::synthetic(
                hash_ino(norm_path),
                S_IFLNK | 0o777,
                u64::try_from(target.len()).unwrap_or(0),
                0,
                1_700_000_000,
            )),
            ResolvedTarget::HostBind { host_path, .. } => {
                let meta = fs::symlink_metadata(&host_path).map_err(io_to_errno)?;
                let mode = if meta.is_dir() {
                    S_IFDIR | 0o755
                } else if meta.file_type().is_symlink() {
                    S_IFLNK | 0o777
                } else {
                    S_IFREG | 0o755
                };
                Ok(KStat::synthetic(
                    hash_ino(norm_path),
                    mode,
                    meta.len(),
                    0,
                    1_700_000_000,
                ))
            }
            ResolvedTarget::VfsPath(p) => match self.nodes.get(&p).ok_or(Errno::Enoent)? {
                VfsNode::Dir {
                    ino,
                    mode,
                    uid,
                    gid,
                    mtime,
                } => {
                    let mut st = KStat::synthetic(*ino, S_IFDIR | *mode, 4096, 0, *mtime);
                    st.uid = *uid;
                    st.gid = *gid;
                    Ok(st)
                }
                VfsNode::File {
                    ino,
                    mode,
                    uid,
                    gid,
                    mtime,
                    content,
                } => {
                    let sz = u64::try_from(content.len()).unwrap_or(0);
                    let mut st = KStat::synthetic(*ino, S_IFREG | *mode, sz, 0, *mtime);
                    st.uid = *uid;
                    st.gid = *gid;
                    Ok(st)
                }
                VfsNode::Symlink { ino, target, mtime } => {
                    let sz = u64::try_from(target.len()).unwrap_or(0);
                    Ok(KStat::synthetic(*ino, S_IFLNK | 0o777, sz, 0, *mtime))
                }
                VfsNode::CharDev { ino, mode, dev } => Ok(KStat::synthetic(
                    *ino,
                    S_IFCHR | *mode,
                    0,
                    dev.rdev(),
                    1_700_000_000,
                )),
                VfsNode::Socket { ino, mode, mtime } => {
                    Ok(KStat::synthetic(*ino, S_IFSOCK | *mode, 0, 0, *mtime))
                }
            },
        }
    }

    pub fn readlink(&self, norm_path: &str, proc_view: &ProcView) -> Result<String, Errno> {
        if let Some(b) = self.resolve_bind_nofollow(norm_path)? {
            if b.is_mount_root {
                return Err(Errno::Einval);
            }
            let target = fs::read_link(b.host_path).map_err(io_to_errno)?;
            return Ok(target.to_string_lossy().into_owned());
        }
        if let Some(target) = self.read_symlink_raw(norm_path, proc_view) {
            return Ok(target);
        }
        if self.nodes.contains_key(norm_path) {
            return Err(Errno::Einval);
        }
        Err(Errno::Enoent)
    }

    pub fn read_all(&self, norm_path: &str, proc_view: &ProcView) -> Result<Vec<u8>, Errno> {
        match self.lookup(norm_path, proc_view)? {
            ResolvedTarget::ProcFile(bytes) => Ok(bytes),
            ResolvedTarget::ProcDir(_) => Err(Errno::Eisdir),
            ResolvedTarget::ProcSymlink(_) => Err(Errno::Einval),
            ResolvedTarget::CharDev(CharDevice::Null | CharDevice::Zero | CharDevice::Urandom | CharDevice::Tty) => {
                Ok(Vec::new())
            }
            ResolvedTarget::HostBind { host_path, .. } => {
                fs::read(host_path).map_err(io_to_errno)
            }
            ResolvedTarget::VfsPath(p) => match self.nodes.get(&p).ok_or(Errno::Enoent)? {
                VfsNode::File { content, .. } => Ok(content.as_slice().to_vec()),
                VfsNode::Dir { .. } => Err(Errno::Eisdir),
                _ => Err(Errno::Einval),
            },
        }
    }

    pub fn read_at(
        &self,
        norm_path: &str,
        offset: u64,
        max_len: usize,
        proc_view: &ProcView,
    ) -> Result<Vec<u8>, Errno> {
        match self.lookup(norm_path, proc_view)? {
            ResolvedTarget::ProcFile(bytes) => {
                let start = usize::try_from(offset).unwrap_or(bytes.len());
                let avail = bytes.get(start..).unwrap_or(&[]);
                let take = avail.len().min(max_len);
                Ok(avail.get(..take).unwrap_or(&[]).to_vec())
            }
            ResolvedTarget::HostBind { host_path, .. } => {
                let bytes = fs::read(host_path).map_err(io_to_errno)?;
                let start = usize::try_from(offset).unwrap_or(bytes.len());
                let avail = bytes.get(start..).unwrap_or(&[]);
                let take = avail.len().min(max_len);
                Ok(avail.get(..take).unwrap_or(&[]).to_vec())
            }
            ResolvedTarget::VfsPath(p) => match self.nodes.get(&p).ok_or(Errno::Enoent)? {
                VfsNode::File { content, .. } => {
                    let slice = content.as_slice();
                    let start = usize::try_from(offset).unwrap_or(slice.len());
                    let avail = slice.get(start..).unwrap_or(&[]);
                    let take = avail.len().min(max_len);
                    Ok(avail.get(..take).unwrap_or(&[]).to_vec())
                }
                VfsNode::Dir { .. } => Err(Errno::Eisdir),
                _ => Err(Errno::Einval),
            },
            ResolvedTarget::ProcDir(_) => Err(Errno::Eisdir),
            _ => Err(Errno::Einval),
        }
    }

    pub fn ensure_file(&mut self, norm_path: &str, mode: u32, truncate: bool, exclusive: bool) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if self.match_bind_mount(norm_path).is_some() {
            if exclusive {
                if let Some(nofollow) = self.resolve_bind_nofollow(norm_path)? {
                    if nofollow.read_only {
                        return Err(Errno::Erofs);
                    }
                    if nofollow.is_mount_root || fs::symlink_metadata(&nofollow.host_path).is_ok() {
                        return Err(Errno::Eexist);
                    }
                }
            }
            if let Some(b) = self.resolve_bind_following(norm_path)? {
                if b.read_only {
                    return Err(Errno::Erofs);
                }
                match fs::symlink_metadata(&b.host_path) {
                    Ok(meta) => {
                        if meta.is_dir() {
                            return Err(Errno::Eisdir);
                        }
                        if exclusive {
                            return Err(Errno::Eexist);
                        }
                        if truncate {
                            fs::write(&b.host_path, b"").map_err(io_to_errno)?;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        fs::write(&b.host_path, b"").map_err(io_to_errno)?;
                    }
                    Err(err) => return Err(io_to_errno(err)),
                }
                return Ok(());
            }
        }

        if let Some(existing) = self.nodes.get_mut(norm_path) {
            if exclusive {
                return Err(Errno::Eexist);
            }
            return match existing {
                VfsNode::Dir { .. } => Err(Errno::Eisdir),
                VfsNode::File { content, .. } => {
                    if truncate {
                        *content = FileContent::Owned(BudgetedVec::new(Arc::clone(&self.budget)));
                    }
                    Ok(())
                }
                VfsNode::CharDev { .. } => Ok(()),
                VfsNode::Socket { .. } => Err(Errno::Enxio),
                VfsNode::Symlink { .. } => Err(Errno::Eloop),
            };
        }

        let (parent, _) = split_parent(norm_path).ok_or(Errno::Einval)?;
        match self.nodes.get(parent) {
            Some(VfsNode::Dir { .. }) => {}
            Some(_) => return Err(Errno::Enotdir),
            None => return Err(Errno::Enoent),
        }

        let ino = self.alloc_ino();
        let budget = Arc::clone(&self.budget);
        self.nodes.insert(
            norm_path.to_string(),
            VfsNode::File {
                ino,
                mode: mode & 0o7777,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
                content: FileContent::Owned(BudgetedVec::new(budget)),
            },
        );
        Ok(())
    }

    pub fn write_at(&mut self, norm_path: &str, offset: u64, data: &[u8], append: bool) -> Result<(usize, u64), Errno> {
        if norm_path.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        let data_len_u64 = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        if let Some(b) = self.resolve_bind_following(norm_path)? {
            if b.read_only {
                return Err(Errno::Erofs);
            }
            let cur_len = match fs::symlink_metadata(&b.host_path) {
                Ok(meta) => {
                    if meta.is_dir() {
                        return Err(Errno::Eisdir);
                    }
                    meta.len()
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
                Err(err) => return Err(io_to_errno(err)),
            };
            let pos = if append { cur_len } else { offset };
            let end = pos.checked_add(data_len_u64).ok_or(Errno::Efbig)?;
            if end > self.budget.limit() {
                return Err(Errno::Enospc);
            }
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(&b.host_path)
                .map_err(io_to_errno)?;
            let actual_pos = if append {
                f.seek(SeekFrom::End(0)).map_err(io_to_errno)?
            } else {
                f.seek(SeekFrom::Start(offset)).map_err(io_to_errno)?
            };
            let actual_end = actual_pos.checked_add(data_len_u64).ok_or(Errno::Efbig)?;
            if actual_end > self.budget.limit() {
                return Err(Errno::Enospc);
            }
            f.write_all(data).map_err(io_to_errno)?;
            return Ok((data.len(), actual_end));
        }

        let budget = Arc::clone(&self.budget);
        let node = self.nodes.get_mut(norm_path).ok_or(Errno::Enoent)?;
        let VfsNode::File { content, .. } = node else {
            return Err(Errno::Eisdir);
        };
        let cur_len_u64 = u64::try_from(content.len()).map_err(|_| Errno::Efbig)?;
        let pos_u64 = if append { cur_len_u64 } else { offset };
        let end_u64 = pos_u64.checked_add(data_len_u64).ok_or(Errno::Efbig)?;
        if end_u64 > budget.limit() {
            return Err(Errno::Enospc);
        }
        let pos = usize::try_from(pos_u64).map_err(|_| Errno::Enospc)?;
        let end = usize::try_from(end_u64).map_err(|_| Errno::Enospc)?;

        let bv = content.make_owned(&budget)?;
        if pos == bv.len() {
            bv.try_extend_from_slice(data).map_err(|_| Errno::Enospc)?;
            let new_off = u64::try_from(bv.len()).unwrap_or(0);
            return Ok((data.len(), new_off));
        }

        if end > bv.len() {
            bv.try_resize_zeroed(end).map_err(|_| Errno::Enospc)?;
        }
        if let Some(dst) = bv.as_mut_slice().get_mut(pos..end) {
            dst.copy_from_slice(data);
        }
        Ok((data.len(), end_u64))
    }

    pub fn truncate_file(&mut self, norm_path: &str, length: u64) -> Result<(), Errno> {
        if length > self.budget.limit() {
            return Err(Errno::Enospc);
        }
        if let Some(b) = self.resolve_bind_following(norm_path)? {
            if b.read_only {
                return Err(Errno::Erofs);
            }
            let meta = fs::symlink_metadata(&b.host_path).map_err(io_to_errno)?;
            if meta.is_dir() {
                return Err(Errno::Eisdir);
            }
            let f = fs::OpenOptions::new()
                .write(true)
                .open(&b.host_path)
                .map_err(io_to_errno)?;
            f.set_len(length).map_err(io_to_errno)?;
            return Ok(());
        }
        let new_len = usize::try_from(length).map_err(|_| Errno::Enospc)?;
        let budget = Arc::clone(&self.budget);
        let node = self.nodes.get_mut(norm_path).ok_or(Errno::Enoent)?;
        let VfsNode::File { content, .. } = node else {
            return Err(Errno::Eisdir);
        };
        match content {
            FileContent::Owned(bv) => {
                bv.try_resize_zeroed(new_len).map_err(|_| Errno::Enospc)?;
            }
            FileContent::Shared(arc) => {
                let mut bv = budget.alloc_zeroed_vec(new_len).map_err(|_| Errno::Enospc)?;
                let copy_len = arc.len().min(new_len);
                if let (Some(src), Some(dst)) = (arc.get(..copy_len), bv.as_mut_slice().get_mut(..copy_len)) {
                    dst.copy_from_slice(src);
                }
                *content = FileContent::Owned(bv);
            }
        }
        Ok(())
    }

    pub fn mkdir(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if let Some(b) = self.resolve_bind_nofollow(norm_path)? {
            if b.read_only {
                return Err(Errno::Erofs);
            }
            if b.is_mount_root {
                return Err(Errno::Eexist);
            }
            return fs::create_dir(b.host_path).map_err(io_to_errno);
        }
        if self.nodes.contains_key(norm_path) {
            return Err(Errno::Eexist);
        }
        let (parent, _) = split_parent(norm_path).ok_or(Errno::Eexist)?;
        match self.nodes.get(parent) {
            Some(VfsNode::Dir { .. }) => {}
            Some(_) => return Err(Errno::Enotdir),
            None => return Err(Errno::Enoent),
        }
        let ino = self.alloc_ino();
        self.nodes.insert(
            norm_path.to_string(),
            VfsNode::Dir {
                ino,
                mode: mode & 0o7777,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
            },
        );
        Ok(())
    }

    pub fn unlink(&mut self, norm_path: &str, remove_dir: bool) -> Result<(), Errno> {
        if norm_path == "/"
            || norm_path.starts_with("/proc")
            || norm_path.starts_with("/dev")
            || self.is_mount_root(norm_path)
        {
            return Err(Errno::Eperm);
        }
        if let Some(b) = self.resolve_bind_nofollow(norm_path)? {
            if b.is_mount_root {
                return Err(Errno::Eperm);
            }
            if b.read_only {
                return Err(Errno::Erofs);
            }
            return if remove_dir {
                if b.final_is_symlink {
                    return Err(Errno::Enotdir);
                }
                fs::remove_dir(b.host_path).map_err(io_to_errno)
            } else {
                fs::remove_file(b.host_path).map_err(io_to_errno)
            };
        }
        match self.nodes.get(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::Dir { .. } => {
                if !remove_dir {
                    return Err(Errno::Eisdir);
                }
                let prefix = format!("{norm_path}/");
                if self.nodes.keys().any(|k| k.starts_with(&prefix)) {
                    return Err(Errno::Enotempty);
                }
            }
            _ => {
                if remove_dir {
                    return Err(Errno::Enotdir);
                }
            }
        }
        self.nodes.remove(norm_path);
        Ok(())
    }

    /// Moves an open regular VFS file to a hidden orphan path (`/.unlinked/<ino>`) so existing
    /// open file descriptors continue reading/writing/seeking until the last `fd` closes.
    pub fn move_to_unlinked(&mut self, norm_path: &str) -> Result<String, Errno> {
        if norm_path == "/"
            || norm_path.starts_with("/proc")
            || norm_path.starts_with("/dev")
            || self.is_mount_root(norm_path)
        {
            return Err(Errno::Eperm);
        }
        if self.match_bind_mount(norm_path).is_some() {
            self.unlink(norm_path, false)?;
            return Err(Errno::Exdev);
        }
        let ino = match self.nodes.get(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::File { ino, .. } => *ino,
            VfsNode::Dir { .. } => return Err(Errno::Eisdir),
            _ => {
                self.nodes.remove(norm_path);
                return Err(Errno::Einval);
            }
        };
        let Some(node) = self.nodes.remove(norm_path) else {
            return Err(Errno::Enoent);
        };
        let hidden = format!("/.unlinked/{ino}");
        self.nodes.insert(hidden.clone(), node);
        Ok(hidden)
    }

    /// Deletes a hidden `/.unlinked/<ino>` node once its last open file description closes.
    pub fn purge_unlinked(&mut self, hidden_path: &str) {
        if hidden_path.starts_with("/.unlinked/") {
            self.nodes.remove(hidden_path);
        }
    }

    pub fn rename(&mut self, old_norm: &str, new_norm: &str) -> Result<(), Errno> {
        if old_norm == "/"
            || new_norm == "/"
            || old_norm.starts_with("/proc")
            || new_norm.starts_with("/proc")
            || self.is_mount_or_ancestor(old_norm)
            || self.is_mount_or_ancestor(new_norm)
        {
            return Err(Errno::Eperm);
        }
        if old_norm == new_norm {
            return Ok(());
        }
        match (
            self.resolve_bind_nofollow(old_norm)?,
            self.resolve_bind_nofollow(new_norm)?,
        ) {
            (Some(b1), Some(b2)) => {
                if b1.is_mount_root || b2.is_mount_root {
                    return Err(Errno::Eperm);
                }
                if b1.read_only || b2.read_only {
                    return Err(Errno::Erofs);
                }
                if b1.mount_idx == b2.mount_idx {
                    return fs::rename(b1.host_path, b2.host_path).map_err(io_to_errno);
                }
                return Err(Errno::Exdev);
            }
            (Some(_), None) | (None, Some(_)) => return Err(Errno::Exdev),
            (None, None) => {}
        }
        let (new_parent, _) = split_parent(new_norm).ok_or(Errno::Einval)?;
        if !matches!(self.nodes.get(new_parent), Some(VfsNode::Dir { .. })) {
            return Err(Errno::Enoent);
        }
        let node = self.nodes.remove(old_norm).ok_or(Errno::Enoent)?;
        let is_dir = matches!(node, VfsNode::Dir { .. });
        self.nodes.insert(new_norm.to_string(), node);
        if is_dir {
            let old_prefix = format!("{old_norm}/");
            let child_keys: Vec<String> = self
                .nodes
                .keys()
                .filter(|k| k.starts_with(&old_prefix))
                .cloned()
                .collect();
            for k in child_keys {
                if let Some(child_node) = self.nodes.remove(&k) {
                    let suffix = k.strip_prefix(&old_prefix).unwrap_or("");
                    self.nodes
                        .insert(format!("{new_norm}/{suffix}"), child_node);
                }
            }
        }
        Ok(())
    }

    pub fn symlink(&mut self, target: &str, link_norm: &str) -> Result<(), Errno> {
        if link_norm.starts_with("/proc") {
            return Err(Errno::Eacces);
        }
        if let Some(b) = self.resolve_bind_nofollow(link_norm)? {
            if b.read_only {
                return Err(Errno::Erofs);
            }
            if b.is_mount_root {
                return Err(Errno::Eexist);
            }
            #[cfg(unix)]
            {
                return std::os::unix::fs::symlink(target, &b.host_path).map_err(io_to_errno);
            }
            #[cfg(not(unix))]
            {
                let _ = target;
                return Err(Errno::Eopnotsupp);
            }
        }
        if self.nodes.contains_key(link_norm) {
            return Err(Errno::Eexist);
        }
        let (parent, _) = split_parent(link_norm).ok_or(Errno::Einval)?;
        if !matches!(self.nodes.get(parent), Some(VfsNode::Dir { .. })) {
            return Err(Errno::Enoent);
        }
        let ino = self.alloc_ino();
        self.nodes.insert(
            link_norm.to_string(),
            VfsNode::Symlink {
                ino,
                target: target.to_string(),
                mtime: 1_700_000_000,
            },
        );
        Ok(())
    }

    pub fn chmod(&mut self, norm_path: &str, new_mode: u32) -> Result<(), Errno> {
        if let Some(b) = self.resolve_bind_following(norm_path)? {
            if b.read_only {
                return Err(Errno::Erofs);
            }
            let _ = fs::symlink_metadata(&b.host_path).map_err(io_to_errno)?;
            return Ok(());
        }
        match self.nodes.get_mut(norm_path).ok_or(Errno::Enoent)? {
            VfsNode::Dir { mode, .. } | VfsNode::File { mode, .. } | VfsNode::Socket { mode, .. } => {
                *mode = new_mode & 0o7777;
                Ok(())
            }
            VfsNode::CharDev { .. } | VfsNode::Symlink { .. } => Ok(()),
        }
    }

    pub fn create_unix_socket(&mut self, norm_path: &str, mode: u32) -> Result<(), Errno> {
        if norm_path.starts_with("/proc") || norm_path.starts_with("/dev") {
            return Err(Errno::Eacces);
        }
        if self.match_bind_mount(norm_path).is_some() {
            return Err(Errno::Eopnotsupp);
        }
        if self.nodes.contains_key(norm_path) {
            return Err(Errno::Eaddrinuse);
        }
        let (parent, _) = split_parent(norm_path).ok_or(Errno::Einval)?;
        if !matches!(self.nodes.get(parent), Some(VfsNode::Dir { .. })) {
            return Err(Errno::Enoent);
        }
        let ino = self.alloc_ino();
        self.nodes.insert(
            norm_path.to_string(),
            VfsNode::Socket {
                ino,
                mode: mode & 0o7777,
                mtime: 1_700_000_000,
            },
        );
        Ok(())
    }

    pub fn readdir(&self, norm_path: &str, proc_view: &ProcView) -> Result<Vec<DirEntry>, Errno> {
        match self.lookup(norm_path, proc_view)? {
            ResolvedTarget::ProcDir(entries) => Ok(entries),
            ResolvedTarget::ProcFile(_) | ResolvedTarget::ProcSymlink(_) | ResolvedTarget::CharDev(_) => {
                Err(Errno::Enotdir)
            }
            ResolvedTarget::HostBind { host_path, .. } => {
                let rd = fs::read_dir(host_path).map_err(io_to_errno)?;
                let mut out = vec![
                    DirEntry {
                        ino: hash_ino(norm_path),
                        dtype: DT_DIR,
                        name: ".".to_string(),
                    },
                    DirEntry {
                        ino: 1,
                        dtype: DT_DIR,
                        name: "..".to_string(),
                    },
                ];
                for item in rd.flatten() {
                    let name = item.file_name().to_string_lossy().into_owned();
                    let ft = item.file_type().ok();
                    let dtype = match ft {
                        Some(t) if t.is_dir() => DT_DIR,
                        Some(t) if t.is_symlink() => DT_LNK,
                        Some(t) if t.is_file() => DT_REG,
                        _ => DT_UNKNOWN,
                    };
                    out.push(DirEntry {
                        ino: hash_ino(&join_clean(norm_path, &name)),
                        dtype,
                        name,
                    });
                }
                Ok(out)
            }
            ResolvedTarget::VfsPath(dir_path) => {
                let dir_ino = match self.nodes.get(&dir_path).ok_or(Errno::Enoent)? {
                    VfsNode::Dir { ino, .. } => *ino,
                    _ => return Err(Errno::Enotdir),
                };
                let mut out = vec![
                    DirEntry {
                        ino: dir_ino,
                        dtype: DT_DIR,
                        name: ".".to_string(),
                    },
                    DirEntry {
                        ino: 1,
                        dtype: DT_DIR,
                        name: "..".to_string(),
                    },
                ];
                let prefix = if dir_path == "/" {
                    "/".to_string()
                } else {
                    format!("{dir_path}/")
                };
                let mut seen = BTreeSet::new();
                for (k, node) in &self.nodes {
                    if k == &dir_path || k == "/.unlinked" || k.starts_with("/.unlinked/") {
                        continue;
                    }
                    if let Some(rest) = k.strip_prefix(&prefix) {
                        if !rest.is_empty() && !rest.contains('/') && seen.insert(rest.to_string()) {
                            let (ino, dtype) = match node {
                                VfsNode::Dir { ino, .. } => (*ino, DT_DIR),
                                VfsNode::File { ino, .. } => (*ino, DT_REG),
                                VfsNode::Symlink { ino, .. } => (*ino, DT_LNK),
                                VfsNode::CharDev { ino, .. } => (*ino, DT_CHR),
                                VfsNode::Socket { ino, .. } => (*ino, DT_SOCK),
                            };
                            out.push(DirEntry {
                                ino,
                                dtype,
                                name: rest.to_string(),
                            });
                        }
                    }
                }
                Ok(out)
            }
        }
    }
}

struct ResolvedBind {
    mount_idx: usize,
    host_path: PathBuf,
    guest_path: String,
    read_only: bool,
    is_mount_root: bool,
    final_is_symlink: bool,
}

enum BindPathStep {
    Cur,
    Parent,
    Normal(OsString),
}

/// Resolves `rel_path` strictly inside `bind.host_root`, walking component by
/// component without following host symlinks outside the canonical mount root.
fn resolve_in_bind(
    mount_idx: usize,
    bind: &BindMount,
    rel_path: &str,
    follow_last: bool,
    symlinks: &mut usize,
) -> Result<ResolvedBind, Errno> {
    let canon_root = fs::canonicalize(&bind.host_root).map_err(io_to_errno)?;
    let mut queue: VecDeque<BindPathStep> = VecDeque::new();
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        match seg {
            "." => queue.push_back(BindPathStep::Cur),
            ".." => queue.push_back(BindPathStep::Parent),
            other => queue.push_back(BindPathStep::Normal(OsString::from(other))),
        }
    }

    let mut rel_stack: Vec<OsString> = Vec::new();
    let mut cur_host = canon_root.clone();
    let mut final_is_symlink = false;

    while let Some(step) = queue.pop_front() {
        let is_last = queue.is_empty();
        match step {
            BindPathStep::Cur => {}
            BindPathStep::Parent => {
                if rel_stack.pop().is_none() {
                    return Err(Errno::Eacces);
                }
                let _ = cur_host.pop();
            }
            BindPathStep::Normal(seg) => {
                if let Some(s) = seg.to_str() {
                    if s.contains('/') || s.contains('\0') {
                        return Err(Errno::Einval);
                    }
                }
                let candidate = cur_host.join(&seg);
                match fs::symlink_metadata(&candidate) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let should_follow = !is_last || follow_last;
                        if should_follow {
                            *symlinks = symlinks.saturating_add(1);
                            if *symlinks > MAX_SYMLINKS {
                                return Err(Errno::Eloop);
                            }
                            let target = fs::read_link(&candidate).map_err(io_to_errno)?;
                            if target.is_absolute() {
                                return Err(Errno::Eacces);
                            }
                            let mut expanded = Vec::new();
                            for comp in target.components() {
                                match comp {
                                    Component::RootDir | Component::Prefix(_) => {
                                        return Err(Errno::Eacces);
                                    }
                                    Component::CurDir => expanded.push(BindPathStep::Cur),
                                    Component::ParentDir => expanded.push(BindPathStep::Parent),
                                    Component::Normal(part) => {
                                        expanded.push(BindPathStep::Normal(part.to_os_string()));
                                    }
                                }
                            }
                            for item in expanded.into_iter().rev() {
                                queue.push_front(item);
                            }
                        } else {
                            rel_stack.push(seg);
                            cur_host = candidate;
                            final_is_symlink = true;
                        }
                    }
                    Ok(meta) => {
                        if !is_last && !meta.is_dir() {
                            return Err(Errno::Enotdir);
                        }
                        rel_stack.push(seg);
                        cur_host = candidate;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        if is_last {
                            rel_stack.push(seg);
                            cur_host = candidate;
                        } else {
                            return Err(Errno::Enoent);
                        }
                    }
                    Err(err) => return Err(io_to_errno(err)),
                }
            }
        }
    }

    if !cur_host.starts_with(&canon_root) {
        return Err(Errno::Eacces);
    }

    let mut guest_path = bind.guest_prefix.clone();
    for seg in &rel_stack {
        let seg_str = seg.to_str().ok_or(Errno::Eacces)?;
        guest_path = join_clean(&guest_path, seg_str);
    }

    Ok(ResolvedBind {
        mount_idx,
        host_path: cur_host,
        guest_path,
        read_only: bind.read_only,
        is_mount_root: rel_stack.is_empty(),
        final_is_symlink,
    })
}

fn lookup_proc(norm_path: &str, view: &ProcView) -> Result<ResolvedTarget, Errno> {
    if norm_path == "/proc" {
        let mut entries = vec![
            DirEntry { ino: 1, dtype: DT_DIR, name: ".".to_string() },
            DirEntry { ino: 1, dtype: DT_DIR, name: "..".to_string() },
            DirEntry { ino: 2, dtype: DT_LNK, name: "self".to_string() },
            DirEntry { ino: 3, dtype: DT_REG, name: "mounts".to_string() },
            DirEntry { ino: 4, dtype: DT_REG, name: "meminfo".to_string() },
            DirEntry { ino: 5, dtype: DT_REG, name: "cpuinfo".to_string() },
            DirEntry { ino: 6, dtype: DT_REG, name: "uptime".to_string() },
            DirEntry { ino: 7, dtype: DT_REG, name: "version".to_string() },
            DirEntry { ino: 8, dtype: DT_REG, name: "stat".to_string() },
            DirEntry { ino: 9, dtype: DT_REG, name: "filesystems".to_string() },
            DirEntry { ino: 10, dtype: DT_DIR, name: "net".to_string() },
            DirEntry { ino: 16, dtype: DT_REG, name: "loadavg".to_string() },
            DirEntry { ino: 17, dtype: DT_DIR, name: "sys".to_string() },
        ];
        for &pid in view.procs.keys() {
            entries.push(DirEntry {
                ino: u64::try_from(pid.max(1)).unwrap_or(100).saturating_add(1000),
                dtype: DT_DIR,
                name: pid.to_string(),
            });
        }
        return Ok(ResolvedTarget::ProcDir(entries));
    }

    match norm_path {
        "/proc/self" => return Ok(ResolvedTarget::ProcSymlink(format!("/proc/{}", view.current_pid))),
        "/proc/net" => {
            return Ok(ResolvedTarget::ProcDir(vec![
                DirEntry { ino: 10, dtype: DT_DIR, name: ".".to_string() },
                DirEntry { ino: 1, dtype: DT_DIR, name: "..".to_string() },
                DirEntry { ino: 11, dtype: DT_REG, name: "dev".to_string() },
                DirEntry { ino: 12, dtype: DT_REG, name: "tcp".to_string() },
                DirEntry { ino: 13, dtype: DT_REG, name: "udp".to_string() },
                DirEntry { ino: 14, dtype: DT_REG, name: "route".to_string() },
                DirEntry { ino: 15, dtype: DT_REG, name: "if_inet6".to_string() },
            ]));
        }
        "/proc/net/dev" => {
            return Ok(ResolvedTarget::ProcFile(
                b"Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n  eth0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n".to_vec(),
            ));
        }
        "/proc/net/tcp" => {
            return Ok(ResolvedTarget::ProcFile(
                b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_vec(),
            ));
        }
        "/proc/net/udp" => {
            return Ok(ResolvedTarget::ProcFile(
                b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n".to_vec(),
            ));
        }
        "/proc/net/route" => {
            return Ok(ResolvedTarget::ProcFile(
                b"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0202000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n".to_vec(),
            ));
        }
        "/proc/net/if_inet6" => {
            return Ok(ResolvedTarget::ProcFile(
                b"00000000000000000000000000000001 01 80 10 80       lo\n".to_vec(),
            ));
        }
        "/proc/mounts" => {
            return Ok(ResolvedTarget::ProcFile(
                b"rootfs / rootfs rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec 0 0\ndevtmpfs /dev devtmpfs rw 0 0\n"
                    .to_vec(),
            ));
        }
        "/proc/filesystems" => {
            return Ok(ResolvedTarget::ProcFile(
                b"nodev\trootfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tdevtmpfs\n".to_vec(),
            ));
        }
        "/proc/version" => {
            return Ok(ResolvedTarget::ProcFile(
                b"Linux version 6.12.0-submilli (wasmos@submilli) #1 SMP PREEMPT_DYNAMIC\n".to_vec(),
            ));
        }
        "/proc/uptime" => {
            return Ok(ResolvedTarget::ProcFile(
                format!("{}.00 0.00\n", view.uptime_secs).into_bytes(),
            ));
        }
        "/proc/loadavg" => {
            return Ok(ResolvedTarget::ProcFile(b"0.10 0.10 0.05 1/1 1\n".to_vec()));
        }
        "/proc/sys" => {
            return Ok(ResolvedTarget::ProcDir(vec![
                DirEntry { ino: 17, dtype: DT_DIR, name: ".".to_string() },
                DirEntry { ino: 1, dtype: DT_DIR, name: "..".to_string() },
                DirEntry { ino: 18, dtype: DT_DIR, name: "kernel".to_string() },
            ]));
        }
        "/proc/sys/kernel" => {
            return Ok(ResolvedTarget::ProcDir(vec![
                DirEntry { ino: 18, dtype: DT_DIR, name: ".".to_string() },
                DirEntry { ino: 17, dtype: DT_DIR, name: "..".to_string() },
                DirEntry { ino: 19, dtype: DT_REG, name: "osrelease".to_string() },
                DirEntry { ino: 20, dtype: DT_REG, name: "ostype".to_string() },
                DirEntry { ino: 21, dtype: DT_REG, name: "hostname".to_string() },
                DirEntry { ino: 22, dtype: DT_REG, name: "pid_max".to_string() },
                DirEntry { ino: 23, dtype: DT_REG, name: "ngroups_max".to_string() },
            ]));
        }
        "/proc/sys/kernel/osrelease" => {
            return Ok(ResolvedTarget::ProcFile(b"6.12.0-submilli\n".to_vec()));
        }
        "/proc/sys/kernel/ostype" => {
            return Ok(ResolvedTarget::ProcFile(b"Linux\n".to_vec()));
        }
        "/proc/sys/kernel/hostname" => {
            return Ok(ResolvedTarget::ProcFile(b"wasmos\n".to_vec()));
        }
        "/proc/sys/kernel/pid_max" => {
            return Ok(ResolvedTarget::ProcFile(b"32768\n".to_vec()));
        }
        "/proc/sys/kernel/ngroups_max" => {
            return Ok(ResolvedTarget::ProcFile(b"65536\n".to_vec()));
        }
        "/proc/cpuinfo" => {
            return Ok(ResolvedTarget::ProcFile(
                b"processor\t: 0\nBogoMIPS\t: 2000.00\nFeatures\t: memory64 bulk-memory exnref simd128 tail-call\nCPU architecture: wasm64\n".to_vec(),
            ));
        }
        "/proc/stat" => {
            return Ok(ResolvedTarget::ProcFile(
                b"cpu  100 0 50 10000 0 0 0 0 0 0\ncpu0 100 0 50 10000 0 0 0 0 0 0\nctxt 250\nbtime 1700000000\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n".to_vec(),
            ));
        }
        "/proc/meminfo" => {
            let total_kb = view.mem_total_bytes / 1024;
            let used_kb = view.mem_used_bytes / 1024;
            let free_kb = total_kb.saturating_sub(used_kb);
            let txt = format!(
                "MemTotal:       {total_kb:8} kB\nMemFree:        {free_kb:8} kB\nMemAvailable:   {free_kb:8} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n"
            );
            return Ok(ResolvedTarget::ProcFile(txt.into_bytes()));
        }
        _ => {}
    }

    let rest = norm_path.strip_prefix("/proc/").ok_or(Errno::Enoent)?;
    let parts: Vec<&str> = rest.split('/').collect();
    let pid_str = parts.first().copied().ok_or(Errno::Enoent)?;
    let pid = pid_str.parse::<i32>().map_err(|_| Errno::Enoent)?;
    let proc_info = view.procs.get(&pid).ok_or(Errno::Enoent)?;

    if parts.len() == 1 {
        return Ok(ResolvedTarget::ProcDir(vec![
            DirEntry { ino: 1, dtype: DT_DIR, name: ".".to_string() },
            DirEntry { ino: 1, dtype: DT_DIR, name: "..".to_string() },
            DirEntry { ino: 2, dtype: DT_REG, name: "stat".to_string() },
            DirEntry { ino: 3, dtype: DT_REG, name: "status".to_string() },
            DirEntry { ino: 4, dtype: DT_REG, name: "cmdline".to_string() },
            DirEntry { ino: 5, dtype: DT_REG, name: "comm".to_string() },
            DirEntry { ino: 6, dtype: DT_LNK, name: "exe".to_string() },
            DirEntry { ino: 7, dtype: DT_LNK, name: "cwd".to_string() },
            DirEntry { ino: 8, dtype: DT_DIR, name: "fd".to_string() },
            DirEntry { ino: 9, dtype: DT_REG, name: "environ".to_string() },
            DirEntry { ino: 10, dtype: DT_REG, name: "statm".to_string() },
        ]));
    }

    match parts.get(1).copied() {
        Some("comm") if parts.len() == 2 => {
            Ok(ResolvedTarget::ProcFile(format!("{}\n", proc_info.comm).into_bytes()))
        }
        Some("cmdline") if parts.len() == 2 => {
            let mut out = Vec::new();
            for arg in &proc_info.argv {
                out.extend_from_slice(arg.as_bytes());
                out.push(0);
            }
            Ok(ResolvedTarget::ProcFile(out))
        }
        Some("environ") if parts.len() == 2 => {
            let mut out = Vec::new();
            for kv in &proc_info.env {
                out.extend_from_slice(kv.as_bytes());
                out.push(0);
            }
            Ok(ResolvedTarget::ProcFile(out))
        }
        Some("statm") if parts.len() == 2 => {
            let pages_4k = (proc_info.vm_size_bytes / 4096).max(1);
            Ok(ResolvedTarget::ProcFile(
                format!("{pages_4k} {pages_4k} 0 1 0 {pages_4k} 0\n").into_bytes(),
            ))
        }
        Some("stat") if parts.len() == 2 => {
            // Standard 52-field Linux `/proc/<pid>/stat` line parsed by BusyBox `ps` / `top` and `psutil`.
            let vsize = proc_info.vm_size_bytes.max(65_536);
            let rss = (vsize / 4096).max(1);
            let threads = proc_info.num_threads.max(1);
            let line = format!(
                "{pid} ({comm}) {st} {ppid} {pgid} {sid} 0 {pgid} 0 0 0 0 0 1 0 0 0 20 0 {threads} 0 1 {vsize} {rss} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
                comm = proc_info.comm,
                st = proc_info.state,
                ppid = proc_info.ppid,
                pgid = proc_info.pgid,
                sid = proc_info.sid,
            );
            Ok(ResolvedTarget::ProcFile(line.into_bytes()))
        }
        Some("status") if parts.len() == 2 => {
            let vm_kb = (proc_info.vm_size_bytes / 1024).max(64);
            let threads = proc_info.num_threads.max(1);
            let txt = format!(
                "Name:\t{comm}\nState:\t{st} (running)\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{ppid}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nVmPeak:\t{vm_kb:8} kB\nVmSize:\t{vm_kb:8} kB\nVmRSS:\t{vm_kb:8} kB\nRssAnon:\t{vm_kb:8} kB\nRssFile:\t       0 kB\nRssShmem:\t       0 kB\nThreads:\t{threads}\n",
                comm = proc_info.comm,
                st = proc_info.state,
                ppid = proc_info.ppid,
            );
            Ok(ResolvedTarget::ProcFile(txt.into_bytes()))
        }
        Some("exe") if parts.len() == 2 => Ok(ResolvedTarget::ProcSymlink(proc_info.exe.clone())),
        Some("cwd") if parts.len() == 2 => Ok(ResolvedTarget::ProcSymlink(proc_info.cwd.clone())),
        Some("fd") if parts.len() == 2 => {
            let mut entries = vec![
                DirEntry { ino: 1, dtype: DT_DIR, name: ".".to_string() },
                DirEntry { ino: 1, dtype: DT_DIR, name: "..".to_string() },
            ];
            for &fd in &proc_info.fds {
                entries.push(DirEntry {
                    ino: u64::try_from(fd.max(0)).unwrap_or(0).saturating_add(10),
                    dtype: DT_LNK,
                    name: fd.to_string(),
                });
            }
            Ok(ResolvedTarget::ProcDir(entries))
        }
        Some("fd") if parts.len() == 3 => {
            let fd_num = parts
                .get(2)
                .and_then(|s| s.parse::<i32>().ok())
                .ok_or(Errno::Enoent)?;
            if proc_info.fds.contains(&fd_num) {
                Ok(ResolvedTarget::ProcSymlink(format!("fd:[{fd_num}]")))
            } else {
                Err(Errno::Enoent)
            }
        }
        _ => Err(Errno::Enoent),
    }
}

#[must_use]
pub fn normalize_lexical(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn split_parent(norm_path: &str) -> Option<(&str, &str)> {
    if norm_path == "/" {
        return None;
    }
    let idx = norm_path.rfind('/')?;
    let base = norm_path.get(idx.saturating_add(1)..)?;
    let parent = if idx == 0 {
        "/"
    } else {
        norm_path.get(..idx)?
    };
    Some((parent, base))
}

fn join_clean(dir: &str, seg: &str) -> String {
    if dir == "/" {
        format!("/{seg}")
    } else {
        format!("{dir}/{seg}")
    }
}

fn hash_ino(path: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in path.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

fn io_to_errno(err: std::io::Error) -> Errno {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::NotFound => Errno::Enoent,
        ErrorKind::PermissionDenied => Errno::Eacces,
        ErrorKind::AlreadyExists => Errno::Eexist,
        ErrorKind::InvalidInput => Errno::Einval,
        ErrorKind::DirectoryNotEmpty => Errno::Enotempty,
        ErrorKind::IsADirectory => Errno::Eisdir,
        ErrorKind::NotADirectory => Errno::Enotdir,
        _ => Errno::Eio,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use wasmos_abi::Errno;

    use super::{BaseImage, ProcView, Vfs};
    use crate::budget::MemoryBudget;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Option<Self> {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "wasmos-vfs-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).ok()?;
            Some(Self(dir))
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn empty_proc_view() -> ProcView {
        ProcView {
            current_pid: 1,
            mem_total_bytes: 64 << 20,
            mem_used_bytes: 0,
            uptime_secs: 0,
            procs: BTreeMap::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn bind_mount_blocks_host_symlink_escapes_and_root_removal() {
        use std::os::unix::fs::symlink;

        let root = TempDirGuard::new("x02");
        assert!(root.is_some(), "failed to create temp test dir");
        let Some(root) = root else { return };
        let outside = root.0.join("outside");
        let outside_sub = outside.join("subdir");
        let mount = root.0.join("mount");
        let mount_sub = mount.join("sub");
        assert!(fs::create_dir_all(&outside_sub).is_ok());
        assert!(fs::create_dir_all(&mount_sub).is_ok());

        let secret = outside.join("secret.txt");
        let nested_secret = outside_sub.join("nested.txt");
        let dangling_target = outside.join("should_not_exist.txt");
        let inside = mount.join("inside.txt");
        let child = mount_sub.join("child.txt");
        assert!(fs::write(&secret, b"TOP_SECRET").is_ok());
        assert!(fs::write(&nested_secret, b"NESTED_SECRET").is_ok());
        assert!(fs::write(&inside, b"INSIDE_OK").is_ok());
        assert!(fs::write(&child, b"CHILD_OK").is_ok());

        // Escaping symlinks (relative, absolute, directory, dangling, chained)
        assert!(symlink("../outside/secret.txt", mount.join("rel_escape")).is_ok());
        assert!(symlink(&secret, mount.join("abs_escape")).is_ok());
        assert!(symlink("../outside", mount.join("dir_escape")).is_ok());
        assert!(symlink(&outside, mount.join("abs_dir_escape")).is_ok());
        assert!(symlink("../outside/should_not_exist.txt", mount.join("dangling_escape")).is_ok());
        assert!(symlink("chain_hop", mount.join("chain_escape")).is_ok());
        assert!(symlink("../outside/secret.txt", mount.join("chain_hop")).is_ok());
        assert!(symlink("loop_b", mount.join("loop_a")).is_ok());
        assert!(symlink("loop_a", mount.join("loop_b")).is_ok());

        // Valid in-mount relative symlinks
        assert!(symlink("../inside.txt", mount_sub.join("good_link")).is_ok());
        assert!(symlink("sub", mount.join("good_dir_link")).is_ok());

        let base = BaseImage::new();
        let budget = MemoryBudget::new(64 << 20);
        let mut vfs = Vfs::from_base_image(&base, budget);
        vfs.add_bind_mount("/mnt", mount.clone(), false);
        let view = empty_proc_view();

        // 1. Reading through any escaping symlink must fail.
        for bad in [
            "/mnt/rel_escape",
            "/mnt/abs_escape",
            "/mnt/dir_escape/secret.txt",
            "/mnt/abs_dir_escape/secret.txt",
            "/mnt/dir_escape/subdir/nested.txt",
            "/mnt/chain_escape",
        ] {
            let resolved_ok = vfs
                .resolve_path("/", bad, true, &view)
                .and_then(|p| vfs.read_all(&p, &view));
            assert!(resolved_ok.is_err(), "expected escape read of {bad} to fail, got {resolved_ok:?}");
            assert!(
                vfs.read_all(bad, &view).is_err(),
                "expected direct read_all({bad}) to fail"
            );
            assert!(
                vfs.read_at(bad, 0, 64, &view).is_err(),
                "expected direct read_at({bad}) to fail"
            );
        }

        // 2. Writing / creating / truncating through any escaping symlink must fail
        //    and leave outside files completely untouched.
        for bad in [
            "/mnt/rel_escape",
            "/mnt/abs_escape",
            "/mnt/dir_escape/secret.txt",
            "/mnt/dir_escape/new_outside.txt",
            "/mnt/dangling_escape",
            "/mnt/chain_escape",
        ] {
            assert!(
                vfs.ensure_file(bad, 0o644, true, false).is_err(),
                "expected ensure_file({bad}) to fail"
            );
            assert!(
                vfs.write_at(bad, 0, b"PWNED", false).is_err(),
                "expected write_at({bad}) to fail"
            );
            assert!(
                vfs.truncate_file(bad, 0).is_err(),
                "expected truncate_file({bad}) to fail"
            );
        }
        assert_eq!(fs::read(&secret).ok().as_deref(), Some(b"TOP_SECRET".as_slice()));
        assert!(!dangling_target.exists(), "dangling escape created outside file");
        assert!(!outside.join("new_outside.txt").exists(), "dir escape created outside file");

        // 3. Directory listing, mkdir, unlink, rename, stat, readlink through escaping dir symlinks must fail.
        assert!(vfs.readdir("/mnt/dir_escape", &view).is_err());
        assert!(vfs.readdir("/mnt/abs_dir_escape", &view).is_err());
        assert!(vfs.mkdir("/mnt/dir_escape/newdir", 0o755).is_err());
        assert!(!outside.join("newdir").exists());
        assert!(vfs.unlink("/mnt/dir_escape/secret.txt", false).is_err());
        assert!(secret.exists());
        assert!(vfs.rename("/mnt/dir_escape/secret.txt", "/mnt/stolen.txt").is_err());
        assert!(vfs.rename("/mnt/inside.txt", "/mnt/dir_escape/escaped.txt").is_err());
        assert!(vfs.stat("/mnt/dir_escape/secret.txt", &view).is_err());
        assert!(vfs.readlink("/mnt/dir_escape/secret.txt", &view).is_err());

        // 4. Symlink loop returns ELOOP.
        assert_eq!(vfs.resolve_path("/", "/mnt/loop_a", true, &view), Err(Errno::Eloop));

        // 5. Removing or renaming the mount root itself must be refused.
        assert!(vfs.unlink("/mnt", true).is_err(), "rmdir on mount root must fail");
        assert!(vfs.unlink("/mnt", false).is_err(), "unlink on mount root must fail");
        assert!(vfs.move_to_unlinked("/mnt").is_err(), "move_to_unlinked on mount root must fail");
        assert!(vfs.rename("/mnt", "/mnt_moved").is_err(), "renaming mount root must fail");
        assert!(vfs.rename("/tmp", "/mnt").is_err(), "renaming onto mount root must fail");
        assert!(mount.exists(), "host mount root directory must still exist");

        // 6. Valid in-mount reads, writes, internal symlinks, and escaping mount via guest `..` still work.
        let good_link_path = vfs.resolve_path("/", "/mnt/sub/good_link", true, &view);
        assert_eq!(good_link_path.as_deref(), Ok("/mnt/inside.txt"));
        assert_eq!(
            vfs.read_all("/mnt/sub/good_link", &view).ok().as_deref(),
            Some(b"INSIDE_OK".as_slice())
        );
        assert_eq!(
            vfs.read_all("/mnt/good_dir_link/child.txt", &view).ok().as_deref(),
            Some(b"CHILD_OK".as_slice())
        );
        assert_eq!(vfs.resolve_path("/mnt", "..", true, &view).as_deref(), Ok("/"));
        assert!(vfs.ensure_file("/mnt/created.txt", 0o644, false, true).is_ok());
        assert!(vfs.write_at("/mnt/created.txt", 0, b"HELLO", false).is_ok());
        assert_eq!(fs::read(mount.join("created.txt")).ok().as_deref(), Some(b"HELLO".as_slice()));

        // 7. Unlinking the escaping symlink itself inside `/mnt` succeeds without touching outside target.
        assert!(vfs.unlink("/mnt/rel_escape", false).is_ok());
        assert!(!mount.join("rel_escape").exists());
        assert_eq!(fs::read(&secret).ok().as_deref(), Some(b"TOP_SECRET".as_slice()));
    }

    #[test]
    fn truncate_and_sparse_write_enforce_budget_before_allocating() {
        let root = TempDirGuard::new("x03");
        assert!(root.is_some(), "failed to create temp test dir");
        let Some(root) = root else { return };
        let mount = root.0.join("mount");
        assert!(fs::create_dir_all(&mount).is_ok());

        let limit: u64 = 1 << 20; // 1 MiB budget
        let base = BaseImage::new();
        let budget = MemoryBudget::new(limit);
        let mut vfs = Vfs::from_base_image(&base, std::sync::Arc::clone(&budget));
        vfs.add_bind_mount("/mnt", mount.clone(), false);

        // 1. Bind-mount truncate and sparse write above the OS budget must be rejected outright.
        assert!(vfs.ensure_file("/mnt/bind.bin", 0o644, false, false).is_ok());
        assert_eq!(
            vfs.truncate_file("/mnt/bind.bin", 3_u64 << 30),
            Err(Errno::Enospc),
            "3 GiB bind-mount truncate must be rejected outright"
        );
        assert_eq!(
            vfs.write_at("/mnt/bind.bin", 2_u64 << 20, b"x", false),
            Err(Errno::Enospc),
            "sparse bind-mount write beyond limit must be rejected outright"
        );
        assert_eq!(
            fs::metadata(mount.join("bind.bin")).map(|m| m.len()).ok(),
            Some(0),
            "rejected bind-mount operations must leave host file untouched"
        );
        assert_eq!(budget.used(), 0);

        // 2. Tmpfs truncate and sparse write above limit (including 3 GiB) must fail without allocating.
        assert!(vfs.ensure_file("/tmp/sparse.bin", 0o644, false, false).is_ok());
        assert_eq!(
            vfs.truncate_file("/tmp/sparse.bin", 3_u64 << 30),
            Err(Errno::Enospc),
            "3 GiB tmpfs truncate must fail immediately before allocating"
        );
        assert_eq!(budget.used(), 0);
        assert_eq!(
            vfs.write_at("/tmp/sparse.bin", 3_u64 << 30, b"x", false),
            Err(Errno::Enospc),
            "3 GiB sparse tmpfs write must fail immediately before allocating"
        );
        assert_eq!(budget.used(), 0);

        // 3. In-place tmpfs growth and shrink must charge only the delta and release on shrink.
        assert!(vfs.truncate_file("/tmp/sparse.bin", 600_000).is_ok());
        assert_eq!(budget.used(), 600_000);
        assert!(
            vfs.truncate_file("/tmp/sparse.bin", 800_000).is_ok(),
            "growing 600 KB -> 800 KB inside 1 MiB budget must not double-charge"
        );
        assert_eq!(budget.used(), 800_000);
        assert!(
            vfs.write_at("/tmp/sparse.bin", 900_000, b"tail", false).is_ok(),
            "sparse write within 1 MiB budget must succeed"
        );
        assert_eq!(budget.used(), 900_004);
        assert!(
            vfs.truncate_file("/tmp/sparse.bin", 100_000).is_ok(),
            "shrinking tmpfs file must succeed and release budget"
        );
        assert_eq!(budget.used(), 100_000);
    }
}
