//! Sandboxed host bind mounts with Dependency Inversion (`HostFs` / `StdHostFs`) and
//! component-by-component symlink escape containment (`ResolvedBind`).

#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use wasmos_abi::linux::{DT_DIR, DT_LNK, DT_REG, DT_UNKNOWN, S_IFDIR, S_IFLNK, S_IFREG};
use wasmos_abi::wire::{DirEntry, KStat};
use wasmos_abi::Errno;

use super::path::{MAX_SYMLINKS, hash_ino, join_clean};

const DEFAULT_MTIME: i64 = 1_700_000_000;

/// Host filesystem entry kind returned by [`HostFs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Host filesystem metadata without following the final symlink component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMetadata {
    pub kind: HostEntryKind,
    pub len: u64,
}

impl HostMetadata {
    #[must_use]
    pub const fn is_dir(self) -> bool { matches!(self.kind, HostEntryKind::Dir) }
    #[must_use]
    pub const fn is_symlink(self) -> bool { matches!(self.kind, HostEntryKind::Symlink) }
}

/// Host filesystem abstraction enabling Dependency Inversion for sandboxed bind mounts.
pub trait HostFs: Send + Sync {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno>;
    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno>;
    fn read_all(&self, path: &Path) -> Result<Vec<u8>, Errno>;
    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno>;
    fn create_empty(&self, path: &Path) -> Result<(), Errno>;
    fn write_at(&self, path: &Path, offset: u64, data: &[u8], append: bool, max_end: u64) -> Result<(usize, u64), Errno>;
    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno>;
    fn mkdir(&self, path: &Path, mode: u32) -> Result<(), Errno>;
    fn unlink(&self, path: &Path, remove_dir: bool) -> Result<(), Errno>;
    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno>;
    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno>;
    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno>;
    fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno>;
}

/// Default [`HostFs`] backed by `std::fs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct StdHostFs;

fn classify_file_type(ft: fs::FileType) -> HostEntryKind {
    if ft.is_dir() { HostEntryKind::Dir }
    else if ft.is_symlink() { HostEntryKind::Symlink }
    else if ft.is_file() { HostEntryKind::File }
    else { HostEntryKind::Other }
}

impl HostFs for StdHostFs {
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, Errno> { fs::canonicalize(path).map_err(io_to_errno) }
    fn read_all(&self, path: &Path) -> Result<Vec<u8>, Errno> { fs::read(path).map_err(io_to_errno) }
    fn create_empty(&self, path: &Path) -> Result<(), Errno> { fs::write(path, b"").map_err(io_to_errno) }
    fn mkdir(&self, path: &Path, _mode: u32) -> Result<(), Errno> { fs::create_dir(path).map_err(io_to_errno) }
    fn rename(&self, from: &Path, to: &Path) -> Result<(), Errno> { fs::rename(from, to).map_err(io_to_errno) }
    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> { fs::read_link(path).map_err(io_to_errno) }

    fn symlink_metadata(&self, path: &Path) -> Result<HostMetadata, Errno> {
        let meta = fs::symlink_metadata(path).map_err(io_to_errno)?;
        Ok(HostMetadata { kind: classify_file_type(meta.file_type()), len: meta.len() })
    }

    fn read_at(&self, path: &Path, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        let mut f = fs::File::open(path).map_err(io_to_errno)?;
        if f.metadata().map_err(io_to_errno)?.is_dir() { return Err(Errno::Eisdir); }
        f.seek(SeekFrom::Start(offset)).map_err(io_to_errno)?;
        let mut out = Vec::new();
        f.take(u64::try_from(max_len).unwrap_or(u64::MAX)).read_to_end(&mut out).map_err(io_to_errno)?;
        Ok(out)
    }

    fn write_at(&self, path: &Path, offset: u64, data: &[u8], append: bool, max_end: u64) -> Result<(usize, u64), Errno> {
        let data_len = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        let mut f = fs::OpenOptions::new().create(true).write(true).truncate(false).open(path).map_err(io_to_errno)?;
        let actual_pos = f.seek(if append { SeekFrom::End(0) } else { SeekFrom::Start(offset) }).map_err(io_to_errno)?;
        let actual_end = actual_pos.checked_add(data_len).ok_or(Errno::Efbig)?;
        if actual_end > max_end { return Err(Errno::Enospc); }
        f.write_all(data).map_err(io_to_errno)?;
        Ok((data.len(), actual_end))
    }

    fn truncate(&self, path: &Path, length: u64) -> Result<(), Errno> {
        fs::OpenOptions::new().write(true).open(path).and_then(|f| f.set_len(length)).map_err(io_to_errno)
    }

    fn unlink(&self, path: &Path, remove_dir: bool) -> Result<(), Errno> {
        if remove_dir { fs::remove_dir(path) } else { fs::remove_file(path) }.map_err(io_to_errno)
    }

    fn symlink(&self, target: &str, link_path: &Path) -> Result<(), Errno> {
        #[cfg(unix)]
        { std::os::unix::fs::symlink(target, link_path).map_err(io_to_errno) }
        #[cfg(not(unix))]
        { let _ = (target, link_path); Err(Errno::Eopnotsupp) }
    }

    fn readdir(&self, path: &Path) -> Result<Vec<(String, HostEntryKind)>, Errno> {
        let mut out = Vec::new();
        for item in fs::read_dir(path).map_err(io_to_errno)?.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            out.push((name, item.file_type().map_or(HostEntryKind::Other, classify_file_type)));
        }
        Ok(out)
    }
}

/// Host bind mount (`-v /host:/guest[:ro]`).
#[derive(Clone, Debug)]
pub struct BindMount {
    pub guest_prefix: String,
    pub host_root: PathBuf,
    pub read_only: bool,
}

/// Validated bind-mount resolution strictly contained within `bind.host_root`.
#[derive(Clone, Debug)]
pub struct ResolvedBind {
    pub mount_idx: usize,
    pub host_path: PathBuf,
    pub guest_path: String,
    pub read_only: bool,
    pub is_mount_root: bool,
    pub final_is_symlink: bool,
}

enum BindPathStep {
    Cur,
    Parent,
    Normal(OsString),
}

fn prepend_symlink_steps(target: &Path, queue: &mut VecDeque<BindPathStep>) -> Result<(), Errno> {
    if target.is_absolute() {
        return Err(Errno::Eacces);
    }
    let mut expanded = Vec::new();
    for comp in target.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => return Err(Errno::Eacces),
            Component::CurDir => expanded.push(BindPathStep::Cur),
            Component::ParentDir => expanded.push(BindPathStep::Parent),
            Component::Normal(part) => expanded.push(BindPathStep::Normal(part.to_os_string())),
        }
    }
    for item in expanded.into_iter().rev() {
        queue.push_front(item);
    }
    Ok(())
}

/// Resolves `rel_path` strictly inside `bind.host_root`, walking component by component
/// without following host symlinks outside the canonical mount root.
pub fn resolve_in_bind(
    host_fs: &dyn HostFs,
    mount_idx: usize,
    bind: &BindMount,
    rel_path: &str,
    follow_last: bool,
    symlinks: &mut usize,
) -> Result<ResolvedBind, Errno> {
    let canon_root = host_fs.canonicalize(&bind.host_root)?;
    let mut queue: VecDeque<BindPathStep> = rel_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| match seg {
            "." => BindPathStep::Cur,
            ".." => BindPathStep::Parent,
            other => BindPathStep::Normal(OsString::from(other)),
        })
        .collect();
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
                if seg.to_str().is_some_and(|s| s.contains('/') || s.contains('\0')) {
                    return Err(Errno::Einval);
                }
                let candidate = cur_host.join(&seg);
                match host_fs.symlink_metadata(&candidate) {
                    Ok(meta) if meta.is_symlink() => {
                        if !is_last || follow_last {
                            *symlinks = symlinks.saturating_add(1);
                            if *symlinks > MAX_SYMLINKS {
                                return Err(Errno::Eloop);
                            }
                            prepend_symlink_steps(&host_fs.readlink(&candidate)?, &mut queue)?;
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
                    Err(Errno::Enoent) if is_last => {
                        rel_stack.push(seg);
                        cur_host = candidate;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    if !cur_host.starts_with(&canon_root) {
        return Err(Errno::Eacces);
    }
    let mut guest_path = bind.guest_prefix.clone();
    for seg in &rel_stack {
        guest_path = join_clean(&guest_path, seg.to_str().ok_or(Errno::Eacces)?);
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

pub(crate) struct BindTable {
    host_fs: Arc<dyn HostFs>,
    binds: Vec<BindMount>,
}

impl BindTable {
    pub(crate) fn new(host_fs: Arc<dyn HostFs>) -> Self {
        Self { host_fs, binds: Vec::new() }
    }

    pub(crate) fn add_mount(&mut self, guest_prefix: String, host_root: PathBuf, read_only: bool) {
        let host_root = self.host_fs.canonicalize(&host_root).unwrap_or(host_root);
        self.binds.push(BindMount { guest_prefix, host_root, read_only });
        self.binds.sort_by_key(|a| Reverse(a.guest_prefix.len()));
    }

    pub(crate) fn is_mount_root(&self, norm_path: &str) -> bool {
        self.binds.iter().any(|b| b.guest_prefix == norm_path)
    }

    pub(crate) fn is_mount_or_ancestor(&self, norm_path: &str) -> bool {
        self.binds.iter().any(|b| {
            b.guest_prefix == norm_path
                || norm_path == "/"
                || b.guest_prefix.strip_prefix(norm_path).is_some_and(|r| r.starts_with('/'))
        })
    }

    pub(crate) fn matches(&self, norm_path: &str) -> bool {
        self.match_mount(norm_path).is_some()
    }

    fn match_mount<'a>(&'a self, norm_path: &'a str) -> Option<(usize, &'a BindMount, &'a str)> {
        for (idx, b) in self.binds.iter().enumerate() {
            if norm_path == b.guest_prefix {
                return Some((idx, b, ""));
            }
            if b.guest_prefix == "/" {
                if let Some(rel) = norm_path.strip_prefix('/') {
                    return Some((idx, b, rel));
                }
            } else if let Some(rel) = norm_path.strip_prefix(&b.guest_prefix).and_then(|r| r.strip_prefix('/')) {
                return Some((idx, b, rel));
            }
        }
        None
    }

    pub(crate) fn resolve_step(&self, norm_path: &str, follow_last: bool, symlinks: &mut usize) -> Result<Option<ResolvedBind>, Errno> {
        let Some((idx, bind, rel)) = self.match_mount(norm_path) else { return Ok(None) };
        resolve_in_bind(&*self.host_fs, idx, bind, rel, follow_last, symlinks).map(Some)
    }

    pub(crate) fn resolve_following(&self, norm_path: &str) -> Result<Option<ResolvedBind>, Errno> {
        let mut symlinks = 0_usize;
        self.resolve_step(norm_path, true, &mut symlinks)
    }

    pub(crate) fn resolve_nofollow(&self, norm_path: &str) -> Result<Option<ResolvedBind>, Errno> {
        let mut symlinks = 0_usize;
        self.resolve_step(norm_path, false, &mut symlinks)
    }

    pub(crate) fn stat(&self, norm_path: &str, b: &ResolvedBind) -> Result<KStat, Errno> {
        let meta = self.host_fs.symlink_metadata(&b.host_path)?;
        let mode = match meta.kind {
            HostEntryKind::Dir => S_IFDIR | 0o755,
            HostEntryKind::Symlink => S_IFLNK | 0o777,
            HostEntryKind::File | HostEntryKind::Other => S_IFREG | 0o755,
        };
        Ok(KStat::synthetic(hash_ino(norm_path), mode, meta.len, 0, DEFAULT_MTIME))
    }

    pub(crate) fn readlink(&self, b: &ResolvedBind) -> Result<String, Errno> {
        if b.is_mount_root { return Err(Errno::Einval); }
        Ok(self.host_fs.readlink(&b.host_path)?.to_string_lossy().into_owned())
    }

    pub(crate) fn read_all(&self, b: &ResolvedBind) -> Result<Vec<u8>, Errno> {
        self.host_fs.read_all(&b.host_path)
    }

    pub(crate) fn read_at(&self, b: &ResolvedBind, offset: u64, max_len: usize) -> Result<Vec<u8>, Errno> {
        self.host_fs.read_at(&b.host_path, offset, max_len)
    }

    pub(crate) fn ensure_file(&self, norm_path: &str, truncate: bool, exclusive: bool) -> Result<(), Errno> {
        if exclusive {
            if let Some(nf) = self.resolve_nofollow(norm_path)? {
                if nf.read_only { return Err(Errno::Erofs); }
                if nf.is_mount_root || self.host_fs.symlink_metadata(&nf.host_path).is_ok() {
                    return Err(Errno::Eexist);
                }
            }
        }
        let b = self.resolve_following(norm_path)?.ok_or(Errno::Enoent)?;
        if b.read_only { return Err(Errno::Erofs); }
        match self.host_fs.symlink_metadata(&b.host_path) {
            Ok(meta) if meta.is_dir() => Err(Errno::Eisdir),
            Ok(_) if exclusive => Err(Errno::Eexist),
            Ok(_) if truncate => self.host_fs.create_empty(&b.host_path),
            Ok(_) => Ok(()),
            Err(Errno::Enoent) => self.host_fs.create_empty(&b.host_path),
            Err(err) => Err(err),
        }
    }

    pub(crate) fn write_at(&self, b: &ResolvedBind, offset: u64, data: &[u8], append: bool, limit: u64) -> Result<(usize, u64), Errno> {
        if b.read_only { return Err(Errno::Erofs); }
        let data_len = u64::try_from(data.len()).map_err(|_| Errno::Efbig)?;
        let cur_len = match self.host_fs.symlink_metadata(&b.host_path) {
            Ok(meta) if meta.is_dir() => return Err(Errno::Eisdir),
            Ok(meta) => meta.len,
            Err(Errno::Enoent) => 0,
            Err(err) => return Err(err),
        };
        let pos = if append { cur_len } else { offset };
        if pos.checked_add(data_len).ok_or(Errno::Efbig)? > limit { return Err(Errno::Enospc); }
        self.host_fs.write_at(&b.host_path, offset, data, append, limit)
    }

    fn writable_non_root(&self, b: &ResolvedBind, root_err: Errno) -> Result<&dyn HostFs, Errno> {
        if b.read_only { return Err(Errno::Erofs); }
        if b.is_mount_root { return Err(root_err); }
        Ok(&*self.host_fs)
    }

    pub(crate) fn truncate(&self, b: &ResolvedBind, length: u64) -> Result<(), Errno> {
        if b.read_only { return Err(Errno::Erofs); }
        if self.host_fs.symlink_metadata(&b.host_path)?.is_dir() { return Err(Errno::Eisdir); }
        self.host_fs.truncate(&b.host_path, length)
    }

    pub(crate) fn mkdir(&self, b: &ResolvedBind, mode: u32) -> Result<(), Errno> {
        self.writable_non_root(b, Errno::Eexist)?.mkdir(&b.host_path, mode)
    }

    pub(crate) fn unlink(&self, b: &ResolvedBind, remove_dir: bool) -> Result<(), Errno> {
        if b.is_mount_root { return Err(Errno::Eperm); }
        if b.read_only { return Err(Errno::Erofs); }
        if remove_dir && b.final_is_symlink { return Err(Errno::Enotdir); }
        self.host_fs.unlink(&b.host_path, remove_dir)
    }

    pub(crate) fn rename(&self, b1: &ResolvedBind, b2: &ResolvedBind) -> Result<(), Errno> {
        if b1.is_mount_root || b2.is_mount_root { return Err(Errno::Eperm); }
        if b1.read_only || b2.read_only { return Err(Errno::Erofs); }
        (b1.mount_idx == b2.mount_idx)
            .then(|| self.host_fs.rename(&b1.host_path, &b2.host_path))
            .ok_or(Errno::Exdev)?
    }

    pub(crate) fn symlink(&self, target: &str, b: &ResolvedBind) -> Result<(), Errno> {
        self.writable_non_root(b, Errno::Eexist)?.symlink(target, &b.host_path)
    }

    pub(crate) fn chmod(&self, b: &ResolvedBind) -> Result<(), Errno> {
        if b.read_only { return Err(Errno::Erofs); }
        self.host_fs.symlink_metadata(&b.host_path).map(|_| ())
    }

    pub(crate) fn readdir(&self, norm_path: &str, b: &ResolvedBind) -> Result<Vec<DirEntry>, Errno> {
        let items = self.host_fs.readdir(&b.host_path)?;
        let mut out = vec![
            DirEntry { ino: hash_ino(norm_path), dtype: DT_DIR, name: ".".to_string() },
            DirEntry { ino: 1, dtype: DT_DIR, name: "..".to_string() },
        ];
        for (name, kind) in items {
            let dtype = match kind {
                HostEntryKind::Dir => DT_DIR,
                HostEntryKind::Symlink => DT_LNK,
                HostEntryKind::File => DT_REG,
                HostEntryKind::Other => DT_UNKNOWN,
            };
            out.push(DirEntry { ino: hash_ino(&join_clean(norm_path, &name)), dtype, name });
        }
        Ok(out)
    }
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
