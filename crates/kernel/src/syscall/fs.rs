//! Engine-free Linux VFS & directory/metadata syscall handlers (`syscall::fs`).
//!
//! Upholds `docs/arch.md` §5.2 & Invariant I4: zero Wasmtime types appear in this module.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_EMPTY_PATH, AT_FDCWD, AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW, O_ACCMODE, O_CLOEXEC, O_CREAT,
    O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDWR, O_TRUNC, O_WRONLY, S_IFDIR, S_IFLNK, S_IFMT,
};
use wasmos_abi::wire::{KStat, StatFs, encode_dirent64};

use super::{SyscallEnv, resolve_at, resolve_dirfd_base};
use crate::fd::{FdEntry, MAX_FD_TABLE_SIZE, OpenFileKind, alloc_lowest_fd, fstat_fd};
use crate::state::KernelState;
use crate::vfs::{CharDevice, ResolvedTarget};

fn parse_proc_self_fd(norm: &str, current_pid: i32) -> Option<i32> {
    let suffix = norm
        .strip_prefix(&format!("/proc/{current_pid}/fd/"))
        .or_else(|| norm.strip_prefix("/proc/self/fd/"))?;
    suffix.parse::<i32>().ok()
}

fn lookup_fd_kind(kernel: &KernelState, fd: i32) -> Result<(u64, &OpenFileKind), Errno> {
    let ofd_id = kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
    let ofd = kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
    Ok((ofd_id, &ofd.kind))
}

/// Duplicates `oldfd` into the lowest unused slot `>= min_fd` of the active process.
fn dup_fd_into_proc(
    kernel: &mut KernelState,
    oldfd: i32,
    min_fd: i32,
    cloexec: bool,
) -> Result<i64, Errno> {
    if !(0..MAX_FD_TABLE_SIZE).contains(&min_fd) {
        return Err(Errno::Einval);
    }
    let ofd_id = kernel.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    let newfd = alloc_lowest_fd(&kernel.active_proc()?.fds, min_fd)?;
    kernel.retain_ofd(ofd_id);
    kernel.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(newfd))
}

pub fn sys_xattr(_env: &dyn SyscallEnv) -> Result<i64, Errno> {
    Err(Errno::Eopnotsupp)
}

pub fn sys_flock(_env: &dyn SyscallEnv, _fd: i32, _op: i32) -> Result<i64, Errno> {
    Ok(0)
}

pub fn sys_getcwd(env: &mut dyn SyscallEnv, buf: u64, size: u64) -> Result<i64, Errno> {
    let mut cwd_bytes = env.kernel().active_proc()?.cwd.as_bytes().to_vec();
    cwd_bytes.push(0);
    let needed = u64::try_from(cwd_bytes.len()).map_err(|_| Errno::Erange)?;
    if size < needed {
        return Err(Errno::Erange);
    }
    env.write_bytes(buf, &cwd_bytes)?;
    Ok(i64::try_from(needed).unwrap_or(0))
}

pub fn sys_chdir(env: &mut dyn SyscallEnv, path_ptr: u64) -> Result<i64, Errno> {
    let (norm, view) = resolve_at(env, AT_FDCWD, path_ptr, true)?;
    if (env.kernel().vfs.stat(&norm, &view)?.mode & S_IFMT) != S_IFDIR {
        return Err(Errno::Enotdir);
    }
    env.kernel_mut().active_proc_mut()?.cwd = norm;
    Ok(0)
}

pub fn sys_fchdir(env: &mut dyn SyscallEnv, fd: i32) -> Result<i64, Errno> {
    let path = resolve_dirfd_base(env.kernel(), fd)?;
    let view = env.kernel().build_proc_view();
    if (env.kernel().vfs.stat(&path, &view)?.mode & S_IFMT) != S_IFDIR {
        return Err(Errno::Enotdir);
    }
    env.kernel_mut().active_proc_mut()?.cwd = path;
    Ok(0)
}

pub fn sys_faccessat(
    env: &dyn SyscallEnv,
    dirfd: i32,
    path_ptr: u64,
    mode: i32,
    flags: i32,
) -> Result<i64, Errno> {
    let (norm, view) = resolve_at(env, dirfd, path_ptr, (flags & AT_SYMLINK_NOFOLLOW) == 0)?;
    let st = env.kernel().vfs.stat(&norm, &view)?;
    // `X_OK` (1): regular files must carry at least one execute bit (`0o111`).
    if (mode & 1) != 0 && (st.mode & S_IFMT) != S_IFDIR && (st.mode & 0o111) == 0 {
        return Err(Errno::Eacces);
    }
    Ok(0)
}

pub fn sys_mkdirat(env: &mut dyn SyscallEnv, dirfd: i32, path_ptr: u64, mode: i32) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(env, dirfd, path_ptr, false)?;
    let umask = env.kernel().active_proc()?.umask;
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o755) & !umask;
    env.kernel_mut().vfs.mkdir(&norm, mode_u32)?;
    Ok(0)
}

pub fn sys_unlinkat(env: &mut dyn SyscallEnv, dirfd: i32, path_ptr: u64, flags: i32) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(env, dirfd, path_ptr, false)?;
    let rmdir = (flags & AT_REMOVEDIR) != 0;
    if !rmdir {
        let has_open_refs = env.kernel().open_files.values().any(|o| {
            o.ref_count > 0 && matches!(&o.kind, OpenFileKind::VfsFile { path, .. } if path == &norm)
        });
        if has_open_refs {
            match env.kernel_mut().vfs.move_to_unlinked(&norm) {
                Ok(hidden_path) => {
                    for ofd in env.kernel_mut().open_files.values_mut() {
                        if let OpenFileKind::VfsFile { path, .. } = &mut ofd.kind {
                            if path == &norm {
                                *path = hidden_path.clone();
                            }
                        }
                    }
                    return Ok(0);
                }
                Err(Errno::Exdev | Errno::Einval) => return Ok(0),
                Err(e) => return Err(e),
            }
        }
    }
    env.kernel_mut().vfs.unlink(&norm, rmdir)?;
    Ok(0)
}

pub fn sys_symlinkat(env: &mut dyn SyscallEnv, target_ptr: u64, newdirfd: i32, link_ptr: u64) -> Result<i64, Errno> {
    let target = env.read_cstr(target_ptr)?;
    let (link_norm, _) = resolve_at(env, newdirfd, link_ptr, false)?;
    env.kernel_mut().vfs.symlink(&target, &link_norm)?;
    Ok(0)
}

pub fn sys_renameat(
    env: &mut dyn SyscallEnv,
    olddirfd: i32,
    old_ptr: u64,
    newdirfd: i32,
    new_ptr: u64,
) -> Result<i64, Errno> {
    let (old_norm, _) = resolve_at(env, olddirfd, old_ptr, false)?;
    let (new_norm, _) = resolve_at(env, newdirfd, new_ptr, false)?;
    env.kernel_mut().vfs.rename(&old_norm, &new_norm)?;
    Ok(0)
}

pub fn sys_truncate(env: &mut dyn SyscallEnv, path_ptr: u64, len: u64) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(env, AT_FDCWD, path_ptr, true)?;
    env.kernel_mut().vfs.truncate_file(&norm, len)?;
    Ok(0)
}

pub fn sys_ftruncate(env: &mut dyn SyscallEnv, fd: i32, len: u64) -> Result<i64, Errno> {
    let path = match lookup_fd_kind(env.kernel(), fd)?.1 {
        OpenFileKind::VfsFile { path, .. } => path.clone(),
        _ => return Err(Errno::Einval),
    };
    env.kernel_mut().vfs.truncate_file(&path, len)?;
    Ok(0)
}

pub fn sys_fchmod(env: &mut dyn SyscallEnv, fd: i32, mode: i32) -> Result<i64, Errno> {
    let path = match lookup_fd_kind(env.kernel(), fd)?.1 {
        OpenFileKind::VfsFile { path, .. } => path.clone(),
        _ => return Ok(0),
    };
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
    env.kernel_mut().vfs.chmod(&path, mode_u32)?;
    Ok(0)
}

pub fn sys_fchmodat(env: &mut dyn SyscallEnv, dirfd: i32, path_ptr: u64, mode: i32) -> Result<i64, Errno> {
    let (norm, _) = resolve_at(env, dirfd, path_ptr, true)?;
    let mode_u32 = u32::try_from(mode & 0o7777).unwrap_or(0o644);
    env.kernel_mut().vfs.chmod(&norm, mode_u32)?;
    Ok(0)
}

pub fn sys_fchown(_env: &dyn SyscallEnv, _fd: i32, _uid: i32, _gid: i32) -> Result<i64, Errno> {
    Ok(0)
}

pub fn sys_fchownat(
    _env: &dyn SyscallEnv,
    _dirfd: i32,
    _path_ptr: u64,
    _uid: i32,
    _gid: i32,
    _flags: i32,
) -> Result<i64, Errno> {
    Ok(0)
}

pub fn sys_umask(env: &mut dyn SyscallEnv, mask: i32) -> Result<i64, Errno> {
    let new_mask = u32::try_from(mask & 0o777).unwrap_or(0o022);
    let p = env.kernel_mut().active_proc_mut()?;
    let prev = p.umask;
    p.umask = new_mask;
    Ok(i64::from(prev))
}

pub fn sys_readlinkat(
    env: &mut dyn SyscallEnv,
    dirfd: i32,
    path_ptr: u64,
    buf_ptr: u64,
    bufsiz: u64,
) -> Result<i64, Errno> {
    let (norm, view) = resolve_at(env, dirfd, path_ptr, false)?;
    let target = env.kernel().vfs.readlink(&norm, &view)?;
    let max = usize::try_from(bufsiz).unwrap_or(usize::MAX);
    let bytes = target.as_bytes();
    let take = bytes.len().min(max);
    env.write_bytes(buf_ptr, bytes.get(..take).unwrap_or(&[]))?;
    Ok(i64::try_from(take).unwrap_or(0))
}

pub fn sys_openat(
    env: &mut dyn SyscallEnv,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    mode: i32,
) -> Result<i64, Errno> {
    let (creat, excl, nofollow) = ((flags & O_CREAT) != 0, (flags & O_EXCL) != 0, (flags & O_NOFOLLOW) != 0);
    let (norm, view) = resolve_at(env, dirfd, path_ptr, !nofollow && !(creat && excl))?;
    let cloexec = (flags & O_CLOEXEC) != 0;
    let accmode = flags & O_ACCMODE;
    let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
    let (trunc, must_dir) = ((flags & O_TRUNC) != 0, (flags & O_DIRECTORY) != 0);

    if let Some(target_fd) = parse_proc_self_fd(&norm, view.current_pid) {
        return dup_fd_into_proc(env.kernel_mut(), target_fd, 0, cloexec);
    }
    if nofollow && !(creat && excl) && env.kernel().vfs.stat(&norm, &view).is_ok_and(|st| (st.mode & S_IFMT) == S_IFLNK) {
        return Err(Errno::Eloop);
    }

    if creat {
        let umask = env.kernel().active_proc()?.umask;
        let eff_mode = u32::try_from(mode & 0o7777).unwrap_or(0o666) & !umask;
        env.kernel_mut().vfs.ensure_file(&norm, eff_mode, trunc && wants_write, excl)?;
    } else if trunc && wants_write {
        let lookup = env.kernel().vfs.lookup(&norm, &view)?;
        if matches!(lookup, ResolvedTarget::VfsPath(_) | ResolvedTarget::HostBind { .. }) {
            env.kernel_mut().vfs.truncate_file(&norm, 0)?;
        }
    }

    let kind = match env.kernel().vfs.lookup(&norm, &view)? {
        ResolvedTarget::CharDev(CharDevice::Tty) => OpenFileKind::Tty,
        ResolvedTarget::CharDev(dev) => OpenFileKind::CharDev(dev),
        _ => {
            let is_dir = (env.kernel().vfs.stat(&norm, &view)?.mode & S_IFMT) == S_IFDIR;
            if must_dir && !is_dir {
                return Err(Errno::Enotdir);
            }
            if is_dir && wants_write {
                return Err(Errno::Eisdir);
            }
            OpenFileKind::VfsFile { path: norm, offset: 0, dir_index: 0 }
        }
    };

    let kernel = env.kernel_mut();
    let fd = alloc_lowest_fd(&kernel.active_proc()?.fds, 0)?;
    let ofd_id = kernel.alloc_ofd(kind, flags);
    kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

pub fn sys_getdents64(env: &mut dyn SyscallEnv, fd: i32, dirp: u64, count: u64) -> Result<i64, Errno> {
    let (ofd_id, path, start_idx) = match lookup_fd_kind(env.kernel(), fd)? {
        (id, OpenFileKind::VfsFile { path, dir_index, .. }) => (id, path.clone(), *dir_index),
        _ => return Err(Errno::Enotdir),
    };
    let view = env.kernel().build_proc_view();
    let entries = env.kernel().vfs.readdir(&path, &view)?;
    if start_idx >= entries.len() {
        return Ok(0);
    }
    let max_bytes = usize::try_from(count).unwrap_or(usize::MAX);
    let (encoded, next_idx) = encode_dirent64(&entries, start_idx, max_bytes);
    if encoded.is_empty() {
        return Err(Errno::Einval);
    }
    env.write_bytes(dirp, &encoded)?;
    if let Some(ofd) = env.kernel_mut().open_files.get_mut(&ofd_id) {
        if let OpenFileKind::VfsFile { dir_index, .. } = &mut ofd.kind {
            *dir_index = next_idx;
        }
    }
    Ok(i64::try_from(encoded.len()).unwrap_or(0))
}

fn stat_at_target(env: &dyn SyscallEnv, dirfd: i32, path_ptr: u64, flags: i32) -> Result<KStat, Errno> {
    if (flags & AT_EMPTY_PATH) != 0 && env.read_cstr(path_ptr).is_ok_and(|s| s.is_empty()) {
        return fstat_fd(env.kernel(), dirfd);
    }
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    let (norm, view) = resolve_at(env, dirfd, path_ptr, follow)?;
    if let Some(target_fd) = follow.then(|| parse_proc_self_fd(&norm, view.current_pid)).flatten() {
        return fstat_fd(env.kernel(), target_fd);
    }
    env.kernel().vfs.stat(&norm, &view)
}

pub fn sys_fstat(env: &mut dyn SyscallEnv, fd: i32, stat_ptr: u64) -> Result<i64, Errno> {
    let kstat = fstat_fd(env.kernel(), fd)?;
    env.write_bytes(stat_ptr, &kstat.encode())?;
    Ok(0)
}

pub fn sys_newfstatat(
    env: &mut dyn SyscallEnv,
    dirfd: i32,
    path_ptr: u64,
    stat_ptr: u64,
    flags: i32,
) -> Result<i64, Errno> {
    let kstat = stat_at_target(env, dirfd, path_ptr, flags)?;
    env.write_bytes(stat_ptr, &kstat.encode())?;
    Ok(0)
}

pub fn sys_statx(
    env: &mut dyn SyscallEnv,
    dirfd: i32,
    path_ptr: u64,
    flags: i32,
    statx_ptr: u64,
) -> Result<i64, Errno> {
    let kstat = stat_at_target(env, dirfd, path_ptr, flags)?;
    env.write_bytes(statx_ptr, &kstat.encode_statx())?;
    Ok(0)
}

pub fn sys_statfs(env: &mut dyn SyscallEnv, buf_ptr: u64) -> Result<i64, Errno> {
    let total_blocks = env.kernel().budget.limit() >> 12;
    let used_blocks = env.kernel().budget.used() >> 12;
    let statfs = StatFs::tmpfs(total_blocks, total_blocks.saturating_sub(used_blocks));
    env.write_bytes(buf_ptr, &statfs.encode())?;
    Ok(0)
}

pub fn sys_sync(_env: &dyn SyscallEnv) -> Result<i64, Errno> {
    Ok(0)
}

pub fn sys_fsync(_env: &dyn SyscallEnv, _fd: i32) -> Result<i64, Errno> {
    Ok(0)
}

pub fn sys_utimensat(_env: &dyn SyscallEnv, _dirfd: i32, _path_ptr: u64, _times_ptr: u64, _flags: i32) -> Result<i64, Errno> {
    Ok(0)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{O_RDONLY, S_IFIFO, S_IFREG};
    use wasmos_abi::wire::TMPFS_MAGIC;

    use super::*;
    use crate::mem::GuestMemory;
    use crate::syscall::TestSyscallEnv;

    #[test]
    fn mkdir_chdir_fchdir_getcwd_open_stat_and_getdents_roundtrip() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_umask(&mut env, 0o027), Ok(0o022));
        assert_eq!(env.mem.put_cstr(0x2000, "/work"), Ok(()));
        assert_eq!(sys_mkdirat(&mut env, AT_FDCWD, 0x2000, 0o777), Ok(0));
        assert_eq!(sys_chdir(&mut env, 0x2000), Ok(0));

        assert_eq!(sys_getcwd(&mut env, 0x2100, 3), Err(Errno::Erange));
        assert_eq!(sys_getcwd(&mut env, 0x2100, 64), Ok(6));
        assert_eq!(env.read_cstr(0x2100), Ok("/work".to_string()));

        assert_eq!(env.mem.put_cstr(0x2200, "note.txt"), Ok(()));
        let fd_i64 = sys_openat(&mut env, AT_FDCWD, 0x2200, O_CREAT | O_EXCL | O_RDWR, 0o640)
            .unwrap_or_else(|e| panic!("openat failed: {e:?}"));
        assert_eq!(fd_i64, 3);
        assert_eq!(
            sys_openat(&mut env, AT_FDCWD, 0x2200, O_CREAT | O_EXCL | O_RDWR, 0o640),
            Err(Errno::Eexist)
        );
        assert_eq!(sys_fchdir(&mut env, 3), Err(Errno::Enotdir));
        assert_eq!(sys_ftruncate(&mut env, 3, 128), Ok(0));
        assert_eq!(sys_fchmod(&mut env, 3, 0o755), Ok(0));
        assert_eq!(sys_fchmodat(&mut env, AT_FDCWD, 0x2200, 0o755), Ok(0));
        assert_eq!(sys_faccessat(&env, AT_FDCWD, 0x2200, 1, 0), Ok(0));

        assert_eq!(sys_fstat(&mut env, 3, 0x2300), Ok(0));
        let st = KStat::decode(&env.read_bytes(0x2300, KStat::BYTES as u64).unwrap_or_default());
        assert_eq!(st.map(|s| (s.size, s.mode & S_IFMT)), Ok((128, S_IFREG)));

        assert_eq!(env.mem.put_cstr(0x2240, ""), Ok(()));
        assert_eq!(sys_newfstatat(&mut env, 3, 0x2240, 0x2400, AT_EMPTY_PATH), Ok(0));
        assert_eq!(sys_statx(&mut env, AT_FDCWD, 0x2200, 0, 0x2500), Ok(0));
        assert_eq!(env.read_u64(0x2528), Ok(128));

        let dir_fd = sys_openat(&mut env, AT_FDCWD, 0x2000, O_RDONLY | O_DIRECTORY, 0)
            .ok()
            .and_then(|fd| i32::try_from(fd).ok())
            .unwrap_or(-1);
        assert_eq!(sys_fchdir(&mut env, dir_fd), Ok(0));
        assert_eq!(sys_getdents64(&mut env, dir_fd, 0x2600, 4), Err(Errno::Einval));
        assert!(sys_getdents64(&mut env, dir_fd, 0x2600, 512).unwrap_or(0) > 0);
        assert_eq!(sys_getdents64(&mut env, dir_fd, 0x2600, 512), Ok(0));
    }

    #[test]
    fn symlink_rename_proc_fd_dup_unlink_open_and_statfs() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(env.mem.put_cstr(0x3000, "/orig.txt"), Ok(()));
        assert_eq!(env.mem.put_cstr(0x3040, "/moved.txt"), Ok(()));
        assert_eq!(env.mem.put_cstr(0x3080, "/link.txt"), Ok(()));
        assert_eq!(env.mem.put_cstr(0x30c0, "/proc/self/fd/1"), Ok(()));

        assert_eq!(sys_openat(&mut env, AT_FDCWD, 0x3000, O_CREAT | O_RDWR, 0o600), Ok(3));
        assert_eq!(sys_faccessat(&env, AT_FDCWD, 0x3000, 1, 0), Err(Errno::Eacces));
        assert_eq!(sys_renameat(&mut env, AT_FDCWD, 0x3000, AT_FDCWD, 0x3040), Ok(0));
        assert_eq!(sys_truncate(&mut env, 0x3040, 64), Ok(0));

        assert_eq!(sys_symlinkat(&mut env, 0x3040, AT_FDCWD, 0x3080), Ok(0));
        assert_eq!(sys_readlinkat(&mut env, AT_FDCWD, 0x3080, 0x3100, 32), Ok(10));
        assert_eq!(env.read_bytes(0x3100, 10), Ok(b"/moved.txt".to_vec()));
        assert_eq!(sys_openat(&mut env, AT_FDCWD, 0x3080, O_RDONLY | O_NOFOLLOW, 0), Err(Errno::Eloop));

        assert_eq!(sys_openat(&mut env, AT_FDCWD, 0x30c0, O_WRONLY | O_CLOEXEC, 0), Ok(4));
        assert_eq!(
            env.kernel.active_proc().ok().and_then(|p| p.fds.get(&4)).map(|e| e.cloexec),
            Some(true)
        );
        assert_eq!(sys_newfstatat(&mut env, AT_FDCWD, 0x30c0, 0x3200, 0), Ok(0));
        let st_out = KStat::decode(&env.read_bytes(0x3200, KStat::BYTES as u64).unwrap_or_default());
        assert_eq!(st_out.map(|s| s.mode & S_IFMT), Ok(S_IFIFO));

        assert_eq!(sys_openat(&mut env, AT_FDCWD, 0x3040, O_RDONLY, 0), Ok(5));
        assert_eq!(sys_unlinkat(&mut env, AT_FDCWD, 0x3040, 0), Ok(0));
        assert_eq!(sys_fstat(&mut env, 5, 0x3200), Ok(0));
        let fds = std::mem::take(&mut env.kernel.active_proc_mut().unwrap_or_else(|_| panic!("no proc")).fds);
        env.kernel.release_fd_table(fds);

        assert_eq!(sys_statfs(&mut env, 0x3300), Ok(0));
        let sfs = StatFs::decode(&env.read_bytes(0x3300, StatFs::BYTES as u64).unwrap_or_default());
        assert_eq!(sfs.map(|x| x.f_type), Ok(TMPFS_MAGIC));
        assert_eq!(sys_xattr(&env), Err(Errno::Eopnotsupp));
        assert_eq!((sys_sync(&env), sys_fsync(&env, 1), sys_flock(&env, 1, 0)), (Ok(0), Ok(0), Ok(0)));
        assert_eq!((sys_fchown(&env, 1, 0, 0), sys_fchownat(&env, AT_FDCWD, 0, 0, 0, 0)), (Ok(0), Ok(0)));
        assert_eq!(sys_utimensat(&env, AT_FDCWD, 0, 0, 0), Ok(0));
    }
}
