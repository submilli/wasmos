//! `inotify_init1`, `inotify_add_watch` and `inotify_rm_watch` (`inotify(7)`; `docs/arch.md`
//! §12.5). The instance is an open file description, so `read`, `poll`, `epoll`, `FIONREAD`,
//! `fstat`, `dup`, `fork` and `close` treat it like any other (`fd/ops.rs`). The asm-generic
//! table has no `inotify_init`: libc builds it on `inotify_init1(0)`.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{AT_FDCWD, EPOLLRDNORM, O_NONBLOCK, O_RDONLY, POLLIN, S_IFDIR, S_IFMT};
use wasmos_abi::wire::inotify::{
    IN_ALL_EVENTS, IN_CLOEXEC, IN_DONT_FOLLOW, IN_MASK_ADD, IN_MASK_CREATE, IN_NONBLOCK,
    IN_ONLYDIR, IN_VALID_WATCH_MASK,
};

use super::fs_async::{AsyncFsStep, dispatch_path_at};
use super::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind};
use crate::inotify::{WatchSpec, WatchTarget};
use crate::state::KernelState;
use crate::vfs::HostFsResult;

/// The instance behind descriptor `fd`: `EBADF` for no descriptor, `EINVAL` for another kind.
fn instance_of(k: &KernelState, fd: i32) -> Result<u64, Errno> {
    let ofd_id = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
    match k.open_files.get(&ofd_id).map(|o| &o.kind) {
        Some(OpenFileKind::Inotify(id)) => Ok(*id),
        Some(_) => Err(Errno::Einval),
        None => Err(Errno::Ebadf),
    }
}

/// `SYS_inotify_init1(flags)`: `IN_NONBLOCK` and `IN_CLOEXEC`, `EINVAL` for anything else.
pub fn sys_inotify_init1(ctx: &mut SyscallCtx<'_>, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if flags & !(IN_NONBLOCK | IN_CLOEXEC) != 0 {
            return Err(Errno::Einval);
        }
        let fd = ctx.kernel.alloc_proc_fd(0)?;
        let id = ctx.kernel.inotify.create(&ctx.kernel.budget)?;
        let status = O_RDONLY | (flags & O_NONBLOCK);
        let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::Inotify(id), status)?;
        let cloexec = flags & IN_CLOEXEC != 0;
        ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

/// What a path names, for a watch: `HostFsResult::OpenBind` carries the resolved path, whether
/// it is a directory and its inode.
fn watch_target(norm_path: String, mode: u32, ino: u64) -> HostFsResult {
    HostFsResult::OpenBind { norm_path, is_dir: mode & S_IFMT == S_IFDIR, ino, created: false, node: None }
}

/// `SYS_inotify_add_watch(fd, path, mask)`: the watch descriptor of the object `path` names,
/// the same one for the same object, made or updated as `mask` says.
pub fn sys_inotify_add_watch(ctx: &mut SyscallCtx<'_>, fd: i32, path_ptr: u64, mask: i32) -> SyscallOutcome {
    let mask = u32::from_ne_bytes(mask.to_ne_bytes()) & IN_VALID_WATCH_MASK;
    if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 || mask & IN_ALL_EVENTS == 0 {
        return SyscallOutcome::err(Errno::Einval);
    }
    let id = match instance_of(ctx.kernel, fd) {
        Ok(id) => id,
        Err(e) => return SyscallOutcome::err(e),
    };
    let step = dispatch_path_at(
        ctx,
        AT_FDCWD,
        path_ptr,
        mask & IN_DONT_FOLLOW == 0,
        |binds, norm| {
            let st = binds.stat_path(&norm)?;
            Ok(watch_target(norm, st.mode, st.ino))
        },
        |c, norm, view| {
            let st = c.kernel.vfs.stat(&norm, view)?;
            Ok(watch_target(norm, st.mode, st.ino))
        },
    );
    let res = match step {
        AsyncFsStep::Blocked => return SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(HostFsResult::OpenBind { norm_path, is_dir, ino, .. })) => {
            add_resolved(ctx.kernel, id, norm_path, (is_dir, ino), mask)
        }
        AsyncFsStep::Ready(Ok(_)) => Err(Errno::Eio),
        AsyncFsStep::Ready(Err(e)) => Err(e),
    };
    res.map(i64::from).into()
}

fn add_resolved(k: &mut KernelState, id: u64, path: String, (is_dir, ino): (bool, u64), mask: u32) -> Result<i32, Errno> {
    if mask & IN_ONLYDIR != 0 && !is_dir {
        return Err(Errno::Enotdir);
    }
    let target = k.vfs.local_inode(&path).map_or(WatchTarget::Path, |(local, _, _)| WatchTarget::Local(local));
    let key = (k.vfs.mount_id_of(&path), ino);
    k.inotify.add_watch(id, WatchSpec { path, target, key, is_dir }, mask, &k.budget)
}

/// `SYS_inotify_rm_watch(fd, wd)`: the watch goes, and its `IN_IGNORED` is queued.
pub fn sys_inotify_rm_watch(ctx: &mut SyscallCtx<'_>, fd: i32, wd: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let id = instance_of(ctx.kernel, fd)?;
        let wq = ctx.kernel.inotify.rm_watch(id, wd, &ctx.kernel.budget)?;
        let _ = ctx.kernel.notify_wq(&wq, POLLIN | EPOLLRDNORM);
        Ok(0)
    })();
    res.into()
}

/// `read(2)` of instance `id`: whole events up to `max_len` bytes, `None` while the queue is empty.
pub fn try_read_inotify(k: &mut KernelState, id: u64, max_len: usize) -> Result<Option<Vec<u8>>, Errno> {
    k.inotify.get_mut(id).ok_or(Errno::Ebadf)?.read(max_len)
}
