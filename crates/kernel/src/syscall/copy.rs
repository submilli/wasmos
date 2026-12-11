//! `sendfile` and `copy_file_range`: copies between descriptors through a kernel buffer.
//!
//! A call moves at most one chunk (1 MiB, and no more than the memory budget has free) and may
//! return a short count, as Linux allows; callers loop. A call keeps no state across blocking:
//! nothing is committed (file offsets, `*offset`) until the destination has taken the bytes,
//! and a call that blocks reads again when it resumes. At most one host operation runs per
//! call: the read of a bind-mounted source, the write to a bind-mounted destination, or both in
//! one step when both are bind-mounted. The kind of result a resumed call finds tells it which.

#![forbid(unsafe_code)]

#[path = "copy_out.rs"]
mod out;

use wasmos_abi::Errno;
use wasmos_abi::linux::{O_ACCMODE, O_APPEND, O_NOATIME, O_RDWR, O_WRONLY, S_IFDIR, S_IFMT};
use wasmos_abi::wire::inotify::{IN_ACCESS, IN_MODIFY};

use super::fs_async::{AsyncFsStep, acquire_ofd_pos, poll_pending_fs_op, run_host_fs_op, write_bind};
use super::seam::{SyscallCtx, SyscallOutcome};
use crate::event::WaitQueue;
use crate::fd::{OpenFileKind, VfsFileTarget};
use crate::state::KernelState;
use crate::vfs::HostFsResult;

/// Most bytes one `sendfile` moves, as Linux (`MAX_RW_COUNT`).
pub const SENDFILE_MAX: u64 = 0x7fff_f000;
const CHUNK: usize = 1 << 20;

/// One descriptor of the copy.
struct Side {
    ofd_id: u64,
    kind: OpenFileKind,
    flags: i32,
    wq: WaitQueue,
}

impl Side {
    fn lookup(k: &KernelState, fd: i32) -> Result<Self, Errno> {
        let ofd_id = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let o = k.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        Ok(Self { ofd_id, kind: o.kind.clone(), flags: o.status_flags, wq: o.wq.clone() })
    }

    fn readable(&self) -> bool {
        self.flags & O_ACCMODE != O_WRONLY
    }

    fn writable(&self) -> bool {
        matches!(self.flags & O_ACCMODE, O_WRONLY | O_RDWR)
    }

    /// Target and offset of a file description.
    fn file(&self) -> Option<(&VfsFileTarget, u64)> {
        match &self.kind {
            OpenFileKind::VfsFile { target, offset, .. } => Some((target, *offset)),
            _ => None,
        }
    }
}

/// Where a side reads or writes: at `*ptr` (holding `value`), or at its description's offset.
#[derive(Clone, Copy)]
enum Pos {
    Ptr { ptr: u64, value: u64 },
    File(u64),
}

impl Pos {
    fn new(ctx: &SyscallCtx<'_>, ptr: u64, file_off: u64) -> Result<Self, Errno> {
        if ptr == 0 {
            return Ok(Self::File(file_off));
        }
        let raw = ctx.mem.read_bytes(ptr, 8)?;
        let bytes = <[u8; 8]>::try_from(raw.as_slice()).map_err(|_| Errno::Efault)?;
        let value = u64::try_from(i64::from_le_bytes(bytes)).map_err(|_| Errno::Einval)?;
        Ok(Self::Ptr { ptr, value })
    }

    const fn at(self) -> u64 {
        match self {
            Self::Ptr { value, .. } | Self::File(value) => value,
        }
    }
}

/// A copy, as worked out afresh on each entry.
struct Plan {
    src: Side,
    src_target: VfsFileTarget,
    src_pos: Pos,
    dst: Side,
    /// The destination's position when it is a file.
    dst_pos: Option<Pos>,
    want: usize,
    sendfile: bool,
}

fn finish(ctx: &mut SyscallCtx<'_>, res: Result<usize, Errno>) -> SyscallOutcome {
    ctx.kernel.clear_fs_async_tid(ctx.tid);
    res.map(|n| i64::try_from(n).unwrap_or(i64::MAX)).into()
}

fn set_file_offset(k: &mut KernelState, ofd_id: u64, off: u64) {
    if let Some(OpenFileKind::VfsFile { offset, .. }) = k.open_files.get_mut(&ofd_id).map(|o| &mut o.kind) {
        *offset = off;
    }
}

fn store_pos(ctx: &mut SyscallCtx<'_>, ofd_id: u64, pos: Pos, end: u64) -> Result<(), Errno> {
    match pos {
        Pos::Ptr { ptr, .. } => {
            let v = i64::try_from(end).map_err(|_| Errno::Eoverflow)?;
            ctx.mem.copy_out(ptr, &v.to_le_bytes())
        }
        Pos::File(_) => {
            set_file_offset(ctx.kernel, ofd_id, end);
            Ok(())
        }
    }
}

/// The destination took `n` bytes (its file now ends them at `dst_end`): both positions move.
fn commit(ctx: &mut SyscallCtx<'_>, plan: &Plan, n: usize, dst_end: Option<u64>) -> SyscallOutcome {
    let n64 = u64::try_from(n).unwrap_or(u64::MAX);
    let res = (|| {
        store_pos(ctx, plan.src.ofd_id, plan.src_pos, plan.src_pos.at().saturating_add(n64))?;
        if let Some(pos) = plan.dst_pos {
            let end = dst_end.unwrap_or_else(|| pos.at().saturating_add(n64));
            store_pos(ctx, plan.dst.ofd_id, pos, end)?;
        }
        Ok(n)
    })();
    if res.is_ok() && n > 0 {
        // The overlay reports its own writes (`KernelState::write_target_at`).
        match &plan.src_target {
            VfsFileTarget::Inode { ino, dentry } => {
                ctx.kernel.fsn_inode_event(*ino, *dentry, IN_ACCESS);
            }
            VfsFileTarget::Path(path) => {
                ctx.kernel.fsn_event(path, IN_ACCESS);
            }
        }
        let bind_dst = match plan.dst.file() {
            Some((VfsFileTarget::Path(p), _)) if ctx.kernel.vfs.is_bind_path(p) => Some(p.clone()),
            _ => None,
        };
        if let Some(dst) = bind_dst {
            ctx.kernel.fsn_event(&dst, IN_MODIFY);
        }
    }
    finish(ctx, res)
}

/// A source that is a directory: `EISDIR`, which `sendfile` reports as `EINVAL`.
fn source_error(plan: &Plan, e: Errno) -> Errno {
    if plan.sendfile && e == Errno::Eisdir { Errno::Einval } else { e }
}

fn run(ctx: &mut SyscallCtx<'_>, plan: &Plan) -> SyscallOutcome {
    if let Some(step) = poll_pending_fs_op(ctx) {
        return match step {
            AsyncFsStep::Blocked => SyscallOutcome::Block,
            AsyncFsStep::Ready(Ok(HostFsResult::ReadBytes { bytes, .. })) => out::write_out(ctx, plan, &bytes),
            AsyncFsStep::Ready(Ok(HostFsResult::WriteDone { written, new_end })) => {
                commit(ctx, plan, written, Some(new_end))
            }
            AsyncFsStep::Ready(Ok(_)) => finish(ctx, Err(Errno::Eio)),
            AsyncFsStep::Ready(Err(e)) => finish(ctx, Err(source_error(plan, e))),
        };
    }
    if plan.want == 0 {
        return finish(ctx, Ok(0));
    }
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        ctx.kernel.clear_fs_async_tid(ctx.tid);
        return sig_out;
    }
    let lock = match (plan.src_pos, plan.dst_pos) {
        (Pos::File(_), _) => Some(plan.src.ofd_id),
        (_, Some(Pos::File(_))) => Some(plan.dst.ofd_id),
        _ => None,
    };
    if let Some(ofd_id) = lock {
        if let Err(out) = acquire_ofd_pos(ctx, ofd_id) {
            return out;
        }
    }
    let src_bind = match &plan.src_target {
        VfsFileTarget::Path(p) if ctx.kernel.vfs.is_bind_path(p) => Some(p.clone()),
        _ => None,
    };
    let dst_bind = match plan.dst.file() {
        Some((VfsFileTarget::Path(p), _)) if ctx.kernel.vfs.is_bind_path(p) => Some(p.clone()),
        _ => None,
    };
    let avail = ctx.kernel.budget.limit().saturating_sub(ctx.kernel.budget.used());
    let want = plan.want.min(CHUNK).min(usize::try_from(avail).unwrap_or(usize::MAX).max(1));
    let src_off = plan.src_pos.at();
    if let Some(src_path) = src_bind {
        let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
            return finish(ctx, Err(Errno::Enoent));
        };
        let dst = dst_bind.zip(plan.dst_pos.map(Pos::at));
        // `RLIMIT_FSIZE`: a copy into a host file is a write to it.
        let room = dst.as_ref().map_or(Ok(u64::MAX), |(_, at)| {
            ctx.kernel.fsize_room(*at, u64::try_from(want).unwrap_or(u64::MAX))
        });
        let want = match room {
            Ok(room) => want.min(usize::try_from(room).unwrap_or(usize::MAX)),
            Err(e) => return finish(ctx, Err(e)),
        };
        let limit = ctx.kernel.vfs.budget_limit();
        let src_file = ctx.kernel.ofd_host_file(plan.src.ofd_id);
        let dst_file = ctx.kernel.ofd_host_file(plan.dst.ofd_id);
        let step = run_host_fs_op(ctx, move || {
            let (bytes, guard) = match &src_file {
                Some(file) => binds.read_file_at_budgeted(&**file, src_off, want),
                None => binds.read_path_at_budgeted(&src_path, src_off, want),
            }?;
            let Some((dst_path, dst_off)) = dst else {
                return Ok(HostFsResult::ReadBytes { bytes, requested: want, _guard: guard });
            };
            if bytes.is_empty() {
                return Ok(HostFsResult::WriteDone { written: 0, new_end: dst_off });
            }
            let (written, new_end) =
                write_bind(&binds, dst_file.as_deref(), &dst_path, (dst_off, false), &bytes, limit)?;
            drop(guard);
            Ok(HostFsResult::WriteDone { written, new_end })
        });
        return match step {
            AsyncFsStep::Blocked => SyscallOutcome::Block,
            AsyncFsStep::Ready(Ok(HostFsResult::ReadBytes { bytes, .. })) => out::write_out(ctx, plan, &bytes),
            AsyncFsStep::Ready(Ok(HostFsResult::WriteDone { written, new_end })) => {
                commit(ctx, plan, written, Some(new_end))
            }
            AsyncFsStep::Ready(Ok(_)) => finish(ctx, Err(Errno::Eio)),
            AsyncFsStep::Ready(Err(e)) => finish(ctx, Err(source_error(plan, e))),
        };
    }
    let res = match &plan.src_target {
        VfsFileTarget::Inode { ino, .. } => {
            ctx.kernel
                .vfs
                .read_inode_at(*ino, src_off, want, (plan.src.flags & O_NOATIME) == 0)
        }
        VfsFileTarget::Path(path) => {
            let view = ctx.kernel.build_proc_view();
            ctx.kernel.vfs.read_at(path, src_off, want, &view)
        }
    };
    match res {
        Ok(bytes) => out::write_out(ctx, plan, &bytes),
        Err(e) => finish(ctx, Err(source_error(plan, e))),
    }
}

fn is_overlay_dir(k: &KernelState, target: &VfsFileTarget) -> bool {
    match target {
        VfsFileTarget::Inode { ino, .. } => k.vfs.inode_is_dir(*ino),
        VfsFileTarget::Path(path) => {
            if k.vfs.is_bind_path(path) {
                return false;
            }
            let view = k.build_proc_view();
            k.vfs.stat(path, &view).is_ok_and(|st| st.mode & S_IFMT == S_IFDIR)
        }
    }
}

/// `sendfile(out_fd, in_fd, offset, count)`. The source must be a file (`EINVAL` otherwise, as
/// for a Linux file without `splice_read`); the destination may be anything `write` takes,
/// except a file opened `O_APPEND` (`EINVAL`).
pub fn sys_sendfile(ctx: &mut SyscallCtx<'_>, out_fd: i32, in_fd: i32, offset_ptr: u64, count: u64) -> SyscallOutcome {
    let plan = (|| {
        let (src, dst) = (Side::lookup(ctx.kernel, in_fd)?, Side::lookup(ctx.kernel, out_fd)?);
        if !src.readable() || !dst.writable() {
            return Err(Errno::Ebadf);
        }
        let (src_target, src_off) = src.file().map(|(t, o)| (t.clone(), o)).ok_or(Errno::Einval)?;
        if dst.file().is_some() && dst.flags & O_APPEND != 0 {
            return Err(Errno::Einval);
        }
        if is_overlay_dir(ctx.kernel, &src_target) {
            return Err(Errno::Einval);
        }
        let src_pos = Pos::new(ctx, offset_ptr, src_off)?;
        let dst_pos = dst.file().map(|(_, o)| Pos::File(o));
        let want = usize::try_from(count.min(SENDFILE_MAX)).unwrap_or(CHUNK);
        Ok(Plan { src, src_target, src_pos, dst, dst_pos, want, sendfile: true })
    })();
    match plan {
        Ok(p) => run(ctx, &p),
        Err(e) => finish(ctx, Err(e)),
    }
}

/// `copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)` between two files, on one
/// filesystem or across two (as Linux before 5.19 allowed). Linux's checks, in its order:
/// `flags` (`EINVAL`), a directory (`EISDIR`), anything not a file (`EINVAL`), access modes or
/// an `O_APPEND` destination (`EBADF`), a negative offset or overlapping ranges in one file
/// (`EINVAL`).
pub fn sys_copy_file_range(
    ctx: &mut SyscallCtx<'_>,
    fd_in: i32,
    off_in_ptr: u64,
    fd_out: i32,
    off_out_ptr: u64,
    len: u64,
    flags: i32,
) -> SyscallOutcome {
    let plan = (|| {
        if flags != 0 {
            return Err(Errno::Einval);
        }
        let (src, dst) = (Side::lookup(ctx.kernel, fd_in)?, Side::lookup(ctx.kernel, fd_out)?);
        let ((src_target, src_off), (dst_target, dst_off)) = match (src.file(), dst.file()) {
            (Some((st, so)), Some((dt, d_off))) => ((st.clone(), so), (dt.clone(), d_off)),
            _ => return Err(Errno::Einval),
        };
        if is_overlay_dir(ctx.kernel, &src_target) || is_overlay_dir(ctx.kernel, &dst_target) {
            return Err(Errno::Eisdir);
        }
        if !src.readable() || !dst.writable() || dst.flags & O_APPEND != 0 {
            return Err(Errno::Ebadf);
        }
        let src_pos = Pos::new(ctx, off_in_ptr, src_off)?;
        let dst_pos = Pos::new(ctx, off_out_ptr, dst_off)?;
        let want = len.min(SENDFILE_MAX);
        let (a, b) = (src_pos.at(), dst_pos.at());
        let same_file = match (&src_target, &dst_target) {
            (VfsFileTarget::Inode { ino: x, .. }, VfsFileTarget::Inode { ino: y, .. }) => x == y,
            (VfsFileTarget::Path(x), VfsFileTarget::Path(y)) => x == y,
            _ => false,
        };
        if same_file && b < a.saturating_add(want) && a < b.saturating_add(want) {
            return Err(Errno::Einval);
        }
        let want = usize::try_from(want).unwrap_or(CHUNK);
        Ok(Plan { src, src_target, src_pos, dst, dst_pos: Some(dst_pos), want, sendfile: false })
    })();
    match plan {
        Ok(p) => run(ctx, &p),
        Err(e) => finish(ctx, Err(e)),
    }
}
