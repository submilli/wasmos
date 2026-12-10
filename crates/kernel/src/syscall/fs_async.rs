//! Shared async dispatch helpers for host bind-mount filesystem syscalls.
//!
//! Offloads `BindTable` / `HostFs` work to Tokio's blocking thread pool outside `os.lock_kernel()`
//! using `SyscallOutcome::Block` + `WaitQueue`, pinning open file descriptions across suspensions,
//! and falling back synchronously when running outside Tokio (`SyscallHarness` unit tests).

#![forbid(unsafe_code)]

#[path = "fs_async_io.rs"]
mod io_ops;
#[path = "fs_async_two.rs"]
mod two_path;
pub use self::io_ops::{
    BIND_IO_CHUNK_CAP, dispatch_bind_read_at, dispatch_bind_read_at_guarded, dispatch_bind_stat,
    dispatch_bind_unit, dispatch_bind_write_chunk, dispatch_bind_write_iov_append,
};
pub(crate) use self::io_ops::write_bind;
pub use self::two_path::dispatch_two_path_at;

use std::sync::{Arc, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::POLLIN;

use super::resolve_dirfd_base;
use super::seam::{SyscallCtx, SyscallOutcome};
use crate::event::WaitQueue;
use crate::fd::OpenFileKind;
use crate::inotify::hooks::FsChange;
use crate::sched::ThreadState;
use crate::state::KernelState;
use crate::vfs::{
    BindTable, BindWalkResult, HostFsResult, OpDoneSignal, PathPlan, PendingFsOp, ProcView,
};

/// Outcome of polling or submitting an off-thread host bind-mount operation.
pub enum AsyncFsStep<T> {
    Ready(Result<T, Errno>),
    Blocked,
}

/// Resolves `(ofd_id, kind, status_flags)` using `tid`'s pinned OFD when resuming an async op,
/// or looking up `fd` in `active_proc().fds` on initial entry.
pub fn lookup_or_pinned_ofd(
    k: &KernelState,
    tid: i32,
    fd: i32,
) -> Result<(u64, OpenFileKind, i32), Errno> {
    let ofd_id = match k.fs_async.pinned_ofd(tid) {
        Some(id) => id,
        None => k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id,
    };
    let ofd = k.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
    Ok((ofd_id, ofd.kind.clone(), ofd.status_flags))
}

/// Like [`lookup_or_pinned_ofd`], additionally cloning the open file description's [`WaitQueue`].
pub fn lookup_or_pinned_ofd_with_wq(
    k: &KernelState,
    tid: i32,
    fd: i32,
) -> Result<(u64, OpenFileKind, i32, WaitQueue), Errno> {
    let ofd_id = match k.fs_async.pinned_ofd(tid) {
        Some(id) => id,
        None => k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id,
    };
    let ofd = k.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
    Ok((ofd_id, ofd.kind.clone(), ofd.status_flags, ofd.wq.clone()))
}

/// Acquires the per-OFD cursor lock (`f_pos_lock`) for `ofd_id` and pins `ofd_id` for `ctx.tid`.
pub fn acquire_ofd_pos(ctx: &mut SyscallCtx<'_>, ofd_id: u64) -> Result<(), SyscallOutcome> {
    ctx.kernel.pin_fs_ofd(ctx.tid, ofd_id);
    let wait_wq = {
        let Some(ofd) = ctx.kernel.open_files.get_mut(&ofd_id) else {
            return Err(SyscallOutcome::err(Errno::Ebadf));
        };
        match ofd.pos_owner {
            None => {
                ofd.pos_owner = Some(ctx.tid);
                None
            }
            Some(owner) if owner == ctx.tid => None,
            Some(_) => Some(ofd.pos_wq.clone()),
        }
    };
    if let Some(wq) = wait_wq {
        ctx.kernel.block_thread(ctx.tid, &[(wq, POLLIN)], None);
        return Err(SyscallOutcome::Block);
    }
    Ok(())
}

struct PanicWakeGuard {
    slot: Arc<Mutex<Option<Result<HostFsResult, Errno>>>>,
    wq: WaitQueue,
    done: OpDoneSignal,
    armed: bool,
}

impl Drop for PanicWakeGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut g) = self.slot.lock() {
                if g.is_none() {
                    *g = Some(Err(Errno::Eio));
                }
            }
            self.done.signal();
            self.wq.notify(POLLIN);
        }
    }
}

/// Polls an existing pending host-FS op for `ctx.tid`, or spawns `work` on Tokio's blocking pool
/// (retaining `pin_ofd` if `Some` so concurrent `close`/`dup2` cannot invalidate or swap the OFD).
pub fn run_host_fs_op_pinned(
    ctx: &mut SyscallCtx<'_>,
    pin_ofd: Option<u64>,
    work: impl FnOnce() -> Result<HostFsResult, Errno> + Send + 'static,
) -> AsyncFsStep<HostFsResult> {
    let tid = ctx.tid;
    if let Some((wq, slot)) = ctx.kernel.fs_async.peek_op(tid) {
        ctx.kernel.block_thread(tid, &[(wq, POLLIN)], None);
        if let Some(res) = slot.lock().ok().and_then(|mut g| g.take()) {
            ctx.kernel.cleanup_thread_wait(tid);
            if let Some(t) = ctx.kernel.threads.get_mut(&tid) {
                t.state = ThreadState::Running;
            }
            ctx.kernel.fs_async.remove_pending(tid);
            ctx.kernel.apply_bind_moves();
            return AsyncFsStep::Ready(res);
        }
        return AsyncFsStep::Blocked;
    }

    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        let res = work();
        ctx.kernel.apply_bind_moves();
        return AsyncFsStep::Ready(res);
    };

    if let Some(ofd_id) = pin_ofd {
        ctx.kernel.pin_fs_ofd(tid, ofd_id);
    }
    let wq = WaitQueue::with_wake_queue(ctx.kernel.fs_async.wake_queue().clone());
    let slot = Arc::new(Mutex::new(None));
    let done = OpDoneSignal::new();
    ctx.kernel.block_thread(tid, &[(wq.clone(), POLLIN)], None);
    ctx.kernel.fs_async.insert_op(
        tid,
        PendingFsOp {
            wq: wq.clone(),
            slot: Arc::clone(&slot),
            done: done.clone(),
        },
    );
    rt.spawn_blocking(move || {
        let mut wake_guard = PanicWakeGuard {
            slot: Arc::clone(&slot),
            wq: wq.clone(),
            done: done.clone(),
            armed: true,
        };
        let res = work();
        if let Ok(mut g) = slot.lock() {
            *g = Some(res);
        }
        done.signal();
        wake_guard.armed = false;
        wq.notify(POLLIN);
    });
    AsyncFsStep::Blocked
}

/// Convenience wrapper for path-based host-FS operations without an open FD to pin.
pub fn run_host_fs_op(
    ctx: &mut SyscallCtx<'_>,
    work: impl FnOnce() -> Result<HostFsResult, Errno> + Send + 'static,
) -> AsyncFsStep<HostFsResult> {
    run_host_fs_op_pinned(ctx, None, work)
}

/// Polls an already-pending host-FS op if one is in flight for `ctx.tid`.
pub fn poll_pending_fs_op(ctx: &mut SyscallCtx<'_>) -> Option<AsyncFsStep<HostFsResult>> {
    let tid = ctx.tid;
    let (wq, slot) = ctx.kernel.fs_async.peek_op(tid)?;
    ctx.kernel.block_thread(tid, &[(wq, POLLIN)], None);
    if let Some(res) = slot.lock().ok().and_then(|mut g| g.take()) {
        ctx.kernel.cleanup_thread_wait(tid);
        if let Some(t) = ctx.kernel.threads.get_mut(&tid) {
            t.state = ThreadState::Running;
        }
        ctx.kernel.fs_async.remove_pending(tid);
        ctx.kernel.apply_bind_moves();
        return Some(AsyncFsStep::Ready(res));
    }
    Some(AsyncFsStep::Blocked)
}

/// Plans `(dirfd, path_ptr)` purely in memory on initial entry without calling `HostFs`.
pub fn plan_at_initial(
    ctx: &SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    follow_last: bool,
) -> Result<(PathPlan, ProcView), Errno> {
    plan_at_initial_resolve(ctx, dirfd, path_ptr, follow_last, 0)
}

/// [`plan_at_initial`] under `openat2`'s `RESOLVE_*` flags (`resolve`, 0 for none).
fn plan_at_initial_resolve(
    ctx: &SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    follow_last: bool,
    resolve: u64,
) -> Result<(PathPlan, ProcView), Errno> {
    let raw_path = ctx.mem.read_cstr(path_ptr)?;
    if raw_path.is_empty() {
        return Err(Errno::Enoent);
    }
    if resolve != 0 {
        let base_dir = resolve_dirfd_base(ctx.kernel, dirfd)?;
        let view = ctx.kernel.build_proc_view();
        let plan = ctx.kernel.vfs.plan_resolve_scoped(&base_dir, &raw_path, follow_last, &view, resolve)?;
        return Ok((plan, view));
    }
    let base_dir = if raw_path.starts_with('/') {
        "/".to_string()
    } else {
        resolve_dirfd_base(ctx.kernel, dirfd)?
    };
    let view = ctx.kernel.build_proc_view();
    let plan = ctx
        .kernel
        .vfs
        .plan_resolve_path(&base_dir, &raw_path, follow_last, &view)?;
    Ok((plan, view))
}

fn drive_path_plan<B, L>(
    ctx: &mut SyscallCtx<'_>,
    mut plan: PathPlan,
    mut view: ProcView,
    bind_fn: B,
    local_fn: L,
) -> AsyncFsStep<HostFsResult>
where
    B: Fn(&BindTable, String) -> Result<HostFsResult, Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, String, &ProcView) -> Result<HostFsResult, Errno>,
{
    loop {
        match plan {
            PathPlan::Local(norm) => return AsyncFsStep::Ready(local_fn(ctx, norm, &view)),
            PathPlan::Bind(bp) => {
                let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
                    return AsyncFsStep::Ready(Err(Errno::Enoent));
                };
                let bf = bind_fn.clone();
                let step = run_host_fs_op(ctx, move || match binds.resolve_plan(&bp)? {
                    BindWalkResult::InBind(norm) => bf(&binds, norm),
                    BindWalkResult::Escaped {
                        cur,
                        remaining,
                        follow_last,
                        symlinks_used,
                    } => Ok(HostFsResult::Escaped {
                        cur,
                        remaining,
                        follow_last,
                        symlinks_used,
                    }),
                });
                match step {
                    AsyncFsStep::Blocked => return AsyncFsStep::Blocked,
                    AsyncFsStep::Ready(Err(e)) => return AsyncFsStep::Ready(Err(e)),
                    AsyncFsStep::Ready(Ok(HostFsResult::Escaped {
                        cur,
                        remaining,
                        follow_last: fl,
                        symlinks_used,
                    })) => {
                        view = ctx.kernel.build_proc_view();
                        plan = match ctx
                            .kernel
                            .vfs
                            .plan_walk_segments(&cur, &remaining, fl, &view, symlinks_used)
                        {
                            Ok(p) => p,
                            Err(e) => return AsyncFsStep::Ready(Err(e)),
                        };
                    }
                    AsyncFsStep::Ready(Ok(done)) => return AsyncFsStep::Ready(Ok(done)),
                }
            }
        }
    }
}

fn poll_or_resume_path<B, L>(
    ctx: &mut SyscallCtx<'_>,
    bind_fn: &B,
    local_fn: Option<L>,
) -> Result<Option<AsyncFsStep<HostFsResult>>, L>
where
    B: Fn(&BindTable, String) -> Result<HostFsResult, Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, String, &ProcView) -> Result<HostFsResult, Errno>,
{
    let Some(step) = poll_pending_fs_op(ctx) else {
        return match local_fn {
            Some(lf) => Err(lf),
            None => Ok(None),
        };
    };
    Ok(Some(match step {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
        AsyncFsStep::Ready(Ok(HostFsResult::Escaped {
            cur,
            remaining,
            follow_last,
            symlinks_used,
        })) => {
            let Some(lf) = local_fn else {
                return Ok(Some(AsyncFsStep::Ready(Err(Errno::Eio))));
            };
            let view = ctx.kernel.build_proc_view();
            match ctx
                .kernel
                .vfs
                .plan_walk_segments(&cur, &remaining, follow_last, &view, symlinks_used)
            {
                Ok(next) => drive_path_plan(ctx, next, view, bind_fn.clone(), lf),
                Err(e) => AsyncFsStep::Ready(Err(e)),
            }
        }
        AsyncFsStep::Ready(Ok(done)) => AsyncFsStep::Ready(Ok(done)),
    }))
}

/// Drives a single-path operation starting from `(base_dir, raw_path)` on initial entry,
/// resuming seamlessly across any `BindWalkResult::Escaped` hops without re-reading guest memory.
pub fn dispatch_path_str<B, L>(
    ctx: &mut SyscallCtx<'_>,
    base_dir: &str,
    raw_path: &str,
    follow_last: bool,
    bind_fn: B,
    local_fn: L,
) -> AsyncFsStep<HostFsResult>
where
    B: Fn(&BindTable, String) -> Result<HostFsResult, Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, String, &ProcView) -> Result<HostFsResult, Errno>,
{
    let lf = match poll_or_resume_path(ctx, &bind_fn, Some(local_fn)) {
        Ok(Some(step)) => return step,
        Ok(None) => return AsyncFsStep::Ready(Err(Errno::Eio)),
        Err(lf) => lf,
    };
    let view = ctx.kernel.build_proc_view();
    match ctx
        .kernel
        .vfs
        .plan_resolve_path(base_dir, raw_path, follow_last, &view)
    {
        Ok(plan) => drive_path_plan(ctx, plan, view, bind_fn, lf),
        Err(e) => AsyncFsStep::Ready(Err(e)),
    }
}

/// Drives a single-path `(dirfd, path_ptr)` operation, reading `path_ptr` only on initial entry.
pub fn dispatch_path_at<B, L>(
    ctx: &mut SyscallCtx<'_>,
    dirfd: i32,
    path_ptr: u64,
    follow_last: bool,
    bind_fn: B,
    local_fn: L,
) -> AsyncFsStep<HostFsResult>
where
    B: Fn(&BindTable, String) -> Result<HostFsResult, Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, String, &ProcView) -> Result<HostFsResult, Errno>,
{
    dispatch_path_at_resolve(ctx, (dirfd, path_ptr, 0), follow_last, bind_fn, local_fn)
}

/// [`dispatch_path_at`] for `(dirfd, path_ptr, resolve)`, `resolve` being `openat2`'s
/// `RESOLVE_*` flags. They are read on initial entry only: the walk carries them from there.
pub fn dispatch_path_at_resolve<B, L>(
    ctx: &mut SyscallCtx<'_>,
    (dirfd, path_ptr, resolve): (i32, u64, u64),
    follow_last: bool,
    bind_fn: B,
    local_fn: L,
) -> AsyncFsStep<HostFsResult>
where
    B: Fn(&BindTable, String) -> Result<HostFsResult, Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, String, &ProcView) -> Result<HostFsResult, Errno>,
{
    let lf = match poll_or_resume_path(ctx, &bind_fn, Some(local_fn)) {
        Ok(Some(step)) => return step,
        Ok(None) => return AsyncFsStep::Ready(Err(Errno::Eio)),
        Err(lf) => lf,
    };
    match plan_at_initial_resolve(ctx, dirfd, path_ptr, follow_last, resolve) {
        Ok((plan, view)) => drive_path_plan(ctx, plan, view, bind_fn, lf),
        Err(e) => AsyncFsStep::Ready(Err(e)),
    }
}

/// Runs a unit-returning path op across bind mounts and `OverlayTmpFs` / `ProcFs` / `DevFs`,
/// and reports `change` to inotify once it succeeds.
pub fn dispatch_unit_path_op(
    ctx: &mut SyscallCtx<'_>,
    (dirfd, path_ptr, follow_last): (i32, u64, bool),
    change: FsChange,
    bind_op: impl Fn(&BindTable, &str) -> Result<(), Errno> + Clone + Send + 'static,
    local_op: impl FnOnce(&mut SyscallCtx<'_>, &str, &ProcView) -> Result<i64, Errno>,
) -> SyscallOutcome {
    match dispatch_path_at(
        ctx,
        dirfd,
        path_ptr,
        follow_last,
        move |binds, norm| {
            bind_op(binds, &norm)?;
            Ok(HostFsResult::Resolved(norm))
        },
        |c, norm, view| {
            let pre = matches!(change, FsChange::Delete { .. }).then(|| c.kernel.fsn_capture(&norm)).flatten();
            local_op(c, &norm, view)?;
            c.kernel.fsn_changed(&norm, change, pre);
            Ok(HostFsResult::Unit)
        },
    ) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(done)) => {
            if let HostFsResult::Resolved(norm) = done {
                ctx.kernel.fsn_changed(&norm, change, None);
            }
            SyscallOutcome::ok(0)
        }
        AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
    }
}
