//! Two-path async dispatch (`renameat`, `linkat`) supporting single-hop `(Bind, Bind)` execution,
//! multi-hop `..` / symlink mount escapes without phase collisions, and cross-mount `EPERM` / `EXDEV`.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

use super::{AsyncFsStep, poll_pending_fs_op, run_host_fs_op};
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::{
    BindPathPlan, BindTable, BindWalkResult, HostFsResult, PathPlan, ProcFs, ResolvedTargetPath,
    SysFs,
};

fn spawn_single_bind_target(
    ctx: &mut SyscallCtx<'_>,
    bp: BindPathPlan,
    first_done: Option<ResolvedTargetPath>,
    second_plan: Option<PathPlan>,
) -> AsyncFsStep<HostFsResult> {
    let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
        return AsyncFsStep::Ready(Err(Errno::Enoent));
    };
    run_host_fs_op(ctx, move || match binds.resolve_plan(&bp)? {
        BindWalkResult::InBind(norm) => match (first_done, second_plan) {
            (Some(old), None) => Ok(HostFsResult::TwoPathDone {
                old,
                new: ResolvedTargetPath::Bind(norm),
            }),
            (None, Some(PathPlan::Local(new_local))) => Ok(HostFsResult::TwoPathDone {
                old: ResolvedTargetPath::Bind(norm),
                new: ResolvedTargetPath::Local(new_local),
            }),
            (None, Some(PathPlan::Bind(n_bp))) => match binds.resolve_plan(&n_bp)? {
                BindWalkResult::InBind(n_norm) => Ok(HostFsResult::TwoPathDone {
                    old: ResolvedTargetPath::Bind(norm),
                    new: ResolvedTargetPath::Bind(n_norm),
                }),
                BindWalkResult::Escaped {
                    cur,
                    remaining,
                    follow_last,
                    symlinks_used,
                } => Ok(HostFsResult::TwoPathStep {
                    first_done: Some(ResolvedTargetPath::Bind(norm)),
                    second_plan: None,
                    cur,
                    remaining,
                    follow_last,
                    symlinks_used,
                }),
            },
            _ => Err(Errno::Eio),
        },
        BindWalkResult::Escaped {
            cur,
            remaining,
            follow_last,
            symlinks_used,
        } => Ok(HostFsResult::TwoPathStep {
            first_done,
            second_plan,
            cur,
            remaining,
            follow_last,
            symlinks_used,
        }),
    })
}

fn finish_resolved_pair<B, L>(
    ctx: &mut SyscallCtx<'_>,
    is_rename: bool,
    old: ResolvedTargetPath,
    new: ResolvedTargetPath,
    bind_op: B,
    local_op: L,
) -> SyscallOutcome
where
    B: Fn(&BindTable, &str, &str) -> Result<(), Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, &str, &str) -> Result<i64, Errno>,
{
    match (old, new) {
        (ResolvedTargetPath::Local(o), ResolvedTargetPath::Local(n)) => local_op(ctx, &o, &n).into(),
        (ResolvedTargetPath::Bind(o), ResolvedTargetPath::Bind(n)) => {
            let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
                return SyscallOutcome::err(Errno::Enoent);
            };
            match run_host_fs_op(ctx, move || {
                bind_op(&binds, &o, &n)?;
                Ok(HostFsResult::Unit)
            }) {
                AsyncFsStep::Blocked => SyscallOutcome::Block,
                AsyncFsStep::Ready(Ok(_)) => SyscallOutcome::ok(0),
                AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
            }
        }
        (ResolvedTargetPath::Bind(b), ResolvedTargetPath::Local(l))
        | (ResolvedTargetPath::Local(l), ResolvedTargetPath::Bind(b)) => {
            if l == "/" || ProcFs::is_proc_path(&l) || SysFs::is_sys_path(&l) {
                return SyscallOutcome::err(Errno::Eperm);
            }
            if is_rename
                && (ctx.kernel.vfs.is_bind_mount_or_ancestor(&l)
                    || ctx.kernel.vfs.is_bind_mount_or_ancestor(&b))
            {
                return SyscallOutcome::err(Errno::Eperm);
            }
            if !is_rename
                && (ctx.kernel.vfs.is_bind_mount_root(&l)
                    || ctx.kernel.vfs.is_bind_mount_root(&b))
            {
                return SyscallOutcome::err(Errno::Eperm);
            }
            SyscallOutcome::err(Errno::Exdev)
        }
    }
}

fn drive_two_path_result<B, L>(
    ctx: &mut SyscallCtx<'_>,
    is_rename: bool,
    mut res: HostFsResult,
    bind_op: B,
    local_op: L,
) -> SyscallOutcome
where
    B: Fn(&BindTable, &str, &str) -> Result<(), Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, &str, &str) -> Result<i64, Errno>,
{
    loop {
        match res {
            HostFsResult::Unit => return SyscallOutcome::ok(0),
            HostFsResult::TwoPathDone { old, new } => {
                return finish_resolved_pair(ctx, is_rename, old, new, bind_op, local_op);
            }
            HostFsResult::TwoPathStep {
                first_done,
                second_plan,
                cur,
                remaining,
                follow_last,
                symlinks_used,
            } => {
                let view = ctx.kernel.build_proc_view();
                let next_plan = match ctx.kernel.vfs.plan_walk_segments(
                    &cur,
                    &remaining,
                    follow_last,
                    &view,
                    symlinks_used,
                ) {
                    Ok(p) => p,
                    Err(e) => return SyscallOutcome::err(e),
                };
                let step = match (first_done, next_plan, second_plan) {
                    (None, PathPlan::Bind(o_bp), sec) => {
                        spawn_single_bind_target(ctx, o_bp, None, sec)
                    }
                    (None, PathPlan::Local(o_norm), Some(PathPlan::Local(n_norm))) => {
                        AsyncFsStep::Ready(Ok(HostFsResult::TwoPathDone {
                            old: ResolvedTargetPath::Local(o_norm),
                            new: ResolvedTargetPath::Local(n_norm),
                        }))
                    }
                    (None, PathPlan::Local(o_norm), Some(PathPlan::Bind(n_bp))) => {
                        spawn_single_bind_target(
                            ctx,
                            n_bp,
                            Some(ResolvedTargetPath::Local(o_norm)),
                            None,
                        )
                    }
                    (Some(old), PathPlan::Local(n_norm), _) => {
                        AsyncFsStep::Ready(Ok(HostFsResult::TwoPathDone {
                            old,
                            new: ResolvedTargetPath::Local(n_norm),
                        }))
                    }
                    (Some(old), PathPlan::Bind(n_bp), _) => {
                        spawn_single_bind_target(ctx, n_bp, Some(old), None)
                    }
                    _ => return SyscallOutcome::err(Errno::Eio),
                };
                match step {
                    AsyncFsStep::Blocked => return SyscallOutcome::Block,
                    AsyncFsStep::Ready(Ok(next_res)) => res = next_res,
                    AsyncFsStep::Ready(Err(e)) => return SyscallOutcome::err(e),
                }
            }
            _ => return SyscallOutcome::err(Errno::Eio),
        }
    }
}

/// Dispatches a two-path bind/local operation (`renameat`, `linkat`), running pure `(Bind, Bind)`
/// calls in a single off-thread step while handling arbitrary `..` / symlink escapes cleanly.
pub fn dispatch_two_path_at<O, N, B, L>(
    ctx: &mut SyscallCtx<'_>,
    is_rename: bool,
    plan_old: O,
    plan_new: N,
    bind_op: B,
    local_op: L,
) -> SyscallOutcome
where
    O: FnOnce(&mut SyscallCtx<'_>) -> Result<PathPlan, Errno>,
    N: FnOnce(&mut SyscallCtx<'_>) -> Result<PathPlan, Errno>,
    B: Fn(&BindTable, &str, &str) -> Result<(), Errno> + Clone + Send + 'static,
    L: FnOnce(&mut SyscallCtx<'_>, &str, &str) -> Result<i64, Errno>,
{
    if let Some(step) = poll_pending_fs_op(ctx) {
        return match step {
            AsyncFsStep::Blocked => SyscallOutcome::Block,
            AsyncFsStep::Ready(Ok(res)) => {
                drive_two_path_result(ctx, is_rename, res, bind_op, local_op)
            }
            AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
        };
    }

    let old_plan = match plan_old(ctx) {
        Ok(p) => p,
        Err(e) => return SyscallOutcome::err(e),
    };
    let new_plan = match plan_new(ctx) {
        Ok(p) => p,
        Err(e) => return SyscallOutcome::err(e),
    };

    let step = match (old_plan, new_plan) {
        (PathPlan::Local(o), PathPlan::Local(n)) => return local_op(ctx, &o, &n).into(),
        (PathPlan::Bind(o_bp), PathPlan::Bind(n_bp)) => {
            let Some(binds) = ctx.kernel.vfs.bind_snapshot() else {
                return SyscallOutcome::err(Errno::Enoent);
            };
            let bop = bind_op.clone();
            run_host_fs_op(ctx, move || match binds.resolve_plan(&o_bp)? {
                BindWalkResult::Escaped {
                    cur,
                    remaining,
                    follow_last,
                    symlinks_used,
                } => Ok(HostFsResult::TwoPathStep {
                    first_done: None,
                    second_plan: Some(PathPlan::Bind(n_bp)),
                    cur,
                    remaining,
                    follow_last,
                    symlinks_used,
                }),
                BindWalkResult::InBind(o_norm) => match binds.resolve_plan(&n_bp)? {
                    BindWalkResult::Escaped {
                        cur,
                        remaining,
                        follow_last,
                        symlinks_used,
                    } => Ok(HostFsResult::TwoPathStep {
                        first_done: Some(ResolvedTargetPath::Bind(o_norm)),
                        second_plan: None,
                        cur,
                        remaining,
                        follow_last,
                        symlinks_used,
                    }),
                    BindWalkResult::InBind(n_norm) => {
                        bop(&binds, &o_norm, &n_norm)?;
                        Ok(HostFsResult::Unit)
                    }
                },
            })
        }
        (PathPlan::Bind(o_bp), PathPlan::Local(n_norm)) => {
            spawn_single_bind_target(ctx, o_bp, None, Some(PathPlan::Local(n_norm)))
        }
        (PathPlan::Local(o_norm), PathPlan::Bind(n_bp)) => {
            spawn_single_bind_target(ctx, n_bp, Some(ResolvedTargetPath::Local(o_norm)), None)
        }
    };

    match step {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(res)) => {
            drive_two_path_result(ctx, is_rename, res, bind_op, local_op)
        }
        AsyncFsStep::Ready(Err(e)) => SyscallOutcome::err(e),
    }
}
