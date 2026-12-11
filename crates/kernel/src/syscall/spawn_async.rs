//! Asynchronous host bind-mount resolution for `execve` and `SYS_spawn` (`docs/abi.md` §9).
//!
//! Snapshots all guest arguments, attributes, and `SYS_spawn` file actions on initial entry so
//! re-entries after `SyscallOutcome::Block` never re-read guest memory or mutate the parent's
//! `fds`/`cwd` (preventing TOCTOU races in multi-threaded processes).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::image::ImageFormat;
use wasmos_abi::spawn::SpawnAction;

use super::dso_preload::{DsoPreloadState, step_dso_preload};
use super::fs_async::{AsyncFsStep, dispatch_path_str};
use super::process::spawn_exec::read_exec_args;
use super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use super::spawn_actions::{SpawnActionStep, build_initial_spawn_draft, step_spawn_action};
use crate::budget::SharedBudgetGuard;
use crate::fd::FdEntry;
use crate::signal::SignalActions;
use crate::state::{ExecRequest, KernelState, SpawnPgid, SpawnRequest, SpawnSid};
use crate::vfs::HostFsResult;

const MAX_SHEBANG_DEPTH: usize = 4;
const WASM_V1_HEADER: &[u8; 8] = b"\0asm\x01\0\0\0";

/// Cached spawn attributes evaluated atomically on initial `SYS_spawn` entry.
pub struct CachedSpawnAttrs {
    pub sid: SpawnSid,
    pub pgid: SpawnPgid,
    pub sig_actions: SignalActions,
    pub sig_blocked: u64,
    pub umask: u32,
    pub rlimits: crate::rlimit::Rlimits,
    pub fd_limit: i32,
    /// Pty slave a file action opened that becomes the new session's controlling terminal.
    pub ctty: Option<u32>,
}

/// Snapshotted `SpawnAction` with its C-string path pre-copied on initial `SYS_spawn` entry.
#[derive(Clone)]
pub struct SnapSpawnAction {
    pub act: SpawnAction,
    pub path: Option<String>,
}

/// In-progress `SYS_spawn` or `execve` draft preserved across `SyscallOutcome::Block` re-entries.
pub struct PendingSpawnDraft {
    pub raw_path: String,
    pub argv: Vec<String>,
    pub env_vars: Vec<String>,
    pub actions: Vec<SnapSpawnAction>,
    pub attrs: Option<CachedSpawnAttrs>,
    pub fds: BTreeMap<i32, FdEntry>,
    pub cwd: String,
    pub next_action: usize,
    pub actions_done: bool,
    pub shebang: Option<(String, Vec<String>, usize)>,
    pub dso_preload: Option<(ExecRequest, DsoPreloadState)>,
}

impl KernelState {
    pub fn clear_spawn_draft(&mut self, tid: i32) {
        if let Some(t) = self.threads.get_mut(&tid) {
            t.dlopen_draft = None;
            if let Some(draft) = t.spawn_draft.take() {
                self.release_fd_table(draft.fds);
            }
        }
    }
}

fn parse_shebang_step(
    norm: String,
    bytes: &[u8],
    cur_argv: &[String],
) -> Result<(String, Vec<String>), Errno> {
    let Some(rest) = bytes.strip_prefix(b"#!") else {
        return Err(Errno::Enoexec);
    };
    let line_end = rest
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(rest.len());
    let line = String::from_utf8_lossy(rest.get(..line_end).unwrap_or(&[]))
        .trim()
        .to_string();
    let mut parts = line.splitn(2, char::is_whitespace);
    let interp = parts.next().unwrap_or("").trim();
    if interp.is_empty() {
        return Err(Errno::Enoexec);
    }
    let mut next_argv = vec![interp.to_string()];
    if let Some(arg) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
        next_argv.push(arg.to_string());
    }
    next_argv.push(norm);
    if let Some(tail) = cur_argv.get(1..) {
        next_argv.extend_from_slice(tail);
    }
    Ok((interp.to_string(), next_argv))
}

/// Resolves an executable or `#!` chain asynchronously when any hop touches a host bind mount.
fn resolve_exec_image_step(
    ctx: &mut SyscallCtx<'_>,
    cwd: &str,
    raw_path: &str,
    argv: Vec<String>,
    env_vars: Vec<String>,
) -> AsyncFsStep<ExecRequest> {
    if raw_path == "/proc/self/exe" {
        let charge = match ctx.kernel.charge_process(&argv, &env_vars) {
            Ok(charge) => Some(charge),
            Err(e) => return AsyncFsStep::Ready(Err(e)),
        };
        return AsyncFsStep::Ready(ctx.kernel.active_proc().map(|p| ExecRequest {
            exe_path: p.exe_path.clone(),
            cwd: cwd.to_string(),
            wasm_bytes: Arc::clone(&p.wasm_bytes),
            wasm_budget: p.wasm_budget.clone(),
            argv,
            env: env_vars,
            preloaded_dsos: BTreeMap::new(),
            charge,
        }));
    }

    let (mut cur_path, mut cur_argv, mut depth) = ctx
        .kernel
        .threads
        .get_mut(&ctx.tid)
        .and_then(|t| t.spawn_draft.as_mut())
        .and_then(|d| d.shebang.take())
        .unwrap_or_else(|| {
            let init_argv = if argv.is_empty() {
                vec![raw_path.to_string()]
            } else {
                argv
            };
            (raw_path.to_string(), init_argv, 0_usize)
        });

    while depth < MAX_SHEBANG_DEPTH {
        let step = dispatch_path_str(
            ctx,
            cwd,
            &cur_path,
            true,
            |binds, norm| {
                let (data, guard) = binds.read_path_all_budgeted(&norm)?;
                Ok(HostFsResult::ReadShared {
                    norm_path: norm,
                    bytes: Arc::from(data),
                    _guard: Some(guard),
                })
            },
            |c, norm, view| {
                if let Some(target_fd) = super::fs::parse_proc_self_fd(&norm, view.current_pid) {
                    let ofd_id = c
                        .kernel
                        .active_proc()?
                        .fds
                        .get(&target_fd)
                        .ok_or(Errno::Ebadf)?
                        .ofd_id;
                    let target = c
                        .kernel
                        .open_files
                        .get(&ofd_id)
                        .ok_or(Errno::Ebadf)?
                        .kind
                        .clone();
                    if let crate::fd::OpenFileKind::VfsFile {
                        target: crate::fd::VfsFileTarget::Inode { ino, dentry },
                        ..
                    } = target
                    {
                        let st = c.kernel.vfs.stat_inode(ino)?;
                        if (st.mode & wasmos_abi::linux::S_IFMT) != wasmos_abi::linux::S_IFREG
                            || (st.mode & 0o111) == 0
                        {
                            return Err(Errno::Eacces);
                        }
                        let bytes = c.kernel.vfs.read_inode_shared(ino)?;
                        let display = c.kernel.vfs.dentry_display_path(dentry);
                        return Ok(HostFsResult::ReadShared {
                            norm_path: display,
                            bytes,
                            _guard: None,
                        });
                    }
                }
                let bytes = c.kernel.vfs.read_shared(&norm, view)?;
                c.kernel.vfs.touch_path_atime(&norm);
                Ok(HostFsResult::ReadShared {
                    norm_path: norm,
                    bytes,
                    _guard: None,
                })
            },
        );
        let (norm, bytes, guard_opt) = match step {
            AsyncFsStep::Blocked => {
                if let Some(d) = ctx
                    .kernel
                    .threads
                    .get_mut(&ctx.tid)
                    .and_then(|t| t.spawn_draft.as_mut())
                {
                    d.shebang = Some((cur_path, cur_argv, depth));
                }
                return AsyncFsStep::Blocked;
            }
            AsyncFsStep::Ready(Ok(HostFsResult::ReadShared {
                norm_path,
                bytes,
                _guard,
            })) => (norm_path, bytes, _guard),
            AsyncFsStep::Ready(Ok(_)) => return AsyncFsStep::Ready(Err(Errno::Eio)),
            AsyncFsStep::Ready(Err(e)) => {
                let mapped = if e == Errno::Eisdir { Errno::Eacces } else { e };
                return AsyncFsStep::Ready(Err(mapped));
            }
        };

        if let Some(format) = ImageFormat::sniff(&bytes) {
            if format == ImageFormat::Wasm && !bytes.starts_with(WASM_V1_HEADER) {
                return AsyncFsStep::Ready(Err(Errno::Enoexec));
            }
            let charge = match ctx.kernel.charge_process(&cur_argv, &env_vars) {
                Ok(charge) => Some(charge),
                Err(e) => return AsyncFsStep::Ready(Err(e)),
            };
            return AsyncFsStep::Ready(Ok(ExecRequest {
                exe_path: norm,
                cwd: cwd.to_string(),
                wasm_bytes: bytes,
                wasm_budget: guard_opt.map(|g| SharedBudgetGuard(Arc::new(g))),
                argv: cur_argv,
                env: env_vars,
                preloaded_dsos: BTreeMap::new(),
                charge,
            }));
        }
        match parse_shebang_step(norm, &bytes, &cur_argv) {
            Ok((next_path, next_argv)) => {
                cur_path = next_path;
                cur_argv = next_argv;
                depth = depth.saturating_add(1);
            }
            Err(e) => return AsyncFsStep::Ready(Err(e)),
        }
    }
    AsyncFsStep::Ready(Err(Errno::Eloop))
}

fn resolve_draft_image_and_dsos(ctx: &mut SyscallCtx<'_>) -> AsyncFsStep<ExecRequest> {
    let existing = ctx
        .kernel
        .threads
        .get_mut(&ctx.tid)
        .and_then(|t| t.spawn_draft.as_mut())
        .and_then(|d| d.dso_preload.take());
    if let Some((mut req, mut st)) = existing {
        return match step_dso_preload(ctx, &mut st) {
            AsyncFsStep::Blocked => {
                if let Some(d) = ctx
                    .kernel
                    .threads
                    .get_mut(&ctx.tid)
                    .and_then(|t| t.spawn_draft.as_mut())
                {
                    d.dso_preload = Some((req, st));
                }
                AsyncFsStep::Blocked
            }
            AsyncFsStep::Ready(_) => {
                req.preloaded_dsos = st.cache;
                AsyncFsStep::Ready(Ok(req))
            }
        };
    }

    let Some((cwd, raw_path, argv, env_vars)) = ctx
        .kernel
        .threads
        .get(&ctx.tid)
        .and_then(|t| t.spawn_draft.as_ref())
        .map(|d| (d.cwd.clone(), d.raw_path.clone(), d.argv.clone(), d.env_vars.clone()))
    else {
        return AsyncFsStep::Ready(Err(Errno::Esrch));
    };

    let mut req = match resolve_exec_image_step(ctx, &cwd, &raw_path, argv, env_vars) {
        AsyncFsStep::Blocked => return AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Err(e)) => return AsyncFsStep::Ready(Err(e)),
        AsyncFsStep::Ready(Ok(r)) => r,
    };
    if let Some(mut st) = DsoPreloadState::for_exec(&cwd, &req) {
        match step_dso_preload(ctx, &mut st) {
            AsyncFsStep::Blocked => {
                if let Some(d) = ctx
                    .kernel
                    .threads
                    .get_mut(&ctx.tid)
                    .and_then(|t| t.spawn_draft.as_mut())
                {
                    d.dso_preload = Some((req, st));
                }
                return AsyncFsStep::Blocked;
            }
            AsyncFsStep::Ready(_) => req.preloaded_dsos = st.cache,
        }
    }
    AsyncFsStep::Ready(Ok(req))
}

pub fn sys_execve_async(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> SyscallOutcome {
    let has_draft = ctx
        .kernel
        .threads
        .get(&ctx.tid)
        .is_some_and(|t| t.spawn_draft.is_some());
    if !has_draft {
        let cwd = match ctx.kernel.active_proc() {
            Ok(p) => p.cwd.clone(),
            Err(e) => return SyscallOutcome::err(e),
        };
        let (raw_path, argv, env_vars) = match read_exec_args(ctx, path_ptr, argv_ptr, envp_ptr) {
            Ok(t) => t,
            Err(e) => return SyscallOutcome::err(e),
        };
        if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
            t.spawn_draft = Some(Box::new(PendingSpawnDraft {
                raw_path,
                argv,
                env_vars,
                actions: Vec::new(),
                attrs: None,
                fds: BTreeMap::new(),
                cwd,
                next_action: 0,
                actions_done: true,
                shebang: None,
                dso_preload: None,
            }));
        }
    }

    match resolve_draft_image_and_dsos(ctx) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(req)) => {
            ctx.kernel.clear_spawn_draft(ctx.tid);
            SyscallOutcome::Control(SyscallControl::Exec(Box::new(req)))
        }
        AsyncFsStep::Ready(Err(e)) => {
            ctx.kernel.clear_spawn_draft(ctx.tid);
            SyscallOutcome::err(e)
        }
    }
}

/// Async-capable `SYS_spawn` implementation safe for multi-threaded parent processes.
pub fn sys_spawn_async(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> SyscallOutcome {
    let mut draft = if let Some(existing) = ctx
        .kernel
        .threads
        .get_mut(&ctx.tid)
        .and_then(|t| t.spawn_draft.take())
    {
        existing
    } else {
        match build_initial_spawn_draft(ctx, path_ptr, argv_ptr, envp_ptr, args_ptr) {
            Ok(d) => d,
            Err(e) => return SyscallOutcome::err(e),
        }
    };

    let Some(fd_limit_and_umask) = draft.attrs.as_ref().map(|a| (a.fd_limit, a.umask)) else {
        ctx.kernel.release_fd_table(draft.fds);
        return SyscallOutcome::err(Errno::Eio);
    };
    let (fd_limit, umask) = fd_limit_and_umask;

    if !draft.actions_done {
        while let Some(snap) = draft.actions.get(draft.next_action).cloned() {
            match step_spawn_action(ctx, &mut draft, &snap, fd_limit, umask) {
                SpawnActionStep::Blocked => {
                    if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
                        t.spawn_draft = Some(draft);
                    }
                    return SyscallOutcome::Block;
                }
                SpawnActionStep::Interrupted(out) => {
                    if out == SyscallOutcome::Block {
                        if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
                            t.spawn_draft = Some(draft);
                        }
                    } else {
                        ctx.kernel.release_fd_table(draft.fds);
                    }
                    return out;
                }
                SpawnActionStep::Ready(Ok(())) => {
                    draft.next_action = draft.next_action.saturating_add(1);
                }
                SpawnActionStep::Ready(Err(e)) => {
                    ctx.kernel.release_fd_table(draft.fds);
                    return SyscallOutcome::err(e);
                }
            }
        }
        let cloexec: Vec<i32> = draft
            .fds
            .iter()
            .filter(|(_, e)| e.cloexec)
            .map(|(&fd, _)| fd)
            .collect();
        for fd in cloexec {
            if let Some(entry) = draft.fds.remove(&fd) {
                ctx.kernel.release_ofd(entry.ofd_id);
            }
        }
        draft.actions_done = true;
    }

    if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
        t.spawn_draft = Some(draft);
    }
    match resolve_draft_image_and_dsos(ctx) {
        AsyncFsStep::Blocked => SyscallOutcome::Block,
        AsyncFsStep::Ready(Ok(image)) => {
            let Some(mut done_draft) = ctx
                .kernel
                .threads
                .get_mut(&ctx.tid)
                .and_then(|t| t.spawn_draft.take())
            else {
                return SyscallOutcome::err(Errno::Eio);
            };
            let Some(attrs) = done_draft.attrs.take() else {
                ctx.kernel.release_fd_table(done_draft.fds);
                return SyscallOutcome::err(Errno::Eio);
            };
            SyscallOutcome::Control(SyscallControl::Spawn(Box::new(SpawnRequest {
                image,
                fds: done_draft.fds,
                rlimits: attrs.rlimits,
                cwd: done_draft.cwd,
                umask: attrs.umask,
                sig_actions: attrs.sig_actions,
                sig_blocked: attrs.sig_blocked,
                pgid: attrs.pgid,
                sid: attrs.sid,
                ctty: attrs.ctty,
            })))
        }
        AsyncFsStep::Ready(Err(e)) => {
            ctx.kernel.clear_spawn_draft(ctx.tid);
            SyscallOutcome::err(e)
        }
    }
}
