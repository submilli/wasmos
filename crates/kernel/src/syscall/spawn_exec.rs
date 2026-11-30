//! Engine-free `execve` and `SYS_spawn` image resolution and file actions (`docs/abi.md` §9).
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, O_ACCMODE, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDWR, O_TRUNC,
    O_WRONLY, S_IFDIR, S_IFLNK, S_IFMT,
};
use wasmos_abi::spawn::{
    POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSID, POSIX_SPAWN_SETSIGDEF, POSIX_SPAWN_SETSIGMASK,
    SPAWN_ACTION_CHDIR, SPAWN_ACTION_CLOSE, SPAWN_ACTION_DUP2, SPAWN_ACTION_FCHDIR,
    SPAWN_ACTION_OPEN, SpawnAction, SpawnArgs,
};

use crate::syscall::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind};
use crate::signal::{KSigAction, SIGKILL, SIGSTOP, sig_bit};
use crate::state::{ExecRequest, KernelState, SpawnPgid, SpawnRequest, SpawnSid};
use crate::syscall::{resolve_at, resolve_dirfd_base};
use crate::vfs::{CharDevice, ProcView, ResolvedTarget, Vfs};

const MAX_SHEBANG_DEPTH: usize = 4;
const MAX_SPAWN_ARGS_BYTES: u64 = 4096;
const MAX_SPAWN_ACTIONS: u64 = 4096;
const WASM_V1_HEADER: &[u8; 8] = b"\0asm\x01\0\0\0";

/// Resolved executable image: `(normalized_path, final_argv, shared_wasm_bytes)`.
pub type ResolvedExecutable = (String, Vec<String>, Arc<[u8]>);

/// Resolves an executable or `#!` interpreter script in `Vfs` up to `MAX_SHEBANG_DEPTH`.
pub fn resolve_executable_or_shebang(
    vfs: &Vfs,
    cwd: &str,
    raw_path: &str,
    orig_argv: &[String],
    _env: &[String],
    view: &ProcView,
) -> Result<ResolvedExecutable, Errno> {
    let mut cur_path = raw_path.to_string();
    let mut cur_argv: Vec<String> = if orig_argv.is_empty() {
        vec![raw_path.to_string()]
    } else {
        orig_argv.to_vec()
    };

    for _ in 0..MAX_SHEBANG_DEPTH {
        let norm = vfs.resolve_path(cwd, &cur_path, true, view)?;
        let bytes = vfs.read_shared(&norm, view)?;
        if bytes.starts_with(b"\0asm") {
            return Ok((norm, cur_argv, bytes));
        }
        if let Some(rest) = bytes.strip_prefix(b"#!") {
            let line_end = rest.iter().position(|&b| b == b'\n' || b == b'\r').unwrap_or(rest.len());
            let line = String::from_utf8_lossy(rest.get(..line_end).unwrap_or(&[])).trim().to_string();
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
            cur_path = interp.to_string();
            cur_argv = next_argv;
            continue;
        }
        return Err(Errno::Enoexec);
    }
    Err(Errno::Eloop)
}

/// Reads the `path`, `argv`, and `envp` arguments of `execve` and `SYS_spawn`,
/// enforcing the combined 2 MiB `ARG_MAX` and 128 KiB per-argument limits (`docs/abi.md` §4).
pub fn read_exec_args(
    ctx: &SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<(String, Vec<String>, Vec<String>), Errno> {
    let raw_path = ctx.mem.read_cstr(path_ptr)?;
    let mut total_bytes = 0_usize;
    let argv = if argv_ptr == 0 {
        Vec::new()
    } else {
        ctx.mem.read_str_vec_budgeted(argv_ptr, &mut total_bytes)?
    };
    let env_vars = if envp_ptr == 0 {
        Vec::new()
    } else {
        ctx.mem.read_str_vec_budgeted(envp_ptr, &mut total_bytes)?
    };
    Ok((raw_path, argv, env_vars))
}

/// Finds and validates the image that `execve` or `SYS_spawn` loads for `raw_path`.
pub fn resolve_exec_image(
    ctx: &SyscallCtx<'_>,
    cwd: &str,
    raw_path: &str,
    argv: Vec<String>,
    env_vars: Vec<String>,
) -> Result<ExecRequest, Errno> {
    if raw_path == "/proc/self/exe" {
        let p = ctx.kernel.active_proc()?;
        return Ok(ExecRequest {
            exe_path: p.exe_path.clone(),
            wasm_bytes: Arc::clone(&p.wasm_bytes),
            argv,
            env: env_vars,
        });
    }

    let view = ctx.kernel.build_proc_view();
    let resolved_norm = ctx.kernel.vfs.resolve_path(cwd, raw_path, true, &view)?;
    if let Some(wasm_bytes) = ctx.kernel.bin_bytes.get(&resolved_norm).cloned() {
        return Ok(ExecRequest { exe_path: resolved_norm, wasm_bytes, argv, env: env_vars });
    }
    let (exe_path, argv, wasm_bytes) =
        resolve_executable_or_shebang(&ctx.kernel.vfs, cwd, raw_path, &argv, &env_vars, &view)
            .map_err(|e| if e == Errno::Eisdir { Errno::Eacces } else { e })?;
    if !wasm_bytes.starts_with(WASM_V1_HEADER) {
        return Err(Errno::Enoexec);
    }
    Ok(ExecRequest { exe_path, wasm_bytes, argv, env: env_vars })
}

/// `SYS_execve(path, argv, envp)`.
pub fn sys_execve(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> SyscallOutcome {
    let cwd = match ctx.kernel.active_proc() {
        Ok(p) => p.cwd.clone(),
        Err(e) => return SyscallOutcome::err(e),
    };
    let (raw_path, argv, env_vars) = match read_exec_args(ctx, path_ptr, argv_ptr, envp_ptr) {
        Ok(t) => t,
        Err(e) => return SyscallOutcome::err(e),
    };
    let req = match resolve_exec_image(ctx, &cwd, &raw_path, argv, env_vars) {
        Ok(r) => r,
        Err(e) => return SyscallOutcome::err(e),
    };
    SyscallOutcome::Control(SyscallControl::Exec(req))
}

/// `SYS_spawn(path, argv, envp, args)` (`docs/abi.md` §9).
pub fn sys_spawn(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> SyscallOutcome {
    match prepare_spawn(ctx, path_ptr, argv_ptr, envp_ptr, args_ptr) {
        Ok(req) => SyscallOutcome::Control(SyscallControl::Spawn(Box::new(req))),
        Err(e) => SyscallOutcome::err(e),
    }
}

fn read_spawn_args(ctx: &SyscallCtx<'_>, args_ptr: u64) -> Result<SpawnArgs, Errno> {
    if args_ptr == 0 {
        return Ok(SpawnArgs::default());
    }
    let size = ctx.mem.read_u64(args_ptr)?;
    if size < 8 {
        return Err(Errno::Einval);
    }
    if size > MAX_SPAWN_ARGS_BYTES {
        return Err(Errno::E2big);
    }
    SpawnArgs::decode_extensible(&ctx.mem.read_bytes(args_ptr, size)?)
}

fn read_spawn_actions(ctx: &SyscallCtx<'_>, args: &SpawnArgs) -> Result<Vec<SpawnAction>, Errno> {
    if args.actions_len == 0 {
        return Ok(Vec::new());
    }
    if args.actions_len > MAX_SPAWN_ACTIONS {
        return Err(Errno::E2big);
    }
    let entry = u64::try_from(SpawnAction::BYTES).map_err(|_| Errno::Einval)?;
    let count = usize::try_from(args.actions_len).map_err(|_| Errno::E2big)?;
    let mut actions = Vec::with_capacity(count);
    for idx in 0..count {
        let addr = args
            .actions
            .checked_add(u64::try_from(idx).unwrap_or(0).saturating_mul(entry))
            .ok_or(Errno::Efault)?;
        let act = ctx.read_struct::<SpawnAction>(addr)?;
        match act.op {
            SPAWN_ACTION_CLOSE | SPAWN_ACTION_DUP2 | SPAWN_ACTION_OPEN | SPAWN_ACTION_CHDIR
            | SPAWN_ACTION_FCHDIR => actions.push(act),
            _ => return Err(Errno::Einval),
        }
    }
    Ok(actions)
}

/// Validates all `SYS_spawn` arguments, attributes, file actions, and target executable image.
pub fn prepare_spawn(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> Result<SpawnRequest, Errno> {
    let (raw_path, argv, env_vars) = read_exec_args(ctx, path_ptr, argv_ptr, envp_ptr)?;
    let args = read_spawn_args(ctx, args_ptr)?;
    let actions = read_spawn_actions(ctx, &args)?;

    let (sid, pgid, sig_actions, sig_blocked, umask, rlim_nofile) = {
        let parent = ctx.kernel.active_proc()?;
        let parent_blocked = ctx.kernel.active_thread()?.sig_blocked;
        let has = |flag: u64| (args.flags & flag) != 0;
        let sid = if has(POSIX_SPAWN_SETSID) { SpawnSid::New } else { SpawnSid::Session(parent.sid) };
        let pgid = if has(POSIX_SPAWN_SETPGROUP) {
            if args.pgroup < 0 {
                return Err(Errno::Einval);
            }
            if has(POSIX_SPAWN_SETSID) {
                return Err(Errno::Eperm);
            }
            if args.pgroup == 0 {
                SpawnPgid::Own
            } else if ctx.kernel.processes.values().any(|p| p.pgid == args.pgroup && p.sid == parent.sid) {
                SpawnPgid::Group(args.pgroup)
            } else {
                return Err(Errno::Eperm);
            }
        } else if has(POSIX_SPAWN_SETSID) {
            SpawnPgid::Own
        } else {
            SpawnPgid::Group(parent.pgid)
        };
        let mut sig_actions = parent.sig_actions.clone();
        sig_actions.reset_on_exec();
        if has(POSIX_SPAWN_SETSIGDEF) {
            for sig in 1..=64_u8 {
                if (args.sigdefault & sig_bit(sig)) != 0 {
                    let _ = sig_actions.set(sig, KSigAction::default());
                }
            }
        }
        let unblockable = sig_bit(SIGKILL) | sig_bit(SIGSTOP);
        let sig_blocked = if has(POSIX_SPAWN_SETSIGMASK) {
            args.sigmask & !unblockable
        } else {
            parent_blocked
        };
        (sid, pgid, sig_actions, sig_blocked, parent.umask, parent.rlim_nofile)
    };

    let (mut fds, cwd) = run_spawn_actions(ctx, &actions)?;
    let cloexec: Vec<i32> = fds.iter().filter(|(_, e)| e.cloexec).map(|(&fd, _)| fd).collect();
    for fd in cloexec {
        if let Some(entry) = fds.remove(&fd) {
            ctx.kernel.release_ofd(entry.ofd_id);
        }
    }
    let image = match resolve_exec_image(ctx, &cwd, &raw_path, argv, env_vars) {
        Ok(image) => image,
        Err(e) => {
            ctx.kernel.release_fd_table(fds);
            return Err(e);
        }
    };
    Ok(SpawnRequest { image, fds, rlim_nofile, cwd, umask, sig_actions, sig_blocked, pgid, sid })
}

/// Runs `SYS_spawn` file actions on a cloned descriptor table and restores the parent's table/cwd.
pub fn run_spawn_actions(
    ctx: &mut SyscallCtx<'_>,
    actions: &[SpawnAction],
) -> Result<(BTreeMap<i32, FdEntry>, String), Errno> {
    let (saved_fds, saved_cwd) = {
        let p = ctx.kernel.active_proc()?;
        (p.fds.clone(), p.cwd.clone())
    };
    for entry in saved_fds.values() {
        ctx.kernel.retain_ofd(entry.ofd_id);
    }
    let mut result = Ok(());
    for act in actions {
        result = run_spawn_action(ctx, act);
        if result.is_err() {
            break;
        }
    }
    let p = ctx.kernel.active_proc_mut()?;
    let fds = std::mem::replace(&mut p.fds, saved_fds);
    let cwd = std::mem::replace(&mut p.cwd, saved_cwd);
    match result {
        Ok(()) => Ok((fds, cwd)),
        Err(e) => {
            ctx.kernel.release_fd_table(fds);
            Err(e)
        }
    }
}

fn run_spawn_action(ctx: &mut SyscallCtx<'_>, act: &SpawnAction) -> Result<(), Errno> {
    match act.op {
        SPAWN_ACTION_CLOSE => {
            spawn_close_ignore(ctx.kernel, act.fd);
            Ok(())
        }
        SPAWN_ACTION_DUP2 if act.fd == act.newfd => {
            ctx.kernel.active_proc_mut()?.fds.get_mut(&act.fd).ok_or(Errno::Ebadf)?.cloexec = false;
            Ok(())
        }
        SPAWN_ACTION_DUP2 => spawn_dup2_diff(ctx.kernel, act.fd, act.newfd),
        SPAWN_ACTION_OPEN => {
            if !(0..1024).contains(&act.fd) {
                return Err(Errno::Ebadf);
            }
            let mode = i32::try_from(act.mode).map_err(|_| Errno::Einval)?;
            let opened = spawn_openat_cwd(ctx, act.path, act.oflag, mode)?;
            if opened != act.fd {
                spawn_dup2_diff(ctx.kernel, opened, act.fd)?;
                spawn_close_ignore(ctx.kernel, opened);
            }
            Ok(())
        }
        SPAWN_ACTION_CHDIR => {
            let (norm, view) = resolve_at(ctx, AT_FDCWD, act.path, true)?;
            if (ctx.kernel.vfs.stat(&norm, &view)?.mode & S_IFMT) != S_IFDIR {
                return Err(Errno::Enotdir);
            }
            ctx.kernel.active_proc_mut()?.cwd = norm;
            Ok(())
        }
        SPAWN_ACTION_FCHDIR => {
            let path = resolve_dirfd_base(ctx.kernel, act.fd)?;
            let view = ctx.kernel.build_proc_view();
            if (ctx.kernel.vfs.stat(&path, &view)?.mode & S_IFMT) != S_IFDIR {
                return Err(Errno::Enotdir);
            }
            ctx.kernel.active_proc_mut()?.cwd = path;
            Ok(())
        }
        _ => Err(Errno::Einval),
    }
}

fn spawn_close_ignore(kernel: &mut KernelState, fd: i32) {
    if let Some(entry) = kernel.active_proc_mut().ok().and_then(|p| p.fds.remove(&fd)) {
        kernel.release_ofd(entry.ofd_id);
    }
}

fn spawn_dup_lowest(kernel: &mut KernelState, oldfd: i32, cloexec: bool) -> Result<i32, Errno> {
    let ofd_id = kernel.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    kernel.retain_ofd(ofd_id);
    let p = kernel.active_proc_mut()?;
    let newfd = p.alloc_fd(0)?;
    p.fds.insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(newfd)
}

fn spawn_dup2_diff(kernel: &mut KernelState, oldfd: i32, newfd: i32) -> Result<(), Errno> {
    if !(0..1024).contains(&newfd) {
        return Err(Errno::Ebadf);
    }
    let ofd_id = kernel.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    kernel.retain_ofd(ofd_id);
    if let Some(prev) = kernel.active_proc_mut()?.fds.remove(&newfd) {
        kernel.release_ofd(prev.ofd_id);
    }
    kernel.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec: false });
    Ok(())
}

fn spawn_openat_cwd(ctx: &mut SyscallCtx<'_>, path_ptr: u64, flags: i32, mode: i32) -> Result<i32, Errno> {
    let creat = (flags & O_CREAT) != 0;
    let excl = (flags & O_EXCL) != 0;
    let nofollow = (flags & O_NOFOLLOW) != 0;
    let follow = !nofollow && !(creat && excl);
    let (norm, view) = resolve_at(ctx, AT_FDCWD, path_ptr, follow)?;
    let cloexec = (flags & O_CLOEXEC) != 0;
    let accmode = flags & O_ACCMODE;
    let wants_write = accmode == O_WRONLY || accmode == O_RDWR;
    let trunc = (flags & O_TRUNC) != 0;
    let must_dir = (flags & O_DIRECTORY) != 0;

    if let Some(fd_suffix) = norm
        .strip_prefix(&format!("/proc/{}/fd/", view.current_pid))
        .or_else(|| norm.strip_prefix("/proc/self/fd/"))
    {
        if let Ok(target_fd) = fd_suffix.parse::<i32>() {
            return spawn_dup_lowest(ctx.kernel, target_fd, cloexec);
        }
    }

    if nofollow
        && !(creat && excl)
        && ctx.kernel.vfs.stat(&norm, &view).is_ok_and(|st| (st.mode & S_IFMT) == S_IFLNK)
    {
        return Err(Errno::Eloop);
    }

    if creat {
        let umask = ctx.kernel.active_proc()?.umask;
        let eff_mode = u32::try_from(mode & 0o7777).unwrap_or(0o666) & !umask;
        ctx.kernel.vfs.ensure_file(&norm, eff_mode, trunc && wants_write, excl)?;
    } else if trunc && wants_write {
        let lookup = ctx.kernel.vfs.lookup(&norm, &view)?;
        if matches!(lookup, ResolvedTarget::VfsPath(_) | ResolvedTarget::HostBind { .. }) {
            ctx.kernel.vfs.truncate_file(&norm, 0)?;
        }
    }

    let kind = match ctx.kernel.vfs.lookup(&norm, &view)? {
        ResolvedTarget::CharDev(CharDevice::Tty) => OpenFileKind::Tty,
        ResolvedTarget::CharDev(dev) => OpenFileKind::CharDev(dev),
        _ => {
            let is_dir = (ctx.kernel.vfs.stat(&norm, &view)?.mode & S_IFMT) == S_IFDIR;
            if must_dir && !is_dir {
                return Err(Errno::Enotdir);
            }
            if is_dir && wants_write {
                return Err(Errno::Eisdir);
            }
            OpenFileKind::VfsFile { path: norm, offset: 0, dir_index: 0 }
        }
    };

    let ofd_id = ctx.kernel.alloc_ofd(kind, flags);
    let p = ctx.kernel.active_proc_mut()?;
    let fd = p.alloc_fd(0)?;
    p.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(fd)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::syscall::SyscallHarness;

    #[test]
    fn prepare_spawn_resolves_shebang_and_applies_file_actions_without_mutating_parent() {
        let mut h = SyscallHarness::new();
        let _ = h.kernel.vfs.mkdir("/bin", 0o755);
        let _ = h.kernel.vfs.ensure_file("/bin/interp", 0o755, true, false);
        let _ = h.kernel.vfs.write_at("/bin/interp", 0, b"\0asm\x01\0\0\0", false);
        let _ = h.kernel.vfs.ensure_file("/script.sh", 0o755, true, false);
        let _ = h.kernel.vfs.write_at("/script.sh", 0, b"#!/bin/interp -x\n", false);

        let script_p = h.alloc_cstr("/script.sh");
        let out_p = h.alloc_cstr("/out.txt");
        let acts = [
            SpawnAction { op: SPAWN_ACTION_OPEN, fd: 4, newfd: 0, oflag: O_CREAT | 1, mode: 0o644, path: out_p },
            SpawnAction { op: SPAWN_ACTION_DUP2, fd: 4, newfd: 1, oflag: 0, mode: 0, path: 0 },
            SpawnAction { op: SPAWN_ACTION_CLOSE, fd: 4, newfd: 0, oflag: 0, mode: 0, path: 0 },
        ];
        let acts_ptr = h.alloc(u64::try_from(SpawnAction::BYTES.saturating_mul(acts.len())).unwrap_or(128));
        for (idx, a) in acts.iter().enumerate() {
            let off = u64::try_from(idx.saturating_mul(SpawnAction::BYTES)).unwrap_or(0);
            assert_eq!(h.mem.write_struct(acts_ptr.saturating_add(off), a), Ok(()));
        }
        let sargs_ptr = h.alloc(64);
        let sargs = SpawnArgs { actions: acts_ptr, actions_len: 3, ..SpawnArgs::default() };
        assert_eq!(h.mem.write_bytes(sargs_ptr, &sargs.encode()), Ok(()));

        let SyscallOutcome::Control(SyscallControl::Spawn(mut req)) =
            h.call(|c| sys_spawn(c, script_p, 0, 0, sargs_ptr))
        else {
            panic!("expected SyscallControl::Spawn");
        };
        assert_eq!(req.image.exe_path, "/bin/interp");
        assert_eq!(req.image.argv, vec!["/bin/interp", "-x", "/script.sh"]);
        assert!(!req.fds.contains_key(&4));
        assert!(req.fds.contains_key(&1));
        assert!(!h.kernel.processes.get(&1).is_some_and(|p| p.fds.contains_key(&4)));
        h.kernel.release_fd_table(std::mem::take(&mut req.fds));
    }
}
