//! Engine-free `execve` and `SYS_spawn` image resolution and file actions (`docs/abi.md` §9).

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

use crate::fd::{FdEntry, OpenFileKind, alloc_lowest_fd};
use crate::signal::{KSigAction, SIGKILL, SIGSTOP, sig_bit};
use crate::state::{ExecRequest, KernelState, SpawnPgid, SpawnRequest, SpawnSid};
use crate::syscall::{SuspendError, SyscallEnv, resolve_at, resolve_dirfd_base};
use crate::vfs::{CharDevice, ProcView, ResolvedTarget, Vfs};

const MAX_SHEBANG_DEPTH: usize = 4;
const MAX_SPAWN_ARGS_BYTES: u64 = 4096;
const MAX_SPAWN_ACTIONS: u64 = 4096;

/// Resolves an executable or `#!` interpreter script in `Vfs` up to `MAX_SHEBANG_DEPTH`.
pub fn resolve_executable_or_shebang(
    vfs: &Vfs,
    cwd: &str,
    raw_path: &str,
    orig_argv: &[String],
    _env: &[String],
    view: &ProcView,
) -> Result<(String, Vec<String>, Vec<u8>), Errno> {
    let mut cur_path = raw_path.to_string();
    let mut cur_argv: Vec<String> = if orig_argv.is_empty() {
        vec![raw_path.to_string()]
    } else {
        orig_argv.to_vec()
    };

    for _ in 0..MAX_SHEBANG_DEPTH {
        let norm = vfs.resolve_path(cwd, &cur_path, true, view)?;
        let bytes = vfs.read_all(&norm, view)?;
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

/// Reads the `path`, `argv`, and `envp` arguments of `execve` and `SYS_spawn`.
pub fn read_exec_args(
    env: &dyn SyscallEnv,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<(String, Vec<String>, Vec<String>), Errno> {
    let raw_path = env.read_cstr(path_ptr)?;
    let argv = if argv_ptr == 0 { Vec::new() } else { env.read_str_vec(argv_ptr)? };
    let env_vars = if envp_ptr == 0 { Vec::new() } else { env.read_str_vec(envp_ptr)? };
    Ok((raw_path, argv, env_vars))
}

/// Finds and validates the image that `execve` or `SYS_spawn` loads for `raw_path`.
pub fn resolve_exec_image(
    env: &mut dyn SyscallEnv,
    cwd: &str,
    raw_path: &str,
    argv: Vec<String>,
    env_vars: Vec<String>,
) -> Result<ExecRequest, Errno> {
    if raw_path == "/proc/self/exe" {
        let p = env.kernel().active_proc()?;
        return Ok(ExecRequest {
            exe_path: p.exe_path.clone(),
            wasm_bytes: Arc::clone(&p.wasm_bytes),
            argv,
            env: env_vars,
        });
    }

    let (resolved_norm, pre_registered, resolved_vfs) = {
        let k = env.kernel();
        let view = k.build_proc_view();
        let resolved_norm = k.vfs.resolve_path(cwd, raw_path, true, &view)?;
        if let Some(wasm_bytes) = k.bin_bytes.get(&resolved_norm).cloned() {
            (resolved_norm, Some(wasm_bytes), None)
        } else {
            let found = resolve_executable_or_shebang(&k.vfs, cwd, raw_path, &argv, &env_vars, &view)
                .map_err(|e| if e == Errno::Eisdir { Errno::Eacces } else { e })?;
            (resolved_norm, None, Some(found))
        }
    };

    if let Some(wasm_bytes) = pre_registered {
        return Ok(ExecRequest { exe_path: resolved_norm, wasm_bytes, argv, env: env_vars });
    }
    let Some((exe_path, argv, wasm_bytes)) = resolved_vfs else {
        return Err(Errno::Enoexec);
    };
    env.validate_executable(&wasm_bytes)?;
    Ok(ExecRequest { exe_path, wasm_bytes: Arc::from(wasm_bytes), argv, env: env_vars })
}

/// `SYS_execve(path, argv, envp)`.
pub fn sys_execve(
    env: &mut dyn SyscallEnv,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<Result<i64, Errno>, SuspendError> {
    let cwd = match env.kernel().active_proc() {
        Ok(p) => p.cwd.clone(),
        Err(e) => return Ok(Err(e)),
    };
    let (raw_path, argv, env_vars) = match read_exec_args(env, path_ptr, argv_ptr, envp_ptr) {
        Ok(t) => t,
        Err(e) => return Ok(Err(e)),
    };
    let req = match resolve_exec_image(env, &cwd, &raw_path, argv, env_vars) {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    if let Ok(p) = env.kernel_mut().active_proc_mut() {
        p.exec_requested = Some(req);
    }
    Err(SuspendError::Terminated("process_exec"))
}

/// `SYS_spawn(path, argv, envp, args)` (`docs/abi.md` §9).
pub fn sys_spawn(
    env: &mut dyn SyscallEnv,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> Result<i64, SuspendError> {
    let req = match prepare_spawn(env, path_ptr, argv_ptr, envp_ptr, args_ptr) {
        Ok(r) => r,
        Err(e) => return Ok(e.to_syscall_ret()),
    };
    match env.kernel_mut().active_thread_mut() {
        Ok(t) => t.spawn_requested = Some(req),
        Err(e) => {
            env.kernel_mut().release_fd_table(req.fds);
            return Ok(e.to_syscall_ret());
        }
    }
    env.suspend()?;
    Ok(env
        .kernel_mut()
        .active_thread_mut()
        .ok()
        .and_then(|t| t.spawn_result.take())
        .unwrap_or_else(|| Errno::Eagain.to_syscall_ret()))
}

fn read_spawn_args(env: &dyn SyscallEnv, args_ptr: u64) -> Result<SpawnArgs, Errno> {
    if args_ptr == 0 {
        return Ok(SpawnArgs::default());
    }
    let size = env.read_u64(args_ptr)?;
    if size < 8 {
        return Err(Errno::Einval);
    }
    if size > MAX_SPAWN_ARGS_BYTES {
        return Err(Errno::E2big);
    }
    SpawnArgs::decode_extensible(&env.read_bytes(args_ptr, size)?)
}

fn read_spawn_actions(env: &dyn SyscallEnv, args: &SpawnArgs) -> Result<Vec<SpawnAction>, Errno> {
    if args.actions_len == 0 {
        return Ok(Vec::new());
    }
    if args.actions_len > MAX_SPAWN_ACTIONS {
        return Err(Errno::E2big);
    }
    let entry = u64::try_from(SpawnAction::BYTES).map_err(|_| Errno::Einval)?;
    let raw = env.read_bytes(args.actions, args.actions_len.saturating_mul(entry))?;
    raw.as_chunks::<{ SpawnAction::BYTES }>()
        .0
        .iter()
        .map(|chunk| {
            let act = SpawnAction::decode(chunk)?;
            match act.op {
                SPAWN_ACTION_CLOSE | SPAWN_ACTION_DUP2 | SPAWN_ACTION_OPEN | SPAWN_ACTION_CHDIR
                | SPAWN_ACTION_FCHDIR => Ok(act),
                _ => Err(Errno::Einval),
            }
        })
        .collect()
}

/// Validates all `SYS_spawn` arguments, attributes, file actions, and target executable image.
pub fn prepare_spawn(
    env: &mut dyn SyscallEnv,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> Result<SpawnRequest, Errno> {
    let (raw_path, argv, env_vars) = read_exec_args(env, path_ptr, argv_ptr, envp_ptr)?;
    let args = read_spawn_args(env, args_ptr)?;
    let actions = read_spawn_actions(env, &args)?;

    let (sid, pgid, sig_actions, sig_blocked, umask) = {
        let kernel = env.kernel();
        let parent = kernel.active_proc()?;
        let parent_blocked = kernel.active_thread()?.sig_blocked;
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
            } else if kernel.processes.values().any(|p| p.pgid == args.pgroup && p.sid == parent.sid) {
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
        (sid, pgid, sig_actions, sig_blocked, parent.umask)
    };

    let (mut fds, cwd) = run_spawn_actions(env, &actions)?;
    let cloexec: Vec<i32> = fds.iter().filter(|(_, e)| e.cloexec).map(|(&fd, _)| fd).collect();
    for fd in cloexec {
        if let Some(entry) = fds.remove(&fd) {
            env.kernel_mut().release_ofd(entry.ofd_id);
        }
    }
    let image = match resolve_exec_image(env, &cwd, &raw_path, argv, env_vars) {
        Ok(image) => image,
        Err(e) => {
            env.kernel_mut().release_fd_table(fds);
            return Err(e);
        }
    };
    Ok(SpawnRequest { image, fds, cwd, umask, sig_actions, sig_blocked, pgid, sid })
}

/// Runs `SYS_spawn` file actions on a cloned descriptor table and restores the parent's table/cwd.
pub fn run_spawn_actions(
    env: &mut dyn SyscallEnv,
    actions: &[SpawnAction],
) -> Result<(BTreeMap<i32, FdEntry>, String), Errno> {
    let (saved_fds, saved_cwd) = {
        let p = env.kernel().active_proc()?;
        (p.fds.clone(), p.cwd.clone())
    };
    for entry in saved_fds.values() {
        env.kernel_mut().retain_ofd(entry.ofd_id);
    }
    let mut result = Ok(());
    for act in actions {
        result = run_spawn_action(env, act);
        if result.is_err() {
            break;
        }
    }
    let kernel = env.kernel_mut();
    let p = kernel.active_proc_mut()?;
    let fds = std::mem::replace(&mut p.fds, saved_fds);
    let cwd = std::mem::replace(&mut p.cwd, saved_cwd);
    match result {
        Ok(()) => Ok((fds, cwd)),
        Err(e) => {
            kernel.release_fd_table(fds);
            Err(e)
        }
    }
}

fn run_spawn_action(env: &mut dyn SyscallEnv, act: &SpawnAction) -> Result<(), Errno> {
    match act.op {
        SPAWN_ACTION_CLOSE => {
            spawn_close_ignore(env.kernel_mut(), act.fd);
            Ok(())
        }
        SPAWN_ACTION_DUP2 if act.fd == act.newfd => {
            env.kernel_mut().active_proc_mut()?.fds.get_mut(&act.fd).ok_or(Errno::Ebadf)?.cloexec = false;
            Ok(())
        }
        SPAWN_ACTION_DUP2 => spawn_dup2_diff(env.kernel_mut(), act.fd, act.newfd),
        SPAWN_ACTION_OPEN => {
            if !(0..1024).contains(&act.fd) {
                return Err(Errno::Ebadf);
            }
            let mode = i32::try_from(act.mode).map_err(|_| Errno::Einval)?;
            let opened = spawn_openat_cwd(env, act.path, act.oflag, mode)?;
            if opened != act.fd {
                spawn_dup2_diff(env.kernel_mut(), opened, act.fd)?;
                spawn_close_ignore(env.kernel_mut(), opened);
            }
            Ok(())
        }
        SPAWN_ACTION_CHDIR => {
            let (norm, view) = resolve_at(env, AT_FDCWD, act.path, true)?;
            if (env.kernel().vfs.stat(&norm, &view)?.mode & S_IFMT) != S_IFDIR {
                return Err(Errno::Enotdir);
            }
            env.kernel_mut().active_proc_mut()?.cwd = norm;
            Ok(())
        }
        SPAWN_ACTION_FCHDIR => {
            let (path, mode) = {
                let k = env.kernel();
                let path = resolve_dirfd_base(k, act.fd)?;
                let mode = k.vfs.stat(&path, &k.build_proc_view())?.mode;
                (path, mode)
            };
            if (mode & S_IFMT) != S_IFDIR {
                return Err(Errno::Enotdir);
            }
            env.kernel_mut().active_proc_mut()?.cwd = path;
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
    let newfd = alloc_lowest_fd(&p.fds, 0)?;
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

fn spawn_openat_cwd(env: &mut dyn SyscallEnv, path_ptr: u64, flags: i32, mode: i32) -> Result<i32, Errno> {
    let creat = (flags & O_CREAT) != 0;
    let excl = (flags & O_EXCL) != 0;
    let nofollow = (flags & O_NOFOLLOW) != 0;
    let follow = !nofollow && !(creat && excl);
    let (norm, view) = resolve_at(env, AT_FDCWD, path_ptr, follow)?;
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
            return spawn_dup_lowest(env.kernel_mut(), target_fd, cloexec);
        }
    }

    if nofollow && !(creat && excl) {
        if let Ok(st) = env.kernel().vfs.stat(&norm, &view) {
            if (st.mode & S_IFMT) == S_IFLNK {
                return Err(Errno::Eloop);
            }
        }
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
    let ofd_id = kernel.alloc_ofd(kind, flags);
    let p = kernel.active_proc_mut()?;
    let fd = alloc_lowest_fd(&p.fds, 0)?;
    p.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(fd)
}
