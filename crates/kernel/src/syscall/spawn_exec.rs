//! Engine-free `execve` and `SYS_spawn` argument decoding and boot-time `#!` resolution
//! (`docs/abi.md` §4, §9).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::image::ImageFormat;
use wasmos_abi::linux::{S_IFMT, S_IFREG};
use wasmos_abi::spawn::{
    SPAWN_ACTION_CHDIR, SPAWN_ACTION_CLOSE, SPAWN_ACTION_DUP2, SPAWN_ACTION_FCHDIR,
    SPAWN_ACTION_OPEN, SpawnAction, SpawnArgs,
};

use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::vfs::{ProcView, Vfs};

const MAX_SHEBANG_DEPTH: usize = 4;
const MAX_SPAWN_ARGS_BYTES: u64 = 4096;
const MAX_SPAWN_ACTIONS: u64 = 4096;

/// The `PATH` `docker run` searches when the image's environment sets none.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Resolved executable image: `(normalized_path, final_argv, shared_wasm_bytes)`.
pub type ResolvedExecutable = (String, Vec<String>, Arc<[u8]>);

/// Resolves an executable or `#!` interpreter script in `Vfs` up to `MAX_SHEBANG_DEPTH`.
///
/// A program named without a `/` is looked up on the `PATH` in `env`, as `docker run` and
/// `execvp` do; `argv` keeps the name as given. A `#!` interpreter is not looked up, as on
/// Linux.
pub fn resolve_executable_or_shebang(
    vfs: &Vfs,
    cwd: &str,
    raw_path: &str,
    orig_argv: &[String],
    env: &[String],
    view: &ProcView,
) -> Result<ResolvedExecutable, Errno> {
    let mut cur_path = search_path(vfs, cwd, raw_path, env, view)?;
    let mut cur_argv: Vec<String> = if orig_argv.is_empty() {
        vec![raw_path.to_string()]
    } else {
        orig_argv.to_vec()
    };

    for _ in 0..MAX_SHEBANG_DEPTH {
        let norm = vfs.resolve_path(cwd, &cur_path, true, view)?;
        let bytes = vfs.read_shared(&norm, view)?;
        if ImageFormat::sniff(&bytes).is_some() {
            return Ok((norm, cur_argv, bytes));
        }
        if let Some(rest) = bytes.strip_prefix(b"#!") {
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
            cur_path = interp.to_string();
            cur_argv = next_argv;
            continue;
        }
        return Err(Errno::Enoexec);
    }
    Err(Errno::Eloop)
}

/// The first `PATH` entry (from `env`, else [`DEFAULT_PATH`]) holding `name` as a regular file
/// with an execute bit, or `name` itself when it has a `/`. An empty entry is the working
/// directory, as for `execvp`. `ENOENT` when no entry has it.
fn search_path(
    vfs: &Vfs,
    cwd: &str,
    name: &str,
    env: &[String],
    view: &ProcView,
) -> Result<String, Errno> {
    if name.is_empty() || name.contains('/') {
        return Ok(name.to_string());
    }
    let path = env.iter().find_map(|e| e.strip_prefix("PATH=")).unwrap_or(DEFAULT_PATH);
    for dir in path.split(':') {
        let candidate = if dir.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", dir.trim_end_matches('/'))
        };
        let Ok(norm) = vfs.resolve_path(cwd, &candidate, true, view) else {
            continue;
        };
        let Ok(st) = vfs.stat(&norm, view) else {
            continue;
        };
        if st.mode & S_IFMT == S_IFREG && st.mode & 0o111 != 0 {
            return Ok(candidate);
        }
    }
    Err(Errno::Enoent)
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

/// `SYS_execve(path, argv, envp)`.
pub fn sys_execve(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> SyscallOutcome {
    crate::syscall::spawn_async::sys_execve_async(ctx, path_ptr, argv_ptr, envp_ptr)
}

/// `SYS_spawn(path, argv, envp, args)` (`docs/abi.md` §9).
pub fn sys_spawn(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
    args_ptr: u64,
) -> SyscallOutcome {
    crate::syscall::spawn_async::sys_spawn_async(ctx, path_ptr, argv_ptr, envp_ptr, args_ptr)
}

pub(crate) fn read_spawn_args(ctx: &SyscallCtx<'_>, args_ptr: u64) -> Result<SpawnArgs, Errno> {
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

pub(crate) fn read_spawn_actions(
    ctx: &SyscallCtx<'_>,
    args: &SpawnArgs,
) -> Result<Vec<SpawnAction>, Errno> {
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

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::O_CREAT;

    use std::collections::BTreeMap;

    use super::*;
    use crate::budget::MemoryBudget;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::syscall::{SyscallControl, SyscallHarness};
    use crate::vfs::BaseImage;

    fn view() -> ProcView {
        ProcView {
            current_pid: 1,
            current_tid: 1,
            mounts: Default::default(),
            vcpu_count: 1,
            mem_total_bytes: 64 << 20,
            mem_used_bytes: 0,
            mem_oom_count: 0,
            mem_oom_kill_count: 0,
            pids_max: crate::state::DEFAULT_PIDS_MAX,
            pids_current: 1,
            pids_max_events: 0,
            uptime_ticks: 0,
            boot_time_secs: 0,
            procs: BTreeMap::new(),
        }
    }

    fn path_image() -> Vfs {
        let wasm: Arc<[u8]> = Arc::from(b"\0asm\x01\0\0\0".as_slice());
        let mut base = BaseImage::new();
        base.insert_file("/bin/busybox", 0o755, Arc::clone(&wasm));
        base.insert_symlink("/bin/ls", "/bin/busybox");
        base.insert_file("/usr/bin/node", 0o755, Arc::clone(&wasm));
        base.insert_file("/usr/local/bin/tool", 0o644, Arc::clone(&wasm));
        base.insert_dir("/usr/bin/tool", 0o755);
        base.insert_file("/opt/app/app.mjs", 0o755, b"#!/usr/bin/node\n".as_slice());
        base.insert_symlink("/usr/local/bin/app", "/opt/app/app.mjs");
        Vfs::from_base_image(&base, MemoryBudget::new(4 << 20))
    }

    fn resolve(vfs: &Vfs, prog: &str, env: &[&str]) -> Result<(String, Vec<String>), Errno> {
        let env: Vec<String> = env.iter().map(|e| (*e).to_string()).collect();
        resolve_executable_or_shebang(vfs, "/", prog, &[prog.to_string(), "-v".to_string()], &env, &view())
            .map(|(exe, argv, _)| (exe, argv))
    }

    #[test]
    fn a_bare_name_is_looked_up_on_path_as_docker_run_does() {
        let vfs = path_image();
        let argv = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        // No PATH in the environment: Docker's default.
        assert_eq!(resolve(&vfs, "node", &[]), Ok(("/usr/bin/node".into(), argv(&["node", "-v"]))));
        // A symlink to a binary, and one to a `#!` script, whose interpreter gets the script.
        assert_eq!(resolve(&vfs, "ls", &[]), Ok(("/bin/busybox".into(), argv(&["ls", "-v"]))));
        assert_eq!(
            resolve(&vfs, "app", &["PATH=/usr/local/bin"]),
            Ok(("/usr/bin/node".into(), argv(&["/usr/bin/node", "/opt/app/app.mjs", "-v"])))
        );
        // Not executable, or a directory: the search goes on to the next entry.
        assert_eq!(resolve(&vfs, "tool", &["PATH=/usr/local/bin:/usr/bin"]), Err(Errno::Enoent));
        // The environment's PATH replaces the default.
        assert_eq!(resolve(&vfs, "node", &["HOME=/root", "PATH=/bin"]), Err(Errno::Enoent));
        assert_eq!(resolve(&vfs, "missing", &[]), Err(Errno::Enoent));
        // A name with a slash is a path, relative to the working directory.
        assert_eq!(resolve(&vfs, "usr/bin/node", &["PATH="]).map(|r| r.0), Ok("/usr/bin/node".into()));
        assert_eq!(resolve(&vfs, "bin/node", &[]), Err(Errno::Enoent));
    }

    #[test]
    fn sys_spawn_resolves_shebang_and_applies_file_actions_without_mutating_parent() {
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
