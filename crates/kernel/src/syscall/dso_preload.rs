//! Off-vCPU shared-library (`DT_NEEDED` / `dlopen`) candidate preloading and `dl*` syscalls.
//!
//! Resolves and reads all bind-backed shared-object candidates via `SyscallOutcome::Block`
//! BEFORE emitting `SyscallControl::{Spawn, Exec, Dlopen}`, ensuring `ProcessVm` is returned to
//! `OsRunQueue` while the host filesystem runs so neither sibling threads nor 1-vCPU sibling processes stall.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use wasmos_abi::Errno;

use super::fs_async::{AsyncFsStep, dispatch_path_str};
use super::seam::{SyscallControl, SyscallCtx, SyscallOutcome};
use crate::budget::SharedBudgetGuard;
use crate::dylink::{
    DlopenRequest, PreloadedDsoCache, PreloadedDsoHit, RTLD_NOLOAD, basename_of,
    has_dylink_section, parent_dir_of, parse_dylink0, parse_module_soname,
    shared_library_candidates,
};
use crate::state::ExecRequest;
use crate::vfs::HostFsResult;

#[path = "dso_preload_interp.rs"]
mod interp;
pub use interp::INTERP_BASE;

struct PreloadFrame {
    eff_origin: String,
    combined_rpaths: Vec<String>,
    needed: Vec<String>,
    next_dep: usize,
}

struct ActiveDsoQuery {
    requested: String,
    candidates: Vec<(String, String)>,
    cand_idx: usize,
    read_bytes: bool,
    is_dlopen_root: bool,
}

/// Resumable DFS state preloading `DT_NEEDED` / `dlopen` candidates across `SyscallOutcome::Block`.
pub struct DsoPreloadState {
    cwd: String,
    ld_library_path: String,
    loaded_dsos: Vec<(String, String)>,
    visited_paths: BTreeSet<String>,
    visited_sonames: BTreeSet<String>,
    stack: Vec<PreloadFrame>,
    active: Option<ActiveDsoQuery>,
    pub cache: PreloadedDsoCache,
}

/// In-progress `SYS_dlopen` draft preserved across `SyscallOutcome::Block` re-entries.
pub struct PendingDlopenDraft {
    pub req: DlopenRequest,
    pub preload: Option<DsoPreloadState>,
}

impl DsoPreloadState {
    /// Builds a `DT_NEEDED` preloader for a resolved `ExecRequest` (`None` if static or no deps).
    #[must_use]
    pub fn for_exec(cwd: &str, req: &ExecRequest) -> Option<Self> {
        if let Some(interp) = wasmos_abi::image::elf_interp(&req.wasm_bytes) {
            return Some(Self::for_interp(cwd, interp));
        }
        if !has_dylink_section(&req.wasm_bytes) {
            return None;
        }
        let main_dylink = parse_dylink0(&req.wasm_bytes).ok()?;
        if main_dylink.needed.is_empty() {
            return None;
        }
        let ld_library_path = req
            .env
            .iter()
            .find_map(|s| s.strip_prefix("LD_LIBRARY_PATH="))
            .unwrap_or("")
            .to_string();
        let exe_dir = parent_dir_of(&req.exe_path);
        let root_soname = parse_module_soname(&req.wasm_bytes)
            .unwrap_or_else(|| basename_of(&req.exe_path).to_string());
        let mut visited_sonames = BTreeSet::new();
        if !root_soname.is_empty() {
            visited_sonames.insert(root_soname);
        }
        Some(Self {
            cwd: cwd.to_string(),
            ld_library_path,
            loaded_dsos: Vec::new(),
            visited_paths: BTreeSet::from([req.exe_path.clone()]),
            visited_sonames,
            stack: vec![PreloadFrame {
                eff_origin: exe_dir,
                combined_rpaths: main_dylink.rpaths,
                needed: main_dylink.needed,
                next_dep: 0,
            }],
            active: None,
            cache: BTreeMap::new(),
        })
    }

    fn is_loaded(&self, cand_path: &str, cand_so: &str) -> bool {
        self.loaded_dsos
            .iter()
            .any(|(lp, ls)| lp == cand_path || (!cand_so.is_empty() && ls == cand_so))
    }
}

fn probe_dso_candidate(
    ctx: &mut SyscallCtx<'_>,
    base_dir: &str,
    raw_cand: &str,
    read_bytes: bool,
) -> AsyncFsStep<PreloadedDsoHit> {
    let step = dispatch_path_str(
        ctx,
        base_dir,
        raw_cand,
        true,
        move |binds, norm| {
            if read_bytes {
                let (data, guard) = binds.read_path_all_budgeted(&norm)?;
                Ok(HostFsResult::ReadShared {
                    norm_path: norm,
                    bytes: Arc::from(data),
                    _guard: Some(guard),
                })
            } else {
                binds.stat_path(&norm)?;
                Ok(HostFsResult::ReadShared {
                    norm_path: norm,
                    bytes: Arc::from([]),
                    _guard: None,
                })
            }
        },
        move |c, norm, view| {
            if read_bytes {
                let bytes = c.kernel.vfs.read_shared(&norm, view)?;
                Ok(HostFsResult::ReadShared {
                    norm_path: norm,
                    bytes,
                    _guard: None,
                })
            } else {
                c.kernel.vfs.stat(&norm, view)?;
                Ok(HostFsResult::ReadShared {
                    norm_path: norm,
                    bytes: Arc::from([]),
                    _guard: None,
                })
            }
        },
    );
    match step {
        AsyncFsStep::Blocked => AsyncFsStep::Blocked,
        AsyncFsStep::Ready(Ok(HostFsResult::ReadShared {
            norm_path,
            bytes,
            _guard,
        })) => AsyncFsStep::Ready(Ok(PreloadedDsoHit {
            norm_path,
            bytes,
            budget: _guard.map(|g| SharedBudgetGuard(Arc::new(g))),
        })),
        AsyncFsStep::Ready(Ok(_)) => AsyncFsStep::Ready(Err(Errno::Eio)),
        AsyncFsStep::Ready(Err(e)) => AsyncFsStep::Ready(Err(e)),
    }
}

/// Advances `st` until all reachable `DT_NEEDED` / `dlopen` candidates are cached in `st.cache`
/// or a host bind-mount operation yields [`AsyncFsStep::Blocked`].
pub fn step_dso_preload(ctx: &mut SyscallCtx<'_>, st: &mut DsoPreloadState) -> AsyncFsStep<()> {
    loop {
        if let Some(mut q) = st.active.take() {
            let mut matched: Option<PreloadedDsoHit> = None;
            while let Some((base_dir, raw_cand)) = q.candidates.get(q.cand_idx).cloned() {
                let key = (base_dir.clone(), raw_cand.clone());
                let cand_res = if let Some(cached) = st.cache.get(&key).cloned() {
                    cached
                } else {
                    match probe_dso_candidate(ctx, &base_dir, &raw_cand, q.read_bytes) {
                        AsyncFsStep::Blocked => {
                            st.active = Some(q);
                            return AsyncFsStep::Blocked;
                        }
                        AsyncFsStep::Ready(res) => {
                            st.cache.insert(key, res.clone());
                            res
                        }
                    }
                };
                if q.requested.contains('/') {
                    if let Ok(hit) = cand_res {
                        if !q.read_bytes || hit.bytes.starts_with(b"\0asm") {
                            matched = Some(hit);
                        }
                    }
                    break;
                }
                match cand_res {
                    Ok(hit) if !q.read_bytes || hit.bytes.starts_with(b"\0asm") => {
                        matched = Some(hit);
                        break;
                    }
                    Err(Errno::Enomem) => break,
                    _ => q.cand_idx = q.cand_idx.saturating_add(1),
                }
            }

            let Some(hit) = matched else {
                st.stack.clear();
                return AsyncFsStep::Ready(Ok(()));
            };
            if !q.read_bytes {
                st.stack.clear();
                return AsyncFsStep::Ready(Ok(()));
            }
            let soname = parse_module_soname(&hit.bytes)
                .unwrap_or_else(|| basename_of(&hit.norm_path).to_string());
            if q.is_dlopen_root {
                let already = if q.requested.contains('/') {
                    st.loaded_dsos.iter().any(|(lp, _)| lp == &hit.norm_path)
                } else {
                    st.is_loaded(&hit.norm_path, basename_of(&q.requested))
                };
                if already {
                    return AsyncFsStep::Ready(Ok(()));
                }
                let Ok(dylink) = parse_dylink0(&hit.bytes) else {
                    return AsyncFsStep::Ready(Ok(()));
                };
                let root_dir = parent_dir_of(&hit.norm_path);
                st.visited_paths.insert(hit.norm_path);
                if !soname.is_empty() {
                    st.visited_sonames.insert(soname);
                }
                st.stack.push(PreloadFrame {
                    eff_origin: root_dir,
                    combined_rpaths: dylink.rpaths,
                    needed: dylink.needed,
                    next_dep: 0,
                });
            } else {
                if st.is_loaded(&hit.norm_path, &soname)
                    || st.visited_paths.contains(&hit.norm_path)
                    || st.visited_sonames.contains(&soname)
                {
                    continue;
                }
                let Ok(dep_dylink) = parse_dylink0(&hit.bytes) else {
                    st.stack.clear();
                    return AsyncFsStep::Ready(Ok(()));
                };
                let mut combined_rpaths = dep_dylink.rpaths;
                if let Some(parent) = st.stack.last() {
                    for rp in &parent.combined_rpaths {
                        if !combined_rpaths.contains(rp) {
                            combined_rpaths.push(rp.clone());
                        }
                    }
                }
                let my_dir = parent_dir_of(&hit.norm_path);
                st.visited_paths.insert(hit.norm_path);
                if !soname.is_empty() {
                    st.visited_sonames.insert(soname);
                }
                st.stack.push(PreloadFrame {
                    eff_origin: my_dir,
                    combined_rpaths,
                    needed: dep_dylink.needed,
                    next_dep: 0,
                });
            }
        }

        let next_dep_info = loop {
            let Some(top) = st.stack.last_mut() else {
                return AsyncFsStep::Ready(Ok(()));
            };
            if let Some(dep_name) = top.needed.get(top.next_dep).cloned() {
                top.next_dep = top.next_dep.saturating_add(1);
                break (dep_name, top.eff_origin.clone(), top.combined_rpaths.clone());
            }
            let _ = st.stack.pop();
        };
        let (dep_name, eff_origin, combined_rpaths) = next_dep_info;
        let base = basename_of(&dep_name);
        if st.is_loaded(&dep_name, base) {
            continue;
        }
        let Ok(candidates) = shared_library_candidates(
            &st.cwd,
            &eff_origin,
            &combined_rpaths,
            &st.ld_library_path,
            &dep_name,
        ) else {
            st.stack.clear();
            return AsyncFsStep::Ready(Ok(()));
        };
        st.active = Some(ActiveDsoQuery {
            requested: dep_name,
            candidates,
            cand_idx: 0,
            read_bytes: true,
            is_dlopen_root: false,
        });
    }
}

fn write_dl_err(ctx: &mut SyscallCtx<'_>, err_buf: u64, err_cap: u64, msg: &str) {
    write_dl_err_bytes(ctx, err_buf, err_cap, msg.as_bytes());
}

fn write_dl_err_bytes(ctx: &mut SyscallCtx<'_>, err_buf: u64, err_cap: u64, msg: &[u8]) {
    if err_buf == 0 || err_cap == 0 {
        return;
    }
    let max_bytes = usize::try_from(err_cap.saturating_sub(1)).unwrap_or(0).min(512);
    let take = msg.len().min(max_bytes);
    let mut out = Vec::with_capacity(take.saturating_add(1));
    if let Some(s) = msg.get(..take) {
        out.extend_from_slice(s);
    }
    out.push(0);
    let _ = ctx.mem.copy_out(err_buf, &out);
}

/// The `dlerror` text for a file name that could not be read. A name that is not UTF-8 names
/// no file here, so it is reported as missing, with its bytes as the caller gave them.
fn write_dl_path_err(ctx: &mut SyscallCtx<'_>, path_ptr: u64, err_buf: u64, err_cap: u64) {
    const HEAD: &[u8] = b"Error loading shared library ";
    let mut msg = HEAD.to_vec();
    match ctx.mem.read_cstr_bytes_bounded(path_ptr, 256) {
        Ok(name) => {
            msg.extend_from_slice(&name);
            msg.extend_from_slice(b": No such file or directory");
        }
        Err(_) => msg.extend_from_slice(b"(unreadable name): Bad address"),
    }
    write_dl_err_bytes(ctx, err_buf, err_cap, &msg);
}

/// `SYS_dlopen(path, flags, ctors_buf, ctors_cap, err_buf, err_cap)`.
#[allow(clippy::too_many_arguments)]
pub fn sys_dlopen(
    ctx: &mut SyscallCtx<'_>,
    path_ptr: u64,
    flags: i32,
    ctors_buf: u64,
    ctors_cap: u64,
    err_buf: u64,
    err_cap: u64,
) -> SyscallOutcome {
    let mut draft = if let Some(existing) = ctx
        .kernel
        .threads
        .get_mut(&ctx.tid)
        .and_then(|t| t.dlopen_draft.take())
    {
        existing
    } else {
        let (is_dyn, cwd, exe_dir, ld_lib, main_rpaths, loaded_dsos) = match ctx.kernel.active_proc() {
            Ok(p) => {
                let ld = p
                    .env
                    .iter()
                    .find_map(|s| s.strip_prefix("LD_LIBRARY_PATH="))
                    .unwrap_or("")
                    .to_string();
                let rpaths = parse_dylink0(&p.wasm_bytes)
                    .map_or_else(|_| Vec::new(), |d| d.rpaths);
                (
                    p.is_dynamic,
                    p.cwd.clone(),
                    parent_dir_of(&p.exe_path),
                    ld,
                    rpaths,
                    p.loaded_dsos.clone(),
                )
            }
            Err(e) => return SyscallOutcome::err(e),
        };
        if !is_dyn {
            write_dl_err(ctx, err_buf, err_cap, "Dynamic loading not supported in static binary");
            return SyscallOutcome::err(Errno::Enosys);
        }
        let path = match (path_ptr != 0).then(|| ctx.mem.read_cstr(path_ptr)).transpose() {
            Ok(s) => s,
            Err(e) => {
                write_dl_path_err(ctx, path_ptr, err_buf, err_cap);
                return SyscallOutcome::err(e);
            }
        };
        let preload = path.as_deref().and_then(|raw_path| {
            if !raw_path.contains('/')
                && loaded_dsos.iter().any(|(lp, ls)| {
                    basename_of(lp) == raw_path || (!raw_path.is_empty() && ls == raw_path)
                })
            {
                return None;
            }
            let candidates =
                shared_library_candidates(&cwd, &exe_dir, &main_rpaths, &ld_lib, raw_path).ok()?;
            Some(DsoPreloadState {
                cwd: cwd.clone(),
                ld_library_path: ld_lib,
                loaded_dsos,
                visited_paths: BTreeSet::new(),
                visited_sonames: BTreeSet::new(),
                stack: Vec::new(),
                active: Some(ActiveDsoQuery {
                    requested: raw_path.to_string(),
                    candidates,
                    cand_idx: 0,
                    read_bytes: (flags & RTLD_NOLOAD) == 0,
                    is_dlopen_root: true,
                }),
                cache: BTreeMap::new(),
            })
        });
        let req = DlopenRequest {
            path,
            flags,
            ctors_buf,
            ctors_cap,
            err_buf,
            err_cap,
            cwd,
            preloaded_dsos: BTreeMap::new(),
        };
        if preload.is_none() {
            return SyscallOutcome::Control(SyscallControl::Dlopen(req));
        }
        Box::new(PendingDlopenDraft { req, preload })
    };

    if let Some(mut st) = draft.preload.take() {
        match step_dso_preload(ctx, &mut st) {
            AsyncFsStep::Blocked => {
                draft.preload = Some(st);
                if let Some(t) = ctx.kernel.threads.get_mut(&ctx.tid) {
                    t.dlopen_draft = Some(draft);
                }
                return SyscallOutcome::Block;
            }
            AsyncFsStep::Ready(_) => {
                draft.req.preloaded_dsos = st.cache;
            }
        }
    }
    SyscallOutcome::Control(SyscallControl::Dlopen(draft.req))
}

/// `SYS_dlsym(handle, name_ptr, out_addr, err_buf, err_cap)`.
pub fn sys_dlsym(
    ctx: &mut SyscallCtx<'_>,
    handle: i64,
    name_ptr: u64,
    out_addr: u64,
    err_buf: u64,
    err_cap: u64,
) -> SyscallOutcome {
    let Ok(name) = ctx.mem.read_cstr(name_ptr) else {
        return SyscallOutcome::err(Errno::Efault);
    };
    let is_dyn = match ctx.kernel.active_proc() {
        Ok(p) => p.is_dynamic,
        Err(e) => return SyscallOutcome::err(e),
    };
    if !is_dyn {
        write_dl_err(ctx, err_buf, err_cap, "Dynamic loading not supported in static binary");
        return SyscallOutcome::ok(-1);
    }
    SyscallOutcome::Control(SyscallControl::DlSym { handle, name, out_addr, err_buf, err_cap })
}

/// `SYS_dlclose(handle)`.
pub fn sys_dlclose(_ctx: &mut SyscallCtx<'_>, handle: i64) -> SyscallOutcome {
    if handle <= 0 {
        SyscallOutcome::ok(-1)
    } else {
        SyscallOutcome::Control(SyscallControl::DlClose { handle })
    }
}

/// `SYS_dladdr(addr, info_ptr)`.
pub fn sys_dladdr(_ctx: &mut SyscallCtx<'_>, addr: u64, info_ptr: u64) -> SyscallOutcome {
    if addr == 0 || info_ptr == 0 {
        SyscallOutcome::ok(0)
    } else {
        SyscallOutcome::Control(SyscallControl::DlAddr { addr, info_ptr })
    }
}
