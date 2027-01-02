//! Topological `DT_NEEDED` shared-library discovery (`RPATH`/`RUNPATH`, `LD_LIBRARY_PATH`, `SONAME`)
//! with off-thread host bind-mount reads outside `os.lock_kernel()`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use wasmos_abi::{Errno, TargetHeader};
use wasmos_kernel::budget::SharedBudgetGuard;
use wasmos_kernel::dylink::{
    DylinkMetadata, PreloadedDsoCache, basename_of, parent_dir_of, parse_dylink0,
    parse_module_soname, shared_library_candidates,
};
use wasmos_kernel::signal::SIGKILL;
use wasmos_kernel::state::KernelState;
use wasmos_kernel::vfs::{BindWalkResult, PathPlan, PathSeg, ProcView};
use wasmos_wasm_engine::Module;

use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult};
use crate::os::Os;
use crate::os_task::join_bug;

pub(super) type PreloadedDso = (String, Arc<[u8]>, Option<SharedBudgetGuard>);

pub(super) struct DiscoveredDso {
    pub(super) path: String,
    pub(super) soname: String,
    pub(super) wasm_bytes: Arc<[u8]>,
    pub(super) wasm_budget: Option<SharedBudgetGuard>,
    pub(super) module: Module,
    pub(super) target_header: TargetHeader,
    pub(super) dylink: DylinkMetadata,
    pub(super) resolved_deps: Vec<(String, String)>,
}

pub(super) struct TopoRoot<'a> {
    pub(super) cwd: &'a str,
    pub(super) exe_dir: &'a str,
    pub(super) ld_library_path: &'a str,
    pub(super) path: &'a str,
    pub(super) bytes: Arc<[u8]>,
    pub(super) wasm_budget: Option<SharedBudgetGuard>,
    pub(super) module: Module,
    pub(super) target_header: TargetHeader,
    pub(super) dylink: DylinkMetadata,
}

enum BindCandidateStep {
    Loaded(String, Arc<[u8]>, Option<SharedBudgetGuard>),
    Escaped {
        cur: String,
        remaining: Vec<PathSeg>,
        follow_last: bool,
        symlinks_used: usize,
    },
}

fn proc_has_fatal_kill(kernel: &KernelState, pid: i32) -> bool {
    kernel.processes.get(&pid).is_some_and(|p| {
        p.group_exit_status.is_some()
            || p.sig_pending.has(SIGKILL)
            || p.threads
                .iter()
                .any(|tid| kernel.threads.get(tid).is_some_and(|t| t.sig_pending.has(SIGKILL)))
    })
}

async fn read_candidate_off_lock(
    os: &Os,
    pid: i32,
    base: &str,
    raw: &str,
    view: &ProcView,
    read_bytes: bool,
    preloaded_dsos: &PreloadedDsoCache,
) -> Result<Result<PreloadedDso, Errno>, KernelBug> {
    if let Some(cached) = preloaded_dsos
        .get(&(base.to_string(), raw.to_string()))
        .cloned()
    {
        return Ok(cached.map(|h| (h.norm_path, h.bytes, h.budget)));
    }
    let mut plan = {
        let kernel = os.lock_kernel()?;
        if proc_has_fatal_kill(&kernel, pid) {
            return Ok(Err(Errno::Eintr));
        }
        match kernel.vfs.plan_resolve_path(base, raw, true, view) {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        }
    };
    loop {
        match plan {
            PathPlan::Local(norm) => {
                let kernel = os.lock_kernel()?;
                return if read_bytes {
                    Ok(kernel.vfs.read_shared(&norm, view).map(|b| (norm, b, None)))
                } else {
                    Ok(kernel.vfs.stat(&norm, view).map(|_| (norm, Arc::from([]), None)))
                };
            }
            PathPlan::Bind(bp) => {
                let Some(binds) = os.lock_kernel()?.vfs.bind_snapshot() else {
                    return Ok(Err(Errno::Enoent));
                };
                let joined = os
                    .host
                    .worker_pool()
                    .spawn_blocking(move || match binds.resolve_plan(&bp)? {
                        BindWalkResult::InBind(norm) => {
                            if read_bytes {
                                let (bytes, guard) = binds.read_path_all_budgeted(&norm)?;
                                Ok(BindCandidateStep::Loaded(
                                    norm,
                                    Arc::<[u8]>::from(bytes),
                                    Some(SharedBudgetGuard(Arc::new(guard))),
                                ))
                            } else {
                                binds.stat_path(&norm)?;
                                Ok(BindCandidateStep::Loaded(norm, Arc::from([]), None))
                            }
                        }
                        BindWalkResult::Escaped {
                            cur,
                            remaining,
                            follow_last,
                            symlinks_used,
                        } => Ok(BindCandidateStep::Escaped {
                            cur,
                            remaining,
                            follow_last,
                            symlinks_used,
                        }),
                    })
                    .await
                    .map_err(|e| {
                        join_bug("a library read", "blocking dylink host read task cancelled", e)
                    })?;
                match joined {
                    Ok(BindCandidateStep::Loaded(norm, bytes, g)) => {
                        return Ok(Ok((norm, bytes, g)));
                    }
                    Ok(BindCandidateStep::Escaped {
                        cur,
                        remaining,
                        follow_last,
                        symlinks_used,
                    }) => {
                        let kernel = os.lock_kernel()?;
                        if proc_has_fatal_kill(&kernel, pid) {
                            return Ok(Err(Errno::Eintr));
                        }
                        plan = match kernel.vfs.plan_walk_segments(
                            &cur,
                            &remaining,
                            follow_last,
                            view,
                            symlinks_used,
                        ) {
                            Ok(next) => next,
                            Err(e) => return Ok(Err(e)),
                        };
                    }
                    Err(e) => return Ok(Err(e)),
                }
            }
        }
    }
}

/// Resolves a shared library across `Vfs` (hitting `preloaded_dsos` in RAM whenever populated
/// off-vCPU via `SyscallOutcome::Block`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_shared_library_async(
    os: &Os,
    pid: i32,
    cwd: &str,
    origin_dir: &str,
    rpaths: &[String],
    ld_library_path: &str,
    requested: &str,
    view: &ProcView,
    read_bytes: bool,
    preloaded_dsos: &PreloadedDsoCache,
) -> Result<Result<PreloadedDso, GuestFault>, KernelBug> {
    let candidates = match shared_library_candidates(
        cwd,
        origin_dir,
        rpaths,
        ld_library_path,
        requested,
    ) {
        Ok(c) => c,
        Err(e) => return Ok(Err(GuestFault::enoexec(e))),
    };
    if requested.contains('/') {
        let Some((base, raw)) = candidates.first() else {
            return Ok(Err(GuestFault::enoexec("Error loading shared library: empty path")));
        };
        let (norm, bytes, guard) =
            match read_candidate_off_lock(os, pid, base, raw, view, read_bytes, preloaded_dsos).await? {
                Ok(v) => v,
                Err(Errno::Enomem) => {
                    return Ok(Err(GuestFault::oom(format!(
                        "Out of memory loading shared library {requested}"
                    ))));
                }
                Err(e) => {
                    return Ok(Err(GuestFault::enoexec(format!(
                        "Error loading shared library {requested}: {e:?}"
                    ))));
                }
            };
        if read_bytes && !bytes.starts_with(b"\0asm") {
            return Ok(Err(GuestFault::enoexec(format!(
                "Error loading shared library {requested}: Exec format error"
            ))));
        }
        return Ok(Ok((norm, bytes, guard)));
    }
    for (base, candidate) in candidates {
        match read_candidate_off_lock(os, pid, &base, &candidate, view, read_bytes, preloaded_dsos).await? {
            Ok((norm, bytes, guard)) if !read_bytes || bytes.starts_with(b"\0asm") => {
                return Ok(Ok((norm, bytes, guard)));
            }
            Err(Errno::Enomem) => {
                return Ok(Err(GuestFault::oom(format!(
                    "Out of memory loading shared library {requested}"
                ))));
            }
            Err(Errno::Eintr) => {
                return Ok(Err(GuestFault::enoexec("Error loading shared library: interrupted")));
            }
            _ => {}
        }
    }
    Ok(Err(GuestFault::enoexec(format!(
        "Error loading shared library {requested}: No such file or directory"
    ))))
}

struct DfsFrame {
    path: String,
    soname: String,
    bytes: Arc<[u8]>,
    wasm_budget: Option<SharedBudgetGuard>,
    module: Module,
    target_header: TargetHeader,
    dylink: DylinkMetadata,
    eff_origin: String,
    combined_rpaths: Vec<String>,
    next_dep: usize,
    resolved_deps: Vec<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
fn build_frame(
    origin_dir: &str,
    inherited_rpaths: &[String],
    path: String,
    soname: String,
    bytes: Arc<[u8]>,
    wasm_budget: Option<SharedBudgetGuard>,
    module: Module,
    target_header: TargetHeader,
    dylink: DylinkMetadata,
) -> DfsFrame {
    let mut combined_rpaths = dylink.rpaths.clone();
    for rp in inherited_rpaths {
        if !combined_rpaths.contains(rp) {
            combined_rpaths.push(rp.clone());
        }
    }
    let my_dir = parent_dir_of(&path);
    let eff_origin = if origin_dir.is_empty() {
        my_dir
    } else {
        origin_dir.to_string()
    };
    let cap = dylink.needed.len();
    DfsFrame {
        path,
        soname,
        bytes,
        wasm_budget,
        module,
        target_header,
        dylink,
        eff_origin,
        combined_rpaths,
        next_dep: 0,
        resolved_deps: Vec::with_capacity(cap),
    }
}

/// Reads the file `raw`, resolved from `base`, whole: from `preloaded_dsos` if the kernel read
/// it ahead, and otherwise without holding the kernel lock while the host does.
pub(crate) async fn read_file_off_lock(
    os: &Os,
    pid: i32,
    base: &str,
    raw: &str,
    preloaded_dsos: &PreloadedDsoCache,
) -> Result<Result<(String, Arc<[u8]>), Errno>, KernelBug> {
    let view = os.lock_kernel()?.build_proc_view_for(pid);
    let found = read_candidate_off_lock(os, pid, base, raw, &view, true, preloaded_dsos).await?;
    Ok(found.map(|(path, bytes, _)| (path, bytes)))
}

pub(super) async fn collect_needed_topological(
    os: &Os,
    pid: i32,
    root: TopoRoot<'_>,
    preloaded_dsos: &PreloadedDsoCache,
    already_loaded: impl Fn(&str, &str) -> bool,
) -> VmResult<Vec<DiscoveredDso>> {
    let view = {
        let kernel = os.lock_kernel()?;
        kernel.build_proc_view_for(pid)
    };
    let root_soname =
        parse_module_soname(&root.bytes).unwrap_or_else(|| basename_of(root.path).to_string());
    let root_rpaths = root.dylink.rpaths.clone();
    let mut visited_paths = BTreeSet::from([root.path.to_string()]);
    let mut visited_sonames = BTreeSet::new();
    if !root_soname.is_empty() {
        visited_sonames.insert(root_soname.clone());
    }
    let mut postorder = Vec::new();
    let mut stack = vec![build_frame(
        root.exe_dir,
        &root_rpaths,
        root.path.to_string(),
        root_soname,
        root.bytes,
        root.wasm_budget,
        root.module,
        root.target_header,
        root.dylink,
    )];

    while let Some(frame) = stack.last_mut() {
        let Some(dep_name) = frame.dylink.needed.get(frame.next_dep).cloned() else {
            if let Some(done) = stack.pop() {
                postorder.push(DiscoveredDso {
                    path: done.path,
                    soname: done.soname,
                    wasm_bytes: done.bytes,
                    wasm_budget: done.wasm_budget,
                    module: done.module,
                    target_header: done.target_header,
                    dylink: done.dylink,
                    resolved_deps: done.resolved_deps,
                });
            }
            continue;
        };
        frame.next_dep = frame.next_dep.saturating_add(1);

        let base = basename_of(&dep_name);
        if already_loaded(&dep_name, base) {
            frame.resolved_deps.push((dep_name.clone(), base.to_string()));
            continue;
        }
        let eff_origin = frame.eff_origin.clone();
        let combined_rpaths = frame.combined_rpaths.clone();
        let (dep_norm, dep_vec, dep_budget) = resolve_shared_library_async(
            os,
            pid,
            root.cwd,
            &eff_origin,
            &combined_rpaths,
            root.ld_library_path,
            &dep_name,
            &view,
            true,
            preloaded_dsos,
        )
        .await??;
        let dep_soname =
            parse_module_soname(&dep_vec).unwrap_or_else(|| basename_of(&dep_norm).to_string());
        frame.resolved_deps.push((dep_norm.clone(), dep_soname.clone()));
        if already_loaded(&dep_norm, &dep_soname)
            || visited_paths.contains(&dep_norm)
            || visited_sonames.contains(&dep_soname)
        {
            continue;
        }
        let dep_dylink = parse_dylink0(&dep_vec)
            .map_err(|_| GuestFault::enoexec(format!("Invalid dylink.0 section in {dep_norm}")))?;
        let (dep_mod, dep_header) = match os.compile_cached_arc(&dep_vec, Some(&dep_norm)) {
            Ok(v) => v,
            Err(VmError::Bug(bug)) => return Err(VmError::Bug(bug)),
            Err(VmError::OomKill(diag)) => return Err(VmError::OomKill(diag)),
            Err(VmError::Guest(_)) => {
                return Err(GuestFault::enoexec(format!(
                    "Failed to compile shared library {dep_norm}"
                ))
                .into());
            }
        };
        visited_paths.insert(dep_norm.clone());
        if !dep_soname.is_empty() {
            visited_sonames.insert(dep_soname.clone());
        }
        stack.push(build_frame(
            "",
            &combined_rpaths,
            dep_norm,
            dep_soname,
            dep_vec,
            dep_budget,
            dep_mod,
            dep_header,
            dep_dylink,
        ));
    }
    Ok(postorder)
}
/// Where each of `discovered` goes in one region of the process's memory: the offset and
/// size of each, the largest alignment any needs, and the bytes to ask for.
pub(super) fn dlopen_vma_layout(discovered: &[DiscoveredDso]) -> (Vec<(u64, u64)>, u64, u64) {
    let mut rel_cursor = 0_u64;
    let mut max_align = 4096_u64;
    let mut rel_offsets = Vec::with_capacity(discovered.len());
    for disc in discovered {
        let align = disc.dylink.mem_align_bytes().max(4096);
        max_align = max_align.max(align);
        rel_cursor = crate::memory::align_up_pow2(rel_cursor, align);
        let sz = disc.dylink.mem_size.max(16);
        rel_offsets.push((rel_cursor, sz));
        rel_cursor = rel_cursor.saturating_add(sz);
    }
    let head_pad = max_align.saturating_sub(crate::memory::WASM_PAGE_SIZE);
    let needed_pages = crate::memory::bytes_to_pages(rel_cursor.saturating_add(head_pad)).max(1);
    let alloc_bytes = needed_pages.saturating_mul(crate::memory::WASM_PAGE_SIZE);
    (rel_offsets, max_align, alloc_bytes)
}

