//! Topological `DT_NEEDED` shared-library discovery (`RPATH`/`RUNPATH`, `LD_LIBRARY_PATH`, `SONAME`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use wasmos_kernel::dylink::{
    DylinkMetadata, basename_of, parent_dir_of, parse_dylink0, parse_module_soname,
    resolve_shared_library,
};
use wasmos_kernel::vfs::ProcView;
use wasmtime::Module;

use crate::error::GuestFault;
use crate::fault::{VmError, VmResult};
use crate::os::Os;

pub(super) struct DiscoveredDso {
    pub(super) path: String,
    pub(super) soname: String,
    pub(super) wasm_bytes: Arc<[u8]>,
    pub(super) module: Module,
    pub(super) dylink: DylinkMetadata,
    pub(super) resolved_deps: Vec<(String, String)>,
}

pub(super) struct TopoRoot<'a> {
    pub(super) cwd: &'a str,
    pub(super) exe_dir: &'a str,
    pub(super) ld_library_path: &'a str,
    pub(super) path: &'a str,
    pub(super) bytes: Arc<[u8]>,
    pub(super) module: Module,
    pub(super) dylink: DylinkMetadata,
}

struct DfsNode {
    path: String,
    soname: String,
    bytes: Arc<[u8]>,
    module: Module,
    dylink: DylinkMetadata,
}

struct TopoCollector<'a, F> {
    os: &'a Os,
    view: ProcView,
    cwd: &'a str,
    ld_library_path: &'a str,
    already_loaded: F,
    visited_paths: BTreeSet<String>,
    visited_sonames: BTreeSet<String>,
    postorder: Vec<DiscoveredDso>,
}

impl<F: Fn(&str, &str) -> bool> TopoCollector<'_, F> {
    fn visit(
        &mut self,
        origin_dir: &str,
        inherited_rpaths: &[String],
        node: DfsNode,
    ) -> VmResult<()> {
        self.visited_paths.insert(node.path.clone());
        if !node.soname.is_empty() {
            self.visited_sonames.insert(node.soname.clone());
        }
        let mut combined_rpaths = node.dylink.rpaths.clone();
        for rp in inherited_rpaths {
            if !combined_rpaths.contains(rp) {
                combined_rpaths.push(rp.clone());
            }
        }
        let my_dir = parent_dir_of(&node.path);
        let eff_origin = if origin_dir.is_empty() {
            my_dir.as_str()
        } else {
            origin_dir
        };
        let mut resolved_deps = Vec::with_capacity(node.dylink.needed.len());
        for dep_name in &node.dylink.needed {
            let base = basename_of(dep_name);
            if (self.already_loaded)(dep_name, base) {
                resolved_deps.push((dep_name.clone(), base.to_string()));
                continue;
            }
            let (dep_norm, dep_vec) = {
                let kernel = self.os.lock_kernel()?;
                resolve_shared_library(
                    &kernel.vfs,
                    self.cwd,
                    eff_origin,
                    &combined_rpaths,
                    self.ld_library_path,
                    dep_name,
                    &self.view,
                )
                .map_err(GuestFault::enoexec)?
            };
            let dep_soname =
                parse_module_soname(&dep_vec).unwrap_or_else(|| basename_of(&dep_norm).to_string());
            resolved_deps.push((dep_norm.clone(), dep_soname.clone()));
            if (self.already_loaded)(&dep_norm, &dep_soname)
                || self.visited_paths.contains(&dep_norm)
                || self.visited_sonames.contains(&dep_soname)
            {
                continue;
            }
            let dep_dylink = parse_dylink0(&dep_vec)
                .map_err(|_| GuestFault::enoexec(format!("Invalid dylink.0 section in {dep_norm}")))?;
            let dep_mod = match self.os.compile_cached(&dep_vec) {
                Ok(m) => m,
                Err(VmError::Bug(bug)) => return Err(VmError::Bug(bug)),
                Err(VmError::Guest(_)) => {
                    return Err(GuestFault::enoexec(format!(
                        "Failed to compile shared library {dep_norm}"
                    ))
                    .into());
                }
            };
            let dep_dir = parent_dir_of(&dep_norm);
            self.visit(
                &dep_dir,
                &combined_rpaths,
                DfsNode {
                    path: dep_norm,
                    soname: dep_soname,
                    bytes: Arc::from(dep_vec),
                    module: dep_mod,
                    dylink: dep_dylink,
                },
            )?;
        }
        self.postorder.push(DiscoveredDso {
            path: node.path,
            soname: node.soname,
            wasm_bytes: node.bytes,
            module: node.module,
            dylink: node.dylink,
            resolved_deps,
        });
        Ok(())
    }
}

pub(super) fn collect_needed_topological(
    os: &Os,
    pid: i32,
    root: TopoRoot<'_>,
    already_loaded: impl Fn(&str, &str) -> bool,
) -> VmResult<Vec<DiscoveredDso>> {
    let view = {
        let kernel = os.lock_kernel()?;
        kernel.build_proc_view_for(pid)
    };
    let root_soname =
        parse_module_soname(&root.bytes).unwrap_or_else(|| basename_of(root.path).to_string());
    let root_rpaths = root.dylink.rpaths.clone();
    let mut collector = TopoCollector {
        os,
        view,
        cwd: root.cwd,
        ld_library_path: root.ld_library_path,
        already_loaded,
        visited_paths: BTreeSet::new(),
        visited_sonames: BTreeSet::new(),
        postorder: Vec::new(),
    };
    collector.visit(
        root.exe_dir,
        &root_rpaths,
        DfsNode {
            path: root.path.to_string(),
            soname: root_soname,
            bytes: root.bytes,
            module: root.module,
            dylink: root.dylink,
        },
    )?;
    Ok(collector.postorder)
}
