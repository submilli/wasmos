//! Pure engine-handle-free snapshot and symbol-scope resolution for `dylink.0` `fork()`
//! (`docs/abi.md` §8, §13; `docs/arch.md` §3.3, §7.1; `docs/arch-plan.md` M1-09).
//!
//! [`ParentDynSnapshot`] retains **zero** handles of the parent's store (`Instance`, `Memory`,
//! `Global`, `Table`, `Func`, `Tag`), guaranteeing by construction that no handle from
//! `parent_vm.store` can cross into `child_store`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use wasmos_abi::{EXPORT_SIGNAL_POLL, PAGE_SIZE, TargetHeader};
use wasmos_kernel::dylink::DylinkMetadata;
use wasmos_wasm_engine::{Global, Module, Thread};

use crate::error::KernelBug;
use crate::proc_store::thread_global;
use crate::process_vm::ProcessVm;

pub(super) struct DsoCloneSpec {
    pub(super) handle: u64,
    pub(super) path: String,
    pub(super) soname: String,
    pub(super) wasm_bytes: Arc<[u8]>,
    pub(super) wasm_budget: Option<wasmos_kernel::budget::SharedBudgetGuard>,
    pub(super) module: Module,
    pub(super) target_header: TargetHeader,
    pub(super) dylink: DylinkMetadata,
    pub(super) mem_base: u64,
    pub(super) mem_size: u64,
    pub(super) table_base: u64,
    pub(super) table_size: u64,
    pub(super) global_scope: bool,
    pub(super) ctors_ran: bool,
    pub(super) ctor_slot: Option<u64>,
    pub(super) deps: Vec<usize>,
    pub(super) tls_size: u64,
    pub(super) tls_align: u64,
    pub(super) exported_func_weak: BTreeMap<String, bool>,
    pub(super) func_slots: BTreeMap<String, u64>,
    pub(super) local_got_mem_vals: Vec<(String, i64)>,
    pub(super) local_got_func_vals: Vec<(String, i64)>,
}

/// Engine-handle-free snapshot of a parent process's [`crate::state::DynamicProcessVm`].
pub(crate) struct ParentDynSnapshot {
    pub(super) table_size: u64,
    pub(super) global_order: Vec<usize>,
    pub(super) next_handle: u64,
    pub(super) ld_library_path: String,
    pub(super) exe_dir: String,
    pub(super) dladdr_strings: BTreeMap<String, u64>,
    pub(super) extra_table_slots: Vec<(u64, usize, String)>,
    pub(super) got_mem_vals: Vec<(String, i64)>,
    pub(super) got_func_vals: Vec<(String, i64)>,
    pub(super) tls_reloc_specs: Vec<(Option<usize>, String, usize, u64)>,
    pub(super) dso_specs: Vec<DsoCloneSpec>,
}

impl ParentDynSnapshot {
    /// Returns each loaded DSO's static data range `[mem_base, mem_base + mem_size)` so fork copy
    /// can test whether a page may have been written during child DSO instantiation in O(#DSOs).
    #[must_use]
    pub(crate) fn dso_data_ranges(&self) -> Vec<(u64, u64)> {
        self.dso_specs
            .iter()
            .filter(|d| d.mem_size > 0)
            .map(|d| (d.mem_base, d.mem_base.saturating_add(d.mem_size)))
            .collect()
    }

    /// Returns `true` if 64 KiB page `page_idx` overlaps page 0 or any loaded DSO's static data
    /// segment (`[mem_base, mem_base + mem_size)`), i.e. could be written during DSO instantiation.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn page_may_be_touched_by_instantiation(&self, page_idx: u64) -> bool {
        page_overlaps_dso_data(&self.dso_data_ranges(), page_idx)
    }
}

/// Returns `true` if 64 KiB page `page_idx` overlaps page 0 or any `(start, end)` DSO data span.
#[must_use]
pub(crate) fn page_overlaps_dso_data(dso_ranges: &[(u64, u64)], page_idx: u64) -> bool {
    if page_idx == 0 {
        return true;
    }
    let page_start = page_idx.saturating_mul(PAGE_SIZE);
    let page_end = page_start.saturating_add(PAGE_SIZE);
    dso_ranges
        .iter()
        .any(|&(start, end)| start < page_end && end > page_start)
}

/// Snapshots `parent_vm`'s dynamic linker metadata and GOT values without retaining any
/// `parent_vm.store` handles.
pub(crate) fn snapshot_parent_dyn_state(
    parent_vm: &ProcessVm,
    thread: &Thread,
) -> Result<ParentDynSnapshot, KernelBug> {
    let ProcessVm {
        store: parent_store,
        dyn_state,
        ..
    } = parent_vm;
    let ds = dyn_state
        .as_ref()
        .ok_or(KernelBug::Invariant("missing parent dyn_state on fork"))?;
    // The child is the thread that forks: what a thread has of its own is read from it.
    let word = |g: Global| thread_global(parent_store, thread, g).ok().and_then(|v| v.i64()).unwrap_or(0);
    let table_size = ds.indirect_table.size(parent_store).map_err(KernelBug::Engine)?;
    let got_mem_vals = ds
        .got_mem
        .iter()
        .map(|(k, &g)| (k.clone(), word(g)))
        .collect();
    let got_func_vals = ds
        .got_func
        .iter()
        .map(|(k, &g)| (k.clone(), word(g)))
        .collect();
    let tls_reloc_specs = ds
        .tls_got_relocs
        .iter()
        .map(|(owner, k, _, idx, off)| (*owner, k.clone(), *idx, *off))
        .collect();
    let dso_specs = ds
        .modules
        .iter()
        .map(|m| {
            let local_got_mem_vals = m
                .local_got_mem
                .iter()
                .map(|(k, &g)| (k.clone(), word(g)))
                .collect();
            let local_got_func_vals = m
                .local_got_func
                .iter()
                .map(|(k, &g)| (k.clone(), word(g)))
                .collect();
            DsoCloneSpec {
                handle: m.handle,
                path: m.path.clone(),
                soname: m.soname.clone(),
                wasm_bytes: Arc::clone(&m.wasm_bytes),
                wasm_budget: m.wasm_budget.clone(),
                module: m.module.clone(),
                target_header: m.target_header,
                dylink: m.dylink.clone(),
                mem_base: m.mem_base,
                mem_size: m.mem_size,
                table_base: m.table_base,
                table_size: m.table_size,
                global_scope: m.global_scope,
                ctors_ran: m.ctors_ran,
                ctor_slot: m.ctor_slot,
                deps: m.deps.clone(),
                tls_size: m.tls_size,
                tls_align: m.tls_align,
                exported_func_weak: m
                    .exported_funcs
                    .iter()
                    .map(|(name, &(_, is_weak))| (name.clone(), is_weak))
                    .collect(),
                func_slots: m.func_slots.clone(),
                local_got_mem_vals,
                local_got_func_vals,
            }
        })
        .collect();

    Ok(ParentDynSnapshot {
        table_size,
        global_order: ds.global_order.clone(),
        next_handle: ds.next_handle,
        ld_library_path: ds.ld_library_path.clone(),
        exe_dir: ds.exe_dir.clone(),
        dladdr_strings: ds.dladdr_strings.clone(),
        extra_table_slots: ds.extra_table_slots.clone(),
        got_mem_vals,
        got_func_vals,
        tls_reloc_specs,
        dso_specs,
    })
}

pub(super) fn build_spec_search_order(
    dso_specs: &[DsoCloneSpec],
    global_order: &[usize],
    dso_idx: usize,
    sym_name: &str,
) -> Vec<usize> {
    let mut order = global_order.to_vec();
    if sym_name == EXPORT_SIGNAL_POLL {
        for i in 0..dso_specs.len() {
            if !order.contains(&i) {
                order.push(i);
            }
        }
        return order;
    }
    let Some(spec) = dso_specs.get(dso_idx) else {
        return order;
    };
    if spec.handle == 1 {
        for i in 0..dso_idx {
            if !order.contains(&i) {
                order.push(i);
            }
        }
    } else if !spec.global_scope {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(dso_idx);
        visited.insert(dso_idx);
        while let Some(cur) = queue.pop_front() {
            if !order.contains(&cur) {
                order.push(cur);
            }
            if let Some(d) = dso_specs.get(cur) {
                for &dep in &d.deps {
                    if visited.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }
    }
    order
}

pub(super) fn resolve_spec_winner(
    specs: &[DsoCloneSpec],
    sym_name: &str,
    search_order: &[usize],
) -> Option<usize> {
    let mut weak_hit: Option<usize> = None;
    for &idx in search_order {
        let Some(spec) = specs.get(idx) else {
            continue;
        };
        if let Some(&is_weak) = spec.exported_func_weak.get(sym_name) {
            if !is_weak {
                return Some(idx);
            }
            if weak_hit.is_none() {
                weak_hit = Some(idx);
            }
        }
    }
    weak_hit
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmos_wasm_engine::{Config, Engine};

    fn dummy_spec(
        module: &Module,
        handle: u64,
        mem_base: u64,
        mem_size: u64,
        global_scope: bool,
        deps: Vec<usize>,
        exports: &[(&str, bool)],
    ) -> DsoCloneSpec {
        let wasm = b"\0asm\x01\0\0\0";
        DsoCloneSpec {
            handle,
            path: format!("/lib/dso_{handle}.so"),
            soname: format!("dso_{handle}.so"),
            wasm_bytes: Arc::from(wasm.as_slice()),
            wasm_budget: None,
            module: module.clone(),
            target_header: TargetHeader {
                major: 2,
                minor: 0,
                profile: 0,
                flags: 0,
            },
            dylink: DylinkMetadata::default(),
            mem_base,
            mem_size,
            table_base: 2,
            table_size: 0,
            global_scope,
            ctors_ran: true,
            ctor_slot: None,
            deps,
            tls_size: 0,
            tls_align: 16,
            exported_func_weak: exports.iter().map(|&(n, w)| (n.to_string(), w)).collect(),
            func_slots: BTreeMap::new(),
            local_got_mem_vals: Vec::new(),
            local_got_func_vals: Vec::new(),
        }
    }

    #[test]
    fn instantiation_touch_predicate_covers_only_page0_and_dso_data_ranges() {
        let Ok(module) = Engine::new(&Config::default()).and_then(|e| Module::new(&e, b"\0asm\x01\0\0\0")) else {
            assert_eq!(1, 2, "minimal empty Wasm module must compile");
            return;
        };
        let snap = ParentDynSnapshot {
            table_size: 2,
            global_order: vec![1, 0],
            next_handle: 3,
            ld_library_path: String::new(),
            exe_dir: "/bin".to_string(),
            dladdr_strings: BTreeMap::new(),
            extra_table_slots: Vec::new(),
            got_mem_vals: Vec::new(),
            got_func_vals: Vec::new(),
            tls_reloc_specs: Vec::new(),
            dso_specs: vec![
                dummy_spec(&module, 2, PAGE_SIZE, 4096, true, vec![], &[]),
                dummy_spec(&module, 1, PAGE_SIZE * 3 + 128, PAGE_SIZE + 64, true, vec![0], &[]),
            ],
        };
        assert!(snap.page_may_be_touched_by_instantiation(0));
        assert!(snap.page_may_be_touched_by_instantiation(1));
        assert!(!snap.page_may_be_touched_by_instantiation(2));
        assert!(snap.page_may_be_touched_by_instantiation(3));
        assert!(snap.page_may_be_touched_by_instantiation(4));
        assert!(!snap.page_may_be_touched_by_instantiation(5));
    }

    #[test]
    fn spec_search_order_and_winner_respect_strong_over_weak_and_rtld_local_scope() {
        let Ok(module) = Engine::new(&Config::default()).and_then(|e| Module::new(&e, b"\0asm\x01\0\0\0")) else {
            assert_eq!(1, 2, "minimal empty Wasm module must compile");
            return;
        };
        let specs = vec![
            dummy_spec(&module, 2, PAGE_SIZE, 64, true, vec![], &[("sym", true), ("__submilli_signal_poll", false)]),
            dummy_spec(&module, 1, PAGE_SIZE * 2, 64, true, vec![0], &[]),
            dummy_spec(&module, 3, PAGE_SIZE * 3, 64, false, vec![], &[("local_fn", false), ("only_weak", true)]),
            dummy_spec(&module, 4, PAGE_SIZE * 4, 64, false, vec![2], &[]),
            dummy_spec(&module, 5, PAGE_SIZE * 5, 64, true, vec![], &[("sym", false)]),
        ];
        let global_order = vec![1, 0, 4];

        // Strong override in later global DSO (`idx = 4`) beats weak definition in `idx = 0`.
        let ord_main = build_spec_search_order(&specs, &global_order, 1, "sym");
        assert_eq!(resolve_spec_winner(&specs, "sym", &ord_main), Some(4));

        // `RTLD_LOCAL` DSO (`idx = 3`) sees its `DT_NEEDED` local dependency (`idx = 2`),
        // while `main` (`idx = 1`) does NOT see `RTLD_LOCAL` symbols.
        let ord_local = build_spec_search_order(&specs, &global_order, 3, "local_fn");
        assert_eq!(resolve_spec_winner(&specs, "local_fn", &ord_local), Some(2));
        let ord_main_local = build_spec_search_order(&specs, &global_order, 1, "local_fn");
        assert_eq!(resolve_spec_winner(&specs, "local_fn", &ord_main_local), None);

        // `__submilli_signal_poll` resolves even from an `RTLD_LOCAL` module.
        let ord_poll = build_spec_search_order(&specs, &global_order, 3, EXPORT_SIGNAL_POLL);
        assert_eq!(resolve_spec_winner(&specs, EXPORT_SIGNAL_POLL, &ord_poll), Some(0));
    }
}
