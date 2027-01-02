//! Batch export counting and `RTLD_NOW` strong-import validation for `dylink.0` batches.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use wasmos_wasm_engine::ExternType;

use super::batch::DsoBatchItem;
use super::reloc::is_synthetic_linker_export;
use crate::error::GuestFault;
use crate::linker::Linker;
use crate::proc_store::Store;
use crate::state::{DynamicProcessVm, LoadedDso};

/// How many modules of `batch` export each name and are not instantiated yet.
pub(super) fn collect_batch_export_counts(batch: &[DsoBatchItem]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in batch {
        for exp in item.disc.module.exports() {
            if !is_synthetic_linker_export(&exp.name) {
                let entry = counts.entry(exp.name.clone()).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
    }
    counts
}

/// Takes the exports of `dso`, which is instantiated now, out of the counts.
pub(super) fn note_instantiated(counts: &mut BTreeMap<String, usize>, dso: &LoadedDso) {
    for exp in dso.module.exports() {
        if !is_synthetic_linker_export(&exp.name) {
            if let Some(count) = counts.get_mut(&exp.name) {
                *count = count.saturating_sub(1);
            }
        }
    }
}

pub(super) fn validate_strict_now(
    linker: &Linker,
    store: &mut Store,
    dyn_state: &DynamicProcessVm,
    batch: &[DsoBatchItem],
    batch_exports: &BTreeMap<String, usize>,
) -> Result<(), GuestFault> {
    let mut reachable_existing: BTreeSet<usize> = dyn_state.global_order.iter().copied().collect();
    for item in batch {
        for (dep_path, dep_so) in &item.disc.resolved_deps {
            if let Some(found) = dyn_state.find_loaded(dep_path, dep_so) {
                for trans_idx in dyn_state.build_local_search_order(found) {
                    reachable_existing.insert(trans_idx);
                }
            }
        }
    }

    for item in batch {
        for imp in item.disc.module.imports() {
            let m = imp.module.as_str();
            let s = imp.name.as_str();
            if item.disc.dylink.is_weak_import(m, s) {
                continue;
            }
            if m == "GOT.mem" {
                let in_batch = batch_exports.contains_key(s);
                let in_existing = reachable_existing.iter().any(|&i| {
                    dyn_state.modules.get(i).is_some_and(|d| {
                        d.exported_data.contains_key(s) || d.exported_funcs.contains_key(s)
                    })
                });
                if !in_batch && !in_existing {
                    return Err(GuestFault::enoexec(format!(
                        "Error relocating {}: {}: symbol not found",
                        item.disc.path, s
                    )));
                }
            } else if (m == "GOT.func" || (m == "env" && matches!(imp.ty, ExternType::Func(_))))
                && linker.try_get_by_import(store, imp).is_none()
            {
                let in_batch = batch_exports.contains_key(s);
                let in_existing = reachable_existing.iter().any(|&i| {
                    dyn_state
                        .modules
                        .get(i)
                        .is_some_and(|d| d.exported_funcs.contains_key(s))
                });
                if !in_batch && !in_existing {
                    return Err(GuestFault::enoexec(format!(
                        "Error relocating {}: {}: symbol not found",
                        item.disc.path, s
                    )));
                }
            }
        }
    }
    Ok(())
}
