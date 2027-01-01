//! Pure-Wasm `call_indirect` GOT function trampolines (`SUB-2946`).
//!
//! When a `dylink.0` function import cannot be bound directly to its target `Func` (because the
//! symbol is weak, forward-referenced, interposed, or resolved lazily), calling it through a Rust
//! `Func::new` host callback exits Wasm and calls `RegisteredType::root` / `Drop` on every call,
//! contending across cores on Wasmtime's shared `TypeRegistry` `RwLock`.
//!
//! Instead, this module emits a **single** Wasm trampoline module per DSO containing all of that
//! DSO's GOT-bound function imports across every signature. Each exported function loads its slot
//! from its mutable `GOT.func` `i64` global and executes `call_indirect` against the shared 64-bit
//! indirect function table. Because slot `0` of `indirect_table` is permanently null, unresolved
//! (`0`), out-of-bounds, and mistyped calls trap natively (`IndirectCallToNull`,
//! `TableOutOfBounds`, `BadSignature`), all of which [`crate::fault::trap_to_signal`] maps to
//! `SIGSEGV`.
//!
//! Packing all GOT trampolines of one DSO into a single cached `Module` keeps `Store`'s module
//! registry tiny (at most one trampoline module per DSO), avoiding O(modules * host_funcs) scans
//! in Wasmtime's `FuncRefs::fill` during instantiation.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

use wasmtime::{Engine, Extern, ExternType, Func, FuncType, Global, Linker, Module, Store, Table, ValType};

use super::reloc::make_got_func_trampoline;
use crate::dyncall::GateModule;
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_compile_error, classify_resource_error};
use crate::loader::is_dyncall_import;
use crate::process_vm::{instantiate_trampoline_in_store, store_host};
use crate::state::StoreData;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TrampolineSig {
    params: Vec<u8>,
    results: Vec<u8>,
}

/// Canonical shape of one DSO's combined GOT trampoline module: sorted `(signature, count)` pairs.
type TrampolineLayout = Vec<(TrampolineSig, usize)>;

/// Process-wide (`Host`-owned) cache of compiled Wasm GOT trampoline modules keyed by
/// `(signature, count)` layout.
#[derive(Default)]
pub(crate) struct GotTrampolineCache {
    modules: RwLock<BTreeMap<TrampolineLayout, Module>>,
}

impl GotTrampolineCache {
    fn get_or_compile(&self, engine: &Engine, layout: &TrampolineLayout) -> VmResult<Module> {
        {
            let guard = self.modules.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(m) = guard.get(layout) {
                return Ok(m.clone());
            }
        }
        let wasm = encode_trampoline_module(layout);
        let compiled = Module::new(engine, &wasm).map_err(classify_compile_error)?;
        let mut guard = self.modules.write().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.entry(layout.clone()).or_insert(compiled).clone())
    }
}

/// Deferred GOT-bound function import awaiting single-module pure-Wasm trampoline materialization.
pub(super) struct PendingGotTrampoline {
    pub(super) import_slot: usize,
    pub(super) fty: FuncType,
    pub(super) got_g: Global,
}

fn encode_val_type(ty: &ValType) -> Option<u8> {
    match ty {
        ValType::I32 => Some(0x7F),
        ValType::I64 => Some(0x7E),
        ValType::F32 => Some(0x7D),
        ValType::F64 => Some(0x7C),
        ValType::V128 => Some(0x7B),
        ValType::Ref(r) if r.is_nullable() && r.heap_type().is_func() => Some(0x70),
        ValType::Ref(r) if r.is_nullable() && r.heap_type().is_extern() => Some(0x6F),
        ValType::Ref(_) => None,
    }
}

fn encode_sig(fty: &FuncType) -> Option<TrampolineSig> {
    let mut params = Vec::with_capacity(fty.params().len());
    for p in fty.params() {
        params.push(encode_val_type(&p)?);
    }
    let mut results = Vec::with_capacity(fty.results().len());
    for r in fty.results() {
        results.push(encode_val_type(&r)?);
    }
    Some(TrampolineSig { params, results })
}

fn push_uleb(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let mut byte = u8::try_from(v & 0x7F).unwrap_or(0);
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn push_section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    push_uleb(wasm, body.len());
    wasm.extend_from_slice(body);
}

fn encode_trampoline_module(layout: &[(TrampolineSig, usize)]) -> Vec<u8> {
    let total_funcs: usize = layout.iter().map(|(_, c)| *c).fold(0, usize::saturating_add);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();

    // Type section: one function type per distinct signature in `layout`.
    let mut ty_sec = Vec::new();
    push_uleb(&mut ty_sec, layout.len());
    for (sig, _) in layout {
        ty_sec.push(0x60);
        push_uleb(&mut ty_sec, sig.params.len());
        ty_sec.extend_from_slice(&sig.params);
        push_uleb(&mut ty_sec, sig.results.len());
        ty_sec.extend_from_slice(&sig.results);
    }
    push_section(&mut wasm, 1, &ty_sec);

    // Import section: 64-bit funcref table + `total_funcs` mutable i64 GOT globals.
    let mut imp_sec = Vec::new();
    push_uleb(&mut imp_sec, total_funcs.saturating_add(1));
    push_str(&mut imp_sec, "t");
    push_str(&mut imp_sec, "t");
    imp_sec.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    for i in 0..total_funcs {
        push_str(&mut imp_sec, "g");
        let name = i.to_string();
        push_str(&mut imp_sec, &name);
        imp_sec.extend_from_slice(&[0x03, 0x7E, 0x01]);
    }
    push_section(&mut wasm, 2, &imp_sec);

    // Function section: map each trampoline function to its signature index.
    let mut fn_sec = Vec::new();
    push_uleb(&mut fn_sec, total_funcs);
    for (ty_idx, &(_, count)) in layout.iter().enumerate() {
        for _ in 0..count {
            push_uleb(&mut fn_sec, ty_idx);
        }
    }
    push_section(&mut wasm, 3, &fn_sec);

    // Export section: functions `"0"`, `"1"`, ...
    let mut exp_sec = Vec::new();
    push_uleb(&mut exp_sec, total_funcs);
    for i in 0..total_funcs {
        let name = i.to_string();
        push_str(&mut exp_sec, &name);
        exp_sec.push(0x00);
        push_uleb(&mut exp_sec, i);
    }
    push_section(&mut wasm, 7, &exp_sec);

    // Code section: forward params, load GOT slot global `i`, `call_indirect (type ty_idx) (table 0)`.
    let mut code_sec = Vec::new();
    push_uleb(&mut code_sec, total_funcs);
    let mut func_idx = 0_usize;
    for (ty_idx, (sig, count)) in layout.iter().enumerate() {
        for _ in 0..*count {
            let mut body = Vec::new();
            body.push(0x00); // zero local declarations
            for p in 0..sig.params.len() {
                body.push(0x20); // local.get
                push_uleb(&mut body, p);
            }
            body.push(0x23); // global.get
            push_uleb(&mut body, func_idx);
            body.push(0x11); // call_indirect
            push_uleb(&mut body, ty_idx);
            body.push(0x00); // table 0
            body.push(0x0B); // end
            push_uleb(&mut code_sec, body.len());
            code_sec.extend_from_slice(&body);
            func_idx = func_idx.saturating_add(1);
        }
    }
    push_section(&mut wasm, 10, &code_sec);

    wasm
}

/// Materializes all `pending` GOT function trampolines into `imports` using at most one cached
/// pure-Wasm `call_indirect` module instance, falling back to [`make_got_func_trampoline`] only
/// for signatures containing non-standard reference types.
pub(super) async fn materialize_got_trampolines(
    store: &mut Store<StoreData>,
    imports: &mut [Option<Extern>],
    pending: Vec<PendingGotTrampoline>,
    table: Table,
) -> VmResult<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut by_sig: BTreeMap<TrampolineSig, Vec<(usize, Global)>> = BTreeMap::new();
    for item in pending {
        if let Some(sig) = encode_sig(&item.fty) {
            by_sig.entry(sig).or_default().push((item.import_slot, item.got_g));
        } else {
            let func = make_got_func_trampoline(store, item.fty, item.got_g, table, "");
            if let Some(slot) = imports.get_mut(item.import_slot) {
                *slot = Some(Extern::Func(func));
            }
        }
    }
    if by_sig.is_empty() {
        return Ok(());
    }

    let mut layout = Vec::with_capacity(by_sig.len());
    let mut ordered_slots: Vec<usize> = Vec::new();
    let mut tramp_imports: Vec<Extern> = vec![Extern::Table(table)];
    for (sig, items) in by_sig {
        layout.push((sig, items.len()));
        for (import_slot, got_g) in items {
            ordered_slots.push(import_slot);
            tramp_imports.push(Extern::Global(got_g));
        }
    }

    let engine = store.engine().clone();
    let host = store_host(store);
    let module = host.got_trampolines().get_or_compile(&engine, &layout)?;
    let inst = instantiate_trampoline_in_store(store, &module, &tramp_imports).await?;
    for (local_idx, import_slot) in ordered_slots.into_iter().enumerate() {
        let name = local_idx.to_string();
        let Some(Extern::Func(func)) = inst.get_export(&mut *store, &name) else {
            return Err(
                KernelBug::Invariant("GOT trampoline module missing exported function").into(),
            );
        };
        if let Some(slot) = imports.get_mut(import_slot) {
            *slot = Some(Extern::Func(func));
        }
    }
    Ok(())
}

/// Resolves deferred `linux.*` and `dyncall_*` host function imports after GOT trampolines have
/// been instantiated, reusing already-resolved `linux.*` functions across DSOs in the same `Store`
/// so Wasmtime's `FuncRefs::push` does not re-scan every module on every DSO.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_deferred_host_imports(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    module: &Module,
    table: Table,
    gates: GateModule,
    linux_funcs: &mut BTreeMap<String, Func>,
    deferred_slots: &[usize],
    imports: &mut [Option<Extern>],
) -> VmResult<()> {
    if deferred_slots.is_empty() {
        return Ok(());
    }
    let mut cursor = 0_usize;
    for (slot_idx, imp) in module.imports().enumerate() {
        let Some(&want_slot) = deferred_slots.get(cursor) else {
            break;
        };
        if slot_idx != want_slot {
            continue;
        }
        cursor = cursor.saturating_add(1);
        let (mod_name, sym_name) = (imp.module(), imp.name());
        let ExternType::Func(fty) = imp.ty() else {
            return Err(KernelBug::Invariant("non-func deferred host import").into());
        };
        let ext = if is_dyncall_import(mod_name, sym_name) {
            Extern::Func(crate::dyncall::bind(&mut *store, fty, Some(table), gates))
        } else if let Some(&cached) = linux_funcs.get(sym_name) {
            Extern::Func(cached)
        } else {
            let resolved = linker
                .try_get_by_import(&mut *store, &imp)
                .map_err(classify_resource_error)?
                .ok_or_else(|| {
                    GuestFault::enoexec(format!("unknown linux import `{mod_name}.{sym_name}`"))
                })?;
            if let Extern::Func(f) = resolved {
                linux_funcs.insert(sym_name.to_string(), f);
            }
            resolved
        };
        if let Some(slot) = imports.get_mut(slot_idx) {
            *slot = Some(ext);
        }
    }
    Ok(())
}

/// Unwraps fully populated `imports`, failing with an invariant error if any slot is still empty.
pub(super) fn finish_imports(imports: &mut [Option<Extern>]) -> VmResult<Vec<Extern>> {
    let mut resolved = Vec::with_capacity(imports.len());
    for ext in imports.iter_mut() {
        let Some(e) = ext.take() else {
            return Err(KernelBug::Invariant("unresolved DSO import slot").into());
        };
        resolved.push(e);
    }
    Ok(resolved)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_multi_sig_wasm_trampoline_module() {
        let engine = Engine::default();
        let layout = vec![
            (
                TrampolineSig {
                    params: vec![0x7E, 0x7F],
                    results: vec![0x7E],
                },
                3,
            ),
            (
                TrampolineSig {
                    params: vec![],
                    results: vec![],
                },
                2,
            ),
        ];
        let bytes = encode_trampoline_module(&layout);
        let module =
            Module::new(&engine, &bytes).unwrap_or_else(|e| panic!("valid trampoline wasm: {e}"));
        assert_eq!(module.imports().len(), 6);
        assert_eq!(module.exports().len(), 5);
    }
}
