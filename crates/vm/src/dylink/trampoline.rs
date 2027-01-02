//! The trampolines of `GOT.func` imports, as compiled code (`SUB-2946`).
//!
//! A function import of a `dylink.0` module that cannot be bound to its target when the
//! module is instantiated (the symbol is weak, defined by a module still to come,
//! interposed, or bound lazily) is bound to a trampoline: a function that reads the symbol's
//! `GOT.func` global and calls the function in that slot of the process's table. As a host
//! function that was a call out of compiled code and back into it for every call the
//! program made through one, and a host function of its own for every such import of every
//! module.
//!
//! Here all of one module's trampolines are one module of WebAssembly. Each of its exports
//! takes its parameters, reads its own imported `i64` global and does `call_indirect` through
//! the imported table, so a call through a `GOT.func` entry never leaves compiled code.
//! Slot `0` of the table is never a function, so an entry that is not bound yet (`0`), one
//! outside the table and one of another type trap where the call is made
//! (`UninitializedElement`, `UndefinedElement`, `IndirectCallTypeMismatch`), each of which
//! [`crate::fault::trap_to_signal`] makes `SIGSEGV`, as the host function did.
//!
//! The module depends only on how many imports there are of each signature, so it is
//! compiled once for a Host and that shape ([`GotTrampolineCache`]) and instantiated in each
//! process that needs it, as an instance of the kernel's own
//! ([`instantiate_own_in_store`]).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

use wasmos_wasm_engine::{Engine, Extern, FuncType, Global, Module, Table, ValType};

use super::reloc::make_got_func_trampoline;
use crate::error::KernelBug;
use crate::fault::{VmResult, classify_compile_error};
use crate::proc_store::Store;
use crate::process_vm::{instantiate_own_in_store, store_host};

/// The most shapes a Host keeps a compiled module for. A shape is the guest's to choose (the
/// imports of a module it loads), so what is kept of them is bounded; a shape beyond it is
/// compiled for each use.
const KEPT_SHAPES: usize = 256;

/// A signature as the bytes of its value types in a binary: parameters, results.
type Signature = (Vec<u8>, Vec<u8>);

/// What a trampoline module is made for: each signature, in order, and how many functions
/// of it.
type Shape = Vec<(Signature, usize)>;

/// The trampoline modules a Host has compiled, by shape.
#[derive(Default)]
pub(crate) struct GotTrampolineCache {
    modules: RwLock<BTreeMap<Shape, Module>>,
}

impl GotTrampolineCache {
    fn get_or_compile(&self, engine: &Engine, shape: &Shape) -> VmResult<Module> {
        let kept = self.modules.read().unwrap_or_else(PoisonError::into_inner).get(shape).cloned();
        if let Some(module) = kept {
            return Ok(module);
        }
        // Outside the lock: two processes may compile the same shape, and one is kept.
        let compiled = Module::new(engine, &encode(shape)).map_err(classify_compile_error)?;
        let mut modules = self.modules.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(module) = modules.get(shape) {
            return Ok(module.clone());
        }
        if modules.len() < KEPT_SHAPES {
            modules.insert(shape.clone(), compiled.clone());
        }
        Ok(compiled)
    }
}

/// An import of a module that is being instantiated, as it was resolved.
pub(super) enum Import {
    /// To this.
    Bound(Extern),
    /// A function of this type that goes through the `GOT.func` global.
    Through(FuncType, Global),
}

/// The byte of a value type in a binary. A reference to an exception has none here: no
/// function a module imports can take or return one.
const fn value_type(ty: ValType) -> Option<u8> {
    match ty {
        ValType::I32 => Some(0x7f),
        ValType::I64 => Some(0x7e),
        ValType::F32 => Some(0x7d),
        ValType::F64 => Some(0x7c),
        ValType::V128 => Some(0x7b),
        ValType::FuncRef => Some(0x70),
        ValType::ExternRef => Some(0x6f),
        ValType::ExnRef => None,
    }
}

fn signature(ty: &FuncType) -> Option<Signature> {
    let bytes = |types: &[ValType]| types.iter().map(|ty| value_type(*ty)).collect::<Option<Vec<u8>>>();
    Some((bytes(ty.params())?, bytes(ty.results())?))
}

fn uleb(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7f).unwrap_or(0) | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).unwrap_or(0));
}

fn name(out: &mut Vec<u8>, name: &str) {
    uleb(out, name.len());
    out.extend_from_slice(name.as_bytes());
}

fn section(wasm: &mut Vec<u8>, id: u8, body: &[u8]) {
    wasm.push(id);
    uleb(wasm, body.len());
    wasm.extend_from_slice(body);
}

/// The module of `shape`: imports the table as `t.t` and the globals as `g.0`, `g.1`, ...,
/// and exports the trampoline of global `n` as `n`.
fn encode(shape: &[(Signature, usize)]) -> Vec<u8> {
    let count = shape.iter().map(|(_, count)| *count).fold(0, usize::saturating_add);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();

    let mut types = Vec::new();
    uleb(&mut types, shape.len());
    for ((params, results), _) in shape {
        types.push(0x60);
        uleb(&mut types, params.len());
        types.extend_from_slice(params);
        uleb(&mut types, results.len());
        types.extend_from_slice(results);
    }
    section(&mut wasm, 1, &types);

    // A table of functions indexed by `i64` with no maximum, and a mutable `i64` global
    // for each trampoline.
    let mut imports = Vec::new();
    uleb(&mut imports, count.saturating_add(1));
    name(&mut imports, "t");
    name(&mut imports, "t");
    imports.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    for index in 0..count {
        name(&mut imports, "g");
        name(&mut imports, &index.to_string());
        imports.extend_from_slice(&[0x03, 0x7e, 0x01]);
    }
    section(&mut wasm, 2, &imports);

    let of_each = || shape.iter().enumerate().flat_map(|(ty, (sig, count))| std::iter::repeat_n((ty, sig), *count));
    let mut funcs = Vec::new();
    uleb(&mut funcs, count);
    for (ty, _) in of_each() {
        uleb(&mut funcs, ty);
    }
    section(&mut wasm, 3, &funcs);

    let mut exports = Vec::new();
    uleb(&mut exports, count);
    for index in 0..count {
        name(&mut exports, &index.to_string());
        exports.push(0x00);
        uleb(&mut exports, index);
    }
    section(&mut wasm, 7, &exports);

    let mut code = Vec::new();
    uleb(&mut code, count);
    for (index, (ty, (params, _))) in of_each().enumerate() {
        // No locals; the parameters, the slot, `call_indirect` of the type through table 0.
        let mut body = vec![0x00];
        for param in 0..params.len() {
            body.push(0x20);
            uleb(&mut body, param);
        }
        body.push(0x23);
        uleb(&mut body, index);
        body.push(0x11);
        uleb(&mut body, ty);
        body.extend_from_slice(&[0x00, 0x0b]);
        uleb(&mut code, body.len());
        code.extend_from_slice(&body);
    }
    section(&mut wasm, 10, &code);
    wasm
}

/// The imports of a module in their order, with a trampoline for each that goes through a
/// `GOT.func` global: all of them functions of one module, instantiated here in `store`.
pub(super) fn bind_imports(store: &mut Store, imports: Vec<Import>, table: Table) -> VmResult<Vec<Extern>> {
    // The trampolines by signature, each with where its import is.
    let mut through: BTreeMap<Signature, Vec<(usize, Global)>> = BTreeMap::new();
    let mut bound: Vec<Option<Extern>> = Vec::with_capacity(imports.len());
    for (at, import) in imports.into_iter().enumerate() {
        bound.push(match import {
            Import::Bound(to) => Some(to),
            Import::Through(ty, got) => match signature(&ty) {
                Some(sig) => {
                    through.entry(sig).or_default().push((at, got));
                    None
                }
                // A type with no encoding: the host function, which refuses what it cannot be.
                None => Some(Extern::Func(make_got_func_trampoline(store, ty, got, table)?)),
            },
        });
    }
    if !through.is_empty() {
        let mut shape = Vec::with_capacity(through.len());
        let mut places = Vec::new();
        let mut given = vec![Extern::Table(table)];
        for (sig, items) in through {
            shape.push((sig, items.len()));
            for (at, got) in items {
                places.push(at);
                given.push(Extern::Global(got));
            }
        }
        let module = store_host(store).got_trampolines().get_or_compile(store.engine(), &shape)?;
        let instance = instantiate_own_in_store(store, &module, &given)?;
        for (index, at) in places.into_iter().enumerate() {
            let func = instance.func(store, &index.to_string()).map_err(KernelBug::Engine)?;
            let (Some(func), Some(slot)) = (func, bound.get_mut(at)) else {
                return Err(KernelBug::Invariant("a GOT trampoline module without one of its functions").into());
            };
            *slot = Some(Extern::Func(func));
        }
    }
    bound.into_iter().collect::<Option<Vec<Extern>>>().ok_or_else(|| KernelBug::Invariant("an import left unbound").into())
}

#[cfg(test)]
#[path = "trampoline_tests.rs"]
mod tests;
