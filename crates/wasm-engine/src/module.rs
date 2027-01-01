//! A module: validated, compiled, and its code at an address
//! (`docs/wasm-engine.md` §4.2).

use std::sync::Arc;

use wasmos_wasm_compile::layout::InstanceLayout;
use wasmos_wasm_compile::{Artifact, ExternType, ModuleDesc};

use crate::code::CodeMemory;
use crate::engine::{Engine, TypeInfo};
use crate::error::Error;

/// A compiled module. Cheap to clone; its code is freed when the last clone and the last
/// store that instantiated it are gone.
#[derive(Clone)]
pub struct Module {
    inner: Arc<Inner>,
}

struct Inner {
    engine: Engine,
    desc: ModuleDesc,
    layout: InstanceLayout,
    code: CodeMemory,
    /// The offset in the code of each function the module defines.
    funcs: Vec<u32>,
    /// The engine's record of each type of the module.
    types: Vec<Arc<TypeInfo>>,
}

/// What a module imports, in the order it has to be given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportType {
    /// The module name.
    pub module: String,
    /// The field name.
    pub name: String,
    /// The type it has to have.
    pub ty: ExternType,
}

/// What a module exports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportType {
    /// The name.
    pub name: String,
    /// Its type.
    pub ty: ExternType,
}

impl Module {
    /// Validates a Wasm binary and compiles it.
    pub fn new(engine: &Engine, wasm: &[u8]) -> Result<Self, Error> {
        let Artifact { desc, layout, code, funcs } = engine.compiler().compile(wasm)?;
        let code = CodeMemory::publish(&code)?;
        let types = desc.types.iter().map(|ty| engine.type_info(ty)).collect();
        let inner = Inner { engine: engine.clone(), desc, layout, code, funcs, types };
        Ok(Self { inner: Arc::new(inner) })
    }

    /// The engine that compiled the module.
    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    /// The imports of the module, in order.
    pub fn imports(&self) -> Vec<ImportType> {
        let desc = &self.inner.desc;
        let typed = desc.imports.iter().filter_map(|import| {
            let ty = desc.import_type(import)?;
            Some(ImportType { module: import.module.clone(), name: import.name.clone(), ty })
        });
        typed.collect()
    }

    /// The exports of the module, in order.
    pub fn exports(&self) -> Vec<ExportType> {
        let desc = &self.inner.desc;
        let typed = desc.exports.iter().filter_map(|export| {
            Some(ExportType { name: export.name.clone(), ty: desc.export_type(export)? })
        });
        typed.collect()
    }

    pub(crate) fn desc(&self) -> &ModuleDesc {
        &self.inner.desc
    }

    pub(crate) fn layout(&self) -> &InstanceLayout {
        &self.inner.layout
    }

    /// The engine's record of the module's type `ty`.
    pub(crate) fn type_info(&self, ty: u32) -> Option<&Arc<TypeInfo>> {
        self.inner.types.get(usize::try_from(ty).ok()?)
    }

    pub(crate) fn types(&self) -> &[Arc<TypeInfo>] {
        &self.inner.types
    }

    /// The engine's record of the type of function `func`.
    pub(crate) fn func_type_info(&self, func: u32) -> Option<&Arc<TypeInfo>> {
        let ty = self.inner.desc.funcs.get(usize::try_from(func).ok()?)?;
        self.type_info(*ty)
    }

    /// The address of the code of function `func`, which the module defines.
    pub(crate) fn func_address(&self, func: u32) -> Option<usize> {
        let defined = func.checked_sub(self.inner.desc.imported_funcs)?;
        let offset = self.inner.funcs.get(usize::try_from(defined).ok()?)?;
        self.inner.code.address(*offset)
    }
}
