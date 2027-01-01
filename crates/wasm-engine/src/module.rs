//! A module: validated, compiled, and its code at an address
//! (`docs/wasm-engine.md` §4.2).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use wasmos_wasm_compile::layout::InstanceLayout;
use wasmos_wasm_compile::{
    Artifact, Code, ExternType, FunctionSource, LibcallSite, ModuleDesc, ModuleOptions,
};

use crate::code::CodeMemory;
use crate::engine::{Engine, TypeInfo};
use crate::error::Error;
use crate::registry::CodeInfo;
use crate::sys::Mapping;

/// Every module of the process has its own number, which a frame of a trap names it by.
static NEXT_MODULE: AtomicU64 = AtomicU64::new(1);

/// A compiled module. Cheap to clone; its code is freed when the last clone and the last
/// store that instantiated it are gone.
#[derive(Clone)]
pub struct Module {
    inner: Arc<Inner>,
}

struct Inner {
    id: u64,
    engine: Engine,
    desc: ModuleDesc,
    layout: InstanceLayout,
    code: CodeMemory,
    /// What the fault handler knows of the code: its trap sites, its redirections, where
    /// each function starts.
    info: Arc<CodeInfo>,
    /// The places of the code that hold the address of a function of the runtime, and the
    /// alignment the code was linked for: what storing the module needs again.
    libcalls: Vec<LibcallSite>,
    align: u32,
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
    /// Validates a Wasm binary and compiles it, as the specification has it.
    pub fn new(engine: &Engine, wasm: &[u8]) -> Result<Self, Error> {
        Self::publish(engine, engine.compiler().compile(wasm)?, None)
    }

    /// Validates a Wasm binary and compiles it with the extensions `options` names in it:
    /// which of its globals are thread-scoped, and which of its functions is the poll
    /// (`docs/wasm-engine.md` §2.1).
    pub fn with_options(engine: &Engine, wasm: &[u8], options: &ModuleOptions) -> Result<Self, Error> {
        Self::publish(engine, engine.compiler().compile_with(wasm, options)?, None)
    }

    /// Validates a module that is described by a structure and compiles it, with the
    /// bodies of its functions from `source` (`docs/wasm-engine.md` §5.5). A module can be
    /// made this way at any time, also by a host function while its store runs.
    ///
    /// The engine does not check a body the source gives as machine code; that it is safe
    /// is the embedder's to say.
    pub fn from_desc(
        engine: &Engine,
        desc: ModuleDesc,
        source: &dyn FunctionSource,
    ) -> Result<Self, Error> {
        Self::publish(engine, engine.compiler().compile_desc(desc, source)?, None)
    }

    /// A module of `artifact`, whose code is copied to new memory, or is in `mapped`
    /// already.
    pub(crate) fn publish(
        engine: &Engine,
        artifact: Artifact,
        mapped: Option<(Mapping, usize)>,
    ) -> Result<Self, Error> {
        let Artifact { desc, layout, code, funcs } = artifact;
        let id = NEXT_MODULE.fetch_add(1, Ordering::Relaxed);
        let Code { text, traps, libcalls, align, redirects, locations, handlers } = code;
        let module = Some((id, desc.imported_funcs));
        let info = Arc::new(CodeInfo { traps, redirects, module, funcs, locations, handlers });
        let code = match mapped {
            Some((mapping, len)) => CodeMemory::adopt(mapping, len, &libcalls, Arc::clone(&info))?,
            None => {
                // The sites and the rest are in `info`; only the text and the libcalls
                // are needed to publish.
                let code = Code { text, libcalls: libcalls.clone(), align, ..Code::default() };
                CodeMemory::publish(&code, Arc::clone(&info))?
            }
        };
        let types = desc.types.iter().map(|ty| engine.type_info(ty)).collect();
        let engine = engine.clone();
        let inner = Inner { id, engine, desc, layout, code, info, libcalls, align, types };
        Ok(Self { inner: Arc::new(inner) })
    }

    /// The module as an artifact again, with its text.
    pub(crate) fn artifact(&self) -> Result<Artifact, Error> {
        let inner = &self.inner;
        let text = inner.code.text().ok_or(Error::Internal("a module without its code"))?;
        let code = Code {
            text,
            traps: inner.info.traps.clone(),
            libcalls: inner.libcalls.clone(),
            align: inner.align,
            redirects: inner.info.redirects.clone(),
            locations: inner.info.locations.clone(),
            handlers: inner.info.handlers.clone(),
        };
        Ok(Artifact {
            desc: inner.desc.clone(),
            layout: inner.layout.clone(),
            code,
            funcs: inner.info.funcs.clone(),
        })
    }

    /// The number of the module, which is what a [`Frame`](crate::Frame) of a trap names
    /// it by. No two modules of a process have the same.
    pub fn id(&self) -> u64 {
        self.inner.id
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
        let offset = self.inner.info.funcs.get(usize::try_from(defined).ok()?)?;
        self.inner.code.address(*offset)
    }
}
