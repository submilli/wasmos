//! A module: validated, compiled, and its code at an address
//! (`docs/wasm-engine.md` §4.2).

use std::any::Any;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use wasmos_wasm_compile::layout::InstanceLayout;
use wasmos_wasm_compile::{
    Artifact, Code, Export, ExternType, FunctionSource, LibcallSite, ModuleDesc, ModuleOptions,
};

use crate::code::CodeMemory;
use crate::lazy::Runs;
use crate::locations::Locations;
use crate::engine::{Engine, TypeInfo};
use crate::error::Error;
use crate::registry::CodeInfo;
use crate::stored::{Data, Left, Traps};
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
    /// The bytes of the data segments, if they are in the module's file and not in the
    /// description.
    data: Option<Data>,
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
    /// What the embedder keeps with the module ([`Module::attach`]).
    attached: OnceLock<Arc<dyn Any + Send + Sync>>,
    listed: Listed,
}

/// What an embedder asks of a module each time it instantiates it, made the first time it is
/// asked for.
struct Listed {
    /// The imports with their types.
    imports: OnceLock<Vec<ImportType>>,
    /// The exports with their types.
    exports: OnceLock<Vec<ExportType>>,
    /// The place of each export in the description by its name: an embedder asks for
    /// hundreds of an instance by name. The names are a module's, which is why the hash
    /// is the standard library's keyed one.
    by_name: OnceLock<HashMap<Box<str>, usize>>,
    /// What the elements of the tables that are filled lazily will hold.
    lazy: OnceLock<Runs>,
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
        Self::publish(engine, engine.compiler().compile(wasm)?, None, Left::default())
    }

    /// Validates a Wasm binary and compiles it with the extensions `options` names in it:
    /// which of its globals are thread-scoped, and which of its functions is the poll
    /// (`docs/wasm-engine.md` §2.1).
    pub fn with_options(engine: &Engine, wasm: &[u8], options: &ModuleOptions) -> Result<Self, Error> {
        Self::publish(engine, engine.compiler().compile_with(wasm, options)?, None, Left::default())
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
        Self::publish(engine, engine.compiler().compile_desc(desc, source)?, None, Left::default())
    }

    /// A module of `artifact`, whose code is copied to new memory, or is in `mapped`
    /// already, and whose source locations are the artifact's, or the ones `stored` in its
    /// file.
    pub(crate) fn publish(
        engine: &Engine,
        artifact: Artifact,
        mapped: Option<(Mapping, usize)>,
        left: Left,
    ) -> Result<Self, Error> {
        let Artifact { desc, layout, code, funcs } = artifact;
        let id = NEXT_MODULE.fetch_add(1, Ordering::Relaxed);
        let Code { text, traps, libcalls, align, redirects, locations, handlers } = code;
        let module = Some((id, desc.imported_funcs));
        let locations = left.locations.unwrap_or(Locations::Held(locations));
        let (traps, data) = (left.traps.unwrap_or(Traps::Held(traps)), left.data);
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
        let attached = OnceLock::new();
        let (imports, exports, by_name) = (OnceLock::new(), OnceLock::new(), OnceLock::new());
        let listed = Listed { imports, exports, by_name, lazy: OnceLock::new() };
        let inner = Inner { id, engine, desc, layout, data, code, info, libcalls, align, types, attached, listed };
        Ok(Self { inner: Arc::new(inner) })
    }

    /// The module as an artifact again, with its text.
    pub(crate) fn artifact(&self) -> Result<Artifact, Error> {
        let inner = &self.inner;
        let text = inner.code.text().ok_or(Error::Internal("a module without its code"))?;
        let code = Code {
            text,
            traps: inner.info.traps.to_vec(),
            libcalls: inner.libcalls.clone(),
            align: inner.align,
            redirects: inner.info.redirects.clone(),
            locations: inner.info.locations.to_vec(),
            handlers: inner.info.handlers.clone(),
        };
        let mut desc = inner.desc.clone();
        if inner.data.is_some() {
            for (seg, segment) in desc.data.iter_mut().enumerate() {
                segment.bytes = self.data(seg).to_vec();
            }
        }
        Ok(Artifact {
            desc,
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

    /// Keeps `data` with the module, for [`Module::attached`]: what the embedder knows of
    /// the module that the engine does not, such as the names of its functions. A module
    /// takes it once, and every copy of the module has it; `false` if it had some already.
    pub fn attach(&self, data: Arc<dyn Any + Send + Sync>) -> bool {
        self.inner.attached.set(data).is_ok()
    }

    /// What [`Module::attach`] was given.
    pub fn attached(&self) -> Option<&Arc<dyn Any + Send + Sync>> {
        self.inner.attached.get()
    }

    /// How many bytes of code the module has.
    pub fn code_len(&self) -> usize {
        self.inner.code.len()
    }

    /// The engine that compiled the module.
    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    /// The imports of the module, in order.
    pub fn imports(&self) -> &[ImportType] {
        let desc = &self.inner.desc;
        self.inner.listed.imports.get_or_init(|| {
            let typed = desc.imports.iter().filter_map(|import| {
                let ty = desc.import_type(import)?;
                Some(ImportType { module: import.module.clone(), name: import.name.clone(), ty })
            });
            typed.collect()
        })
    }

    /// The export called `name`: the first of that name, if a description has several.
    pub(crate) fn export(&self, name: &str) -> Option<&Export> {
        let exports = &self.inner.desc.exports;
        let by_name = self.inner.listed.by_name.get_or_init(|| {
            let mut places = HashMap::with_capacity(exports.len());
            for (at, export) in exports.iter().enumerate() {
                places.entry(export.name.clone().into_boxed_str()).or_insert(at);
            }
            places
        });
        exports.get(*by_name.get(name)?)
    }

    /// The exports of the module, in order.
    pub fn exports(&self) -> &[ExportType] {
        let desc = &self.inner.desc;
        self.inner.listed.exports.get_or_init(|| {
            let typed = desc.exports.iter().filter_map(|export| {
                Some(ExportType { name: export.name.clone(), ty: desc.export_type(export)? })
            });
            typed.collect()
        })
    }

    pub(crate) fn desc(&self) -> &ModuleDesc {
        &self.inner.desc
    }

    /// The bytes of data segment `seg`: the description's, or the file's for a module
    /// that was loaded, whose description has none.
    pub(crate) fn data(&self, seg: usize) -> &[u8] {
        match &self.inner.data {
            Some(data) => data.segment(seg),
            None => self.inner.desc.data.get(seg).map_or(&[], |segment| segment.bytes.as_slice()),
        }
    }

    /// The function element `index` of `table` holds once the module's segments are
    /// applied to it, for a table that is filled lazily.
    pub(crate) fn lazy_func(&self, table: u32, index: u64) -> Option<u32> {
        let desc = &self.inner.desc;
        self.inner.listed.lazy.get_or_init(|| Runs::of(desc)).func(desc, table, index)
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
