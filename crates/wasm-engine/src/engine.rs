//! The engine: a compiler, and what every store of it shares
//! (`docs/wasm-engine.md` §4.1).

use std::collections::HashMap;
use std::io;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use wasmos_wasm_compile::layout::MemoryPlan;
use wasmos_wasm_compile::{AddrType, Compiler, FuncType, Options};

use crate::code::CodeMemory;
use crate::config::{Config, MIN_HOST_STACK};
use crate::error::Error;
use crate::registry::CodeInfo;
use crate::sys;

/// A compiler for this host and the function types it has seen. Cheap to clone; every
/// clone is the same engine.
#[derive(Clone)]
pub struct Engine {
    inner: Arc<Inner>,
}

struct Inner {
    config: Config,
    compiler: Compiler,
    /// Every function type a module or a host function of this engine has, by type.
    types: Mutex<HashMap<FuncType, Arc<TypeInfo>>>,
    /// The epoch: what a thread's deadline is compared with at a safepoint. Compiled code
    /// reads it through its address, which is the same for as long as the engine lives.
    epoch: AtomicU64,
}

/// A function type as the engine knows it.
pub(crate) struct TypeInfo {
    /// The identifier compiled code compares at an indirect call. Equal for equal types,
    /// in every module of the engine.
    pub(crate) id: u64,
    /// The type.
    pub(crate) ty: FuncType,
    /// The trampolines of the type, compiled when first asked for.
    trampolines: OnceLock<Result<Published, String>>,
}

/// The two trampolines of a function type, at their addresses
/// (`docs/wasm-engine.md` §3.5).
pub(crate) struct Published {
    /// Keeps the code mapped.
    _code: CodeMemory,
    /// What the host calls to run a compiled function of the type.
    pub(crate) entry: usize,
    /// The code of a host function of the type.
    pub(crate) host: usize,
}

impl Engine {
    /// An engine for this host.
    pub fn new(config: &Config) -> Result<Self, Error> {
        let room = config.stack_size.checked_sub(config.host_stack);
        if config.host_stack < MIN_HOST_STACK || room.is_none_or(|room| room < MIN_HOST_STACK) {
            return Err(Error::Arguments(format!(
                "a stack of {} bytes with {} for the host leaves too little for one of them",
                config.stack_size, config.host_stack
            )));
        }
        let memory =
            MemoryPlan { guard: config.memory_guard, reservation64: config.memory64_reservation };
        // What compiled code will assume of a memory, checked before any is compiled. Each
        // memory is checked against the same plan when it is made (`MemoryData::new`).
        for addr in [AddrType::I32, AddrType::I64] {
            if !memory.admits(addr, memory.reservation(addr), memory.guard) {
                return Err(Error::Arguments(format!(
                    "a memory reservation of {:#x} bytes with a guard of {:#x}: the reservation \
                     has to be a power of two of at least 64 KiB, and the two have to fit the \
                     address space",
                    memory.reservation(addr),
                    memory.guard
                )));
            }
        }
        let options = Options {
            memory,
            baseline: config.baseline,
            safepoints: config.safepoints,
            locations: config.locations,
            force_veneers: config.force_veneers,
        };
        let compiler = Compiler::for_host(&options)?;
        sys::install_fault_handler()?;
        let types = Mutex::new(HashMap::new());
        let inner = Inner { config: *config, compiler, types, epoch: AtomicU64::new(0) };
        Ok(Self { inner: Arc::new(inner) })
    }

    /// What the engine was made with.
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// The engine's epoch: a counter the embedder advances, which a thread's deadline is
    /// measured in (`docs/wasm-engine.md` §3.7).
    pub fn epoch(&self) -> u64 {
        self.inner.epoch.load(Ordering::Acquire)
    }

    /// Advances the epoch by one. Every thread whose deadline it reaches yields at its next
    /// safepoint. Cheap, and callable from any host thread: a ticker calls it.
    pub fn increment_epoch(&self) {
        self.inner.epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// The address of the epoch, for a thread's context.
    pub(crate) fn epoch_address(&self) -> usize {
        self.inner.epoch.as_ptr() as usize
    }

    /// A number that differs between two engines whose compiled modules cannot stand in
    /// for each other's: another build, another host, another setting
    /// (`docs/wasm-engine.md` §5.4).
    pub fn fingerprint(&self) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.inner.compiler.fingerprint().hash(&mut hasher);
        env!("WASMOS_WASM_ENGINE_FINGERPRINT").hash(&mut hasher);
        hasher.finish()
    }

    pub(crate) fn compiler(&self) -> &Compiler {
        &self.inner.compiler
    }

    /// Whether `other` is this engine.
    pub(crate) fn same(&self, other: &Engine) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The engine's record of a function type, made the first time the type is seen.
    pub(crate) fn type_info(&self, ty: &FuncType) -> Arc<TypeInfo> {
        let mut types = self.inner.types.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(info) = types.get(ty) {
            return Arc::clone(info);
        }
        // Identifiers start at 1, so that a zeroed word is the type of nothing.
        let id = u64::try_from(types.len()).unwrap_or(u64::MAX).saturating_add(1);
        let info = Arc::new(TypeInfo { id, ty: ty.clone(), trampolines: OnceLock::new() });
        types.insert(ty.clone(), Arc::clone(&info));
        info
    }

    /// The trampolines of a type of this engine.
    pub(crate) fn trampolines<'a>(&self, info: &'a TypeInfo) -> Result<&'a Published, Error> {
        let published = info.trampolines.get_or_init(|| {
            let trampolines =
                self.inner.compiler.trampolines(&info.ty).map_err(|err| err.to_string())?;
            let info = CodeInfo { traps: trampolines.code.traps.clone(), ..CodeInfo::default() };
            let code = CodeMemory::publish(&trampolines.code, Arc::new(info))
                .map_err(|err| err.to_string())?;
            let missing = || "a trampoline outside its code".to_string();
            let entry = code.address(trampolines.entry).ok_or_else(missing)?;
            let host = code.address(trampolines.host).ok_or_else(missing)?;
            Ok(Published { _code: code, entry, host })
        });
        published.as_ref().map_err(|why| Error::Resource(io::Error::other(why.clone())))
    }
}
