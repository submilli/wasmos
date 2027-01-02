//! The engine: a compiler, and what every store of it shares
//! (`docs/wasm-engine.md` §4.1).

use std::collections::HashMap;
use std::io;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use wasmos_wasm_compile::layout::MemoryPlan;
use wasmos_wasm_compile::{
    AddrType, Code, Compiler, FuncType, Options, Trampoline, TrampolineKind, TrampolineOf,
};

use crate::code::CodeMemory;
use crate::config::{Config, MIN_HOST_STACK};
use crate::error::Error;
use crate::registry::CodeInfo;
use crate::stored::Traps;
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
    /// What compiled code reads at a safepoint: a counter that advances with the epoch and
    /// whenever something is asked of a thread (`docs/wasm-engine.md` §3.7).
    clock: AtomicU64,
    /// The slow half of a safepoint as compiled code calls it, compiled when the first
    /// thread of an engine with safepoints is made.
    safepoint_call: OnceLock<Result<Published, String>>,
    /// Every trampoline the engine has, as it was compiled: what a file of them is written
    /// from ([`Engine::save_trampolines`]).
    own: Mutex<Vec<(TrampolineOf, Trampoline)>>,
}

/// A function type as the engine knows it.
pub(crate) struct TypeInfo {
    /// The identifier compiled code compares at an indirect call. Equal for equal types,
    /// in every module of the engine.
    pub(crate) id: u64,
    /// The type.
    pub(crate) ty: FuncType,
    /// What the host calls to run a compiled function of the type, compiled when first
    /// asked for (`docs/wasm-engine.md` §3.5).
    entry: OnceLock<Result<Published, String>>,
    /// The code of a host function of the type, likewise.
    host: OnceLock<Result<Published, String>>,
}

/// A trampoline at its address.
struct Published {
    /// Keeps the code mapped: its own, or the one piece of those that were loaded together.
    _code: Arc<CodeMemory>,
    at: usize,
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
        let (epoch, clock) = (AtomicU64::new(0), AtomicU64::new(0));
        let (safepoint_call, own) = (OnceLock::new(), Mutex::new(Vec::new()));
        let inner = Inner { config: *config, compiler, types, epoch, clock, safepoint_call, own };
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
        // The epoch first: a thread that sees the clock move finds the new epoch.
        self.inner.epoch.fetch_add(1, Ordering::AcqRel);
        self.advance_clock();
    }

    /// Makes every thread look at its next safepoint: compiled code keeps the value of the
    /// clock it last looked at, and leaves its fast path when the clock has moved on.
    pub(crate) fn advance_clock(&self) {
        self.inner.clock.fetch_add(1, Ordering::AcqRel);
    }

    /// The clock of safepoints.
    pub(crate) fn clock(&self) -> u64 {
        self.inner.clock.load(Ordering::Acquire)
    }

    /// The address of the clock, for a thread's context.
    pub(crate) fn clock_address(&self) -> usize {
        self.inner.clock.as_ptr() as usize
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
        let (entry, host) = (OnceLock::new(), OnceLock::new());
        let info = Arc::new(TypeInfo { id, ty: ty.clone(), entry, host });
        types.insert(ty.clone(), Arc::clone(&info));
        info
    }

    /// The address of one of the trampolines of a type of this engine, which is compiled
    /// the first time it is asked for: a type whose functions the host only calls, or is
    /// only called through, has one.
    pub(crate) fn trampoline(&self, info: &TypeInfo, kind: TrampolineKind) -> Result<usize, Error> {
        let place = match kind {
            TrampolineKind::Entry => &info.entry,
            TrampolineKind::Host => &info.host,
        };
        let published = place.get_or_init(|| {
            let compiler = &self.inner.compiler;
            let made = compiler.trampoline(&info.ty, kind).map_err(|err| err.to_string())?;
            self.publish(TrampolineOf::Type(info.ty.clone(), kind), made)
        });
        address(published)
    }

    /// The address of the slow half of a safepoint as compiled code calls it
    /// (`docs/wasm-engine.md` §3.7), for a thread's context.
    pub(crate) fn safepoint_call(&self) -> Result<usize, Error> {
        let published = self.inner.safepoint_call.get_or_init(|| {
            let made = self.inner.compiler.safepoint_call().map_err(|err| err.to_string())?;
            self.publish(TrampolineOf::SafepointCall, made)
        });
        address(published)
    }

    /// Makes a trampoline the engine compiled runnable, and keeps it for a file of them.
    fn publish(&self, of: TrampolineOf, trampoline: Trampoline) -> Result<Published, String> {
        let code = runnable(&trampoline.code).map_err(|err| err.to_string())?;
        let at = code.address(trampoline.at).ok_or_else(|| OUTSIDE.to_string())?;
        self.own().push((of, trampoline));
        Ok(Published { _code: Arc::new(code), at })
    }

    /// The trampolines the engine has, as they were compiled.
    pub(crate) fn own(&self) -> MutexGuard<'_, Vec<(TrampolineOf, Trampoline)>> {
        self.inner.own.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes trampolines that were compiled before, by this build with these settings
    /// ([`Engine::load_trampolines`]): they are made runnable in one piece, and each is the
    /// one of its type unless the engine has that one already.
    pub(crate) fn adopt(&self, stored: Vec<(TrampolineOf, Trampoline)>) -> Result<(), Error> {
        let (joined, starts) = Trampoline::join(stored.iter().map(|(_, trampoline)| trampoline))?;
        let code = Arc::new(runnable(&joined)?);
        for ((of, trampoline), start) in stored.into_iter().zip(starts) {
            let at = code.address(start).ok_or(Error::Internal(OUTSIDE))?;
            let published = Ok(Published { _code: Arc::clone(&code), at });
            let taken = match &of {
                TrampolineOf::Type(ty, TrampolineKind::Entry) => self.type_info(ty).entry.set(published),
                TrampolineOf::Type(ty, TrampolineKind::Host) => self.type_info(ty).host.set(published),
                TrampolineOf::SafepointCall => self.inner.safepoint_call.set(published),
            };
            if taken.is_ok() {
                self.own().push((of, trampoline));
            }
        }
        Ok(())
    }
}

const OUTSIDE: &str = "a trampoline outside its code";

/// Makes code of the engine's own runnable: the fault handler knows its trap sites.
fn runnable(code: &Code) -> Result<CodeMemory, Error> {
    let info = CodeInfo { traps: Traps::Held(code.traps.clone()), ..CodeInfo::default() };
    CodeMemory::publish(code, Arc::new(info))
}

fn address(published: &Result<Published, String>) -> Result<usize, Error> {
    let published = published.as_ref();
    published.map(|published| published.at).map_err(|why| Error::Resource(io::Error::other(why.clone())))
}
