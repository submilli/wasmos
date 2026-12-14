//! What a process keeps of the code it generated, so that running it again costs less
//! (`docs/arch.md` §8.8, §8.13, §8.16): the instructions the interpreter decoded, and the
//! regions that were translated with the counts that decide which are. One of each for RV64
//! code and for AArch64 code.
//!
//! They are the process's, not a thread's: its threads share the code and never run at the
//! same time. The memory layer reaches them too: a range that is unmapped or changes its
//! protection takes away what was decoded and translated from it.

#![forbid(unsafe_code)]

use wasmtime::{AsContext, AsContextMut, Caller};

use crate::aarch64_tier::A64Tier;
use crate::elf_dyn::ElfDynamic;
use crate::rv64_tier::Tier;
use crate::state::{StoreData, StoreResourceLimits};

pub(crate) struct DynCode {
    rv64_cache: wasmos_rv64::DecodeCache,
    rv64_tier: Tier,
    a64_cache: wasmos_aarch64::DecodeCache,
    a64_tier: A64Tier,
    /// In a process of translated AArch64 code: what runs the code it generates.
    elf: Option<ElfDynamic>,
}

impl DynCode {
    pub(crate) fn new(limits: &StoreResourceLimits) -> Self {
        Self {
            rv64_cache: wasmos_rv64::DecodeCache::new(),
            rv64_tier: Tier::new(limits),
            a64_cache: wasmos_aarch64::DecodeCache::new(),
            a64_tier: A64Tier::new(limits),
            elf: None,
        }
    }

    pub(crate) const fn elf(&self) -> Option<&ElfDynamic> {
        self.elf.as_ref()
    }

    pub(crate) const fn elf_mut(&mut self) -> Option<&mut ElfDynamic> {
        self.elf.as_mut()
    }

    pub(crate) fn set_elf(&mut self, elf: ElfDynamic) {
        self.elf = Some(elf);
    }

    /// The range was unmapped or its protection changed: nothing decoded or translated from
    /// it is kept.
    pub(crate) fn invalidate(&mut self, addr: u64, len: u64) {
        self.rv64_cache.invalidate(addr, len);
        self.rv64_tier.invalidate(addr, len);
        self.a64_cache.invalidate(addr, len);
        self.a64_tier.invalidate(addr, len);
    }

    /// Translated AArch64 code said, with `ic ivau`, that the code in `[start, end)` changed:
    /// no region translated from it runs again. The decode cache checks its blocks against
    /// memory each time it enters one, and is left alone: this is called once per cache line.
    pub(crate) fn line_changed(&mut self, start: u64, end: u64) {
        if end > start {
            self.a64_tier.flush(start, end);
        }
    }

    /// The program said the code in `[start, end)` changed, or with `end <= start` that any
    /// of it may have (`docs/arch.md` §8.9).
    pub(crate) fn flush(&mut self, start: u64, end: u64) {
        self.rv64_cache.clear();
        self.rv64_tier.flush(start, end);
        self.a64_cache.clear();
        self.a64_tier.flush(start, end);
    }
}

/// What the process `store` is of runs generated code with, if it is one of translated
/// AArch64 code.
pub(crate) fn elf_of(store: &impl AsContext<Data = StoreData>) -> Option<&ElfDynamic> {
    let store = store.as_context();
    store.data().code().elf()
}

/// Runs `f` on the code state of the process `store` is of.
pub(crate) fn with_code<R>(store: &mut impl AsContextMut<Data = StoreData>, f: impl FnOnce(&mut DynCode) -> R) -> R {
    let mut store = store.as_context_mut();
    f(store.data_mut().code_mut())
}

/// Runs `f` with the RV64 decode cache of the caller's process, which `f` may use while it
/// borrows the process memory through `caller` too: the cache is taken out of the `Store`
/// meanwhile and put back afterwards, whatever `f` returns (`docs/arch.md` §8.8), and so are
/// the counts of what ran (§8.13). Nothing `f` does may want the cache: `run_cached` calls
/// back into nothing.
pub(crate) fn with_decode_cache<R>(
    caller: &mut Caller<'_, StoreData>,
    f: impl FnOnce(&mut Caller<'_, StoreData>, &mut wasmos_rv64::DecodeCache, &mut wasmos_rv64::Heat) -> R,
) -> R {
    let code = caller.data_mut().code_mut();
    let mut cache = std::mem::take(&mut code.rv64_cache);
    let mut heat = std::mem::replace(code.rv64_tier.heat_mut(), wasmos_rv64::Heat::new(0));
    let out = f(caller, &mut cache, &mut heat);
    let code = caller.data_mut().code_mut();
    code.rv64_cache = cache;
    *code.rv64_tier.heat_mut() = heat;
    out
}

/// [`with_decode_cache`] for AArch64 code.
pub(crate) fn with_a64_cache<R>(
    caller: &mut Caller<'_, StoreData>,
    f: impl FnOnce(&mut Caller<'_, StoreData>, &mut wasmos_aarch64::DecodeCache, &mut wasmos_aarch64::Heat) -> R,
) -> R {
    let code = caller.data_mut().code_mut();
    let mut cache = std::mem::take(&mut code.a64_cache);
    let mut heat = std::mem::replace(code.a64_tier.heat_mut(), wasmos_aarch64::Heat::new(0));
    let out = f(caller, &mut cache, &mut heat);
    let code = caller.data_mut().code_mut();
    code.a64_cache = cache;
    *code.a64_tier.heat_mut() = heat;
    out
}

/// The translating tier of the caller's process for RV64 code (`docs/arch.md` §8.13), for
/// `dyncall`.
pub(crate) fn tier_of<'a>(caller: &'a Caller<'_, StoreData>) -> &'a Tier {
    &caller.data().code().rv64_tier
}

pub(crate) fn tier_of_mut<'a>(caller: &'a mut Caller<'_, StoreData>) -> &'a mut Tier {
    &mut caller.data_mut().code_mut().rv64_tier
}

/// The same for AArch64 code (§8.16).
pub(crate) fn a64_tier_of<'a>(caller: &'a Caller<'_, StoreData>) -> &'a A64Tier {
    &caller.data().code().a64_tier
}

pub(crate) fn a64_tier_of_mut<'a>(caller: &'a mut Caller<'_, StoreData>) -> &'a mut A64Tier {
    &mut caller.data_mut().code_mut().a64_tier
}
