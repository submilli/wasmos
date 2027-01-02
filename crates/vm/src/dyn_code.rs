//! What a process keeps of the code it generated, so that running it again costs less
//! (`docs/arch.md` §8.8, §8.16): the instructions the interpreter decoded, and the
//! regions that were translated with the counts that decide which are.
//!
//! They are the process's, not a thread's: its threads share the code and never run at the
//! same time. The memory layer reaches them too: a range that is unmapped or changes its
//! protection takes away what was decoded and translated from it.

#![forbid(unsafe_code)]

use crate::aarch64_tier::A64Tier;
use crate::elf_dyn::ElfDynamic;
use crate::proc_store::{Caller, Cx};
use crate::state::StoreResourceLimits;

pub(crate) struct DynCode {
    a64_cache: wasmos_aarch64::DecodeCache,
    a64_tier: A64Tier,
    /// In a process of translated AArch64 code: what runs the code it generates.
    elf: Option<ElfDynamic>,
}

impl DynCode {
    pub(crate) fn new(limits: &StoreResourceLimits) -> Self {
        Self {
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
        self.a64_cache.clear();
        self.a64_tier.flush(start, end);
    }
}

/// What `f` reads of the ELF process's generated-code state, if the process of `cx` is one.
/// The code is locked meanwhile: `f` calls nothing of the guest's.
pub(crate) fn elf_of<R>(cx: &impl Cx, f: impl FnOnce(&ElfDynamic) -> R) -> Option<R> {
    cx.data().code().elf().map(f)
}

/// Runs `f` on the generated code of the process of `cx`, which is locked meanwhile: `f`
/// calls nothing of the guest's.
pub(crate) fn with_code<R>(cx: &impl Cx, f: impl FnOnce(&mut DynCode) -> R) -> R {
    f(&mut cx.data().code())
}

/// Runs `f` with the decode cache and the heat of the process taken out of its store, so
/// that `f` can run the interpreter, which calls the guest and may suspend; nothing is
/// locked meanwhile, and an invalidation that comes in between finds empty ones, which is
/// why the cache is cleared by whoever changes code under a running interpreter
/// (`dyncall/a64`).
pub(crate) fn with_a64_cache<R>(
    caller: &mut Caller<'_, '_>,
    f: impl FnOnce(&mut Caller<'_, '_>, &mut wasmos_aarch64::DecodeCache, &mut wasmos_aarch64::Heat) -> R,
) -> R {
    let (mut cache, mut heat) = {
        let mut code = caller.data().code();
        let cache = std::mem::take(&mut code.a64_cache);
        let heat = std::mem::replace(code.a64_tier.heat_mut(), wasmos_aarch64::Heat::new(0));
        (cache, heat)
    };
    let out = f(caller, &mut cache, &mut heat);
    let mut code = caller.data().code();
    code.a64_cache = cache;
    *code.a64_tier.heat_mut() = heat;
    out
}

/// Runs `f` on the tier of the process of `cx`, which is locked meanwhile.
pub(crate) fn with_a64_tier<R>(cx: &impl Cx, f: impl FnOnce(&mut A64Tier) -> R) -> R {
    f(&mut cx.data().code().a64_tier)
}
