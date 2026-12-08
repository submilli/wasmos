//! How many of each thing a process's `Store` may hold (`docs/arch.md` §3.7), and what the
//! translating tier for generated RV64 code may spend of it (§8.13).

#![forbid(unsafe_code)]

/// Explicit per-process `wasmtime::Store` count caps (`docs/arch.md` §3.7; `docs/arch-plan.md`
/// M1-11), replacing Wasmtime's default 10,000 caps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StoreResourceLimits {
    /// Maximum Wasm module instances allowed inside one process `Store` (concurrent static thread
    /// instances or loaded `dylink.0` shared libraries).
    pub instances: usize,
    /// Maximum defined Wasm tables allowed inside one process `Store`.
    pub tables: usize,
    /// Maximum defined Wasm linear memories allowed inside one process `Store`.
    pub memories: usize,
    /// Most regions of generated RV64 code a process may have translated (`docs/arch.md`
    /// §8.13). Each is a module instance that stays until the process ends, on top of
    /// `instances`. Zero turns the translating tier off.
    pub regions: usize,
    /// How many instructions a block of generated RV64 code runs on the interpreter before
    /// the region around it is translated.
    pub region_heat: u32,
}

/// Default per-process `Store` limits (`docs/arch.md` §3.7).
pub const DEFAULT_PROCESS_STORE_LIMITS: StoreResourceLimits = StoreResourceLimits {
    instances: 1_024,
    tables: 1_024,
    memories: 1,
    regions: 4_096,
    region_heat: 100_000,
};

impl Default for StoreResourceLimits {
    fn default() -> Self {
        DEFAULT_PROCESS_STORE_LIMITS
    }
}

/// The environment variable that sets the translating tier of an OS that was not configured
/// otherwise: `off`, or the number of instructions a block runs before it is translated
/// ([`StoreResourceLimits::region_heat`]).
pub const RV64_TIER_ENV: &str = "WASMOS_RV64_TIER";

impl StoreResourceLimits {
    /// The default limits, with the translating tier as [`RV64_TIER_ENV`] says.
    #[must_use]
    pub fn from_env() -> Self {
        let mut limits = DEFAULT_PROCESS_STORE_LIMITS;
        match std::env::var(RV64_TIER_ENV).ok().as_deref().map(str::trim) {
            Some("off") => limits.regions = 0,
            Some(value) => {
                if let Ok(heat) = value.parse() {
                    limits.region_heat = heat;
                }
            }
            None => {}
        }
        limits
    }
}
