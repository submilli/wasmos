//! What a process holds of the translating tier for generated AArch64 code (`docs/arch.md`
//! §8.16): the same state as for RV64 code (`crate::rv64_tier`), with AArch64's interpreter
//! and its table slots. The loop that runs the regions is `dyncall::a64::tier`.
//!
//! The two tiers of a process are apart: each has its own regions, its own table and its own
//! limit, because a process runs generated code of one instruction set
//! (`docs/abi.md` §12.9).

#![forbid(unsafe_code)]

use wasmos_aarch64::Heat;
use wasmos_aarch64_aot::region;

use crate::rv64_tier::{Isa, TABLE_SLOTS, Tier};

/// AArch64 code. Its interpreter notes the cache line each `ic ivau` names.
pub(crate) struct A64;

impl Isa for A64 {
    type Heat = Heat;
    const SRCLOC_BASE: u32 = region::SRCLOC_BASE;

    fn heat(threshold: u32) -> Heat {
        Heat::new(threshold)
    }
    fn slot(pc: u64) -> u32 {
        region::slot(pc, TABLE_SLOTS)
    }
    fn translated(heat: &mut Heat, pc: u64) {
        heat.translated(pc);
    }
    fn cool(heat: &mut Heat, pc: u64) {
        heat.cool(pc);
    }
    fn clear(heat: &mut Heat) {
        heat.clear();
    }
    fn flushed(heat: &mut Heat, _seen: &mut u64) -> Option<(u64, u64)> {
        heat.take_flushed()
    }
}

/// The tier of a process for AArch64 code.
pub(crate) type A64Tier = Tier<A64>;
