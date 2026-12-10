//! The counter CSRs `cycle`, `time` and `instret`, read by `rdcycle`, `rdtime` and
//! `rdinstret` (`docs/abi.md` §12.5).
//!
//! All three read the OS's monotonic clock (`clock_gettime`) in nanoseconds: a translated
//! program has no cycle or instruction count of its own, and the interpreter gives the same
//! three the same value (`wasmos_rv64::interp`, through `Bus::time`). The Go runtime's `cputicks` is one `rdtime`.

use cranelift_codegen::ir::types::I64;
use cranelift_codegen::ir::InstBuilder;
use wasmos_abi::kernel_block;
use wasmtime_environ::WasmResult;

use super::glue::{call_import, load};
use super::{Layout, Lower};
use crate::decode::Inst;

/// `CLOCK_MONOTONIC`.
const MONOTONIC: u64 = 1;
/// A `struct timespec` in the kernel block's scratch area, which the thread's own code owns.
const TIMESPEC: u32 = kernel_block::SCRATCH_OFFSET as u32;
const _: () = assert!(kernel_block::SCRATCH_BYTES >= 16);
const NANOS_PER_SECOND: i64 = 1_000_000_000;

impl Lower<'_, '_, '_, '_> {
    /// A read of a counter. The counters are read-only: an instruction that would write one
    /// is illegal, as on hardware.
    pub(super) fn counter(&mut self, inst: &Inst) -> WasmResult<()> {
        let import = self.layout.clock_gettime.filter(|_| !inst.csr_writes());
        let Some(import) = import else {
            self.cx.trap_unreachable();
            let dead = self.cx.builder.create_block();
            self.cx.builder.switch_to_block(dead);
            return Ok(());
        };
        let block = self.cx.global_get(Layout::KERNEL_BLOCK)?;
        let timespec = self.cx.builder.ins().iadd_imm_s(block, i64::from(TIMESPEC));
        let clock = self.iconst(MONOTONIC);
        // The monotonic clock cannot fail, and the scratch area is always mapped.
        call_import(self.cx, import, &[clock, timespec])?;
        let seconds = load(self.cx, I64, timespec, 0);
        let nanos = load(self.cx, I64, timespec, 8);
        let scaled = self.cx.builder.ins().imul_imm_s(seconds, NANOS_PER_SECOND);
        let value = self.cx.builder.ins().iadd(scaled, nanos);
        self.set_x(inst.rd, value);
        Ok(())
    }
}
