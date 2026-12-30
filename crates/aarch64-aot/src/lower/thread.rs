//! Threads: `clone` with `CLONE_THREAD`, and where the new thread starts.
//!
//! On Linux the new thread is a copy of its creator's registers, with zero in `x0`, the given
//! stack in `sp` and, under `CLONE_SETTLS`, the given value in `TPIDR_EL0`; it continues after
//! the `svc`. Here a thread is a new instance of the module (`docs/abi.md` §7.2), so its
//! register file is another set of globals, and the copy travels through the thread's own
//! kernel-block page (`docs/abi.md` §18.8):
//!
//! - **`__a64_thread_clone`** writes the new thread's registers and the address to continue at
//!   into its own kernel-block page at `kernel_block::THREAD_BOOT_OFFSET`, and passes that
//!   address to `SYS_thread_clone` as `boot`. Before the creator resumes, the VM copies the
//!   snapshot into the new thread's own kernel-block page at the same offset and passes that
//!   copy to `__submilli_thread_start`, avoiding per-thread `mmap`/`madvise`/`munmap` calls.
//! - **`__submilli_thread_start(boot)`** is what the kernel calls in the new instance. It loads
//!   the register file from `boot` and enters guest code.
//!
//! The kernel does the rest of `clone`: the thread ids it stores for `CLONE_PARENT_SETTID`
//! and `CLONE_CHILD_SETTID`, and the word it clears and wakes for `CLONE_CHILD_CLEARTID`.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64, I8X16};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_abi::kernel_block;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::glue::{kernel_block_load, load, rewind, store, KB_STATE, STATE_REWINDING};
use super::{Layout, SyscallImport};
use crate::envelope::PAGE;

/// What thread creation and slow-path state allocation use.
#[derive(Clone, Copy, Debug)]
pub struct ThreadLayout {
    /// Imported `linux.SYS_thread_clone`.
    pub thread_clone: Option<u32>,
    /// Imported `linux.SYS_mmap`, used by `lower::slow` for the SIMD state page.
    pub mmap: Option<SyscallImport>,
    /// `__a64_thread_clone`: `clone` for a new thread.
    pub clone_func: u32,
}

pub(super) const CLONE_THREAD: i64 = 0x1_0000;
const CLONE_SETTLS: i64 = 0x8_0000;

/// The register snapshot a new thread starts from (`docs/abi.md` §18.8).
const BOOT_PC: u32 = 0;
/// The kernel reads the word at 16: non-zero, it is a thread-local storage block to hand to
/// `__wasm_init_tls`, which a WebAssembly libc exports and this module does not. It stays zero.
const BOOT_REGS: u32 = 32;
/// `NZCV`, `FPCR`, `FPSR` and `TPIDR_EL0`, a word each.
const BOOT_STATUS: [(u32, u32); 4] = [(Layout::NZCV, 288), (Layout::FPCR, 296), (Layout::FPSR, 304), (Layout::TPIDR, 312)];
const BOOT_VREGS: u32 = 320;
const _: () = assert!(BOOT_VREGS as usize + 32 * 16 == kernel_block::THREAD_BOOT_BYTES);
const _: () = assert!(kernel_block::THREAD_BOOT_OFFSET + kernel_block::THREAD_BOOT_BYTES as u64 <= PAGE);

fn reg_offset(base: u32, reg: u8, bytes: u32) -> u32 {
    base.saturating_add(u32::from(reg).saturating_mul(bytes))
}

/// `__a64_thread_clone(_) -> result`: `clone(x0, x1, x2, x3, x4)` (flags, stack, parent's
/// thread id, thread pointer, child's thread id) with `CLONE_THREAD` in the flags. Every
/// register is in the register file, as after any `svc`, and `a64.pc` is the
/// address after this one.
pub fn thread_clone_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(thread_clone) = layout.threads.thread_clone else {
        cx.trap_unreachable();
        return Ok(());
    };
    let zero = cx.builder.ins().iconst(I64, 0);
    let kb = cx.global_get(Layout::KERNEL_BLOCK)?;
    let boot = cx.builder.ins().iadd_imm_s(kb, kernel_block::THREAD_BOOT_OFFSET as i64);
    let flags = cx.global_get(Layout::x_global(0))?;
    // A null stack is the creator's stack pointer, as on Linux. The kernel requires one.
    let given_stack = cx.global_get(Layout::x_global(1))?;
    let own_stack = cx.global_get(Layout::SP)?;
    let stack = cx.builder.ins().select(given_stack, given_stack, own_stack);
    let ptid = cx.global_get(Layout::x_global(2))?;
    let tls = cx.global_get(Layout::x_global(3))?;
    let ctid = cx.global_get(Layout::x_global(4))?;
    let pc = cx.global_get(Layout::PC)?;
    store(cx, boot, BOOT_PC, pc);
    // The slot in the creator's kernel-block page is reused across `clone` calls, so clear
    // `[8..32)` (including `wasm_tls` at 16) and `x0` explicitly.
    store(cx, boot, 8, zero);
    store(cx, boot, 16, zero);
    store(cx, boot, 24, zero);
    store(cx, boot, BOOT_REGS, zero);
    for reg in 1..31u8 {
        let value = cx.global_get(Layout::x_global(reg))?;
        store(cx, boot, reg_offset(BOOT_REGS, reg, 8), value);
    }
    for (global, offset) in BOOT_STATUS {
        let own = cx.global_get(global)?;
        let value = if global == Layout::TPIDR {
            let set = cx.builder.ins().band_imm_s(flags, CLONE_SETTLS);
            cx.builder.ins().select(set, tls, own)
        } else {
            own
        };
        store(cx, boot, offset, value);
    }
    for reg in 0..32u8 {
        let value = cx.global_get(Layout::v_global(reg))?;
        store(cx, boot, reg_offset(BOOT_VREGS, reg, 16), value);
    }

    // The kernel checks the flags and the stack, copies the snapshot to the child's kernel-block
    // page before we resume, and stores and clears the thread ids.
    if let Some(&result) = cx.call(thread_clone, &[flags, stack, ptid, boot, ctid])?.as_ref().and_then(|r| r.first()) {
        cx.return_(&[result]);
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// `__submilli_thread_start(boot)`: the entry the kernel calls for a new thread
/// (`docs/abi.md` §7.1), and again, in both processes, after that thread has called `fork`.
pub fn thread_start_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&boot) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let Some(state) = kernel_block_load(cx, I32, KB_STATE)? else { return Ok(()) };
    let rewinding = cx.builder.ins().icmp_imm_u(IntCC::Equal, state, STATE_REWINDING);
    let after_fork = cx.builder.create_block();
    let first_start = cx.builder.create_block();
    cx.builder.set_cold_block(after_fork);
    cx.builder.ins().brif(rewinding, after_fork, &[], first_start, &[]);

    // Not needed after `fork`: `fork` copied the register file.
    cx.builder.switch_to_block(after_fork);
    rewind(cx, layout)?;

    // The instance may have run another thread before (the kernel keeps a pool of them), so
    // everything it holds is set, not only what differs from zero. `sp` is the exception: the
    // kernel has put the stack `clone` named there.
    cx.builder.switch_to_block(first_start);
    for reg in 0..31u8 {
        let value = load(cx, I64, boot, reg_offset(BOOT_REGS, reg, 8));
        cx.global_set(Layout::x_global(reg), value)?;
    }
    for (global, offset) in BOOT_STATUS {
        let value = load(cx, I64, boot, offset);
        cx.global_set(global, value)?;
    }
    for reg in 0..32u8 {
        let value = load(cx, I8X16, boot, reg_offset(BOOT_VREGS, reg, 16));
        cx.global_set(Layout::v_global(reg), value)?;
    }
    let none = cx.builder.ins().iconst(I64, -1);
    cx.global_set(Layout::RESERVED_ADDR, none)?;
    let zero = cx.builder.ins().iconst(I64, 0);
    cx.global_set(Layout::RESERVED_VALUE, zero)?;
    cx.global_set(Layout::RESERVED_VALUE2, zero)?;
    cx.global_set(Layout::CHILD_SP, zero)?;
    let pc = load(cx, I64, boot, BOOT_PC);
    cx.global_set(Layout::PC, pc)?;
    // The page SIMD registers travel in (`slow`) holds nothing between instructions: an
    // instance from the kernel's pool keeps the one it has.
    cx.return_call(layout.enter_func, &[pc])?;
    cx.builder.seal_all_blocks();
    Ok(())
}

/// Whether `flags`, the first argument of a `clone`, asks for a thread.
pub(super) fn wants_thread(cx: &mut ForeignCx<'_, '_, '_>, flags: Value) -> Value {
    cx.builder.ins().band_imm_s(flags, CLONE_THREAD)
}
