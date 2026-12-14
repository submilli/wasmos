//! Threads: `clone` with `CLONE_THREAD`, and where the new thread starts.
//!
//! On Linux the new thread is a copy of its creator's registers, with zero in `x0`, the given
//! stack in `sp` and, under `CLONE_SETTLS`, the given value in `TPIDR_EL0`; it continues after
//! the `svc`. Here a thread is a new instance of the module (`docs/abi.md` §7.2), so its
//! register file is another set of globals, and the copy has to travel through memory:
//!
//! - **`__a64_thread_clone`** maps a page, writes the new thread's registers and the address
//!   to continue at into it, and passes it to `SYS_thread_clone` as `boot`. The page is the
//!   only memory that is certainly nobody else's: Linux writes nothing to the new stack, and a
//!   caller may keep its own data right below the stack pointer it passes, as the Go runtime
//!   does. It is `MADV_DONTFORK`: a `fork` by another thread before the new one has run
//!   leaves it out of the child, where no thread would ever unmap it.
//! - **`__submilli_thread_start(boot)`** is what the kernel calls in the new instance. It loads
//!   the register file from the page, unmaps it, and enters guest code.
//!
//! The kernel does the rest of `clone`: the thread ids it stores for `CLONE_PARENT_SETTID`
//! and `CLONE_CHILD_SETTID`, and the word it clears and wakes for `CLONE_CHILD_CLEARTID`.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64, I8X16};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::glue::{call_import, kernel_block_load, load, rewind, store, KB_STATE, STATE_REWINDING};
use super::{Layout, SyscallImport};
use crate::envelope::PAGE;

/// What thread creation uses.
#[derive(Clone, Copy, Debug)]
pub struct ThreadLayout {
    /// Imported `linux.SYS_thread_clone`.
    pub thread_clone: Option<u32>,
    pub mmap: Option<SyscallImport>,
    pub munmap: Option<SyscallImport>,
    pub madvise: Option<SyscallImport>,
    /// `__a64_thread_clone`: `clone` for a new thread.
    pub clone_func: u32,
}

pub(super) const CLONE_THREAD: i64 = 0x1_0000;
const CLONE_SETTLS: i64 = 0x8_0000;

const PROT_READ_WRITE: i64 = 3;
const MAP_PRIVATE_ANONYMOUS: i64 = 0x22;
const MADV_DONTFORK: i64 = 10;
/// The lowest value of a failed system call, read as unsigned: `-4095`.
const FIRST_ERROR: i64 = -4095;

/// The page a new thread's registers travel in (`docs/abi.md` §18.8). It starts as zeros.
const BOOT_PC: u32 = 0;
/// The kernel reads the word at 16: non-zero, it is a thread-local storage block to hand to
/// `__wasm_init_tls`, which a WebAssembly libc exports and this module does not. It stays zero.
const BOOT_REGS: u32 = 32;
/// `NZCV`, `FPCR`, `FPSR` and `TPIDR_EL0`, a word each.
const BOOT_STATUS: [(u32, u32); 4] = [(Layout::NZCV, 288), (Layout::FPCR, 296), (Layout::FPSR, 304), (Layout::TPIDR, 312)];
const BOOT_VREGS: u32 = 320;
const _: () = assert!(BOOT_VREGS as u64 + 32 * 16 <= PAGE);

fn reg_offset(base: u32, reg: u8, bytes: u32) -> u32 {
    base.saturating_add(u32::from(reg).saturating_mul(bytes))
}

/// `__a64_thread_clone(_) -> result`: `clone(x0, x1, x2, x3, x4)` (flags, stack, parent's
/// thread id, thread pointer, child's thread id) with `CLONE_THREAD` in the flags. Every
/// register is in the register file, as after any `svc`, and `a64.pc` is the
/// address after this one.
pub fn thread_clone_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let threads = layout.threads;
    let (Some(thread_clone), Some(mmap), Some(munmap), Some(madvise)) =
        (threads.thread_clone, threads.mmap, threads.munmap, threads.madvise)
    else {
        cx.trap_unreachable();
        return Ok(());
    };
    let zero = cx.builder.ins().iconst(I64, 0);
    let page = cx.builder.ins().iconst(I64, PAGE as i64);
    let prot = cx.builder.ins().iconst(I64, PROT_READ_WRITE);
    let map_flags = cx.builder.ins().iconst(I64, MAP_PRIVATE_ANONYMOUS);
    let no_fd = cx.builder.ins().iconst(I64, -1);
    let Some(boot) = call_import(cx, mmap, &[zero, page, prot, map_flags, no_fd, zero])? else { return Ok(()) };
    let first_error = cx.builder.ins().iconst(I64, FIRST_ERROR);
    let failed = cx.builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, boot, first_error);
    let no_memory = cx.builder.create_block();
    let mapped = cx.builder.create_block();
    cx.builder.set_cold_block(no_memory);
    cx.builder.ins().brif(failed, no_memory, &[], mapped, &[]);
    // `ENOMEM`, which is also what Linux answers when it cannot make the thread.
    cx.builder.switch_to_block(no_memory);
    cx.return_(&[boot]);

    cx.builder.switch_to_block(mapped);
    // It cannot fail on a private anonymous mapping, and if it did the page would only be
    // left behind in a child, as before.
    let dontfork = cx.builder.ins().iconst(I64, MADV_DONTFORK);
    if call_import(cx, madvise, &[boot, page, dontfork])?.is_none() {
        return Ok(());
    }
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
    // `x0` stays zero: what tells the new thread from its creator.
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

    // The kernel checks the flags and the stack, and stores and clears the thread ids.
    let Some(&result) = cx.call(thread_clone, &[flags, stack, ptid, boot, ctid])?.as_ref().and_then(|r| r.first())
    else {
        return Ok(());
    };
    let refused = cx.builder.ins().icmp(IntCC::SignedLessThan, result, zero);
    let undo = cx.builder.create_block();
    let done = cx.builder.create_block();
    cx.builder.set_cold_block(undo);
    cx.builder.ins().brif(refused, undo, &[], done, &[]);
    // No thread was made, so nothing will come for the page.
    cx.builder.switch_to_block(undo);
    if call_import(cx, munmap, &[boot, page])?.is_some() {
        cx.builder.ins().jump(done, &[]);
    }
    cx.builder.switch_to_block(done);
    cx.return_(&[result]);
    cx.builder.seal_all_blocks();
    Ok(())
}

/// `__submilli_thread_start(boot)`: the entry the kernel calls for a new thread
/// (`docs/abi.md` §7.1), and again, in both processes, after that thread has called `fork`.
pub fn thread_start_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let (Some(&boot), Some(munmap)) = (cx.params().first(), layout.threads.munmap) else {
        cx.trap_unreachable();
        return Ok(());
    };
    let Some(state) = kernel_block_load(cx, I32, KB_STATE)? else { return Ok(()) };
    let rewinding = cx.builder.ins().icmp_imm_u(IntCC::Equal, state, STATE_REWINDING);
    let after_fork = cx.builder.create_block();
    let first_start = cx.builder.create_block();
    cx.builder.set_cold_block(after_fork);
    cx.builder.ins().brif(rewinding, after_fork, &[], first_start, &[]);

    // The page is long gone, and not needed: `fork` copied the register file.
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
    let page = cx.builder.ins().iconst(I64, PAGE as i64);
    if call_import(cx, munmap, &[boot, page])?.is_some() {
        cx.return_call(layout.enter_func, &[pc])?;
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// Whether `flags`, the first argument of a `clone`, asks for a thread.
pub(super) fn wants_thread(cx: &mut ForeignCx<'_, '_, '_>, flags: Value) -> Value {
    cx.builder.ins().band_imm_s(flags, CLONE_THREAD)
}
