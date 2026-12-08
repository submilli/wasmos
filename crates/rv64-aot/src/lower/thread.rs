//! Threads: `clone` with `CLONE_THREAD`, and where the new thread starts.
//!
//! On Linux the new thread is a copy of its creator's registers, with zero in `a0`, the given
//! stack in `sp` and, under `CLONE_SETTLS`, the given value in `tp`; it continues after the
//! `ecall`. Here a thread is a new instance of the module (`docs/abi.md` §7.2), so its
//! register file is another set of globals, and the copy has to travel through memory:
//!
//! - **`__rv64_thread_clone`** maps a page, writes the new thread's registers and the address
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
use cranelift_codegen::ir::types::{F64, I32, I64};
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
    /// `__rv64_thread_clone`: `clone` for a new thread.
    pub clone_func: u32,
}

pub(super) const CLONE_THREAD: i64 = 0x1_0000;
const CLONE_SETTLS: i64 = 0x8_0000;

const PROT_READ_WRITE: i64 = 3;
const MAP_PRIVATE_ANONYMOUS: i64 = 0x22;
const MADV_DONTFORK: i64 = 10;
/// The lowest value of a failed system call, read as unsigned: `-4095`.
const FIRST_ERROR: i64 = -4095;

/// The page a new thread's registers travel in (`docs/abi.md` §16.8). It starts as zeros.
const BOOT_PC: u32 = 0;
/// The kernel reads the word at 16: non-zero, it is a thread-local storage block to hand to
/// `__wasm_init_tls`, which a WebAssembly libc exports and this module does not. It stays zero.
const BOOT_GREGS: u32 = 32;
const BOOT_FPREGS: u32 = 288;
const BOOT_FCSR: u32 = 544;

const SP: u8 = 2;
const TP: u8 = 4;
const A0: u8 = 10;

fn reg_offset(base: u32, reg: u8) -> u32 {
    base.saturating_add(u32::from(reg).saturating_mul(8))
}

/// `__rv64_thread_clone(_) -> result`: `clone(a0, a1, a2, a3, a4)` with `CLONE_THREAD` in the
/// flags. Every register is in the register file, as after any `ecall`, and `rv64.pc` is the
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
    let flags = cx.global_get(Layout::x_global(A0))?;
    // A null stack is the creator's stack pointer, as on Linux. The kernel requires one.
    let given_stack = cx.global_get(Layout::x_global(11))?;
    let own_stack = cx.global_get(Layout::x_global(SP))?;
    let stack = cx.builder.ins().select(given_stack, given_stack, own_stack);
    let ptid = cx.global_get(Layout::x_global(12))?;
    let tls = cx.global_get(Layout::x_global(13))?;
    let ctid = cx.global_get(Layout::x_global(14))?;
    let pc = cx.global_get(Layout::PC)?;
    store(cx, boot, BOOT_PC, pc);
    for reg in 1..32u8 {
        let value = match reg {
            SP => stack,
            TP => {
                let own = cx.global_get(Layout::x_global(TP))?;
                let set = cx.builder.ins().band_imm_u(flags, CLONE_SETTLS);
                cx.builder.ins().select(set, tls, own)
            }
            // What tells the new thread from its creator.
            A0 => zero,
            _ => cx.global_get(Layout::x_global(reg))?,
        };
        store(cx, boot, reg_offset(BOOT_GREGS, reg), value);
    }
    for reg in 0..32u8 {
        let value = cx.global_get(Layout::f_global(reg))?;
        store(cx, boot, reg_offset(BOOT_FPREGS, reg), value);
    }
    let fcsr = cx.global_get(Layout::FCSR)?;
    store(cx, boot, BOOT_FCSR, fcsr);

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
    for reg in (1..32u8).filter(|&reg| reg != SP) {
        let value = load(cx, I64, boot, reg_offset(BOOT_GREGS, reg));
        cx.global_set(Layout::x_global(reg), value)?;
    }
    for reg in 0..32u8 {
        let value = load(cx, F64, boot, reg_offset(BOOT_FPREGS, reg));
        cx.global_set(Layout::f_global(reg), value)?;
    }
    let fcsr = load(cx, I64, boot, BOOT_FCSR);
    cx.global_set(Layout::FCSR, fcsr)?;
    let none = cx.builder.ins().iconst(I64, -1);
    cx.global_set(Layout::RESERVED_ADDR, none)?;
    let zero = cx.builder.ins().iconst(I64, 0);
    cx.global_set(Layout::RESERVED_VALUE, zero)?;
    cx.global_set(Layout::CHILD_SP, zero)?;
    let pc = load(cx, I64, boot, BOOT_PC);
    cx.global_set(Layout::PC, pc)?;
    let page = cx.builder.ins().iconst(I64, PAGE as i64);
    // A new thread has no vector state, as on Linux, until its first vector instruction
    // (`vector`). An instance from the pool still holds the page of the thread that ran in
    // it before, which nothing else refers to.
    let old_vstate = cx.global_get(Layout::VSTATE)?;
    cx.global_set(Layout::VSTATE, zero)?;
    let release = cx.builder.create_block();
    let enter = cx.builder.create_block();
    cx.builder.set_cold_block(release);
    cx.builder.ins().brif(old_vstate, release, &[], enter, &[]);
    cx.builder.switch_to_block(release);
    if call_import(cx, munmap, &[old_vstate, page])?.is_some() {
        cx.builder.ins().jump(enter, &[]);
    }
    cx.builder.switch_to_block(enter);
    if call_import(cx, munmap, &[boot, page])?.is_some() {
        cx.return_call(layout.enter_func, &[pc])?;
    }
    cx.builder.seal_all_blocks();
    Ok(())
}

/// Whether `flags`, the first argument of a `clone`, asks for a thread.
pub(super) fn wants_thread(cx: &mut ForeignCx<'_, '_, '_>, flags: Value) -> Value {
    cx.builder.ins().band_imm_u(flags, CLONE_THREAD)
}
