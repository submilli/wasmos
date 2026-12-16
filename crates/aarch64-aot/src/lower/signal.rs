//! Signal handlers: delivery and the return from a handler.
//!
//! The kernel never calls a handler (`docs/abi.md` §10). It raises `signal_pending`, and the
//! program asks for the signal with `SYS_sigdeliver`. A WebAssembly program does that in its
//! libc. The libc of an AArch64 program knows nothing of it, so the module does it, and seen
//! from the program behaves as Linux does on arm64 (`docs/abi.md` §18.6):
//!
//! - **Delivery**, `__a64_signal(pc)`. The kernel picks the signal and the stack and writes its
//!   own frame there. Below it this function writes the frame an arm64 handler expects,
//!   Linux's `struct rt_sigframe`: the `siginfo`, then a `ucontext` holding every register,
//!   under the frame record Linux pushes for unwinders. It then enters the handler the way
//!   Linux does, by setting registers: `x0`..`x2`, `sp`, `x29`, `x30`, and the address to
//!   continue at, which is what it returns.
//! - **Return**, `__a64_sigreturn`. `x30` was an address whose table slot holds this function,
//!   so a handler that returns arrives here, and so does one that issues `rt_sigreturn`. Every
//!   register is loaded back from the frame at `sp`: whatever the handler changed in its
//!   `ucontext` takes effect, the address to continue at, the mask and the alternate stack
//!   (`uc_stack`) included.
//!
//! Neither keeps a native frame alive while the handler runs. Each hands the address to
//! continue at to its caller, which returns it down to the loop in `__a64_enter` (see the
//! parent module). A handler that leaves through `siglongjmp` therefore leaves nothing behind.
//!
//! Both need every register in the register file. That holds after an `svc` and at function
//! entry, and `Lower::polls` stores what a loop has changed before it polls.
//!
//! The kernel's `struct sigaction` is arm64's, so `rt_sigaction` goes to the kernel as it is.

use cranelift_codegen::ir::types::{I32, I64, I8X16};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_aarch64::decode::sysreg::{FPCR_MASK, FPSR_MASK, NZCV_MASK};
use wasmos_abi::signal::{SigFrame, UContext};
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::glue::{kernel_block_load, load, store, KB_SIGNAL_PENDING};
use super::{Layout, Lower};

/// Size of Linux's arm64 `struct rt_sigframe`: a 128-byte `siginfo` and a 4560-byte
/// `ucontext`, most of which is room for register state that is not written here.
const FRAME_BYTES: u32 = 4688;
/// The frame record above it: the interrupted code's `x29` and `x30`.
const RECORD_BYTES: u32 = 16;
/// `SIGILL`, `SIGTRAP`, `SIGBUS`, `SIGFPE` and `SIGSEGV`, a bit each: the signals of a fault.
const FAULT_SIGNALS: i64 = 1 << 4 | 1 << 5 | 1 << 7 | 1 << 8 | 1 << 11;
/// From the frame to the kernel's. A multiple of 16, so the frame is aligned when the
/// kernel's is.
const BELOW_KERNEL: u32 = FRAME_BYTES + RECORD_BYTES;
const INFO_WORDS: u32 = 16;
/// `uc`, after the `siginfo`.
const UC: u32 = 128;
const UC_LINK: u32 = 136;
const UC_STACK: u32 = 144;
const UC_SIGMASK: u32 = 168;
/// `sigset_t` is one word to the kernel and sixteen in a `ucontext`.
const SIGMASK_WORDS: u32 = 16;
/// `uc_mcontext`: `fault_address`, `regs[31]`, `sp`, `pc`, `pstate`.
const FAULT_ADDRESS: u32 = 304;
const REGS: u32 = 312;
const SP: u32 = 560;
const PC: u32 = 568;
const PSTATE: u32 = 576;
/// `uc_mcontext.__reserved`: a list of records, each a magic number and a size. The first
/// is `struct fpsimd_context` (`fpsr`, `fpcr`, `vregs[32]`), and a record of zeros ends it.
const FPSIMD: u32 = 592;
const FPSR: u32 = FPSIMD + 8;
const FPCR: u32 = FPSIMD + 12;
const VREGS: u32 = FPSIMD + 16;
const END: u32 = VREGS + 32 * 16;
const FPSIMD_MAGIC: i64 = 0x4650_8001;
const FPSIMD_BYTES: i64 = (END - FPSIMD) as i64;
const _: () = assert!(END + 8 <= FRAME_BYTES && BELOW_KERNEL.is_multiple_of(16));

/// Fields of the kernel's frame (`docs/abi.md` §10.5).
const K_HANDLER: u32 = SigFrame::HANDLER_OFFSET as u32;
const K_SIGNO: u32 = SigFrame::SIGNO_OFFSET as u32;
const K_INFO: u32 = SigFrame::INFO_OFFSET as u32;
const K_UC_STACK: u32 = (SigFrame::UC_OFFSET as u32).saturating_add(UContext::UC_STACK_OFFSET as u32);
const K_UC_SIGMASK: u32 = SigFrame::UC_SIGMASK_OFFSET as u32;
/// `uc_mcontext.sp`, the first word of the kernel's `mcontext_t`.
const K_UC_SP: u32 = (SigFrame::UC_OFFSET as u32).saturating_add(UContext::UC_MCONTEXT_OFFSET as u32);

fn copy_words(cx: &mut ForeignCx<'_, '_, '_>, from: (Value, u32), to: (Value, u32), words: u32) {
    for word in 0..words {
        let step = word.saturating_mul(8);
        let value = load(cx, I64, from.0, from.1.saturating_add(step));
        store(cx, to.0, to.1.saturating_add(step), value);
    }
}

fn reg_offset(base: u32, reg: u8, bytes: u32) -> u32 {
    base.saturating_add(u32::from(reg).saturating_mul(bytes))
}

/// Calls a function with one result. `None`: the call was lowered to a trap.
fn call(cx: &mut ForeignCx<'_, '_, '_>, func: u32, args: &[Value]) -> WasmResult<Option<Value>> {
    Ok(cx.call(func, args)?.and_then(|results| results.first().copied()))
}

/// `__a64_signal(pc) -> pc`: if a signal is waiting for a handler, saves the registers and
/// `pc` in a new frame and returns the handler's address; otherwise returns `pc`.
pub fn deliver_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let (Some(&pc), Some(sigdeliver)) = (cx.params().first(), layout.signals.sigdeliver) else {
        cx.trap_unreachable();
        return Ok(());
    };
    let sp = cx.global_get(Layout::SP)?;
    let Some(kframe) = call(cx, sigdeliver, &[sp])? else { return Ok(()) };
    let nothing = cx.builder.create_block();
    let deliver = cx.builder.create_block();
    cx.builder.ins().brif(kframe, deliver, &[], nothing, &[]);
    cx.builder.switch_to_block(nothing);
    cx.return_(&[pc]);

    // The kernel chose the stack (`sigaltstack`) and put its frame at the top of what is free
    // there. A store to a stack that has run out faults, and the process ends with `SIGSEGV`.
    cx.builder.switch_to_block(deliver);
    let frame = cx.builder.ins().iadd_imm_s(kframe, i64::from(BELOW_KERNEL).saturating_neg());
    let zero = cx.builder.ins().iconst(I64, 0);
    copy_words(cx, (kframe, K_INFO), (frame, 0), INFO_WORDS);
    store(cx, frame, UC, zero);
    store(cx, frame, UC_LINK, zero);
    copy_words(cx, (kframe, K_UC_STACK), (frame, UC_STACK), 3);
    copy_words(cx, (kframe, K_UC_SIGMASK), (frame, UC_SIGMASK), 1);
    for word in 1..SIGMASK_WORDS {
        store(cx, frame, UC_SIGMASK.saturating_add(word.saturating_mul(8)), zero);
    }
    // Of a fault, the address its `siginfo` has (`si_addr`, the word at 16); of any other
    // signal Linux leaves the last fault's there, and this leaves zero.
    let signo = load(cx, I32, kframe, K_SIGNO);
    let signo = cx.builder.ins().sextend(I64, signo);
    let faults = cx.builder.ins().iconst(I64, FAULT_SIGNALS);
    let is_fault = cx.builder.ins().ushr(faults, signo);
    let is_fault = cx.builder.ins().band_imm_s(is_fault, 1);
    let si_addr = load(cx, I64, frame, 16);
    let fault_address = cx.builder.ins().select(is_fault, si_addr, zero);
    store(cx, frame, FAULT_ADDRESS, fault_address);
    for reg in 0..31u8 {
        let value = cx.global_get(Layout::x_global(reg))?;
        store(cx, frame, reg_offset(REGS, reg, 8), value);
    }
    store(cx, frame, SP, sp);
    store(cx, frame, PC, pc);
    let nzcv = cx.global_get(Layout::NZCV)?;
    store(cx, frame, PSTATE, nzcv);
    let magic = cx.builder.ins().iconst(I32, FPSIMD_MAGIC);
    store(cx, frame, FPSIMD, magic);
    let size = cx.builder.ins().iconst(I32, FPSIMD_BYTES);
    store(cx, frame, FPSIMD.saturating_add(4), size);
    for (global, offset) in [(Layout::FPSR, FPSR), (Layout::FPCR, FPCR)] {
        let value = cx.global_get(global)?;
        let value = cx.builder.ins().ireduce(I32, value);
        store(cx, frame, offset, value);
    }
    for reg in 0..32u8 {
        let value = cx.global_get(Layout::v_global(reg))?;
        store(cx, frame, reg_offset(VREGS, reg, 16), value);
    }
    store(cx, frame, END, zero);
    // The frame record: what an unwinder follows from the handler into the interrupted code.
    // It is the interrupted `x29` and `x30`, as Linux writes it.
    for (reg, offset) in [(29, FRAME_BYTES), (30, FRAME_BYTES.saturating_add(8))] {
        let value = cx.global_get(Layout::x_global(reg))?;
        store(cx, frame, offset, value);
    }

    // What Linux sets before it resumes the thread in the handler. Every handler gets all
    // three arguments; one installed without `SA_SIGINFO` ignores the last two.
    cx.global_set(Layout::x_global(0), signo)?;
    cx.global_set(Layout::x_global(1), frame)?;
    let uc = cx.builder.ins().iadd_imm_s(frame, i64::from(UC));
    cx.global_set(Layout::x_global(2), uc)?;
    cx.global_set(Layout::SP, frame)?;
    let record = cx.builder.ins().iadd_imm_s(frame, i64::from(FRAME_BYTES));
    cx.global_set(Layout::x_global(29), record)?;
    let lr = match layout.signals.return_addr_global {
        Some(global) => cx.global_get(global)?,
        None => cx.builder.ins().iconst(I64, layout.signals.return_addr as i64),
    };
    cx.global_set(Layout::x_global(30), lr)?;
    // A store-exclusive in the interrupted code must not pair with a load from before the
    // handler.
    let none = cx.builder.ins().iconst(I64, -1);
    cx.global_set(Layout::RESERVED_ADDR, none)?;
    let handler = load(cx, I64, kframe, K_HANDLER);
    let handler = aligned(cx, handler);
    cx.return_(&[handler]);
    cx.builder.seal_all_blocks();
    Ok(())
}

/// An address execution continues at is a multiple of four. Without this a handler could
/// make one that reads as `UNWOUND`.
fn aligned(cx: &mut ForeignCx<'_, '_, '_>, pc: Value) -> Value {
    cx.builder.ins().band_imm_s(pc, !3)
}

/// `__a64_sigreturn(_) -> pc`: restores the signal mask and every register from the frame at
/// `sp` and returns the address the frame says to continue at.
pub fn sigreturn_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(rt_sigreturn) = layout.signals.rt_sigreturn else {
        cx.trap_unreachable();
        return Ok(());
    };
    let frame = cx.global_get(Layout::SP)?;
    // The kernel takes the mask and the alternate stack from its own frame, which is right
    // above this one, and asks whether the `sp` returned to is on the alternate stack. The
    // handler may have changed any of them in the `ucontext` it was given.
    let kframe = cx.builder.ins().iadd_imm_s(frame, i64::from(BELOW_KERNEL));
    copy_words(cx, (frame, UC_SIGMASK), (kframe, K_UC_SIGMASK), 1);
    copy_words(cx, (frame, UC_STACK), (kframe, K_UC_STACK), 3);
    copy_words(cx, (frame, SP), (kframe, K_UC_SP), 1);
    if cx.call(rt_sigreturn.func, &[kframe])?.is_none() {
        return Ok(());
    }
    for reg in 0..31u8 {
        let value = load(cx, I64, frame, reg_offset(REGS, reg, 8));
        cx.global_set(Layout::x_global(reg), value)?;
    }
    let nzcv = load(cx, I64, frame, PSTATE);
    let nzcv = cx.builder.ins().band_imm_s(nzcv, NZCV_MASK as i64);
    cx.global_set(Layout::NZCV, nzcv)?;
    // A handler that removed the record from the list left the registers of it as they are.
    let magic = load(cx, I32, frame, FPSIMD);
    let has_fpsimd = cx.builder.ins().icmp_imm_s(cranelift_codegen::ir::condcodes::IntCC::Equal, magic, FPSIMD_MAGIC);
    let restore = cx.builder.create_block();
    let rest = cx.builder.create_block();
    cx.builder.ins().brif(has_fpsimd, restore, &[], rest, &[]);
    cx.builder.switch_to_block(restore);
    for (global, offset, mask) in [(Layout::FPSR, FPSR, FPSR_MASK), (Layout::FPCR, FPCR, FPCR_MASK)] {
        let value = load(cx, I32, frame, offset);
        let value = cx.builder.ins().uextend(I64, value);
        let value = cx.builder.ins().band_imm_s(value, mask as i64);
        cx.global_set(global, value)?;
    }
    for reg in 0..32u8 {
        let value = load(cx, I8X16, frame, reg_offset(VREGS, reg, 16));
        cx.global_set(Layout::v_global(reg), value)?;
    }
    cx.builder.ins().jump(rest, &[]);
    cx.builder.switch_to_block(rest);
    let none = cx.builder.ins().iconst(I64, -1);
    cx.global_set(Layout::RESERVED_ADDR, none)?;
    let pc = load(cx, I64, frame, PC);
    let pc = aligned(cx, pc);
    // Last: the frame is found through it.
    let sp = load(cx, I64, frame, SP);
    cx.global_set(Layout::SP, sp)?;

    // The mask just restored may let through a signal that the handler's mask held back.
    let Some(pending) = kernel_block_load(cx, I32, KB_SIGNAL_PENDING)? else { return Ok(()) };
    let more = cx.builder.create_block();
    let done = cx.builder.create_block();
    cx.builder.ins().brif(pending, more, &[], done, &[]);
    cx.builder.switch_to_block(more);
    cx.return_call(layout.signals.deliver_func, &[pc])?;
    cx.builder.switch_to_block(done);
    cx.return_(&[pc]);
    cx.builder.seal_all_blocks();
    Ok(())
}

impl Lower<'_, '_, '_, '_> {
    /// Fills the blocks the engine's preemption checks branch to when the kernel asked for a
    /// signal poll (`docs/abi.md` §10.2): the one of the check at function entry, and one for
    /// each loop header.
    pub(super) fn polls(&mut self) -> WasmResult<()> {
        if let Some(poll) = self.cx.entry_poll() {
            self.cx.builder.set_cold_block(poll);
            self.cx.builder.switch_to_block(poll);
            // Nothing has run yet: the registers are where the caller left them, and the
            // function's parameter is the address to continue at.
            match self.cx.params().first() {
                Some(&pc) => self.leave_to_signal(pc)?,
                None => self.cx.trap_unreachable(),
            }
        }
        for (poll, start, dirty) in std::mem::take(&mut self.polls) {
            self.cx.builder.switch_to_block(poll);
            if !self.twin {
                self.cx.set_srcloc(self.layout.srcloc(start));
            }
            self.flush(dirty)?;
            let pc = self.addr(start);
            self.leave_to_signal(pc)?;
        }
        Ok(())
    }
}
