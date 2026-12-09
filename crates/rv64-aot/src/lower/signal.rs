//! Signal handlers: delivery, the return from a handler, and `rt_sigaction`.
//!
//! The kernel never calls a handler (`docs/abi.md` §10). It raises `signal_pending`, and the
//! program asks for the signal with `SYS_sigdeliver`. A WebAssembly program does that in its
//! libc. The libc of a RISC-V program knows nothing of it, so the module does it, and seen from
//! the program behaves as Linux does on riscv64 (`docs/abi.md` §16.6):
//!
//! - **Delivery**, `__rv64_signal(pc)`. The kernel picks the signal and the stack and writes its
//!   own frame there. Below it this function writes the frame a riscv64 handler expects,
//!   Linux's `struct rt_sigframe`: the `siginfo`, then a `ucontext` holding every register. It
//!   then enters the handler the way Linux does, by setting registers: `a0`..`a2`, `sp`, `ra`,
//!   and the address to continue at, which is what it returns.
//! - **Return**, `__rv64_sigreturn`. `ra` was an address whose table slot holds this function,
//!   so a handler that returns arrives here, and so does one that issues `rt_sigreturn`. Every
//!   register is loaded back from the frame at `sp`: whatever the handler changed in its
//!   `ucontext` takes effect, the address to continue at included.
//!
//! Neither keeps a native frame alive while the handler runs. Each hands the address to
//! continue at to its caller, which returns it down to the loop in `__rv64_enter` (see the
//! parent module). A handler that leaves through `siglongjmp` therefore leaves nothing behind.
//!
//! Both need every register in the register file. That holds after an `ecall` and at function
//! entry, and `Lower::polls` stores what a loop has changed before it polls.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{F64, I32, I64};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_abi::kernel_block;
use wasmos_abi::signal::{SigFrame, UContext};
use wasmos_rv64::vector::Vregs;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::glue::{call_import, kernel_block_load, load, store, KB_SIGNAL_PENDING};
use super::{Layout, Lower};

/// Size of Linux's riscv64 `struct rt_sigframe`: a 128-byte `siginfo` and a 960-byte
/// `ucontext`. A multiple of 16, so the frame is aligned when the kernel's is.
const FRAME_BYTES: u32 = 1088;
/// The same with the vector context after the `ucontext` (`V_HDR`), for a thread that has
/// vector state, rounded up to a multiple of 16. Return tells the two apart by the header.
const V_FRAME_BYTES: u32 = 1664;
const INFO_WORDS: u32 = 16;
/// `uc`, after the `siginfo`.
const UC: u32 = 128;
const UC_LINK: u32 = 136;
const UC_STACK: u32 = 144;
const UC_SIGMASK: u32 = 168;
/// `sigset_t` is one word to the kernel and sixteen in a `ucontext`.
const SIGMASK_WORDS: u32 = 16;
/// `uc_mcontext.__gregs`: `pc`, then `x1`..`x31`.
const GREGS: u32 = 304;
/// `uc_mcontext.__fpregs`: `f0`..`f31`, then `fcsr`.
const FPREGS: u32 = 560;
const FCSR: u32 = 816;
/// The last three words of the 528-byte floating-point union: one reserved, then the header
/// that ends the list of further register state. Linux writes zeros and checks them.
const FP_TAIL: u32 = 1076;
/// That header, which says what follows the `ucontext`: the vector context when the thread
/// has vector state, nothing (`END`, all zeros) otherwise. Then `struct __riscv_v_ext_state`
/// (`vstart`, `vl`, `vtype`, `vcsr`, `vlenb`, `datap`), the 32 registers `datap` points at,
/// and an `END` header.
const V_HDR: u32 = 1080;
const V_STATE: u32 = 1088;
const V_DATAP: u32 = V_STATE + 40;
const V_DATA: u32 = V_STATE + 48;
const V_END: u32 = V_DATA + VLENB * 32;
const RISCV_V_MAGIC: i64 = 0x5346_5457;
/// The header, the state and the registers.
const V_CONTEXT_BYTES: i64 = (V_END - V_HDR) as i64;
const VLENB: u32 = wasmos_rv64::vector::VLENB as u32;
const _: () = assert!(V_END + 8 <= V_FRAME_BYTES);
/// Where `__riscv_v_ext_state` and the thread's vector state (`vector`) keep `vstart`, `vl`,
/// `vtype` and `vcsr`.
const V_FIELDS: [(u32, usize); 4] = [
    (V_STATE, Vregs::VSTART_OFFSET),
    (V_STATE + 8, Vregs::VL_OFFSET),
    (V_STATE + 16, Vregs::VTYPE_OFFSET),
    (V_STATE + 24, Vregs::VCSR_OFFSET),
];

/// Fields of the kernel's frame (`docs/abi.md` §10.5).
const K_HANDLER: u32 = SigFrame::HANDLER_OFFSET as u32;
const K_SIGNO: u32 = SigFrame::SIGNO_OFFSET as u32;
const K_INFO: u32 = SigFrame::INFO_OFFSET as u32;
const K_UC_STACK: u32 = (SigFrame::UC_OFFSET as u32).saturating_add(UContext::UC_STACK_OFFSET as u32);
const K_UC_SIGMASK: u32 = SigFrame::UC_SIGMASK_OFFSET as u32;

/// The kernel's `struct sigaction`: handler, flags, restorer, mask (`docs/abi.md` §10.5).
/// riscv64's has no restorer: handler, flags, mask.
const KACT_BYTES: u32 = 32;
const KACT_RESTORER: u32 = 16;
const KACT_MASK: u32 = 24;
const ACT_MASK: u32 = 16;
/// Where `rt_sigaction` keeps the kernel's form of its two structures while it calls the
/// kernel: the scratch area of the thread's kernel block.
const KACT: u32 = kernel_block::SCRATCH_OFFSET as u32;
const KOLD: u32 = KACT.saturating_add(KACT_BYTES);
const _: () = assert!(kernel_block::SCRATCH_BYTES >= 64);

const FCSR_BITS: i64 = 0xff;

fn copy_words(cx: &mut ForeignCx<'_, '_, '_>, from: (Value, u32), to: (Value, u32), words: u32) {
    for word in 0..words {
        let step = word.saturating_mul(8);
        let value = load(cx, I64, from.0, from.1.saturating_add(step));
        store(cx, to.0, to.1.saturating_add(step), value);
    }
}

fn reg_offset(base: u32, reg: u8) -> u32 {
    base.saturating_add(u32::from(reg).saturating_mul(8))
}

/// Calls a function with one result. `None`: the call was lowered to a trap.
fn call(cx: &mut ForeignCx<'_, '_, '_>, func: u32, args: &[Value]) -> WasmResult<Option<Value>> {
    Ok(cx.call(func, args)?.and_then(|results| results.first().copied()))
}

/// `__rv64_signal(pc) -> pc`: if a signal is waiting for a handler, saves the registers and
/// `pc` in a new frame and returns the handler's address; otherwise returns `pc`.
pub fn deliver_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let (Some(&pc), Some(sigdeliver)) = (cx.params().first(), layout.signals.sigdeliver) else {
        cx.trap_unreachable();
        return Ok(());
    };
    let sp = cx.global_get(Layout::x_global(2))?;
    let Some(kframe) = call(cx, sigdeliver, &[sp])? else { return Ok(()) };
    let nothing = cx.builder.create_block();
    let deliver = cx.builder.create_block();
    cx.builder.ins().brif(kframe, deliver, &[], nothing, &[]);
    cx.builder.switch_to_block(nothing);
    cx.return_(&[pc]);

    // The kernel chose the stack (`sigaltstack`) and put its frame at the top of what is free
    // there. A store to a stack that has run out faults, and the process ends with `SIGSEGV`.
    cx.builder.switch_to_block(deliver);
    let vstate = cx.global_get(Layout::VSTATE)?;
    let plain = cx.builder.ins().iconst(I64, i64::from(FRAME_BYTES).saturating_neg());
    let with_v = cx.builder.ins().iconst(I64, i64::from(V_FRAME_BYTES).saturating_neg());
    let size = cx.builder.ins().select(vstate, with_v, plain);
    let frame = cx.builder.ins().iadd(kframe, size);
    let zero = cx.builder.ins().iconst(I64, 0);
    copy_words(cx, (kframe, K_INFO), (frame, 0), INFO_WORDS);
    store(cx, frame, UC, zero);
    store(cx, frame, UC_LINK, zero);
    copy_words(cx, (kframe, K_UC_STACK), (frame, UC_STACK), 3);
    copy_words(cx, (kframe, K_UC_SIGMASK), (frame, UC_SIGMASK), 1);
    for word in 1..SIGMASK_WORDS {
        store(cx, frame, UC_SIGMASK.saturating_add(word.saturating_mul(8)), zero);
    }
    store(cx, frame, GREGS, pc);
    for reg in 1..32u8 {
        let value = cx.global_get(Layout::x_global(reg))?;
        store(cx, frame, reg_offset(GREGS, reg), value);
    }
    for reg in 0..32u8 {
        let value = cx.global_get(Layout::f_global(reg))?;
        store(cx, frame, reg_offset(FPREGS, reg), value);
    }
    let fcsr = cx.global_get(Layout::FCSR)?;
    let fcsr = cx.builder.ins().ireduce(I32, fcsr);
    store(cx, frame, FCSR, fcsr);
    let zero_word = cx.builder.ins().iconst(I32, 0);
    for word in 0..3u32 {
        store(cx, frame, FP_TAIL.saturating_add(word.saturating_mul(4)), zero_word);
    }
    save_vector(cx, frame)?;

    // What Linux sets before it resumes the thread in the handler. Every handler gets all
    // three arguments; one installed without `SA_SIGINFO` ignores the last two.
    let signo = load(cx, I32, kframe, K_SIGNO);
    let signo = cx.builder.ins().sextend(I64, signo);
    cx.global_set(Layout::x_global(10), signo)?;
    cx.global_set(Layout::x_global(11), frame)?;
    let uc = cx.builder.ins().iadd_imm_s(frame, i64::from(UC));
    cx.global_set(Layout::x_global(12), uc)?;
    cx.global_set(Layout::x_global(2), frame)?;
    let ra = match layout.signals.return_addr_global {
        Some(global) => cx.global_get(global)?,
        None => cx.builder.ins().iconst(I64, layout.signals.return_addr as i64),
    };
    cx.global_set(Layout::x_global(1), ra)?;
    // An `sc` in the interrupted code must not pair with an `lr` from before the handler.
    let none = cx.builder.ins().iconst(I64, -1);
    cx.global_set(Layout::RESERVED_ADDR, none)?;
    let handler = load(cx, I64, kframe, K_HANDLER);
    let handler = clear_bit_0(cx, handler);
    cx.return_(&[handler]);
    cx.builder.seal_all_blocks();
    Ok(())
}

/// Writes the vector context after the `ucontext`, if the thread has vector state.
fn save_vector(cx: &mut ForeignCx<'_, '_, '_>, frame: Value) -> WasmResult<()> {
    let state = cx.global_get(Layout::VSTATE)?;
    let save = cx.builder.create_block();
    let done = cx.builder.create_block();
    cx.builder.ins().brif(state, save, &[], done, &[]);
    cx.builder.switch_to_block(save);
    let magic = cx.builder.ins().iconst(I32, RISCV_V_MAGIC);
    store(cx, frame, V_HDR, magic);
    let size = cx.builder.ins().iconst(I32, V_CONTEXT_BYTES);
    store(cx, frame, V_HDR.saturating_add(4), size);
    for (field, offset) in V_FIELDS {
        copy_words(cx, (state, offset as u32), (frame, field), 1);
    }
    let vlenb = cx.builder.ins().iconst(I64, i64::from(VLENB));
    store(cx, frame, V_STATE.saturating_add(32), vlenb);
    let data = cx.builder.ins().iadd_imm_s(frame, i64::from(V_DATA));
    store(cx, frame, V_DATAP, data);
    copy_words(cx, (state, 0), (frame, V_DATA), VLENB.saturating_mul(4));
    let end = cx.builder.ins().iconst(I64, 0);
    store(cx, frame, V_END, end);
    cx.builder.ins().jump(done, &[]);
    cx.builder.switch_to_block(done);
    Ok(())
}

/// Loads the vector state back from the frame, where the registers are at its `datap`, if
/// the frame has a vector context and the thread vector state. The thread's vector unit
/// makes valid whatever the handler left there.
fn restore_vector(cx: &mut ForeignCx<'_, '_, '_>, frame: Value) -> WasmResult<()> {
    let state = cx.global_get(Layout::VSTATE)?;
    let magic = load(cx, I32, frame, V_HDR);
    let has_context = cx.builder.ins().icmp_imm_u(IntCC::Equal, magic, RISCV_V_MAGIC);
    let has_state = cx.builder.ins().icmp_imm_u(IntCC::NotEqual, state, 0);
    let both = cx.builder.ins().band(has_context, has_state);
    let restore = cx.builder.create_block();
    let done = cx.builder.create_block();
    cx.builder.ins().brif(both, restore, &[], done, &[]);
    cx.builder.switch_to_block(restore);
    for (field, offset) in V_FIELDS {
        copy_words(cx, (frame, field), (state, offset as u32), 1);
    }
    let data = load(cx, I64, frame, V_DATAP);
    copy_words(cx, (data, 0), (state, 0), VLENB.saturating_mul(4));
    cx.builder.ins().jump(done, &[]);
    cx.builder.switch_to_block(done);
    Ok(())
}

/// An address execution continues at never has bit 0 set, as after a `jalr`. Without this a
/// handler could make one that reads as `UNWOUND`.
fn clear_bit_0(cx: &mut ForeignCx<'_, '_, '_>, pc: Value) -> Value {
    let mask = cx.builder.ins().iconst(I64, !1);
    cx.builder.ins().band(pc, mask)
}

/// `__rv64_sigreturn(_) -> pc`: restores the signal mask and every register from the frame at
/// `sp` and returns the address the frame says to continue at.
pub fn sigreturn_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(rt_sigreturn) = layout.signals.rt_sigreturn else {
        cx.trap_unreachable();
        return Ok(());
    };
    let frame = cx.global_get(Layout::x_global(2))?;
    // The kernel takes the mask from its own frame, which is right above this one. The
    // handler may have changed the mask in the `ucontext` it was given.
    let magic = load(cx, I32, frame, V_HDR);
    let has_context = cx.builder.ins().icmp_imm_u(IntCC::Equal, magic, RISCV_V_MAGIC);
    let plain = cx.builder.ins().iconst(I64, i64::from(FRAME_BYTES));
    let with_v = cx.builder.ins().iconst(I64, i64::from(V_FRAME_BYTES));
    let size = cx.builder.ins().select(has_context, with_v, plain);
    let kframe = cx.builder.ins().iadd(frame, size);
    copy_words(cx, (frame, UC_SIGMASK), (kframe, K_UC_SIGMASK), 1);
    if cx.call(rt_sigreturn.func, &[kframe])?.is_none() {
        return Ok(());
    }
    for reg in 1..32u8 {
        let value = load(cx, I64, frame, reg_offset(GREGS, reg));
        cx.global_set(Layout::x_global(reg), value)?;
    }
    for reg in 0..32u8 {
        let value = load(cx, F64, frame, reg_offset(FPREGS, reg));
        cx.global_set(Layout::f_global(reg), value)?;
    }
    let fcsr = load(cx, I32, frame, FCSR);
    let fcsr = cx.builder.ins().uextend(I64, fcsr);
    let fcsr = cx.builder.ins().band_imm_u(fcsr, FCSR_BITS);
    cx.global_set(Layout::FCSR, fcsr)?;
    restore_vector(cx, frame)?;
    let none = cx.builder.ins().iconst(I64, -1);
    cx.global_set(Layout::RESERVED_ADDR, none)?;
    let pc = load(cx, I64, frame, GREGS);
    let pc = clear_bit_0(cx, pc);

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

/// `__rv64_sigaction(_) -> result`: `rt_sigaction(a0, a1, a2, a3)`.
///
/// riscv64 is one of the architectures whose `struct sigaction` has no `sa_restorer`, so the
/// mask is the third word where the kernel expects it fourth. Both structures are rewritten
/// in the scratch area of the kernel block, so that nothing of the program's is written but
/// the structure it asked for.
pub fn sigaction_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(import) = layout.signals.rt_sigaction else {
        cx.trap_unreachable();
        return Ok(());
    };
    let signo = cx.global_get(Layout::x_global(10))?;
    let act = cx.global_get(Layout::x_global(11))?;
    let old = cx.global_get(Layout::x_global(12))?;
    let size = cx.global_get(Layout::x_global(13))?;
    let block = cx.global_get(Layout::KERNEL_BLOCK)?;
    let kact = cx.builder.ins().iadd_imm_s(block, i64::from(KACT));
    let kold = cx.builder.ins().iadd_imm_s(block, i64::from(KOLD));
    let zero = cx.builder.ins().iconst(I64, 0);

    let act_arg = cx.builder.declare_var(I64);
    cx.builder.def_var(act_arg, zero);
    let convert = cx.builder.create_block();
    let issue = cx.builder.create_block();
    cx.builder.ins().brif(act, convert, &[], issue, &[]);
    cx.builder.switch_to_block(convert);
    copy_words(cx, (act, 0), (kact, 0), 2);
    store(cx, kact, KACT_RESTORER, zero);
    copy_words(cx, (act, ACT_MASK), (kact, KACT_MASK), 1);
    cx.builder.def_var(act_arg, kact);
    cx.builder.ins().jump(issue, &[]);

    cx.builder.switch_to_block(issue);
    let act_arg = cx.builder.use_var(act_arg);
    let old_arg = cx.builder.ins().select(old, kold, zero);
    let Some(result) = call_import(cx, import, &[signo, act_arg, old_arg, size])? else { return Ok(()) };
    let succeeded = cx.builder.ins().icmp(IntCC::Equal, result, zero);
    let wanted = cx.builder.ins().icmp(IntCC::NotEqual, old, zero);
    let report = cx.builder.ins().band(succeeded, wanted);
    let copy_back = cx.builder.create_block();
    let done = cx.builder.create_block();
    cx.builder.ins().brif(report, copy_back, &[], done, &[]);
    cx.builder.switch_to_block(copy_back);
    copy_words(cx, (kold, 0), (old, 0), 2);
    copy_words(cx, (kold, KACT_MASK), (old, ACT_MASK), 1);
    cx.builder.ins().jump(done, &[]);
    cx.builder.switch_to_block(done);
    cx.return_(&[result]);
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
