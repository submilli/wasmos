//! `svc`: the system call, and what can follow one: the `fork` unwind, a signal handler, a
//! restart.

use cranelift_codegen::ir::condcodes::IntCC;
use std::collections::BTreeMap;

use cranelift_codegen::ir::types::{I32, I64, I8X16};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_abi::syscalls::{nr, WasmScalar};
use wasmos_abi::RESTART_SYSCALL;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::glue::{kernel_block_load, KB_SIGNAL_PENDING, KB_STATE, STATE_UNWINDING};
use super::thread::{wants_thread, CLONE_THREAD};
use super::{exits, flags, Layout, Lower, SyscallImport, UNWOUND};
use crate::decode::{xbit, RegSet, INST_BYTES, SP};
use crate::program::Function;

/// Where an `svc` is: an address of the code as it was translated, or one that is only known
/// as the code runs.
#[derive(Clone, Copy)]
enum Site {
    Known(u64),
    Given(Value),
}

const CLONE_VM: i64 = 0x100;
const CLONE_VFORK: i64 = 0x4000;

impl Lower<'_, '_, '_, '_> {
    /// Lowers the `svc` at `pc`; execution continues at `next`.
    pub(super) fn svc(&mut self, pc: u64, next: u64, dirty: RegSet) -> WasmResult<()> {
        self.flush(dirty)?;
        let after = self.addr(next);
        let typed = self.layout.typed_svcs.get(&pc).copied();
        if self.system_call(Site::Known(pc), after, typed)? {
            self.goto(next, xbit(0))?;
        }
        Ok(())
    }

    /// The system call of the `svc` at `site`, with every register it reads in the register
    /// file. Where the program goes on at `after`, the result is in `x0` and this is `true`;
    /// every other way the call can end has left the function.
    fn system_call(&mut self, site: Site, after: Value, typed: Option<SyscallImport>) -> WasmResult<bool> {
        self.cx.global_set(Layout::PC, after)?;
        let Some(result) = self.syscall(typed)? else { return Ok(false) };
        self.drop_reservation()?;
        // The host redirects the guest by changing the saved address; it has then written the
        // register file itself, so nothing here may overwrite it.
        let now = self.cx.global_get(Layout::PC)?;
        let unchanged = self.cx.builder.ins().icmp(IntCC::Equal, now, after);
        let stay = self.cx.builder.create_block();
        let redirected = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(redirected);
        self.cx.builder.ins().brif(unchanged, stay, &[], redirected, &[]);
        self.cx.builder.switch_to_block(redirected);
        self.exit(now);
        self.cx.builder.switch_to_block(stay);

        // What libc's syscall wrapper does for a WebAssembly program (`docs/abi.md` §5.5):
        // run the handler of a signal that is waiting, and repeat a call the kernel
        // interrupted for a handler that asked for that.
        let Some(pending) = kernel_block_load(self.cx, I32, KB_SIGNAL_PENDING)? else { return Ok(false) };
        let pending = self.cx.builder.ins().icmp_imm_u(IntCC::NotEqual, pending, 0);
        let restart_code = self.iconst(RESTART_SYSCALL as u64);
        let restart = self.cx.builder.ins().icmp(IntCC::Equal, result, restart_code);
        let either = self.cx.builder.ins().bor(pending, restart);
        let resume = self.cx.builder.create_block();
        let signal = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(signal);
        self.cx.builder.ins().brif(either, signal, &[], resume, &[]);

        self.cx.builder.switch_to_block(signal);
        let again = self.cx.builder.create_block();
        let done = self.cx.builder.create_block();
        self.cx.builder.ins().brif(restart, again, &[], done, &[]);
        // As Linux restarts a call: the handler's frame says to continue at the `svc`, with
        // the registers the call was made with. They are still in the register file, `x0`
        // included, and the `svc` starts a block, so it can be entered again.
        self.cx.builder.switch_to_block(again);
        let at = match site {
            Site::Known(pc) => self.addr(pc),
            Site::Given(pc) => pc,
        };
        self.leave_to_signal(at)?;
        self.cx.builder.switch_to_block(done);
        self.cx.global_set(Layout::x_global(0), result)?;
        self.leave_to_signal(after)?;

        self.cx.builder.switch_to_block(resume);
        self.set_x(0, result);
        Ok(true)
    }

    /// Calls the kernel for the `svc` being lowered and returns the syscall's result. It
    /// comes back only if the call did not start a `fork`. `None`: the block has ended.
    fn syscall(&mut self, typed: Option<SyscallImport>) -> WasmResult<Option<Value>> {
        let Some(import) = typed else {
            let Some(result) = self.untyped_syscall()? else { return Ok(None) };
            self.no_child()?;
            return Ok(Some(result));
        };
        // The number is the one straight-line code leaves in `x8`. The `svc` can also be
        // entered on its own (a restart, or any instruction of a twin), with any number.
        let number = self.x(8);
        let known = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, number, i64::from(import.number));
        let direct = self.cx.builder.create_block();
        let by_number = self.cx.builder.create_block();
        let join = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(by_number);
        self.cx.builder.ins().brif(known, direct, &[], by_number, &[]);

        self.cx.builder.switch_to_block(direct);
        if let Some(result) = self.typed_syscall(import)? {
            if import.may_fork {
                self.unwind_if_forking()?;
            }
            if import.number == nr::CLONE {
                // No process was created, so no child is waiting for its stack.
                let zero = self.iconst(0);
                self.cx.global_set(Layout::CHILD_SP, zero)?;
            }
            self.cx.builder.def_var(self.tmp, result);
            self.cx.builder.ins().jump(join, &[]);
        }
        self.cx.builder.switch_to_block(by_number);
        if let Some(result) = self.untyped_syscall()? {
            self.no_child()?;
            self.cx.builder.def_var(self.tmp, result);
            self.cx.builder.ins().jump(join, &[]);
        }
        self.cx.builder.switch_to_block(join);
        Ok(Some(self.cx.builder.use_var(self.tmp)))
    }

    /// After a call whose number is only known as it runs: leaves if it started a `fork`,
    /// and otherwise no child is waiting for the stack a `clone` may have named.
    fn no_child(&mut self) -> WasmResult<()> {
        self.unwind_if_forking()?;
        let zero = self.iconst(0);
        self.cx.global_set(Layout::CHILD_SP, zero)
    }

    /// `fork` step 2 (`docs/abi.md` §8.1): the kernel asked for the stack to be unwound.
    /// Every register is in its global and the saved address is the one to resume at, so this
    /// frame has nothing to save: it only returns. Checked wherever the call could have been
    /// a forking one, which includes every call whose number is not known here.
    fn unwind_if_forking(&mut self) -> WasmResult<()> {
        // `None`: the load was lowered to a trap, and what follows is dead.
        let Some(state) = kernel_block_load(self.cx, I32, KB_STATE)? else { return Ok(()) };
        let unwinding = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, state, STATE_UNWINDING);
        let unwind = self.cx.builder.create_block();
        let running = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(unwind);
        self.cx.builder.ins().brif(unwinding, unwind, &[], running, &[]);
        self.cx.builder.switch_to_block(unwind);
        let unwound = self.iconst(UNWOUND);
        self.exit(unwound);
        self.cx.builder.switch_to_block(running);
        Ok(())
    }

    /// `linux.SYS_<name>(x0, ...)`, with each argument narrowed to the type the import takes.
    fn typed_syscall(&mut self, import: SyscallImport) -> WasmResult<Option<Value>> {
        if import.number == nr::RT_SIGRETURN {
            return self.sigreturn().map(|()| None);
        }
        let mut args = Vec::with_capacity(import.params.len());
        for (reg, param) in (0u8..).zip(import.params) {
            let value = self.x(reg);
            args.push(match param {
                WasmScalar::I64 => value,
                WasmScalar::I32 => self.cx.builder.ins().ireduce(I32, value),
            });
        }
        if import.number != nr::CLONE {
            return Ok(self.cx.call(import.func, &args)?.and_then(|results| results.first().copied()));
        }
        // `clone` makes a thread or a process, and only the second is the kernel's `clone`.
        let Some(&flags) = args.first() else { return Ok(None) };
        let thread = self.cx.builder.create_block();
        let process = self.cx.builder.create_block();
        let join = self.cx.builder.create_block();
        let for_thread = wants_thread(self.cx, flags);
        self.cx.builder.ins().brif(for_thread, thread, &[], process, &[]);
        self.cx.builder.switch_to_block(thread);
        if let Some(result) = self.thread_clone()? {
            self.cx.builder.def_var(self.tmp, result);
            self.cx.builder.ins().jump(join, &[]);
        }
        self.cx.builder.switch_to_block(process);
        self.vfork_as_fork(&mut args, None)?;
        if let Some(&result) = self.cx.call(import.func, &args)?.as_ref().and_then(|results| results.first()) {
            self.cx.builder.def_var(self.tmp, result);
            self.cx.builder.ins().jump(join, &[]);
        }
        self.cx.builder.switch_to_block(join);
        Ok(Some(self.cx.builder.use_var(self.tmp)))
    }

    /// `clone` with `CLONE_THREAD` (`thread`): the arguments are in the register file.
    fn thread_clone(&mut self) -> WasmResult<Option<Value>> {
        let unused = self.iconst(0);
        Ok(self.cx.call(self.layout.threads.clone_func, &[unused])?.and_then(|results| results.first().copied()))
    }

    /// `rt_sigreturn`: every register comes back from the frame at `sp`, so no value this
    /// function holds survives it. Ends the block.
    fn sigreturn(&mut self) -> WasmResult<()> {
        let unused = self.iconst(0);
        self.cx.return_call(self.layout.signals.return_func, &[unused])
    }

    /// Turns `clone(CLONE_VM | CLONE_VFORK | ..., stack)` into a plain `fork` whose child runs
    /// on `stack`.
    ///
    /// The kernel creates a process only as a copy (`docs/abi.md` §5.4), and that is all a
    /// `vfork` child needs: it runs until it calls `exec` or `_exit`. libc's `posix_spawn`,
    /// `system` and `popen` create their child this way and report its failure through a
    /// pipe, so they work unchanged. What differs from Linux is that the child's writes to
    /// memory are not seen by the parent, and the parent is not held until the child is done.
    ///
    /// `args` are `clone`'s. Where the number of the call is only known as it runs, `only`
    /// says whether it is `clone`'s, and any other call is left as it is.
    fn vfork_as_fork(&mut self, args: &mut [Value], only: Option<Value>) -> WasmResult<()> {
        let [flags, stack, ..] = args else { return Ok(()) };
        let kind = self.cx.builder.ins().iconst(I64, CLONE_VM | CLONE_VFORK | CLONE_THREAD);
        let kind = self.cx.builder.ins().band(*flags, kind);
        let vfork = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, kind, CLONE_VM | CLONE_VFORK);
        let vfork = match only {
            Some(only) => self.cx.builder.ins().band(vfork, only),
            None => vfork,
        };
        let keep = self.cx.builder.ins().iconst(I64, !(CLONE_VM | CLONE_VFORK));
        let plain = self.cx.builder.ins().band(*flags, keep);
        let zero = self.cx.builder.ins().iconst(I64, 0);
        let child_sp = self.cx.builder.ins().select(vfork, *stack, zero);
        *flags = self.cx.builder.ins().select(vfork, plain, *flags);
        *stack = self.cx.builder.ins().select(vfork, zero, *stack);
        // `_start` moves the child onto its stack when the kernel resumes it (`glue`).
        self.cx.global_set(Layout::CHILD_SP, child_sp)
    }

    /// The call for a number that is only known at run time: `linux.SYS__syscall(x8, x0, ...,
    /// x5)`, except for the two calls the module answers itself. The number can be `clone`'s,
    /// so the caller treats every one as a possible `fork` (`docs/abi.md` §8.2).
    fn untyped_syscall(&mut self) -> WasmResult<Option<Value>> {
        let Some(func) = self.layout.fallback_func else {
            self.cx.trap_unreachable();
            return Ok(None);
        };
        let number = self.x(8);
        let leave = self.cx.builder.create_block();
        let stay = self.cx.builder.create_block();
        let thread = self.cx.builder.create_block();
        let other = self.cx.builder.create_block();
        let join = self.cx.builder.create_block();
        for block in [leave, thread] {
            self.cx.builder.set_cold_block(block);
        }
        let is_return = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, number, i64::from(nr::RT_SIGRETURN));
        self.cx.builder.ins().brif(is_return, leave, &[], stay, &[]);
        self.cx.builder.switch_to_block(leave);
        self.sigreturn()?;
        self.cx.builder.switch_to_block(stay);
        let is_clone = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, number, i64::from(nr::CLONE));
        let flags = self.x(0);
        let thread_flag = self.cx.builder.ins().band_imm_u(flags, CLONE_THREAD);
        let zero = self.iconst(0);
        let for_thread = self.cx.builder.ins().select(is_clone, thread_flag, zero);
        self.cx.builder.ins().brif(for_thread, thread, &[], other, &[]);
        self.cx.builder.switch_to_block(thread);
        if let Some(result) = self.thread_clone()? {
            self.cx.builder.def_var(self.tmp, result);
            self.cx.builder.ins().jump(join, &[]);
        }
        self.cx.builder.switch_to_block(other);
        let mut args = vec![number];
        for reg in 0..6 {
            args.push(self.x(reg));
        }
        if let Some(of_clone) = args.get_mut(1..) {
            self.vfork_as_fork(of_clone, Some(is_clone))?;
        }
        if let Some(&result) = self.cx.call(func, &args)?.as_ref().and_then(|results| results.first()) {
            self.cx.builder.def_var(self.tmp, result);
            self.cx.builder.ins().jump(join, &[]);
        }
        self.cx.builder.switch_to_block(join);
        Ok(Some(self.cx.builder.use_var(self.tmp)))
    }
}

/// With native code: what the fast path of the syscall thunk calls for wall/monotonic
/// `clock_gettime(clk_id, tp_ptr)`, tail-calling the typed `linux.SYS_clock_gettime` import
/// directly without touching the register-file globals or kernel block.
pub fn clock_gettime_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(import) = layout.clock_gettime else {
        cx.trap_unreachable();
        return Ok(());
    };
    let [clk_id, tp_ptr] = cx.params() else {
        cx.trap_unreachable();
        return Ok(());
    };
    let (clk_id, tp_ptr) = (*clk_id, *tp_ptr);
    let clk_id = cx.builder.ins().ireduce(I32, clk_id);
    cx.return_call(import.func, &[clk_id, tp_ptr])
}

/// With native code: what that code calls for an `svc`, with the instruction's address and
/// every register in the register file. What comes back is where the program goes on: after
/// the instruction with the result in `x0`, or wherever an `svc` of compiled code leaves its
/// function for (a handler, a `fork` being unwound, the instruction again).
///
/// The number is whatever `x8` holds, so this is one function for every `svc` of a program.
pub fn syscall_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let Some(&pc) = cx.params().first() else {
        cx.trap_unreachable();
        return Ok(());
    };
    system_call_at(cx, layout, pc)
}

/// `__a64_svc(_) -> pc`, what the slot at [`crate::tables::Tables::svc_addr`] holds: the `svc`
/// at the address in `a64.pc`, with every register in the register file, as
/// [`syscall_function`] makes it. What runs code the process generated sends it the calls that
/// translated code makes around its own frames (`docs/abi.md` §18.12): `clone`, which may make
/// a thread or start a `fork` that unwinds to `_start`, `clone3`, and `rt_sigreturn`.
pub fn svc_function(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout) -> WasmResult<()> {
    let pc = cx.global_get(Layout::PC)?;
    system_call_at(cx, layout, pc)
}

fn system_call_at(cx: &mut ForeignCx<'_, '_, '_>, layout: &Layout, pc: Value) -> WasmResult<()> {
    let func = Function { start: 0, end: 0, name: String::new() };
    let xv = (0..=SP).map(|_| cx.builder.declare_var(I64)).collect();
    let vv = (0..32).map(|_| cx.builder.declare_var(I8X16)).collect();
    let flags = flags::Flags::new(cx.builder.declare_var(I64));
    let tmp = cx.builder.declare_var(I64);
    let dispatch_pc = cx.builder.declare_var(I64);
    let dispatch = cx.builder.create_block();
    let mut lower = Lower {
        cx,
        prog: None,
        layout,
        func: &func,
        xv,
        vv,
        flags,
        tmp,
        dispatch_pc,
        dispatch,
        ir_blocks: BTreeMap::new(),
        twin: false,
        polls: Vec::new(),
        // Whatever function the `svc` is in may have one.
        has_store_exclusive: true,
        at: 0,
        dirty: 0,
        scalars: [None; 32],
        exits: exits::Exits::default(),
        bias: None,
        hart: None,
        local_call: None,
        local_returns: Vec::new(),
        region_loc: 0,
    };
    // The number and the six arguments.
    lower.reload((0..=8).fold(0, |set, reg| set | xbit(reg)))?;
    let size = lower.iconst(INST_BYTES);
    let after = lower.cx.builder.ins().iadd(pc, size);
    if lower.system_call(Site::Given(pc), after, None)? {
        lower.flush(xbit(0))?;
        lower.exit(after);
    }
    lower.fill_exits()?;
    lower.cx.builder.seal_all_blocks();
    Ok(())
}
