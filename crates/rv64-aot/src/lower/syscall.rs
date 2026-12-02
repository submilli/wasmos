//! `ecall`: the system call, and the `fork` unwind that can follow one.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_abi::syscalls::{nr, WasmScalar};
use wasmtime_environ::WasmResult;

use super::glue::{kernel_block_load, KB_STATE, STATE_UNWINDING};
use super::{Layout, Lower, SyscallImport, UNWOUND};
use crate::decode::{RegSet, A0};

const CLONE_VM: i64 = 0x100;
const CLONE_VFORK: i64 = 0x4000;
const CLONE_THREAD: i64 = 0x1_0000;

impl Lower<'_, '_, '_, '_> {
    /// Lowers the `ecall` at `pc`; execution continues at `next`.
    pub(super) fn ecall(&mut self, pc: u64, next: u64, dirty: RegSet) -> WasmResult<()> {
        self.flush(dirty)?;
        let after = self.iconst(next);
        self.cx.global_set(Layout::PC, after)?;
        let typed = self.layout.typed_ecalls.get(&pc).copied();
        let Some(result) = self.syscall(typed)? else { return Ok(()) };
        // `fork` step 2 (`docs/abi.md` §8.1): the kernel asked for the stack to be unwound.
        // Every register is in its global and the saved address is the one to resume at, so
        // this frame has nothing to save: it only returns. Checked wherever the call could
        // have been a forking one, which includes every call whose number is not known here.
        if self.twin || typed.is_none_or(|import| import.may_fork) {
            let Some(state) = kernel_block_load(self.cx, I32, KB_STATE)? else { return Ok(()) };
            let unwinding = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, state, STATE_UNWINDING);
            let unwind = self.cx.builder.create_block();
            let running = self.cx.builder.create_block();
            self.cx.builder.set_cold_block(unwind);
            self.cx.builder.ins().brif(unwinding, unwind, &[], running, &[]);
            self.cx.builder.switch_to_block(unwind);
            let unwound = self.iconst(UNWOUND);
            self.cx.return_(&[unwound]);
            self.cx.builder.switch_to_block(running);
        }
        if typed.is_some_and(|import| import.number == nr::CLONE) {
            // No process was created, so no child is waiting for its stack.
            let zero = self.iconst(0);
            self.cx.global_set(Layout::CHILD_SP, zero)?;
        }
        // The host redirects the guest by changing the saved address; it has then written the
        // register file itself, so nothing here may overwrite it.
        let now = self.cx.global_get(Layout::PC)?;
        let unchanged = self.cx.builder.ins().icmp(IntCC::Equal, now, after);
        let resume = self.cx.builder.create_block();
        let redirected = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(redirected);
        self.cx.builder.ins().brif(unchanged, resume, &[], redirected, &[]);
        self.cx.builder.switch_to_block(redirected);
        self.cx.return_(&[now]);
        self.cx.builder.switch_to_block(resume);
        self.set_x(10, result);
        self.goto(next, A0)
    }

    /// Calls the kernel for the `ecall` being lowered and returns the syscall's result.
    /// `None`: a trap ended the block instead.
    fn syscall(&mut self, typed: Option<SyscallImport>) -> WasmResult<Option<Value>> {
        let Some(import) = typed else { return self.untyped_syscall() };
        if !self.twin {
            return self.typed_syscall(import);
        }
        // A twin can be entered at the `ecall` itself, with any number in `a7`.
        let number = self.x(17);
        let known = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, number, i64::from(import.number));
        let direct = self.cx.builder.create_block();
        let by_number = self.cx.builder.create_block();
        let join = self.cx.builder.create_block();
        self.cx.builder.ins().brif(known, direct, &[], by_number, &[]);
        for block in [direct, by_number] {
            self.cx.builder.switch_to_block(block);
            let result = if block == direct { self.typed_syscall(import)? } else { self.untyped_syscall()? };
            if let Some(result) = result {
                self.cx.builder.def_var(self.tmp, result);
                self.cx.builder.ins().jump(join, &[]);
            }
        }
        self.cx.builder.switch_to_block(join);
        Ok(Some(self.cx.builder.use_var(self.tmp)))
    }

    /// `linux.SYS_<name>(a0, ...)`, with each argument narrowed to the type the import takes.
    fn typed_syscall(&mut self, import: SyscallImport) -> WasmResult<Option<Value>> {
        let mut args = Vec::with_capacity(import.params.len());
        for (reg, param) in (10u8..).zip(import.params) {
            let value = self.x(reg);
            args.push(match param {
                WasmScalar::I64 => value,
                WasmScalar::I32 => self.cx.builder.ins().ireduce(I32, value),
            });
        }
        if import.number == nr::CLONE {
            self.vfork_as_fork(&mut args)?;
        }
        Ok(self.cx.call(import.func, &args)?.and_then(|results| results.first().copied()))
    }

    /// Turns `clone(CLONE_VM | CLONE_VFORK | ..., stack)` into a plain `fork` whose child runs
    /// on `stack`.
    ///
    /// The kernel creates a process only as a copy (`docs/abi.md` §5.4), and that is all a
    /// `vfork` child needs: it runs until it calls `exec` or `_exit`. libc's `posix_spawn`,
    /// `system` and `popen` create their child this way and report its failure through a
    /// pipe, so they work unchanged. What differs from Linux is that the child's writes to
    /// memory are not seen by the parent, and the parent is not held until the child is done.
    fn vfork_as_fork(&mut self, args: &mut [Value]) -> WasmResult<()> {
        let [flags, stack, ..] = args else { return Ok(()) };
        let kind = self.cx.builder.ins().iconst(I64, CLONE_VM | CLONE_VFORK | CLONE_THREAD);
        let kind = self.cx.builder.ins().band(*flags, kind);
        let vfork = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, kind, CLONE_VM | CLONE_VFORK);
        let keep = self.cx.builder.ins().iconst(I64, !(CLONE_VM | CLONE_VFORK));
        let plain = self.cx.builder.ins().band(*flags, keep);
        let zero = self.cx.builder.ins().iconst(I64, 0);
        let child_sp = self.cx.builder.ins().select(vfork, *stack, zero);
        *flags = self.cx.builder.ins().select(vfork, plain, *flags);
        *stack = self.cx.builder.ins().select(vfork, zero, *stack);
        // `_start` moves the child onto its stack when the kernel resumes it (`glue`).
        self.cx.global_set(Layout::CHILD_SP, child_sp)
    }

    /// `linux.SYS__syscall(a7, a0, ..., a5)`: the number is only known at run time. The call
    /// can be a `clone`, so the caller treats every one as a possible `fork`
    /// (`docs/abi.md` §8.2).
    fn untyped_syscall(&mut self) -> WasmResult<Option<Value>> {
        let Some(func) = self.layout.fallback_func else {
            self.cx.trap_unreachable();
            return Ok(None);
        };
        let mut args = vec![self.x(17)];
        for reg in 10..16 {
            args.push(self.x(reg));
        }
        Ok(self.cx.call(func, &args)?.and_then(|results| results.first().copied()))
    }
}
