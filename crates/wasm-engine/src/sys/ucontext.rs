//! The registers a signal handler was given, on each Unix host.
//!
//! The handler reads where the fault was, and on request every register, one at a time:
//! it runs on whatever stack the signal was delivered on, which can be an alternate stack
//! of a few kilobytes that the kernel's own frame has used half of, so nothing here holds
//! a register file by value. To turn a fault
//! into a trap it rewrites three registers so that the thread continues somewhere else;
//! for a redirection it rewrites the program counter alone.

use std::ffi::c_void;

use crate::capture::Machine;
use crate::traphandler::Resume;

/// The thread a signal interrupted.
pub(super) struct Interrupted<'a>(&'a mut libc::ucontext_t);

/// The thread the signal interrupted.
///
/// # Safety
///
/// `context` is the third argument of a handler installed with `SA_SIGINFO`, and the
/// result is not used after that handler returns.
pub(super) unsafe fn interrupted<'a>(context: *mut c_void) -> Interrupted<'a> {
    // SAFETY: by this function's contract the pointer is the kernel's `ucontext_t` for this
    // signal, valid and unaliased for as long as the handler runs.
    Interrupted(unsafe { &mut *context.cast::<libc::ucontext_t>() })
}

impl Interrupted<'_> {
    /// Makes the thread continue as `to` says when the handler returns. For
    /// [`Resume::Unwind`] that is a place at which the thread can continue with that stack
    /// and frame pointer; for [`Resume::Jump`] an instruction of the function it is in.
    pub(super) fn resume(&mut self, to: Resume) {
        match to {
            Resume::Unwind(to) => write(self.0, to.pc, Some((to.sp, to.fp))),
            Resume::Jump(pc) => write(self.0, pc, None),
        }
    }
}

impl Machine for Interrupted<'_> {
    fn position(&self) -> [usize; 3] {
        position(self.0).map(|word| word as usize)
    }

    fn flags(&self) -> u64 {
        flags(self.0)
    }

    fn gpr(&self, at: usize) -> u64 {
        gpr(self.0, at)
    }

    fn vector(&self, at: usize) -> [u64; 2] {
        vector(self.0, at)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod host {
    /// The registers of `gregs` in the order of their numbers.
    const ORDER: [libc::c_int; 16] = [
        libc::REG_RAX,
        libc::REG_RCX,
        libc::REG_RDX,
        libc::REG_RBX,
        libc::REG_RSP,
        libc::REG_RBP,
        libc::REG_RSI,
        libc::REG_RDI,
        libc::REG_R8,
        libc::REG_R9,
        libc::REG_R10,
        libc::REG_R11,
        libc::REG_R12,
        libc::REG_R13,
        libc::REG_R14,
        libc::REG_R15,
    ];

    fn greg(context: &libc::ucontext_t, register: libc::c_int) -> u64 {
        let slot = usize::try_from(register).ok().and_then(|r| context.uc_mcontext.gregs.get(r));
        slot.map_or(0, |value| value.cast_unsigned())
    }

    pub(super) fn position(context: &libc::ucontext_t) -> [u64; 3] {
        [libc::REG_RIP, libc::REG_RSP, libc::REG_RBP].map(|register| greg(context, register))
    }

    pub(super) fn flags(context: &libc::ucontext_t) -> u64 {
        greg(context, libc::REG_EFL)
    }

    pub(super) fn gpr(context: &libc::ucontext_t, at: usize) -> u64 {
        ORDER.get(at).map_or(0, |register| greg(context, *register))
    }

    pub(super) fn write(context: &mut libc::ucontext_t, pc: usize, frame: Option<(usize, usize)>) {
        let mut set = |register: libc::c_int, value: usize| {
            let slot =
                usize::try_from(register).ok().and_then(|r| context.uc_mcontext.gregs.get_mut(r));
            if let Some(slot) = slot {
                *slot = (value as u64).cast_signed();
            }
        };
        set(libc::REG_RIP, pc);
        if let Some((sp, fp)) = frame {
            set(libc::REG_RSP, sp);
            set(libc::REG_RBP, fp);
        }
    }

    /// The kernel's `struct sigcontext` has 23 words of general state and then the address
    /// of the floating-point state, which is in the layout of `fxsave`: `xmm0` is 160
    /// bytes into it.
    const FPSTATE: usize = 23 * 8;
    const XMM0: usize = 160;

    pub(super) fn vector(context: &libc::ucontext_t, at: usize) -> [u64; 2] {
        let machine = std::ptr::from_ref(&context.uc_mcontext).cast::<u8>();
        // SAFETY: the machine context is the kernel's `struct sigcontext`, which is longer
        // than `FPSTATE + 8` bytes, and `context` borrows all of it.
        let slot = unsafe { machine.add(FPSTATE) };
        // SAFETY: as above: the eight bytes at `slot` are inside the context, and hold the
        // address the kernel wrote there or null.
        let state = unsafe { slot.cast::<*const u8>().read_unaligned() };
        if state.is_null() || at >= 16 {
            return [0; 2];
        }
        let offset = XMM0.saturating_add(at.saturating_mul(16));
        // SAFETY: the kernel points this at the 512 bytes of state it saved for the signal,
        // which live as long as the `ucontext_t`; sixteen registers of sixteen bytes from
        // byte 160 are inside them, and `at` is one of the sixteen.
        let register = unsafe { state.add(offset) };
        // SAFETY: as above: the sixteen bytes at `register` are inside the saved state.
        unsafe { register.cast::<[u64; 2]>().read_unaligned() }
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod host {
    pub(super) fn position(context: &libc::ucontext_t) -> [u64; 3] {
        let machine = &context.uc_mcontext;
        [machine.pc, machine.sp, gpr(context, 29)]
    }

    pub(super) fn flags(context: &libc::ucontext_t) -> u64 {
        context.uc_mcontext.pstate
    }

    pub(super) fn gpr(context: &libc::ucontext_t, at: usize) -> u64 {
        context.uc_mcontext.regs.get(at).copied().unwrap_or(0)
    }

    pub(super) fn write(context: &mut libc::ucontext_t, pc: usize, frame: Option<(usize, usize)>) {
        context.uc_mcontext.pc = pc as u64;
        if let Some((sp, fp)) = frame {
            context.uc_mcontext.sp = sp as u64;
            if let Some(slot) = context.uc_mcontext.regs.get_mut(29) {
                *slot = fp as u64;
            }
        }
    }

    /// The kernel's `struct sigcontext`: the fault address, 31 registers, `sp`, `pc` and
    /// `pstate`, then, aligned to 16 bytes, 4096 bytes of records. Each record starts with
    /// a magic number and its size; the one of the vector registers has two status words
    /// and then `v0` to `v31`.
    const RECORDS: usize = 288;
    const RECORDS_LEN: usize = 4096;
    const FPSIMD_MAGIC: u32 = 0x4650_8001;
    const FPSIMD_LEN: usize = 16 + 16 * 32;

    /// Where the record of the vector registers is among the records, if there is one.
    fn fpsimd(machine: *const u8) -> Option<usize> {
        let mut at = 0usize;
        while at.saturating_add(FPSIMD_LEN) <= RECORDS_LEN {
            // SAFETY: `RECORDS + at + 8` is inside the 4096 bytes of records that follow
            // the registers in the kernel's `struct sigcontext`, which the caller borrows.
            let record = unsafe { machine.add(RECORDS.saturating_add(at)) };
            // SAFETY: as above: the eight bytes at `record` are inside the records.
            let head = unsafe { record.cast::<[u32; 2]>().read_unaligned() };
            let [magic, size] = head;
            if magic == FPSIMD_MAGIC {
                return Some(at);
            }
            let size = usize::try_from(size).ok().filter(|size| *size >= 8 && magic != 0)?;
            at = at.saturating_add(size);
        }
        None
    }

    pub(super) fn vector(context: &libc::ucontext_t, at: usize) -> [u64; 2] {
        let machine = std::ptr::from_ref(&context.uc_mcontext).cast::<u8>();
        let Some(record) = fpsimd(machine).filter(|_| at < 32) else { return [0; 2] };
        let offset = RECORDS.saturating_add(record).saturating_add(16).saturating_add(at.saturating_mul(16));
        // SAFETY: `fpsimd` answers only for a record whose 32 registers are all inside
        // the 4096 bytes of records, and `at` is one of the 32.
        let register = unsafe { machine.add(offset) };
        // SAFETY: as above: the sixteen bytes at `register` are inside the record.
        unsafe { register.cast::<[u64; 2]>().read_unaligned() }
    }
}

#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
mod host {
    /// The saved registers.
    fn saved(context: &libc::ucontext_t) -> &libc::__darwin_mcontext64 {
        // SAFETY: the kernel points `uc_mcontext` at the saved machine state, which lives as
        // long as the `ucontext_t` that `context` borrows.
        unsafe { &*context.uc_mcontext }
    }

    pub(super) fn position(context: &libc::ucontext_t) -> [u64; 3] {
        let s = &saved(context).__ss;
        [s.__rip, s.__rsp, s.__rbp]
    }

    pub(super) fn flags(context: &libc::ucontext_t) -> u64 {
        saved(context).__ss.__rflags
    }

    pub(super) fn gpr(context: &libc::ucontext_t, at: usize) -> u64 {
        let s = &saved(context).__ss;
        match at {
            0 => s.__rax,
            1 => s.__rcx,
            2 => s.__rdx,
            3 => s.__rbx,
            4 => s.__rsp,
            5 => s.__rbp,
            6 => s.__rsi,
            7 => s.__rdi,
            8 => s.__r8,
            9 => s.__r9,
            10 => s.__r10,
            11 => s.__r11,
            12 => s.__r12,
            13 => s.__r13,
            14 => s.__r14,
            15 => s.__r15,
            _ => 0,
        }
    }

    pub(super) fn write(context: &mut libc::ucontext_t, pc: usize, frame: Option<(usize, usize)>) {
        // SAFETY: as for `saved`; `context` is borrowed mutably, so nothing else reads it.
        let machine = unsafe { &mut *context.uc_mcontext };
        machine.__ss.__rip = pc as u64;
        if let Some((sp, fp)) = frame {
            machine.__ss.__rsp = sp as u64;
            machine.__ss.__rbp = fp as u64;
        }
    }

    pub(super) fn vector(context: &libc::ucontext_t, at: usize) -> [u64; 2] {
        let f = &saved(context).__fs;
        let register = match at {
            0 => &f.__fpu_xmm0,
            1 => &f.__fpu_xmm1,
            2 => &f.__fpu_xmm2,
            3 => &f.__fpu_xmm3,
            4 => &f.__fpu_xmm4,
            5 => &f.__fpu_xmm5,
            6 => &f.__fpu_xmm6,
            7 => &f.__fpu_xmm7,
            8 => &f.__fpu_xmm8,
            9 => &f.__fpu_xmm9,
            10 => &f.__fpu_xmm10,
            11 => &f.__fpu_xmm11,
            12 => &f.__fpu_xmm12,
            13 => &f.__fpu_xmm13,
            14 => &f.__fpu_xmm14,
            15 => &f.__fpu_xmm15,
            _ => return [0; 2],
        };
        let all = u128::from_le_bytes(register.__xmm_reg.map(|byte| byte.cast_unsigned()));
        [all as u64, (all >> 64) as u64]
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod host {
    /// The saved registers.
    fn saved(context: &libc::ucontext_t) -> &libc::__darwin_mcontext64 {
        // SAFETY: the kernel points `uc_mcontext` at the saved machine state, which lives as
        // long as the `ucontext_t` that `context` borrows.
        unsafe { &*context.uc_mcontext }
    }

    pub(super) fn position(context: &libc::ucontext_t) -> [u64; 3] {
        let s = &saved(context).__ss;
        [s.__pc, s.__sp, s.__fp]
    }

    pub(super) fn flags(context: &libc::ucontext_t) -> u64 {
        u64::from(saved(context).__ss.__cpsr)
    }

    pub(super) fn gpr(context: &libc::ucontext_t, at: usize) -> u64 {
        let s = &saved(context).__ss;
        match at {
            29 => s.__fp,
            30 => s.__lr,
            _ => s.__x.get(at).copied().unwrap_or(0),
        }
    }

    pub(super) fn write(context: &mut libc::ucontext_t, pc: usize, frame: Option<(usize, usize)>) {
        // SAFETY: as for `saved`; `context` is borrowed mutably, so nothing else reads it.
        let machine = unsafe { &mut *context.uc_mcontext };
        machine.__ss.__pc = pc as u64;
        if let Some((sp, fp)) = frame {
            machine.__ss.__sp = sp as u64;
            machine.__ss.__fp = fp as u64;
        }
    }

    pub(super) fn vector(context: &libc::ucontext_t, at: usize) -> [u64; 2] {
        let all = saved(context).__ns.__v.get(at).copied().unwrap_or(0);
        [all as u64, (all >> 64) as u64]
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("wasmos-wasm-engine knows the signal context of Linux and macOS only");

use host::{flags, gpr, position, vector, write};
