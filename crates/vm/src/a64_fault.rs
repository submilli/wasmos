//! Synchronous fault delivery for translated `linux/aarch64` programs (`docs/abi.md` §18.6,
//! `docs/arch.md` §8.15, §8.17).
//!
//! When a memory instruction, misaligned atomic, wild indirect jump, or host stack overflow
//! traps inside a translated AArch64 thread, the thread's architectural state lives entirely in
//! linear memory and its register file:
//!
//! - In **compiled code** (Cranelift, any host), every memory access flushes dirty registers to
//!   the thread's `a64.*` globals first, so the globals already hold the exact pre-instruction
//!   state.
//! - In **own code** (arm64 native machine code), the live registers sit in the registers the
//!   trap kept (`Trap::registers`) and the entry thunk's frame, mapped back to guest registers
//!   via the module's register map.
//!
//! If the process has a handler that can take the resulting `SIGSEGV` or `SIGBUS` (not blocked,
//! not `SIG_DFL`/`SIG_IGN`), the recovered registers are written to the thread's globals, the
//! fault is queued in the kernel, and a replacement fiber enters `a64.fault_resume(fault_pc)`
//! (`__a64_signal` -> `__a64_enter`), matching Linux arm64 semantics including `sigaltstack`,
//! `siglongjmp`, register edits, instruction skipping, and retrying.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_aarch64::decode::{Op, SP, decode_word};
use wasmos_aarch64::{Bus, BusFault, Cpu, Event, Fault};
use wasmos_aarch64_aot::link;
use wasmos_aarch64_aot::native::{Callee, Role, meta};
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGBUS, SIGSEGV};
use wasmos_wasm_engine::{Extern, Frame, FuncType, Global, Instance, Thread, TrapCode, Val, ValType};

use crate::crash::extract_fault_address;
use crate::elf_image::RegisterKind;
use crate::error::KernelBug;
use crate::fault::{ExecError, HostTrap};
use crate::guest_mem::ProcMem;
use crate::os::Os;
use crate::proc_store::Store;
use crate::process_vm::{ChargedFiber, ProcessVm};
use crate::symbols::ModuleSymbols;

/// Read-only [`Bus`] over [`ProcMem`] used solely to determine the exact `(signal, si_addr)` of
/// a faulting AArch64 instruction without mutating guest memory.
struct ProbeBus<'a> {
    mem: ProcMem<'a>,
}

impl<'a> ProbeBus<'a> {
    fn refused(&self, addr: u64, len: usize, write: bool) -> BusFault {
        let first = (0..len)
            .filter_map(|i| addr.checked_add(u64::try_from(i).ok()?))
            .find(|&byte| self.mem.check_access(byte, 1, write).is_err());
        BusFault { addr: first.unwrap_or(addr) }
    }
}

impl Bus for ProbeBus<'_> {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.mem.fetch_into(addr, buf).map_err(|_| BusFault { addr })
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.mem.read_into(addr, buf).map_err(|_| self.refused(addr, buf.len(), false))
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.mem.check_access(addr, len, true).map_err(|_| self.refused(addr, bytes.len(), true))?;
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], _new: &[u8]) -> Result<bool, BusFault> {
        let len = u64::try_from(old.len()).unwrap_or(u64::MAX);
        self.mem.check_access(addr, len, true).map_err(|_| self.refused(addr, old.len(), true))?;
        Ok(true)
    }

    fn time(&mut self) -> u64 {
        0
    }
}

/// Resolved fault state ready to queue and deliver to a guest signal handler.
struct RecoveredFault {
    sig: u8,
    si_addr: u64,
    fault_pc: u64,
    /// Host call-stack overflow requires an active `SA_ONSTACK` alternate stack so stack
    /// overflow without one still terminates with `SIGSEGV` as on Linux.
    require_altstack: bool,
    /// The thread's registers, where its globals do not have them: a fault in the code
    /// made of the file's own instructions, which keeps them in the processor's. Written
    /// to the globals before the handler is entered.
    cpu: Option<Cpu>,
}

/// Synthetic functions of a translated module that must never have traps recovered (e.g. a
/// fault while building `rt_sigframe` in `__a64_signal` must terminate the process).
fn is_synthetic_name(name: &str) -> bool {
    name.starts_with("__a64_")
}

/// The global `instance` exports as `a64.<name>`.
fn global_of(store: &Store, instance: Instance, name: &str) -> Option<Global> {
    match instance.export(store, &format!("{}.{name}", link::MODULE)).ok()?? {
        Extern::Global(global) => Some(global),
        _ => None,
    }
}

/// The registers of one thread, which is not running: the `a64.*` globals the executable's
/// instance exports, as that thread has them.
struct Registers<'a> {
    store: &'a Store,
    thread: &'a Thread,
    instance: Instance,
}

impl Registers<'_> {
    fn read(&self, name: &str) -> Option<Val> {
        let global = global_of(self.store, self.instance, name)?;
        crate::proc_store::thread_global(self.store, self.thread, global).ok()
    }

    fn word(&self, name: &str) -> Option<u64> {
        self.read(name)?.i64().map(i64::cast_unsigned)
    }

    fn write(&self, name: &str, value: Val) -> Result<(), KernelBug> {
        let global = global_of(self.store, self.instance, name)
            .ok_or(KernelBug::Invariant("translated AArch64 instance missing register global"))?;
        crate::proc_store::set_thread_global(self.store, self.thread, global, value).map_err(KernelBug::Engine)
    }

    /// All of the thread's architectural registers, as a [`Cpu`] at `pc`.
    fn cpu(&self, pc: u64) -> Option<Cpu> {
        let mut cpu = Cpu::new(0);
        cpu.set_pc(pc);
        let register = |global: u32| self.word(&link::register_name(global));
        for reg in (0..31_u8).chain([SP]) {
            cpu.set_x(reg, register(link::x(reg))?);
        }
        cpu.set_nzcv(register(link::NZCV)?);
        cpu.set_fpcr(register(link::FPCR)?);
        cpu.set_fpsr(register(link::FPSR)?);
        cpu.set_tpidr(register(link::TPIDR)?);
        for reg in 0..32_u8 {
            let bits = RegisterKind::bits(&self.read(&link::register_name(link::v(reg)))?);
            cpu.vregs_mut().set(reg, bits);
        }
        Some(cpu)
    }

    /// Makes `cpu` the thread's registers.
    fn store(&self, cpu: &Cpu) -> Result<(), KernelBug> {
        let word = |global: u32, value: u64| self.write(&link::register_name(global), Val::I64(value.cast_signed()));
        for reg in (0..31_u8).chain([SP]) {
            word(link::x(reg), cpu.x(reg))?;
        }
        word(link::NZCV, cpu.nzcv())?;
        word(link::FPCR, cpu.fpcr())?;
        word(link::FPSR, cpu.fpsr())?;
        word(link::TPIDR, cpu.tpidr())?;
        for reg in 0..32_u8 {
            self.write(&link::register_name(link::v(reg)), RegisterKind::V128.val(cpu.vregs().get(reg)))?;
        }
        Ok(())
    }

    /// Clears the exclusive monitor (`a64.reserved_addr = -1`), as every exception entry does.
    fn clear_exclusive_monitor(&self) -> Result<(), KernelBug> {
        self.write(&link::register_name(link::RESERVED_ADDR), Val::I64(-1))
    }
}

/// Finds `(base_pc, bias)` of the translated module a trapping frame is in: the address its
/// first function was translated at, and how far from there the module is loaded.
fn module_base_and_bias(proc_vm: &ProcessVm, entry_inst: Instance, module: u64) -> Option<(u64, u64)> {
    if proc_vm.module.id() == module {
        let base_pc = global_of(&proc_vm.store, entry_inst, link::BASE_PC)?.get(&proc_vm.store).ok()?.i64()?;
        return Some((base_pc.cast_unsigned(), 0));
    }
    let obj = proc_vm.elf.as_ref()?.objects().iter().find(|o| o.module.id() == module)?;
    Some((obj.base_pc?, obj.bias))
}

/// The symbols of the module `frame` is in, if it is a module of the process.
fn symbols_of<'a>(proc_vm: &'a ProcessVm, frame: &Frame) -> Option<&'a ModuleSymbols> {
    let id = frame.module?;
    let module = match proc_vm.module.id() == id {
        true => &proc_vm.module,
        false => &proc_vm.elf.as_ref()?.objects().iter().find(|o| o.module.id() == id)?.module,
    };
    ModuleSymbols::of(module)
}

/// Maps the source location of `frame` back to `(pc_as_translated, runtime_guest_pc)`. The
/// location of an instruction is the address it was linked at; the module's first function
/// says how far from there the module was translated.
fn resolve_frame_pc(proc_vm: &ProcessVm, entry_inst: Instance, frame: &Frame) -> Option<(u64, u64)> {
    let location = u64::from(frame.location?);
    let first = symbols_of(proc_vm, frame)?.first_start()?;
    let (base_pc, bias) = module_base_and_bias(proc_vm, entry_inst, frame.module?)?;
    let pc_as_translated = location.wrapping_add(base_pc.wrapping_sub(first));
    Some((pc_as_translated, pc_as_translated.wrapping_add(bias)))
}

/// The thread's registers at a fault in the code made of its file's own instructions
/// (`docs/arch.md` §8.17): that code has them in the processor's registers and in the frame
/// of the thunk that entered it, which the engine kept of the fault, and the module's
/// register map says which is where at `pc_as_translated`.
fn own_code_cpu(
    proc_vm: &ProcessVm,
    frame: &Frame,
    err: &ExecError,
    pc_as_translated: u64,
    fault_pc: u64,
) -> Option<Cpu> {
    let trap = err.trap()?;
    let host = trap.registers()?;
    let map = meta::decode(symbols_of(proc_vm, frame)?.register_map())?;
    let regs = map.regs_at(pc_as_translated);
    meta::recover_cpu(&regs, fault_pc, &host.gprs, host.flags, &host.vectors, trap.frame_top())
}

/// Determines the exact `(signal, si_addr)` of a memory/alignment trap at `fault_pc` by probing
/// the faulting AArch64 instruction on a read-only [`ProbeBus`], falling back to the engine's
/// fault address when the probe cannot reproduce the fault (e.g. `stxr` without reservation or
/// host-file `SIGBUS` past EOF).
fn diagnose_memory_fault(
    proc_vm: &ProcessVm,
    cpu: &Cpu,
    fault_pc: u64,
    unaligned: bool,
    err: &ExecError,
) -> Result<(u8, u64), KernelBug> {
    let default_sig = if unaligned { SIGBUS } else { SIGSEGV };
    let mem = ProcMem::new(&proc_vm.store, proc_vm.memory)?;
    let mut word_bytes = [0_u8; 4];
    // Static AArch64 executables keep `.text` in `RW` pages (dynamic libraries in `RX`),
    // so read the faulting instruction via `read_into`, matching `dyncall::a64::resume`.
    if mem.read_into(fault_pc, &mut word_bytes).is_ok() {
        let word = u32::from_le_bytes(word_bytes);
        let mut probe_cpu = cpu.clone();
        probe_cpu.set_pc(fault_pc);
        let mut bus = ProbeBus { mem };
        if let Err(Event::Fault(fault)) = wasmos_aarch64::step(&mut probe_cpu, &mut bus, word) {
            return Ok(match fault {
                Fault::Misaligned { addr } => (SIGBUS, addr),
                Fault::Load { addr } | Fault::Store { addr } | Fault::Fetch { addr } => (SIGSEGV, addr),
                Fault::Illegal => (default_sig, fault_pc),
            });
        }
        // `stxr`/`stxp` without an exclusive reservation succeeds as a failed store in `step`,
        // so use its base register directly (it has no immediate offset).
        let inst = decode_word(word);
        if matches!(inst.op, Op::Stxr | Op::Stxp) {
            return Ok((default_sig, cpu.x(inst.rn)));
        }
    }
    let addr = extract_fault_address(err).unwrap_or(0);
    Ok((default_sig, addr))
}

/// Classifies a trap in a translated AArch64 thread and reconstructs its architectural state if
/// it is a recoverable synchronous guest fault.
fn recover_fault(
    proc_vm: &ProcessVm,
    registers: &Registers<'_>,
    err: &ExecError,
) -> Result<Option<RecoveredFault>, KernelBug> {
    let entry_inst = registers.instance;
    let Some(youngest) = err.frames().first() else {
        return Ok(None);
    };
    let func_name = symbols_of(proc_vm, youngest).zip(youngest.func).and_then(|(symbols, func)| symbols.func_name(func));
    let func_name = func_name.unwrap_or("");
    let role = Role::named(func_name);
    // A function of the guest's own, compiled: its registers are in the globals.
    let compiled = role.is_none() && !is_synthetic_name(func_name);
    let fault_at = |sig, si_addr, fault_pc, require_altstack| {
        Ok(Some(RecoveredFault { sig, si_addr, fault_pc, require_altstack, cpu: None }))
    };

    // 1. Memory/alignment fault raised by `submilli.__a64_exec` for an uncompiled SIMD access.
    if let Some(HostTrap::A64Fault { sig, addr, .. }) = err.host_trap() {
        if (*sig == SIGSEGV || *sig == SIGBUS) && compiled {
            let Some((_, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                return Ok(None);
            };
            return fault_at(*sig, addr.unwrap_or(0), fault_pc, false);
        }
        return Ok(None);
    }

    let Some(code) = err.trap().map(|trap| trap.code()) else {
        return Ok(None);
    };
    match code {
        TrapCode::MemoryOutOfBounds | TrapCode::UnalignedAtomic if role == Some(Role::Callee(Callee::Code)) => {
            let Some((pc_as_translated, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                return Ok(None);
            };
            let Some(cpu) = own_code_cpu(proc_vm, youngest, err, pc_as_translated, fault_pc) else {
                return Ok(None);
            };
            let unaligned = code == TrapCode::UnalignedAtomic;
            let (sig, si_addr) = diagnose_memory_fault(proc_vm, &cpu, fault_pc, unaligned, err)?;
            Ok(Some(RecoveredFault { sig, si_addr, fault_pc, require_altstack: false, cpu: Some(cpu) }))
        }
        TrapCode::MemoryOutOfBounds | TrapCode::UnalignedAtomic if compiled => {
            let Some((_, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                return Ok(None);
            };
            let Some(cpu) = registers.cpu(fault_pc) else {
                return Ok(None);
            };
            let unaligned = code == TrapCode::UnalignedAtomic;
            let (sig, si_addr) = diagnose_memory_fault(proc_vm, &cpu, fault_pc, unaligned, err)?;
            fault_at(sig, si_addr, fault_pc, false)
        }
        TrapCode::StackExhausted if matches!(role, Some(Role::Enter | Role::Run)) => {
            // The entry trapped before it loaded registers: the globals are current and
            // `a64.pc` holds the address it was entered for.
            let (Some(fault_pc), Some(sp)) = (registers.word("pc"), registers.word("sp")) else {
                return Ok(None);
            };
            fault_at(SIGSEGV, sp, fault_pc, true)
        }
        TrapCode::StackExhausted if compiled => {
            let Some((_, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                return Ok(None);
            };
            let Some(sp) = registers.word("sp") else {
                return Ok(None);
            };
            fault_at(SIGSEGV, sp, fault_pc, true)
        }
        TrapCode::UninitializedElement | TrapCode::UndefinedElement | TrapCode::TableOutOfBounds
            if matches!(func_name, "__a64_route" | "__a64_arrive") || compiled =>
        {
            let Some(fault_pc) = registers.word("pc") else {
                return Ok(None);
            };
            fault_at(SIGSEGV, fault_pc, fault_pc, false)
        }
        TrapCode::Unreachable if func_name == "__a64_unknown_target" => {
            let Some(fault_pc) = registers.word("pc") else {
                return Ok(None);
            };
            fault_at(SIGSEGV, fault_pc, fault_pc, false)
        }
        _ => Ok(None),
    }
}

/// Outcome of attempting to deliver a synchronous AArch64 trap to a guest signal handler.
pub(crate) enum FaultOutcome {
    /// The fault was queued and the thread goes on in its handler.
    Delivered,
    /// Nothing takes the fault: the process ends. What was found out of it, if anything.
    Unhandled { signal: Option<u8>, fault_address: Option<u64> },
}

/// Attempts to deliver a trapping Wasm/native fault in a translated AArch64 thread to a guest
/// signal handler.
///
/// `finished` is the thread, whose call the fault ended. Its registers are as the fault left
/// them; if the fault is delivered the same thread is started again in
/// `a64.fault_resume(fault_pc)`, and `finished` is left empty.
pub(crate) fn try_deliver(
    os: &Arc<Os>,
    proc_vm: &mut ProcessVm,
    tid: i32,
    err: &ExecError,
    finished: &mut Option<ChargedFiber>,
) -> Result<FaultOutcome, KernelBug> {
    let unhandled = |signal, fault_address| Ok(FaultOutcome::Unhandled { signal, fault_address });
    let Some(entry_inst) = proc_vm.get_thread(tid).map(|tv| tv.ctx.entry_instance()) else {
        return unhandled(None, None);
    };
    let resume_name = format!("{}.{}", link::MODULE, link::FAULT_RESUME);
    let Ok(Some(fault_resume)) = entry_inst.func(&proc_vm.store, &resume_name) else {
        return unhandled(None, None);
    };
    if fault_resume.ty(&proc_vm.store).ok() != Some(FuncType::new([ValType::I64], [])) {
        return unhandled(None, None);
    }
    let Some(fiber) = finished.as_ref() else {
        return unhandled(None, None);
    };
    let pid = proc_vm.pid;
    {
        let k = os.lock_kernel()?;
        if k.threads.get(&tid).is_none_or(|t| t.dyncall_depth != 0) {
            return unhandled(None, None);
        }
    }

    let registers = Registers { store: &proc_vm.store, thread: fiber.thread(), instance: entry_inst };
    let Some(recovered) = recover_fault(proc_vm, &registers, err)? else {
        return unhandled(None, None);
    };

    let queued = {
        let mut k = os.lock_kernel()?;
        if recovered.require_altstack && !k.will_use_altstack(pid, tid, recovered.sig, recovered.si_addr) {
            return unhandled(Some(recovered.sig), Some(recovered.si_addr));
        }
        let code = k.fault_code(pid, recovered.sig, recovered.si_addr);
        k.queue_fault(pid, tid, recovered.sig, code, recovered.si_addr)
    };
    if !queued {
        return unhandled(Some(recovered.sig), Some(recovered.si_addr));
    }
    if let Some(cpu) = &recovered.cpu {
        registers.store(cpu)?;
    }
    registers.clear_exclusive_monitor()?;

    let resumed = finished.take().map(|fiber| fiber.restart(fault_resume, vec![Val::I64(recovered.fault_pc.cast_signed())]));
    match (proc_vm.get_thread_mut(tid), resumed) {
        (Some(tv), Some(fiber)) => {
            tv.fiber = Some(fiber);
            Ok(FaultOutcome::Delivered)
        }
        _ => unhandled(Some(recovered.sig), Some(recovered.si_addr)),
    }
}
