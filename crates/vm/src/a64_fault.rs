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
//! - In **own code** (arm64 native machine code), the live registers sit in the hardware trap
//!   context (`FrameStack::arm64_regs`) and the entry thunk's frame (`FrameStack::frame_top`),
//!   mapped back to guest registers via the module's embedded [`meta::RegMap`].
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
use wasmos_kernel::budget::BudgetGuard;
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGBUS, SIGSEGV};
use wasmtime::{FrameInfo, Instance, Module, Store, Trap, Val, WasmBacktrace};

use crate::crash::extract_fault_address;
use crate::elf_image::RegisterKind;
use crate::error::KernelBug;
use crate::fault::HostTrap;
use crate::guest_mem::ProcMem;
use crate::os::Os;
use crate::process_vm::{ChargedFiber, ProcessVm};
use crate::state::StoreData;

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
    /// When `Some`, replaces the thread's register-file globals before entering the handler
    /// (used for arm64 own-code traps whose live registers came from the hardware trap frame).
    cpu: Option<Cpu>,
}

/// Synthetic functions of a translated module that must never have traps recovered (e.g. a
/// fault while building `rt_sigframe` in `__a64_signal` must terminate the process).
fn is_synthetic_name(name: &str) -> bool {
    name.starts_with("__a64_")
}

/// Reads an `i64` global exported as `a64.<name>` from `instance`.
fn get_i64_global(store: &mut Store<StoreData>, instance: Instance, name: &str) -> Option<u64> {
    let full = format!("{}.{name}", link::MODULE);
    instance.get_global(&mut *store, &full)?.get(store).i64().map(i64::cast_unsigned)
}

/// Loads all AArch64 architectural registers from `instance`'s `a64.*` globals into a [`Cpu`].
fn load_cpu_from_globals(store: &mut Store<StoreData>, instance: Instance, pc: u64) -> Option<Cpu> {
    let mut cpu = Cpu::new(0);
    cpu.set_pc(pc);
    let mut read_u64 = |global: u32| -> Option<u64> {
        let name = format!("{}.{}", link::MODULE, link::register_name(global));
        instance.get_global(&mut *store, &name)?.get(&mut *store).i64().map(i64::cast_unsigned)
    };
    for reg in (0..31_u8).chain([SP]) {
        cpu.set_x(reg, read_u64(link::x(reg))?);
    }
    cpu.set_nzcv(read_u64(link::NZCV)?);
    cpu.set_fpcr(read_u64(link::FPCR)?);
    cpu.set_fpsr(read_u64(link::FPSR)?);
    cpu.set_tpidr(read_u64(link::TPIDR)?);
    for reg in 0..32_u8 {
        let name = format!("{}.{}", link::MODULE, link::register_name(link::v(reg)));
        let bits = RegisterKind::bits(&instance.get_global(&mut *store, &name)?.get(&mut *store));
        cpu.vregs_mut().set(reg, bits);
    }
    Some(cpu)
}

/// Stores `cpu` into `instance`'s `a64.*` globals and clears the exclusive monitor.
fn store_cpu_to_globals(store: &mut Store<StoreData>, instance: Instance, cpu: &Cpu) -> Result<(), KernelBug> {
    let mut write = |global: u32, val: Val| -> Result<(), KernelBug> {
        let name = format!("{}.{}", link::MODULE, link::register_name(global));
        let Some(g) = instance.get_global(&mut *store, &name) else {
            return Err(KernelBug::Invariant("translated AArch64 instance missing register global"));
        };
        g.set(&mut *store, val).map_err(KernelBug::Engine)
    };
    for reg in (0..31_u8).chain([SP]) {
        write(link::x(reg), Val::I64(cpu.x(reg).cast_signed()))?;
    }
    write(link::NZCV, Val::I64(cpu.nzcv().cast_signed()))?;
    write(link::FPCR, Val::I64(cpu.fpcr().cast_signed()))?;
    write(link::FPSR, Val::I64(cpu.fpsr().cast_signed()))?;
    write(link::TPIDR, Val::I64(cpu.tpidr().cast_signed()))?;
    write(link::RESERVED_ADDR, Val::I64(-1))?;
    for reg in 0..32_u8 {
        write(link::v(reg), Val::V128(cpu.vregs().get(reg).into()))?;
    }
    Ok(())
}

/// Clears the exclusive monitor (`a64.reserved_addr = -1`), as every exception entry does.
fn clear_exclusive_monitor(store: &mut Store<StoreData>, instance: Instance) -> Result<(), KernelBug> {
    let name = format!("{}.{}", link::MODULE, link::register_name(link::RESERVED_ADDR));
    if let Some(g) = instance.get_global(&mut *store, &name) {
        g.set(&mut *store, Val::I64(-1)).map_err(KernelBug::Engine)?;
    }
    Ok(())
}

/// Finds `(base_pc, bias)` for the translated `module` that owns a trapping frame.
fn module_base_and_bias(
    proc_vm: &mut ProcessVm,
    entry_inst: Instance,
    module: &Module,
) -> Option<(u64, u64)> {
    if Module::same(&proc_vm.module, module) {
        let base_pc = get_i64_global(&mut proc_vm.store, entry_inst, link::BASE_PC)?;
        return Some((base_pc, 0));
    }
    let obj = proc_vm.elf.as_ref()?.objects().iter().find(|o| Module::same(&o.module, module))?;
    Some((obj.base_pc?, obj.bias))
}

/// Maps `frame.module_offset()` back to `(pc_as_translated, runtime_guest_pc)`.
fn resolve_frame_pc(
    proc_vm: &mut ProcessVm,
    entry_inst: Instance,
    frame: &FrameInfo,
) -> Option<(u64, u64)> {
    let offset = frame.module_offset()?;
    let module = frame.module();
    let first_offset = module.functions().nth(link::FIRST_GUEST_DEFINED)?.module_offset?;
    let (base_pc, bias) = module_base_and_bias(proc_vm, entry_inst, module)?;
    let pc_as_translated = (offset as u64).wrapping_add(base_pc.wrapping_sub(first_offset as u64));
    Some((pc_as_translated, pc_as_translated.wrapping_add(bias)))
}

/// Decodes the embedded [`meta::RegMap`] from `module`'s native own-code body (`Callee::Code`).
fn decode_module_regmap(module: &Module) -> Option<meta::RegMap> {
    let code_func = module
        .functions()
        .find(|f| f.name.as_deref().and_then(Role::named) == Some(Role::Callee(Callee::Code)))?;
    let end = code_func.offset.checked_add(code_func.len)?;
    let bytes = module.text().get(code_func.offset..end)?;
    meta::decode(bytes)
}

/// Determines the exact `(signal, si_addr)` of a memory/alignment trap at `fault_pc` by probing
/// the faulting AArch64 instruction on a read-only [`ProbeBus`], falling back to the engine's
/// fault address when the probe cannot reproduce the fault (e.g. `stxr` without reservation or
/// host-file `SIGBUS` past EOF).
fn diagnose_memory_fault(
    proc_vm: &mut ProcessVm,
    cpu: &Cpu,
    fault_pc: u64,
    trap: Trap,
    err: &wasmtime::Error,
) -> Result<(u8, u64), KernelBug> {
    let default_sig = if trap == Trap::HeapMisaligned { SIGBUS } else { SIGSEGV };
    let mem = ProcMem::new(&mut proc_vm.store, proc_vm.memory)?;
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
    proc_vm: &mut ProcessVm,
    entry_inst: Instance,
    err: &wasmtime::Error,
) -> Result<Option<RecoveredFault>, KernelBug> {
    let Some(bt) = err.downcast_ref::<WasmBacktrace>() else {
        return Ok(None);
    };
    let Some(youngest) = bt.frames().first() else {
        return Ok(None);
    };
    let func_name = youngest.func_name().unwrap_or("");
    let role = Role::named(func_name);

    // 1. Memory/alignment fault raised by `submilli.__a64_exec` for an uncompiled SIMD access.
    if let Some(HostTrap::A64Fault { sig, addr, .. }) = err.downcast_ref::<HostTrap>() {
        if (*sig == SIGSEGV || *sig == SIGBUS) && role.is_none() && !is_synthetic_name(func_name) {
            let Some((_, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                return Ok(None);
            };
            return Ok(Some(RecoveredFault {
                sig: *sig,
                si_addr: addr.unwrap_or(0),
                fault_pc,
                require_altstack: false,
                cpu: None,
            }));
        }
        return Ok(None);
    }

    let Some(&trap) = err.downcast_ref::<Trap>() else {
        return Ok(None);
    };

    match trap {
        Trap::MemoryOutOfBounds | Trap::HeapMisaligned => match role {
            Some(Role::Callee(Callee::Code)) => {
                let Some((pc_as_translated, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                    return Ok(None);
                };
                let Some(stack) = youngest.stack() else {
                    return Ok(None);
                };
                let Some(arm) = stack.arm64_regs() else {
                    return Ok(None);
                };
                let Some(reg_map) = decode_module_regmap(youngest.module()) else {
                    return Ok(None);
                };
                let regs = reg_map.regs_at(pc_as_translated);
                let Some(cpu) = meta::recover_cpu(
                    &regs,
                    fault_pc,
                    &arm.x,
                    arm.pstate,
                    &arm.v,
                    stack.fp(),
                    stack.frame_top(),
                ) else {
                    return Ok(None);
                };
                let (sig, si_addr) = diagnose_memory_fault(proc_vm, &cpu, fault_pc, trap, err)?;
                Ok(Some(RecoveredFault { sig, si_addr, fault_pc, require_altstack: false, cpu: Some(cpu) }))
            }
            None if !is_synthetic_name(func_name) => {
                let Some((_, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                    return Ok(None);
                };
                let Some(cpu) = load_cpu_from_globals(&mut proc_vm.store, entry_inst, fault_pc) else {
                    return Ok(None);
                };
                let (sig, si_addr) = diagnose_memory_fault(proc_vm, &cpu, fault_pc, trap, err)?;
                Ok(Some(RecoveredFault { sig, si_addr, fault_pc, require_altstack: false, cpu: None }))
            }
            _ => Ok(None),
        },
        Trap::StackOverflow => match role {
            Some(Role::Enter | Role::Run) => {
                // `thunk::entry` trapped before loading registers: globals are already current
                // and `x4` (`ARG`) holds the target guest PC.
                let fault_pc = youngest
                    .stack()
                    .and_then(|s| s.arm64_regs())
                    .map(|r| r.x[4])
                    .or_else(|| get_i64_global(&mut proc_vm.store, entry_inst, "pc"))
                    .unwrap_or(0);
                let Some(sp) = get_i64_global(&mut proc_vm.store, entry_inst, "sp") else {
                    return Ok(None);
                };
                Ok(Some(RecoveredFault { sig: SIGSEGV, si_addr: sp, fault_pc, require_altstack: true, cpu: None }))
            }
            None if !is_synthetic_name(func_name) => {
                let Some((_, fault_pc)) = resolve_frame_pc(proc_vm, entry_inst, youngest) else {
                    return Ok(None);
                };
                let Some(sp) = get_i64_global(&mut proc_vm.store, entry_inst, "sp") else {
                    return Ok(None);
                };
                Ok(Some(RecoveredFault { sig: SIGSEGV, si_addr: sp, fault_pc, require_altstack: true, cpu: None }))
            }
            _ => Ok(None),
        },
        Trap::IndirectCallToNull | Trap::TableOutOfBounds
            if matches!(func_name, "__a64_route" | "__a64_arrive")
                || (role.is_none() && !is_synthetic_name(func_name)) =>
        {
            let Some(fault_pc) = get_i64_global(&mut proc_vm.store, entry_inst, "pc") else {
                return Ok(None);
            };
            Ok(Some(RecoveredFault { sig: SIGSEGV, si_addr: fault_pc, fault_pc, require_altstack: false, cpu: None }))
        }
        Trap::UnreachableCodeReached if func_name == "__a64_unknown_target" => {
            let Some(fault_pc) = get_i64_global(&mut proc_vm.store, entry_inst, "pc") else {
                return Ok(None);
            };
            Ok(Some(RecoveredFault { sig: SIGSEGV, si_addr: fault_pc, fault_pc, require_altstack: false, cpu: None }))
        }
        _ => Ok(None),
    }
}

/// Outcome of attempting to deliver a synchronous AArch64 trap to a guest signal handler.
pub(crate) enum FaultOutcome {
    /// A guest handler accepted the signal and a replacement fiber was installed.
    Delivered,
    /// No handler accepted the signal; carries the exact diagnosed fatal signal and guest fault
    /// address when available (e.g. for own-code OOB or misaligned atomic accesses routed through
    /// the one-word null-page trap stub).
    Unhandled { signal: Option<u8>, fault_address: Option<u64> },
}

/// Attempts to deliver a trapping Wasm/native fault in a translated AArch64 thread to a guest
/// signal handler.
pub(crate) fn try_deliver(
    os: &Arc<Os>,
    proc_vm: &mut ProcessVm,
    tid: i32,
    err: &wasmtime::Error,
    guard: Option<BudgetGuard>,
) -> Result<FaultOutcome, KernelBug> {
    let unhandled = |signal, fault_address| Ok(FaultOutcome::Unhandled { signal, fault_address });
    let Some(entry_inst) = proc_vm.get_thread(tid).map(|tv| tv.ctx.entry_instance()) else {
        return unhandled(None, None);
    };
    let resume_name = format!("{}.{}", link::MODULE, link::FAULT_RESUME);
    let Ok(fault_resume) = entry_inst.get_typed_func::<i64, ()>(&mut proc_vm.store, &resume_name) else {
        return unhandled(None, None);
    };
    let Some(guard) = guard else {
        return unhandled(None, None);
    };
    let pid = proc_vm.pid;
    {
        let k = os.lock_kernel()?;
        if k.threads.get(&tid).is_none_or(|t| t.dyncall_depth != 0) {
            return unhandled(None, None);
        }
    }

    let Some(recovered) = recover_fault(proc_vm, entry_inst, err)? else {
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
        store_cpu_to_globals(&mut proc_vm.store, entry_inst, cpu)?;
    } else {
        clear_exclusive_monitor(&mut proc_vm.store, entry_inst)?;
    }

    let Ok(fiber_id) = proc_vm
        .store
        .spawn_task_fiber(fault_resume, recovered.fault_pc.cast_signed())
    else {
        return unhandled(Some(recovered.sig), Some(recovered.si_addr));
    };
    if let Some(tv) = proc_vm.get_thread_mut(tid) {
        tv.fiber = Some(ChargedFiber::with_guard(fiber_id, guard));
        Ok(FaultOutcome::Delivered)
    } else {
        unhandled(Some(recovered.sig), Some(recovered.si_addr))
    }
}
