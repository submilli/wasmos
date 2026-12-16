//! The register file of the thread that called into the host from translated AArch64 code:
//! the globals its code keeps the registers in (`docs/abi.md` §18.2).
//!
//! The threads of a dynamically linked process share their instances, and the registers of
//! the running thread are in the executable's globals (`elf_link`). Each thread of a
//! statically linked executable has an instance of its own, so its registers are the globals
//! that instance exports, and are found from the caller.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_aarch64::Cpu;
use wasmos_aarch64::decode::SP;
use wasmos_aarch64_aot::link;
use wasmos_kernel::signal::SIGILL;
use wasmtime::{Caller, Extern, Func, Global, ModuleExport};

use super::fault;
use crate::dyn_code::elf_of;
use crate::elf_dyn::{ElfDynamic, Frames};
use crate::elf_image::RegisterKind;
use crate::fault::HostTrap;
use crate::state::StoreData;

/// The calling thread's AArch64 register-file globals.
pub(super) enum RegisterFile {
    /// The process's one register file: global `i` of the executable is register `i`.
    Shared(Arc<[Global]>),
    /// The calling instance's: global `link::REGISTERS.start + i` is register `i`.
    Own(Vec<Global>),
}

fn missing(what: &str) -> HostTrap {
    fault(SIGILL, None, format!("translated AArch64 code: missing {what}"))
}

/// The global the calling instance exports as `export`.
fn exported_global(caller: &mut Caller<'_, StoreData>, export: &ModuleExport) -> Result<Global, HostTrap> {
    match caller.get_module_export(export) {
        Some(Extern::Global(global)) => Ok(global),
        _ => Err(missing("a register export")),
    }
}

/// The `__a64_signal` that delivers a signal with the registers of the calling thread.
pub(super) fn signal_of(caller: &mut Caller<'_, StoreData>, elf: &ElfDynamic) -> Result<Func, HostTrap> {
    match &elf.frames {
        Frames::Shared { signal, .. } => Ok(*signal),
        Frames::Own { signal, .. } => match caller.get_module_export(signal) {
            Some(Extern::Func(signal)) => Ok(signal),
            _ => Err(missing("`a64.signal`")),
        },
    }
}

/// The address the executable of the calling thread makes an `svc` of generated code at
/// (`link::SVC`).
pub(super) fn svc_of(caller: &mut Caller<'_, StoreData>, elf: &ElfDynamic) -> Result<u64, HostTrap> {
    match &elf.frames {
        Frames::Shared { svc, .. } => Ok(*svc),
        Frames::Own { svc, .. } => match caller.get_module_export(svc) {
            Some(Extern::Global(global)) => {
                global.get(&mut *caller).i64().map(i64::cast_unsigned).ok_or_else(|| missing("`a64.svc` of its type"))
            }
            _ => Err(missing("`a64.svc`")),
        },
    }
}

impl RegisterFile {
    /// The register file of the thread that is `caller`.
    pub(super) fn of(caller: &mut Caller<'_, StoreData>) -> Result<Self, HostTrap> {
        match elf_of(&*caller).map(|elf| elf.frames.clone()) {
            Some(Frames::Shared { registers, .. }) => Ok(Self::Shared(registers)),
            Some(Frames::Own { registers, .. }) => {
                registers.iter().map(|export| exported_global(caller, export)).collect::<Result<_, _>>().map(Self::Own)
            }
            // An executable that runs no generated code: its registers by name.
            None => {
                let mut regs = Vec::with_capacity(link::REGISTERS.len());
                for global in link::REGISTERS {
                    let name = format!("{}.{}", link::MODULE, link::register_name(global));
                    let Some(Extern::Global(reg)) = caller.get_export(&name) else {
                        return Err(missing(&format!("register export `{name}`")));
                    };
                    regs.push(reg);
                }
                Ok(Self::Own(regs))
            }
        }
    }

    fn get(&self, global: u32) -> Result<&Global, HostTrap> {
        let found = match self {
            Self::Shared(regs) => usize::try_from(global).ok().and_then(|i| regs.get(i)),
            Self::Own(regs) => global
                .checked_sub(link::REGISTERS.start)
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| regs.get(i)),
        };
        found.ok_or_else(|| missing(&format!("register global {global}")))
    }

    /// The registers, in `cpu`. Its `pc`, its count of instructions and its code base are left
    /// as they are.
    pub(super) fn load(&self, caller: &mut Caller<'_, StoreData>, cpu: &mut Cpu) -> Result<(), HostTrap> {
        let mut read = |global: u32| -> Result<u128, HostTrap> {
            let reg = self.get(global)?;
            Ok(RegisterKind::bits(&reg.get(&mut *caller)))
        };
        let low = |bits: u128| u64::try_from(bits & u128::from(u64::MAX)).unwrap_or(0);
        for reg in (0..31_u8).chain([SP]) {
            cpu.set_x(reg, low(read(link::x(reg))?));
        }
        cpu.set_nzcv(low(read(link::NZCV)?));
        cpu.set_fpcr(low(read(link::FPCR)?));
        cpu.set_fpsr(low(read(link::FPSR)?));
        cpu.set_tpidr(low(read(link::TPIDR)?));
        for reg in 0..32_u8 {
            cpu.vregs_mut().set(reg, read(link::v(reg))?);
        }
        Ok(())
    }

    /// The registers of `cpu`, for translated code to go on with. The exclusive monitor is
    /// cleared, as it is by any return from an exception.
    pub(super) fn store(&self, caller: &mut Caller<'_, StoreData>, cpu: &Cpu) -> Result<(), HostTrap> {
        let mut write = |global: u32, kind: RegisterKind, bits: u128| -> Result<(), HostTrap> {
            let reg = self.get(global)?;
            reg.set(&mut *caller, kind.val(bits)).map_err(|_| missing(&format!("register global {global} of its type")))
        };
        for reg in (0..31_u8).chain([SP]) {
            write(link::x(reg), RegisterKind::I64, u128::from(cpu.x(reg)))?;
        }
        write(link::NZCV, RegisterKind::I64, u128::from(cpu.nzcv()))?;
        write(link::FPCR, RegisterKind::I64, u128::from(cpu.fpcr()))?;
        write(link::FPSR, RegisterKind::I64, u128::from(cpu.fpsr()))?;
        write(link::TPIDR, RegisterKind::I64, u128::from(cpu.tpidr()))?;
        write(link::RESERVED_ADDR, RegisterKind::I64, u128::from(u64::MAX))?;
        for reg in 0..32_u8 {
            write(link::v(reg), RegisterKind::V128, cpu.vregs().get(reg))?;
        }
        Ok(())
    }

    /// Sets `a64.pc`.
    pub(super) fn set_pc(&self, caller: &mut Caller<'_, StoreData>, pc: u64) -> Result<(), HostTrap> {
        let reg = self.get(link::PC)?;
        reg.set(&mut *caller, RegisterKind::I64.val(u128::from(pc))).map_err(|_| missing("`a64.pc` of its type"))
    }
}
