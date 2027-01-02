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
use wasmos_wasm_engine::{Extern, Global, ThreadCell};

use super::fault;
use crate::dyn_code::elf_of;
use crate::elf_dyn::cells_of;
use crate::elf_image::RegisterKind;
use crate::fault::HostTrap;
use crate::proc_store::{Caller, Cx};

/// The register file of the calling thread: global `i` of the executable for each `i` the
/// file has. The globals are the process's; their values are the thread's.
pub(super) struct RegisterFile {
    globals: Arc<[Global]>,
    /// The cell of each global that is thread-scoped, which is read and written directly.
    cells: Arc<[Option<ThreadCell>]>,
}

fn low(bits: u128) -> u64 {
    u64::try_from(bits & u128::from(u64::MAX)).unwrap_or(0)
}

fn missing(what: &str) -> HostTrap {
    fault(SIGILL, None, format!("translated AArch64 code: missing {what}"))
}

impl RegisterFile {
    pub(super) fn of(caller: &Caller<'_, '_>) -> Result<Self, HostTrap> {
        let kept = elf_of(caller, |elf| (Arc::clone(&elf.frames.registers), Arc::clone(&elf.frames.cells)));
        if let Some((globals, cells)) = kept {
            return Ok(Self { globals, cells });
        }
        // An executable that runs no generated code: its registers by name. Nothing reads
        // global 0, the kernel block, through the file, so any global stands for it.
        let mut regs = Vec::with_capacity(link::REGISTERS.end as usize);
        for global in link::REGISTERS {
            let name = format!("{}.{}", link::MODULE, link::register_name(global));
            let Some(Extern::Global(reg)) = caller.get_export(&name) else {
                return Err(missing(&format!("register export `{name}`")));
            };
            if regs.is_empty() {
                regs.resize(link::REGISTERS.start as usize, reg);
            }
            regs.push(reg);
        }
        Ok(Self { cells: cells_of(caller.engine_store(), &regs), globals: regs.into() })
    }

    fn get(&self, global: u32) -> Result<Global, HostTrap> {
        let found = usize::try_from(global).ok().and_then(|i| self.globals.get(i)).copied();
        found.ok_or_else(|| missing(&format!("register global {global}")))
    }

    fn cell(&self, global: u32) -> Option<ThreadCell> {
        usize::try_from(global).ok().and_then(|i| self.cells.get(i)).copied().flatten()
    }

    fn value(&self, caller: &Caller<'_, '_>, global: u32) -> Result<u128, HostTrap> {
        if let Some([lo, hi]) = self.cell(global).and_then(|cell| caller.cell(cell).ok()) {
            return Ok(u128::from(lo) | u128::from(hi).wrapping_shl(64));
        }
        let value = caller.global(self.get(global)?);
        Ok(RegisterKind::bits(&value.map_err(|_| missing(&format!("register global {global}")))?))
    }

    fn set_value(&self, caller: &mut Caller<'_, '_>, global: u32, kind: RegisterKind, bits: u128) -> Result<(), HostTrap> {
        if let Some(cell) = self.cell(global) {
            let high = match kind {
                RegisterKind::I64 => 0,
                RegisterKind::V128 => low(bits.wrapping_shr(64)),
            };
            if caller.set_cell(cell, [low(bits), high]).is_ok() {
                return Ok(());
            }
        }
        let reg = self.get(global)?;
        caller.set_global(reg, kind.val(bits)).map_err(|_| missing(&format!("register global {global} of its type")))
    }

    /// The registers, in `cpu`. Its `pc`, its count of instructions and its code base are left
    /// as they are.
    pub(super) fn load(&self, caller: &Caller<'_, '_>, cpu: &mut Cpu) -> Result<(), HostTrap> {
        let read = |global: u32| self.value(caller, global);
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
    pub(super) fn store(&self, caller: &mut Caller<'_, '_>, cpu: &Cpu) -> Result<(), HostTrap> {
        let mut write = |global: u32, kind: RegisterKind, bits: u128| self.set_value(caller, global, kind, bits);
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
    pub(super) fn set_pc(&self, caller: &mut Caller<'_, '_>, pc: u64) -> Result<(), HostTrap> {
        self.set_value(caller, link::PC, RegisterKind::I64, u128::from(pc))
    }
}
