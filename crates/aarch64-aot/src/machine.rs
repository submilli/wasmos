//! The module's native code (`native`), handed to the engine as finished function bodies.
//!
//! This is where that code meets the engine: where the engine keeps what the thunks read,
//! which trap each trap site is, and which function each call is to. `native` itself knows
//! none of it.

use std::collections::HashMap;

use cranelift_codegen::ir;
use wasmtime_environ::{DefinedFuncIndex, EntityRef, GlobalIndex, Inlining, MemoryIndex, PrimaryMap, PtrSize, TableIndex, WasmError, WasmResult};
use wasmtime_internal_cranelift::{ForeignMachineCode, ForeignMachineCx};

use crate::lower::Layout;
use crate::native::thunk::{self, Table, Vm};
use crate::native::verify::{self, Owned, ThunkKind, ThunkTable, ThunkVm};
use crate::native::{Blob, Callee, Funcs, Helper, Host, Native, RegionNotBuilt, RegionVm, Role, CODE_ALIGNMENT};
use crate::region::{Region, Target, SRCLOC_BASE};

/// What an access reaches past the address its base register holds, in either direction:
/// the largest offset an instruction has. The engine's guard is to be longer.
const REACH: u64 = 1 << 16;

fn unsupported(what: &str) -> WasmError {
    WasmError::Unsupported(format!("native AArch64 code: {what}"))
}

fn thunk_vm(vm: &Vm, base_reg: Option<u8>) -> ThunkVm<'_> {
    ThunkVm {
        globals: &vm.globals,
        imported: vm.imported,
        code_directory: vm.code_directory.map(|t| ThunkTable { at: t.at, imported: t.imported, base: t.base, length: t.length }),
        memory: vm.memory,
        memory_base: vm.memory_base,
        store: vm.store,
        epoch: vm.epoch,
        deadline: vm.deadline,
        stack_limit: vm.stack_limit,
        base_reg,
    }
}

/// The body of the native function with `role`, which is not one compiled from IR;
/// `first` is the first of them. `srcloc` is the source location of a guest instruction
/// (`Layout::srcloc`), if it has one.
pub(crate) fn body(
    native: &Native,
    role: Role,
    first: u32,
    code_directory: Option<u32>,
    srcloc: &dyn Fn(u64) -> Option<u32>,
    cx: &ForeignMachineCx<'_>,
) -> WasmResult<ForeignMachineCode> {
    let too_large = || unsupported("the context is too large");
    let base = native.regs.base();
    let owned = Owned {
        mem: native.regs.mem,
        stack: native.regs.stack(),
        base: base.map(|(_, host)| host),
        t0: native.regs.t0,
        t1: native.regs.t1,
    };
    let base_reg = base.map(|(reg, _)| reg);
    let made;
    let (blob, alignment) = match role {
        // The code finds its table from the page it is in.
        Role::Callee(Callee::Code) => (&native.blob, Some(CODE_ALIGNMENT)),
        // Without code of the program there is nothing to move the registers for.
        Role::Enter | Role::Run if !native.is_built() => {
            made = thunk::enter_compiled();
            verify::verify_tail_stub(&made, Callee::Compiled(Helper::Fallback))
                .map_err(|refused| unsupported(&format!("tail stub verifier refused at {refused}")))?;
            (&made, None)
        }
        Role::Enter => {
            let layout = vm(cx, code_directory)?;
            made = thunk::enter(&native.regs, &layout, native.host).ok_or_else(too_large)?;
            verify::verify_thunk(&made, ThunkKind::Enter, owned, &thunk_vm(&layout, base_reg), native.host)
                .map_err(|refused| unsupported(&format!("entry thunk verifier refused at {refused}")))?;
            (&made, None)
        }
        Role::Run => {
            let layout = vm(cx, code_directory)?;
            made = thunk::run(&native.regs, &layout, native.host).ok_or_else(too_large)?;
            verify::verify_thunk(&made, ThunkKind::Run, owned, &thunk_vm(&layout, base_reg), native.host)
                .map_err(|refused| unsupported(&format!("run thunk verifier refused at {refused}")))?;
            (&made, None)
        }
        Role::Callee(Callee::ClockGettime) => {
            return Err(unsupported("clock_gettime helper is compiled by Cranelift"));
        }
        Role::Callee(Callee::Thunk(helper) | Callee::Compiled(helper)) => {
            let layout = vm(cx, code_directory)?;
            made = thunk::helper(&native.regs, &layout, native.host, helper).ok_or_else(too_large)?;
            verify::verify_thunk(&made, ThunkKind::Helper(helper), owned, &thunk_vm(&layout, base_reg), native.host)
                .map_err(|refused| unsupported(&format!("helper thunk verifier refused at {refused}")))?;
            (&made, None)
        }
    };
    machine_code(blob, alignment, first, srcloc, cx)
}

/// Builds native arm64 own code for a generated-code [`Region`] (`docs/arch.md` §8.16, §8.17).
///
/// Returns `Ok(None)` to fall back to Cranelift when the host is not arm64 or when the region
/// contains only Cranelift-supported instructions and own-code emission declined it. Returns
/// `Err` if own code failed on a `native_only` region (one containing instructions Cranelift
/// cannot lower) or if the independent verifier refused the emitted code.
pub(crate) fn region_body(
    region: &Region,
    target: &Target,
    cx: &ForeignMachineCx<'_>,
) -> WasmResult<Option<ForeignMachineCode>> {
    let Ok(host) = host(cx) else {
        return if region.native_only {
            Err(unsupported("region requires arm64 own code on a non-arm64 target"))
        } else {
            Ok(None)
        };
    };
    let Some(vm) = region_vm(cx, target.table_slots) else {
        return if region.native_only {
            Err(unsupported("region module layout is incompatible with own code"))
        } else {
            Ok(None)
        };
    };
    match crate::native::build_region(region, target.hart, vm, host) {
        Ok(blob) => {
            let locs: HashMap<u64, u32> = region
                .pcs
                .iter()
                .enumerate()
                .map(|(i, &pc)| (pc, SRCLOC_BASE.saturating_add(1).saturating_add(i as u32)))
                .collect();
            let mut names = PrimaryMap::new();
            let mut name = |_: Callee| names.push(cx.func_name(DefinedFuncIndex::from_u32(0)));
            let buffer = finish(&blob, &|pc| locs.get(&pc).copied(), &mut name)?;
            Ok(Some(ForeignMachineCode { buffer, names, alignment: None }))
        }
        Err(RegionNotBuilt::Verifier(refused)) => {
            Err(unsupported(&format!("region verifier refused at {refused}")))
        }
        Err(reason) if region.native_only => {
            Err(unsupported(&format!("native-only region failed: {reason:?}")))
        }
        Err(_) => Ok(None),
    }
}

fn region_vm(cx: &ForeignMachineCx<'_>, table_slots: u32) -> Option<RegionVm> {
    let (module, offsets) = (cx.module(), cx.offsets());
    let ptr = offsets.ptr;
    if module.num_imported_memories == 0 || module.num_imported_tables == 0 {
        return None;
    }
    Some(RegionVm {
        table: offsets
            .imported_tables()
            .at(TableIndex::new(0))
            .saturating_add(u32::from(ptr.vm_table_import().from())),
        table_base: u32::from(ptr.vm_table_definition().base()),
        table_slots,
        memory: offsets
            .imported_memories()
            .at(MemoryIndex::new(0))
            .saturating_add(u32::from(ptr.vm_memory_import().from())),
        memory_base: u32::from(ptr.vm_memory_definition().base()),
        store: u32::from(ptr.vmctx().store_context()),
        epoch: u32::from(ptr.vmctx().epoch_ptr()),
        deadline: u32::from(ptr.vm_store_context().epoch_deadline()),
        stack_limit: u32::from(ptr.vm_store_context().stack_limit()),
        func_ref_code: u32::from(ptr.vm_func_ref().wasm_call()),
        func_ref_vmctx: u32::from(ptr.vm_func_ref().vmctx()),
    })
}

/// The body of a guest function that compiled code runs nothing of (`Native::runs_compiled`):
/// a single tail call to `__a64_resume`. Native code handles every block start of the
/// function, so fallback reaches this slot only for a mid-block address (for example, a
/// fault handler returning to the faulting instruction or the one after it).
pub(crate) fn resume_stub(resume: DefinedFuncIndex, cx: &ForeignMachineCx<'_>) -> WasmResult<ForeignMachineCode> {
    let mut names = PrimaryMap::new();
    let target = names.push(cx.func_name(resume));
    let stub = thunk::tail_stub();
    verify::verify_tail_stub(&stub, Callee::Compiled(Helper::Fallback))
        .map_err(|refused| unsupported(&format!("resume stub verifier refused at {refused}")))?;
    let buffer = finish(&stub, &|_| None, &mut |_| target)?;
    Ok(ForeignMachineCode { buffer, names, alignment: None })
}

/// `blob` as a function body; `first` is the first of the native code's functions, which
/// are what it may call.
fn machine_code(
    blob: &Blob,
    alignment: Option<u32>,
    first: u32,
    srcloc: &dyn Fn(u64) -> Option<u32>,
    cx: &ForeignMachineCx<'_>,
) -> WasmResult<ForeignMachineCode> {
    let mut names = PrimaryMap::new();
    let mut name = |callee: Callee| {
        let index = first.saturating_add(Funcs::ordinal(Role::Callee(callee)));
        names.push(cx.func_name(DefinedFuncIndex::from_u32(index)))
    };
    let buffer = finish(blob, srcloc, &mut name)?;
    Ok(ForeignMachineCode { buffer, names, alignment })
}

/// What the engine is, for the code to be built for; an error if no such code runs on it.
pub(crate) fn host(cx: &ForeignMachineCx<'_>) -> WasmResult<Host> {
    let tunables = cx.tunables();
    if cx.isa().name() != "aarch64" {
        return Err(unsupported("the target is not arm64"));
    }
    if !tunables.memory_reservation.is_power_of_two() || tunables.memory_may_move {
        return Err(unsupported("a memory is not one reservation the size of an address space"));
    }
    if tunables.memory_guard_size < REACH.saturating_add(wasmos_abi::PAGE_SIZE.saturating_mul(2)) {
        return Err(unsupported("the guard after a memory is too short"));
    }
    // The code reads the address of another module's code from its function reference.
    if cx.offsets().ptr.vm_func_ref().wasm_call() != crate::native::FUNC_REF_CODE {
        return Err(unsupported("a function reference has its code elsewhere"));
    }
    // A body that is machine code has no IR for the engine to inline or to inline into.
    if tunables.inlining != Inlining::No {
        return Err(unsupported("the engine inlines functions"));
    }
    let lse = cx.isa().isa_flags().iter().any(|flag| flag.name == "has_lse" && flag.as_bool() == Some(true));
    Ok(Host { address_bits: tunables.memory_reservation.trailing_zeros(), lse })
}

/// Where the engine keeps what the thunks use. `code_directory` is the index of the code
/// directory's table, in a module of a process of several (`native::far`).
fn vm(cx: &ForeignMachineCx<'_>, code_directory: Option<u32>) -> WasmResult<Vm> {
    let (module, offsets) = (cx.module(), cx.offsets());
    let ptr = offsets.ptr;
    let first = GlobalIndex::from_u32(Layout::FIRST_DEFINED_GLOBAL);
    // An object's register file is the executable's, which has each global one definition
    // after the other: the executable's thunks are built only if it is so.
    let size = u32::from(ptr.vm_global_definition().size());
    let (globals, imported) = match module.defined_global_index(first) {
        Some(_) => {
            let globals: Vec<u32> = (0..Layout::GLOBAL_END)
                .map(|index| match module.defined_global_index(GlobalIndex::from_u32(index)) {
                    Some(defined) => offsets.globals().at(defined),
                    // Only the kernel block's, which the thunks do not use.
                    None => 0,
                })
                .collect();
            let base = globals.get(first.index()).copied().unwrap_or(0);
            let packed = (Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END).zip(globals.iter().skip(first.index())).all(|(index, &at)| {
                at.checked_sub(base) == index.checked_sub(Layout::FIRST_DEFINED_GLOBAL).and_then(|n| n.checked_mul(size))
            });
            if !packed {
                return Err(unsupported("the register file is not one global after the other"));
            }
            (globals, None)
        }
        None => {
            let globals = (0..Layout::GLOBAL_END)
                .map(|index| index.saturating_sub(Layout::FIRST_DEFINED_GLOBAL).saturating_mul(size))
                .collect();
            let import = offsets.imported_globals().at(first).saturating_add(u32::from(ptr.vm_global_import().from()));
            (globals, Some(import))
        }
    };
    if module.num_imported_memories == 0 {
        return Err(unsupported("the module defines its memory"));
    }
    let base = u32::from(ptr.vm_table_definition().base());
    let length = u32::from(ptr.vm_table_definition().current_elements());
    let code_directory = code_directory.map(TableIndex::from_u32).map(|table| match module.defined_table_index(table) {
        Some(defined) => Table { at: offsets.tables().at(defined), imported: false, base, length },
        None => {
            let at = offsets.imported_tables().at(table).saturating_add(u32::from(ptr.vm_table_import().from()));
            Table { at, imported: true, base, length }
        }
    });
    Ok(Vm {
        globals,
        imported,
        code_directory,
        memory: offsets.imported_memories().at(MemoryIndex::new(0)).saturating_add(u32::from(ptr.vm_memory_import().from())),
        memory_base: u32::from(ptr.vm_memory_definition().base()),
        store: u32::from(ptr.vmctx().store_context()),
        epoch: u32::from(ptr.vmctx().epoch_ptr()),
        deadline: u32::from(ptr.vm_store_context().epoch_deadline()),
        stack_limit: u32::from(ptr.vm_store_context().stack_limit()),
    })
}

type Buffer = cranelift_codegen::MachBufferFinalized<cranelift_codegen::Final>;

/// `blob` as the engine takes a function body. Each word built from a guest instruction
/// has the instruction's source location, as compiled code's do: that is how a crash report
/// knows the instruction from the host address (`docs/arch.md` §8.17).
#[cfg(target_arch = "aarch64")]
fn finish(
    blob: &Blob,
    srcloc: &dyn Fn(u64) -> Option<u32>,
    name: &mut dyn FnMut(Callee) -> ir::UserExternalNameRef,
) -> WasmResult<Buffer> {
    use cranelift_codegen::binemit::Reloc;
    use cranelift_codegen::ir::{RelSourceLoc, TrapCode};
    use cranelift_codegen::isa::aarch64::inst::Inst;
    use cranelift_codegen::{MachBuffer, VCodeConstants};
    use wasmtime_internal_cranelift::TRAP_UNREACHABLE;

    use crate::native::Trap;

    let mut buffer = MachBuffer::<Inst>::new();
    let (mut traps, mut calls) = (blob.traps.iter().peekable(), blob.calls.iter().peekable());
    let mut pcs = blob.pcs.iter().peekable();
    let mut named: Vec<(Callee, ir::UserExternalNameRef)> = Vec::new();
    // Every instruction is in a run of one location, the code's own in a run of none: an
    // address of them is never taken for the guest instruction before it.
    let end = blob.code.saturating_mul(4);
    let mut run = false;
    for (&word, at) in blob.words.iter().zip((0_u32..).step_by(4)) {
        let starts = match pcs.next_if(|&&(offset, _)| offset == at) {
            Some(&(_, pc)) => Some(pc),
            None => (at == 0).then_some(None),
        };
        if let Some(pc) = starts.filter(|_| at < end) {
            if run {
                buffer.end_srcloc();
            }
            buffer.start_srcloc(pc.and_then(srcloc).map_or_else(RelSourceLoc::default, RelSourceLoc::new));
            run = true;
        } else if run && at == end {
            buffer.end_srcloc();
            run = false;
        }
        if let Some(&(_, trap)) = traps.next_if(|&&(offset, _)| offset == at) {
            buffer.add_trap(match trap {
                Trap::Memory => TrapCode::HEAP_OUT_OF_BOUNDS,
                Trap::Stack => TrapCode::STACK_OVERFLOW,
                Trap::Unreachable => TRAP_UNREACHABLE,
            });
        }
        if let Some(&(_, callee)) = calls.next_if(|&&(offset, _)| offset == at) {
            let known = named.iter().find(|&&(other, _)| other == callee).map(|&(_, name)| name);
            let name = known.unwrap_or_else(|| {
                let name = name(callee);
                named.push((callee, name));
                name
            });
            buffer.add_reloc(Reloc::Arm64Call, &ir::ExternalName::User(name), 0);
        }
        buffer.put4(word);
    }
    if run {
        buffer.end_srcloc();
    }
    for &word in &blob.meta {
        buffer.put4(word);
    }
    if traps.next().is_some() || calls.next().is_some() || pcs.next().is_some() {
        return Err(unsupported("a record is out of order"));
    }
    let buffer = buffer.finish(&VCodeConstants::with_capacity(0), &mut Default::default());
    // The locations are the module's own, from no base.
    Ok(buffer.apply_base_srcloc(ir::SourceLoc::new(0)))
}

/// The engine builds a function body only with the instruction type of its own target.
#[cfg(not(target_arch = "aarch64"))]
fn finish(_: &Blob, _: &dyn Fn(u64) -> Option<u32>, _: &mut dyn FnMut(Callee) -> ir::UserExternalNameRef) -> WasmResult<Buffer> {
    Err(unsupported("the host is not arm64"))
}
