//! The module's native code (`native`), handed to the engine as finished function bodies.
//!
//! This is where that code meets the engine: where the engine keeps what the thunks read,
//! which trap each trap site is, and which function each call is to. `native` itself knows
//! none of it.

use std::collections::HashMap;

use wasmos_wasm_compile::layout::{func_ref, thread, GlobalPlace};
use wasmos_wasm_compile::{
    CompileError, Location, MachineCode, MachineCx, MachineReloc, Redirect, RelocKind, TrapCode, TrapSite,
};

use crate::native::thunk::{self, Vm};
use crate::native::verify::{self, Owned, ThunkKind, ThunkVm};
use crate::native::{Blob, Callee, Funcs, Helper, Host, Native, RegionNotBuilt, RegionVm, Role, Trap, CODE_ALIGNMENT};
use crate::region::{Region, Target, SRCLOC_BASE};
use crate::lower::Layout;
use crate::Build;

/// A global's cell in a thread's block, in bytes (`docs/wasm-engine.md` §3.3).
const CELL: u32 = 16;

/// What an access reaches past the address its base register holds, in either direction:
/// the largest offset an instruction has. The engine's guard is to be longer.
const REACH: u64 = 1 << 16;

fn unsupported(what: &str) -> CompileError {
    CompileError::Body(format!("native AArch64 code: {what}"))
}

fn thunk_vm(vm: &Vm, base_reg: Option<u8>) -> ThunkVm<'_> {
    ThunkVm {
        globals: &vm.globals,
        first_global: vm.first_global,
        block: vm.block,
        code_directory: vm.code_directory,
        memory: vm.memory,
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
    cx: &MachineCx<'_>,
) -> Build<MachineCode> {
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
    let func = |callee: Callee| first.saturating_add(Funcs::ordinal(Role::Callee(callee)));
    Ok(finish(blob, alignment, srcloc, &func))
}

/// Builds native arm64 own code for a generated-code [`Region`] (`docs/arch.md` §8.16, §8.17).
///
/// Returns `Ok(None)` to fall back to Cranelift when the host is not arm64 or when the region
/// contains only Cranelift-supported instructions and own-code emission declined it. Returns
/// `Err` if own code failed on a `native_only` region (one containing instructions Cranelift
/// cannot lower) or if the independent verifier refused the emitted code.
pub(crate) fn region_body(region: &Region, target: &Target, cx: &MachineCx<'_>) -> Build<Option<MachineCode>> {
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
            // A region calls nothing of its module.
            Ok(Some(finish(&blob, None, &|pc| locs.get(&pc).copied(), &|_| 0)))
        }
        Err(RegionNotBuilt::Verifier(refused)) => Err(unsupported(&format!("region verifier refused at {refused}"))),
        Err(reason) if region.native_only => Err(unsupported(&format!("native-only region failed: {reason:?}"))),
        Err(_) => Ok(None),
    }
}

/// The body of a guest function that compiled code runs nothing of (`Native::runs_compiled`):
/// a single tail call to `resume`, the module's `__a64_resume`. Native code handles every
/// block start of the function, so fallback reaches this slot only for a mid-block address
/// (for example, a fault handler returning to the faulting instruction or the one after it).
pub(crate) fn resume_stub(resume: u32) -> Build<MachineCode> {
    let stub = thunk::tail_stub();
    verify::verify_tail_stub(&stub, Callee::Compiled(Helper::Fallback))
        .map_err(|refused| unsupported(&format!("resume stub verifier refused at {refused}")))?;
    Ok(finish(&stub, None, &|_| None, &|_| resume))
}

/// `blob` as the engine takes a function body: bytes, and what the engine has to know of
/// them. `func` is the function of the module each call of the code is to. Each word built
/// from a guest instruction has the instruction's source location, as compiled code's do:
/// that is how a crash report knows the instruction from the host address (`docs/arch.md`
/// §8.17). The code's own words have none, so an address of them is never taken for the
/// guest instruction before it.
fn finish(blob: &Blob, align: Option<u32>, srcloc: &dyn Fn(u64) -> Option<u32>, func: &dyn Fn(Callee) -> u32) -> MachineCode {
    let bytes = blob.words.iter().chain(&blob.meta).flat_map(|word| word.to_le_bytes()).collect();
    let traps = blob.traps.iter().map(|&(offset, trap)| {
        let code = match trap {
            Trap::Memory => TrapCode::MemoryOutOfBounds,
            Trap::Stack => TrapCode::StackExhausted,
            Trap::Unreachable => TrapCode::Unreachable,
        };
        TrapSite { offset, code }
    });
    let relocs = blob.calls.iter().map(|&(offset, callee)| MachineReloc {
        offset,
        kind: RelocKind::Arm64Branch26,
        func: func(callee),
        addend: 0,
    });
    let redirects = blob.safepoints.iter().map(|&(from, to)| Redirect { from, to });
    // A run of one location goes from where its instruction's words start to where the
    // next one's do, and the last to the end of the instructions.
    let end = blob.code.saturating_mul(4);
    let ends = blob.pcs.iter().skip(1).map(|&(offset, _)| offset).chain([end]);
    let locations = blob.pcs.iter().zip(ends).filter_map(|(&(start, pc), end)| {
        let loc = srcloc(pc?)?;
        (start < end).then_some(Location { start, end: end.min(blob.code.saturating_mul(4)), loc })
    });
    MachineCode {
        bytes,
        align: align.unwrap_or(0),
        traps: traps.collect(),
        relocs: relocs.collect(),
        redirects: redirects.collect(),
        locations: locations.collect(),
    }
}

/// What the engine is, for the code to be built for; an error if no such code runs on it.
pub(crate) fn host(cx: &MachineCx<'_>) -> Build<Host> {
    if cx.isa().name() != "aarch64" {
        return Err(unsupported("the target is not arm64"));
    }
    let plan = cx.memory_plan();
    if !plan.reservation64.is_power_of_two() {
        return Err(unsupported("a memory is not one reservation the size of an address space"));
    }
    if plan.guard < REACH.saturating_add(wasmos_abi::PAGE_SIZE.saturating_mul(2)) {
        return Err(unsupported("the guard after a memory is too short"));
    }
    if !cx.safepoints() {
        return Err(unsupported("the engine's code has no safepoints"));
    }
    // The code reads the address of another module's code from its function's record.
    if func_ref::CODE != i32::from(crate::native::FUNC_REF_CODE) {
        return Err(unsupported("a function's record has its code elsewhere"));
    }
    let lse = cx.isa().isa_flags().iter().any(|flag| flag.name == "has_lse" && flag.as_bool() == Some(true));
    Ok(Host { address_bits: plan.reservation64.trailing_zeros(), lse })
}

/// Where the engine keeps what the thunks use. `code_directory` is the index of the code
/// directory's table, in a module of a process of several (`native::far`).
fn vm(cx: &MachineCx<'_>, code_directory: Option<u32>) -> Build<Vm> {
    let layout = cx.layout();
    let offset = |at: Option<i32>, what: &str| at.and_then(|at| u32::try_from(at).ok()).ok_or_else(|| unsupported(what));
    // The register file is the thread's, in a module that defines it and in one that has
    // the executable's. The engine gives the globals of a thread that a module defines
    // places one after the other in a thread's block, in the order of their indices
    // (`docs/wasm-engine.md` §3.8), and the context says where the first is.
    let scoped = |global: u32| match layout.global(global) {
        Some(GlobalPlace::Thread(at)) => u32::try_from(at).ok(),
        _ => None,
    };
    let first_global = scoped(Layout::FIRST_DEFINED_GLOBAL).ok_or_else(|| unsupported("the register file is not the thread's"))?;
    if !(Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END).all(|global| scoped(global).is_some()) {
        return Err(unsupported("the register file is not the thread's"));
    }
    let globals = (0..Layout::GLOBAL_END)
        .map(|index| index.saturating_sub(Layout::FIRST_DEFINED_GLOBAL).saturating_mul(CELL))
        .collect();
    let code_directory = match code_directory {
        Some(table) => Some(offset(layout.table(table), "the module has no code directory")?),
        None => None,
    };
    Ok(Vm {
        globals,
        first_global,
        block: offset(Some(thread::GLOBALS), "a thread has no block of globals")?,
        code_directory,
        memory: offset(layout.memory(0), "the module has no memory")?,
        epoch: offset(Some(thread::EPOCH), "a thread has no epoch")?,
        deadline: offset(Some(thread::DEADLINE), "a thread has no deadline")?,
        stack_limit: offset(Some(thread::STACK_LIMIT), "a thread has no stack limit")?,
    })
}

/// Where the engine keeps what a region reads: in the context of its instance, which imports
/// its memory and the table of regions, in the context of a thread, and in a function record.
fn region_vm(cx: &MachineCx<'_>, table_slots: u32) -> Option<RegionVm> {
    use wasmos_wasm_compile::layout::{func_ref, thread};

    let (desc, layout) = (cx.desc(), cx.layout());
    if desc.imported_memories == 0 || desc.imported_tables == 0 {
        return None;
    }
    let offset = |at: i32| u32::try_from(at).ok();
    Some(RegionVm {
        table: offset(layout.table(0)?)?,
        table_slots,
        memory: offset(layout.memory(0)?)?,
        epoch: offset(thread::EPOCH)?,
        deadline: offset(thread::DEADLINE)?,
        stack_limit: offset(thread::STACK_LIMIT)?,
        func_ref_code: offset(func_ref::CODE)?,
        func_ref_context: offset(func_ref::CONTEXT)?,
    })
}
