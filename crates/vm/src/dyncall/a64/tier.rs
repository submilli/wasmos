//! Running the translated regions of generated AArch64 code (`docs/arch.md` §8.13, §8.16):
//! what `dyncall::tier` is for RV64 code, over the AArch64 interpreter and translator.
//!
//! [`run_code`] is what the loop in `dyncall::a64` calls where it would call the interpreter. It
//! runs the interpreter, which counts what it runs and stops at a block that is hot or
//! translated. There, [`run_code`] calls the region for that address, translating it first
//! if it has none. A region that ends where another begins goes on in it by itself, through
//! the process's table of regions (`crate::aarch64_tier`); what comes back here is an address
//! no region in the table starts at: a system call, a call to WebAssembly, an instruction
//! regions do not contain, code that is not hot, or a region the table has no room for.
//!
//! A region runs on the same hart as the interpreter: it is called with the hart's address
//! and reads and writes the registers in place, so there is nothing to convert on the way in
//! or out. It reaches the process memory as compiled WebAssembly does. Where a load or store
//! faults, the region traps with the hart as the interpreter would have it at that
//! instruction, and the interpreter runs that instruction, which reports the fault as it
//! always did.
//!
//! The code says what it rewrote with `ic ivau`, which the interpreter executes and notes
//! (regions contain none). [`settle`] acts on the note before any region is called.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Instant;

use sha2::{Digest, Sha256};
use wasmos_kernel::dyncall_counts::DyncallCounts;
use wasmos_aarch64::{Bus, Cpu, Event, run, run_cached, run_profiled};
use wasmos_aarch64_aot::region::{self, POLL, Target};
use wasmos_wasm_engine::{CompileError, Error as EngineError, Extern, Func, Module, TrapCode, Val};

use super::super::{GuestBus, proc_mem};
use crate::dyn_code::{elf_of, with_a64_cache, with_a64_tier as tier};
use crate::fault::{ExecResult, HostTrap};
use crate::os::Os;
use crate::proc_store::Caller;
use crate::process_vm::instantiate_from_host;
use crate::tier::{Links, REGION_INSTS, Region, TABLE_SLOTS};

/// Why [`run_code`] returned.
pub(super) enum Stop {
    /// What the interpreter stopped for.
    Event(Event),
    /// A region found a signal poll requested and left, with the hart at the instruction to
    /// continue at.
    Poll,
}

/// How a region was left.
enum Left {
    /// For the address now in the hart's `pc`.
    At,
    Poll,
    /// A load or store trapped. The hart is at that instruction.
    Fault,
    /// The region ran nothing: it does not start at the address it was called with.
    Refused,
}

/// The memory the code of process `pid` runs against. In a translated process it fetches
/// instructions only from where generated code may be (`crate::elf_dyn`), so neither the
/// interpreter nor a region ever runs a module's code.
fn bus<'a>(caller: &'a Caller<'_, '_>, os: &'a Os, pid: i32) -> Result<GuestBus<'a>, HostTrap> {
    let code = elf_of(caller, |elf| Arc::clone(elf.code()));
    Ok(GuestBus::new(proc_mem(caller, os, pid)?, &*os.clock).fetching_from(code))
}

/// The bytes of each span of `found`, as memory holds them now, or `None` where one cannot be
/// executed.
fn code_of(bus: &mut GuestBus<'_>, spans: &[(u64, u64)]) -> Option<Vec<(u64, Box<[u8]>)>> {
    spans
        .iter()
        .map(|&(start, end)| {
            let mut bytes = vec![0_u8; usize::try_from(end.saturating_sub(start)).ok()?];
            bus.fetch(start, &mut bytes).ok()?;
            Some((start, bytes.into_boxed_slice()))
        })
        .collect()
}

/// Everything the code of a region is generated from.
fn key_of(
    found: &region::Region,
    code: &[(u64, Box<[u8]>)],
    target: &Target,
    native_lse: Option<bool>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    // The modules of both instruction sets are kept in one table.
    hasher.update(b"aarch64 region\0");
    let mode = match native_lse {
        None => 0_u8,
        Some(false) => 1_u8,
        Some(true) => 2_u8,
    };
    hasher.update([mode]);
    hasher.update(wasmos_aarch64_aot::FINGERPRINT.as_bytes());
    let hart = &target.hart;
    let layout = [hart.x, hart.sp, hart.pc, hart.nzcv, hart.fpcr, hart.fpsr, hart.tpidr, hart.v, hart.instret];
    for field in layout {
        hasher.update(u64::try_from(field).unwrap_or(u64::MAX).to_le_bytes());
    }
    hasher.update(target.table_slots.to_le_bytes());
    hasher.update(found.head.to_le_bytes());
    hasher.update(u64::try_from(REGION_INSTS).unwrap_or(u64::MAX).to_le_bytes());
    for (start, bytes) in code {
        hasher.update(start.to_le_bytes());
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(bytes);
    }
    hasher.finalize().into()
}

/// The process's table of regions, made on first use: one more instance in its Store.
fn links(caller: &mut Caller<'_, '_>, os: &Os) -> Option<Links> {
    if let Some(links) = tier(caller, |tier| tier.links()) {
        return Some(links);
    }
    let module = os.host.region_modules().linkage(caller.engine())?;
    let instance = instantiate_from_host(caller, &module, &[])?;
    let table = instance.table(caller.store(), region::LINKAGE_TABLE).ok()??;
    let miss = instance.func(caller.store(), region::LINKAGE_MISS).ok()??;
    table.fill(caller.store(), 0, Val::FuncRef(Some(miss)), u64::from(TABLE_SLOTS)).ok()?;
    let links = Links { table, miss };
    tier(caller, |tier| tier.set_links(links));
    Some(links)
}

/// Takes out of the table the regions whose code may have changed since a region last ran.
/// Before anything else is done with the table, and before any region is called.
fn settle(caller: &Caller<'_, '_>) {
    let Some((unlink, Links { table, miss })) =
        tier(caller, |tier| tier.take_unlink().and_then(|unlink| Some((unlink, tier.links()?))))
    else {
        return;
    };
    let store = caller.store();
    let miss = || Val::FuncRef(Some(miss));
    let done = if unlink.all {
        table.fill(store, 0, miss(), u64::from(TABLE_SLOTS)).is_ok()
    } else {
        unlink.slots.iter().all(|&slot| table.set(store, u64::from(slot), miss()).is_ok())
    };
    if !done {
        tier(caller, |tier| tier.give_up());
    }
}

/// Promotes `pc` of fresh region `index` into `REGIONS_TABLE` when entered from the host.
fn promote(caller: &Caller<'_, '_>, index: usize, pc: u64, func: Func) {
    let Some((slot, Links { table, .. })) =
        tier(caller, |tier| tier.promote_entry(index, pc).and_then(|slot| Some((slot, tier.links()?))))
    else {
        return;
    };
    if table.set(caller.store(), u64::from(slot), Val::FuncRef(Some(func))).is_err() {
        tier(caller, |tier| tier.give_up());
    }
}

/// Puts region `index`, whose code is what memory holds, into the table.
fn link(caller: &Caller<'_, '_>, index: usize, func: Func) {
    let (slots, links) = tier(caller, |tier| (tier.link(index), tier.links()));
    let Some(Links { table, .. }) = links else { return };
    let store = caller.store();
    let done = slots.iter().all(|&slot| table.set(store, u64::from(slot), Val::FuncRef(Some(func))).is_ok());
    if !done {
        tier(caller, |tier| tier.give_up());
    }
}

/// Discovers and compiles a region at `pc` using either arm64 own code (`native_lse == Some(lse)`)
/// or Cranelift (`native_lse == None`).
#[allow(clippy::type_complexity)]
fn compile_region(
    caller: &Caller<'_, '_>,
    os: &Os,
    pid: i32,
    pc: u64,
    target: Target,
    native_lse: Option<bool>,
) -> Result<Option<(Module, Vec<(u64, Box<[u8]>)>, Vec<u64>, Box<[u64]>, bool)>, HostTrap> {
    let (found, code) = {
        let mut bus = bus(caller, os, pid)?;
        let found = match native_lse {
            Some(lse) => region::discover_native(pc, REGION_INSTS, lse, &mut |addr, buf| bus.fetch(addr, buf).is_ok()),
            None => region::discover(pc, REGION_INSTS, &mut |addr, buf| bus.fetch(addr, buf).is_ok()),
        };
        let Some(found) = found else { return Ok(None) };
        let Some(code) = code_of(&mut bus, &found.spans) else { return Ok(None) };
        (found, code)
    };
    let key = key_of(&found, &code, &target, native_lse);
    let entries = found.entries.clone();
    let pcs = found.pcs.clone().into_boxed_slice();
    let kept = os.host.region_modules().get(&key);
    let shared = kept.is_some();
    let module = match kept {
        Some(module) => module,
        None => {
            let translation = region::translate_with(found, target, native_lse.is_some());
            let module = match Module::from_desc(caller.engine(), translation.desc, &*translation.code) {
                Ok(module) => module,
                // What the translator says of a body of its own: the verifier's refusal.
                Err(EngineError::Compile(CompileError::Body(why))) if native_lse.is_some() => {
                    eprintln!("wasmos: warning: a64-native region {pc:#x}: {why}; falling back to compiled code");
                    return Ok(None);
                }
                Err(_) => return Ok(None),
            };
            os.host.region_modules().keep(key, &module);
            module
        }
    };
    Ok(Some((module, code, entries, pcs, shared)))
}

/// Translates the region around the hot block at `pc` and adds it to the process. `None`
/// when there is nothing to translate there, or the engine would not take it; the block is
/// then not reported again.
fn translate(caller: &mut Caller<'_, '_>, os: &Os, pid: i32, pc: u64) -> Result<Option<Func>, HostTrap> {
    let started = Instant::now();
    let Some(memory) = os.process_memory(pid) else { return Ok(None) };
    let Some(Links { table, .. }) = links(caller, os) else { return Ok(None) };
    let target = Target { hart: Cpu::LAYOUT, table_slots: TABLE_SLOTS };
    let native_lse = crate::aarch64::a64_native().then(crate::aarch64::a64_host_lse);
    let compiled = match compile_region(caller, os, pid, pc, target, native_lse)? {
        Some(built) => Some(built),
        None if native_lse.is_some() => compile_region(caller, os, pid, pc, target, None)?,
        None => None,
    };
    let Some((module, code, entries, pcs, shared)) = compiled else { return Ok(None) };
    let imports = [Extern::Memory(memory), Extern::Table(table)];
    let Some(instance) = instantiate_from_host(caller, &module, &imports) else { return Ok(None) };
    let Some(func) = instance.func(caller.store(), region::EXPORT).ok().flatten() else { return Ok(None) };

    let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let index = tier(caller, |tier| {
        let index = tier.insert(Region { module, func, code, entries, pcs, fresh: true });
        let count = if shared { &mut tier.counts.shared } else { &mut tier.counts.compiled };
        *count = count.saturating_add(1);
        tier.counts.compile_micros = tier.counts.compile_micros.saturating_add(micros);
        index
    });
    link(caller, index, func);
    Ok(Some(func))
}

/// Whether the bytes `region` was translated from are still what memory holds, executable.
fn current(caller: &Caller<'_, '_>, os: &Os, pid: i32, index: usize) -> Result<bool, HostTrap> {
    let spans: Option<Vec<(u64, u64)>> = tier(caller, |tier| {
        let code = &tier.find_index(index)?.code;
        let end = |start: &u64, bytes: &[u8]| start.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Some(code.iter().map(|(start, bytes)| (*start, end(start, bytes))).collect())
    });
    let Some(spans) = spans else { return Ok(false) };
    let now = {
        let mut bus = bus(caller, os, pid)?;
        code_of(&mut bus, &spans)
    };
    Ok(tier(caller, |tier| tier.find_index(index).is_some_and(|region| now.as_ref() == Some(&region.code))))
}

/// The region to run at `pc`: the one the process has, if its code is still there, or with
/// `hot` (the interpreter reported the block) a new one. `None` leaves the block to the
/// interpreter, which then runs it: nothing translated starts there any more, and a block
/// that was only hot is either counted again or not reported again.
fn region_at(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    pid: i32,
    pc: u64,
    hot: bool,
) -> Result<Option<Func>, HostTrap> {
    settle(caller);
    if let Some((index, func, fresh)) =
        tier(caller, |tier| tier.find(pc).map(|(index, region)| (index, region.func, region.fresh)))
    {
        if fresh {
            promote(caller, index, pc, func);
            return Ok(Some(func));
        }
        if current(caller, os, pid, index)? {
            link(caller, index, func);
            return Ok(Some(func));
        }
        // Its code changed. The entries count from zero again.
        tier(caller, |tier| tier.drop_region(index));
        return Ok(None);
    }
    if !hot {
        return Ok(None);
    }
    let room = tier(caller, |tier| {
        let room = tier.enabled() && tier.has_room();
        if !room {
            if tier.enabled() {
                tier.counts.refused = tier.counts.refused.saturating_add(1);
            }
            tier.heat_mut().refuse(pc);
        }
        room
    });
    if !room {
        return Ok(None);
    }
    let func = translate(caller, os, pid, pc)?;
    if func.is_none() {
        tier(caller, |tier| tier.heat_mut().refuse(pc));
    }
    Ok(func)
}

/// Calls `func` on `cpu`, and counts the call and the instructions it ran.
fn call(
    caller: &mut Caller<'_, '_>,
    func: Func,
    cpu: &mut Cpu,
    counts: &mut DyncallCounts,
) -> ExecResult<Left> {
    counts.region_calls = counts.region_calls.saturating_add(1);
    let (pc, before) = (cpu.pc(), cpu.instret());
    // The region reads and writes the hart through this address, and nothing here touches
    // the hart until the call has returned.
    let hart = u64::try_from(std::ptr::from_mut(cpu).expose_provenance()).unwrap_or(0);
    let args = [Val::I64(hart.cast_signed()), Val::I64(pc.cast_signed())];
    let mut out = [Val::I64(0)];
    let outcome = caller.call_into(func, &args, &mut out);
    counts.translated = counts.translated.saturating_add(cpu.instret().wrapping_sub(before));
    match outcome {
        Ok(()) => {}
        Err(err)
            if matches!(
                err.trap().map(|trap| trap.code()),
                Some(TrapCode::MemoryOutOfBounds | TrapCode::UnalignedAtomic)
            ) =>
        {
            // The frame the trap is in says which instruction of the guest's it was.
            let at = err.frames().first().and_then(|frame| Some((frame.module?, frame.location?)));
            if let Some(fault_pc) = at.and_then(|(module, loc)| tier(caller, |tier| tier.fault_pc(module, loc))) {
                cpu.set_pc(fault_pc);
            }
            return Ok(Left::Fault);
        }
        Err(err) => return Err(err),
    };
    Ok(match out.first().and_then(Val::i64).map(i64::cast_unsigned) {
        // The address to go on at is in the hart. A branch to this very value comes back the
        // same way, and the interpreter then reports that nothing can be fetched there.
        Some(POLL) => Left::Poll,
        None => Left::Refused,
        Some(next) if next == pc && cpu.instret() == before => Left::Refused,
        Some(next) => {
            cpu.set_pc(next);
            Left::At
        }
    })
}

/// Runs the code at the hart's `pc` for at most about `budget` instructions, translated where
/// it is and interpreted where it is not, until something only the caller can deal with.
/// What ran translated is added to `counts`.
pub(super) fn run_code(
    caller: &mut Caller<'_, '_>,
    os: &Os,
    pid: i32,
    cpu: &mut Cpu,
    budget: u64,
    counts: &mut DyncallCounts,
) -> ExecResult<Stop> {
    let start = cpu.instret();
    let translating = tier(caller, |tier| tier.enabled());
    loop {
        let left = budget.saturating_sub(cpu.instret().wrapping_sub(start));
        let event = with_a64_cache(caller, |caller, cache, heat| {
            let mut bus = bus(caller, os, pid)?;
            Ok::<_, HostTrap>(match translating {
                true => run_profiled(cpu, &mut bus, cache, heat, left),
                false => run_cached(cpu, &mut bus, cache, left),
            })
        })?;
        if event != Event::Hot {
            return Ok(Stop::Event(event));
        }
        let mut hot = true;
        while let Some(func) = region_at(caller, os, pid, cpu.pc(), hot)? {
            hot = false;
            match call(caller, func, cpu, counts)? {
                Left::At if cpu.instret().wrapping_sub(start) >= budget => return Ok(Stop::Event(Event::Budget)),
                Left::At => {}
                Left::Poll => return Ok(Stop::Poll),
                Left::Fault => {
                    // The interpreter runs the instruction that trapped. It reports the
                    // fault, or (an address the engine refuses and the code may use)
                    // completes it.
                    let mut bus = bus(caller, os, pid)?;
                    return Ok(Stop::Event(run(cpu, &mut bus, 1)));
                }
                Left::Refused => {
                    let pc = cpu.pc();
                    tier(caller, |tier| {
                        if let Some(index) = tier.find(pc).map(|(index, _)| index) {
                            tier.drop_region(index);
                        }
                        tier.heat_mut().refuse(pc);
                    });
                    break;
                }
            }
        }
    }
}
