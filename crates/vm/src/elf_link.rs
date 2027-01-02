//! A dynamically linked `linux/aarch64` process: one address space of
//! translated code from several files (`docs/arch.md` §8.14, `docs/abi.md` §16.10, §18.10).
//!
//! The program's own dynamic linker does the linking, as on Linux: it maps each library,
//! relocates it and resolves its symbols, all by reading and writing memory. What is left for
//! the VM is the code. A file's code was translated ahead of time into a module of its own
//! ([`ElfArch::compile`]), cached like any module and so shared by every program
//! that maps the file. [`ElfLink`] is what makes the modules of one process one program:
//!
//! - **One register file.** The executable's instance defines the registers as globals and
//!   every object's instance imports them, so a call from one module into another passes its
//!   arguments where they already are.
//! - **A directory.** A table of the executable with a slot for each 64 KiB of the address
//!   space, holding the entry of the module whose code is mapped there. A jump to an address
//!   outside the module it is in goes through it. [`ElfLink::bind`] fills it when the
//!   linker maps a file's code ([`load::map_code`]). Where the modules have code of their
//!   own instructions (`docs/arch.md` §8.17) a second table, the code directory, holds each
//!   module's function `code` in the same slots, which another module's code jumps into.
//! - **One set of instances.** The threads of the process share them, and each thread has
//!   its own values of the registers, which are globals of a thread
//!   (`docs/wasm-engine.md` §3.8): nothing is written when another thread runs.

#![forbid(unsafe_code)]

pub(crate) mod load;

use wasmos_wasm_engine::{Extern, Func, Global, Instance, Memory, Module, Table, Thread, Val};

use crate::dyn_code::{elf_of, with_code};
use crate::elf_dyn::{ElfDynamic, Frames};
use crate::elf_image::{DIRECTORY_SHIFT, ElfArch, LinkAbi};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_resource_error};
use crate::linker::Linker;
use crate::loader::resolve_static_import;
use crate::proc_store::Store;
use crate::process_vm::instantiate_in_store;

/// A file whose code is bound into a process.
#[derive(Clone)]
pub(crate) struct BoundObject {
    pub(crate) path: String,
    pub(crate) module: Module,
    /// What the module's `elf.bias` holds: where the file is loaded, less where it was
    /// translated for.
    pub(crate) bias: u64,
    /// The guest virtual address of the object's first guest function as translated
    /// (`a64.base_pc`), before adding `bias`.
    pub(crate) base_pc: Option<u64>,
    /// The address ranges of its code, as loaded.
    pub(crate) code: Vec<(u64, u64)>,
}

/// What a `fork` child needs to be the same program: the parent's bindings, made again in the
/// child's `Store`.
#[derive(Clone)]
pub(crate) struct ElfLinkSnapshot {
    arch: ElfArch,
    exe_code: Vec<(u64, u64)>,
    objects: Vec<BoundObject>,
    /// The slots of the directory that pages were made executable in (`elf_dyn`).
    generated: Vec<u64>,
}

pub(crate) struct ElfLink {
    arch: ElfArch,
    /// The names and registers of the instruction set's translator.
    abi: &'static LinkAbi,
    exe: Instance,
    /// Global `i` of the executable, for each `i` below the end of the register file: the
    /// kernel block pointer and the registers.
    registers: Vec<Global>,
    directory: Table,
    /// Where the modules' code of their own instructions is, when the executable has such
    /// code (`docs/arch.md` §8.17): for each slot of `directory`, the module's function
    /// `code`, which another module's code jumps into.
    code_directory: Option<Table>,
    exe_code: Vec<(u64, u64)>,
    objects: Vec<BoundObject>,
    /// Pages of vector state that threads which ended had, for threads to come.
    spare_vstate: Vec<u64>,
}

/// Points slots `first..=last` of `table` at `entry`, growing it to have them.
fn fill_table(store: &Store, table: Table, first: u64, last: u64, entry: Option<Func>) -> VmResult<()> {
    let size = table.size(store).map_err(KernelBug::Engine)?;
    if last >= size {
        let more = last.saturating_sub(size).saturating_add(1);
        let grown = table.grow(store, more, Val::FuncRef(None)).map_err(classify_resource_error)?;
        grown.ok_or_else(|| GuestFault::oom("the code directory of a process could not grow"))?;
    }
    let slots = last.saturating_sub(first).saturating_add(1);
    table.fill(store, first, Val::FuncRef(entry), slots).map_err(classify_resource_error)?;
    Ok(())
}

fn global_of(store: &Store, instance: Instance, name: &str) -> Option<Global> {
    match instance.export(store, name).ok()?? {
        Extern::Global(global) => Some(global),
        _ => None,
    }
}

fn func_of(store: &Store, instance: Instance, name: &str) -> Option<Func> {
    instance.func(store, name).ok()?
}

fn not_linkable(what: &str) -> GuestFault {
    GuestFault::enoexec(format!("a translated module lacks `{what}`"))
}

fn index(global: u32) -> usize {
    usize::try_from(global).unwrap_or(usize::MAX)
}

impl ElfLink {
    /// Takes the executable's side of the linking from its instance. `exe_code` is where its
    /// own code is.
    pub(crate) fn new(
        store: &mut Store,
        arch: ElfArch,
        exe: Instance,
        kernel_block: Option<Global>,
        exe_code: Vec<(u64, u64)>,
    ) -> VmResult<Self> {
        let abi = arch.link();
        let export_name = |name: &str| format!("{}.{name}", abi.module);
        let mut registers = vec![kernel_block.ok_or_else(|| not_linkable("__kernel_block"))?];
        for global in abi.registers.clone() {
            let name = export_name(&(abi.register_name)(global));
            registers.push(global_of(store, exe, &name).ok_or_else(|| not_linkable(&name))?);
        }
        let name = export_name(abi.directory);
        let directory = exe.table(store, &name).ok().flatten().ok_or_else(|| not_linkable(&name))?;
        let code_directory = exe.table(store, &export_name(abi.code_directory)).ok().flatten();
        let linked = Self {
            arch,
            abi,
            exe,
            registers,
            directory,
            code_directory,
            exe_code,
            objects: Vec::new(),
            spare_vstate: Vec::new(),
        };
        linked.runs_generated_code(store)?;
        let entries = linked.entries_of(store, exe)?;
        linked.fill(store, &linked.exe_code.clone(), Some(entries))?;
        linked.publish_code(store);
        Ok(linked)
    }

    /// Gives the process what runs code it generates at run time, where the instruction set
    /// has it: executable pages that are no module's code then run what they hold
    /// (`docs/arch.md` §8.16).
    fn runs_generated_code(&self, store: &Store) -> VmResult<()> {
        let signal = self.abi.signal.and_then(|name| func_of(store, self.exe, &self.export_name(name)));
        let svc = self.abi.svc.and_then(|name| global_of(store, self.exe, &self.export_name(name)));
        // The address of the `svc` slot is the same for every thread.
        let svc = svc.and_then(|global| global.get(store).ok()?.i64()).map(i64::cast_unsigned);
        if let (Some(signal), Some(svc)) = (signal, svc) {
            let enter = crate::dyncall::bind_a64_elf(store)?;
            let frames = Frames::new(store, signal, svc, self.registers.clone());
            let elf = ElfDynamic::linked(self.directory, enter, frames);
            with_code(store, |code| code.set_elf(elf));
        }
        Ok(())
    }

    fn export_name(&self, name: &str) -> String {
        format!("{}.{name}", self.abi.module)
    }

    pub(crate) const fn arch(&self) -> ElfArch {
        self.arch
    }

    /// What the directories hold for `instance`'s code: its `arrive`, and its `code` if it
    /// has code of its own instructions.
    fn entries_of(&self, store: &Store, instance: Instance) -> VmResult<(Func, Option<Func>)> {
        let name = self.export_name(self.abi.arrive);
        let arrive = func_of(store, instance, &name).ok_or_else(|| not_linkable(&name))?;
        Ok((arrive, func_of(store, instance, &self.export_name(self.abi.code))))
    }

    /// Points the directories' slots for `code` at `entries`, or at nothing. A slot left
    /// with nothing runs generated code again if executable pages were made there
    /// (`elf_dyn`); its code directory's slot holds nothing then, and a jump of a module's
    /// code there goes to compiled code, which finds that code.
    fn fill(&self, store: &Store, code: &[(u64, u64)], entries: Option<(Func, Option<Func>)>) -> VmResult<()> {
        for &(start, end) in code.iter().filter(|(start, end)| start < end) {
            let (first, last) = (start >> DIRECTORY_SHIFT, end.saturating_sub(1) >> DIRECTORY_SHIFT);
            fill_table(store, self.directory, first, last, entries.map(|(arrive, _)| arrive))?;
            if let Some(code_directory) = self.code_directory {
                fill_table(store, code_directory, first, last, entries.and_then(|(_, code)| code))?;
            }
            if entries.is_none() {
                crate::elf_dyn::refill(store, first, last);
            }
        }
        Ok(())
    }

    /// Tells the process where its modules' code is now, which is as far as their tables
    /// reach: generated code is never run there, and anywhere else in their slots it may be
    /// (`elf_dyn`).
    fn publish_code(&self, store: &Store) {
        let objects = self.objects.iter().flat_map(|object| object.code.iter().copied());
        crate::elf_dyn::set_modules(store, self.exe_code.iter().copied().chain(objects));
    }

    /// Whether `module` is bound with `bias` already: a linker maps a file's code in more
    /// than one call.
    pub(crate) fn has(&self, module: &Module, bias: u64) -> bool {
        self.objects.iter().any(|object| object.bias == bias && object.module.id() == module.id())
    }

    /// Makes `object`'s code part of the process: instantiates its module over the
    /// executable's registers and directory, tells it where it is loaded, and enters it in
    /// the directory. Code bound earlier at the same addresses was unmapped, and goes.
    pub(crate) fn bind(
        &mut self,
        linker: &Linker,
        store: &mut Store,
        memory: Memory,
        mut object: BoundObject,
    ) -> VmResult<()> {
        let mut imports = Vec::with_capacity(object.module.imports().len());
        for import in object.module.imports() {
            let external = if import.module == self.abi.module {
                let name = self.export_name(&import.name);
                self.exe.export(store, &name).ok().flatten().ok_or_else(|| not_linkable(&name))?
            } else {
                let mut kernel_block = self.registers.first().copied();
                resolve_static_import(linker, store, import, memory, &mut kernel_block)?
            };
            imports.push(external);
        }
        let instance = instantiate_in_store(store, &object.module, &imports)?;
        // Where the object is and where its code starts are the same for every thread.
        let name = self.export_name(self.abi.bias);
        let bias = global_of(store, instance, &name).ok_or_else(|| not_linkable(&name))?;
        bias.set(store, Val::I64(object.bias.cast_signed())).map_err(KernelBug::Engine)?;
        object.base_pc = global_of(store, instance, &self.export_name(self.abi.base_pc))
            .and_then(|g| g.get(store).ok()?.i64())
            .map(i64::cast_unsigned);
        let entries = self.entries_of(store, instance)?;

        let overlaps = |other: &BoundObject| {
            let mut pairs = other.code.iter().flat_map(|a| object.code.iter().map(move |b| (a, b)));
            pairs.any(|(a, b)| a.0 < b.1 && b.0 < a.1)
        };
        let (stale, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.objects).into_iter().partition(overlaps);
        self.objects = kept;
        for gone in stale {
            self.fill(store, &gone.code, None)?;
        }
        self.fill(store, &object.code, Some(entries))?;
        self.objects.push(object);
        self.publish_code(store);
        Ok(())
    }

    pub(crate) fn snapshot(&self, store: &Store) -> ElfLinkSnapshot {
        let generated = elf_of(store, |elf| elf.code().slots().collect());
        ElfLinkSnapshot {
            arch: self.arch,
            exe_code: self.exe_code.clone(),
            objects: self.objects.clone(),
            generated: generated.unwrap_or_default(),
        }
    }

    /// The parent's bindings, made again over `exe`, the child's instance of the executable.
    pub(crate) fn restore(
        snapshot: &ElfLinkSnapshot,
        linker: &Linker,
        store: &mut Store,
        memory: Memory,
        exe: Instance,
        kernel_block: Option<Global>,
    ) -> VmResult<Self> {
        let mut linked = Self::new(store, snapshot.arch, exe, kernel_block, snapshot.exe_code.clone())?;
        for object in &snapshot.objects {
            linked.bind(linker, store, memory, object.clone())?;
        }
        crate::elf_dyn::cover_slots(store, snapshot.generated.iter().copied());
        Ok(linked)
    }

    /// The modules bound into the process, for naming the frames of a backtrace.
    pub(crate) fn objects(&self) -> &[BoundObject] {
        &self.objects
    }

    pub(crate) const fn exe(&self) -> Instance {
        self.exe
    }

    /// Sets register `global` as the first thread of the process is to find it: on the
    /// store's own thread, which that thread starts as a copy of.
    pub(crate) fn set_register(&self, store: &mut Store, global: u32, value: u64) -> VmResult<()> {
        let register = *self.registers.get(index(global)).ok_or_else(|| not_linkable("a register"))?;
        store.set_global(register, Val::I64(value.cast_signed())).map_err(KernelBug::Engine)?;
        Ok(())
    }

    /// [`Self::set_register`] for the program counter.
    pub(crate) fn set_pc(&self, store: &mut Store, pc: u64) -> VmResult<()> {
        self.set_register(store, self.abi.pc, pc)
    }

    /// Gives `thread`, which has not run yet, the registers a thread starts with: its stack,
    /// its kernel block, no reservation, and a page of vector state if one is spare. The
    /// rest are what the executable's globals start as; the module takes its creator's
    /// registers itself, from where `thread_clone` was given them.
    pub(crate) fn prepare_thread(&mut self, thread: &Thread, stack: u64, kernel_block: u64) -> VmResult<()> {
        let vstate = self.spare_vstate.pop().unwrap_or(0);
        for (global, value) in
            [(0, kernel_block), (self.abi.sp, stack), (self.abi.reserved_addr, u64::MAX), (self.abi.vstate, vstate)]
        {
            let register = *self.registers.get(index(global)).ok_or_else(|| not_linkable("a register"))?;
            thread.set_global(register, Val::I64(value.cast_signed())).map_err(KernelBug::Engine)?;
        }
        Ok(())
    }

    /// Takes what `thread`, which is ending, leaves for others: its page of vector state.
    pub(crate) fn forget_thread(&mut self, thread: &Thread) {
        let vstate = self.registers.get(index(self.abi.vstate)).and_then(|&register| thread.global(register).ok());
        let page = vstate.and_then(|page| page.i64()).map(i64::cast_unsigned);
        self.spare_vstate.extend(page.filter(|&page| page != 0));
    }
}
