//! A dynamically linked `linux/riscv64` or `linux/aarch64` process: one address space of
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
//! - **One set of instances.** The threads of the process share them, unlike the threads of a
//!   statically linked executable, each of which has an instance to itself. The registers are
//!   therefore swapped when another thread runs ([`ElfLink::activate`]), and only then.

#![forbid(unsafe_code)]

pub(crate) mod load;

use std::collections::BTreeMap;

use crate::dyn_code::{elf_of, with_code};
use crate::elf_dyn::{ElfDynamic, Frames};
use crate::elf_image::{DIRECTORY_SHIFT, ElfArch, LinkAbi, RegisterKind};
use wasmtime::{Func, Global, Instance, Linker, Memory, Module, Ref, Store, Table, Val};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_resource_error};
use crate::loader::resolve_static_import;
use crate::process_vm::instantiate_in_store;
use crate::state::StoreData;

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
    /// The thread whose registers the globals hold.
    loaded: Option<i32>,
    /// The registers of every other thread.
    saved: BTreeMap<i32, Vec<u128>>,
    /// The registers a thread being created starts with, until it has a thread id.
    starting: Option<Vec<u128>>,
    /// The pages threads that have exited kept register state in (`LinkAbi::vstate`). The
    /// next thread to start is handed one, as a thread of a statically linked executable is
    /// left one by the thread its instance ran before (`lower::thread` of either translator).
    spare_vstate: Vec<u64>,
}


/// Points slots `first..=last` of `table` at `entry`, growing it to have them.
fn fill_table(store: &mut Store<StoreData>, table: Table, first: u64, last: u64, entry: Option<Func>) -> VmResult<()> {
    let size = table.size(&*store);
    if last >= size {
        let more = last.saturating_sub(size).saturating_add(1);
        table
            .grow(&mut *store, more, Ref::Func(None))
            .map_err(|_| GuestFault::oom("the code directory of a process could not grow"))?;
    }
    for slot in first..=last {
        table.set(&mut *store, slot, Ref::Func(entry)).map_err(classify_resource_error)?;
    }
    Ok(())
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
        store: &mut Store<StoreData>,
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
            registers.push(exe.get_global(&mut *store, &name).ok_or_else(|| not_linkable(&name))?);
        }
        let name = export_name(abi.directory);
        let directory = exe.get_table(&mut *store, &name).ok_or_else(|| not_linkable(&name))?;
        let code_directory = exe.get_table(&mut *store, &export_name(abi.code_directory));
        let linked = Self {
            arch,
            abi,
            exe,
            registers,
            directory,
            code_directory,
            exe_code,
            objects: Vec::new(),
            loaded: None,
            saved: BTreeMap::new(),
            starting: None,
            spare_vstate: Vec::new(),
        };
        linked.runs_generated_code(store);
        let entries = linked.entries_of(store, exe)?;
        linked.fill(store, &linked.exe_code.clone(), Some(entries))?;
        linked.publish_code(store);
        Ok(linked)
    }

    /// Gives the process what runs code it generates at run time, where the instruction set
    /// has it: executable pages that are no module's code then run what they hold
    /// (`docs/arch.md` §8.16).
    fn runs_generated_code(&self, store: &mut Store<StoreData>) {
        let signal = self.abi.signal.and_then(|name| self.exe.get_func(&mut *store, &self.export_name(name)));
        let svc = self.abi.svc.and_then(|name| self.exe.get_global(&mut *store, &self.export_name(name)));
        let svc = svc.and_then(|global| global.get(&mut *store).i64()).map(i64::cast_unsigned);
        if let (Some(signal), Some(svc)) = (signal, svc) {
            let enter = crate::dyncall::bind_a64_elf(store);
            let registers = self.registers.clone().into();
            let elf = ElfDynamic::linked(self.directory, enter, Frames::Shared { signal, svc, registers });
            with_code(store, |code| code.set_elf(elf));
        }
    }

    fn export_name(&self, name: &str) -> String {
        format!("{}.{name}", self.abi.module)
    }

    pub(crate) const fn arch(&self) -> ElfArch {
        self.arch
    }

    /// What the directories hold for `instance`'s code: its `arrive`, and its `code` if it
    /// has code of its own instructions.
    fn entries_of(&self, store: &mut Store<StoreData>, instance: Instance) -> VmResult<(Func, Option<Func>)> {
        let name = self.export_name(self.abi.arrive);
        let arrive = instance.get_func(&mut *store, &name).ok_or_else(|| not_linkable(&name))?;
        Ok((arrive, instance.get_func(&mut *store, &self.export_name(self.abi.code))))
    }

    /// Points the directories' slots for `code` at `entries`, or at nothing. A slot left
    /// with nothing runs generated code again if executable pages were made there
    /// (`elf_dyn`); its code directory's slot holds nothing then, and a jump of a module's
    /// code there goes to compiled code, which finds that code.
    fn fill(&self, store: &mut Store<StoreData>, code: &[(u64, u64)], entries: Option<(Func, Option<Func>)>) -> VmResult<()> {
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
    fn publish_code(&self, store: &mut Store<StoreData>) {
        let objects = self.objects.iter().flat_map(|object| object.code.iter().copied());
        crate::elf_dyn::set_modules(store, self.exe_code.iter().copied().chain(objects));
    }

    /// Whether `module` is bound with `bias` already: a linker maps a file's code in more
    /// than one call.
    pub(crate) fn has(&self, module: &Module, bias: u64) -> bool {
        self.objects.iter().any(|object| object.bias == bias && Module::same(&object.module, module))
    }

    /// Makes `object`'s code part of the process: instantiates its module over the
    /// executable's registers and directory, tells it where it is loaded, and enters it in
    /// the directory. Code bound earlier at the same addresses was unmapped, and goes.
    pub(crate) async fn bind(
        &mut self,
        linker: &Linker<StoreData>,
        store: &mut Store<StoreData>,
        memory: Memory,
        mut object: BoundObject,
    ) -> VmResult<()> {
        let mut imports = Vec::with_capacity(object.module.imports().len());
        for import in object.module.imports() {
            let external = if import.module() == self.abi.module {
                let name = self.export_name(import.name());
                self.exe.get_export(&mut *store, &name).ok_or_else(|| not_linkable(&name))?
            } else {
                let mut kernel_block = self.registers.first().copied();
                resolve_static_import(linker, store, &import, memory, &mut kernel_block)?
            };
            imports.push(external);
        }
        let instance = instantiate_in_store(store, &object.module, &imports).await?;
        let name = self.export_name(self.abi.bias);
        let bias = instance.get_global(&mut *store, &name).ok_or_else(|| not_linkable(&name))?;
        bias.set(&mut *store, Val::I64(object.bias.cast_signed())).map_err(KernelBug::Engine)?;
        object.base_pc = instance
            .get_global(&mut *store, &self.export_name(self.abi.base_pc))
            .and_then(|g| g.get(&mut *store).i64())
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

    pub(crate) fn snapshot(&self, store: &Store<StoreData>) -> ElfLinkSnapshot {
        let generated = elf_of(store).map(|elf| elf.code().slots().collect());
        ElfLinkSnapshot {
            arch: self.arch,
            exe_code: self.exe_code.clone(),
            objects: self.objects.clone(),
            generated: generated.unwrap_or_default(),
        }
    }

    /// The parent's bindings, made again over `exe`, the child's instance of the executable.
    pub(crate) async fn restore(
        snapshot: &ElfLinkSnapshot,
        linker: &Linker<StoreData>,
        store: &mut Store<StoreData>,
        memory: Memory,
        exe: Instance,
        kernel_block: Option<Global>,
    ) -> VmResult<Self> {
        let mut linked = Self::new(store, snapshot.arch, exe, kernel_block, snapshot.exe_code.clone())?;
        for object in &snapshot.objects {
            linked.bind(linker, store, memory, object.clone()).await?;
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

    /// Sets one register of the thread the globals hold.
    pub(crate) fn set_register(&self, store: &mut Store<StoreData>, global: u32, value: u64) -> VmResult<()> {
        let register = self.registers.get(index(global)).ok_or_else(|| not_linkable("a register"))?;
        register.set(store, Val::I64(value.cast_signed())).map_err(KernelBug::Engine)?;
        Ok(())
    }

    fn read(&self, store: &mut Store<StoreData>) -> Vec<u128> {
        self.registers.iter().map(|register| RegisterKind::bits(&register.get(&mut *store))).collect()
    }

    fn write(&self, store: &mut Store<StoreData>, values: &[u128]) -> Result<(), KernelBug> {
        for ((register, &value), global) in self.registers.iter().zip(values).zip(0_u32..) {
            let value = (self.abi.register_kind)(global).val(value);
            register.set(&mut *store, value).map_err(KernelBug::Engine)?;
        }
        Ok(())
    }

    /// Where the process starts: the entry of its dynamic linker.
    pub(crate) fn set_pc(&self, store: &mut Store<StoreData>, pc: u64) -> VmResult<()> {
        self.set_register(store, self.abi.pc, pc)
    }

    /// Before thread `tid` runs: makes the globals hold its registers. Nothing to do while
    /// the same thread keeps running, which in a process with one thread is always.
    pub(crate) fn activate(&mut self, store: &mut Store<StoreData>, tid: i32) -> Result<(), KernelBug> {
        if self.loaded == Some(tid) {
            return Ok(());
        }
        // A thread without saved registers is the first of its process: it starts with what
        // the globals were set up with.
        if let Some(incoming) = self.saved.remove(&tid) {
            if let Some(outgoing) = self.loaded {
                let registers = self.read(store);
                self.saved.insert(outgoing, registers);
            }
            self.write(store, &incoming)?;
        }
        self.loaded = Some(tid);
        Ok(())
    }

    /// The registers a new thread starts with: its stack and its kernel block. It loads the
    /// rest itself, from the page its creator filled (`docs/abi.md` §16.8, §18.8).
    pub(crate) fn prepare_thread(&mut self, stack: u64, kernel_block: u64) {
        self.abandon_starting();
        let mut registers = vec![0_u128; self.registers.len()];
        let mut set = |global: u32, value: u64| {
            if let Some(register) = registers.get_mut(index(global)) {
                *register = u128::from(value);
            }
        };
        set(0, kernel_block);
        set(self.abi.sp, stack);
        set(self.abi.reserved_addr, u64::MAX);
        set(self.abi.vstate, self.spare_vstate.pop().unwrap_or(0));
        self.starting = Some(registers);
    }

    fn abandon_starting(&mut self) {
        let registers = self.starting.take();
        self.keep_vstate(registers);
    }

    fn keep_vstate(&mut self, registers: Option<Vec<u128>>) {
        let vstate = registers.and_then(|registers| registers.get(index(self.abi.vstate)).copied());
        self.spare_vstate.extend(vstate.and_then(|page| u64::try_from(page).ok()).filter(|&page| page != 0));
    }

    /// The thread prepared last is `tid`.
    pub(crate) fn adopt_thread(&mut self, tid: i32) {
        if let Some(registers) = self.starting.take() {
            self.saved.insert(tid, registers);
        }
    }

    /// Thread `tid` is gone. Its page of register state, if it had one, is kept for the next
    /// thread.
    pub(crate) fn forget_thread(&mut self, store: &mut Store<StoreData>, tid: i32) {
        let registers = if self.loaded == Some(tid) {
            self.loaded = None;
            Some(self.read(store))
        } else {
            self.saved.remove(&tid)
        };
        self.keep_vstate(registers);
    }
}
