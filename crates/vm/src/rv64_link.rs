//! A dynamically linked `linux/riscv64` process: one address space of translated code from
//! several files (`docs/arch.md` §8.14, `docs/abi.md` §16.10).
//!
//! The program's own dynamic linker does the linking, as on Linux: it maps each library,
//! relocates it and resolves its symbols, all by reading and writing memory. What is left for
//! the VM is the code. A file's code was translated ahead of time into a module of its own
//! ([`crate::rv64::compile_object`]), cached like any module and so shared by every program
//! that maps the file. [`Rv64Link`] is what makes the modules of one process one program:
//!
//! - **One register file.** The executable's instance defines the registers as globals and
//!   every object's instance imports them, so a call from one module into another passes its
//!   arguments where they already are.
//! - **A directory.** A table of the executable with a slot for each 64 KiB of the address
//!   space, holding the entry of the module whose code is mapped there. A jump to an address
//!   outside the module it is in goes through it. [`Rv64Link::bind`] fills it when the
//!   linker maps a file's code ([`load::map_code`]).
//! - **One set of instances.** The threads of the process share them, unlike the threads of a
//!   statically linked executable, each of which has an instance to itself. The registers are
//!   therefore swapped when another thread runs ([`Rv64Link::activate`]), and only then.

#![forbid(unsafe_code)]

pub(crate) mod load;

use std::collections::BTreeMap;

use wasmos_rv64_aot::{DIRECTORY_SHIFT, link};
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
    /// What the module's `rv64.bias` holds: where the file is loaded, less where it was
    /// translated for.
    pub(crate) bias: u64,
    /// The address ranges of its code, as loaded.
    pub(crate) code: Vec<(u64, u64)>,
}

/// What a `fork` child needs to be the same program: the parent's bindings, made again in the
/// child's `Store`.
#[derive(Clone)]
pub(crate) struct Rv64LinkSnapshot {
    exe_code: Vec<(u64, u64)>,
    objects: Vec<BoundObject>,
}

pub(crate) struct Rv64Link {
    exe: Instance,
    /// Global `i` of the executable, for each `i` below the end of the register file: the
    /// kernel block pointer and the registers.
    registers: Vec<Global>,
    directory: Table,
    exe_code: Vec<(u64, u64)>,
    objects: Vec<BoundObject>,
    /// The thread whose registers the globals hold.
    loaded: Option<i32>,
    /// The registers of every other thread.
    saved: BTreeMap<i32, Vec<u64>>,
    /// The registers a thread being created starts with, until it has a thread id.
    starting: Option<Vec<u64>>,
    /// Vector-state pages of threads that have exited. The next thread to start is handed
    /// one and unmaps it, as a thread of a statically linked executable does with the page its
    /// instance was left with (`wasmos_rv64_aot`, `lower::thread`).
    spare_vstate: Vec<u64>,
}

fn export_name(name: &str) -> String {
    format!("{}.{name}", link::MODULE)
}

fn not_linkable(what: &str) -> GuestFault {
    GuestFault::enoexec(format!("a translated module lacks `{what}`"))
}

fn index(global: u32) -> usize {
    usize::try_from(global).unwrap_or(usize::MAX)
}

impl Rv64Link {
    /// Takes the executable's side of the linking from its instance. `exe_code` is where its
    /// own code is.
    pub(crate) fn new(
        store: &mut Store<StoreData>,
        exe: Instance,
        kernel_block: Option<Global>,
        exe_code: Vec<(u64, u64)>,
    ) -> VmResult<Self> {
        let mut registers = vec![kernel_block.ok_or_else(|| not_linkable("__kernel_block"))?];
        for global in link::REGISTERS {
            let name = export_name(&link::register_name(global));
            registers.push(exe.get_global(&mut *store, &name).ok_or_else(|| not_linkable(&name))?);
        }
        let name = export_name(link::DIRECTORY);
        let directory = exe.get_table(&mut *store, &name).ok_or_else(|| not_linkable(&name))?;
        let linked = Self {
            exe,
            registers,
            directory,
            exe_code,
            objects: Vec::new(),
            loaded: None,
            saved: BTreeMap::new(),
            starting: None,
            spare_vstate: Vec::new(),
        };
        let arrive = linked.arrive_of(store, exe)?;
        linked.fill(store, &linked.exe_code.clone(), Some(arrive))?;
        Ok(linked)
    }

    fn arrive_of(&self, store: &mut Store<StoreData>, instance: Instance) -> VmResult<Func> {
        let name = export_name(link::ARRIVE);
        Ok(instance.get_func(store, &name).ok_or_else(|| not_linkable(&name))?)
    }

    /// Points the directory's slots for `code` at `entry`, or at nothing.
    fn fill(&self, store: &mut Store<StoreData>, code: &[(u64, u64)], entry: Option<Func>) -> VmResult<()> {
        for &(start, end) in code.iter().filter(|(start, end)| start < end) {
            let (first, last) = (start >> DIRECTORY_SHIFT, end.saturating_sub(1) >> DIRECTORY_SHIFT);
            let size = self.directory.size(&*store);
            if last >= size {
                let more = last.saturating_sub(size).saturating_add(1);
                self.directory
                    .grow(&mut *store, more, Ref::Func(None))
                    .map_err(|_| GuestFault::oom("the code directory of a process could not grow"))?;
            }
            for slot in first..=last {
                self.directory.set(&mut *store, slot, Ref::Func(entry)).map_err(classify_resource_error)?;
            }
        }
        Ok(())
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
        object: BoundObject,
    ) -> VmResult<()> {
        let mut imports = Vec::with_capacity(object.module.imports().len());
        for import in object.module.imports() {
            let external = if import.module() == link::MODULE {
                let name = export_name(import.name());
                self.exe.get_export(&mut *store, &name).ok_or_else(|| not_linkable(&name))?
            } else {
                let mut kernel_block = self.registers.first().copied();
                resolve_static_import(linker, store, &import, memory, &mut kernel_block)?
            };
            imports.push(external);
        }
        let instance = instantiate_in_store(store, &object.module, &imports).await?;
        let name = export_name(link::BIAS);
        let bias = instance.get_global(&mut *store, &name).ok_or_else(|| not_linkable(&name))?;
        bias.set(&mut *store, Val::I64(object.bias.cast_signed())).map_err(KernelBug::Engine)?;
        let arrive = self.arrive_of(store, instance)?;

        let overlaps = |other: &BoundObject| {
            let mut pairs = other.code.iter().flat_map(|a| object.code.iter().map(move |b| (a, b)));
            pairs.any(|(a, b)| a.0 < b.1 && b.0 < a.1)
        };
        let (stale, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.objects).into_iter().partition(overlaps);
        self.objects = kept;
        for gone in stale {
            self.fill(store, &gone.code, None)?;
        }
        self.fill(store, &object.code, Some(arrive))?;
        self.objects.push(object);
        Ok(())
    }

    pub(crate) fn snapshot(&self) -> Rv64LinkSnapshot {
        Rv64LinkSnapshot { exe_code: self.exe_code.clone(), objects: self.objects.clone() }
    }

    /// The parent's bindings, made again over `exe`, the child's instance of the executable.
    pub(crate) async fn restore(
        snapshot: &Rv64LinkSnapshot,
        linker: &Linker<StoreData>,
        store: &mut Store<StoreData>,
        memory: Memory,
        exe: Instance,
        kernel_block: Option<Global>,
    ) -> VmResult<Self> {
        let mut linked = Self::new(store, exe, kernel_block, snapshot.exe_code.clone())?;
        for object in &snapshot.objects {
            linked.bind(linker, store, memory, object.clone()).await?;
        }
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

    fn read(&self, store: &mut Store<StoreData>) -> Vec<u64> {
        let bits = |value: Val| match value {
            Val::I64(value) => value.cast_unsigned(),
            Val::F64(bits) => bits,
            _ => 0,
        };
        self.registers.iter().map(|register| bits(register.get(&mut *store))).collect()
    }

    fn write(&self, store: &mut Store<StoreData>, values: &[u64]) -> Result<(), KernelBug> {
        for ((register, &value), global) in self.registers.iter().zip(values).zip(0_u32..) {
            let value = if link::is_float(global) { Val::F64(value) } else { Val::I64(value.cast_signed()) };
            register.set(&mut *store, value).map_err(KernelBug::Engine)?;
        }
        Ok(())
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
    /// rest itself, from the page its creator filled (`docs/abi.md` §16.8).
    pub(crate) fn prepare_thread(&mut self, stack: u64, kernel_block: u64) {
        self.abandon_starting();
        let mut registers = vec![0_u64; self.registers.len()];
        let mut set = |global: u32, value: u64| {
            if let Some(register) = registers.get_mut(index(global)) {
                *register = value;
            }
        };
        set(0, kernel_block);
        set(link::SP, stack);
        set(link::RESERVED_ADDR, u64::MAX);
        set(link::VSTATE, self.spare_vstate.pop().unwrap_or(0));
        self.starting = Some(registers);
    }

    fn abandon_starting(&mut self) {
        let vstate = self.starting.take().and_then(|registers| registers.get(index(link::VSTATE)).copied());
        self.spare_vstate.extend(vstate.filter(|&page| page != 0));
    }

    /// The thread prepared last is `tid`.
    pub(crate) fn adopt_thread(&mut self, tid: i32) {
        if let Some(registers) = self.starting.take() {
            self.saved.insert(tid, registers);
        }
    }

    /// Thread `tid` is gone. Its vector state, if it had any, is kept for the next thread to
    /// free.
    pub(crate) fn forget_thread(&mut self, store: &mut Store<StoreData>, tid: i32) {
        let registers = if self.loaded == Some(tid) {
            self.loaded = None;
            Some(self.read(store))
        } else {
            self.saved.remove(&tid)
        };
        let vstate = registers.and_then(|registers| registers.get(index(link::VSTATE)).copied());
        self.spare_vstate.extend(vstate.filter(|&page| page != 0));
    }
}
