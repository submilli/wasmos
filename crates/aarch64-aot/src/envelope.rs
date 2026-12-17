//! The code-free Wasm binary that describes a translated module to the engine.
//!
//! A compiled module is more than native code: the engine instantiates it from a record of its
//! types, imports, exports, memories, tables, globals and segments. This file writes that
//! record in the one format the engine's own parser reads, so nothing about a module's shape
//! has to be hand-built inside the engine. No guest instruction is ever expressed as Wasm:
//! every function body here is a three-byte placeholder that the compiler never reads, because
//! the bodies come from `lower` as Cranelift IR.
//!
//! What it describes is an ABI v2 module (`docs/abi.md` §18), which is why the kernel loads it
//! without knowing where it came from.

use std::borrow::Cow;
use std::collections::BTreeMap;

use wasm_encoder::{
    CodeSection, ConstExpr, CustomSection, DataCountSection, DataSection, ElementSection, Elements,
    EntityType, ExportKind, ExportSection, Function, FunctionSection, GlobalSection, GlobalType,
    ImportSection, Instruction, MemoryType, Module, NameMap, NameSection, RefType, TableSection,
    TableType, TypeSection, ValType,
};
use wasmos_abi::syscalls::{self, SyscallSpec, WasmScalar};
use wasmos_abi::{
    TargetHeader, EXPORT_THREAD_START, SUBMILLI_A64_EXEC_IMPORT, SUBMILLI_A64_GENERATED_IMPORT,
    SUBMILLI_A64_RESUME_IMPORT, SUBMILLI_MODULE, TARGET_ABI_MAJOR, TARGET_ABI_MINOR, TARGET_PROFILE_WASM64_MUSL,
    TARGET_SECTION_NAME,
};

use crate::elf::Kind;
use crate::link;
use crate::lower::{Layout, SignalLayout, SyscallImport, ThreadLayout};
use crate::native::{Funcs, Helper};
use crate::program::Program;
use crate::tables::{self, Tables};

/// The kernel's page size (`docs/abi.md` §3).
pub const PAGE: u64 = 0x1_0000;
/// Stack given to the main thread. It sits above the image, with one inaccessible page below.
pub const STACK_BYTES: u64 = 8 << 20;

const TYPE_GUEST: u32 = 0;
const TYPE_START: u32 = 1;
const TYPE_ENTER: u32 = 2;
/// `() -> i64`.
const TYPE_STATE: u32 = 3;
/// Syscall import types follow, one per distinct parameter list.
const FIRST_SYSCALL_TYPE: u32 = 4;

/// `linux.SYS__syscall`: a syscall whose number is only known at run time (`docs/abi.md` §5.3).
const FALLBACK_IMPORT: &str = "SYS__syscall";
/// Registers an `svc` passes arguments in: `x0`..`x5`.
const MAX_SYSCALL_ARGS: usize = 6;
/// `linux.SYS_sigdeliver`: takes the next signal a handler is waiting for (`docs/abi.md` §10.3).
const SIGDELIVER_IMPORT: &str = "SYS_sigdeliver";
/// `linux.SYS_sigfault`: raises a fault for a handler (`docs/abi.md` §5.3).
const SIGFAULT_IMPORT: &str = "SYS_sigfault";
/// `linux.SYS_thread_clone`: makes a thread (`docs/abi.md` §7.1).
const THREAD_CLONE_IMPORT: &str = "SYS_thread_clone";
/// Defined index of `__a64_resume` among the module's defined functions (`compile`).
pub const RESUME_DEFINED_FUNC: u32 = 10;
/// Defined functions before the first guest function: `_start`, `__a64_enter`, the unknown
/// target, the two that deliver signals (`lower::signal`), the two that make and start a
/// thread (`lower::thread`), `__a64_route` and `__a64_arrive` (`lower::indirect`),
/// `__a64_state` (`lower::slow`), `__a64_resume` (`lower::fault`), and `__a64_svc`
/// (`lower::syscall`).
pub const SYNTHETIC_FUNCS: u32 = 12;
/// Defined index of `__a64_svc`.
const SVC_DEFINED_FUNC: u32 = 11;

/// What kind of module a file becomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flavor {
    /// A statically linked executable: the only code of its process.
    Static,
    /// An executable that names a dynamic linker.
    Dynamic,
    /// What a dynamic linker maps, the linker itself included.
    Object,
}

fn register_type(index: u32) -> GlobalType {
    let val_type = if link::is_vector(index) { ValType::V128 } else { ValType::I64 };
    GlobalType { val_type, mutable: true, shared: false }
}

/// The directory's type: it grows as the process maps code higher up.
const DIRECTORY_TYPE: TableType =
    TableType { element_type: RefType::FUNCREF, table64: true, minimum: 0, maximum: None, shared: false };
/// Largest passive data segment; a longer run of file bytes is split.
const MAX_DATA_SEGMENT: usize = 1 << 30;

/// The header every translated module carries (`docs/abi.md` §2.3). `FORK_INSTRUMENTED` is
/// true of all of them: any `svc` can unwind the stack and `_start` can rewind it.
pub const TARGET_HEADER: TargetHeader = TargetHeader {
    major: TARGET_ABI_MAJOR,
    minor: TARGET_ABI_MINOR,
    profile: TARGET_PROFILE_WASM64_MUSL,
    flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
};

pub struct Envelope {
    pub wasm: Vec<u8>,
    pub layout: Layout,
    /// Address and length of each passive data segment, in segment order.
    pub segments: Vec<(u64, u32)>,
}

/// The `linux.*` function imports a program needs, in function-index order.
struct SyscallImports {
    specs: Vec<&'static SyscallSpec>,
    typed_svcs: BTreeMap<u64, SyscallImport>,
    fallback_func: Option<u32>,
    mprotect: Option<SyscallImport>,
    clock_gettime: Option<SyscallImport>,
    sigdeliver: Option<u32>,
    sigfault: Option<u32>,
    rt_sigreturn: Option<SyscallImport>,
    mmap: Option<SyscallImport>,
    munmap: Option<SyscallImport>,
    madvise: Option<SyscallImport>,
    thread_clone: Option<u32>,
}

fn typed_spec(number: u32) -> Option<&'static SyscallSpec> {
    syscalls::lookup_by_nr(number).filter(|spec| spec.params.len() <= MAX_SYSCALL_ARGS)
}

fn syscall_imports(program: &Program) -> SyscallImports {
    let sites = program.syscall_sites();
    // Function indices follow the syscall numbers, so the same program always gets the same
    // module. `_start` needs `mprotect` whatever the program calls, signal delivery its two
    // calls, a new thread a page for its registers, and the counter registers the clock.
    let always = [
        syscalls::nr::CLOCK_GETTIME,
        syscalls::nr::MPROTECT,
        syscalls::nr::RT_SIGRETURN,
        syscalls::nr::MMAP,
        syscalls::nr::MUNMAP,
        syscalls::nr::MADVISE,
    ];
    let mut numbers: Vec<u32> = sites.values().flatten().copied().chain(always).collect();
    numbers.sort_unstable();
    numbers.dedup();
    let mut specs = Vec::new();
    let mut imports: BTreeMap<u32, SyscallImport> = BTreeMap::new();
    for number in numbers {
        if let Some(spec) = typed_spec(number) {
            let import =
                SyscallImport { number, func: specs.len() as u32, params: spec.params, may_fork: spec.is_process_fork };
            imports.insert(number, import);
            specs.push(spec);
        }
    }
    let typed_svcs: BTreeMap<u64, SyscallImport> = sites
        .iter()
        .filter_map(|(&pc, &number)| Some((pc, *imports.get(&number?)?)))
        .collect();
    // Every `svc` checks its number at run time and needs somewhere to go when it differs.
    let mut by_name = |name: &str| {
        syscalls::lookup_by_import_name(name).map(|spec| {
            specs.push(spec);
            (specs.len() as u32).saturating_sub(1)
        })
    };
    let fallback_func = by_name(FALLBACK_IMPORT);
    let sigdeliver = by_name(SIGDELIVER_IMPORT);
    let sigfault = by_name(SIGFAULT_IMPORT);
    let thread_clone = by_name(THREAD_CLONE_IMPORT);
    SyscallImports {
        specs,
        typed_svcs,
        fallback_func,
        mprotect: imports.get(&syscalls::nr::MPROTECT).copied(),
        clock_gettime: imports.get(&syscalls::nr::CLOCK_GETTIME).copied(),
        sigdeliver,
        sigfault,
        rt_sigreturn: imports.get(&syscalls::nr::RT_SIGRETURN).copied(),
        mmap: imports.get(&syscalls::nr::MMAP).copied(),
        munmap: imports.get(&syscalls::nr::MUNMAP).copied(),
        madvise: imports.get(&syscalls::nr::MADVISE).copied(),
        thread_clone,
    }
}

/// `native`: the module also gets the functions of its native code (`crate::native`).
pub fn build(program: &Program, tables: &Tables, native: bool) -> Envelope {
    let image = &program.image;
    let flavor = match image.kind {
        Kind::Object => Flavor::Object,
        Kind::Executable if image.interp.is_some() || image.linker => Flavor::Dynamic,
        Kind::Executable => Flavor::Static,
    };
    let own_tables = tables.spans.len() as u32;
    let (first_table, directory) = match flavor {
        Flavor::Static => (0, None),
        Flavor::Dynamic => (0, Some(own_tables)),
        Flavor::Object => (1, Some(0)),
    };
    let (_, text_end) = image.text_span();
    // Above the image: a guard page, then the stack. `mem_end` is bounded by the loader, so
    // none of this can overflow.
    let stack_guard = image.mem_end.div_ceil(PAGE).saturating_mul(PAGE);
    let stack_top = stack_guard.saturating_add(PAGE).saturating_add(STACK_BYTES);

    let linux = syscall_imports(program);
    // Function indices: `linux.*` imports, `submilli.__a64_exec`, `submilli.__a64_resume`,
    // `submilli.__a64_generated`, then the synthetic functions, guest functions, twins, and
    // native functions.
    let func_exec = linux.specs.len() as u32;
    let func_resume_import = func_exec.saturating_add(1);
    let func_generated_import = func_resume_import.saturating_add(1);
    let func_start = func_generated_import.saturating_add(1);
    let func_enter = func_start.saturating_add(1);
    let func_unknown = func_start.saturating_add(2);
    let func_signal = func_start.saturating_add(3);
    let func_sigreturn = func_start.saturating_add(4);
    let func_thread_clone = func_start.saturating_add(5);
    let func_thread_start = func_start.saturating_add(6);
    let func_route = func_start.saturating_add(7);
    let func_arrive = func_start.saturating_add(8);
    let func_state = func_start.saturating_add(9);
    let func_resume = func_start.saturating_add(RESUME_DEFINED_FUNC);
    let func_svc = func_start.saturating_add(SVC_DEFINED_FUNC);
    let first_guest = func_start.saturating_add(SYNTHETIC_FUNCS);
    let first_twin = first_guest.saturating_add(program.functions.len() as u32);
    let native = native.then(|| Funcs { first: first_twin.saturating_add(program.twins.len() as u32) });
    let mut layout = Layout {
        typed_svcs: linux.typed_svcs,
        fallback_func: linux.fallback_func,
        enter_func: func_enter,
        unknown_func: func_unknown,
        first_guest_func: first_guest,
        first_twin_func: first_twin,
        guest_type: TYPE_GUEST,
        tables: tables.spans.clone(),
        first_table,
        directory,
        route_func: func_route,
        svc_addr: if flavor == Flavor::Object { 0 } else { tables.svc_addr },
        bias_global: (flavor == Flavor::Object).then_some(Layout::BIAS),
        interp: image.interp.is_some(),
        entry: image.entry,
        srcloc_bias: None,
        load_bias: image.bias,
        phdr: image.phdr,
        stack_guard,
        mprotect: linux.mprotect,
        clock_gettime: linux.clock_gettime,
        signals: SignalLayout {
            sigdeliver: linux.sigdeliver,
            sigfault: linux.sigfault,
            rt_sigreturn: linux.rt_sigreturn,
            deliver_func: func_signal,
            return_func: func_sigreturn,
            return_addr: tables.return_addr,
            return_addr_global: (flavor == Flavor::Object).then_some(Layout::SIGRETURN),
        },
        threads: ThreadLayout {
            thread_clone: linux.thread_clone,
            mmap: linux.mmap,
            munmap: linux.munmap,
            madvise: linux.madvise,
            clone_func: func_thread_clone,
        },
        exec_func: func_exec,
        resume_import: func_resume_import,
        generated_import: func_generated_import,
        resume_func: func_resume,
        state_func: func_state,
        native,
    };

    let mut types = TypeSection::new();
    types.ty().function([ValType::I64], [ValType::I64]);
    types.ty().function([], []);
    types.ty().function([ValType::I64], []);
    types.ty().function([], [ValType::I64]);
    let mut signatures: Vec<&'static [WasmScalar]> = Vec::new();
    let mut imports = ImportSection::new();
    imports.import(
        "submilli",
        "memory",
        // An object is mapped into a process that has its memory already.
        MemoryType {
            minimum: if flavor == Flavor::Object { 0 } else { stack_top / PAGE },
            maximum: None,
            memory64: true,
            shared: false,
            page_size_log2: None,
        },
    );
    imports.import(
        "submilli",
        "__kernel_block",
        EntityType::Global(GlobalType { val_type: ValType::I64, mutable: true, shared: false }),
    );
    if flavor == Flavor::Object {
        // The register file is the executable's, and so are the directory and the address a
        // handler returns to. The indices are the ones an executable's own globals have.
        for index in Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END {
            imports.import(link::MODULE, &link::register_name(index), EntityType::Global(register_type(index)));
        }
        imports.import(
            link::MODULE,
            link::SIGRETURN,
            EntityType::Global(GlobalType { val_type: ValType::I64, mutable: false, shared: false }),
        );
        imports.import(link::MODULE, link::DIRECTORY, EntityType::Table(DIRECTORY_TYPE));
    }
    for spec in &linux.specs {
        let index = signatures.iter().position(|params| *params == spec.params).unwrap_or_else(|| {
            let params = spec.params.iter().map(|param| match param {
                WasmScalar::I32 => ValType::I32,
                WasmScalar::I64 => ValType::I64,
            });
            types.ty().function(params, [ValType::I64]);
            signatures.push(spec.params);
            signatures.len().saturating_sub(1)
        });
        let ty = FIRST_SYSCALL_TYPE.saturating_add(index as u32);
        imports.import(syscalls::LINUX_MODULE, spec.import_name, EntityType::Function(ty));
    }
    // `(state, word, x1, x2) -> result` (`lower::slow`) and `(pc) -> next_pc` (`lower::fault`).
    let exec_type = FIRST_SYSCALL_TYPE.saturating_add(signatures.len() as u32);
    types.ty().function([ValType::I64, ValType::I32, ValType::I64, ValType::I64], [ValType::I64]);
    imports.import(SUBMILLI_MODULE, SUBMILLI_A64_EXEC_IMPORT, EntityType::Function(exec_type));
    imports.import(SUBMILLI_MODULE, SUBMILLI_A64_RESUME_IMPORT, EntityType::Function(TYPE_GUEST));
    imports.import(SUBMILLI_MODULE, SUBMILLI_A64_GENERATED_IMPORT, EntityType::Function(TYPE_GUEST));

    let guest_funcs = program.functions.len().saturating_add(program.twins.len());
    let mut functions = FunctionSection::new();
    functions.function(TYPE_START).function(TYPE_ENTER).function(TYPE_GUEST);
    functions.function(TYPE_GUEST).function(TYPE_GUEST).function(TYPE_GUEST);
    functions.function(TYPE_ENTER).function(TYPE_GUEST).function(TYPE_GUEST).function(TYPE_STATE).function(TYPE_GUEST);
    functions.function(TYPE_GUEST);
    for _ in 0..guest_funcs {
        functions.function(TYPE_GUEST);
    }
    let native_funcs = if native.is_some() { Funcs::COUNT } else { 0 };
    if let Some(funcs) = native {
        // `(pc, extra) -> pc`, for fault and trap helpers: the type after `exec_type`.
        types.ty().function([ValType::I64, ValType::I64], [ValType::I64]);
        for func in funcs.first..funcs.first.saturating_add(Funcs::COUNT) {
            functions.function(if [funcs.compiled(Helper::Fault), funcs.compiled(Helper::Trap)].contains(&func) { exec_type.saturating_add(1) } else { TYPE_GUEST });
        }
    }

    let mut table_section = TableSection::new();
    for span in &tables.spans {
        table_section.table(TableType {
            element_type: RefType::FUNCREF,
            table64: true,
            minimum: span.slots,
            maximum: Some(span.slots),
            shared: false,
        });
    }
    if flavor == Flavor::Dynamic {
        table_section.table(DIRECTORY_TYPE);
    }

    // The register file. Only `sp` starts non-zero. An object has the executable's.
    let mut globals = GlobalSection::new();
    let registers = if flavor == Flavor::Object { 0..0 } else { Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END };
    for index in registers {
        let ty = register_type(index);
        let init = if ty.val_type == ValType::V128 {
            ConstExpr::v128_const(0)
        } else if index == Layout::SP {
            ConstExpr::i64_const(stack_top as i64)
        } else if index == Layout::RESERVED_ADDR {
            ConstExpr::i64_const(-1)
        } else {
            ConstExpr::i64_const(0)
        };
        globals.global(ty, &init);
    }
    let constant = GlobalType { val_type: ValType::I64, mutable: false, shared: false };
    // An executable's last global: the address of its `svc` slot, for the host (`link::SVC`).
    let svc_global = match flavor {
        Flavor::Static => Some(Layout::GLOBAL_END),
        Flavor::Dynamic => {
            globals.global(constant, &ConstExpr::i64_const(tables.return_addr as i64));
            Some(Layout::SIGRETURN.saturating_add(1))
        }
        Flavor::Object => {
            let ty = GlobalType { val_type: ValType::I64, mutable: true, shared: false };
            globals.global(ty, &ConstExpr::i64_const(0));
            None
        }
    };
    if svc_global.is_some() {
        globals.global(constant, &ConstExpr::i64_const(tables.svc_addr as i64));
    }

    // The names the kernel looks for on a static image, plus the whole register file: `fork`
    // copies a process's exported mutable globals, and these are its registers.
    let mut exports = ExportSection::new();
    let linked = |name: &str| format!("{}.{name}", link::MODULE);
    if flavor != Flavor::Object {
        exports.export("_start", ExportKind::Func, func_start);
        exports.export(EXPORT_THREAD_START, ExportKind::Func, func_thread_start);
        exports.export("__stack_pointer", ExportKind::Global, Layout::SP);
        exports.export("__tls_base", ExportKind::Global, Layout::TPIDR);
        for index in Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END {
            exports.export(&linked(&link::register_name(index)), ExportKind::Global, index);
        }
    }
    if let Some(global) = svc_global {
        exports.export(&linked(link::SVC), ExportKind::Global, global);
    }
    // What the modules of a dynamically linked process are bound to each other by, and what
    // delivers a signal to generated code (`docs/abi.md` §18.12).
    match flavor {
        Flavor::Static => {
            exports.export(&linked(link::SIGNAL), ExportKind::Func, func_signal);
        }
        Flavor::Dynamic => {
            exports.export(&linked(link::SIGRETURN), ExportKind::Global, Layout::SIGRETURN);
            exports.export(&linked(link::SIGNAL), ExportKind::Func, func_signal);
            exports.export(&linked(link::DIRECTORY), ExportKind::Table, own_tables);
            exports.export(&linked(link::ARRIVE), ExportKind::Func, func_arrive);
        }
        Flavor::Object => {
            exports.export(&linked(link::BIAS), ExportKind::Global, Layout::BIAS);
            exports.export(&linked(link::ARRIVE), ExportKind::Func, func_arrive);
        }
    }

    // What each slot holds is decided in `tables`. The slots between two pieces of code stay
    // null, so a jump there faults.
    let mut elements = ElementSection::new();
    for (table, &span) in (first_table..).zip(&tables.spans) {
        for (first, mut funcs) in tables::contents(span, &program.functions) {
            for func in &mut funcs {
                *func = first_guest.saturating_add(*func);
            }
            let offset = ConstExpr::i64_const(first as i64);
            elements.active(Some(table), &offset, Elements::Functions(Cow::Owned(funcs)));
        }
    }
    // A handler returns to `return_addr` as it returns to any address: through its slot. In
    // a dynamically linked process that is the executable's, whichever module delivered.
    if let Some((table, slot)) = tables.slot_of(tables.return_addr).filter(|_| flavor != Flavor::Object) {
        let offset = ConstExpr::i64_const(slot as i64);
        elements.active(Some(table as u32), &offset, Elements::Functions(Cow::Owned(vec![func_sigreturn])));
    }
    // So does code the process generated reach the `svc` it hands to translated code.
    if let Some((table, slot)) = tables.slot_of(tables.svc_addr).filter(|_| flavor != Flavor::Object) {
        let offset = ConstExpr::i64_const(slot as i64);
        elements.active(Some(table as u32), &offset, Elements::Functions(Cow::Owned(vec![func_svc])));
    }

    let mut code = CodeSection::new();
    let mut placeholder = Function::new([]);
    placeholder.instruction(&Instruction::Unreachable).instruction(&Instruction::End);
    for _ in 0..guest_funcs.saturating_add(SYNTHETIC_FUNCS.saturating_add(native_funcs) as usize) {
        code.function(&placeholder);
    }

    // An object's bytes are put in memory by whoever maps the file.
    let mut data = DataSection::new();
    let mut segments = Vec::new();
    for segment in image.segments.iter().filter(|_| flavor != Flavor::Object) {
        let mut vaddr = segment.vaddr;
        for chunk in segment.data.chunks(MAX_DATA_SEGMENT) {
            data.passive(chunk.iter().copied());
            segments.push((vaddr, chunk.len() as u32));
            vaddr = vaddr.saturating_add(chunk.len() as u64);
        }
    }

    // Function names: the guest's own, so compiled-code symbols and backtraces carry them.
    let mut func_names = NameMap::new();
    for (spec, func) in linux.specs.iter().zip(0u32..) {
        func_names.append(func, spec.import_name);
    }
    func_names.append(func_exec, SUBMILLI_A64_EXEC_IMPORT);
    func_names.append(func_resume_import, SUBMILLI_A64_RESUME_IMPORT);
    func_names.append(func_generated_import, SUBMILLI_A64_GENERATED_IMPORT);
    func_names.append(func_start, "__a64_start");
    func_names.append(func_enter, "__a64_enter");
    func_names.append(func_unknown, "__a64_unknown_target");
    func_names.append(func_signal, "__a64_signal");
    func_names.append(func_sigreturn, "__a64_sigreturn");
    func_names.append(func_thread_clone, "__a64_thread_clone");
    func_names.append(func_thread_start, "__a64_thread_start");
    func_names.append(func_route, "__a64_route");
    func_names.append(func_arrive, "__a64_arrive");
    func_names.append(func_state, "__a64_state");
    func_names.append(func_resume, "__a64_resume");
    func_names.append(func_svc, "__a64_svc");
    for (func, index) in program.functions.iter().zip(first_guest..) {
        func_names.append(index, &func.name);
    }
    for (func, index) in program.twins.iter().filter_map(|&twin| program.functions.get(twin)).zip(first_twin..) {
        func_names.append(index, &format!("{}$any", func.name));
    }
    for (func, ordinal) in native.iter().flat_map(|funcs| funcs.first..).zip(0..Funcs::COUNT) {
        if let Some(role) = Funcs::role(ordinal as usize) {
            func_names.append(func, &role.name());
        }
    }
    let mut names = NameSection::new();
    names.functions(&func_names);

    let mut module = Module::new();
    module
        .section(&types)
        .section(&imports)
        .section(&functions)
        .section(&table_section)
        .section(&globals)
        .section(&exports)
        .section(&elements)
        .section(&DataCountSection { count: segments.len() as u32 })
        .section(&code)
        .section(&data)
        .section(&names)
        .section(&CustomSection { name: Cow::Borrowed(TARGET_SECTION_NAME), data: Cow::Borrowed(&TARGET_HEADER.encode()) });
    for (name, bytes) in &image.debug_sections {
        module.section(&CustomSection { name: Cow::Borrowed(name), data: Cow::Borrowed(bytes) });
    }

    let wasm = module.finish();
    layout.srcloc_bias = code_section_offset(&wasm).filter(|base| {
        // Every instruction's location has to fit in 32 bits, below the ones set aside for
        // functions that have no address in the executable, or none is recorded.
        let highest = text_end.saturating_sub(image.bias).saturating_add(*base);
        let reserved = (program.twins.len() as u64).saturating_add(u64::from(SYNTHETIC_FUNCS)).saturating_add(u64::from(native_funcs)).saturating_add(1);
        highest < u64::from(u32::MAX).saturating_sub(reserved)
    });
    Envelope { wasm, layout, segments }
}

/// Where the code section's contents start in `wasm`: the origin the engine measures debug
/// addresses from.
fn code_section_offset(wasm: &[u8]) -> Option<u64> {
    use wasmtime_environ::wasmparser::{Parser, Payload};
    Parser::new(0).parse_all(wasm).find_map(|payload| match payload {
        Ok(Payload::CodeSectionStart { range, .. }) => Some(range.start),
        _ => None,
    })
}
