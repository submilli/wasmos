//! What a translated module declares, as the engine's description of a module.
//!
//! A module is more than its code: the engine instantiates it from a record of its types,
//! imports, exports, memories, tables, globals and segments. This file fills that record in
//! ([`ModuleDesc`]); the bodies of its functions come from `lower` as Cranelift IR and from
//! `native` as machine code, and no guest instruction is ever expressed as WebAssembly.
//!
//! What it describes is an ABI v2 module (`docs/abi.md` §18), which is why the kernel loads it
//! without knowing where it came from. The register file and the kernel block are globals of
//! a thread (`Extensions::thread_globals`): each thread of the process has its own values.

use wasmos_abi::syscalls::{self, WasmScalar};
use wasmos_abi::{
    TargetHeader, EXPORT_THREAD_START, SUBMILLI_A64_EXEC_IMPORT, SUBMILLI_A64_GENERATED_IMPORT,
    SUBMILLI_A64_RESUME_IMPORT, SUBMILLI_MODULE, TARGET_ABI_MAJOR, TARGET_ABI_MINOR, TARGET_PROFILE_WASM64_MUSL,
};
use wasmos_wasm_compile::{
    ConstExpr, ConstOp, DataKind, DataSegment, ElementItems, ElementKind, ElementSegment, Export, ExternKind,
    Extensions, FuncType, GlobalType, Import, ImportKind, MemoryType, ModuleDesc, RefType, TableType, ValType,
};

mod linux;

use self::linux::syscall_imports;
use crate::elf::Kind;
use crate::link;
use crate::lower::{Layout, SignalLayout, ThreadLayout};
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

/// Defined index of `__a64_resume` among the module's defined functions (`compile`).
pub const RESUME_DEFINED_FUNC: u32 = 10;
/// Defined functions before the first guest function: `_start`, `__a64_enter`, the unknown
/// target, the two that deliver signals (`lower::signal`), the two that make and start a
/// thread (`lower::thread`), `__a64_route` and `__a64_arrive` (`lower::indirect`),
/// `__a64_state` (`lower::slow`), `__a64_resume` (`lower::fault`), `__a64_svc`
/// (`lower::syscall`), and `__a64_fault_resume` (`lower::glue`).
pub const SYNTHETIC_FUNCS: u32 = 13;
/// Defined index of `__a64_svc`.
const SVC_DEFINED_FUNC: u32 = 11;
/// Defined index of `__a64_fault_resume`.
const FAULT_RESUME_DEFINED_FUNC: u32 = 12;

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
    let content = if link::is_vector(index) { ValType::V128 } else { ValType::I64 };
    GlobalType { content, mutable: true }
}

fn i64_const(value: u64) -> ConstExpr {
    ConstExpr { ops: vec![ConstOp::I64Const(value as i64)] }
}

fn import(module: &str, name: &str, kind: ImportKind) -> Import {
    Import { module: module.to_string(), name: name.to_string(), kind }
}

/// The directory's type: it grows as the process maps code higher up.
fn directory_type() -> TableType {
    TableType::new64(RefType::FuncRef, 0, None)
}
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

pub struct Described {
    pub desc: ModuleDesc,
    pub layout: Layout,
    /// Address and length of each passive data segment, in segment order.
    pub segments: Vec<(u64, u32)>,
    /// The name of every function of the module, by its index: the guest's own for its
    /// functions, so that a backtrace carries them.
    pub names: Vec<String>,
    /// The address each function of the guest's starts at, as the file was linked, by the
    /// function's index; `None` for a function of the module's own.
    pub starts: Vec<Option<u64>>,
}

/// `native`: the module also gets the functions of its native code (`crate::native`).
/// `registers_at`: the cell of a thread's block the register file starts at, if known.
pub fn build(program: &Program, tables: &Tables, native: bool, registers_at: Option<u32>) -> Described {
    let image = &program.image;
    let flavor = match image.kind {
        Kind::Object => Flavor::Object,
        Kind::Executable if image.interp.is_some() || image.linker => Flavor::Dynamic,
        Kind::Executable => Flavor::Static,
    };
    let own_tables = tables.spans.len() as u32;
    // A process of several modules with code of their own has a second directory (`native::far`).
    let code_directory = (native && flavor != Flavor::Static).then_some(match flavor {
        Flavor::Object => 1,
        _ => own_tables.saturating_add(1),
    });
    let (first_table, directory) = match flavor {
        Flavor::Static => (0, None),
        Flavor::Dynamic => (0, Some(own_tables)),
        Flavor::Object => (1_u32.saturating_add(u32::from(code_directory.is_some())), Some(0)),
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
    let func_fault_resume = func_start.saturating_add(FAULT_RESUME_DEFINED_FUNC);
    let first_guest = func_start.saturating_add(SYNTHETIC_FUNCS);
    let first_twin = first_guest.saturating_add(program.functions.len() as u32);
    let native = native.then(|| Funcs { first: first_twin.saturating_add(program.twins.len() as u32), code_directory });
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
            clone_func: func_thread_clone,
        },
        exec_func: func_exec,
        resume_import: func_resume_import,
        generated_import: func_generated_import,
        resume_func: func_resume,
        svc_func: func_svc,
        state_func: func_state,
        native,
    };

    let i64s = |count: usize| vec![ValType::I64; count];
    let mut desc = ModuleDesc {
        types: vec![
            FuncType::new(i64s(1), i64s(1)),
            FuncType::new([], []),
            FuncType::new(i64s(1), []),
            FuncType::new([], i64s(1)),
        ],
        ..ModuleDesc::default()
    };
    let mut signatures: Vec<&'static [WasmScalar]> = Vec::new();
    // An object is mapped into a process that has its memory already.
    let memory = MemoryType::new64(if flavor == Flavor::Object { 0 } else { stack_top / PAGE }, None);
    desc.imports.push(import(SUBMILLI_MODULE, "memory", ImportKind::Memory(memory)));
    desc.memories.push(memory);
    let kernel_block = GlobalType { content: ValType::I64, mutable: true };
    desc.imports.push(import(SUBMILLI_MODULE, "__kernel_block", ImportKind::Global(kernel_block)));
    desc.globals.push(kernel_block);
    let constant = GlobalType { content: ValType::I64, mutable: false };
    if flavor == Flavor::Object {
        // The register file is the executable's, and so are the directory and the address a
        // handler returns to. The indices are the ones an executable's own globals have.
        for index in Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END {
            let ty = register_type(index);
            desc.imports.push(import(link::MODULE, &link::register_name(index), ImportKind::Global(ty)));
            desc.globals.push(ty);
        }
        desc.imports.push(import(link::MODULE, link::SIGRETURN, ImportKind::Global(constant)));
        desc.globals.push(constant);
        desc.imports.push(import(link::MODULE, link::DIRECTORY, ImportKind::Table(directory_type())));
        desc.tables.push(directory_type());
        if code_directory.is_some() {
            desc.imports.push(import(link::MODULE, link::CODE_DIRECTORY, ImportKind::Table(directory_type())));
            desc.tables.push(directory_type());
        }
    }
    desc.imported_memories = 1;
    desc.imported_globals = desc.globals.len() as u32;
    desc.imported_tables = desc.tables.len() as u32;
    for spec in &linux.specs {
        let index = signatures.iter().position(|params| *params == spec.params).unwrap_or_else(|| {
            let params = spec.params.iter().map(|param| match param {
                WasmScalar::I32 => ValType::I32,
                WasmScalar::I64 => ValType::I64,
            });
            desc.types.push(FuncType::new(params, i64s(1)));
            signatures.push(spec.params);
            signatures.len().saturating_sub(1)
        });
        let ty = FIRST_SYSCALL_TYPE.saturating_add(index as u32);
        desc.imports.push(import(syscalls::LINUX_MODULE, spec.import_name, ImportKind::Func(ty)));
        desc.funcs.push(ty);
    }
    // `(state, word, x1, x2) -> result` (`lower::slow`) and `(pc) -> next_pc` (`lower::fault`).
    let exec_type = FIRST_SYSCALL_TYPE.saturating_add(signatures.len() as u32);
    desc.types.push(FuncType::new([ValType::I64, ValType::I32, ValType::I64, ValType::I64], i64s(1)));
    for (name, ty) in [
        (SUBMILLI_A64_EXEC_IMPORT, exec_type),
        (SUBMILLI_A64_RESUME_IMPORT, TYPE_GUEST),
        (SUBMILLI_A64_GENERATED_IMPORT, TYPE_GUEST),
    ] {
        desc.imports.push(import(SUBMILLI_MODULE, name, ImportKind::Func(ty)));
        desc.funcs.push(ty);
    }
    desc.imported_funcs = desc.funcs.len() as u32;

    let guest_funcs = program.functions.len().saturating_add(program.twins.len());
    desc.funcs.extend([TYPE_START, TYPE_ENTER, TYPE_GUEST, TYPE_GUEST, TYPE_GUEST, TYPE_GUEST]);
    desc.funcs.extend([TYPE_ENTER, TYPE_GUEST, TYPE_GUEST, TYPE_STATE, TYPE_GUEST, TYPE_GUEST, TYPE_ENTER]);
    desc.funcs.extend(std::iter::repeat_n(TYPE_GUEST, guest_funcs));
    if let Some(funcs) = native {
        // `(i64, i64) -> i64`, for fault, trap, and fast clock helpers: the type after `exec_type`.
        desc.types.push(FuncType::new(i64s(2), i64s(1)));
        let two_arg = [funcs.compiled(Helper::Fault), funcs.compiled(Helper::Trap), funcs.clock_gettime()];
        for func in funcs.first..funcs.first.saturating_add(Funcs::COUNT) {
            desc.funcs.push(if two_arg.contains(&func) { exec_type.saturating_add(1) } else { TYPE_GUEST });
        }
    }

    for span in &tables.spans {
        desc.tables.push(TableType::new64(RefType::FuncRef, span.slots, Some(span.slots)));
    }
    if flavor == Flavor::Dynamic {
        desc.tables.push(directory_type());
        if code_directory.is_some() {
            desc.tables.push(directory_type());
        }
    }

    // The register file. Only `sp` starts non-zero. An object has the executable's.
    let registers = if flavor == Flavor::Object { 0..0 } else { Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END };
    for index in registers {
        let ty = register_type(index);
        let init = if ty.content == ValType::V128 {
            ConstExpr { ops: vec![ConstOp::V128Const(0)] }
        } else if index == Layout::SP {
            i64_const(stack_top)
        } else if index == Layout::RESERVED_ADDR {
            i64_const(u64::MAX)
        } else {
            i64_const(0)
        };
        desc.globals.push(ty);
        desc.global_inits.push(init);
    }
    let mut global = |ty: GlobalType, value: u64| {
        desc.globals.push(ty);
        desc.global_inits.push(i64_const(value));
    };
    // An executable's last global: the address of its `svc` slot, for the host (`link::SVC`).
    let svc_global = match flavor {
        Flavor::Static => Some(Layout::GLOBAL_END),
        Flavor::Dynamic => {
            global(constant, tables.return_addr);
            Some(Layout::SIGRETURN.saturating_add(1))
        }
        Flavor::Object => {
            global(GlobalType { content: ValType::I64, mutable: true }, 0);
            None
        }
    };
    if svc_global.is_some() {
        global(constant, tables.svc_addr);
    }
    let base_pc_global = match flavor {
        Flavor::Static => Layout::GLOBAL_END.saturating_add(1),
        Flavor::Dynamic => Layout::SIGRETURN.saturating_add(2),
        Flavor::Object => Layout::BIAS.saturating_add(1),
    };
    let base_pc = program.functions.first().map_or(0, |f| f.start);
    global(constant, base_pc);
    // What a thread has of its own: the kernel block and the register file, which an
    // executable defines and an object imports at the same indices.
    // An object's register file is the executable's whole one in its order, so its cells
    // are one after the other, which the engine checks when the object is linked.
    let imported_file = (flavor == Flavor::Object).then_some((Layout::FIRST_DEFINED_GLOBAL, Layout::GLOBAL_END));
    desc.extensions = Extensions {
        thread_globals: std::iter::once(Layout::KERNEL_BLOCK).chain(link::REGISTERS).collect(),
        thread_run: imported_file,
        thread_cell: registers_at.map(|cell| (Layout::FIRST_DEFINED_GLOBAL, cell)),
        // A slot for every sixteen bytes of code, of which a process calls few: the
        // engine gives a slot its function when something first goes there, not every
        // slot at every `fork` and `exec`.
        lazy_tables: (first_table..first_table.saturating_add(own_tables)).collect(),
        ..Extensions::default()
    };

    // The names the kernel looks for on a static image, plus the whole register file, by
    // which the host reads and writes a thread's registers.
    let linked = |name: &str| format!("{}.{name}", link::MODULE);
    let mut export = |name: &str, kind: ExternKind, index: u32| {
        desc.exports.push(Export { name: name.to_string(), kind, index });
    };
    if flavor != Flavor::Object {
        export("_start", ExternKind::Func, func_start);
        export(EXPORT_THREAD_START, ExternKind::Func, func_thread_start);
        export("__stack_pointer", ExternKind::Global, Layout::SP);
        export("__tls_base", ExternKind::Global, Layout::TPIDR);
        for index in Layout::FIRST_DEFINED_GLOBAL..Layout::GLOBAL_END {
            export(&linked(&link::register_name(index)), ExternKind::Global, index);
        }
    }
    if let Some(global) = svc_global {
        export(&linked(link::SVC), ExternKind::Global, global);
    }
    export(&linked(link::BASE_PC), ExternKind::Global, base_pc_global);
    // What the modules of a dynamically linked process are bound to each other by, and what
    // delivers a signal to generated code (`docs/abi.md` §18.12).
    match flavor {
        Flavor::Static => {
            export(&linked(link::SIGNAL), ExternKind::Func, func_signal);
            export(&linked(link::FAULT_RESUME), ExternKind::Func, func_fault_resume);
        }
        Flavor::Dynamic => {
            export(&linked(link::SIGRETURN), ExternKind::Global, Layout::SIGRETURN);
            export(&linked(link::SIGNAL), ExternKind::Func, func_signal);
            export(&linked(link::FAULT_RESUME), ExternKind::Func, func_fault_resume);
            export(&linked(link::DIRECTORY), ExternKind::Table, own_tables);
            export(&linked(link::ARRIVE), ExternKind::Func, func_arrive);
        }
        Flavor::Object => {
            export(&linked(link::BIAS), ExternKind::Global, Layout::BIAS);
            export(&linked(link::ARRIVE), ExternKind::Func, func_arrive);
        }
    }
    if let (Some(table), Some(funcs)) = (code_directory, native) {
        if flavor == Flavor::Dynamic {
            export(&linked(link::CODE_DIRECTORY), ExternKind::Table, table);
        }
        export(&linked(link::CODE), ExternKind::Func, funcs.code());
    }

    // What each slot holds is decided in `tables`. The slots between two pieces of code stay
    // null, so a jump there faults.
    let mut active = |table: u32, first: u64, funcs: Vec<u32>| {
        desc.elements.push(ElementSegment {
            kind: ElementKind::Active { table, offset: i64_const(first) },
            ty: RefType::FuncRef,
            items: ElementItems::Funcs(funcs),
        });
    };
    for (table, &span) in (first_table..).zip(&tables.spans) {
        for (first, mut funcs) in tables::contents(span, &program.functions) {
            for func in &mut funcs {
                *func = first_guest.saturating_add(*func);
            }
            active(table, first, funcs);
        }
    }
    // A handler returns to `return_addr` as it returns to any address: through its slot. In
    // a dynamically linked process that is the executable's, whichever module delivered.
    if let Some((table, slot)) = tables.slot_of(tables.return_addr).filter(|_| flavor != Flavor::Object) {
        active(table as u32, slot, vec![func_sigreturn]);
    }
    // So does code the process generated reach the `svc` it hands to translated code.
    if let Some((table, slot)) = tables.slot_of(tables.svc_addr).filter(|_| flavor != Flavor::Object) {
        active(table as u32, slot, vec![func_svc]);
    }

    // An object's bytes are put in memory by whoever maps the file.
    let mut segments = Vec::new();
    for segment in image.segments.iter().filter(|_| flavor != Flavor::Object) {
        let mut vaddr = segment.vaddr;
        for chunk in segment.data.chunks(MAX_DATA_SEGMENT) {
            desc.data.push(DataSegment { kind: DataKind::Passive, bytes: chunk.to_vec() });
            segments.push((vaddr, chunk.len() as u32));
            vaddr = vaddr.saturating_add(chunk.len() as u64);
        }
    }

    // Function names: the guest's own, so compiled-code symbols and backtraces carry them.
    let mut names: Vec<String> = linux.specs.iter().map(|spec| spec.import_name.to_string()).collect();
    names.extend([SUBMILLI_A64_EXEC_IMPORT, SUBMILLI_A64_RESUME_IMPORT, SUBMILLI_A64_GENERATED_IMPORT].map(String::from));
    names.extend(
        [
            "__a64_start",
            "__a64_enter",
            "__a64_unknown_target",
            "__a64_signal",
            "__a64_sigreturn",
            "__a64_thread_clone",
            "__a64_thread_start",
            "__a64_route",
            "__a64_arrive",
            "__a64_state",
            "__a64_resume",
            "__a64_svc",
            "__a64_fault_resume",
        ]
        .map(String::from),
    );
    let mut starts: Vec<Option<u64>> = vec![None; names.len()];
    names.extend(program.functions.iter().map(|func| func.name.clone()));
    starts.extend(program.functions.iter().map(|func| func.start.checked_sub(image.bias)));
    names.extend(program.twins.iter().map(|&twin| {
        format!("{}$any", program.functions.get(twin).map_or("", |func| func.name.as_str()))
    }));
    starts.extend(program.twins.iter().map(|&twin| program.functions.get(twin)?.start.checked_sub(image.bias)));
    if native.is_some() {
        names.extend((0..Funcs::COUNT).map(|ordinal| Funcs::role(ordinal as usize).map_or_else(String::new, |role| role.name())));
    }

    // Every instruction's location is its link-time address, the one the executable's own
    // debug information has; it has to fit in 32 bits, or none is recorded.
    let highest = text_end.saturating_sub(image.bias);
    layout.srcloc_bias = (highest < u64::from(u32::MAX)).then_some(0);
    starts.resize(names.len(), None);
    Described { desc, layout, segments, names, starts }
}
