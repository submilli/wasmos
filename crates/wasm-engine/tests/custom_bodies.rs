//! Modules that are not Wasm binaries: a description, with bodies as Cranelift IR or as
//! machine code, also made while the store runs (`docs/wasm-engine.md` §5.5).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use wasmos_wasm_engine::cranelift_codegen::ir::condcodes::IntCC;
use wasmos_wasm_engine::cranelift_codegen::ir::{types, InstBuilder, MemFlagsData};
use wasmos_wasm_engine::{
    AddrType, BodyCx, CompileError, Config, ConstExpr, ConstOp, DataKind, DataSegment,
    ElementItems, ElementKind, ElementSegment, Engine, Error, Export, Extern, ExternKind, Func,
    FuncType, FunctionSource, GlobalType, Import, ImportKind, Instance, Limits, MachineCode,
    MachineCx, MemoryType, Module, ModuleDesc, Progress, RefType, Store, TableType, Thread,
    TrapCode, Val, ValType,
};

// The types of the module, and its functions in the order of their indices.
const BINARY: u32 = 0;
const UNARY: u32 = 1;
const GETTER: u32 = 2;

const DOUBLE: u32 = 0; // imported
const ADD: u32 = 1;
const LOAD: u32 = 2;
const SUM: u32 = 3;
const VIA_IMPORT: u32 = 4;
const VIA_TABLE: u32 = 5;
const TAIL: u32 = 6;
const COUNTER: u32 = 7;
const INIT: u32 = 8;
const UNREACHABLE: u32 = 9;
const POLLED: u32 = 10;
const MC_ADD: u32 = 11;
const MC_LOAD: u32 = 12;
const MC_CALL: u32 = 13;
const POLL: u32 = 14;
const NULLARY: u32 = 3;

fn module() -> ModuleDesc {
    let i32s = |n: usize| vec![ValType::I32; n];
    let types = vec![
        FuncType::new(i32s(2), i32s(1)),
        FuncType::new(i32s(1), i32s(1)),
        FuncType::new([], i32s(1)),
        FuncType::new([], []),
    ];
    let funcs = [
        ("double", UNARY),
        ("add", BINARY),
        ("load", UNARY),
        ("sum", UNARY),
        ("via-import", UNARY),
        ("via-table", UNARY),
        ("tail", UNARY),
        ("counter", GETTER),
        ("init", BINARY),
        ("unreachable", GETTER),
        ("polled", UNARY),
        ("mc-add", BINARY),
        ("mc-load", UNARY),
        ("mc-call", UNARY),
        ("poll", NULLARY),
    ];
    let mut desc = common::desc(types, &funcs);
    let import = Import { module: "host".into(), name: "double".into(), kind: ImportKind::Func(UNARY) };
    desc.imports.push(import);
    desc.imported_funcs = 1;
    desc.exports.remove(0);
    // Nothing names the last one: the instance has no record of it.
    desc.exports.pop();
    let limits = Limits { min: 1, max: Some(1) };
    desc.memories.push(MemoryType { limits, addr: AddrType::I32 });
    desc.tables.push(TableType { element: RefType::FuncRef, limits, addr: AddrType::I32 });
    desc.globals.push(GlobalType { content: ValType::I32, mutable: true });
    desc.global_inits.push(ConstExpr { ops: vec![ConstOp::I32Const(40)] });
    desc.exports.push(Export { name: "memory".into(), kind: ExternKind::Memory, index: 0 });
    desc.elements.push(ElementSegment {
        kind: ElementKind::Active { table: 0, offset: ConstExpr { ops: vec![ConstOp::I32Const(0)] } },
        ty: RefType::FuncRef,
        items: ElementItems::Funcs(vec![ADD]),
    });
    desc.data.push(DataSegment { kind: DataKind::Passive, bytes: b"\x2a\0\0\0wasm".to_vec() });
    desc
}

/// The bodies, and how often each was asked for.
#[derive(Default)]
struct Bodies {
    asked: AtomicU32,
}

impl FunctionSource for Bodies {
    fn machine_code(&self, func: u32, cx: &MachineCx<'_>) -> Result<Option<MachineCode>, CompileError> {
        let pointer = cx.isa().pointer_type();
        Ok(Some(match func {
            MC_ADD => common::assemble(cx, func, |b, p| {
                let sum = b.ins().iadd(p[2], p[3]);
                b.ins().return_(&[sum]);
            }),
            // An access the guard bounds, as compiled code makes one: the memory's address
            // from the instance context, and a fault that is a trap.
            MC_LOAD => common::assemble(cx, func, |b, p| {
                let fixed = MemFlagsData::trusted();
                let base = b.ins().load(pointer, fixed, p[0], cx.layout().memory(0).unwrap());
                let index = b.ins().uextend(pointer, p[2]);
                let address = b.ins().iadd(base, index);
                let traps = MemFlagsData::new().with_trap_code(Some(TrapCode::MemoryOutOfBounds.to_ir()));
                let value = b.ins().load(types::I32, traps, address, 0);
                b.ins().return_(&[value]);
            }),
            // A call of another function of the module, which the linker resolves.
            MC_CALL => common::assemble(cx, func, |b, p| {
                let add = common::callee(b, cx, ADD);
                let call = b.ins().call(add, &[p[0], p[1], p[2], p[2]]);
                let sum = b.inst_results(call)[0];
                let more = b.ins().iadd_imm_s(sum, 1);
                b.ins().return_(&[more]);
            }),
            _ => return Ok(None),
        }))
    }

    fn takes_poll(&self, func: u32) -> bool {
        func == POLLED
    }

    fn body(&self, func: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let p = cx.params().to_vec();
        match func {
            ADD => {
                let sum = cx.builder.ins().iadd(p[0], p[1]);
                cx.return_(&[sum])
            }
            LOAD => {
                let (address, flags) = cx.heap_addr(0, p[0], 0, 4)?;
                let value = cx.builder.ins().load(types::I32, flags, address, 0);
                cx.return_(&[value])
            }
            // 1 + 2 + .. + n, in a loop with its safepoint.
            SUM => {
                let (i, sum) = (cx.builder.declare_var(types::I32), cx.builder.declare_var(types::I32));
                let zero = cx.builder.ins().iconst(types::I32, 0);
                cx.builder.def_var(i, p[0]);
                cx.builder.def_var(sum, zero);
                let (header, exit) = (cx.builder.create_block(), cx.builder.create_block());
                cx.builder.ins().jump(header, &[]);
                cx.builder.switch_to_block(header);
                cx.loop_header()?;
                let (at, so_far) = (cx.builder.use_var(i), cx.builder.use_var(sum));
                let more = cx.builder.ins().iadd(so_far, at);
                let next = cx.builder.ins().iadd_imm_s(at, -1);
                cx.builder.def_var(sum, more);
                cx.builder.def_var(i, next);
                cx.builder.ins().brif(next, header, &[], exit, &[]);
                cx.builder.switch_to_block(exit);
                let total = cx.builder.use_var(sum);
                cx.return_(&[total])
            }
            VIA_IMPORT => {
                let doubled = cx.call(DOUBLE, &[p[0]])?;
                let more = cx.builder.ins().iadd_imm_s(doubled[0], 1);
                cx.return_(&[more])
            }
            VIA_TABLE => {
                let results = cx.call_indirect(0, BINARY, p[0], &[p[0], p[0]])?;
                cx.return_(&results)
            }
            TAIL => cx.return_call(SUM, &[p[0]]),
            COUNTER => {
                let value = cx.global_get(0)?;
                let more = cx.builder.ins().iadd_imm_s(value, 1);
                cx.global_set(0, more)?;
                cx.return_(&[more])
            }
            // Copies `len` bytes of the data segment to `dst`, and returns the word there.
            INIT => {
                let zero = cx.builder.ins().iconst(types::I32, 0);
                cx.memory_init(0, 0, p[0], zero, p[1])?;
                let (address, flags) = cx.heap_addr(0, p[0], 0, 4)?;
                let value = cx.builder.ins().load(types::I32, flags, address, 0);
                cx.return_(&[value])
            }
            POLL => {
                let value = cx.global_get(0)?;
                let more = cx.builder.ins().iadd_imm_s(value, 100);
                cx.global_set(0, more)?;
                cx.return_(&[])
            }
            UNREACHABLE => {
                cx.set_srcloc(77);
                cx.trap_unreachable();
                Ok(())
            }
            // Spins until a poll is asked for, which it takes itself: it returns how many
            // times it went around, or -1 for a poll at its entry.
            POLLED => {
                let entry_poll = cx.entry_poll().unwrap();
                let rounds = cx.builder.declare_var(types::I32);
                let zero = cx.builder.ins().iconst(types::I32, 0);
                cx.builder.def_var(rounds, zero);
                let (header, polled) = (cx.builder.create_block(), cx.builder.create_block());
                cx.builder.ins().jump(header, &[]);
                cx.builder.switch_to_block(header);
                cx.loop_header_with_poll(polled)?;
                let so_far = cx.builder.use_var(rounds);
                let more = cx.builder.ins().iadd_imm_s(so_far, 1);
                cx.builder.def_var(rounds, more);
                let limit = cx.builder.ins().icmp(IntCC::UnsignedLessThan, more, p[0]);
                let done = cx.builder.create_block();
                cx.builder.ins().brif(limit, header, &[], done, &[]);
                cx.builder.switch_to_block(done);
                let none = cx.builder.ins().iconst(types::I32, -2);
                cx.return_(&[none])?;
                cx.builder.switch_to_block(polled);
                let seen = cx.builder.use_var(rounds);
                cx.return_(&[seen])?;
                cx.builder.switch_to_block(entry_poll);
                let early = cx.builder.ins().iconst(types::I32, -1);
                cx.return_(&[early])
            }
            _ => Err(CompileError::Body(format!("no body for function {func}"))),
        }
    }
}

struct Fixture {
    store: Store,
    instance: Instance,
    thread: Thread,
}

impl Fixture {
    fn new(config: &Config) -> Self {
        Self::of(config, module())
    }

    fn of(config: &Config, desc: ModuleDesc) -> Self {
        let engine = Engine::new(config).unwrap();
        let store = Store::new(&engine);
        let bodies = Bodies::default();
        let module = Module::from_desc(&engine, desc, &bodies).unwrap();
        // The three functions that came as machine code were not asked for again.
        assert_eq!(bodies.asked.load(Ordering::Relaxed), 11);
        let unary = FuncType::new([ValType::I32], [ValType::I32]);
        let double = Func::new(&store, unary, |_, args, results| {
            let Val::I32(value) = args[0] else { panic!() };
            results[0] = Val::I32(value * 2);
            Ok(())
        })
        .unwrap();
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, &module, &[Extern::Func(double)], &mut thread).unwrap();
        Self { store, instance, thread }
    }

    fn call(&mut self, name: &str, args: &[i32]) -> Result<i32, Error> {
        let func = self.instance.func(&self.store, name).unwrap().unwrap();
        let args: Vec<Val> = args.iter().map(|arg| Val::I32(*arg)).collect();
        let results = self.thread.call(func, &args)?;
        let [Val::I32(result)] = results[..] else { panic!("{results:?}") };
        Ok(result)
    }

    fn trap(&mut self, name: &str, args: &[i32]) -> TrapCode {
        self.call(name, args).unwrap_err().as_trap().unwrap().code()
    }
}

#[test]
fn bodies_of_ir_do_what_wasm_bodies_do() {
    let mut f = Fixture::new(&Config::default());
    assert_eq!(f.call("add", &[2, 40]).unwrap(), 42);
    assert_eq!(f.call("sum", &[100]).unwrap(), 5050);
    assert_eq!(f.call("tail", &[10]).unwrap(), 55);
    assert_eq!(f.call("via-import", &[20]).unwrap(), 41);
    assert_eq!(f.call("counter", &[]).unwrap(), 41);
    assert_eq!(f.call("counter", &[]).unwrap(), 42);

    // Memory is reached as a Wasm access reaches it, with the same bounds.
    let memory = f.instance.memory(&f.store, "memory").unwrap().unwrap();
    memory.write(&f.store, 65532, &7i32.to_le_bytes()).unwrap();
    assert_eq!(f.call("load", &[65532]).unwrap(), 7);
    assert_eq!(f.trap("load", &[65533]), TrapCode::MemoryOutOfBounds);
    assert_eq!(f.trap("load", &[-1]), TrapCode::MemoryOutOfBounds);
    assert_eq!(f.call("init", &[16, 8]).unwrap(), 42);
    assert_eq!(f.trap("init", &[16, 9]), TrapCode::MemoryOutOfBounds);

    // A call through the table makes the three checks of `call_indirect`.
    assert_eq!(f.call("via-table", &[0]).unwrap(), 0);
    assert_eq!(f.trap("via-table", &[1]), TrapCode::UndefinedElement);
    assert_eq!(f.trap("unreachable", &[]), TrapCode::Unreachable);
}

#[test]
fn bodies_of_machine_code_run_as_they_are() {
    let mut f = Fixture::new(&Config::default());
    assert_eq!(f.call("mc-add", &[40, 2]).unwrap(), 42);
    assert_eq!(f.call("mc-call", &[21]).unwrap(), 43);
    let memory = f.instance.memory(&f.store, "memory").unwrap().unwrap();
    memory.write(&f.store, 8, &99i32.to_le_bytes()).unwrap();
    assert_eq!(f.call("mc-load", &[8]).unwrap(), 99);
    // Its fault is a trap because its site says so.
    let error = f.call("mc-load", &[65536]).unwrap_err();
    let trap = error.as_trap().unwrap();
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::MemoryOutOfBounds, Some(65536)));
}

#[test]
fn a_call_in_machine_code_goes_through_a_veneer_if_it_has_to() {
    let mut f = Fixture::new(&Config { force_veneers: true, ..Config::default() });
    assert_eq!(f.call("mc-call", &[21]).unwrap(), 43);
    assert_eq!(f.call("tail", &[10]).unwrap(), 55);
}

#[test]
fn a_body_takes_the_poll_itself() {
    let mut f = Fixture::new(&Config { safepoints: true, ..Config::default() });
    assert_eq!(f.call("polled", &[1000]).unwrap(), -2);
    assert_eq!(f.call("sum", &[100]).unwrap(), 5050);
    // Asked before the call, the poll is found at the entry.
    f.thread.handle().request_poll();
    assert_eq!(f.call("polled", &[1000]).unwrap(), -1);
    // Asked while it spins, at the header of its loop: it yields first, so that the test
    // knows where it is.
    let polled = f.instance.func(&f.store, "polled").unwrap().unwrap();
    f.thread.handle().request_yield();
    assert_eq!(f.thread.start(polled, &[Val::I32(i32::MAX)]).unwrap(), Progress::Yielded);
    f.thread.handle().request_poll();
    assert_eq!(f.thread.resume().unwrap(), Progress::Returned(vec![Val::I32(0)]));
    // A loop of a body is stopped as one of Wasm is.
    f.thread.handle().request_trap();
    assert_eq!(f.trap("sum", &[5]), TrapCode::Interrupted);
}

/// The slow half of a safepoint runs the poll function where the instance has a record of
/// it (`docs/wasm-engine.md` §3.7). One that nothing but the description names has none,
/// and is called from the function the safepoint is in.
#[test]
fn a_poll_function_without_a_record_is_called_from_the_safepoint() {
    let mut desc = module();
    desc.extensions.poll = Some(POLL);
    let mut f = Fixture::of(&Config { safepoints: true, ..Config::default() }, desc);
    assert_eq!(f.call("counter", &[]).unwrap(), 41);
    f.thread.handle().request_poll();
    assert_eq!(f.call("sum", &[100]).unwrap(), 5050);
    assert_eq!(f.call("counter", &[]).unwrap(), 142);
    // In a loop, with what the loop holds.
    let sum = f.instance.func(&f.store, "sum").unwrap().unwrap();
    f.thread.handle().request_yield();
    assert_eq!(f.thread.start(sum, &[Val::I32(1000)]).unwrap(), Progress::Yielded);
    f.thread.handle().request_poll();
    assert_eq!(f.thread.resume().unwrap(), Progress::Returned(vec![Val::I32(500_500)]));
    assert_eq!(f.call("counter", &[]).unwrap(), 243);
}

#[test]
fn a_description_or_a_body_that_is_wrong_is_an_error() {
    let engine = Engine::new(&Config::default()).unwrap();
    let compile = |desc: ModuleDesc| Module::from_desc(&engine, desc, &Bodies::default()).map(|_| ());
    let mut desc = module();
    desc.funcs.push(9);
    assert!(matches!(compile(desc), Err(Error::Compile(_))));
    let mut desc = module();
    desc.exports.push(Export { name: "add".into(), kind: ExternKind::Func, index: ADD });
    assert!(matches!(compile(desc), Err(Error::Compile(_))));
    // A function the source has no body for.
    let mut desc = module();
    desc.funcs.push(GETTER);
    assert!(matches!(compile(desc), Err(Error::Compile(CompileError::Body(_)))));

    // A body that does not end, and one that calls with the wrong arguments.
    struct Broken(u32);
    impl FunctionSource for Broken {
        fn body(&self, _: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
            match self.0 {
                0 => Ok(()),
                _ => cx.call(0, &[]).map(|_| ()),
            }
        }
    }
    let one = || common::desc(vec![FuncType::new([ValType::I32], [])], &[("f", 0)]);
    for broken in [Broken(0), Broken(1)] {
        let made = Module::from_desc(&engine, one(), &broken);
        assert!(matches!(made, Err(Error::Compile(CompileError::Body(_)))));
    }
}

/// A module of one function that returns `value`, made while the store runs.
fn constant(engine: &Engine, value: i32, start: bool) -> Module {
    struct Constant(i32);
    impl FunctionSource for Constant {
        fn body(&self, func: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
            if func == 1 {
                // The start function: it leaves its mark in the global.
                let value = cx.builder.ins().iconst(types::I32, i64::from(self.0));
                cx.global_set(0, value)?;
                return cx.return_(&[]);
            }
            let value = cx.builder.ins().iconst(types::I32, i64::from(self.0));
            cx.return_(&[value])
        }
    }
    let types = vec![FuncType::new([], [ValType::I32]), FuncType::new([], [])];
    let mut desc = common::desc(types, &[("value", 0), ("start", 1)]);
    desc.globals.push(GlobalType { content: ValType::I32, mutable: true });
    desc.global_inits.push(ConstExpr { ops: vec![ConstOp::I32Const(0)] });
    desc.exports.push(Export { name: "mark".into(), kind: ExternKind::Global, index: 0 });
    desc.start = start.then_some(1);
    Module::from_desc(engine, desc, &Constant(value)).unwrap()
}

#[test]
fn a_host_function_compiles_a_module_and_adds_it_to_the_running_store() {
    let engine = Engine::new(&Config::default()).unwrap();
    let store = Store::new(&engine);
    let made: Arc<std::sync::Mutex<Vec<Instance>>> = Arc::default();
    let unary = FuncType::new([ValType::I32], [ValType::I32]);
    let compile = {
        let made = Arc::clone(&made);
        Func::new(&store, unary, move |caller, args, results| {
            let Val::I32(value) = args[0] else { panic!() };
            let module = constant(caller.store().engine(), value, true);
            let instance = caller.instantiate(&module, &[])?;
            let value = instance.func(caller.store(), "value")?.unwrap();
            results[0] = caller.call(value, &[])?[0];
            made.lock().unwrap().push(instance);
            Ok(())
        })
        .unwrap()
    };
    let guest = r#"(module
      (import "host" "compile" (func $compile (param i32) (result i32)))
      (func (export "run") (param i32) (result i32)
        (i32.add (call $compile (local.get 0)) (call $compile (i32.const 1)))))"#;
    let module = Module::new(&engine, &wat::parse_str(guest).unwrap()).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[Extern::Func(compile)], &mut thread).unwrap();
    let run = instance.func(&store, "run").unwrap().unwrap();
    assert_eq!(thread.call(run, &[Val::I32(41)]).unwrap(), vec![Val::I32(42)]);

    // What was added stays: its functions are the store's, and its start function ran on
    // the thread that was in the host function.
    let made = made.lock().unwrap();
    assert_eq!(made.len(), 2);
    let value = made[0].func(&store, "value").unwrap().unwrap();
    assert_eq!(thread.call(value, &[]).unwrap(), vec![Val::I32(41)]);
    let Some(Extern::Global(mark)) = made[0].export(&store, "mark").unwrap() else { panic!() };
    assert_eq!(mark.get(&store).unwrap(), Val::I32(41));
}
