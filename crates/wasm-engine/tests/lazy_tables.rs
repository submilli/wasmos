//! A table that is filled lazily: its segments are applied to an element when the element
//! is first called, and it is the table it would have been had they been applied when the
//! module was instantiated (`docs/wasm-engine.md` §4.4).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

mod common;

use wasmos_wasm_engine::cranelift_codegen::ir::InstBuilder;
use wasmos_wasm_engine::{
    AddrType, BodyCx, CompileError, Config, ConstExpr, ConstOp, ElementItems, ElementKind,
    ElementSegment, Engine, Error, Export, ExternKind, FuncType, FunctionSource, GlobalType, Import,
    ImportKind, Instance, Limits, Module, ModuleDesc, RefType, Store, TableType, Thread, TrapCode,
    Val, ValType,
};

const UNARY: u32 = 0;
const BINARY: u32 = 1;
const GETTER: u32 = 2;

const INC: u32 = 0;
const DEC: u32 = 1;
const TWICE: u32 = 2;
const VIA: u32 = 3;
const TAIL: u32 = 4;
const SEVEN: u32 = 5;

/// The elements of the table.
const SLOTS: u64 = 16;

fn active(table: u32, first: i32, funcs: &[u32]) -> ElementSegment {
    ElementSegment {
        kind: ElementKind::Active { table, offset: ConstExpr { ops: vec![ConstOp::I32Const(first)] } },
        ty: RefType::FuncRef,
        items: ElementItems::Funcs(funcs.to_vec()),
    }
}

/// A module whose functions `via` and `tail` call element `index` of its one table with
/// `x`. The segments come out of order and over one another, so the table holds
/// `2: inc, 3: twice, 4: twice, 8: twice, 9: inc, 10: dec, 11: dec, 12: inc, 13: twice,
/// 14: seven` and nothing else.
fn module(lazy: bool) -> ModuleDesc {
    let segments = vec![
        active(0, 2, &[INC, DEC, TWICE]),
        active(0, 8, &[TWICE, TWICE, SEVEN]),
        active(0, 12, &[SEVEN]),
        // Over the middle of the first, and over the end of the second.
        active(0, 3, &[TWICE]),
        active(0, 9, &[INC, DEC]),
        // After the last one, and over one that came before it.
        active(0, 11, &[DEC, INC, TWICE]),
        active(0, 14, &[SEVEN]),
    ];
    module_of(lazy, SLOTS, segments)
}

/// The module with a table of `slots` elements and these segments for it.
fn module_of(lazy: bool, slots: u64, segments: Vec<ElementSegment>) -> ModuleDesc {
    let i32s = |n: usize| vec![ValType::I32; n];
    let types = vec![FuncType::new(i32s(1), i32s(1)), FuncType::new(i32s(2), i32s(1)), FuncType::new([], i32s(1))];
    let funcs =
        [("inc", UNARY), ("dec", UNARY), ("twice", UNARY), ("via", BINARY), ("tail", BINARY), ("seven", GETTER)];
    let mut desc = common::desc(types, &funcs);
    let limits = Limits { min: slots, max: Some(slots) };
    desc.tables.push(TableType { element: RefType::FuncRef, limits, addr: AddrType::I32 });
    desc.elements = segments;
    if lazy {
        desc.extensions.lazy_tables = vec![0];
    }
    desc
}

struct Bodies;

impl FunctionSource for Bodies {
    fn body(&self, func: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
        let p = cx.params().to_vec();
        match func {
            INC | DEC => {
                let more = cx.builder.ins().iadd_imm_s(p[0], if func == INC { 1 } else { -1 });
                cx.return_(&[more])
            }
            TWICE => {
                let twice = cx.builder.ins().iadd(p[0], p[0]);
                cx.return_(&[twice])
            }
            VIA => {
                let results = cx.call_indirect(0, UNARY, p[0], &[p[1]])?;
                cx.return_(&results)
            }
            TAIL => cx.return_call_indirect(0, UNARY, p[0], &[p[1]]),
            SEVEN => {
                let seven = cx.builder.ins().iconst(wasmos_wasm_engine::cranelift_codegen::ir::types::I32, 7);
                cx.return_(&[seven])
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
    fn of(engine: &Engine, module: &Module) -> Self {
        let store = Store::new(engine);
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, module, &[], &mut thread).unwrap();
        Self { store, instance, thread }
    }

    fn new(lazy: bool) -> Self {
        let engine = Engine::new(&Config::default()).unwrap();
        let module = Module::from_desc(&engine, module(lazy), &Bodies).unwrap();
        Self::of(&engine, &module)
    }

    /// What calling element `index` with 20 gives, through `name`: the result or the trap.
    fn call(&mut self, name: &str, index: i32) -> Result<i32, TrapCode> {
        let func = self.instance.func(&self.store, name).unwrap().unwrap();
        match self.thread.call(func, &[Val::I32(index), Val::I32(20)]) {
            Ok(results) => match results[..] {
                [Val::I32(result)] => Ok(result),
                _ => panic!("{results:?}"),
            },
            Err(error) => Err(error.as_trap().unwrap().code()),
        }
    }
}

#[test]
fn an_element_is_what_the_segments_put_there() {
    let mut f = Fixture::new(true);
    let held = [(2, 21), (3, 40), (4, 40), (8, 40), (9, 21), (10, 19), (11, 19), (12, 21), (13, 40)];
    // The first call of an element asks the runtime for it; the second finds it there.
    for round in 0..2 {
        for name in ["via", "tail"] {
            for (index, result) in held {
                assert_eq!(f.call(name, index), Ok(result), "{name} {index}, round {round}");
            }
            for index in [0, 1, 5, 6, 7, 15] {
                assert_eq!(f.call(name, index), Err(TrapCode::UninitializedElement), "{name} {index}");
            }
            assert_eq!(f.call(name, 14), Err(TrapCode::IndirectCallTypeMismatch), "{name}");
            for index in [16, 17, 1 << 20, -1] {
                assert_eq!(f.call(name, index), Err(TrapCode::UndefinedElement), "{name} {index}");
            }
        }
    }
}

#[test]
fn it_is_the_table_that_instantiation_would_have_filled() {
    let (mut lazy, mut filled) = (Fixture::new(true), Fixture::new(false));
    for name in ["tail", "via"] {
        for index in (-2..20).rev() {
            assert_eq!(lazy.call(name, index), filled.call(name, index), "{name} {index}");
        }
    }
}

#[test]
fn segments_in_any_order_and_over_one_another_give_the_same_table() {
    let engine = Engine::new(&Config::default()).unwrap();
    const WIDE: u64 = 48;
    // A generator of the test's own: the same segments on every run.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    for round in 0..24 {
        let mut segments = Vec::new();
        for _ in 0..next(14) + 1 {
            let len = next(9);
            let first = next(WIDE - len + 1);
            let funcs: Vec<u32> = (0..len).map(|_| [INC, DEC, TWICE, SEVEN][next(4) as usize]).collect();
            segments.push(active(0, first as i32, &funcs));
        }
        let of = |lazy: bool| {
            let module = Module::from_desc(&engine, module_of(lazy, WIDE, segments.clone()), &Bodies).unwrap();
            Fixture::of(&engine, &module)
        };
        let (mut lazy, mut filled) = (of(true), of(false));
        for index in 0..WIDE as i32 + 1 {
            assert_eq!(lazy.call("via", index), filled.call("via", index), "round {round}, element {index}");
        }
    }
}

#[test]
fn every_instance_has_elements_of_its_own() {
    let engine = Engine::new(&Config::default()).unwrap();
    let module = Module::from_desc(&engine, module(true), &Bodies).unwrap();
    let mut first = Fixture::of(&engine, &module);
    assert_eq!(first.call("via", 2), Ok(21));
    // A second instance in the same store, and one in another, start with nothing applied.
    let mut thread = Thread::new(&first.store).unwrap();
    let second = Instance::new(&first.store, &module, &[], &mut thread).unwrap();
    let via = second.func(&first.store, "via").unwrap().unwrap();
    for (index, result) in [(9, 21), (2, 21), (3, 40)] {
        let results = thread.call(via, &[Val::I32(index), Val::I32(20)]).unwrap();
        assert!(matches!(results[..], [Val::I32(got)] if got == result), "{index}: {results:?}");
    }
    let mut other = Fixture::of(&engine, &module);
    assert_eq!(other.call("tail", 10), Ok(19));
    assert_eq!(first.call("tail", 10), Ok(19));
}

#[test]
fn a_stored_module_is_loaded_with_its_table_still_lazy() {
    let engine = Engine::new(&Config::default()).unwrap();
    let module = Module::from_desc(&engine, module(true), &Bodies).unwrap();
    let path = std::env::temp_dir().join(format!("wasmos-engine-lazy-{}.bin", std::process::id()));
    module.save_to(&path).unwrap();
    let loaded = Module::load(&engine, &path).unwrap().unwrap();
    std::fs::remove_file(&path).unwrap();
    let (mut stored, mut made) = (Fixture::of(&engine, &loaded), Fixture::of(&engine, &module));
    for index in -1..18 {
        assert_eq!(stored.call("via", index), made.call("via", index), "{index}");
    }
}

/// The error of a description that cannot be compiled.
fn refused(desc: ModuleDesc) -> String {
    let engine = Engine::new(&Config::default()).unwrap();
    match Module::from_desc(&engine, desc, &Bodies) {
        Err(Error::Compile(error)) => error.to_string(),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("a module that should have been refused"),
    }
}

#[test]
fn only_a_table_nothing_else_reaches_can_be_lazy() {
    // One that is exported: an embedder or another module could read and write it.
    let mut desc = module(true);
    desc.exports.push(Export { name: "table".into(), kind: ExternKind::Table, index: 0 });
    assert!(refused(desc).contains("cannot be filled lazily"));

    // One that is imported, and one there is not.
    let mut desc = module(true);
    let ty = desc.tables[0];
    desc.imports.push(Import { module: "host".into(), name: "table".into(), kind: ImportKind::Table(ty) });
    desc.imported_tables = 1;
    assert!(refused(desc).contains("cannot be filled lazily"));
    let mut desc = module(true);
    desc.extensions.lazy_tables = vec![1];
    assert!(refused(desc).contains("cannot be filled lazily"));

    // One that does not hold functions.
    let mut desc = module(true);
    desc.tables[0].element = RefType::ExternRef;
    desc.elements.clear();
    assert!(refused(desc).contains("cannot be filled lazily"));

    // A list that is not in order.
    let mut desc = module(true);
    desc.tables.push(desc.tables[0]);
    desc.extensions.lazy_tables = vec![1, 0];
    assert!(refused(desc).contains("not sorted"));
}

#[test]
fn every_segment_of_a_lazy_table_is_known_from_the_module_alone() {
    // A segment that does not fit would be a trap at instantiation, which applies none.
    let mut desc = module(true);
    desc.elements.push(active(0, 15, &[INC, DEC]));
    assert!(refused(desc).contains("does not fit"));

    // An offset that an import decides.
    let mut desc = module(true);
    let global = GlobalType { content: ValType::I32, mutable: false };
    desc.imports.push(Import { module: "host".into(), name: "at".into(), kind: ImportKind::Global(global) });
    desc.globals.push(global);
    desc.imported_globals = 1;
    let offset = ConstExpr { ops: vec![ConstOp::GlobalGet(0)] };
    desc.elements.push(ElementSegment { kind: ElementKind::Active { table: 0, offset }, ..active(0, 0, &[INC]) });
    assert!(refused(desc).contains("at a constant offset"));

    // A list of expressions.
    let mut desc = module(true);
    let items = ElementItems::Exprs(vec![ConstExpr { ops: vec![ConstOp::RefNull(RefType::FuncRef)] }]);
    desc.elements.push(ElementSegment { items, ..active(0, 0, &[]) });
    assert!(refused(desc).contains("at a constant offset"));

    // The same segments for a table that is filled at instantiation are fine.
    let engine = Engine::new(&Config::default()).unwrap();
    let mut desc = module(false);
    let items = ElementItems::Exprs(vec![ConstExpr { ops: vec![ConstOp::RefNull(RefType::FuncRef)] }]);
    desc.elements.push(ElementSegment { items, ..active(0, 0, &[]) });
    assert!(Module::from_desc(&engine, desc, &Bodies).is_ok());
}
