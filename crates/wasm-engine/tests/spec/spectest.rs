//! The `spectest` module that the scripts of the suite import from: a few globals, a
//! table, a memory and functions that print, as the specification's interpreter has them.

use std::collections::HashMap;

use wasmos_wasm_engine::{
    Error, Extern, Func, FuncType, Global, GlobalType, Memory, MemoryType, RefType, Store, Table,
    TableType, Val, ValType,
};

pub fn exports(store: &Store) -> Result<HashMap<String, Extern>, Error> {
    let mut exports = HashMap::new();
    let print = |params: &[ValType]| {
        Func::new(store, FuncType::new(params.iter().copied(), []), |_, _, _| Ok(()))
    };
    let prints: [(&str, &[ValType]); 7] = [
        ("print", &[]),
        ("print_i32", &[ValType::I32]),
        ("print_i64", &[ValType::I64]),
        ("print_f32", &[ValType::F32]),
        ("print_f64", &[ValType::F64]),
        ("print_i32_f32", &[ValType::I32, ValType::F32]),
        ("print_f64_f64", &[ValType::F64, ValType::F64]),
    ];
    for (name, params) in prints {
        exports.insert(name.to_string(), Extern::Func(print(params)?));
    }
    let globals = [
        ("global_i32", Val::I32(666)),
        ("global_i64", Val::I64(666)),
        ("global_f32", Val::f32(666.6)),
        ("global_f64", Val::f64(666.6)),
    ];
    for (name, value) in globals {
        let ty = GlobalType { content: value.ty(), mutable: false };
        exports.insert(name.to_string(), Extern::Global(Global::new(store, ty, value)?));
    }
    let table = TableType::new(RefType::FuncRef, 10, Some(20));
    exports.insert("table".to_string(), Extern::Table(Table::new(store, table, Val::FuncRef(None))?));
    let table64 = TableType::new64(RefType::FuncRef, 10, Some(20));
    exports.insert(
        "table64".to_string(),
        Extern::Table(Table::new(store, table64, Val::FuncRef(None))?),
    );
    let memory = MemoryType::new(1, Some(2));
    exports.insert("memory".to_string(), Extern::Memory(Memory::new(store, memory)?));
    Ok(exports)
}
