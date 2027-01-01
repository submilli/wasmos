//! A compiled module in a file: written, and loaded again without compiling
//! (`docs/wasm-engine.md` §5.4).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::path::PathBuf;

use wasmos_wasm_engine::{
    Capture, Config, Engine, Error, Extern, Instance, Module, ModuleOptions, Store, Thread,
    TrapCode, Val,
};

/// Everything a loaded module has to bring with it: code that traps, a libcall on an old
/// processor (`f64.nearest`), segments, a table of functions, a start function, exports,
/// a tag, and a call with a handler.
const GUEST: &str = r#"(module
  (type $binary (func (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 8) "cached")
  (table 2 funcref)
  (elem (i32.const 0) $add $sub)
  (global $started (export "started") (mut i32) (i32.const 0))
  (global $sp (export "sp") (mut i32) (i32.const 64))
  (start $start)
  (func $start (global.set $started (i32.const 1)))
  (func $add (type $binary) (i32.add (local.get 0) (local.get 1)))
  (func $sub (type $binary) (i32.sub (local.get 0) (local.get 1)))
  (func (export "apply") (param i32 i32 i32) (result i32)
    (call_indirect (type $binary) (local.get 1) (local.get 2) (local.get 0)))
  (func (export "load") (param i32) (result i32) (i32.load8_u (local.get 0)))
  (func (export "nearest") (param f64) (result f64) (f64.nearest (local.get 0)))
  (tag $over (param i32))
  (func $checked (param i32) (result i32)
    (if (i32.gt_s (local.get 0) (i32.const 9)) (then (throw $over (local.get 0))))
    (local.get 0))
  (func (export "clamped") (param i32) (result i32)
    (block $h (result i32)
      (try_table (result i32) (catch $over $h) (call $checked (local.get 0)))
      (return))
    (drop)
    (i32.const 9))
  (func (export "get-sp") (result i32) (global.get $sp))
  (func (export "set-sp") (param i32) (global.set $sp (local.get 0))))"#;

/// A file of the test's own, removed when the test ends.
struct File(PathBuf);

impl File {
    fn new(name: &str) -> Self {
        let name = format!("wasmos-wasm-engine-{}-{name}.cache", std::process::id());
        Self(std::env::temp_dir().join(name))
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn check(engine: &Engine, module: &Module) {
    let store = Store::new(engine);
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, module, &[], &mut thread).unwrap();
    let mut call = |name: &str, args: &[Val]| {
        thread.call(instance.func(&store, name).unwrap().unwrap(), args)
    };
    let i32s = |args: &[i32]| args.iter().map(|arg| Val::I32(*arg)).collect::<Vec<_>>();
    assert_eq!(call("apply", &i32s(&[0, 40, 2])).unwrap(), vec![Val::I32(42)]);
    assert_eq!(call("apply", &i32s(&[1, 40, 2])).unwrap(), vec![Val::I32(38)]);
    assert_eq!(call("load", &i32s(&[8])).unwrap(), vec![Val::I32(i32::from(b'c'))]);
    assert_eq!(call("nearest", &[Val::F64(2.5f64.to_bits())]).unwrap(), vec![Val::F64(2.0f64.to_bits())]);
    assert_eq!(call("clamped", &i32s(&[7])).unwrap(), vec![Val::I32(7)]);
    assert_eq!(call("clamped", &i32s(&[70])).unwrap(), vec![Val::I32(9)]);
    let code = |error: Error| error.as_trap().unwrap().code();
    assert_eq!(code(call("apply", &i32s(&[2, 0, 0])).unwrap_err()), TrapCode::UndefinedElement);
    assert_eq!(code(call("load", &i32s(&[-1])).unwrap_err()), TrapCode::MemoryOutOfBounds);
    let Some(Extern::Global(started)) = instance.export(&store, "started").unwrap() else { panic!() };
    assert_eq!(started.get(&store).unwrap(), Val::I32(1));
}

#[test]
fn a_module_is_written_and_loaded_and_runs_as_it_did() {
    for baseline in [false, true] {
        let engine = Engine::new(&Config { baseline, ..Config::default() }).unwrap();
        let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
        check(&engine, &module);
        let file = File::new(if baseline { "baseline" } else { "host" });
        module.save_to(&file.0).unwrap();
        // The module that wrote it can go: the loaded one has everything.
        drop(module);
        let loaded = Module::load(&engine, &file.0).unwrap().unwrap();
        check(&engine, &loaded);
        // It can be loaded any number of times, and saved again to the same bytes.
        let again = Module::load(&engine, &file.0).unwrap().unwrap();
        check(&engine, &again);
        let mut bytes = Vec::new();
        again.save(&mut bytes).unwrap();
        assert_eq!(bytes, std::fs::read(&file.0).unwrap());
        assert_ne!(again.id(), loaded.id());
    }
}

#[test]
fn a_file_of_another_build_or_other_settings_is_a_miss() {
    let engine = Engine::new(&Config::default()).unwrap();
    let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
    let file = File::new("settings");
    module.save_to(&file.0).unwrap();

    // Every setting that changes what compiled code is changes the fingerprint.
    let capture = Capture { registers: true, frames: 4, stack_words: 16 };
    let others = [
        Config { safepoints: true, ..Config::default() },
        Config { memory_guard: 65536, ..Config::default() },
        Config { memory64_reservation: 1 << 30, ..Config::default() },
        Config { baseline: true, ..Config::default() },
        Config { locations: true, ..Config::default() },
        Config { force_veneers: true, ..Config::default() },
    ];
    for config in others {
        let other = Engine::new(&config).unwrap();
        assert_ne!(other.fingerprint(), engine.fingerprint(), "{config:?}");
        assert!(Module::load(&other, &file.0).unwrap().is_none(), "{config:?}");
    }
    // One that changes only the runtime does not.
    let same = Engine::new(&Config { capture, stack_size: 1 << 21, ..Config::default() }).unwrap();
    assert_eq!(same.fingerprint(), engine.fingerprint());
    check(&same, &Module::load(&same, &file.0).unwrap().unwrap());

    // The fingerprint is in the file: one that differs there is a miss as well.
    let mut bytes = std::fs::read(&file.0).unwrap();
    bytes[8] ^= 1;
    std::fs::write(&file.0, &bytes).unwrap();
    assert!(Module::load(&engine, &file.0).unwrap().is_none());
}

#[test]
fn what_is_not_a_stored_module_is_a_miss_and_a_damaged_one_an_error() {
    let engine = Engine::new(&Config::default()).unwrap();
    let file = File::new("damaged");
    for not_one in [&b""[..], b"short", &[0u8; 4096]] {
        std::fs::write(&file.0, not_one).unwrap();
        assert!(Module::load(&engine, &file.0).unwrap().is_none());
    }
    assert!(matches!(Module::load(&engine, &File::new("missing").0), Err(Error::Resource(_))));

    let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
    let mut whole = Vec::new();
    module.save(&mut whole).unwrap();
    // Cut short anywhere after the header, or with a byte of its description changed.
    for len in [48, 100, whole.len() - 1] {
        std::fs::write(&file.0, &whole[..len]).unwrap();
        assert!(Module::load(&engine, &file.0).is_err(), "cut to {len}");
    }
    let mut damaged = whole.clone();
    damaged[60] ^= 0x40;
    std::fs::write(&file.0, &damaged).unwrap();
    assert!(Module::load(&engine, &file.0).is_err());
    std::fs::write(&file.0, &whole).unwrap();
    check(&engine, &Module::load(&engine, &file.0).unwrap().unwrap());
}

#[test]
fn what_a_module_was_compiled_with_is_in_the_file() {
    // Thread-scoped globals are a property of the compiled module: a loaded one has them.
    let engine = Engine::new(&Config::default()).unwrap();
    let options = ModuleOptions { thread_globals: true, ..ModuleOptions::default() };
    let wasm = wat::parse_str(GUEST).unwrap();
    let file = File::new("options");
    Module::with_options(&engine, &wasm, &options).unwrap().save_to(&file.0).unwrap();
    let module = Module::load(&engine, &file.0).unwrap().unwrap();

    let store = Store::new(&engine);
    let (mut a, mut b) = (Thread::new(&store).unwrap(), Thread::new(&store).unwrap());
    let instance = Instance::new(&store, &module, &[], &mut a).unwrap();
    let set = instance.func(&store, "set-sp").unwrap().unwrap();
    let get = instance.func(&store, "get-sp").unwrap().unwrap();
    a.call(set, &[Val::I32(1)]).unwrap();
    assert_eq!(b.call(get, &[]).unwrap(), vec![Val::I32(64)]);
    assert_eq!(a.call(get, &[]).unwrap(), vec![Val::I32(1)]);
}
