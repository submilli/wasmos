//! A plan, run in Wasmtime as it is published.

use std::sync::OnceLock;

use wasmtime::{
    Config, Engine, Extern, Func, FuncType, Global, GlobalType, Instance, Module, Mutability, Ref,
    Store, Tag, TagType, ThrownException, Val, ValType,
};

use super::{host, Host, Instantiated, Outcome, Plan, Refused, Trace, Trap, Value, K};

fn engine() -> Result<&'static Engine, String> {
    static ENGINE: OnceLock<Result<Engine, String>> = OnceLock::new();
    ENGINE
        .get_or_init(|| {
            let mut config = Config::new();
            // Faults as signals on macOS too, so that the handlers of the two engines are of
            // one kind and each passes on what is not its own.
            config.macos_use_mach_ports(false);
            // What the engine has beyond WebAssembly 1.0, said and not left to a default.
            config.wasm_bulk_memory(true);
            config.wasm_extended_const(true);
            config.wasm_multi_value(true);
            config.wasm_reference_types(true);
            config.wasm_memory64(true);
            config.wasm_tail_call(true);
            config.wasm_threads(true);
            config.wasm_simd(true);
            config.wasm_relaxed_simd(false);
            config.wasm_exceptions(true);
            Engine::new(&config).map_err(|err| err.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn value(val: &Val) -> Result<Value, String> {
    Ok(match val {
        Val::I32(v) => Value::I32(*v),
        Val::I64(v) => Value::I64(*v),
        Val::F32(bits) => Value::F32(*bits),
        Val::F64(bits) => Value::F64(*bits),
        Val::V128(bits) => Value::V128(bits.as_u128()),
        Val::FuncRef(opt) => Value::FuncRef(opt.is_some()),
        Val::ExternRef(opt) => Value::ExternRef(opt.is_some()),
        other => return Err(format!("a value the engine does not support: {other:?}")),
    })
}

fn val(value: Value) -> Val {
    match value {
        Value::I32(v) => Val::I32(v),
        Value::I64(v) => Val::I64(v),
        Value::F32(bits) => Val::F32(bits),
        Value::F64(bits) => Val::F64(bits),
        Value::V128(bits) => Val::V128(wasmtime::V128::from(bits)),
        Value::FuncRef(_) => Val::FuncRef(None),
        Value::ExternRef(_) => Val::ExternRef(None),
    }
}

/// The trap an error of Wasmtime is, or the error's text if it is none.
fn trap(err: &wasmtime::Error) -> Result<Trap, String> {
    use wasmtime::Trap as Theirs;
    Ok(match err.downcast_ref::<Theirs>() {
        Some(Theirs::UnreachableCodeReached) => Trap::Unreachable,
        Some(Theirs::MemoryOutOfBounds) => Trap::MemoryOutOfBounds,
        Some(Theirs::IntegerDivisionByZero) => Trap::IntegerDivideByZero,
        Some(Theirs::IntegerOverflow) => Trap::IntegerOverflow,
        Some(Theirs::BadConversionToInteger) => Trap::InvalidConversionToInteger,
        Some(Theirs::TableOutOfBounds) => Trap::UndefinedElement,
        Some(Theirs::IndirectCallToNull) => Trap::UninitializedElement,
        Some(Theirs::BadSignature) => Trap::IndirectCallTypeMismatch,
        Some(Theirs::StackOverflow) => Trap::StackExhausted,
        Some(Theirs::HeapMisaligned) => Trap::UnalignedAtomic,
        Some(Theirs::AtomicWaitNonSharedMemory) => Trap::ExpectedSharedMemory,
        Some(Theirs::NullReference) => Trap::NullException,
        _ => return Err(format!("{err:?}")),
    })
}

fn import(store: &mut Store<()>, which: Host) -> Result<Extern, String> {
    let engine = store.engine().clone();
    let ty = match which {
        Host::Add => FuncType::new(&engine, [ValType::I32, ValType::I32], [ValType::I32]),
        Host::Mix => FuncType::new(&engine, [ValType::I64, ValType::F64], [ValType::F64]),
        Host::Fail => FuncType::new(&engine, [ValType::I32], []),
        Host::K => {
            let ty = GlobalType::new(ValType::I64, Mutability::Const);
            let global = Global::new(store, ty, Val::I64(K)).map_err(|err| err.to_string())?;
            return Ok(Extern::Global(global));
        }
        Host::T => {
            let ty = TagType::new(FuncType::new(&engine, [ValType::I64], []));
            return Tag::new(store, &ty).map(Extern::Tag).map_err(|err| err.to_string());
        }
    };
    let func = Func::new(store, ty, move |_, args, results| {
        let args = args.iter().map(value).collect::<Result<Vec<_>, _>>();
        let args = args.map_err(wasmtime::Error::msg)?;
        let returned = host(which, &args).ok_or(wasmtime::Trap::UnreachableCodeReached)?;
        for (slot, value) in results.iter_mut().zip(returned) {
            *slot = val(value);
        }
        Ok(())
    });
    Ok(Extern::Func(func))
}

/// The values of the exception a call just ended in, and its tag, if `err` is one.
fn thrown(store: &mut Store<()>, err: &wasmtime::Error) -> Result<Option<(Tag, Vec<Value>)>, String> {
    if err.downcast_ref::<ThrownException>().is_none() {
        return Ok(None);
    }
    let exception = store.take_pending_exception().ok_or("an exception that is not pending")?;
    let tag = exception.tag(&mut *store).map_err(|err| err.to_string())?;
    let fields: Vec<Val> = exception.fields(&*store).map_err(|err| err.to_string())?.collect();
    Ok(Some((tag, fields.iter().map(value).collect::<Result<_, _>>()?)))
}

/// Whether upstream takes the module, and nothing else.
pub(super) fn compile(plan: &Plan) -> Trace {
    let refused = engine().and_then(|engine| {
        Module::new(engine, &plan.wasm).map(|_| ()).map_err(|why| format!("{why:?}"))
    });
    Trace { refused: refused.err().map(Refused::Other), ..Trace::default() }
}

pub(super) fn run(plan: &Plan) -> Result<Trace, String> {
    let engine = engine()?;
    let mut trace = Trace::default();
    let module = match Module::new(engine, &plan.wasm) {
        Ok(module) => module,
        Err(why) => {
            trace.refused = Some(Refused::Other(format!("{why:?}")));
            return Ok(trace);
        }
    };
    let mut store = Store::new(engine, ());
    let imports = plan
        .imports
        .iter()
        .map(|which| import(&mut store, *which))
        .collect::<Result<Vec<_>, _>>()?;
    let instance = match Instance::new(&mut store, &module, &imports) {
        Ok(instance) => instance,
        Err(err) => {
            // A segment out of bounds and a start function that traps both come as a trap.
            trace.instantiated = Some(match thrown(&mut store, &err)? {
                Some((_, values)) => Instantiated::StartThrew(values),
                None => Instantiated::StartTrapped(trap(&err)?),
            });
            return Ok(trace);
        }
    };
    trace.instantiated = Some(Instantiated::Yes);
    let mut tags = Vec::new();
    for name in &plan.tags {
        tags.push(instance.get_tag(&mut store, name).ok_or_else(|| format!("no tag {name}"))?);
    }

    for call in &plan.calls {
        let func = instance.get_func(&mut store, &call.export);
        let func = func.ok_or_else(|| format!("no export {}", call.export))?;
        let args: Vec<Val> = call.args.iter().copied().map(val).collect();
        let mut results = vec![Val::I32(0); func.ty(&store).results().len()];
        trace.calls.push(match func.call(&mut store, &args, &mut results) {
            Ok(()) => Outcome::Returned(results.iter().map(value).collect::<Result<_, _>>()?),
            Err(err) => match thrown(&mut store, &err)? {
                Some((tag, values)) => {
                    let tag = tags.iter().position(|known| Tag::eq(known, &tag, &store));
                    let tag = tag.ok_or("an exception with a tag that is not the module's")?;
                    Outcome::Threw(tag, values)
                }
                None => Outcome::Trapped(trap(&err)?),
            },
        });
    }

    if let Some(name) = &plan.memory {
        let memory = instance.get_memory(&mut store, name);
        let memory = memory.ok_or_else(|| format!("no export {name}"))?;
        trace.memory = Some(memory.data(&store).to_vec());
    }
    for name in &plan.tables {
        let table = instance.get_table(&mut store, name);
        let table = table.ok_or_else(|| format!("no table {name}"))?;
        let size = table.size(&store);
        let mut slots = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        for index in 0..size {
            let slot = table.get(&mut store, index);
            let non_null = match slot {
                Some(Ref::Func(opt)) => opt.is_some(),
                Some(Ref::Extern(opt)) => opt.is_some(),
                other => return Err(format!("unexpected table slot {other:?}")),
            };
            slots.push(non_null);
        }
        trace.tables.push(slots);
    }
    for name in &plan.globals {
        let global = instance.get_global(&mut store, name);
        let global = global.ok_or_else(|| format!("no global {name}"))?;
        trace.globals.push(value(&global.get(&mut store))?);
    }
    Ok(trace)
}
