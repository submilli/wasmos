//! A plan, run in `wasmos-wasm-engine`.

use std::sync::OnceLock;

use wasmos_wasm_engine::{
    CompileError, Config, Engine, Error, Exception, Extern, Func, FuncType, Global, GlobalType,
    Instance, Module, Store, Tag, Thread, TrapCode, Val, ValType,
};

use super::{host, Host, Instantiated, Outcome, Plan, Refused, Trace, Trap, Value, K};

/// The engine, or the one that sends every call between two functions through a veneer
/// (`docs/wasm-engine.md` §5.2), which is another only on arm64.
fn engine(force_veneers: bool) -> Result<&'static Engine, String> {
    static ENGINES: [OnceLock<Result<Engine, String>>; 2] = [OnceLock::new(), OnceLock::new()];
    let [plain, forced] = &ENGINES;
    (if force_veneers { forced } else { plain })
        .get_or_init(|| {
            let config = Config { force_veneers, ..Config::default() };
            Engine::new(&config).map_err(|err| err.to_string())
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn value(val: Val) -> Result<Value, String> {
    Ok(match val {
        Val::I32(v) => Value::I32(v),
        Val::I64(v) => Value::I64(v),
        Val::F32(bits) => Value::F32(bits),
        Val::F64(bits) => Value::F64(bits),
        Val::V128(bits) => Value::V128(bits),
        Val::FuncRef(opt) => Value::FuncRef(opt.is_some()),
        Val::ExternRef(opt) => Value::ExternRef(opt.is_some()),
        // No module the engine takes lets an embedder see one.
        Val::ExnRef => return Err("a reference to an exception outside its function".into()),
    })
}

fn values(vals: &[Val]) -> Result<Vec<Value>, String> {
    vals.iter().copied().map(value).collect()
}

fn val(value: Value) -> Val {
    match value {
        Value::I32(v) => Val::I32(v),
        Value::I64(v) => Val::I64(v),
        Value::F32(bits) => Val::F32(bits),
        Value::F64(bits) => Val::F64(bits),
        Value::V128(bits) => Val::V128(bits),
        Value::FuncRef(_) => Val::FuncRef(None),
        Value::ExternRef(_) => Val::ExternRef(None),
    }
}

fn trap(code: TrapCode) -> Result<Trap, String> {
    Ok(match code {
        TrapCode::Unreachable => Trap::Unreachable,
        TrapCode::MemoryOutOfBounds => Trap::MemoryOutOfBounds,
        TrapCode::IntegerDivideByZero => Trap::IntegerDivideByZero,
        TrapCode::IntegerOverflow => Trap::IntegerOverflow,
        TrapCode::InvalidConversionToInteger => Trap::InvalidConversionToInteger,
        TrapCode::UndefinedElement | TrapCode::TableOutOfBounds => Trap::UndefinedElement,
        TrapCode::UninitializedElement => Trap::UninitializedElement,
        TrapCode::IndirectCallTypeMismatch => Trap::IndirectCallTypeMismatch,
        TrapCode::StackExhausted => Trap::StackExhausted,
        TrapCode::UnalignedAtomic => Trap::UnalignedAtomic,
        TrapCode::ExpectedSharedMemory => Trap::ExpectedSharedMemory,
        TrapCode::NullException => Trap::NullException,
        other => return Err(format!("a trap the embedder should never see: {other:?}")),
    })
}

fn import(store: &Store, which: Host) -> Result<Extern, Error> {
    let ty = match which {
        Host::Add => FuncType::new([ValType::I32, ValType::I32], [ValType::I32]),
        Host::Mix => FuncType::new([ValType::I64, ValType::F64], [ValType::F64]),
        Host::Fail => FuncType::new([ValType::I32], []),
        Host::K => {
            let ty = GlobalType { content: ValType::I64, mutable: false };
            return Ok(Extern::Global(Global::new(store, ty, Val::I64(K))?));
        }
        Host::T => return Ok(Extern::Tag(Tag::new(store, FuncType::new([ValType::I64], []))?)),
    };
    let func = Func::new(store, ty, move |_, args, results| {
        let args = values(args).map_err(Error::host)?;
        // A trap of the host's own: what upstream's host function raises too.
        let returned = host(which, &args)
            .ok_or_else(|| Error::from(wasmos_wasm_engine::Trap::new(TrapCode::Unreachable)))?;
        for (slot, value) in results.iter_mut().zip(returned) {
            *slot = val(value);
        }
        Ok(())
    })?;
    Ok(Extern::Func(func))
}

pub(super) fn run(plan: &Plan, force_veneers: bool) -> Result<Trace, String> {
    let engine = engine(force_veneers)?;
    let mut trace = Trace::default();
    let module = match Module::new(engine, &plan.wasm) {
        Ok(module) => module,
        Err(Error::Compile(CompileError::ExceptionEscapes(_))) => {
            trace.refused = Some(Refused::Restriction);
            return Ok(trace);
        }
        Err(Error::Compile(why)) => {
            trace.refused = Some(Refused::Other(why.to_string()));
            return Ok(trace);
        }
        Err(other) => return Err(other.to_string()),
    };
    let unexpected = |err: Error| err.to_string();
    let store = Store::new(engine);
    let mut thread = Thread::new(&store).map_err(unexpected)?;
    let imports = plan
        .imports
        .iter()
        .map(|which| import(&store, *which))
        .collect::<Result<Vec<_>, _>>()
        .map_err(unexpected)?;
    let instance = match Instance::new(&store, &module, &imports, &mut thread) {
        Ok(instance) => instance,
        Err(Error::Trap(raised)) => {
            trace.instantiated = Some(Instantiated::StartTrapped(trap(raised.code())?));
            return Ok(trace);
        }
        Err(Error::Exception(thrown)) => {
            trace.instantiated = Some(Instantiated::StartThrew(values(thrown.values())?));
            return Ok(trace);
        }
        Err(other) => return Err(other.to_string()),
    };
    trace.instantiated = Some(Instantiated::Yes);
    let mut tags = Vec::new();
    for name in &plan.tags {
        match instance.export(&store, name).map_err(unexpected)? {
            Some(Extern::Tag(tag)) => tags.push(tag),
            _ => return Err(format!("no tag {name}")),
        }
    }
    // Which of the module's tags an exception has: the first that is the same tag.
    let threw = |thrown: &Exception| {
        let tag = tags.iter().position(|tag| *tag == thrown.tag());
        let tag = tag.ok_or("an exception with a tag that is not the module's")?;
        Ok::<_, String>(Outcome::Threw(tag, values(thrown.values())?))
    };

    for call in &plan.calls {
        let func = instance.func(&store, &call.export).map_err(unexpected)?;
        let func = func.ok_or_else(|| format!("no export {}", call.export))?;
        let args: Vec<Val> = call.args.iter().copied().map(val).collect();
        trace.calls.push(match thread.call(func, &args) {
            Ok(returned) => Outcome::Returned(values(&returned)?),
            Err(Error::Trap(raised)) => Outcome::Trapped(trap(raised.code())?),
            Err(Error::Exception(thrown)) => threw(&thrown)?,
            Err(other) => return Err(other.to_string()),
        });
    }

    if let Some(name) = &plan.memory {
        let memory = instance.memory(&store, name).map_err(unexpected)?;
        let memory = memory.ok_or_else(|| format!("no export {name}"))?;
        let pages = usize::try_from(memory.size(&store).map_err(unexpected)?).unwrap_or(usize::MAX);
        let mut bytes = vec![0u8; pages.saturating_mul(65536)];
        memory.read(&store, 0, &mut bytes).map_err(unexpected)?;
        trace.memory = Some(bytes);
    }
    for name in &plan.tables {
        let table = instance.table(&store, name).map_err(unexpected)?;
        let table = table.ok_or_else(|| format!("no table {name}"))?;
        let size = table.size(&store).map_err(unexpected)?;
        let mut slots = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        for index in 0..size {
            let slot = table.get(&store, index).map_err(unexpected)?;
            slots.push(matches!(slot, Val::FuncRef(Some(_)) | Val::ExternRef(Some(_))));
        }
        trace.tables.push(slots);
    }
    for name in &plan.globals {
        match instance.export(&store, name).map_err(unexpected)? {
            Some(Extern::Global(global)) => {
                trace.globals.push(value(global.get(&store).map_err(unexpected)?)?);
            }
            _ => return Err(format!("no global {name}")),
        }
    }
    Ok(trace)
}
