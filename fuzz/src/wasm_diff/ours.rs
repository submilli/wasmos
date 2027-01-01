//! A plan, run in `wasmos-wasm-engine`.

use std::sync::OnceLock;

use wasmos_wasm_engine::{
    Config, Engine, Error, Extern, Func, FuncType, Global, GlobalType, Instance, Module, Store,
    Thread, TrapCode, Val, ValType,
};

use super::{host, Host, Instantiated, Outcome, Plan, Trace, Trap, Value, K};

fn engine() -> Result<&'static Engine, String> {
    static ENGINE: OnceLock<Result<Engine, String>> = OnceLock::new();
    ENGINE
        .get_or_init(|| Engine::new(&Config::default()).map_err(|err| err.to_string()))
        .as_ref()
        .map_err(Clone::clone)
}

fn value(val: Val) -> Value {
    match val {
        Val::I32(v) => Value::I32(v),
        Val::I64(v) => Value::I64(v),
        Val::F32(bits) => Value::F32(bits),
        Val::F64(bits) => Value::F64(bits),
        Val::V128(bits) => Value::V128(bits),
        Val::FuncRef(opt) => Value::FuncRef(opt.is_some()),
        Val::ExternRef(opt) => Value::ExternRef(opt.is_some()),
    }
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
    };
    let func = Func::new(store, ty, move |_, args, results| {
        let args: Vec<Value> = args.iter().copied().map(value).collect();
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

pub(super) fn run(plan: &Plan) -> Result<Trace, String> {
    let engine = engine()?;
    let mut trace = Trace::default();
    let module = match Module::new(engine, &plan.wasm) {
        Ok(module) => module,
        Err(Error::Compile(why)) => {
            trace.refused = Some(why.to_string());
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
        Err(other) => return Err(other.to_string()),
    };
    trace.instantiated = Some(Instantiated::Yes);

    for call in &plan.calls {
        let func = instance.func(&store, &call.export).map_err(unexpected)?;
        let func = func.ok_or_else(|| format!("no export {}", call.export))?;
        let args: Vec<Val> = call.args.iter().copied().map(val).collect();
        trace.calls.push(match thread.call(func, &args) {
            Ok(values) => Outcome::Returned(values.into_iter().map(value).collect()),
            Err(Error::Trap(raised)) => Outcome::Trapped(trap(raised.code())?),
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
            Some(Extern::Global(global)) => trace.globals.push(value(global.get(&store).map_err(unexpected)?)),
            _ => return Err(format!("no global {name}")),
        }
    }
    Ok(trace)
}
