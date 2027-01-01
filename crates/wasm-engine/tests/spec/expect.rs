//! What a script expects of a call: values, with patterns for NaNs, or a trap by its
//! message.

use wasmos_wasm_engine::{Error, ExternRef, TrapCode, Val};
use wast::core::{AbstractHeapType, HeapType, NanPattern, WastArgCore, WastRetCore};
use wast::{WastArg, WastRet};

/// The trap a message of the suite stands for.
fn trap_of(message: &str) -> Option<TrapCode> {
    let known = [
        ("unreachable", TrapCode::Unreachable),
        ("out of bounds memory access", TrapCode::MemoryOutOfBounds),
        ("out of bounds table access", TrapCode::TableOutOfBounds),
        ("integer divide by zero", TrapCode::IntegerDivideByZero),
        ("integer overflow", TrapCode::IntegerOverflow),
        ("invalid conversion to integer", TrapCode::InvalidConversionToInteger),
        ("undefined element", TrapCode::UndefinedElement),
        ("undefined", TrapCode::UndefinedElement),
        ("uninitialized element", TrapCode::UninitializedElement),
        ("uninitialized", TrapCode::UninitializedElement),
        ("indirect call type mismatch", TrapCode::IndirectCallTypeMismatch),
        ("indirect call", TrapCode::IndirectCallTypeMismatch),
        ("call stack exhausted", TrapCode::StackExhausted),
        ("unaligned atomic", TrapCode::UnalignedAtomic),
        ("expected shared memory", TrapCode::ExpectedSharedMemory),
    ];
    known.iter().find(|(text, _)| message.starts_with(text)).map(|(_, code)| *code)
}

pub fn expect_trap(result: Result<impl std::fmt::Debug, Error>, message: &str) -> Result<(), String> {
    let wanted = trap_of(message).ok_or_else(|| format!("no trap is known as {message:?}"))?;
    match result {
        Err(Error::Trap(trap)) if trap.code() == wanted => Ok(()),
        other => Err(format!("expected the trap {message:?}, got {other:?}")),
    }
}

/// Encodes a `.wast` `(ref.extern n)` number as a non-zero `ExternRef` (adding 1 so
/// `(ref.extern 0)` is distinct from `(ref.null extern)`).
fn extern_ref(n: u32) -> ExternRef {
    ExternRef::new(u64::from(n) + 1).expect("u64::from(u32) + 1 is non-zero")
}

pub fn arg(arg: &WastArg<'_>) -> Result<Val, String> {
    #[allow(unreachable_patterns)]
    match arg {
        WastArg::Core(WastArgCore::I32(value)) => Ok(Val::I32(*value)),
        WastArg::Core(WastArgCore::I64(value)) => Ok(Val::I64(*value)),
        WastArg::Core(WastArgCore::F32(value)) => Ok(Val::F32(value.bits)),
        WastArg::Core(WastArgCore::F64(value)) => Ok(Val::F64(value.bits)),
        WastArg::Core(WastArgCore::RefNull(HeapType::Abstract {
            ty: AbstractHeapType::Func,
            ..
        })) => Ok(Val::FuncRef(None)),
        WastArg::Core(WastArgCore::RefNull(HeapType::Abstract {
            ty: AbstractHeapType::Extern,
            ..
        })) => Ok(Val::ExternRef(None)),
        WastArg::Core(WastArgCore::RefExtern(n)) => Ok(Val::ExternRef(Some(extern_ref(*n)))),
        other => Err(format!("an argument the engine has no value for: {other:?}")),
    }
}

fn nan32(bits: u32, pattern: &NanPattern<impl Sized>) -> bool {
    match pattern {
        NanPattern::CanonicalNan => bits & 0x7fff_ffff == 0x7fc0_0000,
        NanPattern::ArithmeticNan => bits & 0x7fc0_0000 == 0x7fc0_0000,
        NanPattern::Value(_) => false,
    }
}

fn nan64(bits: u64, pattern: &NanPattern<impl Sized>) -> bool {
    match pattern {
        NanPattern::CanonicalNan => bits & 0x7fff_ffff_ffff_ffff == 0x7ff8_0000_0000_0000,
        NanPattern::ArithmeticNan => bits & 0x7ff8_0000_0000_0000 == 0x7ff8_0000_0000_0000,
        NanPattern::Value(_) => false,
    }
}

/// Whether a value is what the script expects. A NaN pattern says a class of NaN, and is
/// matched against a float of either width: a script of the 1.0 suite does not say which
/// (`retired.rs`).
fn matches(actual: &Val, expected: &WastRetCore<'_>) -> bool {
    match (actual, expected) {
        (Val::I32(actual), WastRetCore::I32(expected)) => actual == expected,
        (Val::I64(actual), WastRetCore::I64(expected)) => actual == expected,
        (Val::F32(bits), WastRetCore::F32(NanPattern::Value(expected))) => *bits == expected.bits,
        (Val::F64(bits), WastRetCore::F64(NanPattern::Value(expected))) => *bits == expected.bits,
        (Val::F32(bits), WastRetCore::F32(pattern)) => nan32(*bits, pattern),
        (Val::F32(bits), WastRetCore::F64(pattern)) => nan32(*bits, pattern),
        (Val::F64(bits), WastRetCore::F32(pattern)) => nan64(*bits, pattern),
        (Val::F64(bits), WastRetCore::F64(pattern)) => nan64(*bits, pattern),
        (Val::FuncRef(None), WastRetCore::RefNull(None))
        | (Val::ExternRef(None), WastRetCore::RefNull(None)) => true,
        (
            Val::FuncRef(None),
            WastRetCore::RefNull(Some(HeapType::Abstract { ty: AbstractHeapType::Func, .. })),
        ) => true,
        (
            Val::ExternRef(None),
            WastRetCore::RefNull(Some(HeapType::Abstract { ty: AbstractHeapType::Extern, .. })),
        ) => true,
        (Val::FuncRef(Some(_)), WastRetCore::RefFunc(_)) => true,
        (Val::ExternRef(Some(_)), WastRetCore::RefExtern(None)) => true,
        (Val::ExternRef(Some(actual)), WastRetCore::RefExtern(Some(expected))) => {
            *actual == extern_ref(*expected)
        }
        (actual, WastRetCore::Either(any)) => any.iter().any(|expected| matches(actual, expected)),
        _ => false,
    }
}

pub fn expect_values(actual: &[Val], expected: &[WastRet<'_>]) -> Result<(), String> {
    let same = actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(actual, expected)| {
            #[allow(unreachable_patterns, irrefutable_let_patterns)]
            let WastRet::Core(expected) = expected
            else {
                return false;
            };
            matches(actual, expected)
        });
    if same {
        Ok(())
    } else {
        Err(format!("expected {expected:?}, got {actual:?}"))
    }
}
