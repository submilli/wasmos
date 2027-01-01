//! What the engine can refuse or fail at.

use std::fmt;
use std::io;

use wasmos_wasm_compile::CompileError;

use crate::exception::Exception;
use crate::trap::Trap;

/// An error of the engine.
#[derive(Debug)]
pub enum Error {
    /// The module is malformed or invalid, or could not be compiled.
    Compile(CompileError),
    /// The module cannot be instantiated with what it was given: an import is missing or of
    /// another type, or a segment does not fit.
    Link(String),
    /// Compiled code trapped.
    Trap(Trap),
    /// Compiled code threw an exception and nothing caught it.
    Exception(Exception),
    /// A host function returned this.
    Host(Box<dyn std::error::Error + Send + Sync>),
    /// The host refused memory or address space.
    Resource(io::Error),
    /// A handle was used with a store, or a module with an engine, that it is not of.
    WrongStore,
    /// A call was given the wrong number or types of values.
    Arguments(String),
    /// The thread is in the middle of a call, or has none to resume.
    Busy,
    /// The thread is being dropped; the host function that was told so has to return.
    Cancelled,
    /// The engine found its own state inconsistent. A bug.
    Internal(&'static str),
}

impl Error {
    /// An error of a host function.
    pub fn host(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Host(error.into())
    }

    /// The exception, if this is one that nothing caught.
    pub fn as_exception(&self) -> Option<&Exception> {
        match self {
            Self::Exception(exception) => Some(exception),
            _ => None,
        }
    }

    /// The trap, if this is one.
    pub fn as_trap(&self) -> Option<&Trap> {
        match self {
            Self::Trap(trap) => Some(trap),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compile(err) => write!(f, "{err}"),
            Self::Link(why) => write!(f, "{why}"),
            Self::Trap(trap) => write!(f, "{trap}"),
            Self::Exception(_) => f.write_str("an exception that nothing caught"),
            Self::Host(err) => write!(f, "{err}"),
            Self::Resource(err) => write!(f, "the host refused memory: {err}"),
            Self::WrongStore => f.write_str("a handle of another store"),
            Self::Arguments(why) => write!(f, "{why}"),
            Self::Busy => f.write_str("the thread is in another call"),
            Self::Cancelled => f.write_str("the thread is being dropped"),
            Self::Internal(what) => write!(f, "engine bug: {what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Compile(err) => Some(err),
            Self::Trap(trap) => Some(trap),
            Self::Host(err) => Some(&**err),
            Self::Resource(err) => Some(err),
            _ => None,
        }
    }
}

impl From<CompileError> for Error {
    fn from(err: CompileError) -> Self {
        Self::Compile(err)
    }
}

impl From<Trap> for Error {
    fn from(trap: Trap) -> Self {
        Self::Trap(trap)
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Resource(err)
    }
}
