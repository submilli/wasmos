//! What can go wrong while a module is compiled.

use std::fmt;

/// An error from parsing, validating or compiling a module.
#[derive(Debug)]
pub enum CompileError {
    /// The bytes are not a Wasm module: the binary format is broken.
    Malformed {
        /// What the parser said.
        message: String,
        /// The offset in the binary it said it at.
        offset: u64,
    },
    /// The module is well formed but not valid, or uses something the engine does not accept.
    Invalid {
        /// What the validator said.
        message: String,
        /// The offset in the binary it said it at.
        offset: u64,
    },
    /// The module is valid, and puts a reference to an exception where the engine keeps
    /// none: the engine frees an exception when the function that caught it has returned,
    /// so a reference to one may be the type of a local or of a block and of nothing else
    /// (`docs/wasm-engine.md` §2.3). Names where it was found. A module that is also not
    /// valid is reported as that, never as this.
    ExceptionEscapes(&'static str),
    /// Something is larger than the engine can represent. Names what.
    TooLarge(&'static str),
    /// The host is not one the engine compiles for.
    UnsupportedHost(String),
    /// Cranelift refused a function.
    Codegen(String),
    /// A body that is not WebAssembly was refused: by the embedder's source, or because
    /// what the source built is not a function.
    Body(String),
    /// The compiler found its own state wrong. A bug in the engine, reported, not a panic.
    Internal(&'static str),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { message, offset } => {
                write!(f, "malformed module: {message} (at offset {offset:#x})")
            }
            Self::Invalid { message, offset } => {
                write!(f, "invalid module: {message} (at offset {offset:#x})")
            }
            Self::ExceptionEscapes(place) => write!(
                f,
                "a reference to an exception in {place}: it can only be the type of a local \
                 or of a block"
            ),
            Self::TooLarge(what) => write!(f, "{what} is too large"),
            Self::UnsupportedHost(why) => write!(f, "unsupported host: {why}"),
            Self::Codegen(why) => write!(f, "code generation failed: {why}"),
            Self::Body(why) => write!(f, "a function body was refused: {why}"),
            Self::Internal(why) => write!(f, "internal compiler error: {why}"),
        }
    }
}

impl std::error::Error for CompileError {}

impl CompileError {
    /// An error of the parser, before validation has accepted anything.
    pub(crate) fn malformed(err: &wasmparser::BinaryReaderError) -> Self {
        Self::Malformed { message: err.message().to_string(), offset: err.offset() }
    }

    /// An error of the validator.
    pub(crate) fn invalid(err: &wasmparser::BinaryReaderError) -> Self {
        Self::Invalid { message: err.message().to_string(), offset: err.offset() }
    }
}
