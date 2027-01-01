//! Tags: what an exception is thrown with and caught by (`docs/wasm-engine.md` §7.6).

use std::sync::Arc;

use wasmos_wasm_compile::{CompileError, FuncType};

use crate::error::Error;
use crate::store::{Handle, Store};

/// A tag of a store.
pub(crate) struct TagData {
    /// Its type: the parameters are the values an exception with the tag carries.
    pub(crate) ty: FuncType,
}

/// A handle to a tag of a store. Two handles are the same tag exactly when they are equal:
/// every [`Tag::new`] and every tag a module defines is a tag of its own, whatever its
/// type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tag(pub(crate) Handle);

impl Tag {
    /// A new tag whose exceptions carry values of the parameters of `ty`, which has no
    /// results.
    pub fn new(store: &Store, ty: FuncType) -> Result<Self, Error> {
        if !ty.results().is_empty() {
            return Err(Error::Arguments(format!("a tag of type {ty}, which has results")));
        }
        if ty.has_exception() {
            return Err(Error::Compile(CompileError::ExceptionEscapes("a tag's parameters")));
        }
        store.add_tag(Arc::new(TagData { ty })).map(Self)
    }

    /// The type of the tag.
    pub fn ty(&self, store: &Store) -> Result<FuncType, Error> {
        Ok(store.tag(self.0)?.ty.clone())
    }
}
