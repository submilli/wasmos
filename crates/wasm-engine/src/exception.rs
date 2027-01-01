//! Exceptions: what the embedder is given of one that nothing caught, and what a thread
//! keeps of the ones its code has thrown (`docs/wasm-engine.md` §7.6).
//!
//! To compiled code a reference to an exception is the address of a block of words
//! (`layout::exception`): the identity of its tag, then its values. The thread that threw
//! it owns the block. A module can have such a reference only in a local or on the stack
//! of the function that caught it, so an exception is needed for as long as that function's
//! frame is there and no longer, and the thread frees it by that rule: each exception has
//! the frame that holds it, a stack grows down, and a frame below the one that is running
//! has returned. Nothing is counted and nothing is traced.

use wasmos_wasm_compile::layout::{exception, VALUE_SLOT};

use crate::context::Context;
use crate::error::Error;
use crate::store::Store;
use crate::tag::Tag;
use crate::val::Val;

/// An exception that left compiled code: its tag and the values it carries.
///
/// A call returns one as [`Error::Exception`] when compiled code threw and nothing caught.
/// A host function that returns one throws it: the code that called the host function can
/// catch it, and that is also how an exception goes on through a host function that called
/// back into compiled code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exception {
    tag: Tag,
    values: Vec<Val>,
}

impl Exception {
    /// An exception of `tag` with `values`, which have to be of the tag's type.
    pub fn new(store: &Store, tag: Tag, values: &[Val]) -> Result<Self, Error> {
        let ty = tag.ty(store)?;
        let fits = values.len() == ty.params().len()
            && values.iter().zip(ty.params()).all(|(value, ty)| value.ty() == *ty);
        if !fits {
            return Err(Error::Arguments(format!("values that do not match a tag of {ty}")));
        }
        Ok(Self { tag, values: values.to_vec() })
    }

    /// The tag it was thrown with.
    pub fn tag(&self) -> Tag {
        self.tag
    }

    /// The values it carries, in the order of the tag's parameters.
    pub fn values(&self) -> &[Val] {
        &self.values
    }
}

const LOST: Error = Error::Internal("an exception the thread does not have");

/// Where value `index` of an exception is in its block.
fn value_offset(index: usize) -> Option<i32> {
    let offset = u32::try_from(index).ok()?.checked_mul(VALUE_SLOT)?;
    i32::try_from(offset.checked_add(exception::HEADER)?).ok()
}

/// One exception of a thread.
struct Record {
    /// What compiled code has the address of.
    block: Context,
    /// The frame pointer of the function that holds a reference to it, or zero for one
    /// that no function holds: it is on its way to a handler, or was caught without a
    /// reference and is of no more use.
    holder: usize,
}

/// The exceptions of a thread.
#[derive(Default)]
pub(crate) struct Exceptions {
    records: Vec<Record>,
}

impl Exceptions {
    /// How many there are.
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    fn record(&self, address: usize) -> Result<&Record, Error> {
        self.records.iter().find(|record| record.block.address() == address).ok_or(LOST)
    }

    /// Frees every exception but the one at `kept` that no frame from `fp` up holds: a
    /// frame below `fp` has returned, and one no frame holds was caught already.
    pub(crate) fn forget_below(&mut self, fp: usize, kept: usize) {
        self.records.retain(|record| {
            record.block.address() == kept || (record.holder != 0 && record.holder >= fp)
        });
    }

    /// A new exception with room for `values` values, that no frame holds. Returns its
    /// address.
    pub(crate) fn create(&mut self, tag: u64, values: usize) -> Result<usize, Error> {
        let bytes = value_offset(values).and_then(|bytes| u32::try_from(bytes).ok());
        let block = Context::new(bytes.ok_or(Error::Internal("a tag with too many values"))?);
        block.set(exception::TAG, tag).ok_or(LOST)?;
        let address = block.address();
        self.records.push(Record { block, holder: 0 });
        Ok(address)
    }

    /// An exception as the thread keeps one.
    pub(crate) fn throw(&mut self, store: &Store, exception: &Exception) -> Result<usize, Error> {
        let tag = store.tag_identity(exception.tag)?;
        let address = self.create(tag, exception.values.len())?;
        let record = self.record(address)?;
        for (index, value) in exception.values.iter().enumerate() {
            let cell = value.to_cell_in(store)?;
            record.block.set_pair(value_offset(index).ok_or(LOST)?, cell).ok_or(LOST)?;
        }
        Ok(address)
    }

    /// The frame at `fp` has a reference to the exception at `address` from now on. What
    /// the frame held before and has no more is freed: `roots` is every other reference
    /// it has, or `None` if that is not known.
    pub(crate) fn hold(&mut self, address: usize, fp: usize, roots: Option<&[u64]>) {
        for record in &mut self.records {
            if record.block.address() == address {
                record.holder = fp;
            }
        }
        self.records.retain(|record| {
            let at = record.block.address();
            let rooted = roots.is_none_or(|roots| roots.contains(&(at as u64)));
            at == address || record.holder > fp || (record.holder == fp && rooted)
        });
    }

    /// Takes the exception at `address` out of the thread, as the embedder is given one.
    pub(crate) fn take(&mut self, store: &Store, address: usize) -> Result<Exception, Error> {
        let at = self.records.iter().position(|record| record.block.address() == address);
        let record = self.records.swap_remove(at.ok_or(LOST)?);
        let identity = record.block.get(exception::TAG).ok_or(LOST)?;
        let (tag, data) = store.tag_by_identity(identity).ok_or(LOST)?;
        let mut values = Vec::with_capacity(data.ty.params().len());
        for (index, ty) in data.ty.params().iter().enumerate() {
            let cell = record.block.get_pair(value_offset(index).ok_or(LOST)?).ok_or(LOST)?;
            values.push(Val::from_cell_in(store, *ty, cell)?);
        }
        Ok(Exception { tag, values })
    }
}
