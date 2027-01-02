//! What a module that was loaded leaves in its file (`docs/wasm-engine.md` §5.4): the
//! source locations of its code, its trap sites and the bytes of its data segments.
//!
//! Together they are most of a stored module that is not its code, and a process that runs
//! the module looks at little of them: a location when a trap is described, a trap site
//! when an instruction faults, a data segment when the module is instantiated. So they are
//! the end of the file, mapped as the code is, and the pages that are read are the file's,
//! shared by every process that has the module and held by none.

use std::sync::Arc;

use wasmos_wasm_compile::{TrapCode, TrapSite};

use crate::sys::FileBytes;

/// The end of a module's file: mapped, or read where the engine maps no files.
pub(crate) enum Tail {
    Mapped(FileBytes),
    Read(Vec<u8>),
}

impl Tail {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Mapped(file) => file.bytes(),
            Self::Read(bytes) => bytes,
        }
    }
}

/// A part of a module's file that is kept there.
pub(crate) struct Kept {
    tail: Arc<Tail>,
    at: usize,
    len: usize,
}

impl Kept {
    /// The `len` bytes at `at` of `tail`, which has them.
    pub(crate) fn new(tail: &Arc<Tail>, at: usize, len: usize) -> Option<Self> {
        let end = at.checked_add(len)?;
        (end <= tail.bytes().len()).then(|| Self { tail: Arc::clone(tail), at, len })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        let end = self.at.saturating_add(self.len);
        self.tail.bytes().get(self.at..end).unwrap_or(&[])
    }
}

/// The bytes of one trap site in a file: its offset, little-endian, and its code.
pub(crate) const TRAP_RECORD: usize = 5;

fn site(record: &[u8; TRAP_RECORD]) -> Option<TrapSite> {
    let [a, b, c, d, code] = *record;
    Some(TrapSite { offset: u32::from_le_bytes([a, b, c, d]), code: TrapCode::from_u8(code)? })
}

fn site_offset(record: &[u8; TRAP_RECORD]) -> u32 {
    let [a, b, c, d, _] = *record;
    u32::from_le_bytes([a, b, c, d])
}

/// Every trap site of a piece of code, sorted by offset.
pub(crate) enum Traps {
    /// As the compiler made them.
    Held(Vec<TrapSite>),
    /// As records in the module's file.
    Stored(Kept),
}

impl Default for Traps {
    fn default() -> Self {
        Self::Held(Vec::new())
    }
}

impl Traps {
    /// The trap of the instruction at `offset`, if it is one that was listed. The fault
    /// handler asks this: it allocates nothing and takes no lock.
    pub(crate) fn at(&self, offset: u32) -> Option<TrapCode> {
        match self {
            Self::Held(held) => {
                let at = held.binary_search_by_key(&offset, |site| site.offset).ok()?;
                held.get(at).map(|site| site.code)
            }
            Self::Stored(kept) => {
                let (records, _) = kept.bytes().as_chunks::<TRAP_RECORD>();
                let at = records.binary_search_by_key(&offset, site_offset).ok()?;
                records.get(at).and_then(site).map(|site| site.code)
            }
        }
    }

    /// All of them, in memory.
    pub(crate) fn to_vec(&self) -> Vec<TrapSite> {
        match self {
            Self::Held(held) => held.clone(),
            Self::Stored(kept) => kept.bytes().as_chunks::<TRAP_RECORD>().0.iter().filter_map(site).collect(),
        }
    }

    /// Trap sites as the bytes a file holds them in.
    pub(crate) fn encode(traps: &[TrapSite]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(traps.len().saturating_mul(TRAP_RECORD));
        for trap in traps {
            bytes.extend_from_slice(&trap.offset.to_le_bytes());
            bytes.push(trap.code as u8);
        }
        bytes
    }
}

/// The data segments of a module whose description was stored without their bytes: the
/// length of each as a 64-bit word, then the bytes of each, one after the other.
pub(crate) struct Data {
    kept: Kept,
    /// Where each segment's bytes are in what is kept, and how many.
    spans: Box<[(usize, usize)]>,
}

impl Data {
    /// The `segments` data segments in `kept`, or `None` if it does not hold that many.
    pub(crate) fn of(kept: Kept, segments: usize) -> Option<Self> {
        let bytes = kept.bytes();
        let (lens, _) = bytes.get(..segments.checked_mul(8)?)?.as_chunks::<8>();
        let mut at = segments.checked_mul(8)?;
        let mut spans = Vec::with_capacity(segments);
        for len in lens {
            let len = usize::try_from(u64::from_le_bytes(*len)).ok()?;
            spans.push((at, len));
            at = at.checked_add(len)?;
        }
        (at <= bytes.len()).then(|| Self { kept, spans: spans.into() })
    }

    /// The bytes of segment `seg`.
    pub(crate) fn segment(&self, seg: usize) -> &[u8] {
        let Some((at, len)) = self.spans.get(seg).copied() else { return &[] };
        self.kept.bytes().get(at..at.saturating_add(len)).unwrap_or(&[])
    }

    /// The lengths that go before the bytes of `segments` in a file.
    pub(crate) fn encode_lens<'a>(segments: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
        segments.flat_map(|bytes| (bytes.len() as u64).to_le_bytes()).collect()
    }
}

/// What a module that was loaded has in its file where one that was compiled has it in
/// memory.
#[derive(Default)]
pub(crate) struct Left {
    pub(crate) locations: Option<crate::locations::Locations>,
    pub(crate) traps: Option<Traps>,
    pub(crate) data: Option<Data>,
}
