//! A compiled module in a file, and out of it again (`docs/wasm-engine.md` §5.4), and the
//! engine's trampolines likewise.
//!
//! The file is what the compiler made, ready to run: loading it compiles nothing, and on
//! Linux and macOS the code is not read either, it is mapped. **A file that is loaded is
//! trusted as native code is.** The engine checks that the file was written by the same
//! build with the same settings, which is what keeps it from running code that assumes
//! another layout; it does not and cannot check that the code is what this engine would
//! have compiled. Whoever can write the file can run anything in the process.
//!
//! The layout: a header of ten 64-bit words (a magic number, the engine's fingerprint, the
//! length of the description, the offset and the length of the text, a sum of the
//! description, the offset of what stays in the file, and the length of the source
//! locations, the number of trap sites and the length of the data there), the description
//! ([`Artifact::encode`], without its locations, its trap sites and the bytes of its data
//! segments), zeros up to a page of the host that writes it ([`page`]), the text, zeros
//! likewise, and what stays in the file (`stored.rs`): the locations, the trap sites, and the
//! length of each data segment followed by the bytes of each. A file whose text is not at
//! a page of the host that reads it was written where pages are of another size, and is a
//! miss like a file of another build. A file of trampolines is four such words (a
//! magic number, the fingerprint, a length and a sum) and that many bytes
//! ([`Trampoline::encode_all`]), which hold the code too: it is small, and read.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use wasmos_wasm_compile::{Artifact, Trampoline};

use crate::engine::Engine;
use crate::error::Error;
use crate::locations::Locations;
use crate::module::Module;
use crate::stored::{Data, Kept, Left, Tail, Traps, TRAP_RECORD};
use crate::sys::{FileBytes, Mapping};

const MAGIC: u64 = u64::from_le_bytes(*b"wasmoswe");
const TRAMPOLINES: u64 = u64::from_le_bytes(*b"wasmostr");
const TRAMPOLINES_HEADER: usize = 32;

/// Where the text and what stays in the file start is a multiple of this: the host's page,
/// which is what a file is mapped at. Not more: a small module's file would be mostly the
/// zeros before them.
fn page() -> u64 {
    crate::sys::page_size() as u64
}

const HEADER: usize = 80;

/// A sum of the description: it tells a file that was cut short or damaged from one that
/// can be read, and nothing more (the file is trusted). FNV-1a's step, taken a word at a
/// time with the high half folded back in, in four sums that do not wait for each other,
/// because a description is megabytes and is summed at every load.
fn sum(bytes: &[u8]) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    const BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    let step = |sum: u64, word: u64| {
        let mixed = (sum ^ word).wrapping_mul(PRIME);
        mixed ^ (mixed >> 32)
    };
    let mut lanes = [BASIS, BASIS ^ 1, BASIS ^ 2, BASIS ^ 3];
    let (blocks, rest) = bytes.as_chunks::<32>();
    for block in blocks {
        let (words, _) = block.as_chunks::<8>();
        for (lane, word) in lanes.iter_mut().zip(words) {
            *lane = step(*lane, u64::from_le_bytes(*word));
        }
    }
    let sum = lanes.into_iter().fold(step(BASIS, bytes.len() as u64), step);
    rest.iter().fold(sum, |sum, byte| step(sum, u64::from(*byte)))
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn word(header: &[u8], at: usize) -> io::Result<u64> {
    let start = at.checked_mul(8).ok_or_else(|| invalid("header"))?;
    let bytes = start.checked_add(8).and_then(|end| header.get(start..end));
    let bytes: [u8; 8] = bytes.and_then(|b| b.try_into().ok()).ok_or_else(|| invalid("header"))?;
    Ok(u64::from_le_bytes(bytes))
}

/// The lengths of the three parts of what stays in a file, from what the header says of
/// them: the length of the locations, the number of trap sites and the length of the data.
fn parts(locations: u64, traps: u64, data: u64) -> Option<(usize, usize, usize)> {
    let locations = usize::try_from(locations).ok()?;
    let traps = usize::try_from(traps).ok()?.checked_mul(TRAP_RECORD)?;
    let data = usize::try_from(data).ok()?;
    locations.checked_add(traps)?.checked_add(data).map(|_| (locations, traps, data))
}

impl Module {
    /// Writes the compiled module to `to`, for [`Module::load`].
    pub fn save(&self, to: &mut impl Write) -> Result<(), Error> {
        let mut artifact = self.artifact()?;
        let too_large = || Error::Internal("a module too large to store");
        let locations = Locations::encode(&std::mem::take(&mut artifact.code.locations)).ok_or_else(too_large)?;
        let traps_in = std::mem::take(&mut artifact.code.traps);
        let traps = Traps::encode(&traps_in);
        let data: Vec<Vec<u8>> =
            artifact.desc.data.iter_mut().map(|segment| std::mem::take(&mut segment.bytes)).collect();
        let lens = Data::encode_lens(data.iter().map(Vec::as_slice));
        let data_len = data.iter().try_fold(lens.len(), |sum, bytes| sum.checked_add(bytes.len()));
        let meta = artifact.encode();
        let (meta_len, text_len) = (meta.len() as u64, artifact.code.text.len() as u64);
        let aligned = |end: Option<u64>| end.and_then(|end| end.checked_next_multiple_of(page()));
        let (Some(text_offset), Some(meta_end), Some(data_len)) =
            (aligned((HEADER as u64).checked_add(meta_len)), (HEADER as u64).checked_add(meta_len), data_len)
        else {
            return Err(too_large());
        };
        let (Some(tail_offset), Some(text_end)) =
            (aligned(text_offset.checked_add(text_len)), text_offset.checked_add(text_len))
        else {
            return Err(too_large());
        };
        let words = [
            MAGIC,
            self.engine().fingerprint(),
            meta_len,
            text_offset,
            text_len,
            sum(&meta),
            tail_offset,
            locations.len() as u64,
            traps_in.len() as u64,
            data_len as u64,
        ];
        for word in words {
            to.write_all(&word.to_le_bytes())?;
        }
        to.write_all(&meta)?;
        io::copy(&mut io::repeat(0).take(text_offset.saturating_sub(meta_end)), to)?;
        to.write_all(&artifact.code.text)?;
        if !(locations.is_empty() && traps.is_empty() && data_len == 0) {
            io::copy(&mut io::repeat(0).take(tail_offset.saturating_sub(text_end)), to)?;
            to.write_all(&locations)?;
            to.write_all(&traps)?;
            to.write_all(&lens)?;
            for bytes in &data {
                to.write_all(bytes)?;
            }
        }
        Ok(())
    }

    /// Writes the compiled module to a new file at `path`.
    pub fn save_to(&self, path: &Path) -> Result<(), Error> {
        let mut file = File::create(path)?;
        self.save(&mut file)?;
        file.sync_all()?;
        Ok(())
    }

    /// The module a file of [`Module::save`] holds, or `None` if the file was not written
    /// by this build of the engine with these settings: that is a miss, and the embedder
    /// compiles the module again. A file that was, and cannot be read, is an error.
    ///
    /// **The file is trusted as native code is**: nothing in it is checked but who wrote
    /// it. On Linux and macOS the code is mapped from the file, not read, and so is what
    /// the module looks up in it later, so the file must not be written while a module of
    /// it lives; replace it by renaming a new one over it.
    pub fn load(engine: &Engine, path: &Path) -> Result<Option<Self>, Error> {
        let mut file = File::open(path)?;
        let mut header = [0u8; HEADER];
        if file.read_exact(&mut header).is_err() {
            return Ok(None);
        }
        if word(&header, 0)? != MAGIC || word(&header, 1)? != engine.fingerprint() {
            return Ok(None);
        }
        let (meta_len, text_offset) = (word(&header, 2)?, word(&header, 3)?);
        let (text_len, meta_sum, tail_offset) = (word(&header, 4)?, word(&header, 5)?, word(&header, 6)?);
        let cut_short = || invalid("a stored module that was cut short");
        let (locations, traps, data) =
            parts(word(&header, 7)?, word(&header, 8)?, word(&header, 9)?).ok_or_else(cut_short)?;
        let tail_len = locations.saturating_add(traps).saturating_add(data);
        let file_len = file.metadata()?.len();
        let meta_end = (HEADER as u64).checked_add(meta_len);
        let text_end = text_offset.checked_add(text_len);
        let tail_end = tail_offset.checked_add(tail_len as u64);
        let fits = meta_end.is_some_and(|end| end <= text_offset)
            && text_end.is_some_and(|end| end <= file_len)
            && (tail_len == 0
                || (text_end.is_some_and(|end| end <= tail_offset) && tail_end.is_some_and(|end| end <= file_len)));
        if !fits {
            return Err(cut_short().into());
        }
        // Written where pages are of another size: nothing of it could be mapped here.
        if !(text_offset.is_multiple_of(page()) && (tail_len == 0 || tail_offset.is_multiple_of(page()))) {
            return Ok(None);
        }
        let mut meta = vec![0u8; usize::try_from(meta_len).map_err(|_| invalid("length"))?];
        file.read_exact(&mut meta)?;
        if sum(&meta) != meta_sum {
            return Err(invalid("a stored module that is damaged").into());
        }
        let mut artifact = Artifact::decode(&meta)?;
        drop(meta);
        let mut left = Left::default();
        if tail_len > 0 {
            let tail = Arc::new(match FileBytes::map(&file, tail_offset, tail_len)? {
                Some(mapped) => Tail::Mapped(mapped),
                None => {
                    let mut bytes = vec![0u8; tail_len];
                    file.seek(SeekFrom::Start(tail_offset))?;
                    file.read_exact(&mut bytes)?;
                    Tail::Read(bytes)
                }
            });
            let kept = |at: usize, len: usize| Kept::new(&tail, at, len).ok_or_else(cut_short);
            left.locations = Some(Locations::Stored(kept(0, locations)?));
            left.traps = Some(Traps::Stored(kept(locations, traps)?));
            let data = Data::of(kept(locations.saturating_add(traps), data)?, artifact.desc.data.len());
            left.data = Some(data.ok_or_else(cut_short)?);
        }
        let text_len = usize::try_from(text_len).map_err(|_| invalid("length"))?;
        if text_len == 0 {
            return Self::publish(engine, artifact, None, left).map(Some);
        }
        if let Some(mapping) = Mapping::map_file(&file, text_offset, text_len)? {
            return Self::publish(engine, artifact, Some((mapping, text_len)), left).map(Some);
        }
        // A host where the engine does not map files: the text is read.
        file.seek(SeekFrom::Start(text_offset))?;
        artifact.code.text = vec![0u8; text_len];
        file.read_exact(&mut artifact.code.text)?;
        Self::publish(engine, artifact, None, left).map(Some)
    }
}

impl Engine {
    /// How many trampolines the engine has: the two between the host's calling convention
    /// and compiled code's of each function type that needed one, compiled when first asked
    /// for or loaded. A number that has changed since they were saved says there is
    /// something new to save.
    pub fn trampolines(&self) -> usize {
        self.own().len()
    }

    /// Writes the trampolines the engine has to `to`, for [`Engine::load_trampolines`]: an
    /// engine that starts with them compiles none of them again.
    pub fn save_trampolines(&self, to: &mut impl Write) -> Result<(), Error> {
        let bytes = Trampoline::encode_all(&self.own());
        for word in [TRAMPOLINES, self.fingerprint(), bytes.len() as u64, sum(&bytes)] {
            to.write_all(&word.to_le_bytes())?;
        }
        to.write_all(&bytes)?;
        Ok(())
    }

    /// Takes the trampolines of a file of [`Engine::save_trampolines`], each unless the
    /// engine has that one already. `false` if the file was not written by this build of
    /// the engine with these settings, which is a miss; a file that was, and cannot be
    /// read, is an error.
    ///
    /// **The file is trusted as native code is**, as a stored module is ([`Module::load`]).
    pub fn load_trampolines(&self, path: &Path) -> Result<bool, Error> {
        let mut file = File::open(path)?;
        let mut header = [0u8; TRAMPOLINES_HEADER];
        if file.read_exact(&mut header).is_err() {
            return Ok(false);
        }
        if word(&header, 0)? != TRAMPOLINES || word(&header, 1)? != self.fingerprint() {
            return Ok(false);
        }
        let (len, stored_sum) = (word(&header, 2)?, word(&header, 3)?);
        let rest = file.metadata()?.len().saturating_sub(TRAMPOLINES_HEADER as u64);
        if len != rest {
            return Err(invalid("stored trampolines that were cut short").into());
        }
        let mut bytes = vec![0u8; usize::try_from(len).map_err(|_| invalid("length"))?];
        file.read_exact(&mut bytes)?;
        if sum(&bytes) != stored_sum {
            return Err(invalid("stored trampolines that are damaged").into());
        }
        self.adopt(Trampoline::decode_all(&bytes)?)?;
        Ok(true)
    }
}
