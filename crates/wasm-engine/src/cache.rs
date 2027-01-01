//! A compiled module in a file, and out of it again (`docs/wasm-engine.md` §5.4).
//!
//! The file is what the compiler made, ready to run: loading it compiles nothing, and on
//! Linux and macOS the code is not read either, it is mapped. **A file that is loaded is
//! trusted as native code is.** The engine checks that the file was written by the same
//! build with the same settings, which is what keeps it from running code that assumes
//! another layout; it does not and cannot check that the code is what this engine would
//! have compiled. Whoever can write the file can run anything in the process.
//!
//! The layout: a header of six 64-bit words (a magic number, the engine's fingerprint, the
//! length of the description, the offset and the length of the text, and a sum of the
//! description), the description ([`Artifact::encode`]), zeros up to a multiple of
//! [`TEXT_ALIGN`], the text.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use wasmos_wasm_compile::Artifact;

use crate::engine::Engine;
use crate::error::Error;
use crate::module::Module;
use crate::sys::Mapping;

const MAGIC: u64 = u64::from_le_bytes(*b"wasmoswe");

/// Where the text starts is a multiple of this, which is a multiple of the page size of
/// every host (64 KiB is also what Windows maps a file at).
const TEXT_ALIGN: u64 = 64 * 1024;

const HEADER: usize = 48;

/// FNV-1a over the description: it tells a file that was cut short or damaged from one
/// that can be read.
fn sum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |sum, byte| {
        (sum ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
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

impl Module {
    /// Writes the compiled module to `to`, for [`Module::load`].
    pub fn save(&self, to: &mut impl Write) -> Result<(), Error> {
        let artifact = self.artifact()?;
        let meta = artifact.encode();
        let meta_len = meta.len() as u64;
        let text_offset = (HEADER as u64)
            .checked_add(meta_len)
            .and_then(|end| end.checked_next_multiple_of(TEXT_ALIGN))
            .ok_or(Error::Internal("a module too large to store"))?;
        let words = [
            MAGIC,
            self.engine().fingerprint(),
            meta_len,
            text_offset,
            artifact.code.text.len() as u64,
            sum(&meta),
        ];
        for word in words {
            to.write_all(&word.to_le_bytes())?;
        }
        to.write_all(&meta)?;
        let padding = text_offset.saturating_sub((HEADER as u64).saturating_add(meta_len));
        io::copy(&mut io::repeat(0).take(padding), to)?;
        to.write_all(&artifact.code.text)?;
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
    /// it. On Linux and macOS the code is mapped from the file, not read, so the file must
    /// not be written while a module of it lives; replace it by renaming a new one over it.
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
        let (text_len, meta_sum) = (word(&header, 4)?, word(&header, 5)?);
        let file_len = file.metadata()?.len();
        let meta_end = (HEADER as u64).checked_add(meta_len);
        let text_end = text_offset.checked_add(text_len);
        let fits = meta_end.is_some_and(|end| end <= text_offset)
            && text_end.is_some_and(|end| end <= file_len)
            && text_offset.is_multiple_of(TEXT_ALIGN);
        if !fits {
            return Err(invalid("a stored module that was cut short").into());
        }
        let mut meta = vec![0u8; usize::try_from(meta_len).map_err(|_| invalid("length"))?];
        file.read_exact(&mut meta)?;
        if sum(&meta) != meta_sum {
            return Err(invalid("a stored module that is damaged").into());
        }
        let mut artifact = Artifact::decode(&meta)?;
        let text_len = usize::try_from(text_len).map_err(|_| invalid("length"))?;
        if text_len == 0 {
            return Self::publish(engine, artifact, None).map(Some);
        }
        if let Some(mapping) = Mapping::map_file(&file, text_offset, text_len)? {
            return Self::publish(engine, artifact, Some((mapping, text_len))).map(Some);
        }
        // A host where the engine does not map files: the text is read.
        file.seek(SeekFrom::Start(text_offset))?;
        artifact.code.text = vec![0u8; text_len];
        file.read_exact(&mut artifact.code.text)?;
        Self::publish(engine, artifact, None).map(Some)
    }
}
