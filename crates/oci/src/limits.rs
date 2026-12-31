//! What the image store accepts (`docs/arch.md` §13.6): the size of what it downloads and
//! reads, and of what an image unpacks to. An image is untrusted input, from a registry or
//! from an archive on disk; every size it states is checked against these before anything
//! is read or allocated for it, and every stream is cut off where its cap is.

use std::cell::Cell;
use std::io::{self, Read};

/// Caps on what one pull, one load and one unpack may take. Every field has a default
/// ([`ImageLimits::default`]); a store made with [`crate::ImageStore::with_limits`] uses
/// others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageLimits {
    /// A JSON document: a manifest, an index, an image configuration, a token answer, an
    /// archive's `index.json` or `manifest.json`. Default 8 MiB.
    pub max_document_bytes: u64,
    /// The layers of one image. Default 128 (Docker's own limit is 127).
    pub max_layers: usize,
    /// One layer blob, as stored (compressed). Default 2 GiB.
    pub max_layer_bytes: u64,
    /// All layer blobs of one image together, and every file of one archive that is
    /// loaded. Default 4 GiB.
    pub max_image_bytes: u64,
    /// What the layers of one image unpack to: every byte of the decompressed tar streams,
    /// headers included. The unpacked image is held in memory. Default 4 GiB.
    pub max_unpacked_bytes: u64,
    /// The tar entries of one image, whiteouts included. Default 1,000,000.
    pub max_entries: u64,
    /// One path or link target in a layer. Default 4,096 bytes (`PATH_MAX`).
    pub max_path_bytes: usize,
    /// Layers of one pull downloaded at once. Default 3.
    pub parallel_downloads: usize,
    /// Soft total-size cap for the on-disk unpacked image cache under `unpacked/`.
    /// Setting this to `0` disables the on-disk unpacked image cache. Default 4 GiB.
    pub max_unpacked_cache_bytes: u64,
}

impl Default for ImageLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: 8 << 20,
            max_layers: 128,
            max_layer_bytes: 2 << 30,
            max_image_bytes: 4 << 30,
            max_unpacked_bytes: 4 << 30,
            max_entries: 1_000_000,
            max_path_bytes: 4096,
            parallel_downloads: 3,
            max_unpacked_cache_bytes: 4 << 30,
        }
    }
}

impl ImageLimits {
    /// What is left of one image's unpack caps, to be spent layer by layer.
    #[must_use]
    pub fn unpack_budget(&self) -> UnpackBudget {
        UnpackBudget {
            bytes_left: self.max_unpacked_bytes,
            entries_left: self.max_entries,
            max_unpacked_bytes: self.max_unpacked_bytes,
            max_entries: self.max_entries,
            max_path_bytes: self.max_path_bytes,
            max_seen_path_bytes: 0,
        }
    }
}

/// What one image may still unpack to: bytes and entries, spent across its layers.
#[derive(Clone, Debug)]
pub struct UnpackBudget {
    bytes_left: u64,
    entries_left: u64,
    max_unpacked_bytes: u64,
    max_entries: u64,
    max_path_bytes: usize,
    max_seen_path_bytes: usize,
}

impl UnpackBudget {
    /// Bytes the decompressed streams may still yield.
    #[must_use]
    pub fn bytes_left(&self) -> u64 {
        self.bytes_left
    }

    /// Decompressed tar stream bytes spent so far across layers.
    #[must_use]
    pub(crate) fn bytes_spent(&self) -> u64 {
        self.max_unpacked_bytes.saturating_sub(self.bytes_left)
    }

    /// Tar entries spent so far across layers.
    #[must_use]
    pub(crate) fn entries_spent(&self) -> u64 {
        self.max_entries.saturating_sub(self.entries_left)
    }

    /// Longest tar path or link target seen so far across layers.
    #[must_use]
    pub(crate) fn max_seen_path_bytes(&self) -> usize {
        self.max_seen_path_bytes
    }

    pub(crate) fn spend_bytes(&mut self, n: u64) {
        self.bytes_left = self.bytes_left.saturating_sub(n);
    }

    pub(crate) fn take_entry(&mut self) -> Result<(), String> {
        self.entries_left = self.entries_left.checked_sub(1).ok_or_else(|| {
            format!(
                "image has more than {} tar entries (ImageLimits::max_entries)",
                self.max_entries
            )
        })?;
        Ok(())
    }

    pub(crate) fn check_path(&mut self, what: &str, len: usize) -> Result<(), String> {
        if len > self.max_path_bytes {
            return Err(format!(
                "{what} of {len} bytes in a layer is longer than {} bytes (ImageLimits::max_path_bytes)",
                self.max_path_bytes
            ));
        }
        if len > self.max_seen_path_bytes {
            self.max_seen_path_bytes = len;
        }
        Ok(())
    }

    pub(crate) fn exceeded_at(&self, path: &str) -> String {
        format!(
            "image unpacks to more than {} (ImageLimits::max_unpacked_bytes), at `{path}`",
            format_bytes(self.max_unpacked_bytes)
        )
    }

    pub(crate) fn exceeded(&self) -> String {
        format!(
            "image unpacks to more than {} (ImageLimits::max_unpacked_bytes)",
            format_bytes(self.max_unpacked_bytes)
        )
    }
}

/// How much a [`CappedReader`] has read, and whether it went past its cap. Kept outside the
/// reader so that whoever owns the reader (the tar reader) can be asked while it reads.
#[derive(Default)]
pub(crate) struct CapState {
    read: Cell<u64>,
    exceeded: Cell<bool>,
}

impl CapState {
    pub(crate) fn bytes_read(&self) -> u64 {
        self.read.get()
    }

    /// Whether a read went past the cap: the error it failed with, through a decompressor
    /// or the tar reader, is the cap's.
    pub(crate) fn exceeded(&self) -> bool {
        self.exceeded.get()
    }
}

/// A reader that fails once more than `cap` bytes have been read from it. A decompressor
/// under it cannot make its caller hold more than the cap, whatever the stream says about
/// itself (a gzip bomb, a GNU long name or PAX header of any size, which the tar reader
/// holds whole).
pub(crate) struct CappedReader<'s, R> {
    inner: R,
    cap: u64,
    state: &'s CapState,
}

impl<'s, R: Read> CappedReader<'s, R> {
    pub(crate) fn new(inner: R, cap: u64, state: &'s CapState) -> Self {
        Self { inner, cap, state }
    }
}

impl<R: Read> Read for CappedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.state.read.get();
        let left = self.cap.saturating_sub(read);
        if left == 0 && !buf.is_empty() {
            // One byte more tells a stream that ends at the cap from one that goes on.
            let mut probe = [0_u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                return Ok(0);
            }
            self.state.exceeded.set(true);
            return Err(io::Error::other("stream exceeds its cap"));
        }
        let want = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let n = self.inner.read(buf.get_mut(..want).unwrap_or_default())?;
        self.state
            .read
            .set(read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX)));
        Ok(n)
    }
}

/// `n` bytes in the largest unit that keeps a whole number or one decimal.
#[must_use]
pub fn format_bytes(n: u64) -> String {
    const UNITS: [(&str, u32); 3] = [("GiB", 30), ("MiB", 20), ("KiB", 10)];
    for (unit, shift) in UNITS {
        let size = 1_u64 << shift;
        if n >= size {
            let whole = n.checked_div(size).unwrap_or(0);
            let tenth = n
                .checked_rem(size)
                .unwrap_or(0)
                .saturating_mul(10)
                .checked_div(size)
                .unwrap_or(0);
            return if tenth == 0 {
                format!("{whole} {unit}")
            } else {
                format!("{whole}.{tenth} {unit}")
            };
        }
    }
    format!("{n} bytes")
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::{format_bytes, CapState, CappedReader, ImageLimits};

    #[test]
    fn capped_reader_ends_at_the_cap_and_fails_past_it() {
        let state = CapState::default();
        let mut exact = CappedReader::new(&[7_u8; 10][..], 10, &state);
        let mut out = Vec::new();
        assert_eq!(exact.read_to_end(&mut out).ok(), Some(10));
        assert_eq!(state.bytes_read(), 10);
        assert!(!state.exceeded());

        let state = CapState::default();
        let mut over = CappedReader::new(&[7_u8; 11][..], 10, &state);
        let mut out = Vec::new();
        assert!(over.read_to_end(&mut out).is_err());
        assert!(state.exceeded());
        assert_eq!(out.len(), 10);
    }

    #[test]
    fn budget_counts_entries_and_bytes() {
        let limits = ImageLimits {
            max_entries: 2,
            max_unpacked_bytes: 100,
            ..ImageLimits::default()
        };
        let mut budget = limits.unpack_budget();
        assert!(budget.take_entry().is_ok());
        assert!(budget.take_entry().is_ok());
        assert!(budget.take_entry().is_err());
        budget.spend_bytes(60);
        assert_eq!(budget.bytes_left(), 40);
        assert!(budget.check_path("path", 4096).is_ok());
        assert!(budget.check_path("path", 4097).is_err());
    }

    #[test]
    fn formats_sizes() {
        assert_eq!(format_bytes(512), "512 bytes");
        assert_eq!(format_bytes(8 << 20), "8 MiB");
        assert_eq!(format_bytes(3 << 29), "1.5 GiB");
    }
}
