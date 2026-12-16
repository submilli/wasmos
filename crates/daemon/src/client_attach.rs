//! Full-duplex [`AttachedStream`] halves returned by [`crate::Client::attach`].

#![forbid(unsafe_code)]

#[cfg(unix)]
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

#[cfg(unix)]
use crate::error::DaemonError;
#[cfg(unix)]
use crate::protocol::{AttachFrame, WinSizeSpec};
#[cfg(unix)]
use crate::wire::{read_attach_frame, write_attach_frame};

/// Upgraded console stream connection returned by [`crate::Client::attach`]. Dropping it detaches
/// cleanly without stopping the OS.
#[cfg(unix)]
pub struct AttachedStream {
    pub id: u64,
    pub tty: bool,
    pub stdin_open: bool,
    pub(crate) reader: AttachedReader,
    pub(crate) writer: AttachedWriter,
}

#[cfg(unix)]
impl AttachedStream {
    pub async fn next_frame(&mut self) -> Result<Option<AttachFrame>, DaemonError> {
        self.reader.next_frame().await
    }

    pub async fn send_stdin(&mut self, data: &[u8]) -> Result<(), DaemonError> {
        self.writer.send_stdin(data).await
    }

    pub async fn send_stdin_eof(&mut self) -> Result<(), DaemonError> {
        self.writer.send_stdin_eof().await
    }

    pub async fn send_resize(&mut self, winsize: WinSizeSpec) -> Result<(), DaemonError> {
        self.writer.send_resize(winsize).await
    }

    pub async fn send_signal(&mut self, sig: u8) -> Result<(), DaemonError> {
        self.writer.send_signal(sig).await
    }

    /// Splits the attached connection into independent read/write halves for concurrent tasks.
    #[must_use]
    pub fn into_split(self) -> (AttachedReader, AttachedWriter) {
        (self.reader, self.writer)
    }
}

/// Read half of an [`AttachedStream`] receiving `Stdout`, `Stderr`, and `Exit` frames.
#[cfg(unix)]
pub struct AttachedReader {
    pub(crate) reader: OwnedReadHalf,
}

#[cfg(unix)]
impl AttachedReader {
    pub async fn next_frame(&mut self) -> Result<Option<AttachFrame>, DaemonError> {
        read_attach_frame(&mut self.reader).await
    }
}

/// Write half of an [`AttachedStream`] sending `Stdin`, `StdinEof`, `Resize`, and `Signal` frames.
#[cfg(unix)]
pub struct AttachedWriter {
    pub(crate) writer: OwnedWriteHalf,
}

#[cfg(unix)]
impl AttachedWriter {
    pub async fn send_stdin(&mut self, data: &[u8]) -> Result<(), DaemonError> {
        write_attach_frame(&mut self.writer, &AttachFrame::Stdin(data.to_vec())).await
    }

    pub async fn send_stdin_eof(&mut self) -> Result<(), DaemonError> {
        write_attach_frame(&mut self.writer, &AttachFrame::StdinEof).await
    }

    pub async fn send_resize(&mut self, winsize: WinSizeSpec) -> Result<(), DaemonError> {
        write_attach_frame(&mut self.writer, &AttachFrame::Resize(winsize)).await
    }

    pub async fn send_signal(&mut self, sig: u8) -> Result<(), DaemonError> {
        write_attach_frame(&mut self.writer, &AttachFrame::Signal(sig)).await
    }
}
