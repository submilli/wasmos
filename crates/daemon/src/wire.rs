//! Async length-prefixed JSON control framing and binary [`AttachFrame`] stream codec.

#![forbid(unsafe_code)]

use std::io::ErrorKind;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::DaemonError;
use crate::protocol::{AttachExit, AttachFrame, WinSizeSpec};

/// Maximum control JSON frame size (32 MiB — accommodates `RootfsSpec::Files` binary fixtures while
/// strictly bounding untrusted/corrupt frame allocations).
pub const MAX_CONTROL_FRAME_BYTES: usize = 32 << 20;

/// Maximum single binary `AttachFrame` chunk payload (1 MiB).
pub const MAX_ATTACH_PAYLOAD_BYTES: usize = 1 << 20;

const TAG_STDIN: u8 = 1;
const TAG_STDOUT: u8 = 2;
const TAG_STDERR: u8 = 3;
const TAG_STDIN_EOF: u8 = 4;
const TAG_RESIZE: u8 = 5;
const TAG_SIGNAL: u8 = 6;
const TAG_EXIT: u8 = 7;
const TAG_ERROR: u8 = 8;

/// Writes a length-prefixed (`u32be`) JSON message and flushes `writer`.
pub async fn write_json_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), DaemonError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload =
        serde_json::to_vec(msg).map_err(|e| DaemonError::Protocol(format!("encode JSON: {e}")))?;
    if payload.is_empty() || payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(DaemonError::Protocol(format!(
            "control frame size {} outside 1..={MAX_CONTROL_FRAME_BYTES}",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| DaemonError::Protocol("control frame length overflows u32".into()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a length-prefixed (`u32be`) JSON message, returning `Ok(None)` on clean EOF at a frame
/// boundary.
pub async fn read_json_frame<R, T>(reader: &mut R) -> Result<Option<T>, DaemonError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut hdr = [0_u8; 4];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(DaemonError::Io(e)),
    }
    let len = usize::try_from(u32::from_be_bytes(hdr)).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
        return Err(DaemonError::Protocol(format!(
            "invalid control frame length {len} (max {MAX_CONTROL_FRAME_BYTES})"
        )));
    }
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    let msg =
        serde_json::from_slice(&buf).map_err(|e| DaemonError::Protocol(format!("decode JSON: {e}")))?;
    Ok(Some(msg))
}

/// Writes a binary [`AttachFrame`] (`[tag: u8, len: u32be, payload]`) and flushes `writer`.
pub async fn write_attach_frame<W>(writer: &mut W, frame: &AttachFrame) -> Result<(), DaemonError>
where
    W: AsyncWrite + Unpin,
{
    let mut resize_buf = [0_u8; 8];
    let sig_buf;
    let exit_vec;
    let (tag, payload): (u8, &[u8]) = match frame {
        AttachFrame::Stdin(data) => (TAG_STDIN, data.as_slice()),
        AttachFrame::Stdout(data) => (TAG_STDOUT, data.as_slice()),
        AttachFrame::Stderr(data) => (TAG_STDERR, data.as_slice()),
        AttachFrame::StdinEof => (TAG_STDIN_EOF, &[]),
        AttachFrame::Resize(ws) => {
            let r = ws.rows.to_be_bytes();
            let c = ws.cols.to_be_bytes();
            let xp = ws.xpixel.to_be_bytes();
            let yp = ws.ypixel.to_be_bytes();
            if let Some(dst) = resize_buf.get_mut(0..2) {
                dst.copy_from_slice(&r);
            }
            if let Some(dst) = resize_buf.get_mut(2..4) {
                dst.copy_from_slice(&c);
            }
            if let Some(dst) = resize_buf.get_mut(4..6) {
                dst.copy_from_slice(&xp);
            }
            if let Some(dst) = resize_buf.get_mut(6..8) {
                dst.copy_from_slice(&yp);
            }
            (TAG_RESIZE, &resize_buf)
        }
        AttachFrame::Signal(sig) => {
            sig_buf = [*sig];
            (TAG_SIGNAL, &sig_buf)
        }
        AttachFrame::Exit(exit) => {
            exit_vec = serde_json::to_vec(exit)
                .map_err(|e| DaemonError::Protocol(format!("encode AttachExit: {e}")))?;
            (TAG_EXIT, exit_vec.as_slice())
        }
        AttachFrame::Error(msg) => (TAG_ERROR, msg.as_bytes()),
    };

    if payload.len() > MAX_ATTACH_PAYLOAD_BYTES {
        return Err(DaemonError::Protocol(format!(
            "attach frame payload {} exceeds {MAX_ATTACH_PAYLOAD_BYTES}",
            payload.len()
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| DaemonError::Protocol("attach frame overflows u32".into()))?;
    let mut hdr = [0_u8; 5];
    if let Some(first) = hdr.get_mut(0) {
        *first = tag;
    }
    if let Some(rest) = hdr.get_mut(1..5) {
        rest.copy_from_slice(&len.to_be_bytes());
    }
    writer.write_all(&hdr).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Reads a binary [`AttachFrame`], returning `Ok(None)` on clean EOF (client detach or server close).
pub async fn read_attach_frame<R>(reader: &mut R) -> Result<Option<AttachFrame>, DaemonError>
where
    R: AsyncRead + Unpin,
{
    let mut hdr = [0_u8; 5];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(DaemonError::Io(e)),
    }
    let tag = hdr.first().copied().unwrap_or(0);
    let len_bytes: [u8; 4] = hdr
        .get(1..5)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .unwrap_or([0; 4]);
    let len = usize::try_from(u32::from_be_bytes(len_bytes)).unwrap_or(usize::MAX);
    if len > MAX_ATTACH_PAYLOAD_BYTES {
        return Err(DaemonError::Protocol(format!(
            "attach frame length {len} exceeds {MAX_ATTACH_PAYLOAD_BYTES}"
        )));
    }
    let mut buf = vec![0_u8; len];
    if len > 0 {
        reader.read_exact(&mut buf).await?;
    }
    let frame = match tag {
        TAG_STDIN => AttachFrame::Stdin(buf),
        TAG_STDOUT => AttachFrame::Stdout(buf),
        TAG_STDERR => AttachFrame::Stderr(buf),
        TAG_STDIN_EOF => AttachFrame::StdinEof,
        TAG_RESIZE => {
            if buf.len() != 8 {
                return Err(DaemonError::Protocol(format!(
                    "resize frame expected 8 bytes, got {}",
                    buf.len()
                )));
            }
            let u16_at = |start: usize| -> u16 {
                buf.get(start..start.saturating_add(2))
                    .and_then(|s| <[u8; 2]>::try_from(s).ok())
                    .map_or(0, u16::from_be_bytes)
            };
            AttachFrame::Resize(WinSizeSpec {
                rows: u16_at(0),
                cols: u16_at(2),
                xpixel: u16_at(4),
                ypixel: u16_at(6),
            })
        }
        TAG_SIGNAL => {
            let sig = *buf
                .first()
                .ok_or_else(|| DaemonError::Protocol("signal frame missing signal byte".into()))?;
            AttachFrame::Signal(sig)
        }
        TAG_EXIT => {
            let exit: AttachExit = serde_json::from_slice(&buf)
                .map_err(|e| DaemonError::Protocol(format!("decode AttachExit: {e}")))?;
            AttachFrame::Exit(exit)
        }
        TAG_ERROR => {
            let msg = String::from_utf8(buf)
                .map_err(|e| DaemonError::Protocol(format!("invalid UTF-8 error frame: {e}")))?;
            AttachFrame::Error(msg)
        }
        other => {
            return Err(DaemonError::Protocol(format!(
                "unknown attach frame tag {other}"
            )));
        }
    };
    Ok(Some(frame))
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use crate::protocol::{OutcomeInfo, Request};

    #[tokio::test]
    async fn json_and_attach_frames_round_trip_and_handle_eof() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_json_frame(&mut a, &Request::Ping)
            .await
            .unwrap_or_else(|e| panic!("write json: {e}"));
        let decoded: Option<Request> = read_json_frame(&mut b)
            .await
            .unwrap_or_else(|e| panic!("read json: {e}"));
        assert_eq!(decoded, Some(Request::Ping));

        let frames = vec![
            AttachFrame::Stdin(b"echo hi\n".to_vec()),
            AttachFrame::Stdout(b"hi\n".to_vec()),
            AttachFrame::Stderr(b"warn\n".to_vec()),
            AttachFrame::StdinEof,
            AttachFrame::Resize(WinSizeSpec {
                rows: 40,
                cols: 120,
                xpixel: 0,
                ypixel: 0,
            }),
            AttachFrame::Signal(15),
            AttachFrame::Exit(AttachExit {
                exit_code: 0,
                outcome: OutcomeInfo::Exited { code: 0 },
            }),
        ];
        for f in &frames {
            write_attach_frame(&mut a, f)
                .await
                .unwrap_or_else(|e| panic!("write attach: {e}"));
            let got = read_attach_frame(&mut b)
                .await
                .unwrap_or_else(|e| panic!("read attach: {e}"));
            assert_eq!(got.as_ref(), Some(f));
        }
        drop(a);
        let eof = read_attach_frame(&mut b)
            .await
            .unwrap_or_else(|e| panic!("eof: {e}"));
        assert_eq!(eof, None);
    }

    #[tokio::test]
    async fn oversized_frame_header_is_rejected_before_allocation() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let bad_len = u32::try_from(MAX_CONTROL_FRAME_BYTES.saturating_add(1)).unwrap_or(u32::MAX);
        a.write_all(&bad_len.to_be_bytes())
            .await
            .unwrap_or_else(|e| panic!("write: {e}"));
        let res: Result<Option<Request>, _> = read_json_frame(&mut b).await;
        assert!(matches!(res, Err(DaemonError::Protocol(_))), "{res:?}");
    }
}
