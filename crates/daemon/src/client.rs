//! Typed async Unix-socket client (`Client`) and full-duplex [`AttachedStream`]
//! (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-06).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(unix)]
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use crate::error::{DaemonError, ErrorCode};
use crate::observability::{OsEventInfo, OsStatsInfo};
use crate::protocol::{
    AttachFrame, CreateSpec, DaemonInfo, OsSummary, PROTOCOL_VERSION, Request, Response,
    WaitResult, WinSizeSpec,
};
use crate::spawn::SpawnConfig;
#[cfg(unix)]
use crate::spawn::invoke_daemon_start_helper;
use crate::wire::{read_attach_frame, read_json_frame, write_attach_frame, write_json_frame};

/// Connected control client talking to `wasmosd` over a Unix domain socket.
#[cfg(unix)]
pub struct Client {
    socket_path: PathBuf,
    stream: UnixStream,
    info: DaemonInfo,
}

#[cfg(not(unix))]
pub struct Client {
    socket_path: PathBuf,
    info: DaemonInfo,
}

impl Client {
    /// Connects to an already-running daemon at `socket_path` and validates `PROTOCOL_VERSION`.
    #[cfg(unix)]
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        let mut stream = UnixStream::connect(&socket_path).await?;
        write_json_frame(&mut stream, &Request::Ping).await?;
        let Some(resp) = read_json_frame::<_, Response>(&mut stream).await? else {
            return Err(DaemonError::Protocol(
                "daemon closed socket during handshake".into(),
            ));
        };
        match resp {
            Response::Pong { info } => {
                if info.protocol_version != PROTOCOL_VERSION {
                    return Err(DaemonError::Protocol(format!(
                        "daemon protocol version {} does not match client version {PROTOCOL_VERSION}",
                        info.protocol_version
                    )));
                }
                Ok(Self {
                    socket_path,
                    stream,
                    info,
                })
            }
            Response::Error { code, message } => Err(DaemonError::Remote { code, message }),
            other => Err(DaemonError::Protocol(format!(
                "unexpected handshake response: {other:?}"
            ))),
        }
    }

    #[cfg(not(unix))]
    pub async fn connect(_socket_path: impl AsRef<Path>) -> Result<Self, DaemonError> {
        Err(DaemonError::Unsupported(
            "Unix domain socket client requires a Unix host".into(),
        ))
    }

    /// Connects to the daemon at `cfg.paths.socket`, auto-starting it on demand via `wasmos daemon start`
    /// if no live daemon is listening. Safe under concurrent callers (`flock` single-instance lock).
    #[cfg(unix)]
    pub async fn connect_or_start(cfg: &SpawnConfig) -> Result<Self, DaemonError> {
        if let Ok(client) = Self::connect(&cfg.paths.socket).await {
            return Ok(client);
        }
        let deadline = Instant::now()
            .checked_add(cfg.startup_timeout)
            .unwrap_or_else(Instant::now);

        loop {
            let spawn_cfg = cfg.clone();
            let spawn_res =
                tokio::task::spawn_blocking(move || invoke_daemon_start_helper(&spawn_cfg))
                    .await
                    .map_err(|e| DaemonError::Startup(format!("starter task join failed: {e}")))?;
            spawn_res?;

            match Self::connect(&cfg.paths.socket).await {
                Ok(client) => return Ok(client),
                Err(DaemonError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(DaemonError::Io(e));
                }
                Err(last_err) => {
                    if Instant::now() >= deadline {
                        return Err(DaemonError::Startup(format!(
                            "timed out connecting to `{}` after auto-start: {last_err}",
                            cfg.paths.socket.display()
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    #[cfg(not(unix))]
    pub async fn connect_or_start(_cfg: &SpawnConfig) -> Result<Self, DaemonError> {
        Err(DaemonError::Unsupported(
            "Unix domain socket client requires a Unix host".into(),
        ))
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Daemon handshake metadata captured when this client connected.
    #[must_use]
    pub const fn daemon_info(&self) -> &DaemonInfo {
        &self.info
    }

    #[cfg(unix)]
    async fn round_trip(&mut self, req: &Request) -> Result<Response, DaemonError> {
        write_json_frame(&mut self.stream, req).await?;
        let Some(resp) = read_json_frame::<_, Response>(&mut self.stream).await? else {
            return Err(DaemonError::Protocol(
                "daemon closed control connection unexpectedly".into(),
            ));
        };
        if let Response::Error { code, message } = resp {
            return Err(DaemonError::Remote { code, message });
        }
        Ok(resp)
    }

    #[cfg(not(unix))]
    async fn round_trip(&mut self, _req: &Request) -> Result<Response, DaemonError> {
        Err(DaemonError::Unsupported("Unix host required".into()))
    }

    pub async fn ping(&mut self) -> Result<DaemonInfo, DaemonError> {
        match self.round_trip(&Request::Ping).await? {
            Response::Pong { info } => {
                self.info = info.clone();
                Ok(info)
            }
            other => Err(DaemonError::Protocol(format!("expected Pong, got {other:?}"))),
        }
    }

    pub async fn create(&mut self, spec: CreateSpec) -> Result<OsSummary, DaemonError> {
        match self
            .round_trip(&Request::Create {
                spec: Box::new(spec),
            })
            .await?
        {
            Response::Os { os } => Ok(*os),
            other => Err(DaemonError::Protocol(format!("expected Os, got {other:?}"))),
        }
    }

    pub async fn start(&mut self, target: &str) -> Result<OsSummary, DaemonError> {
        match self
            .round_trip(&Request::Start {
                target: target.to_string(),
            })
            .await?
        {
            Response::Os { os } => Ok(*os),
            other => Err(DaemonError::Protocol(format!("expected Os, got {other:?}"))),
        }
    }

    pub async fn stop(
        &mut self,
        target: &str,
        grace: Option<Duration>,
    ) -> Result<OsSummary, DaemonError> {
        let grace_ms = grace.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        match self
            .round_trip(&Request::Stop {
                target: target.to_string(),
                grace_ms,
            })
            .await?
        {
            Response::Os { os } => Ok(*os),
            other => Err(DaemonError::Protocol(format!("expected Os, got {other:?}"))),
        }
    }

    pub async fn delete(&mut self, target: &str, force: bool) -> Result<(), DaemonError> {
        match self
            .round_trip(&Request::Delete {
                target: target.to_string(),
                force,
            })
            .await?
        {
            Response::Ok => Ok(()),
            other => Err(DaemonError::Protocol(format!("expected Ok, got {other:?}"))),
        }
    }

    pub async fn get(&mut self, target: &str) -> Result<OsSummary, DaemonError> {
        match self
            .round_trip(&Request::Get {
                target: target.to_string(),
            })
            .await?
        {
            Response::Os { os } => Ok(*os),
            other => Err(DaemonError::Protocol(format!("expected Os, got {other:?}"))),
        }
    }

    pub async fn list(&mut self) -> Result<Vec<OsSummary>, DaemonError> {
        match self.round_trip(&Request::List).await? {
            Response::OsList { oses } => Ok(oses),
            other => Err(DaemonError::Protocol(format!(
                "expected OsList, got {other:?}"
            ))),
        }
    }

    pub async fn signal(
        &mut self,
        target: &str,
        signal: u8,
        pid: Option<i32>,
    ) -> Result<bool, DaemonError> {
        match self
            .round_trip(&Request::Signal {
                target: target.to_string(),
                signal,
                pid,
            })
            .await?
        {
            Response::SignalsDelivered { delivered } => Ok(delivered),
            other => Err(DaemonError::Protocol(format!(
                "expected SignalsDelivered, got {other:?}"
            ))),
        }
    }

    pub async fn resize(&mut self, target: &str, winsize: WinSizeSpec) -> Result<(), DaemonError> {
        match self
            .round_trip(&Request::Resize {
                target: target.to_string(),
                winsize,
            })
            .await?
        {
            Response::Ok => Ok(()),
            other => Err(DaemonError::Protocol(format!("expected Ok, got {other:?}"))),
        }
    }

    pub async fn wait(&mut self, target: &str) -> Result<WaitResult, DaemonError> {
        match self
            .round_trip(&Request::Wait {
                target: target.to_string(),
            })
            .await?
        {
            Response::Waited { result } => Ok(result),
            other => Err(DaemonError::Protocol(format!(
                "expected Waited, got {other:?}"
            ))),
        }
    }

    pub async fn stats(&mut self, target: &str) -> Result<OsStatsInfo, DaemonError> {
        match self
            .round_trip(&Request::Stats {
                target: target.to_string(),
            })
            .await?
        {
            Response::Stats { stats } => Ok(*stats),
            other => Err(DaemonError::Protocol(format!(
                "expected Stats, got {other:?}"
            ))),
        }
    }

    pub async fn events(
        &mut self,
        target: &str,
        since_seq: Option<u64>,
    ) -> Result<Vec<OsEventInfo>, DaemonError> {
        match self
            .round_trip(&Request::Events {
                target: target.to_string(),
                since_seq,
            })
            .await?
        {
            Response::Events { events } => Ok(events),
            other => Err(DaemonError::Protocol(format!(
                "expected Events, got {other:?}"
            ))),
        }
    }

    pub async fn create_network(&mut self, name: &str) -> Result<(), DaemonError> {
        match self
            .round_trip(&Request::CreateNetwork {
                name: name.to_string(),
            })
            .await?
        {
            Response::Ok => Ok(()),
            other => Err(DaemonError::Protocol(format!("expected Ok, got {other:?}"))),
        }
    }

    pub async fn delete_network(&mut self, name: &str) -> Result<(), DaemonError> {
        match self
            .round_trip(&Request::DeleteNetwork {
                name: name.to_string(),
            })
            .await?
        {
            Response::Ok => Ok(()),
            other => Err(DaemonError::Protocol(format!("expected Ok, got {other:?}"))),
        }
    }

    pub async fn list_networks(&mut self) -> Result<Vec<String>, DaemonError> {
        match self.round_trip(&Request::ListNetworks).await? {
            Response::Networks { networks } => Ok(networks),
            other => Err(DaemonError::Protocol(format!(
                "expected Networks, got {other:?}"
            ))),
        }
    }

    pub async fn shutdown_daemon(&mut self) -> Result<(), DaemonError> {
        match self.round_trip(&Request::ShutdownDaemon).await? {
            Response::Ok => Ok(()),
            other => Err(DaemonError::Protocol(format!("expected Ok, got {other:?}"))),
        }
    }

    /// Opens a dedicated streaming connection to `self.socket_path()` and attaches to `target`'s
    /// console, leaving `self` available for concurrent control calls (`start`, `signal`, `wait`).
    #[cfg(unix)]
    pub async fn attach(&self, target: &str, replay: bool) -> Result<AttachedStream, DaemonError> {
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        write_json_frame(
            &mut stream,
            &Request::Attach {
                target: target.to_string(),
                replay,
            },
        )
        .await?;
        let Some(resp) = read_json_frame::<_, Response>(&mut stream).await? else {
            return Err(DaemonError::Protocol(
                "daemon closed socket during attach handshake".into(),
            ));
        };
        match resp {
            Response::Attached {
                id,
                tty,
                stdin_open,
            } => {
                let (reader, writer) = stream.into_split();
                Ok(AttachedStream {
                    id,
                    tty,
                    stdin_open,
                    reader: AttachedReader { reader },
                    writer: AttachedWriter { writer },
                })
            }
            Response::Error { code, message } => Err(DaemonError::Remote { code, message }),
            other => Err(DaemonError::Protocol(format!(
                "unexpected attach response: {other:?}"
            ))),
        }
    }
}

/// Upgraded console stream connection returned by [`Client::attach`]. Dropping it detaches cleanly
/// without stopping the OS.
#[cfg(unix)]
pub struct AttachedStream {
    pub id: u64,
    pub tty: bool,
    pub stdin_open: bool,
    reader: AttachedReader,
    writer: AttachedWriter,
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
    reader: OwnedReadHalf,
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
    writer: OwnedWriteHalf,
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

impl From<ErrorCode> for &'static str {
    fn from(code: ErrorCode) -> Self {
        match code {
            ErrorCode::InvalidConfig => "invalid_config",
            ErrorCode::Oversubscribed => "oversubscribed",
            ErrorCode::NotFound => "not_found",
            ErrorCode::Conflict => "conflict",
            ErrorCode::ImageOrBoot => "image_or_boot",
            ErrorCode::Protocol => "protocol",
            ErrorCode::Internal => "internal",
        }
    }
}
