//! Lock-free per-OS console broker supporting `create -> attach -> start`, detach/re-attach,
//! bounded ring buffering while unattached, and end-to-end 64 KiB back-pressure while attached.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use wasmos_kernel::tty::WinSize;
use wasmos_vm::{
    CONSOLE_STREAM_CAPACITY, Console, ConsoleClosed, ConsoleReader, ConsoleWriter, console_input,
    console_output,
};

use crate::error::{DaemonError, ErrorCode};
use crate::protocol::{AttachExit, AttachFrame};

/// Maximum buffered output bytes retained in memory while no client is attached.
const RING_CAPACITY_BYTES: usize = CONSOLE_STREAM_CAPACITY;

/// Which guest output stream produced a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    Stdout,
    Stderr,
}

/// Event delivered from the console broker to an attached client session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrokerEvent {
    Output(StreamKind, Vec<u8>),
    Exit(AttachExit),
}

impl BrokerEvent {
    #[must_use]
    pub fn into_attach_frame(self) -> AttachFrame {
        match self {
            Self::Output(StreamKind::Stdout, data) => AttachFrame::Stdout(data),
            Self::Output(StreamKind::Stderr, data) => AttachFrame::Stderr(data),
            Self::Exit(exit) => AttachFrame::Exit(exit),
        }
    }
}

enum BrokerCmd {
    Attach {
        replay: bool,
        reply: oneshot::Sender<Result<AttachSubscription, DaemonError>>,
    },
    Detach {
        attacher_id: u64,
    },
    Finish {
        exit: AttachExit,
    },
}

struct AttachSubscription {
    attacher_id: u64,
    replay: Vec<(StreamKind, Vec<u8>)>,
    exit_if_done: Option<AttachExit>,
    rx: mpsc::Receiver<BrokerEvent>,
}

/// Active subscription owned by one attached client socket. Dropping it notifies the broker so
/// the OS immediately returns to unattached ring-draining mode.
pub struct AttachSession {
    attacher_id: u64,
    replay: VecDeque<BrokerEvent>,
    rx: mpsc::Receiver<BrokerEvent>,
    cmd_tx: mpsc::Sender<BrokerCmd>,
    stdin: Option<Arc<ConsoleWriter>>,
    tty: bool,
}

impl AttachSession {
    #[must_use]
    pub const fn tty(&self) -> bool {
        self.tty
    }

    #[must_use]
    pub const fn stdin_open(&self) -> bool {
        self.stdin.is_some()
    }

    /// Receives the next output chunk or exit notification, yielding any replayed chunks first.
    pub async fn recv(&mut self) -> Option<BrokerEvent> {
        if let Some(ev) = self.replay.pop_front() {
            return Some(ev);
        }
        self.rx.recv().await
    }

    /// Writes `data` to the guest's standard input with back-pressure.
    pub async fn write_stdin(&self, data: &[u8]) -> Result<(), ConsoleClosed> {
        let Some(writer) = &self.stdin else {
            return Err(ConsoleClosed);
        };
        writer.write_all(data).await
    }

    /// Closes the guest's standard input (`EOF`). Detaching without calling this leaves stdin open.
    pub fn close_stdin(&self) {
        if let Some(writer) = &self.stdin {
            writer.close();
        }
    }

    /// Splits this session into independent input and output halves for full-duplex socket tasks.
    #[must_use]
    pub fn split(mut self) -> (AttachInput, AttachOutput) {
        let input = AttachInput {
            stdin: self.stdin.take(),
        };
        let output = AttachOutput {
            session: self,
        };
        (input, output)
    }
}

/// Write/EOF half of an [`AttachSession`].
pub struct AttachInput {
    stdin: Option<Arc<ConsoleWriter>>,
}

impl AttachInput {
    pub async fn write_stdin(&self, data: &[u8]) -> Result<(), ConsoleClosed> {
        let Some(writer) = &self.stdin else {
            return Err(ConsoleClosed);
        };
        writer.write_all(data).await
    }

    pub fn close_stdin(&self) {
        if let Some(writer) = &self.stdin {
            writer.close();
        }
    }
}

/// Output/detach half of an [`AttachSession`]; dropping it detaches from the broker.
pub struct AttachOutput {
    session: AttachSession,
}

impl AttachOutput {
    pub async fn recv(&mut self) -> Option<BrokerEvent> {
        self.session.recv().await
    }
}

impl Drop for AttachSession {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(BrokerCmd::Detach {
            attacher_id: self.attacher_id,
        });
    }
}

/// Daemon-owned console broker for one OS instance.
pub struct ConsoleBroker {
    tty: bool,
    stdin: Option<Arc<ConsoleWriter>>,
    cmd_tx: mpsc::Sender<BrokerCmd>,
}

struct BoundedRing {
    chunks: VecDeque<(StreamKind, Vec<u8>)>,
    total_bytes: usize,
}

impl BoundedRing {
    fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            total_bytes: 0,
        }
    }

    fn push(&mut self, kind: StreamKind, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let slice = if data.len() > RING_CAPACITY_BYTES {
            data.get(data.len().saturating_sub(RING_CAPACITY_BYTES)..)
                .unwrap_or(data)
        } else {
            data
        };
        while self.total_bytes.saturating_add(slice.len()) > RING_CAPACITY_BYTES {
            let Some((front_kind, front)) = self.chunks.pop_front() else {
                self.total_bytes = 0;
                break;
            };
            let excess = self
                .total_bytes
                .saturating_add(slice.len())
                .saturating_sub(RING_CAPACITY_BYTES);
            if front.len() <= excess {
                self.total_bytes = self.total_bytes.saturating_sub(front.len());
            } else {
                let keep = front.get(excess..).unwrap_or(&[]).to_vec();
                self.total_bytes = self.total_bytes.saturating_sub(excess);
                self.chunks.push_front((front_kind, keep));
                break;
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(slice.len());
        self.chunks.push_back((kind, slice.to_vec()));
    }

    fn snapshot(&self) -> Vec<(StreamKind, Vec<u8>)> {
        self.chunks.iter().cloned().collect()
    }
}

impl ConsoleBroker {
    /// Builds a [`Console`] for `Host::create_os` paired with a newly spawned [`ConsoleBroker`].
    #[must_use]
    pub fn new(
        tty: bool,
        raw: bool,
        winsize: WinSize,
        initial_stdin: Vec<u8>,
        open_stdin: bool,
    ) -> (Console, Arc<Self>) {
        let (stdout_out, stdout_reader) = console_output();
        let (stderr_out, stderr_reader) = if tty {
            (None, None)
        } else {
            let (out, reader) = console_output();
            (Some(out), Some(reader))
        };
        let (stdin_writer, stdin_in) = if open_stdin {
            let (w, i) = console_input();
            (Some(Arc::new(w)), Some(i))
        } else {
            (None, None)
        };
        let console = Console {
            tty,
            raw,
            winsize,
            stdin: initial_stdin,
            input: stdin_in,
            stdout: Some(stdout_out),
            stderr: stderr_out,
        };
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        tokio::spawn(run_broker_actor(stdout_reader, stderr_reader, cmd_rx));
        let broker = Arc::new(Self {
            tty,
            stdin: stdin_writer,
            cmd_tx,
        });
        (console, broker)
    }

    /// Attaches an interactive client session (`EBUSY` / `Conflict` if another client is attached).
    pub async fn attach(&self, replay: bool) -> Result<AttachSession, DaemonError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(BrokerCmd::Attach { replay, reply: tx })
            .await
            .map_err(|_| DaemonError::remote(ErrorCode::NotFound, "OS console is gone"))?;
        let sub = rx
            .await
            .map_err(|_| DaemonError::remote(ErrorCode::Internal, "console broker dropped"))??;
        let mut replay_events = VecDeque::with_capacity(sub.replay.len().saturating_add(1));
        for (kind, data) in sub.replay {
            replay_events.push_back(BrokerEvent::Output(kind, data));
        }
        if let Some(exit) = sub.exit_if_done {
            replay_events.push_back(BrokerEvent::Exit(exit));
        }
        Ok(AttachSession {
            attacher_id: sub.attacher_id,
            replay: replay_events,
            rx: sub.rx,
            cmd_tx: self.cmd_tx.clone(),
            stdin: self.stdin.clone(),
            tty: self.tty,
        })
    }

    /// Notifies the broker of the OS's final exit status once `OsHandle::wait` has finished.
    pub async fn finish(&self, exit: AttachExit) {
        if let Some(w) = &self.stdin {
            w.close();
        }
        let _ = self.cmd_tx.send(BrokerCmd::Finish { exit }).await;
    }
}

async fn recv_reader(reader: &mut Option<ConsoleReader>) -> Option<Vec<u8>> {
    match reader {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

fn handle_broker_cmd(
    cmd: BrokerCmd,
    ring: &BoundedRing,
    active: &mut Option<(u64, mpsc::Sender<BrokerEvent>)>,
    next_id: &mut u64,
    exit_notice: &mut Option<AttachExit>,
    exit_sent: &mut bool,
    all_eof: bool,
) {
    match cmd {
        BrokerCmd::Attach { replay, reply } => {
            if let Some((_, tx)) = active {
                if !tx.is_closed() {
                    let _ = reply.send(Err(DaemonError::remote(
                        ErrorCode::Conflict,
                        "another client is already attached to this OS",
                    )));
                    return;
                }
                *active = None;
            }
            *next_id = next_id.saturating_add(1);
            let id = *next_id;
            // Capacity 1 keeps in-flight buffering tiny so back-pressure stays in the kernel's
            // 64 KiB `ConsoleStream`.
            let (tx, rx) = mpsc::channel(1);
            let replay_chunks = if replay { ring.snapshot() } else { Vec::new() };
            let exit_if_done = if all_eof { exit_notice.clone() } else { None };
            if exit_if_done.is_none() {
                *active = Some((id, tx));
                *exit_sent = false;
            }
            let _ = reply.send(Ok(AttachSubscription {
                attacher_id: id,
                replay: replay_chunks,
                exit_if_done,
                rx,
            }));
        }
        BrokerCmd::Detach { attacher_id } => {
            if active.as_ref().is_some_and(|(id, _)| *id == attacher_id) {
                *active = None;
            }
        }
        BrokerCmd::Finish { exit } => {
            *exit_notice = Some(exit);
        }
    }
}

async fn run_broker_actor(
    stdout: ConsoleReader,
    mut stderr: Option<ConsoleReader>,
    mut cmd_rx: mpsc::Receiver<BrokerCmd>,
) {
    let mut stdout = Some(stdout);
    let mut ring = BoundedRing::new();
    let mut active: Option<(u64, mpsc::Sender<BrokerEvent>)> = None;
    let mut next_id = 0_u64;
    let mut exit_notice: Option<AttachExit> = None;
    let mut exit_sent = false;

    loop {
        let all_eof = stdout.is_none() && stderr.is_none();
        if all_eof && !exit_sent {
            if let Some(exit) = &exit_notice {
                if let Some((_, tx)) = active.take() {
                    let _ = tx.send(BrokerEvent::Exit(exit.clone())).await;
                    exit_sent = true;
                }
            }
        }

        if let Some((_, tx_ref)) = &active {
            if tx_ref.is_closed() {
                active = None;
                continue;
            }
            let tx = tx_ref.clone();
            tokio::select! {
                biased;
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    handle_broker_cmd(cmd, &ring, &mut active, &mut next_id, &mut exit_notice, &mut exit_sent, all_eof);
                }
                permit_res = tx.reserve(), if !all_eof => {
                    let Ok(permit) = permit_res else {
                        active = None;
                        continue;
                    };
                    tokio::select! {
                        biased;
                        out = recv_reader(&mut stdout), if stdout.is_some() => {
                            match out {
                                Some(bytes) => {
                                    ring.push(StreamKind::Stdout, &bytes);
                                    permit.send(BrokerEvent::Output(StreamKind::Stdout, bytes));
                                }
                                None => stdout = None,
                            }
                        }
                        err = recv_reader(&mut stderr), if stderr.is_some() => {
                            match err {
                                Some(bytes) => {
                                    ring.push(StreamKind::Stderr, &bytes);
                                    permit.send(BrokerEvent::Output(StreamKind::Stderr, bytes));
                                }
                                None => stderr = None,
                            }
                        }
                        cmd = cmd_rx.recv() => {
                            drop(permit);
                            let Some(cmd) = cmd else { break };
                            handle_broker_cmd(cmd, &ring, &mut active, &mut next_id, &mut exit_notice, &mut exit_sent, all_eof);
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                out = recv_reader(&mut stdout), if stdout.is_some() => {
                    match out {
                        Some(bytes) => ring.push(StreamKind::Stdout, &bytes),
                        None => stdout = None,
                    }
                }
                err = recv_reader(&mut stderr), if stderr.is_some() => {
                    match err {
                        Some(bytes) => ring.push(StreamKind::Stderr, &bytes),
                        None => stderr = None,
                    }
                }
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    handle_broker_cmd(cmd, &ring, &mut active, &mut next_id, &mut exit_notice, &mut exit_sent, all_eof);
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use crate::protocol::OutcomeInfo;

    #[tokio::test]
    async fn ring_buffer_caps_unattached_output_and_replays_on_attach() {
        let mut ring = BoundedRing::new();
        ring.push(StreamKind::Stdout, &vec![b'a'; 40_000]);
        ring.push(StreamKind::Stdout, &vec![b'b'; 40_000]);
        assert_eq!(ring.total_bytes, RING_CAPACITY_BYTES);
        let snap = ring.snapshot();
        let combined: Vec<u8> = snap.into_iter().flat_map(|(_, b)| b).collect();
        assert_eq!(combined.len(), RING_CAPACITY_BYTES);
        assert_eq!(combined.first().copied(), Some(b'a'));
        assert_eq!(combined.last().copied(), Some(b'b'));
    }

    #[tokio::test]
    async fn second_concurrent_attach_is_refused_until_first_detaches() {
        let (_console, broker) = ConsoleBroker::new(false, false, WinSize::default(), Vec::new(), true);
        let first = broker
            .attach(false)
            .await
            .unwrap_or_else(|e| panic!("first attach: {e}"));
        let second = broker.attach(false).await;
        assert!(matches!(second, Err(DaemonError::Remote { code: ErrorCode::Conflict, .. })));
        drop(first);
        let reattached = broker
            .attach(false)
            .await
            .unwrap_or_else(|e| panic!("reattach after drop: {e}"));
        drop(reattached);
        broker
            .finish(AttachExit {
                exit_code: 0,
                outcome: OutcomeInfo::Exited { code: 0 },
            })
            .await;
    }
}
