//! A System V message queue (`docs/abi.md` §17.3).
//!
//! Every message is charged to the OS budget while it waits in the queue, besides the queue's
//! own byte limit (`msg_qbytes`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use wasmos_abi::linux::MSGMNB;
use wasmos_abi::wire::MsqidDs;

use super::{IpcObject, IpcPermState};
use crate::budget::BudgetGuard;
use crate::event::WaitQueue;

/// One queued message.
#[derive(Debug)]
pub struct Message {
    pub mtype: i64,
    pub text: Vec<u8>,
    pub charge: BudgetGuard,
}

/// Which message `msgrcv` takes (Linux `SEARCH_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgSelect {
    /// `msgtyp == 0`: the first message.
    Any,
    /// `msgtyp > 0`: the first of that type.
    Equal(i64),
    /// `msgtyp > 0` with `MSG_EXCEPT`: the first of any other type.
    NotEqual(i64),
    /// `msgtyp < 0`: the first of the lowest type not above `|msgtyp|`.
    LessEqual(i64),
    /// `MSG_COPY`: the message at this position, which stays queued.
    Nth(i64),
}

impl MsgSelect {
    /// The selection `msgrcv` makes from its `msgtyp` and flags.
    #[must_use]
    pub const fn new(msgtyp: i64, except: bool, copy: bool) -> Self {
        if copy {
            Self::Nth(msgtyp)
        } else if msgtyp == 0 {
            Self::Any
        } else if msgtyp > 0 && except {
            Self::NotEqual(msgtyp)
        } else if msgtyp > 0 {
            Self::Equal(msgtyp)
        } else if msgtyp == i64::MIN {
            Self::LessEqual(i64::MAX)
        } else {
            Self::LessEqual(msgtyp.saturating_neg())
        }
    }
}

/// One message queue (`struct msg_queue`).
#[derive(Debug)]
pub struct MsgQueue {
    pub perm: IpcPermState,
    pub messages: VecDeque<Message>,
    pub cbytes: u64,
    pub qbytes: u64,
    pub stime: i64,
    pub rtime: i64,
    pub ctime: i64,
    pub lspid: i32,
    pub lrpid: i32,
    /// Senders waiting for room and receivers waiting for a message.
    pub wq: WaitQueue,
}

impl IpcObject for MsgQueue {
    fn perm(&self) -> &IpcPermState {
        &self.perm
    }
    fn perm_mut(&mut self) -> &mut IpcPermState {
        &mut self.perm
    }
}

impl MsgQueue {
    #[must_use]
    pub fn new(perm: IpcPermState, now: i64) -> Self {
        Self {
            perm,
            messages: VecDeque::new(),
            cbytes: 0,
            qbytes: MSGMNB,
            stime: 0,
            rtime: 0,
            ctime: now,
            lspid: 0,
            lrpid: 0,
            wq: WaitQueue::new(),
        }
    }

    /// Number of queued messages.
    #[must_use]
    pub fn qnum(&self) -> u64 {
        u64::try_from(self.messages.len()).unwrap_or(u64::MAX)
    }

    /// Whether a message of `len` bytes fits now: both its bytes and one more message must stay
    /// within `msg_qbytes`, as in Linux.
    #[must_use]
    pub fn has_room(&self, len: u64) -> bool {
        self.cbytes.saturating_add(len) <= self.qbytes && self.qnum().saturating_add(1) <= self.qbytes
    }

    /// Appends a message.
    pub fn push(&mut self, msg: Message, pid: i32, now: i64) {
        let len = u64::try_from(msg.text.len()).unwrap_or(u64::MAX);
        self.cbytes = self.cbytes.saturating_add(len);
        self.messages.push_back(msg);
        self.lspid = pid;
        self.stime = now;
    }

    /// The position of the message `select` picks.
    #[must_use]
    pub fn find(&self, select: MsgSelect) -> Option<usize> {
        match select {
            MsgSelect::Any => (!self.messages.is_empty()).then_some(0),
            MsgSelect::Equal(t) => self.messages.iter().position(|m| m.mtype == t),
            MsgSelect::NotEqual(t) => self.messages.iter().position(|m| m.mtype != t),
            MsgSelect::LessEqual(limit) => {
                let mut best: Option<(usize, i64)> = None;
                for (i, m) in self.messages.iter().enumerate() {
                    if m.mtype <= limit && best.is_none_or(|(_, t)| m.mtype < t) {
                        best = Some((i, m.mtype));
                    }
                }
                best.map(|(i, _)| i)
            }
            MsgSelect::Nth(n) => {
                let n = usize::try_from(n).ok()?;
                (n < self.messages.len()).then_some(n)
            }
        }
    }

    /// Takes the message at `pos` out of the queue.
    pub fn take(&mut self, pos: usize, pid: i32, now: i64) -> Option<Message> {
        let msg = self.messages.remove(pos)?;
        let len = u64::try_from(msg.text.len()).unwrap_or(u64::MAX);
        self.cbytes = self.cbytes.saturating_sub(len);
        self.lrpid = pid;
        self.rtime = now;
        Some(msg)
    }

    /// The `IPC_STAT` view.
    #[must_use]
    pub fn to_wire(&self) -> MsqidDs {
        MsqidDs {
            perm: self.perm.to_wire(0),
            stime: self.stime,
            rtime: self.rtime,
            ctime: self.ctime,
            cbytes: self.cbytes,
            qnum: self.qnum(),
            qbytes: self.qbytes,
            lspid: self.lspid,
            lrpid: self.lrpid,
        }
    }
}
