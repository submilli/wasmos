//! Bounded, memory-budgeted POSIX pipe ring buffers and wait-queue channels.

use std::sync::Arc;

use wasmos_abi::Errno;

use crate::budget::{BudgetGuard, BudgetedVec, MemoryBudget};
use crate::charge::PIPE_BYTES;
use crate::event::WaitQueue;

/// Default Linux pipe capacity (64 KiB).
pub const PIPE_CAPACITY_BYTES: usize = 65_536;

/// Bounded ring buffer backed by a fixed [`BudgetedVec`] allocation.
pub struct PipeRingBuf {
    buf: BudgetedVec,
    head: usize,
    len: usize,
}

impl PipeRingBuf {
    pub fn new(budget: &Arc<MemoryBudget>, cap: usize) -> Result<Self, Errno> {
        Ok(Self {
            buf: budget.alloc_zeroed_vec(cap)?,
            head: 0,
            len: 0,
        })
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn free_space(&self) -> usize {
        self.capacity().saturating_sub(self.len)
    }

    pub fn write(&mut self, src: &[u8]) -> usize {
        let cap = self.capacity();
        let to_write = src.len().min(self.free_space());
        if to_write == 0 || cap == 0 {
            return 0;
        }
        let tail = self
            .head
            .saturating_add(self.len)
            .checked_rem(cap)
            .unwrap_or(0);
        let first = to_write.min(cap.saturating_sub(tail));
        let second = to_write.saturating_sub(first);
        if let (Some(s), Some(d)) = (
            src.get(..first),
            self.buf
                .as_mut_slice()
                .get_mut(tail..tail.saturating_add(first)),
        ) {
            d.copy_from_slice(s);
        }
        if second > 0 {
            if let (Some(s), Some(d)) = (
                src.get(first..to_write),
                self.buf.as_mut_slice().get_mut(..second),
            ) {
                d.copy_from_slice(s);
            }
        }
        self.len = self.len.saturating_add(to_write);
        to_write
    }

    pub fn read(&mut self, max_len: usize) -> Vec<u8> {
        let cap = self.capacity();
        let to_read = self.len.min(max_len);
        let mut out = Vec::with_capacity(to_read);
        if to_read == 0 || cap == 0 {
            return out;
        }
        let first = to_read.min(cap.saturating_sub(self.head));
        let second = to_read.saturating_sub(first);
        if let Some(s) = self
            .buf
            .as_slice()
            .get(self.head..self.head.saturating_add(first))
        {
            out.extend_from_slice(s);
        }
        if second > 0 {
            if let Some(s) = self.buf.as_slice().get(..second) {
                out.extend_from_slice(s);
            }
        }
        self.head = self
            .head
            .saturating_add(to_read)
            .checked_rem(cap)
            .unwrap_or(0);
        self.len = self.len.saturating_sub(to_read);
        out
    }
}

/// Kernel pipe instance pairing a [`PipeRingBuf`] with reader/writer refcounts and wait queues.
pub struct PipeChannel {
    pub buf: PipeRingBuf,
    pub readers: u32,
    pub writers: u32,
    pub is_fifo: bool,
    pub r_counter: u64,
    pub w_counter: u64,
    pub open_wq: WaitQueue,
    pub read_wq: WaitQueue,
    pub write_wq: WaitQueue,
    /// The channel itself ([`PIPE_BYTES`]); the buffer carries its own charge.
    _charge: BudgetGuard,
}

impl PipeChannel {
    pub fn new(budget: &Arc<MemoryBudget>, cap: usize) -> Result<Self, Errno> {
        Ok(Self {
            _charge: budget.try_reserve(PIPE_BYTES)?,
            buf: PipeRingBuf::new(budget, cap)?,
            readers: 1,
            writers: 1,
            is_fifo: false,
            r_counter: 0,
            w_counter: 0,
            open_wq: WaitQueue::new(),
            read_wq: WaitQueue::new(),
            write_wq: WaitQueue::new(),
        })
    }

    pub fn new_fifo(budget: &Arc<MemoryBudget>, cap: usize) -> Result<Self, Errno> {
        let io_wq = WaitQueue::new();
        Ok(Self {
            _charge: budget.try_reserve(PIPE_BYTES)?,
            buf: PipeRingBuf::new(budget, cap)?,
            readers: 0,
            writers: 0,
            is_fifo: true,
            r_counter: 0,
            w_counter: 0,
            open_wq: WaitQueue::new(),
            read_wq: io_wq.clone(),
            write_wq: io_wq,
        })
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn pipe_ring_buf_wraps_tracks_budget_and_enforces_capacity() {
        let budget = MemoryBudget::new(1024);
        assert!(PipeRingBuf::new(&budget, 2048).is_err());

        let chan_res = PipeChannel::new(&budget, 8);
        assert!(chan_res.is_ok());
        let Ok(mut chan) = chan_res else { return };
        // The buffer and the channel that holds it.
        assert_eq!(budget.used(), 8 + PIPE_BYTES);
        assert_eq!(chan.buf.capacity(), 8);
        assert!(chan.buf.is_empty());

        // Advance head to 5, then write 7 bytes across wrap-around boundary.
        assert_eq!(chan.buf.write(b"abcde"), 5);
        assert_eq!(chan.buf.read(5), b"abcde");
        assert_eq!(chan.buf.free_space(), 8);

        assert_eq!(chan.buf.write(b"123456789"), 8);
        assert_eq!(chan.buf.free_space(), 0);
        assert_eq!(chan.buf.write(b"x"), 0);
        assert_eq!(chan.buf.read(3), b"123");
        assert_eq!(chan.buf.write(b"XYZ"), 3);
        assert_eq!(chan.buf.read(16), b"45678XYZ");
        assert!(chan.buf.is_empty());

        drop(chan);
        assert_eq!(budget.used(), 0);
    }
}
