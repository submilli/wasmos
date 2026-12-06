//! `inotify(7)`: event and flag bits, and `struct inotify_event` as `read` returns it.

#![forbid(unsafe_code)]

use crate::linux::{O_CLOEXEC, O_NONBLOCK};
use crate::wire::AbiEncode;

pub const IN_ACCESS: u32 = 0x0000_0001;
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
pub const IN_OPEN: u32 = 0x0000_0020;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
/// Every event a watch can ask for.
pub const IN_ALL_EVENTS: u32 = 0x0000_0fff;
pub const IN_UNMOUNT: u32 = 0x0000_2000;
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const IN_IGNORED: u32 = 0x0000_8000;
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ISDIR: u32 = 0x4000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;
/// The bits `inotify_add_watch` accepts in its mask.
pub const IN_VALID_WATCH_MASK: u32 = IN_ALL_EVENTS
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ONESHOT;
pub const IN_NONBLOCK: i32 = O_NONBLOCK;
pub const IN_CLOEXEC: i32 = O_CLOEXEC;

/// The fixed part of `struct inotify_event` (16 bytes); `len` bytes of name follow it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InotifyEventHdr {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub len: u32,
}

impl InotifyEventHdr {
    pub const BYTES: usize = 16;
}

impl AbiEncode<16> for InotifyEventHdr {
    fn encode(&self) -> [u8; 16] {
        let mut out = [0_u8; 16];
        let fields = [self.wd.to_le_bytes(), self.mask.to_le_bytes(), self.cookie.to_le_bytes(), self.len.to_le_bytes()];
        for (dst, src) in out.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            *dst = src;
        }
        out
    }
}

/// The `len` Linux gives a name of `name_len` bytes: the name and at least one NUL, rounded up
/// to a multiple of the header size (`round_event_name_len` in `fs/notify/inotify`); 0 for no name.
#[must_use]
pub fn padded_name_len(name_len: usize) -> usize {
    if name_len == 0 {
        return 0;
    }
    name_len.saturating_add(1).div_ceil(InotifyEventHdr::BYTES).saturating_mul(InotifyEventHdr::BYTES)
}

/// Bytes one event takes in a `read`: the header and the padded name.
#[must_use]
pub fn event_len(name_len: usize) -> usize {
    InotifyEventHdr::BYTES.saturating_add(padded_name_len(name_len))
}

/// One event as `read` returns it: the header, then `name` NUL-padded to its `len`.
#[must_use]
pub fn encode_inotify_event(wd: i32, mask: u32, cookie: u32, name: &[u8]) -> Vec<u8> {
    let pad = padded_name_len(name.len());
    let len = u32::try_from(pad).unwrap_or(u32::MAX);
    let mut out = InotifyEventHdr { wd, mask, cookie, len }.encode().to_vec();
    out.extend_from_slice(name);
    out.resize(InotifyEventHdr::BYTES.saturating_add(pad), 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_encoded_with_names_padded_to_sixteen_bytes() {
        assert_eq!(padded_name_len(0), 0);
        assert_eq!(padded_name_len(1), 16);
        assert_eq!(padded_name_len(15), 16);
        assert_eq!(padded_name_len(16), 32);
        let ev = encode_inotify_event(3, IN_CREATE | IN_ISDIR, 7, b"abc");
        assert_eq!(ev.len(), 32);
        assert_eq!(ev.get(..16), Some(&[3, 0, 0, 0, 0, 1, 0, 0x40, 7, 0, 0, 0, 16, 0, 0, 0][..]));
        assert_eq!(ev.get(16..20), Some(&b"abc\0"[..]));
        assert!(ev.get(19..).is_some_and(|tail| tail.iter().all(|&b| b == 0)));
        let bare = encode_inotify_event(-1, IN_Q_OVERFLOW, 0, b"");
        assert_eq!(bare.len(), 16);
        assert_eq!(bare.get(..4), Some(&[0xff, 0xff, 0xff, 0xff][..]));
        assert_eq!(event_len(16), 48);
    }
}
