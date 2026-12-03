//! Interval timer, POSIX timer, and `timerfd` LP64 / `wasm64` UAPI wire codecs.

#![forbid(unsafe_code)]

use crate::Errno;
use crate::wire::{AbiDecode, AbiEncode, Timespec, Timeval};

fn put_slice(dst: &mut [u8], off: usize, src: &[u8]) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(src.len())) {
        s.copy_from_slice(src);
    }
}

fn get_arr<const K: usize>(src: &[u8], off: usize) -> Result<[u8; K], Errno> {
    src.get(off..off.saturating_add(K))
        .and_then(|s| s.try_into().ok())
        .ok_or(Errno::Efault)
}

/// Linux `struct itimerval` (32 bytes: `it_interval` + `it_value`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ITimerVal {
    pub it_interval: Timeval,
    pub it_value: Timeval,
}

impl ITimerVal {
    pub const BYTES: usize = 32;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<32>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<32>>::decode_slice(raw)
    }
}

impl AbiEncode<32> for ITimerVal {
    fn encode(&self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        put_slice(&mut out, 0, &self.it_interval.encode());
        put_slice(&mut out, 16, &self.it_value.encode());
        out
    }
}

impl AbiDecode<32> for ITimerVal {
    fn decode(raw: &[u8; 32]) -> Result<Self, Errno> {
        Ok(Self {
            it_interval: Timeval::decode(&get_arr::<16>(raw, 0)?)?,
            it_value: Timeval::decode(&get_arr::<16>(raw, 16)?)?,
        })
    }
}

/// Linux `struct itimerspec` (32 bytes: `it_interval` + `it_value`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ITimerSpec {
    pub it_interval: Timespec,
    pub it_value: Timespec,
}

impl ITimerSpec {
    pub const BYTES: usize = 32;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<32>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<32>>::decode_slice(raw)
    }
}

impl AbiEncode<32> for ITimerSpec {
    fn encode(&self) -> [u8; 32] {
        let mut out = [0_u8; 32];
        put_slice(&mut out, 0, &self.it_interval.encode());
        put_slice(&mut out, 16, &self.it_value.encode());
        out
    }
}

impl AbiDecode<32> for ITimerSpec {
    fn decode(raw: &[u8; 32]) -> Result<Self, Errno> {
        Ok(Self {
            it_interval: Timespec::decode(&get_arr::<16>(raw, 0)?)?,
            it_value: Timespec::decode(&get_arr::<16>(raw, 16)?)?,
        })
    }
}

/// Leading 24-byte kernel-read prefix of Linux LP64 `struct sigevent` / musl `struct ksigevent`.
///
/// Layout on LP64 (`wasm64` / `aarch64` / `riscv64`):
/// - `0..8`: `sigev_value` (`union sigval`, 8 bytes)
/// - `8..12`: `sigev_signo` (`i32`)
/// - `12..16`: `sigev_notify` (`i32`)
/// - `16..20`: `sigev_notify_thread_id` (`i32`, `_sigev_un._tid`)
/// - `20..24`: alignment padding
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigEvent {
    pub sigev_value: u64,
    pub sigev_signo: i32,
    pub sigev_notify: i32,
    pub sigev_notify_thread_id: i32,
}

impl SigEvent {
    pub const BYTES: usize = 24;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<24>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<24>>::decode_slice(raw)
    }
}

impl AbiEncode<24> for SigEvent {
    fn encode(&self) -> [u8; 24] {
        let mut out = [0_u8; 24];
        put_slice(&mut out, 0, &self.sigev_value.to_le_bytes());
        put_slice(&mut out, 8, &self.sigev_signo.to_le_bytes());
        put_slice(&mut out, 12, &self.sigev_notify.to_le_bytes());
        put_slice(&mut out, 16, &self.sigev_notify_thread_id.to_le_bytes());
        out
    }
}

impl AbiDecode<24> for SigEvent {
    fn decode(raw: &[u8; 24]) -> Result<Self, Errno> {
        Ok(Self {
            sigev_value: u64::from_le_bytes(get_arr(raw, 0)?),
            sigev_signo: i32::from_le_bytes(get_arr(raw, 8)?),
            sigev_notify: i32::from_le_bytes(get_arr(raw, 12)?),
            sigev_notify_thread_id: i32::from_le_bytes(get_arr(raw, 16)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::SIGEV_THREAD_ID;

    #[test]
    fn timer_wire_codecs_roundtrip_and_match_lp64_offsets() {
        let itv = ITimerVal {
            it_interval: Timeval { secs: 1, usecs: 250_000 },
            it_value: Timeval { secs: 2, usecs: 500_000 },
        };
        let raw_itv = itv.encode();
        assert_eq!(ITimerVal::decode(&raw_itv), Ok(itv));
        assert_eq!(raw_itv.get(16..24), Some(&2_i64.to_le_bytes()[..]));

        let its = ITimerSpec {
            it_interval: Timespec { secs: 3, nsecs: 123_456_789 },
            it_value: Timespec { secs: 4, nsecs: 987_654_321 },
        };
        let raw_its = its.encode();
        assert_eq!(ITimerSpec::decode(&raw_its), Ok(its));
        assert_eq!(raw_its.get(24..32), Some(&987_654_321_i64.to_le_bytes()[..]));

        let sev = SigEvent {
            sigev_value: 0x0102_0304_0506_0708,
            sigev_signo: 34,
            sigev_notify: SIGEV_THREAD_ID,
            sigev_notify_thread_id: 99,
        };
        let raw_sev = sev.encode();
        assert_eq!(SigEvent::decode(&raw_sev), Ok(sev));
        assert_eq!(raw_sev.get(0..8), Some(&0x0102_0304_0506_0708_u64.to_le_bytes()[..]));
        assert_eq!(raw_sev.get(8..12), Some(&34_i32.to_le_bytes()[..]));
        assert_eq!(raw_sev.get(12..16), Some(&SIGEV_THREAD_ID.to_le_bytes()[..]));
        assert_eq!(raw_sev.get(16..20), Some(&99_i32.to_le_bytes()[..]));
    }
}
