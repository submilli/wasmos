//! Signal numbers, flags, and ABI v2 signal-delivery frame layouts (`docs/abi.md` §10, §11).

use crate::Errno;

mod frame;

pub use frame::{MContext, SigFrame, StackT, UContext};

pub const SIGHUP: u8 = 1;
pub const SIGINT: u8 = 2;
pub const SIGQUIT: u8 = 3;
pub const SIGILL: u8 = 4;
pub const SIGTRAP: u8 = 5;
pub const SIGABRT: u8 = 6;
pub const SIGBUS: u8 = 7;
pub const SIGFPE: u8 = 8;
pub const SIGKILL: u8 = 9;
pub const SIGUSR1: u8 = 10;
pub const SIGSEGV: u8 = 11;
pub const SIGUSR2: u8 = 12;
pub const SIGPIPE: u8 = 13;
pub const SIGALRM: u8 = 14;
pub const SIGTERM: u8 = 15;
pub const SIGSTKFLT: u8 = 16;
pub const SIGCHLD: u8 = 17;
pub const SIGCONT: u8 = 18;
pub const SIGSTOP: u8 = 19;
pub const SIGTSTP: u8 = 20;
pub const SIGTTIN: u8 = 21;
pub const SIGTTOU: u8 = 22;
pub const SIGURG: u8 = 23;
pub const SIGXCPU: u8 = 24;
pub const SIGXFSZ: u8 = 25;
pub const SIGVTALRM: u8 = 26;
pub const SIGPROF: u8 = 27;
pub const SIGWINCH: u8 = 28;
pub const SIGIO: u8 = 29;
pub const SIGPWR: u8 = 30;
pub const SIGSYS: u8 = 31;
/// Lowest kernel real-time signal (`1..32` are standard signals; `32..=64` are FIFO-queued).
pub const SIGRTMIN: u8 = 32;
pub const SIGRTMAX: u8 = 64;
pub const NSIG: u8 = 64;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;
pub const SIG_ERR: u64 = u64::MAX;

pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_NOCLDWAIT: u64 = 2;
pub const SA_SIGINFO: u64 = 4;
pub const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

pub const SIG_BLOCK: i32 = 0;
pub const SIG_UNBLOCK: i32 = 1;
pub const SIG_SETMASK: i32 = 2;

pub const SS_ONSTACK: i32 = 1;
pub const SS_DISABLE: i32 = 2;
pub const SS_AUTODISARM: i32 = i32::MIN;

pub const MINSIGSTKSZ: u64 = 2_048;
pub const SIGSTKSZ: u64 = 8_192;

pub const SI_USER: i32 = 0;
pub const SI_KERNEL: i32 = 0x80;
pub const SI_QUEUE: i32 = -1;
pub const SI_TIMER: i32 = -2;
pub const SI_MESGQ: i32 = -3;
pub const SI_ASYNCIO: i32 = -4;
pub const SI_SIGIO: i32 = -5;
pub const SI_TKILL: i32 = -6;

pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_TRAPPED: i32 = 4;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// `si_code` of a fault the kernel raises (`docs/abi.md` §12.8, §18.6).
pub const ILL_ILLOPC: i32 = 1;
pub const TRAP_BRKPT: i32 = 1;
pub const BUS_ADRALN: i32 = 1;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;

/// Returns `true` when LP64 `siginfo_t` uses the `__sigfault` (`si_addr` at offset 16)
/// union member rather than `__si_common` (`si_pid`, `si_uid`, `si_status`/`si_value`).
#[must_use]
pub const fn is_fault_siginfo(si_signo: i32, si_code: i32) -> bool {
    si_code > 0
        && matches!(
            si_signo,
            4 | 5 | 7 | 8 | 11 // SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV
        )
}

/// `jmp_buf` layout (`docs/abi.md` §11): four 8-byte words; word 2 holds `sig_depth`.
pub const JMP_BUF_WORDS: usize = 4;
pub const JMP_BUF_BYTES: usize = 32;
pub const JMP_BUF_SIG_DEPTH_OFFSET: usize = 16;

/// Linux LP64 `siginfo_t` (128 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub si_pid: i32,
    pub si_uid: u32,
    pub si_status: i32,
    pub si_value: u64,
    pub si_addr: u64,
}

impl SigInfo {
    pub const BYTES: usize = 128;

    /// Constructs a `SI_TIMER` `SigInfo` carrying `(timer_id, overrun, value)` at Linux LP64
    /// `_sifields._timer` offsets (`si_timerid` at +16, `si_overrun` at +20, `si_value` at +24).
    #[must_use]
    pub const fn timer(sig: u8, timer_id: i32, overrun: i32, value: u64) -> Self {
        Self {
            si_signo: sig as i32,
            si_errno: 0,
            si_code: SI_TIMER,
            si_pid: timer_id,
            si_uid: u32::from_ne_bytes(overrun.to_ne_bytes()),
            si_status: 0,
            si_value: value,
            si_addr: 0,
        }
    }

    /// Returns `si_timerid` for `SI_TIMER` signals (stored in the `_timer._tid` slot at +16).
    #[must_use]
    pub const fn si_timerid(&self) -> i32 {
        self.si_pid
    }

    /// Returns `si_overrun` for `SI_TIMER` signals (stored in the `_timer._overrun` slot at +20).
    #[must_use]
    pub const fn si_overrun(&self) -> i32 {
        i32::from_ne_bytes(self.si_uid.to_ne_bytes())
    }

    /// Updates `si_overrun` for a queued `SI_TIMER` signal.
    pub const fn set_si_overrun(&mut self, overrun: i32) {
        self.si_uid = u32::from_ne_bytes(overrun.to_ne_bytes());
    }

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_i32_le(&mut out, 0, self.si_signo);
        write_i32_le(&mut out, 4, self.si_errno);
        write_i32_le(&mut out, 8, self.si_code);
        let fault_layout = is_fault_siginfo(self.si_signo, self.si_code)
            || (self.si_addr != 0
                && self.si_pid == 0
                && self.si_uid == 0
                && self.si_value == 0
                && self.si_status == 0);
        if fault_layout {
            write_u64_le(&mut out, 16, self.si_addr);
        } else {
            write_i32_le(&mut out, 16, self.si_pid);
            write_u32_le(&mut out, 20, self.si_uid);
            if self.si_signo == i32::from(SIGCHLD) && self.si_code > 0 {
                write_i32_le(&mut out, 24, self.si_status);
            } else if self.si_code == SI_TIMER || self.si_value != 0 {
                write_u64_le(&mut out, 24, self.si_value);
            } else {
                write_i32_le(&mut out, 24, self.si_status);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != Self::BYTES {
            return Err(Errno::Einval);
        }
        let si_signo = read_i32_le(bytes, 0)?;
        let si_errno = read_i32_le(bytes, 4)?;
        let si_code = read_i32_le(bytes, 8)?;
        if is_fault_siginfo(si_signo, si_code) {
            Ok(Self {
                si_signo,
                si_errno,
                si_code,
                si_pid: 0,
                si_uid: 0,
                si_status: 0,
                si_value: 0,
                si_addr: read_u64_le(bytes, 16)?,
            })
        } else if si_signo == i32::from(SIGCHLD) && si_code > 0 {
            Ok(Self {
                si_signo,
                si_errno,
                si_code,
                si_pid: read_i32_le(bytes, 16)?,
                si_uid: read_u32_le(bytes, 20)?,
                si_status: read_i32_le(bytes, 24)?,
                si_value: 0,
                si_addr: 0,
            })
        } else {
            Ok(Self {
                si_signo,
                si_errno,
                si_code,
                si_pid: read_i32_le(bytes, 16)?,
                si_uid: read_u32_le(bytes, 20)?,
                si_status: read_i32_le(bytes, 24)?,
                si_value: read_u64_le(bytes, 24)?,
                si_addr: 0,
            })
        }
    }

    /// Encodes this `SigInfo` into a 128-byte Linux `struct signalfd_siginfo`.
    #[must_use]
    pub fn encode_signalfd(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_u32_le(&mut out, 0, u32::try_from(self.si_signo).unwrap_or(0));
        write_i32_le(&mut out, 4, self.si_errno);
        write_i32_le(&mut out, 8, self.si_code);
        if self.si_code == SI_TIMER {
            write_u32_le(&mut out, 24, u32::from_ne_bytes(self.si_pid.to_ne_bytes()));
            write_u32_le(&mut out, 32, self.si_uid);
        } else {
            write_u32_le(&mut out, 12, u32::from_ne_bytes(self.si_pid.to_ne_bytes()));
            write_u32_le(&mut out, 16, self.si_uid);
        }
        write_i32_le(&mut out, 40, self.si_status);
        let [v0, v1, v2, v3, _, _, _, _] = self.si_value.to_le_bytes();
        write_i32_le(&mut out, 44, i32::from_le_bytes([v0, v1, v2, v3]));
        write_u64_le(&mut out, 48, self.si_value);
        write_u64_le(&mut out, 72, self.si_addr);
        out
    }
}


fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) {
    let end = offset.saturating_add(src.len());
    if let Some(slot) = dst.get_mut(offset..end) {
        slot.copy_from_slice(src);
    }
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) {
    write_slice(dst, offset, &val.to_le_bytes());
}

fn write_i32_le(dst: &mut [u8], offset: usize, val: i32) {
    write_slice(dst, offset, &val.to_le_bytes());
}

fn write_u64_le(dst: &mut [u8], offset: usize, val: u64) {
    write_slice(dst, offset, &val.to_le_bytes());
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.saturating_add(4);
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_i32_le(src: &[u8], offset: usize) -> Result<i32, Errno> {
    let end = offset.saturating_add(4);
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(i32::from_le_bytes(arr))
}

fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.saturating_add(8);
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::SigInfo;

    #[test]
    fn siginfo_union_variants_preserve_queue_value_chld_status_and_fault_addr() {
        use super::{CLD_EXITED, SIGCHLD, SIGRTMIN, SIGSEGV, SI_QUEUE};

        let queued = SigInfo {
            si_signo: i32::from(SIGRTMIN),
            si_errno: 3,
            si_code: SI_QUEUE,
            si_pid: 77,
            si_uid: 1000,
            si_status: -99,
            si_value: 0xdead_beef_cafe_ff9d,
            si_addr: 0,
        };
        let raw_q = queued.encode();
        let dec_q = SigInfo::decode(&raw_q);
        assert!(dec_q.is_ok());
        if let Ok(d) = dec_q {
            assert_eq!((d.si_pid, d.si_uid, d.si_errno, d.si_code), (77, 1000, 3, SI_QUEUE));
            assert_eq!((d.si_value, d.si_addr), (0xdead_beef_cafe_ff9d, 0));
            assert_eq!(SigInfo::decode(&d.encode()), Ok(d));
        }
        let sfd = queued.encode_signalfd();
        assert_eq!(sfd.get(0..4), Some(&u32::from(SIGRTMIN).to_le_bytes()[..]));
        assert_eq!(sfd.get(12..16), Some(&77_u32.to_le_bytes()[..]));
        assert_eq!(sfd.get(48..56), Some(&0xdead_beef_cafe_ff9d_u64.to_le_bytes()[..]));

        let chld = SigInfo { si_signo: i32::from(SIGCHLD), si_code: CLD_EXITED, si_pid: 12, si_status: 42, ..SigInfo::default() };
        assert_eq!(SigInfo::decode(&chld.encode()), Ok(chld));
        let fault = SigInfo { si_signo: i32::from(SIGSEGV), si_code: 1, si_addr: 0x1234_5678, ..SigInfo::default() };
        assert_eq!(SigInfo::decode(&fault.encode()), Ok(fault));
        let mut tmr = SigInfo::timer(SIGRTMIN, 7, 3, 0xfeed_face);
        tmr.set_si_overrun(5);
        assert_eq!((tmr.si_timerid(), tmr.si_overrun()), (7, 5));
        let tmr_sfd = tmr.encode_signalfd();
        assert_eq!(tmr_sfd.get(24..28), Some(&7_u32.to_le_bytes()[..]));
        assert_eq!(tmr_sfd.get(32..36), Some(&5_u32.to_le_bytes()[..]));
        assert_eq!(tmr_sfd.get(48..56), Some(&0xfeed_face_u64.to_le_bytes()[..]));
    }
}
