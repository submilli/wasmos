//! Typed little-endian Linux `wasm64` (`asm-generic` / LP64) UAPI wire codecs.

#![forbid(unsafe_code)]

#[path = "wire_inotify.rs"] pub mod inotify;
#[path = "wire_net.rs"] mod net;
#[path = "wire_timer.rs"] mod timer;
pub use self::net::{CMsgHdr, IfConf, IfReq, MMsgHdr, MsgHdr, SockAddrIn, SockAddrIn6, UCred};
pub use self::timer::{ITimerSpec, ITimerVal, SigEvent};

use std::time::Duration;

use crate::linux::{
    B38400, CREAD, CS8, ECHO, ECHOCTL, ECHOE, ECHOK, ECHOKE, ICANON, ICRNL, IEXTEN, ISIG, IUTF8,
    IXON, ONLCR, OPOST, S_IFDIR, S_IFMT, dev_major, dev_minor,
};
use crate::signal::{SIGKILL, SIGSTOP};
use crate::Errno;

/// Fixed-size little-endian wire encoder (`N` bytes).
pub trait AbiEncode<const N: usize> {
    #[must_use]
    fn encode(&self) -> [u8; N];
}

/// Fixed-size little-endian wire decoder (`N` bytes).
pub trait AbiDecode<const N: usize>: Sized {
    fn decode(raw: &[u8; N]) -> Result<Self, Errno>;

    /// Decode from the leading `N` bytes of `raw`, returning `Errno::Efault` if `raw.len() < N`.
    fn decode_slice(raw: &[u8]) -> Result<Self, Errno> {
        let arr: &[u8; N] = raw
            .get(..N)
            .and_then(|s| s.try_into().ok())
            .ok_or(Errno::Efault)?;
        Self::decode(arr)
    }
}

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

trait FieldCodec: Sized {
    fn put(self, dst: &mut [u8], off: usize);
    fn get(src: &[u8], off: usize) -> Result<Self, Errno>;
}

impl<const K: usize> FieldCodec for [u8; K] {
    fn put(self, dst: &mut [u8], off: usize) {
        put_slice(dst, off, &self);
    }
    fn get(src: &[u8], off: usize) -> Result<Self, Errno> {
        get_arr(src, off)
    }
}

macro_rules! impl_le_field {
    ($($t:ty),+) => { $(
        impl FieldCodec for $t {
            fn put(self, dst: &mut [u8], off: usize) { put_slice(dst, off, &self.to_le_bytes()); }
            fn get(src: &[u8], off: usize) -> Result<Self, Errno> {
                Ok(<$t>::from_le_bytes(get_arr(src, off)?))
            }
        }
    )+ };
}
impl_le_field!(u8, u16, i16, u32, i32, u64, i64);

impl FieldCodec for [u64; 3] {
    fn put(self, dst: &mut [u8], off: usize) {
        let [a, b, c] = self;
        a.put(dst, off);
        b.put(dst, off.saturating_add(8));
        c.put(dst, off.saturating_add(16));
    }
    fn get(src: &[u8], off: usize) -> Result<Self, Errno> {
        Ok([
            u64::get(src, off)?,
            u64::get(src, off.saturating_add(8))?,
            u64::get(src, off.saturating_add(16))?,
        ])
    }
}

macro_rules! wire_structs {
    ($(
        $(#[$meta:meta])*
        pub struct $name:ident ($n:literal) { $( $off:literal => pub $field:ident : $fty:ty ),+ $(,)? }
        $( [encode_hook($eself:ident, $eout:ident) $ebody:block] )?
        $( [decode_hook($dval:ident) $dbody:block] )?
    )+) => { $(
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        $(#[$meta])*
        pub struct $name { $( pub $field: $fty, )+ }
        impl $name {
            pub const BYTES: usize = $n;
            #[must_use]
            pub fn encode(&self) -> [u8; $n] { <Self as AbiEncode<$n>>::encode(self) }
            pub fn decode(raw: &[u8]) -> Result<Self, Errno> { <Self as AbiDecode<$n>>::decode_slice(raw) }
        }
        impl AbiEncode<$n> for $name {
            fn encode(&self) -> [u8; $n] {
                let mut out = [0_u8; $n];
                $( FieldCodec::put(self.$field, &mut out, $off); )+
                $( let ($eself, $eout) = (self, &mut out); $ebody )?
                out
            }
        }
        impl AbiDecode<$n> for $name {
            fn decode(raw: &[u8; $n]) -> Result<Self, Errno> {
                #[allow(unused_mut)]
                let mut val = Self { $( $field: <$fty as FieldCodec>::get(raw, $off)?, )+ };
                $( let $dval = &mut val; $dbody )?
                Ok(val)
            }
        }
    )+ };
}

#[path = "wire_ipc.rs"] mod ipc;
pub use self::ipc::{IpcPerm, MsgInfo, MsqidDs, SemBuf, SemInfo, SemidDs, ShmInfo, ShmidDs, ShmLimits};
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
pub const UNBLOCKABLE_SIG_MASK: u64 = (1_u64 << (SIGKILL - 1)) | (1_u64 << (SIGSTOP - 1));

wire_structs! {
    #[derive(Default)]
    pub struct KStat(128) {
        0 => pub dev: u64, 8 => pub ino: u64, 16 => pub mode: u32, 20 => pub nlink: u32,
        24 => pub uid: u32, 28 => pub gid: u32, 32 => pub rdev: u64, 48 => pub size: i64,
        56 => pub blksize: i32, 64 => pub blocks: i64,
        72 => pub atime_sec: i64, 80 => pub atime_nsec: i64,
        88 => pub mtime_sec: i64, 96 => pub mtime_nsec: i64,
    }
    [encode_hook(s, out) {
        s.mtime_sec.put(out, 104); s.mtime_nsec.put(out, 112);
    }]
    #[derive(Default)]
    pub struct StatFs(120) {
        0 => pub f_type: u64, 8 => pub f_bsize: u64, 16 => pub f_blocks: u64, 24 => pub f_bfree: u64,
        32 => pub f_bavail: u64, 40 => pub f_files: u64, 48 => pub f_ffree: u64, 56 => pub f_fsid: u64,
        64 => pub f_namelen: u64, 72 => pub f_frsize: u64, 80 => pub f_flags: u64,
    }
    pub struct SysInfo(112) {
        0 => pub uptime: i64, 8 => pub loads: [u64; 3], 32 => pub totalram: u64, 40 => pub freeram: u64,
        48 => pub sharedram: u64, 56 => pub bufferram: u64, 64 => pub totalswap: u64, 72 => pub freeswap: u64,
        80 => pub procs: u16, 88 => pub totalhigh: u64, 96 => pub freehigh: u64, 104 => pub mem_unit: u32,
    }
    pub struct UtsName(390) {
        0 => pub sysname: [u8; 65], 65 => pub nodename: [u8; 65], 130 => pub release: [u8; 65],
        195 => pub version: [u8; 65], 260 => pub machine: [u8; 65], 325 => pub domainname: [u8; 65],
    }
    #[derive(Default)] pub struct Timespec(16) { 0 => pub secs: i64, 8 => pub nsecs: i64 }
    #[derive(Default)] pub struct Timeval(16) { 0 => pub secs: i64, 8 => pub usecs: i64 }
    #[derive(Default)] pub struct Tms(32) { 0 => pub utime: i64, 8 => pub stime: i64, 16 => pub cutime: i64, 24 => pub cstime: i64 }
    #[derive(Default)] pub struct Rlimit64(16) { 0 => pub cur: u64, 8 => pub max: u64 }
    #[derive(Default)] pub struct RUsage(144) { 0 => pub utime: Timeval, 16 => pub stime: Timeval, 32 => pub maxrss: i64 }
    #[derive(Default)] pub struct IoVec(16) { 0 => pub iov_base: u64, 8 => pub iov_len: u64 }
    #[derive(Default)] pub struct PollFd(8) { 0 => pub fd: i32, 4 => pub events: i16, 6 => pub revents: i16 }
    #[derive(Default)] pub struct EpollEvent(16) { 0 => pub events: u32, 8 => pub data: u64 }
    #[derive(Default)] pub struct Flock(32) { 0 => pub l_type: i16, 2 => pub l_whence: i16, 8 => pub l_start: i64, 16 => pub l_len: i64, 24 => pub l_pid: i32 }
    #[derive(Default)] pub struct DlInfo(32) { 0 => pub dli_fname: u64, 8 => pub dli_fbase: u64, 16 => pub dli_sname: u64, 24 => pub dli_saddr: u64 }
    #[derive(Default)] pub struct KSigAction(32) { 0 => pub handler: u64, 8 => pub flags: u64, 16 => pub restorer: u64, 24 => pub mask: u64 }
    [decode_hook(v) { v.mask &= !UNBLOCKABLE_SIG_MASK; }]
    pub struct Termios(36) {
        0 => pub c_iflag: u32, 4 => pub c_oflag: u32, 8 => pub c_cflag: u32,
        12 => pub c_lflag: u32, 16 => pub c_line: u8, 17 => pub c_cc: [u8; 19],
    }
    pub struct WinSize(8) { 0 => pub rows: u16, 2 => pub cols: u16, 4 => pub xpixel: u16, 6 => pub ypixel: u16 }
}

impl FieldCodec for Timeval {
    fn put(self, dst: &mut [u8], off: usize) {
        put_slice(dst, off, &self.encode());
    }
    fn get(src: &[u8], off: usize) -> Result<Self, Errno> {
        let usecs = i64::get(src, off.saturating_add(8))?;
        Ok(Self {
            secs: i64::get(src, off)?,
            usecs,
        })
    }
}

impl KStat {
    pub const STATX_BYTES: usize = 256;

    #[must_use]
    pub fn synthetic(ino: u64, mode: u32, size: u64, rdev: u64, mtime_sec: i64) -> Self {
        Self {
            dev: 1,
            ino,
            mode,
            nlink: if (mode & S_IFMT) == S_IFDIR { 2 } else { 1 },
            rdev,
            size: i64::try_from(size).unwrap_or(i64::MAX),
            blksize: 4096,
            blocks: i64::try_from(size.saturating_add(511) >> 9).unwrap_or(0),
            atime_sec: mtime_sec,
            mtime_sec,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn encode_statx(&self) -> [u8; 256] {
        let mut b = [0_u8; 256];
        let blk = u32::try_from(self.blksize).unwrap_or(4096);
        let rmaj = u32::try_from((self.rdev >> 8) & 0xff).unwrap_or(0);
        let rmin = u32::try_from(self.rdev & 0xff).unwrap_or(0);
        for (o, v) in [
            (0, 0x07ff),
            (4, blk),
            (16, self.nlink),
            (20, self.uid),
            (24, self.gid),
        ] {
            v.put(&mut b, o);
        }
        for (o, v) in [(128, rmaj), (132, rmin), (136, dev_major(self.dev)), (140, dev_minor(self.dev))] {
            v.put(&mut b, o);
        }
        u16::try_from(self.mode & 0xffff)
            .unwrap_or(0)
            .put(&mut b, 28);
        self.ino.put(&mut b, 32);
        u64::try_from(self.size.max(0)).unwrap_or(0).put(&mut b, 40);
        u64::try_from(self.blocks.max(0))
            .unwrap_or(0)
            .put(&mut b, 48);
        self.atime_sec.put(&mut b, 64);
        u32::try_from(self.atime_nsec.max(0)).unwrap_or(0).put(&mut b, 72);
        let m_nsec = u32::try_from(self.mtime_nsec.max(0)).unwrap_or(0);
        for off in [80, 96, 112] {
            self.mtime_sec.put(&mut b, off);
            m_nsec.put(&mut b, off.saturating_add(8));
        }
        b
    }
}

/// Directory entry encoded by [`encode_dirent64`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirEntryWire {
    pub ino: u64,
    pub dtype: u8,
    pub name: String,
}
pub type DirEntry = DirEntryWire;

/// Encodes `entries[start_idx..]` into 8-byte-aligned Linux `struct linux_dirent64` records.
#[must_use]
pub fn encode_dirent64(
    entries: &[DirEntryWire],
    start_idx: usize,
    max_bytes: usize,
) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut idx = start_idx;
    while let Some(ent) = entries.get(idx) {
        let name_bytes = ent.name.as_bytes();
        let reclen = 19_usize.saturating_add(name_bytes.len()).saturating_add(8) & !7_usize;
        let Ok(reclen_u16) = u16::try_from(reclen) else {
            break;
        };
        if out.len().saturating_add(reclen) > max_bytes {
            break;
        }
        let next_off = i64::try_from(idx.saturating_add(1)).unwrap_or(i64::MAX);
        out.extend_from_slice(&ent.ino.to_le_bytes());
        out.extend_from_slice(&next_off.to_le_bytes());
        out.extend_from_slice(&reclen_u16.to_le_bytes());
        out.push(ent.dtype);
        out.extend_from_slice(name_bytes);
        let pad = reclen.saturating_sub(19_usize.saturating_add(name_bytes.len()));
        out.resize(out.len().saturating_add(pad), 0);
        idx = idx.saturating_add(1);
    }
    (out, idx)
}

impl StatFs {
    #[must_use]
    pub fn tmpfs(total_blocks: u64, free_blocks: u64) -> Self {
        Self {
            f_type: TMPFS_MAGIC,
            f_bsize: 4096,
            f_blocks: total_blocks,
            f_bfree: free_blocks,
            f_bavail: free_blocks,
            f_files: 65_536,
            f_ffree: 60_000,
            f_namelen: 255,
            f_frsize: 4096,
            ..Self::default()
        }
    }
}

impl Default for SysInfo {
    fn default() -> Self {
        Self::new(0, 0, 0, 0)
    }
}

impl SysInfo {
    #[must_use]
    pub const fn new(uptime: i64, totalram: u64, freeram: u64, procs: u16) -> Self {
        Self {
            uptime,
            loads: [0; 3],
            totalram,
            freeram,
            sharedram: 0,
            bufferram: 0,
            totalswap: 0,
            freeswap: 0,
            procs,
            totalhigh: 0,
            freehigh: 0,
            mem_unit: 1,
        }
    }
}

impl Default for UtsName {
    fn default() -> Self {
        Self::from_parts([b""; 6])
    }
}

impl UtsName {
    #[must_use]
    pub fn field_bytes(src: &[u8]) -> [u8; 65] {
        let mut out = [0_u8; 65];
        let n = src.len().min(64);
        if let (Some(d), Some(s)) = (out.get_mut(..n), src.get(..n)) {
            d.copy_from_slice(s);
        }
        out
    }

    #[must_use]
    pub fn from_parts(parts: [&[u8]; 6]) -> Self {
        let [sysname, nodename, release, version, machine, domainname] =
            parts.map(Self::field_bytes);
        Self {
            sysname,
            nodename,
            release,
            version,
            machine,
            domainname,
        }
    }

    #[must_use]
    pub fn wasmos_default() -> Self {
        const VER: &[u8] = b"#1 SMP PREEMPT_DYNAMIC wasmos";
        Self::from_parts([
            b"Linux",
            b"wasmos",
            b"6.12.0-submilli",
            VER,
            b"wasm64",
            b"(none)",
        ])
    }
}

impl Timespec {
    #[must_use]
    pub fn from_duration(dur: Duration) -> Self {
        Self {
            secs: i64::try_from(dur.as_secs()).unwrap_or(0),
            nsecs: i64::from(dur.subsec_nanos()),
        }
    }

    pub fn to_duration(&self) -> Result<Duration, Errno> {
        if self.secs < 0 || !(0..1_000_000_000).contains(&self.nsecs) {
            return Err(Errno::Einval);
        }
        Ok(Duration::new(
            u64::try_from(self.secs).unwrap_or(0),
            u32::try_from(self.nsecs).unwrap_or(0),
        ))
    }
}

impl Timeval {
    #[must_use]
    pub fn from_duration(dur: Duration) -> Self {
        Self {
            secs: i64::try_from(dur.as_secs()).unwrap_or(0),
            usecs: i64::from(dur.subsec_micros()),
        }
    }

    pub fn to_duration(&self) -> Result<Duration, Errno> {
        if self.secs < 0 || !(0..1_000_000).contains(&self.usecs) {
            return Err(Errno::Einval);
        }
        let nsecs = u32::try_from(self.usecs).unwrap_or(0).saturating_mul(1_000);
        Ok(Duration::new(u64::try_from(self.secs).unwrap_or(0), nsecs))
    }
}

impl RUsage {
    #[must_use]
    pub fn from_elapsed(elapsed: Duration) -> Self {
        Self {
            utime: Timeval::from_duration(elapsed),
            ..Self::default()
        }
    }
}

impl Default for Termios {
    fn default() -> Self {
        Self {
            c_iflag: ICRNL | IXON | IUTF8,
            c_oflag: OPOST | ONLCR,
            c_cflag: B38400 | CS8 | CREAD,
            c_lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            c_line: 0,
            c_cc: [
                3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 0, 0, 23, 22, 0, 0, 0,
            ],
        }
    }
}

impl Termios {
    #[must_use]
    pub fn encode_ktermios(&self) -> [u8; 36] {
        self.encode()
    }

    pub fn decode_ktermios(raw: &[u8]) -> Result<Self, Errno> {
        Self::decode(raw)
    }
}

impl Default for WinSize {
    fn default() -> Self {
        Self {
            rows: 24,
            cols: 80,
            xpixel: 0,
            ypixel: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::{DT_DIR, DT_REG, S_IFCHR, VINTR, VLNEXT, VMIN};

    macro_rules! assert_rt {
        ($ty:ty, $n:literal, $val:expr $(, $off:literal : $t:ty => $exp:expr)*) => {{
            let val: $ty = $val;
            let raw: [u8; $n] = val.encode();
            assert_eq!(<$ty as AbiDecode<$n>>::decode(&raw).as_ref(), Ok(&val));
            assert_eq!(<$ty>::decode(&raw).as_ref(), Ok(&val));
            if let Some(short) = raw.get(..$n - 1) {
                assert_eq!(<$ty>::decode(short), Err(Errno::Efault));
            }
            $( assert_eq!(<$t>::get(&raw, $off), Ok($exp)); )*
            raw
        }};
    }

    #[test]
    fn wire_codecs_roundtrip_and_match_kernel_byte_offsets() {
        let mut st = KStat::synthetic(0x0102_0304, S_IFCHR | 0o660, 8192, (1 << 8) | 5, 1_700_000);
        (st.dev, st.nlink, st.uid, st.gid, st.mtime_nsec) = (7, 3, 1000, 1001, 456_789);
        assert_rt!(KStat, 128, st, 48: i64 => 8192, 56: i32 => 4096, 72: i64 => 1_700_000, 104: i64 => 1_700_000);
        assert_eq!(KStat::synthetic(2, S_IFDIR | 0o755, 4096, 0, 99).nlink, 2);

        let sx = st.encode_statx();
        assert_eq!(u32::get(&sx, 0), Ok(0x07ff));
        assert_eq!(u64::get(&sx, 32), Ok(0x0102_0304));
        assert_eq!((u32::get(&sx, 128), u32::get(&sx, 132)), (Ok(1), Ok(5)));
        assert_eq!((u32::get(&sx, 136), u32::get(&sx, 140)), (Ok(0), Ok(7)));

        macro_rules! de {
            ($i:literal, $t:expr, $s:literal) => {
                DirEntryWire {
                    ino: $i,
                    dtype: $t,
                    name: $s.into(),
                }
            };
        }
        let entries: [DirEntry; 2] = [de!(10, DT_DIR, "."), de!(42, DT_REG, "hello")];
        let (p1, n1) = encode_dirent64(&entries, 0, 30);
        assert_eq!((n1, p1.len(), u16::get(&p1, 16)), (1, 24, Ok(24)));
        let (p2, n2) = encode_dirent64(&entries, n1, 64);
        assert_eq!((n2, p2.len(), i64::get(&p2, 8)), (2, 32, Ok(2)));

        assert_rt!(StatFs, 120, StatFs::tmpfs(1000, 750), 0: u64 => TMPFS_MAGIC, 24: u64 => 750, 64: u64 => 255);
        assert_rt!(SysInfo, 112, SysInfo::new(42, 64 << 20, 32 << 20, 3), 0: i64 => 42, 80: u16 => 3, 104: u32 => 1);
        let raw_uts = assert_rt!(UtsName, 390, UtsName::wasmos_default());
        assert_eq!(raw_uts.get(0..6), Some(&b"Linux\0"[..]));
        assert_eq!(raw_uts.get(260..267), Some(&b"wasm64\0"[..]));

        let dur = Duration::new(12, 345_678_000);
        let ts = Timespec::from_duration(dur);
        assert_rt!(Timespec, 16, ts, 0: i64 => 12, 8: i64 => 345_678_000);
        assert_eq!(ts.to_duration(), Ok(dur));
        let ts_dur = |secs, nsecs| (Timespec { secs, nsecs }).to_duration();
        assert_eq!(ts_dur(-1, 0), Err(Errno::Einval));
        assert_eq!(ts_dur(0, 1_000_000_000), Err(Errno::Einval));
        assert_rt!(Timeval, 16, Timeval::from_duration(dur), 0: i64 => 12, 8: i64 => 345_678);

        assert_rt!(Tms, 32, Tms { utime: 10, cstime: 4, ..Tms::default() }, 0: i64 => 10, 24: i64 => 4);
        assert_rt!(Rlimit64, 16, Rlimit64 { cur: 8 << 20, max: 16 << 20 }, 0: u64 => 8 << 20, 8: u64 => 16 << 20);
        assert_rt!(RUsage, 144, RUsage::from_elapsed(Duration::new(5, 123_000)), 0: i64 => 5, 8: i64 => 123);
        assert_rt!(IoVec, 16, IoVec { iov_base: 8192, iov_len: 512 }, 0: u64 => 8192, 8: u64 => 512);
        assert_rt!(PollFd, 8, PollFd { fd: 3, events: 1, revents: 4 }, 0: i32 => 3, 4: i16 => 1, 6: i16 => 4);
        assert_rt!(EpollEvent, 16, EpollEvent { events: 0x8000_0001, data: 0xcafe_babe }, 0: u32 => 0x8000_0001, 4: u32 => 0, 8: u64 => 0xcafe_babe);
        assert_rt!(DlInfo, 32, DlInfo { dli_fname: 1, dli_saddr: 4, ..DlInfo::default() }, 0: u64 => 1, 24: u64 => 4);

        let raw_sa = [10_u64, 4, 20, u64::MAX].map(u64::to_le_bytes).concat();
        assert_eq!(
            KSigAction::decode(&raw_sa).map(|x| x.mask),
            Ok(!UNBLOCKABLE_SIG_MASK)
        );

        let t = Termios::default();
        assert_rt!(Termios, 36, t, 16: u8 => 0);
        assert_eq!(Termios::decode_ktermios(&t.encode_ktermios()), Ok(t));
        assert_eq!(
            (t.c_cc.get(VINTR), t.c_cc.get(VLNEXT)),
            (Some(&3), Some(&22))
        );
        assert_eq!(t.c_cc.get(VMIN), Some(&1));
        assert_rt!(WinSize, 8, WinSize::default(), 0: u16 => 24, 2: u16 => 80);
    }
}
