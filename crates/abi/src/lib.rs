//! `wasm64-submilli-linux-musl` ABI v2 source of truth (`docs/abi.md`).
//!
//! Defines checked guest addresses, the complete Linux `asm-generic` `Errno` table,
//! target header v2, kernel block v2, signal frames, `SYS_spawn` layouts, Linux UAPI
//! constants, and the generated `linux.SYS_*` syscall table.

pub mod linux;
pub mod signal;
pub mod spawn;
pub mod syscalls;

/// Guest page size (64 KiB, equal to one WebAssembly memory page; `docs/abi.md` §3).
pub const PAGE_SIZE: u64 = 65_536;
pub const PAGE_SHIFT: u32 = 16;

/// Boundary between Wasm function-table indices (`< DYN_BASE`) and RV64 `PROT_EXEC`
/// machine-code addresses (`>= DYN_BASE`, `docs/abi.md` §1, §12).
pub const DYN_BASE: u64 = 0x0100_0000;

/// Reserved table slot 1: `SIG_IGN` and the RV64 dynamic-call return sentinel (`docs/abi.md` §1, §12.2).
pub const DYN_RETURN_SENTINEL: u64 = 1;

/// First callable function-table index (`docs/abi.md` §1, §2.2).
pub const TABLE_BASE: u64 = 2;

/// Internal syscall return code telling libc to deliver pending signals and re-issue
/// a restartable `SA_RESTART` syscall (`docs/abi.md` §5.5, §10.5).
pub const RESTART_SYSCALL: i64 = -512;

/// Default address-space size per process (4 GiB, `docs/abi.md` §3).
pub const DEFAULT_TASK_SIZE: u64 = 4 << 30;

/// Minimum per-thread `fork` unwind frame buffer size (512 KiB, `docs/abi.md` §8.1).
pub const DEFAULT_FORK_FRAME_BUF_BYTES: u64 = 512 << 10;

/// Maximum combined `execve` argv + envp size (2 MiB, `docs/abi.md` §4).
pub const ARG_MAX_BYTES: usize = 2 << 20;

/// Maximum length of a single `execve` argument or environment string (128 KiB, `docs/abi.md` §4).
pub const ARG_SINGLE_MAX_BYTES: usize = 128 << 10;

/// `AT_HWCAP` value advertising RV64IMAFDC (`docs/abi.md` §4, §12.5).
pub const AT_HWCAP_RV64GC: u64 = 0x112D;

/// `SYS_riscv_flush_icache` local-hart flag (`docs/abi.md` §12.5).
pub const SYS_RISCV_FLUSH_ICACHE_LOCAL: u64 = 1;

/// Runtime import/export names (`docs/abi.md` §2.4, §2.5).
pub const SUBMILLI_MODULE: &str = "submilli";
pub const SUBMILLI_MEMORY_IMPORT: &str = "memory";
pub const SUBMILLI_KERNEL_BLOCK_IMPORT: &str = "__kernel_block";
pub const SUBMILLI_DYNCALL_PREFIX: &str = "dyncall_";

pub const EXPORT_START: &str = "_start";
pub const EXPORT_THREAD_START: &str = "__submilli_thread_start";
pub const EXPORT_SIGNAL_POLL: &str = "__submilli_signal_poll";
pub const EXPORT_STACK_POINTER: &str = "__stack_pointer";
pub const EXPORT_TLS_BASE: &str = "__tls_base";
pub const EXPORT_WASM_INIT_TLS: &str = "__wasm_init_tls";
pub const EXPORT_INDIRECT_TABLE: &str = "__indirect_function_table";

/// Linux `asm-generic` (`aarch64`) error numbers (`1..=133`), returned negated as `i64`
/// from `linux.SYS_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Errno {
    Eperm = 1,
    Enoent = 2,
    Esrch = 3,
    Eintr = 4,
    Eio = 5,
    Enxio = 6,
    E2big = 7,
    Enoexec = 8,
    Ebadf = 9,
    Echild = 10,
    Eagain = 11,
    Enomem = 12,
    Eacces = 13,
    Efault = 14,
    Enotblk = 15,
    Ebusy = 16,
    Eexist = 17,
    Exdev = 18,
    Enodev = 19,
    Enotdir = 20,
    Eisdir = 21,
    Einval = 22,
    Enfile = 23,
    Emfile = 24,
    Enotty = 25,
    Etxtbsy = 26,
    Efbig = 27,
    Enospc = 28,
    Espipe = 29,
    Erofs = 30,
    Emlink = 31,
    Epipe = 32,
    Edom = 33,
    Erange = 34,
    Edeadlk = 35,
    Enametoolong = 36,
    Enolck = 37,
    Enosys = 38,
    Enotempty = 39,
    Eloop = 40,
    Enomsg = 42,
    Eidrm = 43,
    Echrng = 44,
    El2nsync = 45,
    El3hlt = 46,
    El3rst = 47,
    Elnrng = 48,
    Eunatch = 49,
    Enocsi = 50,
    El2hlt = 51,
    Ebade = 52,
    Ebadr = 53,
    Exfull = 54,
    Enoano = 55,
    Ebadrqc = 56,
    Ebadslt = 57,
    Ebfont = 59,
    Enostr = 60,
    Enodata = 61,
    Etime = 62,
    Enosr = 63,
    Enonet = 64,
    Enopkg = 65,
    Eremote = 66,
    Enolink = 67,
    Eadv = 68,
    Esrmnt = 69,
    Ecomm = 70,
    Eproto = 71,
    Emultihop = 72,
    Edotdot = 73,
    Ebadmsg = 74,
    Eoverflow = 75,
    Enotuniq = 76,
    Ebadfd = 77,
    Eremchg = 78,
    Elibacc = 79,
    Elibbad = 80,
    Elibscn = 81,
    Elibmax = 82,
    Elibexec = 83,
    Eilseq = 84,
    Erestart = 85,
    Estrpipe = 86,
    Eusers = 87,
    Enotsock = 88,
    Edestaddrreq = 89,
    Emsgsize = 90,
    Eprototype = 91,
    Enoprotoopt = 92,
    Eprotonosupport = 93,
    Esocktnosupport = 94,
    Eopnotsupp = 95,
    Epfnosupport = 96,
    Eafnosupport = 97,
    Eaddrinuse = 98,
    Eaddrnotavail = 99,
    Enetdown = 100,
    Enetunreach = 101,
    Enetreset = 102,
    Econnaborted = 103,
    Econnreset = 104,
    Enobufs = 105,
    Eisconn = 106,
    Enotconn = 107,
    Eshutdown = 108,
    Etoomanyrefs = 109,
    Etimedout = 110,
    Econnrefused = 111,
    Ehostdown = 112,
    Ehostunreach = 113,
    Ealready = 114,
    Einprogress = 115,
    Estale = 116,
    Euclean = 117,
    Enotnam = 118,
    Enavail = 119,
    Eisnam = 120,
    Eremoteio = 121,
    Edquot = 122,
    Enomedium = 123,
    Emediumtype = 124,
    Ecanceled = 125,
    Enokey = 126,
    Ekeyexpired = 127,
    Ekeyrevoked = 128,
    Ekeyrejected = 129,
    Eownerdead = 130,
    Enotrecoverable = 131,
    Erfkill = 132,
    Ehwpoison = 133,
}

impl Errno {
    pub const EWOULDBLOCK: Self = Self::Eagain;
    pub const EDEADLOCK: Self = Self::Edeadlk;
    pub const ENOTSUP: Self = Self::Eopnotsupp;

    /// Encode as a negative Linux syscall return value.
    #[must_use]
    pub const fn to_syscall_ret(self) -> i64 {
        0_i64.saturating_sub(self as i64)
    }

    /// Decode a positive Linux errno number (`1..=133`).
    #[must_use]
    pub const fn from_raw(raw: i32) -> Option<Self> {
        match raw {
            1 => Some(Self::Eperm),
            2 => Some(Self::Enoent),
            3 => Some(Self::Esrch),
            4 => Some(Self::Eintr),
            5 => Some(Self::Eio),
            6 => Some(Self::Enxio),
            7 => Some(Self::E2big),
            8 => Some(Self::Enoexec),
            9 => Some(Self::Ebadf),
            10 => Some(Self::Echild),
            11 => Some(Self::Eagain),
            12 => Some(Self::Enomem),
            13 => Some(Self::Eacces),
            14 => Some(Self::Efault),
            15 => Some(Self::Enotblk),
            16 => Some(Self::Ebusy),
            17 => Some(Self::Eexist),
            18 => Some(Self::Exdev),
            19 => Some(Self::Enodev),
            20 => Some(Self::Enotdir),
            21 => Some(Self::Eisdir),
            22 => Some(Self::Einval),
            23 => Some(Self::Enfile),
            24 => Some(Self::Emfile),
            25 => Some(Self::Enotty),
            26 => Some(Self::Etxtbsy),
            27 => Some(Self::Efbig),
            28 => Some(Self::Enospc),
            29 => Some(Self::Espipe),
            30 => Some(Self::Erofs),
            31 => Some(Self::Emlink),
            32 => Some(Self::Epipe),
            33 => Some(Self::Edom),
            34 => Some(Self::Erange),
            35 => Some(Self::Edeadlk),
            36 => Some(Self::Enametoolong),
            37 => Some(Self::Enolck),
            38 => Some(Self::Enosys),
            39 => Some(Self::Enotempty),
            40 => Some(Self::Eloop),
            42 => Some(Self::Enomsg),
            43 => Some(Self::Eidrm),
            44 => Some(Self::Echrng),
            45 => Some(Self::El2nsync),
            46 => Some(Self::El3hlt),
            47 => Some(Self::El3rst),
            48 => Some(Self::Elnrng),
            49 => Some(Self::Eunatch),
            50 => Some(Self::Enocsi),
            51 => Some(Self::El2hlt),
            52 => Some(Self::Ebade),
            53 => Some(Self::Ebadr),
            54 => Some(Self::Exfull),
            55 => Some(Self::Enoano),
            56 => Some(Self::Ebadrqc),
            57 => Some(Self::Ebadslt),
            59 => Some(Self::Ebfont),
            60 => Some(Self::Enostr),
            61 => Some(Self::Enodata),
            62 => Some(Self::Etime),
            63 => Some(Self::Enosr),
            64 => Some(Self::Enonet),
            65 => Some(Self::Enopkg),
            66 => Some(Self::Eremote),
            67 => Some(Self::Enolink),
            68 => Some(Self::Eadv),
            69 => Some(Self::Esrmnt),
            70 => Some(Self::Ecomm),
            71 => Some(Self::Eproto),
            72 => Some(Self::Emultihop),
            73 => Some(Self::Edotdot),
            74 => Some(Self::Ebadmsg),
            75 => Some(Self::Eoverflow),
            76 => Some(Self::Enotuniq),
            77 => Some(Self::Ebadfd),
            78 => Some(Self::Eremchg),
            79 => Some(Self::Elibacc),
            80 => Some(Self::Elibbad),
            81 => Some(Self::Elibscn),
            82 => Some(Self::Elibmax),
            83 => Some(Self::Elibexec),
            84 => Some(Self::Eilseq),
            85 => Some(Self::Erestart),
            86 => Some(Self::Estrpipe),
            87 => Some(Self::Eusers),
            88 => Some(Self::Enotsock),
            89 => Some(Self::Edestaddrreq),
            90 => Some(Self::Emsgsize),
            91 => Some(Self::Eprototype),
            92 => Some(Self::Enoprotoopt),
            93 => Some(Self::Eprotonosupport),
            94 => Some(Self::Esocktnosupport),
            95 => Some(Self::Eopnotsupp),
            96 => Some(Self::Epfnosupport),
            97 => Some(Self::Eafnosupport),
            98 => Some(Self::Eaddrinuse),
            99 => Some(Self::Eaddrnotavail),
            100 => Some(Self::Enetdown),
            101 => Some(Self::Enetunreach),
            102 => Some(Self::Enetreset),
            103 => Some(Self::Econnaborted),
            104 => Some(Self::Econnreset),
            105 => Some(Self::Enobufs),
            106 => Some(Self::Eisconn),
            107 => Some(Self::Enotconn),
            108 => Some(Self::Eshutdown),
            109 => Some(Self::Etoomanyrefs),
            110 => Some(Self::Etimedout),
            111 => Some(Self::Econnrefused),
            112 => Some(Self::Ehostdown),
            113 => Some(Self::Ehostunreach),
            114 => Some(Self::Ealready),
            115 => Some(Self::Einprogress),
            116 => Some(Self::Estale),
            117 => Some(Self::Euclean),
            118 => Some(Self::Enotnam),
            119 => Some(Self::Enavail),
            120 => Some(Self::Eisnam),
            121 => Some(Self::Eremoteio),
            122 => Some(Self::Edquot),
            123 => Some(Self::Enomedium),
            124 => Some(Self::Emediumtype),
            125 => Some(Self::Ecanceled),
            126 => Some(Self::Enokey),
            127 => Some(Self::Ekeyexpired),
            128 => Some(Self::Ekeyrevoked),
            129 => Some(Self::Ekeyrejected),
            130 => Some(Self::Eownerdead),
            131 => Some(Self::Enotrecoverable),
            132 => Some(Self::Erfkill),
            133 => Some(Self::Ehwpoison),
            _ => None,
        }
    }
}

/// Checked 64-bit guest virtual address in `memory64`.
/// Never cast to a host pointer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuestAddr(u64);

impl GuestAddr {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Checked addition returning `Err(Errno::Efault)` on overflow.
    pub const fn checked_add(self, offset: u64) -> Result<Self, Errno> {
        match self.0.checked_add(offset) {
            Some(sum) => Ok(Self(sum)),
            None => Err(Errno::Efault),
        }
    }

    /// Validate that `[self, self + len)` does not overflow and lies within `[0, limit]`.
    pub const fn validate_range(self, len: u64, limit: u64) -> Result<u64, Errno> {
        if len == 0 {
            return if self.0 <= limit {
                Ok(self.0)
            } else {
                Err(Errno::Efault)
            };
        }
        match self.0.checked_add(len) {
            Some(end) if end <= limit => Ok(end),
            _ => Err(Errno::Efault),
        }
    }
}

/// Custom section `submilli.target` payload (16 bytes, `docs/abi.md` §2.3).
pub const TARGET_SECTION_NAME: &str = "submilli.target";
pub const TARGET_MAGIC: [u8; 4] = *b"smli";
pub const TARGET_ABI_MAJOR: u16 = 2;
pub const TARGET_ABI_MINOR: u16 = 0;
pub const TARGET_PROFILE_WASM64_MUSL: u8 = 0;
pub const TARGET_HEADER_BYTES: usize = 16;

/// Target header v2 (`docs/abi.md` §2.3).
///
/// Layout (16 bytes, little-endian):
/// - `0..4`: magic `"smli"`
/// - `4..6`: major version (`2`)
/// - `6..8`: minor version (`0`)
/// - `8`: profile (`0`)
/// - `9..12`: reserved (`0, 0, 0`)
/// - `12..16`: 32-bit flags
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetHeader {
    pub major: u16,
    pub minor: u16,
    pub profile: u8,
    pub flags: u32,
}

impl TargetHeader {
    pub const FLAG_FORK_INSTRUMENTED: u32 = 1 << 0;
    // Bit 1 is reserved (zero); `SIGNAL_POLLS` was removed in M0-20.
    pub const FLAG_DYNCALL_MAY_FORK: u32 = 1 << 2;
    pub const FLAG_FORK_FROM_TABLE: u32 = 1 << 3;

    pub const KNOWN_FLAGS: u32 =
        Self::FLAG_FORK_INSTRUMENTED | Self::FLAG_DYNCALL_MAY_FORK | Self::FLAG_FORK_FROM_TABLE;

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        let [m0, m1, m2, m3, maj0, maj1, min0, min1, profile, r0, r1, r2, f0, f1, f2, f3] = *bytes
        else {
            return Err(Errno::Enoexec);
        };
        if [m0, m1, m2, m3] != TARGET_MAGIC || [r0, r1, r2] != [0; 3] {
            return Err(Errno::Enoexec);
        }
        let major = u16::from_le_bytes([maj0, maj1]);
        let minor = u16::from_le_bytes([min0, min1]);
        let flags = u32::from_le_bytes([f0, f1, f2, f3]);
        if major != TARGET_ABI_MAJOR
            || minor > TARGET_ABI_MINOR
            || profile != TARGET_PROFILE_WASM64_MUSL
            || (flags & !Self::KNOWN_FLAGS) != 0
        {
            return Err(Errno::Enoexec);
        }
        Ok(Self {
            major,
            minor,
            profile,
            flags,
        })
    }

    #[must_use]
    pub const fn encode(self) -> [u8; TARGET_HEADER_BYTES] {
        let [maj0, maj1] = self.major.to_le_bytes();
        let [min0, min1] = self.minor.to_le_bytes();
        let [f0, f1, f2, f3] = self.flags.to_le_bytes();
        [
            TARGET_MAGIC[0],
            TARGET_MAGIC[1],
            TARGET_MAGIC[2],
            TARGET_MAGIC[3],
            maj0,
            maj1,
            min0,
            min1,
            self.profile,
            0,
            0,
            0,
            f0,
            f1,
            f2,
            f3,
        ]
    }
}

/// Offsets and layout for the 128-byte per-thread `kernel_block` v2 (`docs/abi.md` §6).
pub mod kernel_block {
    use crate::Errno;

    pub const BYTES: u64 = 128;
    pub const BYTES_USIZE: usize = 128;
    pub const ALIGN: u64 = 16;

    pub const STATE_OFFSET: u64 = 0;
    pub const SIGNAL_PENDING_OFFSET: u64 = 4;
    pub const FRAME_BUF_START_OFFSET: u64 = 8;
    pub const FRAME_BUF_END_OFFSET: u64 = 16;
    pub const FRAME_BUF_TOP_OFFSET: u64 = 24;
    pub const FORK_RESULT_OFFSET: u64 = 32;
    pub const SIG_DEPTH_OFFSET: u64 = 40;

    pub const STATE_RUNNING: u32 = 0;
    pub const STATE_UNWINDING: u32 = 1;
    pub const STATE_REWINDING: u32 = 2;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct KernelBlock {
        pub state: u32,
        pub signal_pending: u32,
        pub frame_buf_start: u64,
        pub frame_buf_end: u64,
        pub frame_buf_top: u64,
        pub fork_result: i64,
        pub sig_depth: u32,
    }

    impl KernelBlock {
        #[must_use]
        pub fn encode(self) -> [u8; BYTES_USIZE] {
            let mut out = [0_u8; BYTES_USIZE];
            if let Some(s) = out.get_mut(0..4) {
                s.copy_from_slice(&self.state.to_le_bytes());
            }
            if let Some(s) = out.get_mut(4..8) {
                s.copy_from_slice(&self.signal_pending.to_le_bytes());
            }
            if let Some(s) = out.get_mut(8..16) {
                s.copy_from_slice(&self.frame_buf_start.to_le_bytes());
            }
            if let Some(s) = out.get_mut(16..24) {
                s.copy_from_slice(&self.frame_buf_end.to_le_bytes());
            }
            if let Some(s) = out.get_mut(24..32) {
                s.copy_from_slice(&self.frame_buf_top.to_le_bytes());
            }
            if let Some(s) = out.get_mut(32..40) {
                s.copy_from_slice(&self.fork_result.to_le_bytes());
            }
            if let Some(s) = out.get_mut(40..44) {
                s.copy_from_slice(&self.sig_depth.to_le_bytes());
            }
            out
        }

        pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
            if bytes.len() != BYTES_USIZE {
                return Err(Errno::Einval);
            }
            let read_u32 = |off: usize| -> Result<u32, Errno> {
                let slice = bytes.get(off..off.saturating_add(4)).ok_or(Errno::Einval)?;
                let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
                Ok(u32::from_le_bytes(arr))
            };
            let read_u64 = |off: usize| -> Result<u64, Errno> {
                let slice = bytes.get(off..off.saturating_add(8)).ok_or(Errno::Einval)?;
                let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
                Ok(u64::from_le_bytes(arr))
            };
            let read_i64 = |off: usize| -> Result<i64, Errno> {
                let slice = bytes.get(off..off.saturating_add(8)).ok_or(Errno::Einval)?;
                let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
                Ok(i64::from_le_bytes(arr))
            };
            Ok(Self {
                state: read_u32(0)?,
                signal_pending: read_u32(4)?,
                frame_buf_start: read_u64(8)?,
                frame_buf_end: read_u64(16)?,
                frame_buf_top: read_u64(24)?,
                fork_result: read_i64(32)?,
                sig_depth: read_u32(40)?,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        kernel_block::{self, KernelBlock},
        Errno, GuestAddr, TargetHeader, DYN_BASE, RESTART_SYSCALL, TARGET_ABI_MAJOR,
        TARGET_ABI_MINOR,
    };

    #[test]
    fn guest_addr_rejects_overflow_and_out_of_bounds() {
        let limit = 16_u64 << 30;
        assert_eq!(
            GuestAddr::new(0x1000).validate_range(0x1000, limit),
            Ok(0x2000)
        );
        assert_eq!(
            GuestAddr::new(u64::MAX.saturating_sub(7)).validate_range(16, limit),
            Err(Errno::Efault)
        );
        assert_eq!(
            GuestAddr::new(limit).validate_range(1, limit),
            Err(Errno::Efault)
        );
    }

    #[test]
    fn target_header_v2_roundtrips_and_validates_fields() {
        let header = TargetHeader {
            major: TARGET_ABI_MAJOR,
            minor: TARGET_ABI_MINOR,
            profile: 0,
            flags: TargetHeader::FLAG_FORK_INSTRUMENTED
                | TargetHeader::FLAG_DYNCALL_MAY_FORK
                | TargetHeader::FLAG_FORK_FROM_TABLE,
        };
        let bytes = header.encode();
        assert_eq!(TargetHeader::decode(&bytes), Ok(header));

        // Reserved byte at offset 9..12 must be zero.
        let mut bad_reserved = bytes;
        if let Some(slot) = bad_reserved.get_mut(9) {
            *slot = 1;
        }
        assert_eq!(TargetHeader::decode(&bad_reserved), Err(Errno::Enoexec));

        // Unknown or retired flag bits (including retired bit 1) rejected.
        for bad_bit in [1_u32 << 1, 1_u32 << 4] {
            let bad_flag_hdr = TargetHeader {
                flags: bad_bit,
                ..header
            };
            assert_eq!(
                TargetHeader::decode(&bad_flag_hdr.encode()),
                Err(Errno::Enoexec)
            );
        }

        // Major version 1 rejected by v2 decoder.
        let v1_hdr = TargetHeader {
            major: 1,
            flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
            ..header
        };
        assert_eq!(TargetHeader::decode(&v1_hdr.encode()), Err(Errno::Enoexec));

        // Higher minor version rejected.
        let newer_minor = TargetHeader {
            minor: TARGET_ABI_MINOR.saturating_add(1),
            ..header
        };
        assert_eq!(
            TargetHeader::decode(&newer_minor.encode()),
            Err(Errno::Enoexec)
        );
    }

    #[test]
    fn kernel_block_v2_roundtrips_with_sig_depth() {
        let kb = KernelBlock {
            state: kernel_block::STATE_REWINDING,
            signal_pending: 1,
            frame_buf_start: 0x10_0000,
            frame_buf_end: 0x18_0000,
            frame_buf_top: 0x10_0400,
            fork_result: 42,
            sig_depth: 2,
        };
        let raw = kb.encode();
        assert_eq!(raw.get(40..44), Some(&2_u32.to_le_bytes()[..]));
        assert_eq!(KernelBlock::decode(&raw), Ok(kb));
    }

    #[test]
    fn abi_constants_and_errno_roundtrip() {
        assert_eq!(DYN_BASE, 0x0100_0000);
        assert_eq!(RESTART_SYSCALL, -512);
        assert_eq!(Errno::Edeadlk.to_syscall_ret(), -35);
        assert_eq!(Errno::Enametoolong.to_syscall_ret(), -36);
        assert_eq!(Errno::Eoverflow.to_syscall_ret(), -75);
        assert_eq!(Errno::Ecanceled.to_syscall_ret(), -125);
        assert_eq!(Errno::Eownerdead.to_syscall_ret(), -130);
        assert_eq!(Errno::from_raw(133), Some(Errno::Ehwpoison));
        assert_eq!(Errno::from_raw(41), None);
    }

    #[test]
    fn crate_version_matches_target_abi_major_and_minor() {
        assert_eq!(
            env!("CARGO_PKG_VERSION_MAJOR").parse::<u16>(),
            Ok(TARGET_ABI_MAJOR)
        );
        assert_eq!(
            env!("CARGO_PKG_VERSION_MINOR").parse::<u16>(),
            Ok(TARGET_ABI_MINOR)
        );
    }
}
