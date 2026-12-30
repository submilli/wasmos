//! `wasm64-submilli-linux-musl` ABI v2 source of truth (`docs/abi.md`).
//!
//! Defines checked guest addresses, the complete Linux `asm-generic` `Errno` table,
//! target header v2, kernel block v2, signal frames, `SYS_spawn` layouts, Linux UAPI
//! constants, and the generated `linux.SYS_*` syscall table.

pub mod backtrace;
pub mod errno;
pub mod image;
pub mod linux;
pub mod signal;
pub mod spawn;
pub mod syscalls;
pub mod wire;

pub use errno::Errno;

/// Guest page size (64 KiB, equal to one WebAssembly memory page; `docs/abi.md` §3).
pub const PAGE_SIZE: u64 = 65_536;
pub const PAGE_SHIFT: u32 = 16;

/// Boundary between Wasm function-table indices (`< DYN_BASE`) and AArch64 `PROT_EXEC`
/// machine-code addresses (`>= DYN_BASE`, `docs/abi.md` §1, §12).
pub const DYN_BASE: u64 = 0x0100_0000;

/// Reserved table slot 1: `SIG_IGN` and the AArch64 dynamic-call return sentinel (`docs/abi.md` §1, §12.2).
pub const DYN_RETURN_SENTINEL: u64 = 1;

/// First callable function-table index (`docs/abi.md` §1, §2.2).
pub const TABLE_BASE: u64 = 2;

/// Internal syscall return code telling libc to deliver pending signals and re-issue
/// a restartable `SA_RESTART` syscall (`docs/abi.md` §5.5, §10.5).
pub const RESTART_SYSCALL: i64 = -512;

/// Default address-space size per process (256 GiB; `docs/abi.md` §3).
pub const DEFAULT_TASK_SIZE: u64 = 256 << 30;

/// Minimum per-thread `fork` unwind frame buffer size (512 KiB, `docs/abi.md` §8.1).
pub const DEFAULT_FORK_FRAME_BUF_BYTES: u64 = 512 << 10;

/// Maximum combined `execve` argv + envp size (2 MiB, `docs/abi.md` §4).
pub const ARG_MAX_BYTES: usize = 2 << 20;

/// Maximum length of a single `execve` argument or environment string (128 KiB, `docs/abi.md` §4).
pub const ARG_SINGLE_MAX_BYTES: usize = 128 << 10;

/// `HWCAP_ATOMICS` bit of AArch64 `AT_HWCAP` (Armv8.1 LSE atomics).
pub const AT_HWCAP_AARCH64_ATOMICS: u64 = 1 << 8;

/// `AT_HWCAP` of an AArch64 executable or dynamic-code guest: `FP`, `ASIMD`, `CRC32` and
/// `ATOMICS` (`docs/abi.md` §18.4).
pub const AT_HWCAP_AARCH64: u64 = 0x183;

/// Runtime import/export names (`docs/abi.md` §2.4, §2.5).
pub const SUBMILLI_MODULE: &str = "submilli";
pub const SUBMILLI_MEMORY_IMPORT: &str = "memory";
pub const SUBMILLI_KERNEL_BLOCK_IMPORT: &str = "__kernel_block";
pub const SUBMILLI_DYNCALL_PREFIX: &str = "dyncall_";
/// Runs one instruction of a translated AArch64 executable on the reference executor
/// (`docs/abi.md` §18.9).
pub const SUBMILLI_A64_EXEC_IMPORT: &str = "__a64_exec";
/// Steps translated AArch64 code from a mid-block address on the reference executor until a
/// block start or a signal (`docs/abi.md` §18.6).
pub const SUBMILLI_A64_RESUME_IMPORT: &str = "__a64_resume";
/// Runs code a translated AArch64 process generated, from an address a module was asked for
/// and has no code at (`docs/abi.md` §18.12).
pub const SUBMILLI_A64_GENERATED_IMPORT: &str = "__a64_generated";

pub const EXPORT_START: &str = "_start";
pub const EXPORT_THREAD_START: &str = "__submilli_thread_start";
pub const EXPORT_SIGNAL_POLL: &str = "__submilli_signal_poll";
pub const EXPORT_STACK_POINTER: &str = "__stack_pointer";
pub const EXPORT_TLS_BASE: &str = "__tls_base";
pub const EXPORT_WASM_INIT_TLS: &str = "__wasm_init_tls";
pub const EXPORT_INDIRECT_TABLE: &str = "__indirect_function_table";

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
pub const TARGET_ABI_MINOR: u16 = 2;
pub const TARGET_PROFILE_WASM64_MUSL: u8 = 0;
pub const TARGET_HEADER_BYTES: usize = 16;

/// Target header v2 (`docs/abi.md` §2.3).
///
/// Layout (16 bytes, little-endian):
/// - `0..4`: magic `"smli"`
/// - `4..6`: major version (`2`)
/// - `6..8`: minor version (`2`; `1` for binaries built before variadic arguments took
///   8-byte slots, `0` for binaries built before M3-10)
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
    /// Scratch for the thread's own code (`docs/abi.md` §6): the kernel reads and writes it
    /// only as the memory a syscall argument points at.
    pub const SCRATCH_OFFSET: u64 = 64;
    pub const SCRATCH_BYTES: u64 = 64;
    /// Offset within a thread's 64 KiB kernel-block page where a translated module writes the
    /// initial register snapshot passed to `SYS_thread_clone` (`docs/abi.md` §18.8). The VM
    /// copies [`THREAD_BOOT_BYTES`] into the new thread's own kernel-block page at the same
    /// offset before the creator resumes, keeping both writes inside the page's first 4 KiB.
    pub const THREAD_BOOT_OFFSET: u64 = 512;
    pub const THREAD_BOOT_BYTES: usize = 832;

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

        let mut bad_reserved = bytes;
        if let Some(slot) = bad_reserved.get_mut(9) {
            *slot = 1;
        }
        assert_eq!(TargetHeader::decode(&bad_reserved), Err(Errno::Enoexec));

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

        let v1_hdr = TargetHeader {
            major: 1,
            flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
            ..header
        };
        assert_eq!(TargetHeader::decode(&v1_hdr.encode()), Err(Errno::Enoexec));

        for minor in 0..TARGET_ABI_MINOR {
            let older_minor = TargetHeader { minor, ..header };
            assert_eq!(
                TargetHeader::decode(&older_minor.encode()),
                Ok(older_minor)
            );
        }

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
