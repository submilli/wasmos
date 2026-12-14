//! The signal frame the kernel writes, and the structures in it (`docs/abi.md` §10.5).

use super::{read_i32_le, read_u32_le, read_u64_le, write_i32_le, write_slice, write_u32_le, write_u64_le, SigInfo};
use crate::Errno;

/// Linux LP64 `stack_t` (24 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StackT {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub ss_size: u64,
}

impl StackT {
    pub const BYTES: usize = 24;

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_u64_le(&mut out, 0, self.ss_sp);
        write_i32_le(&mut out, 8, self.ss_flags);
        write_u64_le(&mut out, 16, self.ss_size);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != Self::BYTES {
            return Err(Errno::Einval);
        }
        Ok(Self {
            ss_sp: read_u64_le(bytes, 0)?,
            ss_flags: read_i32_le(bytes, 8)?,
            ss_size: read_u64_le(bytes, 16)?,
        })
    }
}

/// Compact ABI v2 `mcontext_t` (64 bytes, `docs/abi.md` §10.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MContext {
    pub sp: u64,
    /// For a fault of RV64 code, the address of the faulting instruction (§12.8); else 0.
    pub pc: u64,
    pub fault_address: u64,
    /// `__reserved[0]`: for a fault of RV64 code, the address of its 256-byte register block,
    /// riscv64 Linux's `__gregs` (`pc`, then `x1`..`x31`), which the handler may edit; else 0.
    pub rv64_regs: u64,
    /// `__reserved[1]`: for a fault of AArch64 code, the address of its 272-byte register
    /// block, arm64 Linux's `struct user_pt_regs` (`x0`..`x30`, `sp`, `pc`, `pstate`), which
    /// the handler may edit; else 0.
    pub a64_regs: u64,
}

impl MContext {
    pub const BYTES: usize = 64;
    pub const PC_OFFSET: usize = 8;
    pub const FAULT_ADDRESS_OFFSET: usize = 16;
    pub const RV64_REGS_OFFSET: usize = 24;
    pub const A64_REGS_OFFSET: usize = 32;

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_u64_le(&mut out, 0, self.sp);
        write_u64_le(&mut out, Self::PC_OFFSET, self.pc);
        write_u64_le(&mut out, Self::FAULT_ADDRESS_OFFSET, self.fault_address);
        write_u64_le(&mut out, Self::RV64_REGS_OFFSET, self.rv64_regs);
        write_u64_le(&mut out, Self::A64_REGS_OFFSET, self.a64_regs);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != Self::BYTES {
            return Err(Errno::Einval);
        }
        Ok(Self {
            sp: read_u64_le(bytes, 0)?,
            pc: read_u64_le(bytes, Self::PC_OFFSET)?,
            fault_address: read_u64_le(bytes, Self::FAULT_ADDRESS_OFFSET)?,
            rv64_regs: read_u64_le(bytes, Self::RV64_REGS_OFFSET)?,
            a64_regs: read_u64_le(bytes, Self::A64_REGS_OFFSET)?,
        })
    }
}

/// Compact ABI v2 `ucontext_t` (232 bytes, `docs/abi.md` §10.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UContext {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub uc_stack: StackT,
    /// First 64 bits of the 128-byte `sigset_t` at offset 40.
    pub uc_sigmask: u64,
    pub uc_mcontext: MContext,
}

impl UContext {
    pub const BYTES: usize = 232;
    pub const UC_FLAGS_OFFSET: usize = 0;
    pub const UC_LINK_OFFSET: usize = 8;
    pub const UC_STACK_OFFSET: usize = 16;
    pub const UC_SIGMASK_OFFSET: usize = 40;
    pub const UC_SIGMASK_BYTES: usize = 128;
    pub const UC_MCONTEXT_OFFSET: usize = 168;

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_u64_le(&mut out, Self::UC_FLAGS_OFFSET, self.uc_flags);
        write_u64_le(&mut out, Self::UC_LINK_OFFSET, self.uc_link);
        write_slice(&mut out, Self::UC_STACK_OFFSET, &self.uc_stack.encode());
        write_u64_le(&mut out, Self::UC_SIGMASK_OFFSET, self.uc_sigmask);
        write_slice(&mut out, Self::UC_MCONTEXT_OFFSET, &self.uc_mcontext.encode());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != Self::BYTES {
            return Err(Errno::Einval);
        }
        let stack_bytes = bytes
            .get(Self::UC_STACK_OFFSET..Self::UC_SIGMASK_OFFSET)
            .ok_or(Errno::Einval)?;
        let mctx_bytes = bytes
            .get(Self::UC_MCONTEXT_OFFSET..Self::BYTES)
            .ok_or(Errno::Einval)?;
        Ok(Self {
            uc_flags: read_u64_le(bytes, Self::UC_FLAGS_OFFSET)?,
            uc_link: read_u64_le(bytes, Self::UC_LINK_OFFSET)?,
            uc_stack: StackT::decode(stack_bytes)?,
            uc_sigmask: read_u64_le(bytes, Self::UC_SIGMASK_OFFSET)?,
            uc_mcontext: MContext::decode(mctx_bytes)?,
        })
    }
}

/// Kernel-built signal delivery frame `struct __submilli_sigframe` (400 bytes, 16-byte aligned,
/// `docs/abi.md` §10.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigFrame {
    pub handler: u64,
    pub flags: u32,
    pub signo: i32,
    pub info: SigInfo,
    pub uc: UContext,
}

impl SigFrame {
    pub const BYTES: usize = 400;
    pub const ALIGN: u64 = 16;
    pub const HANDLER_OFFSET: usize = 0;
    pub const FLAGS_OFFSET: usize = 8;
    pub const SIGNO_OFFSET: usize = 12;
    pub const INFO_OFFSET: usize = 32;
    pub const UC_OFFSET: usize = 160;
    pub const UC_SIGMASK_OFFSET: usize = Self::UC_OFFSET + UContext::UC_SIGMASK_OFFSET;

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_u64_le(&mut out, Self::HANDLER_OFFSET, self.handler);
        write_u32_le(&mut out, Self::FLAGS_OFFSET, self.flags);
        write_i32_le(&mut out, Self::SIGNO_OFFSET, self.signo);
        write_slice(&mut out, Self::INFO_OFFSET, &self.info.encode());
        write_slice(&mut out, Self::UC_OFFSET, &self.uc.encode());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != Self::BYTES {
            return Err(Errno::Einval);
        }
        let info_end = Self::INFO_OFFSET.saturating_add(SigInfo::BYTES);
        let uc_end = Self::UC_OFFSET.saturating_add(UContext::BYTES);
        let info_bytes = bytes.get(Self::INFO_OFFSET..info_end).ok_or(Errno::Einval)?;
        let uc_bytes = bytes.get(Self::UC_OFFSET..uc_end).ok_or(Errno::Einval)?;
        Ok(Self {
            handler: read_u64_le(bytes, Self::HANDLER_OFFSET)?,
            flags: read_u32_le(bytes, Self::FLAGS_OFFSET)?,
            signo: read_i32_le(bytes, Self::SIGNO_OFFSET)?,
            info: SigInfo::decode(info_bytes)?,
            uc: UContext::decode(uc_bytes)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{MContext, SigFrame, SigInfo, StackT, UContext};
    use crate::signal::{SA_SIGINFO, SIGUSR1, SS_ONSTACK};

    #[test]
    fn signal_frame_layout_and_roundtrip_match_abi_spec() {
        assert_eq!(StackT::BYTES, 24);
        assert_eq!(MContext::BYTES, 64);
        assert_eq!(UContext::BYTES, 232);
        assert_eq!(SigInfo::BYTES, 128);
        assert_eq!(SigFrame::BYTES, 400);
        assert_eq!(SigFrame::UC_SIGMASK_OFFSET, 200);

        let frame = SigFrame {
            handler: 0x20,
            flags: u32::try_from(SA_SIGINFO).unwrap_or(0),
            signo: i32::from(SIGUSR1),
            info: SigInfo {
                si_signo: i32::from(SIGUSR1),
                si_pid: 42,
                si_uid: 1000,
                ..SigInfo::default()
            },
            uc: UContext {
                uc_flags: 0,
                uc_link: 0,
                uc_stack: StackT { ss_sp: 0x0100_0000, ss_flags: SS_ONSTACK, ss_size: 8192 },
                uc_sigmask: 0x0000_0000_0000_0202,
                uc_mcontext: MContext { sp: 0x0003_ff00, pc: 0x0100_0010, fault_address: 8, rv64_regs: 0x3_fe00, a64_regs: 0x3_fd00 },
            },
        };

        let raw = frame.encode();
        assert_eq!(raw.len(), 400);
        assert_eq!(
            raw.get(SigFrame::UC_SIGMASK_OFFSET..SigFrame::UC_SIGMASK_OFFSET + 8),
            Some(&0x0000_0000_0000_0202_u64.to_le_bytes()[..])
        );
        let decoded = SigFrame::decode(&raw);
        assert!(decoded.is_ok());
        if let Ok(d) = decoded {
            assert_eq!(d.handler, frame.handler);
            assert_eq!(d.flags, frame.flags);
            assert_eq!(d.signo, frame.signo);
            assert_eq!(d.info.si_signo, frame.info.si_signo);
            assert_eq!(d.info.si_pid, 42);
            assert_eq!(d.info.si_uid, 1000);
            assert_eq!(d.uc, frame.uc);
        }
        let mcontext_at = SigFrame::UC_OFFSET + UContext::UC_MCONTEXT_OFFSET + MContext::RV64_REGS_OFFSET;
        assert_eq!(raw.get(mcontext_at..mcontext_at + 8), Some(&0x3_fe00_u64.to_le_bytes()[..]));
    }
}
