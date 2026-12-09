//! Fixed-size ABI wire struct trait (`AbiStruct`) for typed [`super::GuestMem`] reads and writes.
//!
//! Bridges every `wasmos-abi` UAPI, signal-frame, spawn-action, and kernel-block layout onto
//! stack-allocated byte arrays (`[u8; N]`) with zero heap allocation and zero `unsafe`.

use wasmos_abi::Errno;
use wasmos_abi::kernel_block::KernelBlock;
use wasmos_abi::signal::{MContext, SigFrame, SigInfo, StackT, UContext};
use wasmos_abi::spawn::SpawnAction;
use wasmos_abi::wire::{
    AbiDecode, AbiEncode, CMsgHdr, DlInfo, EpollEvent, Flock, ITimerSpec, ITimerVal, IfConf, IfReq,
    IoVec, KSigAction, KStat, MMsgHdr, MsgHdr, MsgInfo, MsqidDs, PollFd, RUsage, Rlimit64, SemBuf,
    SemInfo, SemidDs, ShmInfo, ShmLimits, ShmidDs, SigEvent, SockAddrIn, SockAddrIn6, StatFs,
    SysInfo, Termios, Timespec, Timeval, Tms, UCred, UtsName, WinSize,
};

/// Stack-allocated fixed-size byte buffer (`[u8; N]`) supporting `N > 32` without `Default`.
pub trait ByteArray: Sized {
    const LEN: usize;
    #[must_use]
    fn zeroed() -> Self;
    #[must_use]
    fn as_slice(&self) -> &[u8];
    #[must_use]
    fn as_mut_slice(&mut self) -> &mut [u8];
}

impl<const N: usize> ByteArray for [u8; N] {
    const LEN: usize = N;

    fn zeroed() -> Self {
        [0_u8; N]
    }

    fn as_slice(&self) -> &[u8] {
        self
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
}

/// Fixed-size little-endian ABI structure readable and writable through [`super::GuestMem`].
pub trait AbiStruct: Sized {
    type Bytes: ByteArray;

    #[must_use]
    fn to_wire_bytes(&self) -> Self::Bytes;

    fn from_wire_bytes(raw: &Self::Bytes) -> Result<Self, Errno>;
}

macro_rules! impl_abi_struct_wire {
    ($($ty:ty),+ $(,)?) => { $(
        impl AbiStruct for $ty {
            type Bytes = [u8; <$ty>::BYTES];

            fn to_wire_bytes(&self) -> Self::Bytes {
                <Self as AbiEncode<{ <$ty>::BYTES }>>::encode(self)
            }

            fn from_wire_bytes(raw: &Self::Bytes) -> Result<Self, Errno> {
                <Self as AbiDecode<{ <$ty>::BYTES }>>::decode(raw)
            }
        }
    )+ };
}

impl_abi_struct_wire!(
    KStat, StatFs, SysInfo, UtsName, Timespec, Timeval, ITimerVal, ITimerSpec, SigEvent, Tms,
    Rlimit64, RUsage, IoVec, PollFd, EpollEvent, Flock, DlInfo, KSigAction, Termios, WinSize,
    MsgHdr, CMsgHdr, MMsgHdr, IfConf, IfReq, UCred, SockAddrIn, SockAddrIn6, ShmidDs, MsqidDs,
    SemidDs, SemBuf, ShmLimits, ShmInfo, MsgInfo, SemInfo,
);

macro_rules! impl_abi_struct_copy {
    ($( $ty:ty => $len:expr ),+ $(,)?) => { $(
        impl AbiStruct for $ty {
            type Bytes = [u8; $len];

            fn to_wire_bytes(&self) -> Self::Bytes {
                (*self).encode()
            }

            fn from_wire_bytes(raw: &Self::Bytes) -> Result<Self, Errno> {
                Self::decode(raw)
            }
        }
    )+ };
}

impl_abi_struct_copy!(
    StackT => StackT::BYTES,
    MContext => MContext::BYTES,
    UContext => UContext::BYTES,
    SigInfo => SigInfo::BYTES,
    SigFrame => SigFrame::BYTES,
    SpawnAction => SpawnAction::BYTES,
    KernelBlock => wasmos_abi::kernel_block::BYTES_USIZE,
);
