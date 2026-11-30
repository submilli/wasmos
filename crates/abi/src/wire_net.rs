//! Network, socket-message, `ioctl`, and interval-timer UAPI wire layouts.

#![forbid(unsafe_code)]

use crate::Errno;
use crate::linux::AF_INET;
use crate::wire::{AbiDecode, AbiEncode, Timeval};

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

/// Linux `struct itimerval` (32 bytes).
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

/// Linux `struct msghdr` on LP64 / `wasm64` (56 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgHdr {
    pub msg_name: u64,
    pub msg_namelen: u32,
    pub msg_iov: u64,
    pub msg_iovlen: i32,
    pub msg_control: u64,
    pub msg_controllen: u32,
    pub msg_flags: i32,
}

impl MsgHdr {
    pub const BYTES: usize = 56;
    pub const NAMELEN_OFFSET: u64 = 8;
    pub const CONTROLLEN_OFFSET: u64 = 40;
    pub const FLAGS_OFFSET: u64 = 48;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<56>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<56>>::decode_slice(raw)
    }
}

impl AbiEncode<56> for MsgHdr {
    fn encode(&self) -> [u8; 56] {
        let mut out = [0_u8; 56];
        put_slice(&mut out, 0, &self.msg_name.to_le_bytes());
        put_slice(&mut out, 8, &self.msg_namelen.to_le_bytes());
        put_slice(&mut out, 16, &self.msg_iov.to_le_bytes());
        put_slice(&mut out, 24, &self.msg_iovlen.to_le_bytes());
        put_slice(&mut out, 32, &self.msg_control.to_le_bytes());
        put_slice(&mut out, 40, &self.msg_controllen.to_le_bytes());
        put_slice(&mut out, 48, &self.msg_flags.to_le_bytes());
        out
    }
}

impl AbiDecode<56> for MsgHdr {
    fn decode(raw: &[u8; 56]) -> Result<Self, Errno> {
        Ok(Self {
            msg_name: u64::from_le_bytes(get_arr(raw, 0)?),
            msg_namelen: u32::from_le_bytes(get_arr(raw, 8)?),
            msg_iov: u64::from_le_bytes(get_arr(raw, 16)?),
            msg_iovlen: i32::from_le_bytes(get_arr(raw, 24)?),
            msg_control: u64::from_le_bytes(get_arr(raw, 32)?),
            msg_controllen: u32::from_le_bytes(get_arr(raw, 40)?),
            msg_flags: i32::from_le_bytes(get_arr(raw, 48)?),
        })
    }
}

/// Linux `struct cmsghdr` on LP64 / `wasm64` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CMsgHdr {
    pub cmsg_len: u32,
    pub cmsg_level: i32,
    pub cmsg_type: i32,
}

impl CMsgHdr {
    pub const BYTES: usize = 16;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<16>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<16>>::decode_slice(raw)
    }
}

impl AbiEncode<16> for CMsgHdr {
    fn encode(&self) -> [u8; 16] {
        let mut out = [0_u8; 16];
        put_slice(&mut out, 0, &self.cmsg_len.to_le_bytes());
        put_slice(&mut out, 8, &self.cmsg_level.to_le_bytes());
        put_slice(&mut out, 12, &self.cmsg_type.to_le_bytes());
        out
    }
}

impl AbiDecode<16> for CMsgHdr {
    fn decode(raw: &[u8; 16]) -> Result<Self, Errno> {
        Ok(Self {
            cmsg_len: u32::from_le_bytes(get_arr(raw, 0)?),
            cmsg_level: i32::from_le_bytes(get_arr(raw, 8)?),
            cmsg_type: i32::from_le_bytes(get_arr(raw, 12)?),
        })
    }
}

/// Linux `struct mmsghdr` on LP64 / `wasm64` (64 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MMsgHdr {
    pub msg_hdr: MsgHdr,
    pub msg_len: u32,
}

impl MMsgHdr {
    pub const BYTES: usize = 64;
    pub const MSG_LEN_OFFSET: u64 = 56;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<64>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<64>>::decode_slice(raw)
    }
}

impl AbiEncode<64> for MMsgHdr {
    fn encode(&self) -> [u8; 64] {
        let mut out = [0_u8; 64];
        put_slice(&mut out, 0, &self.msg_hdr.encode());
        put_slice(&mut out, 56, &self.msg_len.to_le_bytes());
        out
    }
}

impl AbiDecode<64> for MMsgHdr {
    fn decode(raw: &[u8; 64]) -> Result<Self, Errno> {
        Ok(Self {
            msg_hdr: MsgHdr::decode(&get_arr::<56>(raw, 0)?)?,
            msg_len: u32::from_le_bytes(get_arr(raw, 56)?),
        })
    }
}

/// Linux `struct ifconf` on LP64 / `wasm64` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfConf {
    pub ifc_len: i32,
    pub ifc_buf: u64,
}

impl IfConf {
    pub const BYTES: usize = 16;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<16>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<16>>::decode_slice(raw)
    }
}

impl AbiEncode<16> for IfConf {
    fn encode(&self) -> [u8; 16] {
        let mut out = [0_u8; 16];
        put_slice(&mut out, 0, &self.ifc_len.to_le_bytes());
        put_slice(&mut out, 8, &self.ifc_buf.to_le_bytes());
        out
    }
}

impl AbiDecode<16> for IfConf {
    fn decode(raw: &[u8; 16]) -> Result<Self, Errno> {
        Ok(Self {
            ifc_len: i32::from_le_bytes(get_arr(raw, 0)?),
            ifc_buf: u64::from_le_bytes(get_arr(raw, 8)?),
        })
    }
}

/// Linux `struct ifreq` on LP64 / `wasm64` (40 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfReq {
    pub ifr_name: [u8; 16],
    pub ifr_data: [u8; 24],
}

impl IfReq {
    pub const BYTES: usize = 40;

    #[must_use]
    pub fn with_name(name: &[u8]) -> Self {
        let mut out = Self::default();
        let take = name.len().min(15);
        if let (Some(dst), Some(src)) = (out.ifr_name.get_mut(..take), name.get(..take)) {
            dst.copy_from_slice(src);
        }
        out
    }

    #[must_use]
    pub fn is_loopback(&self) -> bool {
        self.ifr_name.starts_with(b"lo\0")
    }

    pub fn set_flags(&mut self, flags: u16) {
        put_slice(&mut self.ifr_data, 0, &flags.to_le_bytes());
    }

    pub fn set_ifindex(&mut self, idx: i32) {
        put_slice(&mut self.ifr_data, 0, &idx.to_le_bytes());
    }

    pub fn set_qlen(&mut self, qlen: i32) {
        put_slice(&mut self.ifr_data, 0, &qlen.to_le_bytes());
    }

    pub fn set_ipv4(&mut self, ip: [u8; 4]) {
        let sin = SockAddrIn {
            family: AF_INET,
            port_be: 0,
            addr: ip,
        };
        put_slice(&mut self.ifr_data, 0, &sin.encode());
    }

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<40>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<40>>::decode_slice(raw)
    }
}

impl AbiEncode<40> for IfReq {
    fn encode(&self) -> [u8; 40] {
        let mut out = [0_u8; 40];
        put_slice(&mut out, 0, &self.ifr_name);
        put_slice(&mut out, 16, &self.ifr_data);
        out
    }
}

impl AbiDecode<40> for IfReq {
    fn decode(raw: &[u8; 40]) -> Result<Self, Errno> {
        Ok(Self {
            ifr_name: get_arr(raw, 0)?,
            ifr_data: get_arr(raw, 16)?,
        })
    }
}

/// Linux `struct ucred` (12 bytes, `SO_PEERCRED`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

impl UCred {
    pub const BYTES: usize = 12;

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<12>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<12>>::decode_slice(raw)
    }
}

impl AbiEncode<12> for UCred {
    fn encode(&self) -> [u8; 12] {
        let mut out = [0_u8; 12];
        put_slice(&mut out, 0, &self.pid.to_le_bytes());
        put_slice(&mut out, 4, &self.uid.to_le_bytes());
        put_slice(&mut out, 8, &self.gid.to_le_bytes());
        out
    }
}

impl AbiDecode<12> for UCred {
    fn decode(raw: &[u8; 12]) -> Result<Self, Errno> {
        Ok(Self {
            pid: i32::from_le_bytes(get_arr(raw, 0)?),
            uid: u32::from_le_bytes(get_arr(raw, 4)?),
            gid: u32::from_le_bytes(get_arr(raw, 8)?),
        })
    }
}

/// Linux `struct sockaddr_in` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrIn {
    pub family: u16,
    pub port_be: u16,
    pub addr: [u8; 4],
}

impl SockAddrIn {
    pub const BYTES: usize = 16;

    #[must_use]
    pub const fn new(port: u16, addr: [u8; 4]) -> Self {
        Self {
            family: AF_INET,
            port_be: port.to_be(),
            addr,
        }
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        u16::from_be(self.port_be)
    }

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<16>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<16>>::decode_slice(raw)
    }
}

impl AbiEncode<16> for SockAddrIn {
    fn encode(&self) -> [u8; 16] {
        let mut out = [0_u8; 16];
        put_slice(&mut out, 0, &self.family.to_le_bytes());
        put_slice(&mut out, 2, &self.port_be.to_ne_bytes());
        put_slice(&mut out, 4, &self.addr);
        out
    }
}

impl AbiDecode<16> for SockAddrIn {
    fn decode(raw: &[u8; 16]) -> Result<Self, Errno> {
        Ok(Self {
            family: u16::from_le_bytes(get_arr(raw, 0)?),
            port_be: u16::from_ne_bytes(get_arr(raw, 2)?),
            addr: get_arr(raw, 4)?,
        })
    }
}

/// Linux `struct sockaddr_in6` (28 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrIn6 {
    pub family: u16,
    pub port_be: u16,
    pub flowinfo: u32,
    pub addr: [u8; 16],
    pub scope_id: u32,
}

impl SockAddrIn6 {
    pub const BYTES: usize = 28;

    #[must_use]
    pub const fn port(&self) -> u16 {
        u16::from_be(self.port_be)
    }

    #[must_use]
    pub fn encode(&self) -> [u8; Self::BYTES] {
        <Self as AbiEncode<28>>::encode(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        <Self as AbiDecode<28>>::decode_slice(raw)
    }
}

impl AbiEncode<28> for SockAddrIn6 {
    fn encode(&self) -> [u8; 28] {
        let mut out = [0_u8; 28];
        put_slice(&mut out, 0, &self.family.to_le_bytes());
        put_slice(&mut out, 2, &self.port_be.to_ne_bytes());
        put_slice(&mut out, 4, &self.flowinfo.to_le_bytes());
        put_slice(&mut out, 8, &self.addr);
        put_slice(&mut out, 24, &self.scope_id.to_le_bytes());
        out
    }
}

impl AbiDecode<28> for SockAddrIn6 {
    fn decode(raw: &[u8; 28]) -> Result<Self, Errno> {
        Ok(Self {
            family: u16::from_le_bytes(get_arr(raw, 0)?),
            port_be: u16::from_ne_bytes(get_arr(raw, 2)?),
            flowinfo: u32::from_le_bytes(get_arr(raw, 4)?),
            addr: get_arr(raw, 8)?,
            scope_id: u32::from_le_bytes(get_arr(raw, 24)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::{AF_INET6, SCM_RIGHTS, SOL_SOCKET};

    #[test]
    fn net_and_timer_wire_layouts_roundtrip() {
        let itv = ITimerVal {
            it_interval: Timeval { secs: 1, usecs: 250 },
            it_value: Timeval { secs: 2, usecs: 500 },
        };
        assert_eq!(ITimerVal::decode(&itv.encode()), Ok(itv));

        let mh = MsgHdr {
            msg_name: 0x1000,
            msg_namelen: 16,
            msg_iov: 0x2000,
            msg_iovlen: 2,
            msg_control: 0x3000,
            msg_controllen: 24,
            msg_flags: 8,
        };
        assert_eq!(MsgHdr::decode(&mh.encode()), Ok(mh));

        let ch = CMsgHdr {
            cmsg_len: 20,
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        };
        assert_eq!(CMsgHdr::decode(&ch.encode()), Ok(ch));

        let mmh = MMsgHdr { msg_hdr: mh, msg_len: 42 };
        assert_eq!(MMsgHdr::decode(&mmh.encode()), Ok(mmh));

        let ic = IfConf { ifc_len: 80, ifc_buf: 0x4000 };
        assert_eq!(IfConf::decode(&ic.encode()), Ok(ic));

        let mut ir = IfReq::with_name(b"lo");
        ir.set_ipv4([127, 0, 0, 1]);
        assert!(ir.is_loopback());
        let raw_ir = ir.encode();
        assert_eq!(IfReq::decode(&raw_ir), Ok(ir));
        assert_eq!(raw_ir.get(20..24), Some(&[127, 0, 0, 1][..]));

        let uc = UCred { pid: 9, uid: 0, gid: 0 };
        assert_eq!(UCred::decode(&uc.encode()), Ok(uc));

        let sin = SockAddrIn::new(8080, [127, 0, 0, 1]);
        assert_eq!(SockAddrIn::decode(&sin.encode()), Ok(sin));
        assert_eq!(sin.port(), 8080);

        let sin6 = SockAddrIn6 {
            family: AF_INET6,
            port_be: 443_u16.to_be(),
            flowinfo: 7,
            addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            scope_id: 2,
        };
        assert_eq!(SockAddrIn6::decode(&sin6.encode()), Ok(sin6));
        assert_eq!(sin6.port(), 443);
    }
}
