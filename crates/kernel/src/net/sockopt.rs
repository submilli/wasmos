//! `setsockopt` and `getsockopt` of a socket of the OS: the flags `addr.rs` keeps, and the IP
//! options of `ip_opts.rs`, which go to the socket's host socket as well.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{SO_ERROR, SO_LINGER, SOL_SOCKET};
use wasmos_abi::wire::Linger;

use super::addr::{apply_setsockopt_flags, encode_getsockopt_val};
use super::{NetSubsystem, SocketState};

impl NetSubsystem {
    pub fn setsockopt(&mut self, sock_id: u64, level: i32, optname: i32, optval: &[u8]) -> Result<(), Errno> {
        let raws = self.raw_icmp > 0;
        let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
        if s.ip.set(level, optname, optval)? {
            let ip = s.ip;
            return match &mut s.state {
                SocketState::Datagram(dg) => dg.sync_host(&ip, raws),
                SocketState::Echo(e) => e.apply_ip(&ip),
                _ => Ok(()),
            };
        }
        if (level, optname) == (SOL_SOCKET, SO_LINGER) {
            let l = Linger::decode(optval).map_err(|_| Errno::Einval)?;
            s.linger = Linger { l_onoff: i32::from(l.l_onoff != 0), l_linger: l.l_linger };
            if let SocketState::HostTcp(ht) = &s.state {
                ht.set_linger_zero(s.linger_zero());
            }
            return Ok(());
        }
        let flags = (&mut s.tcp_nodelay, &mut s.ipv6_v6only, &mut s.reuse_addr);
        if let Some(nodelay) = apply_setsockopt_flags(level, optname, optval, flags)? {
            if let SocketState::HostTcp(ht) = &s.state { ht.set_nodelay(nodelay); }
        }
        Ok(())
    }

    pub fn getsockopt(&self, sock_id: u64, level: i32, optname: i32, caller_pid: i32) -> Result<Vec<u8>, Errno> {
        if (level, optname) == (SOL_SOCKET, SO_ERROR) {
            self.take_in_icmp(sock_id);
        }
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        if (level, optname) == (SOL_SOCKET, SO_ERROR) {
            let err = match &s.state {
                SocketState::InStoreStream(ep) => ep.take_so_error(),
                SocketState::HostTcp(ht) => ht.take_so_error(),
                SocketState::Datagram(dg) => dg.take_so_error(),
                SocketState::Echo(e) => e.take_so_error(),
                _ => 0,
            };
            return Ok(err.to_le_bytes().to_vec());
        }
        if (level, optname) == (SOL_SOCKET, SO_LINGER) {
            return Ok(s.linger.encode().to_vec());
        }
        if let Some(v) = s.ip.get(level, optname) {
            return Ok(v.to_le_bytes().to_vec());
        }
        let is_listening = matches!(s.state, SocketState::Listening(_));
        let meta = (s.domain, s.sock_type, s.protocol, is_listening, s.reuse_addr, s.ipv6_v6only, s.tcp_nodelay);
        Ok(encode_getsockopt_val(level, optname, caller_pid, meta))
    }
}
