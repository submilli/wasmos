//! `listen`, `accept` and `connect`: where a guest socket becomes a connection inside the OS
//! or a socket of the host.
//!
//! This is where the policy is asked about TCP (`docs/arch.md` §12.6): before a connection to
//! an address outside the OS is started, and before a listener in the host's namespace takes
//! an address of the host. Datagrams are asked about in `datagram.rs`.

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, AF_INET6, AF_UNIX, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM,
};

use crate::budget::BudgetGuard;
use crate::event::WaitQueue;

use super::accept_queue::{AcceptQueue, PendingAccept};
use super::addr::{GuestSockAddr, normalize_dual_stack_target};
use super::datagram::DgramEnv;
use super::host_notify::{HOST_SOCKET_CHARGE, spawn_accept_loop};
use super::host_tcp::HostTcpSocket;
use super::in_store::InStoreEndpoint;
use super::policy::{NetDirection, NetProto};
use super::{ListenerState, NetSubsystem, SocketEntry, SocketState};

impl NetSubsystem {
    /// Charges one host socket to the OS, before the host is asked for it.
    fn charge_host_socket(&self) -> Result<BudgetGuard, Errno> {
        self.budget.try_reserve(HOST_SOCKET_CHARGE).map_err(|_| Errno::Enobufs)
    }

    pub fn listen_socket(&mut self, sock_id: u64, backlog: i32) -> Result<(), Errno> {
        let (dom, bound_opt, listener_wq) = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            if !matches!(s.sock_type, SOCK_STREAM | SOCK_SEQPACKET) {
                return Err(Errno::Eopnotsupp);
            }
            if let SocketState::Listening(ls) = &s.state {
                ls.queue.set_backlog(backlog);
                return Ok(());
            }
            (s.domain, s.bound_addr.clone(), s.wq.clone())
        };

        let bound = match bound_opt {
            Some(b) => b,
            None if matches!(dom, AF_INET | AF_INET6) => {
                let port = self.in_store.alloc_ephemeral_port();
                let b = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)));
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.bound_addr = Some(b.clone());
                }
                b
            }
            None => return Err(Errno::Einval),
        };

        let queue = AcceptQueue::new(backlog);
        let mut tasks = Vec::new();
        let mut charges = Vec::new();
        match &bound {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                self.in_store.register_unix_listener(bound, sock_id)?;
            }
            GuestSockAddr::Inet(sa) => {
                let (host_binds, ask_policy) = self.config.tcp_host_binds(*sa);
                for at in host_binds {
                    if ask_policy && !self.allows(NetDirection::Inbound, NetProto::Tcp, at) {
                        return Err(Errno::Eacces);
                    }
                    charges.push(self.charge_host_socket()?);
                    let listener = self.host_net.listen_tcp(at, queue.host_backlog())?;
                    tasks.push(spawn_accept_loop(
                        listener,
                        at,
                        Arc::clone(&queue),
                        Arc::clone(&self.budget),
                        listener_wq.clone(),
                        &self.tasks,
                    )?);
                }
                self.in_store.register_inet_listener(sa.port(), sock_id)?;
            }
            GuestSockAddr::UnixUnnamed | GuestSockAddr::Netlink { .. } => return Err(Errno::Einval),
        }
        if let Some(s) = self.sockets.get_mut(&sock_id) {
            s.state = SocketState::Listening(ListenerState { queue, _tasks: tasks, _charges: charges });
        }
        Ok(())
    }

    pub fn try_accept(
        &mut self,
        listener_sock_id: u64,
        flags: i32,
    ) -> Result<Option<(u64, GuestSockAddr, bool, bool)>, Errno> {
        let (nonblock, cloexec) = ((flags & SOCK_NONBLOCK) != 0, (flags & SOCK_CLOEXEC) != 0);
        let (dom, sock_type, proto, popped) = {
            let s = self.sockets.get(&listener_sock_id).ok_or(Errno::Ebadf)?;
            let SocketState::Listening(ls) = &s.state else { return Err(Errno::Einval) };
            (s.domain, s.sock_type, s.protocol, ls.queue.pop())
        };
        let Some(pending) = popped else { return Ok(None) };

        let id = self.alloc_sock_id();
        let (peer_addr, bound_addr, server_wq, state) = match pending {
            PendingAccept::InStore(ins) => {
                let (peer, local, wq, ep) = ins.into_accepted();
                (peer, Some(local), wq, SocketState::InStoreStream(ep))
            }
            PendingAccept::Host { stream, local, peer, charge } => {
                let wq = self.new_wq();
                let ht = HostTcpSocket::from_accepted(stream, local, peer, wq.clone(), &self.tasks, charge)?;
                (GuestSockAddr::Inet(peer), Some(GuestSockAddr::Inet(local)), wq, SocketState::HostTcp(ht))
            }
        };
        self.sockets
            .insert(id, SocketEntry::new(id, dom, sock_type, proto, bound_addr, server_wq, state));
        Ok(Some((id, peer_addr, nonblock, cloexec)))
    }

    fn complete_in_store_connect(
        &mut self,
        sock_id: u64,
        listener_id: u64,
        client_addr: GuestSockAddr,
        server_addr: GuestSockAddr,
        update_bound: bool,
        client_wq: WaitQueue,
    ) -> Result<bool, Errno> {
        let ls_sock = self.sockets.get(&listener_id).ok_or(Errno::Econnrefused)?;
        let SocketState::Listening(ls) = &ls_sock.state else { return Err(Errno::Econnrefused) };
        let (queue, listener_wq) = (Arc::clone(&ls.queue), ls_sock.wq.clone());
        let (ep_client, pending) = InStoreEndpoint::connect_to_listener(
            Arc::clone(&self.budget),
            client_addr.clone(),
            server_addr,
            client_wq,
            &listener_wq,
        );
        queue.push(PendingAccept::InStore(pending));
        if let Some(s) = self.sockets.get_mut(&sock_id) {
            if update_bound {
                s.bound_addr = Some(client_addr);
            }
            s.state = SocketState::InStoreStream(ep_client);
        }
        Ok(true)
    }

    pub fn start_or_poll_connect(&mut self, sock_id: u64, target: &GuestSockAddr) -> Result<bool, Errno> {
        let (dom, sock_type, ipv6_v6only, client_wq) = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            match &s.state {
                SocketState::InStoreStream(_) => return Err(Errno::Eisconn),
                SocketState::HostTcp(ht) => return ht.poll_connect(),
                SocketState::Listening(_) | SocketState::Netlink(_) => return Err(Errno::Einval),
                SocketState::Datagram(_) | SocketState::Unconnected => {}
            }
            (s.domain, s.sock_type, s.ipv6_v6only, s.wq.clone())
        };

        if sock_type == SOCK_DGRAM {
            let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
            if let SocketState::Datagram(dg) = &mut s.state {
                let env = DgramEnv {
                    in_store: &mut self.in_store,
                    budget: &self.budget,
                    config: &self.config,
                    host_net: self.host_net.as_ref(),
                    tasks: &self.tasks,
                };
                dg.connect(target.clone(), ipv6_v6only, &env)?;
                return Ok(true);
            }
        }

        match target {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                if dom != AF_UNIX {
                    return Err(Errno::Eafnosupport);
                }
                let listener_id = self.in_store.unix_listener(target).ok_or(Errno::Econnrefused)?;
                let client_addr = self
                    .sockets
                    .get(&sock_id)
                    .and_then(|s| s.bound_addr.clone())
                    .unwrap_or(GuestSockAddr::UnixUnnamed);
                self.complete_in_store_connect(sock_id, listener_id, client_addr, target.clone(), false, client_wq)
            }
            GuestSockAddr::Inet(raw_sa) => {
                if !matches!(dom, AF_INET | AF_INET6) {
                    return Err(Errno::Eafnosupport);
                }
                let sa = normalize_dual_stack_target(*raw_sa, ipv6_v6only);
                if self.config.stays_in_os(sa) {
                    let listener_id = self.in_store.inet_listener(sa.port()).ok_or(Errno::Econnrefused)?;
                    let client_sa =
                        GuestSockAddr::Inet(SocketAddr::new(sa.ip(), self.in_store.alloc_ephemeral_port()));
                    let server_sa = GuestSockAddr::Inet(sa);
                    return self.complete_in_store_connect(sock_id, listener_id, client_sa, server_sa, true, client_wq);
                }
                if !self.allows(NetDirection::Outbound, NetProto::Tcp, sa) {
                    return Err(Errno::Eacces);
                }
                let charge = self.charge_host_socket()?;
                let ht = HostTcpSocket::spawn_connect(self.host_net.as_ref(), sa, client_wq, &self.tasks, charge)?;
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.state = SocketState::HostTcp(ht);
                }
                Ok(false)
            }
            GuestSockAddr::UnixUnnamed | GuestSockAddr::Netlink { .. } => Err(Errno::Einval),
        }
    }
}
