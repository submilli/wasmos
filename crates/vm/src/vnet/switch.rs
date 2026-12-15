//! The switch of a virtual network: who its members are, which of their ports listen, and
//! where a connection or datagram to an address of the subnet goes.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use tokio::task::AbortHandle;
use wasmos_abi::Errno;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::net::HostNet;

use super::dns::{self, Answer, Query};
use super::listener::ListenerCore;
use super::pipe::lock;
use super::subnet::Subnet;
use super::udp::UdpCore;
use super::MemberInfo;

/// The ports a member's outgoing connections and unbound sockets are given.
const EPHEMERAL_FIRST: u16 = 49_152;

/// The name the gateway's address has.
const GATEWAY_NAME: &str = "gateway";

struct Member {
    /// Its name, then its aliases, in lower case.
    names: Vec<String>,
    next_port: u16,
}

#[derive(Default)]
struct Table {
    members: BTreeMap<Ipv4Addr, Member>,
    listeners: BTreeMap<SocketAddrV4, Arc<ListenerCore>>,
    udp: BTreeMap<SocketAddrV4, Arc<UdpCore>>,
    /// The port the gateway's next connection to a member comes from.
    gateway_port: u16,
    /// The tasks that accept at the network's published addresses.
    published: Vec<AbortHandle>,
}

pub(super) struct Switch {
    subnet: Subnet,
    /// The host's network behind the gateway.
    outside: Arc<dyn HostNet>,
    /// Where the gateway sends the queries for names that are no member's.
    resolvers: Vec<IpAddr>,
    table: Mutex<Table>,
}

impl Drop for Switch {
    fn drop(&mut self) {
        for task in &lock(&self.table).published {
            task.abort();
        }
    }
}

fn next_ephemeral(port: &mut u16) -> u16 {
    let now = (*port).max(EPHEMERAL_FIRST);
    *port = now.checked_add(1).unwrap_or(EPHEMERAL_FIRST);
    now
}

impl Switch {
    pub(super) fn new(subnet: Subnet, outside: Arc<dyn HostNet>, resolvers: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self { subnet, outside, resolvers, table: Mutex::new(Table::default()) })
    }

    pub(super) const fn subnet(&self) -> &Subnet {
        &self.subnet
    }

    pub(super) fn outside(&self) -> &Arc<dyn HostNet> {
        &self.outside
    }

    pub(super) fn resolvers(&self) -> &[IpAddr] {
        &self.resolvers
    }

    /// Adds a member under `names` (its name first) at `fixed`, or at the lowest address
    /// nobody has. `EADDRINUSE` for an address that is taken, `EADDRNOTAVAIL` for one a
    /// member cannot have or when the subnet is full.
    pub(super) fn join(&self, names: &[String], fixed: Option<Ipv4Addr>) -> Result<Ipv4Addr, Errno> {
        let mut table = lock(&self.table);
        let addr = match fixed {
            Some(addr) if !self.subnet.can_hold(addr) => return Err(Errno::Eaddrnotavail),
            Some(addr) if table.members.contains_key(&addr) => return Err(Errno::Eaddrinuse),
            Some(addr) => addr,
            None => self
                .subnet
                .member_addresses()
                .find(|a| !table.members.contains_key(a))
                .ok_or(Errno::Eaddrnotavail)?,
        };
        let names = names.iter().map(|n| n.to_ascii_lowercase()).collect();
        table.members.insert(addr, Member { names, next_port: EPHEMERAL_FIRST });
        Ok(addr)
    }

    pub(super) fn leave(&self, addr: Ipv4Addr) {
        lock(&self.table).members.remove(&addr);
    }

    /// Whether an echo to `addr` is answered on the network: the gateway's address or a
    /// member's.
    pub(super) fn answers_echo(&self, addr: Ipv4Addr) -> bool {
        addr == self.subnet.gateway() || lock(&self.table).members.contains_key(&addr)
    }

    /// A port for a socket of the member at `addr` that asked for none.
    pub(super) fn ephemeral(&self, addr: Ipv4Addr) -> u16 {
        let mut table = lock(&self.table);
        table.members.get_mut(&addr).map_or(EPHEMERAL_FIRST, |m| next_ephemeral(&mut m.next_port))
    }

    /// The address the gateway's next connection to a member comes from.
    pub(super) fn gateway_source(&self) -> SocketAddr {
        let port = next_ephemeral(&mut lock(&self.table).gateway_port);
        SocketAddr::new(IpAddr::V4(self.subnet.gateway()), port)
    }

    pub(super) fn add_listener(&self, at: SocketAddrV4, backlog: u32, budget: &Arc<MemoryBudget>) -> Result<Arc<ListenerCore>, Errno> {
        let mut table = lock(&self.table);
        if table.listeners.contains_key(&at) {
            return Err(Errno::Eaddrinuse);
        }
        let core = ListenerCore::new(at, backlog, Arc::clone(budget));
        table.listeners.insert(at, Arc::clone(&core));
        Ok(core)
    }

    /// Takes `core` off the network, unless another listener has its address by now.
    pub(super) fn forget_listener(&self, at: SocketAddrV4, core: &Arc<ListenerCore>) {
        let mut table = lock(&self.table);
        if table.listeners.get(&at).is_some_and(|l| Arc::ptr_eq(l, core)) {
            table.listeners.remove(&at);
        }
    }

    pub(super) fn listener(&self, addr: Ipv4Addr, port: u16) -> Option<Arc<ListenerCore>> {
        lock(&self.table).listeners.get(&SocketAddrV4::new(addr, port)).cloned()
    }

    /// The listener at `port` of the member called `member`, by name, alias or address. With
    /// several members of that name it is the first that listens there.
    pub(super) fn listener_of(&self, member: &str, port: u16) -> Result<Arc<ListenerCore>, Errno> {
        let addrs = match member.parse::<Ipv4Addr>() {
            Ok(addr) => vec![addr],
            Err(_) => self.addresses_of(&member.to_ascii_lowercase()),
        };
        if addrs.is_empty() {
            return Err(Errno::Ehostunreach);
        }
        addrs.into_iter().find_map(|addr| self.listener(addr, port)).ok_or(Errno::Econnrefused)
    }

    /// Puts a datagram socket on the network at `at`; port 0 is any free port.
    pub(super) fn add_udp(&self, at: SocketAddrV4, budget: &Arc<MemoryBudget>) -> Result<Arc<UdpCore>, Errno> {
        let mut table = lock(&self.table);
        let at = if at.port() == 0 {
            let ip = *at.ip();
            let mut free = None;
            // As many tries as there are ports to give.
            for _ in EPHEMERAL_FIRST..=u16::MAX {
                let Some(member) = table.members.get_mut(&ip) else { break };
                let candidate = SocketAddrV4::new(ip, next_ephemeral(&mut member.next_port));
                if !table.udp.contains_key(&candidate) {
                    free = Some(candidate);
                    break;
                }
            }
            free.ok_or(Errno::Eaddrinuse)?
        } else if table.udp.contains_key(&at) {
            return Err(Errno::Eaddrinuse);
        } else {
            at
        };
        let core = UdpCore::new(at, budget);
        table.udp.insert(at, Arc::clone(&core));
        Ok(core)
    }

    pub(super) fn forget_udp(&self, at: SocketAddrV4, core: &Arc<UdpCore>) {
        let mut table = lock(&self.table);
        if table.udp.get(&at).is_some_and(|s| Arc::ptr_eq(s, core)) {
            table.udp.remove(&at);
        }
    }

    pub(super) fn udp_socket(&self, addr: Ipv4Addr, port: u16) -> Option<Arc<UdpCore>> {
        lock(&self.table).udp.get(&SocketAddrV4::new(addr, port)).cloned()
    }

    /// Keeps a task of the network, which is stopped when the network is gone.
    pub(super) fn keep_task(&self, task: AbortHandle) {
        lock(&self.table).published.push(task);
    }

    /// The addresses of the members called `name` (in lower case), lowest first.
    fn addresses_of(&self, name: &str) -> Vec<Ipv4Addr> {
        let table = lock(&self.table);
        table.members.iter().filter(|(_, m)| m.names.iter().any(|n| n == name)).map(|(a, _)| *a).collect()
    }

    /// The gateway's own answer to `query`, when it asks about the network: a member's name
    /// or alias, or an address of the subnet. `None` is a query for the resolvers outside.
    pub(super) fn answer(&self, query: &Query<'_>) -> Option<Vec<u8>> {
        if query.qclass != dns::CLASS_IN {
            return None;
        }
        if let Some(addr) = dns::reverse_address(&query.name).and_then(|a| self.subnet.inside(IpAddr::V4(a))) {
            let name = if addr == self.subnet.gateway() {
                Some(GATEWAY_NAME.to_string())
            } else {
                lock(&self.table).members.get(&addr).and_then(|m| m.names.first().cloned())
            };
            let found = match (&name, query.qtype) {
                (Some(name), dns::TYPE_PTR | dns::TYPE_ANY) => Answer::Name(name),
                (Some(_), _) => Answer::Addresses(&[]),
                (None, _) => Answer::Missing,
            };
            return Some(dns::answer(query, &found));
        }
        let addrs = self.addresses_of(&query.name);
        if addrs.is_empty() {
            return None;
        }
        // A name of the network has IPv4 addresses and nothing else.
        let wanted = matches!(query.qtype, dns::TYPE_A | dns::TYPE_ANY);
        Some(dns::answer(query, &Answer::Addresses(if wanted { &addrs } else { &[] })))
    }

    pub(super) fn members(&self) -> Vec<MemberInfo> {
        let table = lock(&self.table);
        let ports = |keys: &mut dyn Iterator<Item = &SocketAddrV4>, of: Ipv4Addr| -> Vec<u16> {
            keys.filter(|at| *at.ip() == of).map(SocketAddrV4::port).collect()
        };
        table
            .members
            .iter()
            .map(|(addr, m)| MemberInfo {
                name: m.names.first().cloned().unwrap_or_default(),
                aliases: m.names.iter().skip(1).cloned().collect(),
                address: *addr,
                tcp_listeners: ports(&mut table.listeners.keys(), *addr),
                udp_ports: ports(&mut table.udp.keys(), *addr),
            })
            .collect()
    }
}
