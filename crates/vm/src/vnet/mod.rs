//! Virtual networks: several OSes of one [`Host`] on a private network of their own, with a
//! gateway to the outside (`docs/arch.md` §12.8).
//!
//! A network is a switch at the level of sockets. It carries no packets: each member's
//! kernel is given a port of the switch as its [`HostNet`], and asks it for every socket
//! that leaves the OS. A connection to another member is two queues in memory; a
//! connection to anywhere else is one the gateway makes on the host's network, on which the
//! member sees its own address. Nothing here needs a privilege of the host, and the kernel
//! does not know a switch exists: it has an address on a link ([`NetLink`]) and a `HostNet`.
//!
//! ```ignore
//! let net = host.create_network(NetworkSpec::default())?;       // 10.42.0.0/24
//! let db = host.create_os(OsConfig { network: Some(Attachment::new(&net, "db")), ..db_config })?;
//! let app = host.create_os(OsConfig { network: Some(Attachment::new(&net, "app")), ..app_config })?;
//! net.publish("127.0.0.1:8080".parse()?, "app", 80)?;            // the way in
//! ```
//!
//! `app` reaches `db:5432` by name: the gateway is its name server. Being a member is the
//! grant to reach the subnet; what a member reaches beyond it is still decided by its own
//! [`NetPolicy`](wasmos_kernel::net::NetPolicy), in its kernel, before the gateway is asked.

#![forbid(unsafe_code)]

mod dns;
mod echo;
mod icmp;
mod ingress;
mod listener;
mod pipe;
mod port;
mod subnet;
mod switch;
mod udp;

#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::runtime::Handle;
use wasmos_abi::Errno;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::net::{HostNet, NetDirection, NetLink, NetNamespace, NetProto, NetworkConfig};
use wasmos_kernel::uts;

use crate::error::KernelError;
use crate::host::Host;
use crate::host_net::TokioHostNet;

pub use self::ingress::Connection;
use self::port::{MemberDns, Port};
use self::subnet::Subnet;
use self::switch::Switch;

/// The resolvers a network relays to when its [`NetworkSpec::dns`] names none.
const PUBLIC_DNS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];

/// Most resolvers the gateway relays one member's queries to.
const MAX_RESOLVERS: usize = 3;

/// What a network is created from ([`Host::create_network`]).
pub struct NetworkSpec {
    /// An address of the network's subnet; with [`Self::prefix`] it says which. The first
    /// address of the subnet is the gateway's. `10.42.0.0` by default.
    pub subnet: Ipv4Addr,
    /// The length of the subnet's prefix, 8 to 30. 24 by default: 253 members.
    pub prefix: u8,
    /// The resolvers the gateway relays the queries for names that are no member's to, for
    /// a member whose own `NetworkConfig::dns_servers` names none. Public ones by default.
    pub dns: Vec<IpAddr>,
    /// The host's network behind the gateway: what members reach outside the subnet, and
    /// where the network's published addresses are. [`TokioHostNet`] by default.
    pub host_net: Arc<dyn HostNet>,
}

impl Default for NetworkSpec {
    fn default() -> Self {
        Self {
            subnet: Ipv4Addr::new(10, 42, 0, 0),
            prefix: 24,
            dns: Vec::new(),
            host_net: Arc::new(TokioHostNet::new()),
        }
    }
}

/// A virtual network. It exists for as long as a handle to it or a member does.
#[derive(Clone)]
pub struct Network {
    switch: Arc<Switch>,
    /// The Host's runtime, where the tasks of the network's published addresses run.
    runtime: Handle,
}

/// An OS's place on a [`Network`]: `OsConfig::network`.
pub struct Attachment {
    pub network: Network,
    /// The name other members find the OS by. It is also the OS's host name, unless
    /// `OsConfig::hostname` gives another. Several members can have one name: it then
    /// resolves to all of them.
    pub name: String,
    /// More names the OS is found by.
    pub aliases: Vec<String>,
    /// The OS's address, for one that needs a certain one; the lowest free one otherwise.
    pub address: Option<Ipv4Addr>,
}

impl Attachment {
    #[must_use]
    pub fn new(network: &Network, name: impl Into<String>) -> Self {
        Self { network: network.clone(), name: name.into(), aliases: Vec::new(), address: None }
    }
}

/// A member of a network, as [`Network::members`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberInfo {
    pub name: String,
    pub aliases: Vec<String>,
    pub address: Ipv4Addr,
    /// The TCP ports it listens at on the network.
    pub tcp_listeners: Vec<u16>,
    /// The UDP ports it has sockets at on the network.
    pub udp_ports: Vec<u16>,
}

/// An OS that joined a network: what its kernel is configured with.
pub(crate) struct Joined {
    pub(crate) link: NetLink,
    /// The member's port on the switch. Dropping it leaves the network.
    pub(crate) port: Arc<dyn HostNet>,
    /// The name and aliases, for `/etc/hosts`.
    pub(crate) names: Vec<String>,
}

impl Host {
    /// Creates a virtual network for OSes of this Host. `EINVAL` for a subnet that is none.
    pub fn create_network(self: &Arc<Self>, spec: NetworkSpec) -> Result<Network, KernelError> {
        Network::new(spec, self.worker_pool().clone())
    }
}

impl Network {
    pub(crate) fn new(spec: NetworkSpec, runtime: Handle) -> Result<Self, KernelError> {
        let subnet = Subnet::new(spec.subnet, spec.prefix).ok_or_else(|| {
            KernelError::invalid_config("a network's subnet (`prefix`) must have a prefix of 8 to 30 bits")
        })?;
        let resolvers = if spec.dns.is_empty() { PUBLIC_DNS.to_vec() } else { spec.dns };
        Ok(Self { switch: Switch::new(subnet, spec.host_net, resolvers), runtime })
    }

    /// The gateway's address: the default route and the name server of every member.
    #[must_use]
    pub fn gateway(&self) -> Ipv4Addr {
        self.switch.subnet().gateway()
    }

    /// The subnet: its first address and the length of its prefix.
    #[must_use]
    pub fn subnet(&self) -> (Ipv4Addr, u8) {
        (self.switch.subnet().network(), self.switch.subnet().prefix())
    }

    /// The members now, by address.
    #[must_use]
    pub fn members(&self) -> Vec<MemberInfo> {
        self.switch.members()
    }
}

impl Attachment {
    /// Checks what can be checked before the OS exists.
    pub(crate) fn validate(&self, net: &NetworkConfig) -> Result<(), KernelError> {
        if net.namespace != NetNamespace::Own {
            return Err(KernelError::invalid_config(
                "an OS on a network (`network`) has a network namespace of its own, not the host's",
            ));
        }
        if net.link.is_some() {
            return Err(KernelError::invalid_config(
                "an OS on a network (`network`) is given its link (`net.link`) by the network",
            ));
        }
        if let Some(bad) = std::iter::once(&self.name).chain(&self.aliases).find(|n| !uts::valid_hostname(n)) {
            return Err(KernelError::invalid_config(format!(
                "a network member's name or alias (`{bad}`) must be 1 to 64 letters, digits, `-` and `.`, \
                 beginning and ending with a letter or digit"
            )));
        }
        Ok(())
    }

    /// Joins the network as an OS whose network is `net` and whose budget is `budget`.
    pub(crate) fn join(self, net: &NetworkConfig, budget: &Arc<MemoryBudget>) -> Result<Joined, KernelError> {
        let switch = self.network.switch;
        let names: Vec<String> = std::iter::once(self.name).chain(self.aliases).collect();
        let addr = switch.join(&names, self.address).map_err(|errno| {
            KernelError::invalid_config(match (errno, self.address) {
                (Errno::Eaddrinuse, Some(addr)) => format!("another member of the network has the address {addr}"),
                (_, Some(addr)) => format!("{addr} is not an address a member of the network can have"),
                (_, None) => "the network has no address left for another member".to_string(),
            })
        })?;
        let subnet = *switch.subnet();
        // The resolvers the gateway may ask for this member: its own if it names any, and
        // of those only what its policy lets it reach. The gateway is no way around it.
        let candidates = if net.dns_servers.is_empty() { switch.resolvers() } else { net.dns_servers.as_slice() };
        let allowed = |proto| -> Vec<SocketAddr> {
            candidates
                .iter()
                .map(|ip| SocketAddr::new(ip.to_canonical(), 53))
                .filter(|to| subnet.inside(to.ip()).is_none())
                .filter(|to| net.policy.allows(NetDirection::Outbound, proto, *to, switch.outside().as_ref()))
                .take(MAX_RESOLVERS)
                .collect()
        };
        let dns = MemberDns { udp: allowed(NetProto::Udp), tcp: allowed(NetProto::Tcp) };
        // From here the port owns the membership.
        let port = Port::new(Arc::clone(&switch), addr, Arc::clone(budget), dns);
        let link = NetLink::new(addr, subnet.prefix(), subnet.gateway())
            .ok_or_else(|| KernelError::invalid_config("the network's subnet has no room for a member"))?;
        Ok(Joined { link, port: Arc::new(port), names })
    }
}
