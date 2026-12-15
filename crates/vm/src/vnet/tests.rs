//! A virtual network without an OS on it: each member is driven through the port its
//! kernel would hold, and the host's network behind the gateway is [`MemHostNet`].

#![allow(clippy::panic)]

mod dgram;
mod echo;
mod icmp;
mod stream;

use std::fmt::Debug;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;
use wasmos_abi::Errno;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::net::{
    HostInterest, HostNet, HostTcpStream, MemHostNet, NetPolicy, NetworkConfig,
};

use super::{Attachment, Network, NetworkSpec};

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn ok<T, E: Debug>(what: &str, res: Result<T, E>) -> T {
    res.unwrap_or_else(|e| panic!("{what}: {e:?}"))
}

/// The error of a call that must fail.
fn refused<T>(res: Result<T, Errno>) -> Option<Errno> {
    res.err()
}

/// A network at `10.42.0.0/24` whose gateway has `mem` behind it.
fn network() -> (Network, MemHostNet) {
    let mem = MemHostNet::new();
    let spec = NetworkSpec { host_net: Arc::new(mem.clone()), ..NetworkSpec::default() };
    (ok("network", Network::new(spec, Handle::current()).map_err(|e| e.to_string())), mem)
}

struct Member {
    port: Arc<dyn HostNet>,
    addr: Ipv4Addr,
    budget: Arc<MemoryBudget>,
}

impl Member {
    fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.addr.into(), port)
    }
}

fn join_as(net: &Network, attachment: Attachment, config: &NetworkConfig, budget_bytes: u64) -> Result<Member, String> {
    let budget = MemoryBudget::new(budget_bytes);
    attachment.validate(config).map_err(|e| e.to_string())?;
    let joined = attachment.join(config, &budget).map_err(|e| e.to_string())?;
    assert_eq!(joined.link.gateway(), net.gateway());
    Ok(Member { port: joined.port, addr: joined.link.addr(), budget })
}

/// A member that reaches nothing but the network.
fn join(net: &Network, name: &str) -> Member {
    ok(name, join_as(net, Attachment::new(net, name), &NetworkConfig::default(), 1 << 20))
}

/// A member whose policy lets it reach everything outside this host.
fn join_open(net: &Network, name: &str) -> Member {
    let config = NetworkConfig { policy: NetPolicy::external(), ..NetworkConfig::default() };
    ok(name, join_as(net, Attachment::new(net, name), &config, 1 << 20))
}

async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), fut).await.unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// Whether `fut` is still waiting after the tasks it depends on had their turn.
async fn still_waiting<T>(fut: &mut (impl Future<Output = T> + Unpin)) -> bool {
    tokio::time::timeout(Duration::from_millis(20), fut).await.is_err()
}

async fn connect(from: &Member, to: SocketAddr) -> Result<Arc<dyn HostTcpStream>, Errno> {
    within("connect", from.port.connect_tcp(to)?).await
}

async fn read_some(stream: &dyn HostTcpStream, max: usize) -> Result<Vec<u8>, Errno> {
    let mut buf = vec![0_u8; max];
    loop {
        match stream.try_read(&mut buf, false) {
            Err(Errno::Eagain) => drop(within("readable", stream.ready(HostInterest::READ)).await?),
            Err(errno) => return Err(errno),
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }
}

#[tokio::test]
async fn members_get_addresses_and_leave_when_their_os_is_gone() {
    let (net, mem) = network();
    assert_eq!((net.gateway(), net.subnet()), (Ipv4Addr::new(10, 42, 0, 1), (Ipv4Addr::new(10, 42, 0, 0), 24)));
    let db = join(&net, "db");
    let app = join(&net, "app");
    assert_eq!((db.addr, app.addr), (Ipv4Addr::new(10, 42, 0, 2), Ipv4Addr::new(10, 42, 0, 3)));

    let listener = ok("listen", db.port.listen_tcp(db.at(5432), 8));
    let socket = ok("bind", app.port.bind_udp(app.at(9000)));
    let members = net.members();
    assert_eq!(members.iter().map(|m| (m.name.as_str(), m.address)).collect::<Vec<_>>(), [("db", db.addr), ("app", app.addr)]);
    assert_eq!(members.first().map(|m| m.tcp_listeners.clone()), Some(vec![5432]));
    assert_eq!(members.get(1).map(|m| m.udp_ports.clone()), Some(vec![9000]));
    // A port is one member's: the address is in use, and another's cannot be taken.
    assert_eq!(refused(db.port.listen_tcp(db.at(5432), 8)), Some(Errno::Eaddrinuse));
    assert_eq!(refused(app.port.bind_udp(app.at(9000))), Some(Errno::Eaddrinuse));
    assert_eq!(refused(app.port.listen_tcp(db.at(80), 8)), Some(Errno::Eaddrnotavail));
    assert_eq!(refused(app.port.bind_udp(db.at(80))), Some(Errno::Eaddrnotavail));
    drop((listener, socket));
    assert!(net.members().iter().all(|m| m.tcp_listeners.is_empty() && m.udp_ports.is_empty()));

    // A fixed address is the member's, unless it is taken or no member's to have.
    let fixed = |addr: [u8; 4]| Attachment { address: Some(Ipv4Addr::from(addr)), ..Attachment::new(&net, "cache") };
    let config = NetworkConfig::default();
    let cache = ok("fixed", join_as(&net, fixed([10, 42, 0, 50]), &config, 1 << 20));
    assert_eq!(cache.addr, Ipv4Addr::new(10, 42, 0, 50));
    for (addr, why) in [([10, 42, 0, 50], "another member"), ([10, 42, 0, 1], "not an address"), ([10, 9, 0, 5], "not an address")] {
        let err = join_as(&net, fixed(addr), &config, 1 << 20).err().unwrap_or_default();
        assert!(err.contains(why), "{addr:?}: {err}");
    }
    let unnamed = join_as(&net, Attachment::new(&net, "-bad-"), &config, 1 << 20).err().unwrap_or_default();
    assert!(unnamed.contains("name or alias"), "{unnamed}");

    // The address of a member that left is the next member's.
    drop(db);
    assert_eq!(net.members().len(), 2);
    assert_eq!(join(&net, "db2").addr, Ipv4Addr::new(10, 42, 0, 2));
    assert_eq!(mem.reached(), Vec::new(), "none of this is the host's business");
}

#[tokio::test]
async fn a_network_needs_a_subnet_and_a_namespace_of_the_os() {
    let spec = NetworkSpec { prefix: 31, ..NetworkSpec::default() };
    assert!(Network::new(spec, Handle::current()).is_err());
    let (net, _mem) = network();
    let host_ns = NetworkConfig { namespace: wasmos_kernel::net::NetNamespace::Host, ..NetworkConfig::default() };
    let err = join_as(&net, Attachment::new(&net, "app"), &host_ns, 1 << 20).err().unwrap_or_default();
    assert!(err.contains("namespace of its own"), "{err}");
    assert_eq!(net.members(), Vec::new());
}
