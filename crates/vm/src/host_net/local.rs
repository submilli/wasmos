//! Which addresses are this host's own.
//!
//! A policy that keeps a guest away from the host (`NetTarget::Host`) has to know every
//! address a connection would end at the host for: not only loopback, but whatever is
//! assigned to its interfaces, which changes as they come and go. The host is asked each
//! time, by trying to bind a socket to the address: the host lets a socket have an address
//! only if the address is its own. Nothing is sent.
//!
//! An answer is kept for a second, so a guest that sends many datagrams to one peer costs
//! one bind a second and not one each.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use wasmos_abi::Errno;

use super::errno::io_errno;

/// How long an answer is believed.
const ANSWER_TTL: Duration = Duration::from_secs(1);

/// Most answers kept; past it all are dropped and asked again.
const MAX_ANSWERS: usize = 256;

#[derive(Default)]
pub(super) struct HostAddrs {
    answers: Mutex<BTreeMap<IpAddr, (bool, Instant)>>,
}

/// Asks the host. Only "that address is not mine" and "I have no such kind of address" say
/// no: any other failure, running out of descriptors for one, leaves the address the
/// host's, so that what cannot be told is refused.
///
/// A host set to let sockets bind addresses that are not its own (Linux's
/// `net.ipv4.ip_nonlocal_bind`) says yes to everything.
fn ask_host(ip: IpAddr) -> bool {
    match UdpSocket::bind(SocketAddr::new(ip, 0)) {
        Ok(_) => true,
        Err(e) => !matches!(io_errno(&e), Errno::Eaddrnotavail | Errno::Eafnosupport),
    }
}

impl HostAddrs {
    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let now = Instant::now();
        let known = {
            let answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
            answers.get(&ip).copied()
        };
        if let Some((answer, at)) = known {
            if now.saturating_duration_since(at) < ANSWER_TTL {
                return answer;
            }
        }
        let answer = ask_host(ip);
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        if answers.len() >= MAX_ANSWERS {
            answers.clear();
        }
        answers.insert(ip, (answer, now));
        answer
    }
}
