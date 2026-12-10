//! The host's socket errors as the Linux error numbers a guest sees.

#![forbid(unsafe_code)]

use std::io;

use wasmos_abi::Errno;

/// By the host's own error number, which is not Linux's on every host.
#[cfg(unix)]
fn by_number(err: &io::Error) -> Option<Errno> {
    use rustix::io::Errno as Host;
    Some(match Host::from_io_error(err)? {
        Host::PERM => Errno::Eperm,
        Host::ACCESS => Errno::Eacces,
        Host::INVAL => Errno::Einval,
        Host::INTR => Errno::Eintr,
        Host::PIPE => Errno::Epipe,
        Host::AGAIN => Errno::Eagain,
        Host::INPROGRESS => Errno::Einprogress,
        Host::ALREADY => Errno::Ealready,
        Host::MSGSIZE => Errno::Emsgsize,
        Host::AFNOSUPPORT => Errno::Eafnosupport,
        Host::ADDRINUSE => Errno::Eaddrinuse,
        Host::ADDRNOTAVAIL => Errno::Eaddrnotavail,
        Host::NETDOWN => Errno::Enetdown,
        Host::NETUNREACH => Errno::Enetunreach,
        Host::CONNABORTED => Errno::Econnaborted,
        Host::CONNRESET => Errno::Econnreset,
        Host::ISCONN => Errno::Eisconn,
        Host::NOTCONN => Errno::Enotconn,
        Host::TIMEDOUT => Errno::Etimedout,
        Host::CONNREFUSED => Errno::Econnrefused,
        Host::HOSTDOWN => Errno::Ehostdown,
        Host::HOSTUNREACH => Errno::Ehostunreach,
        Host::NOBUFS => Errno::Enobufs,
        Host::NOMEM => Errno::Enomem,
        Host::MFILE => Errno::Emfile,
        Host::NFILE => Errno::Enfile,
        _ => return None,
    })
}

#[cfg(not(unix))]
fn by_number(_err: &io::Error) -> Option<Errno> {
    None
}

pub(super) fn io_errno(err: &io::Error) -> Errno {
    if let Some(errno) = by_number(err) {
        return errno;
    }
    match err.kind() {
        io::ErrorKind::ConnectionRefused => Errno::Econnrefused,
        io::ErrorKind::ConnectionReset => Errno::Econnreset,
        io::ErrorKind::ConnectionAborted => Errno::Econnaborted,
        io::ErrorKind::NotConnected => Errno::Enotconn,
        io::ErrorKind::AddrInUse => Errno::Eaddrinuse,
        io::ErrorKind::AddrNotAvailable => Errno::Eaddrnotavail,
        io::ErrorKind::BrokenPipe => Errno::Epipe,
        io::ErrorKind::TimedOut => Errno::Etimedout,
        io::ErrorKind::WouldBlock => Errno::Eagain,
        io::ErrorKind::PermissionDenied => Errno::Eacces,
        io::ErrorKind::InvalidInput => Errno::Einval,
        io::ErrorKind::Interrupted => Errno::Eintr,
        io::ErrorKind::OutOfMemory => Errno::Enomem,
        _ => Errno::Eio,
    }
}
