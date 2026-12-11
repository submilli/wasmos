//! The names of the system: what `uname` returns, `sethostname` and `setdomainname` change,
//! and `/proc/version` and `/proc/sys/kernel` show (`docs/arch.md` §12.7).
//!
//! An OS is one UTS namespace. The kernel's own names are fixed, so every place that shows them
//! agrees; the host name is the OS's configuration (`OsConfig::hostname`) until a guest sets
//! another, as root in a container may.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::wire::UtsName;

/// `uname -s`.
pub const SYSNAME: &str = "Linux";
/// `uname -r`, `/proc/sys/kernel/osrelease`.
pub const RELEASE: &str = "6.12.0-submilli";
/// `uname -v`, `/proc/sys/kernel/version`.
pub const VERSION: &str = "#1 SMP PREEMPT_DYNAMIC wasmos";
/// `uname -m`: the machine every process runs on (`docs/abi.md`).
pub const MACHINE: &str = "wasm64";
/// The host name of an OS whose configuration names none.
pub const DEFAULT_HOSTNAME: &str = "wasmos";
/// The NIS domain name until a guest sets one, as Linux prints an unset one.
pub const NO_DOMAINNAME: &str = "(none)";
/// Longest host or domain name, in bytes (Linux's `__NEW_UTS_LEN`, `HOST_NAME_MAX`).
pub const NAME_MAX: usize = 64;

/// `/proc/version`: the release and version `uname` gives, as Linux prints them.
#[must_use]
pub fn proc_version() -> String {
    format!("{SYSNAME} version {RELEASE} (wasmos@submilli) {VERSION}\n")
}

/// The host and domain name of one OS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uts {
    hostname: Vec<u8>,
    domainname: Vec<u8>,
}

impl Default for Uts {
    fn default() -> Self {
        Self { hostname: DEFAULT_HOSTNAME.into(), domainname: NO_DOMAINNAME.into() }
    }
}

impl Uts {
    /// The names of an OS configured with `hostname`, which [`valid_hostname`] accepts.
    pub fn new(hostname: &str) -> Result<Self, Errno> {
        if !valid_hostname(hostname) {
            return Err(Errno::Einval);
        }
        Ok(Self { hostname: hostname.into(), ..Self::default() })
    }

    #[must_use]
    pub fn hostname(&self) -> &[u8] {
        &self.hostname
    }

    #[must_use]
    pub fn domainname(&self) -> &[u8] {
        &self.domainname
    }

    /// `sethostname`: any bytes, at most [`NAME_MAX`] (`EINVAL`), as Linux takes them.
    pub fn set_hostname(&mut self, name: &[u8]) -> Result<(), Errno> {
        self.hostname = checked_name(name)?;
        Ok(())
    }

    /// `setdomainname`, with the same rule.
    pub fn set_domainname(&mut self, name: &[u8]) -> Result<(), Errno> {
        self.domainname = checked_name(name)?;
        Ok(())
    }

    /// What `uname` writes.
    #[must_use]
    pub fn utsname(&self) -> UtsName {
        UtsName::from_parts([
            SYSNAME.as_bytes(),
            &self.hostname,
            RELEASE.as_bytes(),
            VERSION.as_bytes(),
            MACHINE.as_bytes(),
            &self.domainname,
        ])
    }

    /// `/proc/sys/kernel/hostname`: the name and a newline, as Linux prints it.
    #[must_use]
    pub fn hostname_line(&self) -> Vec<u8> {
        line(&self.hostname)
    }

    /// `/proc/sys/kernel/domainname`.
    #[must_use]
    pub fn domainname_line(&self) -> Vec<u8> {
        line(&self.domainname)
    }
}

/// A host name an embedder may configure: 1 to [`NAME_MAX`] bytes of letters, digits, `-` and
/// `.`, neither first nor last a `-` or `.` (RFC 1123, which Docker's `--hostname` also asks).
#[must_use]
pub fn valid_hostname(name: &str) -> bool {
    let edge_ok = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    (1..=NAME_MAX).contains(&name.len())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && edge_ok(name.chars().next())
        && edge_ok(name.chars().next_back())
}

fn checked_name(name: &[u8]) -> Result<Vec<u8>, Errno> {
    if name.len() > NAME_MAX {
        return Err(Errno::Einval);
    }
    // `uname` ends each field at its first NUL, so a name with one is the bytes before it.
    Ok(name.split(|&b| b == 0).next().unwrap_or_default().to_vec())
}

fn line(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len().saturating_add(1));
    out.extend_from_slice(name);
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked_and_shown_alike() {
        let mut uts = Uts::new("build-7.example").unwrap_or_default();
        assert_eq!(uts.hostname(), b"build-7.example");
        assert_eq!(uts.utsname(), UtsName::from_parts([
            b"Linux", b"build-7.example", b"6.12.0-submilli", b"#1 SMP PREEMPT_DYNAMIC wasmos", b"wasm64", b"(none)",
        ]));
        for bad in ["", "-a", "a.", "a b", "a_b", "ä", &"x".repeat(65)] {
            assert_eq!(Uts::new(bad), Err(Errno::Einval), "{bad:?}");
        }
        assert!(Uts::new(&"x".repeat(64)).is_ok());

        assert_eq!(uts.set_hostname(&[b'y'; 65]), Err(Errno::Einval));
        assert_eq!(uts.hostname(), b"build-7.example");
        assert_eq!(uts.set_hostname(b"a\0b"), Ok(()));
        assert_eq!(uts.hostname_line(), b"a\n");
        assert_eq!(uts.set_domainname(b"corp"), Ok(()));
        assert_eq!(uts.domainname_line(), b"corp\n");
        assert_eq!(uts.set_hostname(b""), Ok(()));
        assert_eq!(uts.hostname(), b"");
        assert_eq!(proc_version(), "Linux version 6.12.0-submilli (wasmos@submilli) #1 SMP PREEMPT_DYNAMIC wasmos\n");
    }
}
