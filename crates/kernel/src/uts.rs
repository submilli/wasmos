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
/// `uname -m`: the default machine name (`docs/abi.md`).
pub const MACHINE: &str = "wasm64";
/// `uname -m` when configured for Linux AArch64 (`docs/arch.md` §12.7).
pub const MACHINE_AARCH64: &str = "aarch64";
/// In-guest environment variable overriding `uname -m` for a process and its children.
pub const ENV_ARCH: &str = "WASMOS_ARCH";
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

/// The host, domain and machine names of one OS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uts {
    hostname: Vec<u8>,
    domainname: Vec<u8>,
    machine: &'static str,
}

impl Default for Uts {
    fn default() -> Self {
        Self {
            hostname: DEFAULT_HOSTNAME.into(),
            domainname: NO_DOMAINNAME.into(),
            machine: MACHINE,
        }
    }
}

impl Uts {
    /// The names of an OS configured with `hostname`, which [`valid_hostname`] accepts.
    pub fn new(hostname: &str) -> Result<Self, Errno> {
        Self::with_machine(hostname, MACHINE)
    }

    /// The names of an OS configured with `hostname` and `machine` (`wasm64`, `aarch64`, or
    /// `arm64`, normalized to Linux's canonical `aarch64`).
    pub fn with_machine(hostname: &str, machine: &str) -> Result<Self, Errno> {
        if !valid_hostname(hostname) {
            return Err(Errno::Einval);
        }
        let machine = parse_machine(machine)?;
        Ok(Self { hostname: hostname.into(), machine, ..Self::default() })
    }

    #[must_use]
    pub fn hostname(&self) -> &[u8] {
        &self.hostname
    }

    #[must_use]
    pub fn domainname(&self) -> &[u8] {
        &self.domainname
    }

    /// Canonical `uname -m` value (`wasm64` or `aarch64`).
    #[must_use]
    pub const fn machine(&self) -> &'static str {
        self.machine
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

    /// Sets the OS-wide `uname -m` value (`wasm64`, `aarch64`, or `arm64`).
    pub fn set_machine(&mut self, raw: &str) -> Result<(), Errno> {
        self.machine = parse_machine(raw)?;
        Ok(())
    }

    /// Parses and sets the OS-wide `uname -m` from raw bytes (e.g. a write to
    /// `/proc/sys/kernel/arch`), allowing surrounding ASCII whitespace and a trailing NUL.
    pub fn set_machine_bytes(&mut self, raw: &[u8]) -> Result<(), Errno> {
        let before_nul = raw.split(|&b| b == 0).next().unwrap_or_default();
        let text = std::str::from_utf8(before_nul).map_err(|_| Errno::Einval)?;
        self.set_machine(text)
    }

    /// What `uname` writes for the OS's configured machine.
    #[must_use]
    pub fn utsname(&self) -> UtsName {
        self.utsname_for(None)
    }

    /// What `uname` writes, with an optional per-process machine override.
    #[must_use]
    pub fn utsname_for(&self, machine_override: Option<&'static str>) -> UtsName {
        let machine = machine_override.unwrap_or(self.machine);
        UtsName::from_parts([
            SYSNAME.as_bytes(),
            &self.hostname,
            RELEASE.as_bytes(),
            VERSION.as_bytes(),
            machine.as_bytes(),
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

    /// `/proc/sys/kernel/arch`.
    #[must_use]
    pub fn machine_line(&self) -> Vec<u8> {
        line(self.machine.as_bytes())
    }
}

/// Normalizes a machine architecture setting (`wasm64`, `aarch64`, or `arm64`) into the canonical
/// Linux `uname -m` string (`wasm64` or `aarch64`), returning `EINVAL` for anything else.
pub fn parse_machine(raw: &str) -> Result<&'static str, Errno> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "wasm64" => Ok(MACHINE),
        "aarch64" | "arm64" => Ok(MACHINE_AARCH64),
        _ => Err(Errno::Einval),
    }
}

/// Whether `raw` is accepted by [`parse_machine`].
#[must_use]
pub fn valid_machine(raw: &str) -> bool {
    parse_machine(raw).is_ok()
}

/// Resolves an optional per-process `uname -m` override from a guest process's environment
/// (`WASMOS_ARCH=arm64` / `aarch64` / `wasm64`). Later entries win; unset, empty or invalid
/// values fall back to `None`.
#[must_use]
pub fn machine_from_env(env: &[String]) -> Option<&'static str> {
    let prefix = "WASMOS_ARCH=";
    let mut found: Option<&'static str> = None;
    for entry in env {
        if let Some(val) = entry.strip_prefix(prefix) {
            found = parse_machine(val).ok();
        }
    }
    found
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

    #[test]
    fn machine_normalizes_arm64_and_reads_env() {
        assert_eq!(parse_machine("wasm64"), Ok("wasm64"));
        assert_eq!(parse_machine("aarch64"), Ok("aarch64"));
        assert_eq!(parse_machine("arm64"), Ok("aarch64"));
        assert_eq!(parse_machine("  ARM64\n"), Ok("aarch64"));
        for bad in ["", "x86_64", "riscv64", "arm", "wasm32"] {
            assert_eq!(parse_machine(bad), Err(Errno::Einval), "{bad:?}");
        }

        let mut uts = Uts::with_machine("box", "arm64").unwrap_or_default();
        assert_eq!(uts.machine(), "aarch64");
        assert_eq!(uts.machine_line(), b"aarch64\n");
        assert_eq!(uts.utsname(), UtsName::from_parts([
            b"Linux", b"box", b"6.12.0-submilli", b"#1 SMP PREEMPT_DYNAMIC wasmos", b"aarch64", b"(none)",
        ]));
        assert_eq!(uts.utsname_for(Some("wasm64")), UtsName::from_parts([
            b"Linux", b"box", b"6.12.0-submilli", b"#1 SMP PREEMPT_DYNAMIC wasmos", b"wasm64", b"(none)",
        ]));
        assert_eq!(uts.set_machine_bytes(b"wasm64\n"), Ok(()));
        assert_eq!(uts.machine(), "wasm64");
        assert_eq!(uts.set_machine_bytes(b"x86_64\n"), Err(Errno::Einval));
        assert_eq!(uts.machine(), "wasm64");

        assert_eq!(machine_from_env(&[]), None);
        assert_eq!(machine_from_env(&["FOO=bar".into(), "WASMOS_ARCH=arm64".into()]), Some("aarch64"));
        assert_eq!(
            machine_from_env(&["WASMOS_ARCH=arm64".into(), "WASMOS_ARCH=wasm64".into()]),
            Some("wasm64"),
        );
        assert_eq!(machine_from_env(&["WASMOS_ARCH=invalid".into()]), None);
    }
}
