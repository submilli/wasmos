//! Per-executable reporting, sidecar metadata, and logging for native AArch64 own code
//! (`docs/arch.md` §8.17).

#![forbid(unsafe_code)]

use std::fmt::{self, Write as _};
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use wasmos_aarch64_aot::native::verify::{Refused, Why};
use wasmos_aarch64_aot::native::{EmitError, NativeOutcome, NativeReport, NotBuilt, Skip, SkipCounts};

/// Environment variable that enables per-executable own-code status logging (`docs/arch.md` §8.17).
///
/// - Unset, empty, `0`, `off`, or `false`: disabled (verifier refusals still warn on stderr).
/// - `1`, `true`, `yes`, or `stderr`: logs one line per loaded AArch64 executable/object to stderr.
/// - Any other non-empty value: appends one line per loaded AArch64 executable/object to that file.
pub const A64_NATIVE_LOG_ENV: &str = "WASMOS_A64_NATIVE_LOG";

/// Host-level reason why this process does not run AArch64 binaries as own code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A64HostReason {
    /// Disabled by `WASMOS_A64_NATIVE=0`.
    DisabledByEnv,
    /// The host CPU architecture is not arm64.
    NotArm64,
}

impl A64HostReason {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::DisabledByEnv => "disabled_by_env",
            Self::NotArm64 => "not_arm64",
        }
    }

    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "disabled_by_env" => Some(Self::DisabledByEnv),
            "not_arm64" => Some(Self::NotArm64),
            _ => None,
        }
    }
}

impl fmt::Display for A64HostReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisabledByEnv => f.write_str("disabled by WASMOS_A64_NATIVE=0"),
            Self::NotArm64 => f.write_str("host is not arm64"),
        }
    }
}

/// Why an AArch64 executable or shared object runs as compiled code instead of own code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A64CompiledReason {
    /// Host or environment configuration turned own code off.
    Host(A64HostReason),
    /// A shared object was translated without a fixed load address.
    ObjectWithoutAddress,
    /// The translator could not build or verify own code.
    Translator(NotBuilt),
}

impl fmt::Display for A64CompiledReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(reason) => write!(f, "{reason}"),
            Self::ObjectWithoutAddress => f.write_str("shared object has no fixed load address"),
            Self::Translator(reason) => write!(f, "{reason}"),
        }
    }
}

/// Runtime report for one compiled AArch64 executable or object (`docs/arch.md` §8.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A64NativeInfo {
    /// `None` when own code runs; `Some(reason)` when compiled code runs.
    pub reason: Option<A64CompiledReason>,
    /// Total guest functions in the file.
    pub functions: u32,
    /// Guest functions compiled by Cranelift.
    pub compiled_functions: u32,
    /// Blocks built as own code.
    pub blocks_built: u32,
    /// Blocks left to compiled code.
    pub blocks_left: u32,
    /// Per-reason counts of blocks left to compiled code.
    pub skip_reasons: SkipCounts,
    /// Functions that keep a record on the host stack.
    pub framed: u32,
    /// Loops that borrow frame-resident registers.
    pub borrowing: u32,
}

impl A64NativeInfo {
    /// Builds an [`A64NativeInfo`] from the translator's [`NativeReport`] and the host status.
    #[must_use]
    pub const fn from_report(report: NativeReport, host_reason: Option<A64HostReason>) -> Self {
        let reason = match report.outcome {
            NativeOutcome::Built => None,
            NativeOutcome::Disabled => Some(A64CompiledReason::Host(match host_reason {
                Some(reason) => reason,
                None => A64HostReason::DisabledByEnv,
            })),
            NativeOutcome::ObjectWithoutAddress => Some(A64CompiledReason::ObjectWithoutAddress),
            NativeOutcome::NotAttempted => Some(A64CompiledReason::Translator(NotBuilt::NoCode)),
            NativeOutcome::Fallback(not_built) => Some(A64CompiledReason::Translator(not_built)),
        };
        Self {
            reason,
            functions: report.functions,
            compiled_functions: report.compiled_functions,
            blocks_built: report.blocks_built,
            blocks_left: report.blocks_left,
            skip_reasons: report.skip_reasons,
            framed: report.framed,
            borrowing: report.borrowing,
        }
    }

    /// Updates a host-level reason to match the current process's [`A64HostReason`].
    ///
    /// On a non-arm64 host, a cached compiled `.cwasm` is identical whether `WASMOS_A64_NATIVE=0`
    /// was set or not, so a warm disk-cache hit reports the current process's host reason rather
    /// than whichever host reason was active when the cache entry was written.
    #[must_use]
    pub const fn with_current_host_reason(mut self, host_reason: Option<A64HostReason>) -> Self {
        if let (Some(A64CompiledReason::Host(_)), Some(current)) = (self.reason, host_reason) {
            self.reason = Some(A64CompiledReason::Host(current));
        }
        self
    }

    /// Whether the module runs as own code.
    #[must_use]
    pub const fn is_own_code(&self) -> bool {
        self.reason.is_none()
    }

    /// Returns the verifier refusal if own code was rejected by the verifier.
    #[must_use]
    pub const fn verifier_refusal(&self) -> Option<Refused> {
        match self.reason {
            Some(A64CompiledReason::Translator(NotBuilt::Verifier(refused))) => Some(refused),
            _ => None,
        }
    }

    /// Formats one structured log line for `label`.
    #[must_use]
    pub fn format_log_line(&self, label: &str) -> String {
        match self.reason {
            None => {
                let total = self.blocks_built.saturating_add(self.blocks_left);
                let mut line = format!(
                    "wasmos: a64-native {label}: own blocks={}/{total} left={} functions={} compiled={}",
                    self.blocks_built, self.blocks_left, self.functions, self.compiled_functions
                );
                if !self.skip_reasons.is_empty() {
                    let _ = write!(line, " skips={}", self.skip_reasons);
                }
                line
            }
            Some(reason) => format!(
                "wasmos: a64-native {label}: compiled reason=\"{reason}\" functions={} compiled={}",
                self.functions, self.compiled_functions
            ),
        }
    }

    /// Formats the warning printed unconditionally when the verifier refuses emitted code.
    #[must_use]
    pub fn format_verifier_warning(&self, label: &str) -> Option<String> {
        let refused = self.verifier_refusal()?;
        Some(format!(
            "wasmos: warning: a64-native {label}: verifier refused at {refused}; \
             falling back to compiled code (functions={} compiled={})",
            self.functions, self.compiled_functions
        ))
    }
}

/// Inspection result combining this host's eligibility with the translator's own-code build
/// report (which builds and verifies bytes on any host).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A64NativeInspection {
    /// Why this host does not run own code, or `None` if this host runs own code.
    pub host_reason: Option<A64HostReason>,
    /// Result of building and verifying own code for this binary's address space.
    pub report: NativeReport,
}

impl A64NativeInspection {
    /// Effective execution mode on this host (`"own"` or `"compiled"`).
    #[must_use]
    pub const fn mode(&self) -> &'static str {
        if self.host_reason.is_none() && self.report.is_built() {
            "own"
        } else {
            "compiled"
        }
    }

    /// Effective reason this host runs compiled code, or `None` when it runs own code.
    #[must_use]
    pub const fn reason(&self) -> Option<A64CompiledReason> {
        if let Some(host) = self.host_reason {
            Some(A64CompiledReason::Host(host))
        } else if let Some(not_built) = self.report.not_built() {
            Some(A64CompiledReason::Translator(not_built))
        } else {
            None
        }
    }

    /// Guest functions compiled by Cranelift on this host.
    #[must_use]
    pub const fn effective_compiled_functions(&self) -> u32 {
        if self.host_reason.is_none() && self.report.is_built() {
            self.report.compiled_functions
        } else {
            self.report.functions
        }
    }
}

enum LogTarget {
    Off,
    Stderr,
    File(PathBuf),
}

fn parse_log_target(raw: Option<&std::ffi::OsStr>) -> LogTarget {
    let Some(val) = raw.filter(|v| !v.is_empty()) else {
        return LogTarget::Off;
    };
    if let Some(text) = val.to_str() {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return LogTarget::Off;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "0" | "off" | "false" => return LogTarget::Off,
            "1" | "true" | "yes" | "stderr" => return LogTarget::Stderr,
            _ => {}
        }
    }
    LogTarget::File(PathBuf::from(val))
}

/// Whether `WASMOS_A64_NATIVE_LOG` asks for per-executable reporting.
#[must_use]
pub(crate) fn log_enabled() -> bool {
    !matches!(parse_log_target(std::env::var_os(A64_NATIVE_LOG_ENV).as_deref()), LogTarget::Off)
}

/// Emits any unconditional verifier-refusal warning and, when `WASMOS_A64_NATIVE_LOG` is set,
/// writes the per-executable summary line.
pub(crate) fn emit_outcome(label: Option<&str>, info: &A64NativeInfo, warn_on_refusal: bool) {
    let name = label.unwrap_or("<module>");
    if warn_on_refusal {
        if let Some(warning) = info.format_verifier_warning(name) {
            let _ = writeln!(io::stderr(), "{warning}");
        }
    }
    let target = parse_log_target(std::env::var_os(A64_NATIVE_LOG_ENV).as_deref());
    match target {
        LogTarget::Off => {}
        LogTarget::Stderr => {
            let _ = writeln!(io::stderr(), "{}", info.format_log_line(name));
        }
        LogTarget::File(path) => {
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
                let _ = writeln!(file, "{}", info.format_log_line(name));
            }
        }
    }
}

/// Path of the metadata sidecar stored alongside a cached `.cwasm` file.
#[must_use]
pub(crate) fn sidecar_path(cwasm_path: &Path) -> PathBuf {
    cwasm_path.with_extension("a64")
}

/// Serializes `info` into a single-line sidecar string.
#[must_use]
pub(crate) fn encode_sidecar(info: &A64NativeInfo) -> String {
    let outcome = match info.reason {
        None => "own".to_string(),
        Some(A64CompiledReason::Host(reason)) => format!("host:{}", reason.tag()),
        Some(A64CompiledReason::ObjectWithoutAddress) => "obj_no_addr".to_string(),
        Some(A64CompiledReason::Translator(NotBuilt::AddressSpace { bits })) => {
            format!("addr_space:{bits}")
        }
        Some(A64CompiledReason::Translator(NotBuilt::NoCode)) => "no_code".to_string(),
        Some(A64CompiledReason::Translator(NotBuilt::TableTooLarge { bytes })) => {
            format!("table_too_large:{bytes}")
        }
        Some(A64CompiledReason::Translator(NotBuilt::TooManySpans { count })) => {
            format!("too_many_spans:{count}")
        }
        Some(A64CompiledReason::Translator(NotBuilt::OutsideAddressSpace { end, bits })) => {
            format!("outside_addr_space:{end}:{bits}")
        }
        Some(A64CompiledReason::Translator(NotBuilt::Emit(err))) => format!("emit:{}", err.tag()),
        Some(A64CompiledReason::Translator(NotBuilt::Verifier(refused))) => {
            format!("verifier:{}:{}", refused.at, refused.why.tag())
        }
    };
    let skips = if info.skip_reasons.is_empty() {
        "-".to_string()
    } else {
        info.skip_reasons.to_string()
    };
    format!(
        "v1 {outcome} {} {} {} {} {} {} {skips}\n",
        info.functions,
        info.compiled_functions,
        info.blocks_built,
        info.blocks_left,
        info.framed,
        info.borrowing,
    )
}

fn parse_reason(token: &str) -> Option<Option<A64CompiledReason>> {
    if token == "own" {
        return Some(None);
    }
    if token == "obj_no_addr" {
        return Some(Some(A64CompiledReason::ObjectWithoutAddress));
    }
    if token == "no_code" {
        return Some(Some(A64CompiledReason::Translator(NotBuilt::NoCode)));
    }
    if let Some(tag) = token.strip_prefix("host:") {
        return Some(Some(A64CompiledReason::Host(A64HostReason::from_tag(tag)?)));
    }
    if let Some(bits) = token.strip_prefix("addr_space:") {
        return Some(Some(A64CompiledReason::Translator(NotBuilt::AddressSpace {
            bits: bits.parse().ok()?,
        })));
    }
    if let Some(bytes) = token.strip_prefix("table_too_large:") {
        return Some(Some(A64CompiledReason::Translator(NotBuilt::TableTooLarge {
            bytes: bytes.parse().ok()?,
        })));
    }
    if let Some(count) = token.strip_prefix("too_many_spans:") {
        return Some(Some(A64CompiledReason::Translator(NotBuilt::TooManySpans {
            count: count.parse().ok()?,
        })));
    }
    if let Some(rest) = token.strip_prefix("outside_addr_space:") {
        let (end, bits) = rest.split_once(':')?;
        return Some(Some(A64CompiledReason::Translator(NotBuilt::OutsideAddressSpace {
            end: end.parse().ok()?,
            bits: bits.parse().ok()?,
        })));
    }
    if let Some(tag) = token.strip_prefix("emit:") {
        return Some(Some(A64CompiledReason::Translator(NotBuilt::Emit(EmitError::from_tag(tag)?))));
    }
    if let Some(rest) = token.strip_prefix("verifier:") {
        let (at, why) = rest.split_once(':')?;
        return Some(Some(A64CompiledReason::Translator(NotBuilt::Verifier(Refused {
            at: at.parse().ok()?,
            why: Why::from_tag(why)?,
        }))));
    }
    None
}

/// Parses a sidecar written by [`encode_sidecar`].
#[must_use]
pub(crate) fn decode_sidecar(text: &str) -> Option<A64NativeInfo> {
    let mut parts = text.split_whitespace();
    if parts.next()? != "v1" {
        return None;
    }
    let reason = parse_reason(parts.next()?)?;
    let functions = parts.next()?.parse().ok()?;
    let compiled_functions = parts.next()?.parse().ok()?;
    let blocks_built = parts.next()?.parse().ok()?;
    let blocks_left = parts.next()?.parse().ok()?;
    let framed = parts.next()?.parse().ok()?;
    let borrowing = parts.next()?.parse().ok()?;
    let skips_raw = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let mut skip_reasons = SkipCounts::default();
    if skips_raw != "-" {
        for item in skips_raw.split(',') {
            let (name, count) = item.split_once('=')?;
            skip_reasons.add(Skip::from_name(name)?, count.parse().ok()?);
        }
    }
    Some(A64NativeInfo {
        reason,
        functions,
        compiled_functions,
        blocks_built,
        blocks_left,
        skip_reasons,
        framed,
        borrowing,
    })
}

/// Loads the sidecar alongside `cwasm_path`, if present and valid.
#[must_use]
pub(crate) fn load_sidecar(cwasm_path: &Path) -> Option<A64NativeInfo> {
    let text = fs::read_to_string(sidecar_path(cwasm_path)).ok()?;
    decode_sidecar(&text)
}

/// Atomically stores `info` alongside `cwasm_path`. Best-effort: failures are ignored.
pub(crate) fn store_sidecar(cwasm_path: &Path, info: &A64NativeInfo, tmp_seq: u64) {
    let final_path = sidecar_path(cwasm_path);
    let Some(parent) = final_path.parent() else {
        return;
    };
    let stem = final_path.file_stem().and_then(|s| s.to_str()).unwrap_or("a64");
    let prefix = stem.get(..16).unwrap_or(stem);
    let tmp_path = parent.join(format!(".{prefix}.tmp.a64.{}.{tmp_seq}", std::process::id()));
    let encoded = encode_sidecar(info);
    if fs::write(&tmp_path, encoded.as_bytes()).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    if fs::rename(&tmp_path, &final_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
}

/// Removes the sidecar alongside `cwasm_path`, if present.
pub(crate) fn remove_sidecar(cwasm_path: &Path) {
    let _ = fs::remove_file(sidecar_path(cwasm_path));
}

#[cfg(test)]
#[path = "aarch64_report_tests.rs"]
#[allow(clippy::panic)]
mod tests;
