//! What the host allows one process in mappings.
//!
//! Every run of guest pages with one protection is a mapping of its own on the host, and the
//! host caps how many a process may have (`vm.max_map_count` on Linux, 65,530 by default). A
//! commit, protect or decommit that would exceed the cap fails with `ENOMEM`, which the caller
//! sees as [`crate::HostMemError::Host`]. This module only reports the cap, so an embedder can
//! compare it with what it is about to allow its guests.

/// The number of mappings the host allows this process, or `None` where the host has no such
/// limit or does not publish it.
#[must_use]
pub fn host_mapping_limit() -> Option<u64> {
    read_limit()
}

#[cfg(target_os = "linux")]
fn read_limit() -> Option<u64> {
    std::fs::read_to_string("/proc/sys/vm/max_map_count")
        .ok()
        .and_then(|text| parse_limit(&text))
}

#[cfg(not(target_os = "linux"))]
fn read_limit() -> Option<u64> {
    None
}

/// Parses the content of the host's limit file. Zero is not a usable limit.
#[cfg(any(test, target_os = "linux"))]
fn parse_limit(text: &str) -> Option<u64> {
    text.trim().parse().ok().filter(|&limit| limit > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_file_is_one_positive_number() {
        assert_eq!(parse_limit("65530\n"), Some(65_530));
        assert_eq!(parse_limit(" 262144 "), Some(262_144));
        for bad in ["", "0", "-1", "many", "65530 1"] {
            assert_eq!(parse_limit(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_host_reports_a_limit_exactly_where_it_has_one() {
        let limit = host_mapping_limit();
        if cfg!(target_os = "linux") {
            assert!(limit.is_some_and(|n| n > 0), "Linux publishes vm.max_map_count");
        } else {
            assert_eq!(limit, None);
        }
    }
}
