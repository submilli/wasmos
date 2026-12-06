//! `/dev/pts/<n>` nodes of the open pseudo-terminal pairs (`tty/pty.rs`). The kernel adds a
//! node when `/dev/ptmx` creates pair `n` and removes it when the master closes. `/dev/pts/0`
//! is the session console, a static `DevFs` node, and is never one of these.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use wasmos_abi::linux::{DT_CHR, S_IFCHR};
use wasmos_abi::wire::{DirEntry, KStat};

const PTS_DIR: &str = "/dev/pts/";
/// Major number of Unix98 pty slaves (`UNIX98_PTY_SLAVE_MAJOR`).
const PTS_MAJOR: u64 = 136;
/// Inode numbers of the nodes start here, clear of the static `/dev` nodes.
const PTS_INO_BASE: u64 = 0x10_0000;
const PTS_MTIME: i64 = 1_700_000_000;

/// `st_rdev` of `/dev/pts/<idx>`, encoded as Linux's `new_encode_dev`.
#[must_use]
pub fn pts_rdev(idx: u32) -> u64 {
    let minor = u64::from(idx);
    (minor & 0xff) | (PTS_MAJOR << 8) | (minor & !0xff).wrapping_shl(12)
}

/// `st_ino` of `/dev/pts/<idx>`.
#[must_use]
pub fn pts_ino(idx: u32) -> u64 {
    PTS_INO_BASE.saturating_add(u64::from(idx))
}

/// What `stat` reports for `/dev/pts/<idx>`, and `fstat` for a description of that slave.
#[must_use]
pub fn pts_stat(idx: u32) -> KStat {
    KStat::synthetic(pts_ino(idx), S_IFCHR | 0o620, 0, pts_rdev(idx), PTS_MTIME)
}

/// The set of live `/dev/pts/<n>` nodes.
#[derive(Clone, Debug, Default)]
pub struct DevPts {
    live: BTreeSet<u32>,
}

impl DevPts {
    pub fn add(&mut self, idx: u32) {
        self.live.insert(idx);
    }

    pub fn remove(&mut self, idx: u32) {
        self.live.remove(&idx);
    }

    /// The index of `norm_path` if it names a live node.
    #[must_use]
    pub fn slave_index(&self, norm_path: &str) -> Option<u32> {
        let rest = norm_path.strip_prefix(PTS_DIR)?;
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) || rest.starts_with('0') {
            return None;
        }
        let idx = rest.parse::<u32>().ok()?;
        self.live.contains(&idx).then_some(idx)
    }

    /// Directory entries of the live nodes.
    pub fn entries(&self) -> impl Iterator<Item = DirEntry> + '_ {
        self.live.iter().map(|&idx| DirEntry { ino: pts_ino(idx), dtype: DT_CHR, name: idx.to_string() })
    }
}
