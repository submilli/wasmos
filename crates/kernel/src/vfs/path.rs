//! Lexical POSIX path normalization, parent splitting, joining, ceiling checks, and inode hashing.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;

/// Maximum symlink expansions permitted during a single VFS path resolution (`ELOOP`).
pub const MAX_SYMLINKS: usize = 40;

/// Returns `true` when normalized `norm_path` lies at or beneath `ceiling` (or `ceiling` is `None`).
#[must_use]
pub fn is_within_ceiling(norm_path: &str, ceiling: Option<&str>) -> bool {
    let Some(ceil) = ceiling else {
        return true;
    };
    if ceil == "/" {
        return norm_path.starts_with('/');
    }
    norm_path == ceil
        || (norm_path.starts_with(ceil) && norm_path.as_bytes().get(ceil.len()) == Some(&b'/'))
}

/// Ascends one `..` step from normalized `cur`, refusing to cross above `ceiling` (`EACCES`).
pub fn can_ascend_parent(cur: &str, ceiling: Option<&str>) -> Result<String, Errno> {
    if let Some(ceil) = ceiling {
        if cur == ceil || !is_within_ceiling(cur, Some(ceil)) {
            return Err(Errno::Eacces);
        }
    }
    Ok(split_parent(cur)
        .map(|(p, _)| p.to_string())
        .unwrap_or_else(|| "/".to_string()))
}

/// Tightens an existing symlink ceiling to the deeper/longer of `existing` and `mount_prefix`.
#[must_use]
pub fn tighten_ceiling(existing: Option<&str>, mount_prefix: &str) -> String {
    match existing {
        Some(prev)
            if prev.len() >= mount_prefix.len() && is_within_ceiling(prev, Some(mount_prefix)) =>
        {
            prev.to_string()
        }
        _ => mount_prefix.to_string(),
    }
}

/// Lexically normalizes `path` into an absolute `/`-rooted path without `.` or `..` segments.
#[must_use]
pub fn normalize_lexical(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Splits a normalized path into `(parent_dir, basename)`, returning `None` for `"/"`.
#[must_use]
pub fn split_parent(norm_path: &str) -> Option<(&str, &str)> {
    if norm_path == "/" {
        return None;
    }
    let idx = norm_path.rfind('/')?;
    let base = norm_path.get(idx.saturating_add(1)..)?;
    let parent = if idx == 0 {
        "/"
    } else {
        norm_path.get(..idx)?
    };
    Some((parent, base))
}

/// Joins an already-normalized directory path with a single clean path segment.
#[must_use]
pub fn join_clean(dir: &str, seg: &str) -> String {
    if dir == "/" {
        format!("/{seg}")
    } else {
        format!("{dir}/{seg}")
    }
}

/// `path` with its leading `old` replaced by `new`, when `path` is `old` or lies under it: where
/// a path ends up after `rename(old, new)`. `None` for any other path.
#[must_use]
pub fn rebase_path(path: &str, old: &str, new: &str) -> Option<String> {
    if path == old {
        return Some(new.to_string());
    }
    let rest = path.strip_prefix(old)?.strip_prefix('/')?;
    (old != "/").then(|| join_clean(new, rest))
}

/// Deterministic non-zero 64-bit FNV-1a inode hash for synthetic `/proc` and bind-mount paths.
#[must_use]
pub(crate) fn hash_ino(path: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in path.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

/// Copies `[offset .. offset + max_len]` out of `bytes`, returning an empty `Vec` past EOF.
#[must_use]
pub(crate) fn read_slice_at(bytes: &[u8], offset: u64, max_len: usize) -> Vec<u8> {
    let start = usize::try_from(offset).unwrap_or(bytes.len());
    let avail = bytes.get(start..).unwrap_or(&[]);
    let take = avail.len().min(max_len);
    avail.get(..take).unwrap_or(&[]).to_vec()
}
