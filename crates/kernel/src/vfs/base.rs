//! Immutable `Arc`-sharable base rootfs image (`BaseImage`, `BaseEntry`).
//!
//! Archive unpacking (`.tar`, `.tar.gz`, `.tar.zst`, and OCI whiteouts) lives in `wasmos-oci`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use super::path::normalize_lexical;

const DEFAULT_MTIME: i64 = 1_700_000_000;

/// Immutable base rootfs image (`Arc`-sharable across multiple VMs).
#[derive(Clone, Debug, Default)]
pub struct BaseImage {
    entries: BTreeMap<String, BaseEntry>,
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub workdir: String,
}

/// Single filesystem entry stored in a [`BaseImage`].
#[derive(Clone, Debug)]
pub enum BaseEntry {
    Dir {
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: i64,
    },
    File {
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: i64,
        data: Arc<[u8]>,
    },
    Symlink {
        target: String,
        mtime: i64,
    },
}

impl BaseImage {
    #[must_use]
    pub fn new() -> Self {
        let mut img = Self {
            entries: BTreeMap::new(),
            env: vec![
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
                "HOME=/root".to_string(),
                "TERM=xterm-256color".to_string(),
            ],
            entrypoint: Vec::new(),
            cmd: vec!["/bin/sh".to_string()],
            workdir: "/".to_string(),
        };
        img.ensure_default_skeleton();
        img
    }

    #[must_use]
    pub fn from_parts(
        entries: BTreeMap<String, BaseEntry>,
        env: Vec<String>,
        entrypoint: Vec<String>,
        cmd: Vec<String>,
        workdir: String,
    ) -> Self {
        let mut img = Self {
            entries,
            env,
            entrypoint,
            cmd,
            workdir,
        };
        img.ensure_default_skeleton();
        img
    }

    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Approximate in-memory size of this base image in bytes (entry payloads, paths, targets,
    /// and per-entry map overhead), used to bound in-memory image caches.
    #[must_use]
    pub fn estimated_bytes(&self) -> u64 {
        const ENTRY_OVERHEAD: u64 = 96;
        let mut total = 0_u64;
        for (path, entry) in &self.entries {
            total = total
                .saturating_add(ENTRY_OVERHEAD)
                .saturating_add(u64::try_from(path.len()).unwrap_or(0));
            match entry {
                BaseEntry::Dir { .. } => {}
                BaseEntry::File { data, .. } => {
                    total = total.saturating_add(u64::try_from(data.len()).unwrap_or(0));
                }
                BaseEntry::Symlink { target, .. } => {
                    total = total.saturating_add(u64::try_from(target.len()).unwrap_or(0));
                }
            }
        }
        total
    }

    pub fn ensure_default_skeleton(&mut self) {
        for dir in [
            "/",
            "/bin",
            "/sbin",
            "/usr",
            "/usr/bin",
            "/usr/sbin",
            "/etc",
            "/root",
            "/tmp",
            "/var",
            "/dev",
            "/proc",
            "/sys",
        ] {
            self.entries.entry(dir.to_string()).or_insert(BaseEntry::Dir {
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: DEFAULT_MTIME,
            });
        }
    }

    pub fn insert_dir(&mut self, path: &str, mode: u32) {
        let norm = normalize_lexical(path);
        self.ensure_parent_dirs(&norm);
        self.entries.insert(
            norm,
            BaseEntry::Dir {
                mode: mode & 0o7777,
                uid: 0,
                gid: 0,
                mtime: DEFAULT_MTIME,
            },
        );
    }

    pub fn insert_file(&mut self, path: &str, mode: u32, data: impl Into<Arc<[u8]>>) {
        let norm = normalize_lexical(path);
        self.ensure_parent_dirs(&norm);
        self.entries.insert(
            norm,
            BaseEntry::File {
                mode: mode & 0o7777,
                uid: 0,
                gid: u32::default(),
                mtime: DEFAULT_MTIME,
                data: data.into(),
            },
        );
    }

    pub fn insert_symlink(&mut self, path: &str, target: &str) {
        let norm = normalize_lexical(path);
        self.ensure_parent_dirs(&norm);
        self.entries.insert(
            norm,
            BaseEntry::Symlink {
                target: target.to_string(),
                mtime: DEFAULT_MTIME,
            },
        );
    }

    #[must_use]
    pub fn entry(&self, path: &str) -> Option<&BaseEntry> {
        let norm = normalize_lexical(path);
        self.entries.get(&norm)
    }

    pub fn put_entry(&mut self, path: &str, entry: BaseEntry) {
        let norm = normalize_lexical(path);
        self.ensure_parent_dirs(&norm);
        self.entries.insert(norm, entry);
    }

    pub fn remove_subtree(&mut self, path: &str) {
        let victim = normalize_lexical(path);
        let victim_prefix = format!("{victim}/");
        let to_remove: Vec<String> = self
            .entries
            .keys()
            .filter(|k| *k == &victim || k.starts_with(&victim_prefix))
            .cloned()
            .collect();
        for k in to_remove {
            self.entries.remove(&k);
        }
    }

    pub fn clear_dir_children(&mut self, dir: &str) {
        let parent = normalize_lexical(dir);
        let prefix = if parent == "/" {
            "/".to_string()
        } else {
            format!("{parent}/")
        };
        let to_remove: Vec<String> = self
            .entries
            .keys()
            .filter(|k| *k != &parent && k.starts_with(&prefix))
            .cloned()
            .collect();
        for k in to_remove {
            self.entries.remove(&k);
        }
    }

    /// Iterates `(normalized_path, entry)` pairs in lexical order for `OverlayTmpFs` seeding.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &BaseEntry)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Reads shared bytes of a regular file at `path`, if present.
    #[must_use]
    pub fn read_file(&self, path: &str) -> Option<&[u8]> {
        match self.entry(path)? {
            BaseEntry::File { data, .. } => Some(data),
            BaseEntry::Dir { .. } | BaseEntry::Symlink { .. } => None,
        }
    }

    /// Lists direct child entry names under `dir`, if `dir` is a directory in the base image.
    #[must_use]
    pub fn list_dir(&self, dir: &str) -> Option<Vec<&str>> {
        let norm = normalize_lexical(dir);
        if !matches!(self.entries.get(&norm), Some(BaseEntry::Dir { .. })) {
            return None;
        }
        let prefix = if norm == "/" {
            "/".to_string()
        } else {
            format!("{norm}/")
        };
        let children = self
            .entries
            .keys()
            .filter_map(|k| {
                if k == &norm {
                    return None;
                }
                let rest = k.strip_prefix(&prefix)?;
                (!rest.is_empty() && !rest.contains('/')).then_some(rest)
            })
            .collect();
        Some(children)
    }

    fn ensure_parent_dirs(&mut self, norm_path: &str) {
        let mut cur = String::new();
        for seg in norm_path.split('/').filter(|s| !s.is_empty()) {
            if !cur.is_empty() {
                self.entries.entry(cur.clone()).or_insert(BaseEntry::Dir {
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: DEFAULT_MTIME,
                });
            }
            cur.push('/');
            cur.push_str(seg);
        }
    }
}
