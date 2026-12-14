//! Writes to the file an open `VfsFile` description names. Overlay/tmpfs descriptions write
//! directly to their [`crate::vfs::Ino`]; a `/proc` file a write changes (`ProcFs::tunable`) sets
//! state of the process it belongs to; any other path goes to the VFS.

use wasmos_abi::Errno;
use wasmos_abi::wire::inotify::IN_MODIFY;

use super::VfsFileTarget;
use crate::state::KernelState;
use crate::vfs::{ProcFs, ProcTunable, parse_oom_score_adj};

impl KernelState {
    /// Writes `data` at `offset` (at the end with `append`) to an open [`VfsFileTarget`], for
    /// the calling process: of a file of the overlay, only what its `RLIMIT_FSIZE` leaves
    /// (`rlimit_enforce.rs`), so the count returned can be less than `data`.
    pub fn write_target_at(
        &mut self,
        target: &VfsFileTarget,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, u64), Errno> {
        match target {
            VfsFileTarget::Inode { ino, dentry } => {
                let pos = if append { self.vfs.inode_len(*ino).unwrap_or(offset) } else { offset };
                let room = self.fsize_room(pos, u64::try_from(data.len()).unwrap_or(u64::MAX))?;
                let data = data.get(..usize::try_from(room).unwrap_or(usize::MAX)).unwrap_or(data);
                let res = self.vfs.write_inode_at(*ino, offset, data, append);
                if res.as_ref().is_ok_and(|&(n, _)| n > 0) {
                    self.fsn_inode_event(*ino, *dentry, IN_MODIFY);
                }
                res
            }
            VfsFileTarget::Path(norm_path) => self.write_file_at(norm_path, offset, data, append),
        }
    }

    /// Writes `data` at `offset` (at the end with `append`) to the file at `norm_path`, and
    /// returns the bytes written and the offset after them.
    pub fn write_file_at(
        &mut self,
        norm_path: &str,
        offset: u64,
        data: &[u8],
        append: bool,
    ) -> Result<(usize, u64), Errno> {
        if ProcFs::is_sys_tunable(norm_path) {
            if data.is_empty() {
                return Ok((0, offset));
            }
            // Shells like bash's `echo` flush the value and trailing newline in two `write` calls.
            if offset == 0 || !data.iter().all(u8::is_ascii_whitespace) {
                self.uts.set_machine_bytes(data)?;
            }
            let end = offset.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            return Ok((data.len(), end));
        }
        let Some((pid, tunable)) = ProcFs::tunable(norm_path) else {
            let res = self.vfs.write_at(norm_path, offset, data, append);
            if res.as_ref().is_ok_and(|&(n, _)| n > 0) {
                self.fsn_event(norm_path, IN_MODIFY);
            }
            return res;
        };
        if data.is_empty() {
            return Ok((0, offset));
        }
        // Linux parses the value before it looks for the process.
        let value = match tunable {
            ProcTunable::OomScoreAdj => parse_oom_score_adj(data)?,
        };
        let p = self.processes.get_mut(&pid).ok_or(Errno::Esrch)?;
        match tunable {
            ProcTunable::OomScoreAdj => p.oom_score_adj = value,
        }
        let end = offset.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        Ok((data.len(), end))
    }
}
