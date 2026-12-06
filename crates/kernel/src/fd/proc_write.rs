//! Writes to the file an open `VfsFile` description names. A `/proc` file a write changes
//! (`ProcFs::tunable`) sets state of the process it belongs to; any other path goes to the VFS.
//! Every write path (`write`, `writev`, `pwrite*`, `sendfile`, `copy_file_range`)
//! comes through here, so none of them knows about `/proc`.

use wasmos_abi::Errno;
use wasmos_abi::wire::inotify::IN_MODIFY;

use crate::state::KernelState;
use crate::vfs::{ProcFs, ProcTunable, parse_oom_score_adj};

impl KernelState {
    /// Writes `data` at `offset` (at the end with `append`) to the file at `norm_path`, and
    /// returns the bytes written and the offset after them.
    pub fn write_file_at(&mut self, norm_path: &str, offset: u64, data: &[u8], append: bool) -> Result<(usize, u64), Errno> {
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
