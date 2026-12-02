//! The `fork` protocol of an instrumented `_start`, for hand-built test programs
//! (`docs/abi.md` section 8).

use super::{WasmProg, kernel_block, push_uleb};

impl WasmProg {
    /// Emits "run `setup`, then `fork`" and returns the local that holds `fork`'s result once
    /// `_start` has been rewound: the child's pid in the parent and 0 in the child.
    ///
    /// The program must be built `with_kernel_block()` and the `FORK_INSTRUMENTED` flag.
    /// `_start` is entered twice, so nothing `setup` leaves in a local survives: what the code
    /// after the fork needs has to be stored in memory.
    pub fn fork_after(&mut self, setup: impl FnOnce(&mut Self)) -> u32 {
        let f_fork = self.import_sys("SYS_fork");
        let fork_res = self.local_i64();
        // if kernel_block.state == REWINDING { fork_res = kernel_block.fork_result; state = 0 }
        self.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
        self.i32_const(2);
        self.raw(&[0x46, 0x04, 0x40, 0x23, 0x00, 0x29, 0x03]);
        let mut offset = Vec::new();
        push_uleb(&mut offset, kernel_block::FORK_RESULT_OFFSET);
        self.raw(&offset);
        self.local_set(fork_res);
        self.raw(&[0x23, 0x00]);
        self.i32_const(0);
        self.raw(&[0x36, 0x02, 0x00]);
        // else { setup; fork(); return }
        self.raw(&[0x05]);
        setup(self);
        let mut call_fork = vec![0x10];
        push_uleb(&mut call_fork, u64::from(f_fork));
        self.raw(&call_fork);
        self.drop_top();
        self.raw(&[0x0f, 0x0b]);
        fork_res
    }

    /// Emits `if fork_res == 0 { child; exit_group(0) }`: what the forked child does. A child
    /// that survives `child` exits with status 0.
    pub fn in_child(&mut self, fork_res: u32, child: impl FnOnce(&mut Self)) {
        self.local_get(fork_res);
        self.raw(&[0x50, 0x04, 0x40]);
        child(self);
        self.exit_group(0);
        self.raw(&[0x0b]);
    }
}
