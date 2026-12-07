//! Optional [`WasmOs`] settings: the host providers a run uses in place of the real host, and
//! the built-in init (`wasmos run --init`; `docs/arch.md` §12.4).

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_kernel::clock::Clock;
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::net::HostNetProvider;
use wasmos_kernel::vfs::HostFs;

use crate::os::WasmOs;

impl WasmOs {
    /// Override the entropy provider (`getrandom`, `/dev/urandom`, `/dev/random`, `AT_RANDOM`).
    #[must_use]
    pub fn with_entropy(mut self, entropy: Arc<dyn Entropy>) -> Self {
        self.entropy = entropy;
        self
    }

    /// Override the clock provider used for guest clocks and sleep timers.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Override the host filesystem backend used for sandboxed bind mounts.
    #[must_use]
    pub fn with_host_fs(mut self, host_fs: Arc<dyn HostFs>) -> Self {
        self.host_fs = host_fs;
        self
    }

    /// Override the host network provider used for outbound/inbound host TCP and UDP sockets.
    #[must_use]
    pub fn with_host_net(mut self, host_net: Arc<dyn HostNetProvider>) -> Self {
        self.host_net = host_net;
        self
    }

    /// Runs each command under the built-in init, as `docker run --init` does with tini: PID 1
    /// is a process of the kernel's own with no image and no threads, the command runs as its
    /// child, PID 2, and init reaps every orphan it adopts and passes the signals sent to it on
    /// to PID 2. The run still ends when the command exits, with its status as the outcome.
    #[must_use]
    pub const fn with_init(mut self, init: bool) -> Self {
        self.init = init;
        self
    }

    /// Whether commands run under the built-in init.
    #[must_use]
    pub const fn builtin_init(&self) -> bool {
        self.init
    }
}
