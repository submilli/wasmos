//! [`HostProbe`]: a [`MemHostFs`] that records every operation made on it through a mount,
//! and can hold one up or make it fail. For tests of what the kernel asks of the host and
//! when: that an operation runs off the kernel lock, runs once, or does not run at all.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use wasmos_abi::Errno;

use super::host_fs::HostDir;
use super::host_hook::{HostOp, hooked_at};
use super::mem_host_fs::MemHostFs;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Holds up the operations it was armed for ([`HostProbe::hold`]) until it is released.
#[derive(Debug, Default)]
pub struct Gate {
    entered: AtomicBool,
    released: Mutex<bool>,
    cvar: Condvar,
}

impl Gate {
    /// Whether an operation has reached the gate.
    pub fn entered(&self) -> bool {
        self.entered.load(Ordering::Acquire)
    }

    /// Lets through the operations waiting at the gate and every later one.
    pub fn release(&self) {
        *locked(&self.released) = true;
        self.cvar.notify_all();
    }

    fn pass(&self) {
        self.entered.store(true, Ordering::Release);
        let mut released = locked(&self.released);
        while !*released {
            released = self.cvar.wait(released).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

type Matcher = Box<dyn Fn(HostOp, &str) -> bool + Send + Sync>;
type Action = Box<dyn Fn(&MemHostFs, &str) + Send + Sync>;

/// A [`MemHostFs`] and what was done to it. Paths are relative to the filesystem's root,
/// `""` for the root itself.
pub struct HostProbe {
    fs: Arc<MemHostFs>,
    log: Mutex<Vec<(HostOp, String)>>,
    gates: Mutex<Vec<(Matcher, Arc<Gate>)>>,
    failures: Mutex<Vec<(Matcher, Errno)>>,
    actions: Mutex<Vec<(Matcher, Action)>>,
}

impl std::fmt::Debug for HostProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HostProbe({} operations)", self.calls())
    }
}

impl HostProbe {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            fs: MemHostFs::new(),
            log: Mutex::default(),
            gates: Mutex::default(),
            failures: Mutex::default(),
            actions: Mutex::default(),
        })
    }

    /// The filesystem, to put files in and to look at what the guest left.
    #[must_use]
    pub const fn fs(&self) -> &Arc<MemHostFs> {
        &self.fs
    }

    /// The root directory, probed: mount this.
    #[must_use]
    pub fn root(self: &Arc<Self>) -> Arc<dyn HostDir> {
        self.wrap(self.fs.root(), "")
    }

    /// The directory at `path`, probed, to mount a subtree.
    pub fn dir(self: &Arc<Self>, path: &str) -> Result<Arc<dyn HostDir>, Errno> {
        Ok(self.wrap(self.fs.dir(path)?, path.trim_matches('/')))
    }

    fn wrap(self: &Arc<Self>, dir: Arc<dyn HostDir>, path: &str) -> Arc<dyn HostDir> {
        let probe = Arc::clone(self);
        hooked_at(dir, path, Arc::new(move |op, path| probe.on(op, path)))
    }

    fn on(&self, op: HostOp, path: &str) -> Result<(), Errno> {
        locked(&self.log).push((op, path.to_string()));
        let waiting: Vec<Arc<Gate>> = locked(&self.gates)
            .iter()
            .filter(|(matches, _)| matches(op, path))
            .map(|(_, gate)| Arc::clone(gate))
            .collect();
        for gate in waiting {
            gate.pass();
        }
        let failure = locked(&self.failures).iter().find(|(m, _)| m(op, path)).map(|(_, e)| *e);
        if let Some(errno) = failure {
            return Err(errno);
        }
        for (_, action) in locked(&self.actions).iter().filter(|(m, _)| m(op, path)) {
            action(&self.fs, path);
        }
        Ok(())
    }

    /// How many operations were made.
    #[must_use]
    pub fn calls(&self) -> usize {
        locked(&self.log).len()
    }

    /// How many of the operations made match.
    pub fn count(&self, matches: impl Fn(HostOp, &str) -> bool) -> usize {
        locked(&self.log).iter().filter(|(op, path)| matches(*op, path)).count()
    }

    /// Every operation made, in order, with the path of what it was made on.
    #[must_use]
    pub fn log(&self) -> Vec<(HostOp, String)> {
        locked(&self.log).clone()
    }

    /// Holds every matching operation, from now on, at the gate returned.
    pub fn hold(&self, matches: impl Fn(HostOp, &str) -> bool + Send + Sync + 'static) -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        locked(&self.gates).push((Box::new(matches), Arc::clone(&gate)));
        gate
    }

    /// Makes every matching operation, from now on, fail with `errno` instead of running.
    pub fn fail(&self, matches: impl Fn(HostOp, &str) -> bool + Send + Sync + 'static, errno: Errno) {
        locked(&self.failures).push((Box::new(matches), errno));
    }

    /// Runs `action` on the filesystem right before every matching operation, from now on:
    /// what another process of the host does to a file at the worst moment. The action must
    /// not go through a mount of this probe.
    pub fn before(
        &self,
        matches: impl Fn(HostOp, &str) -> bool + Send + Sync + 'static,
        action: impl Fn(&MemHostFs, &str) + Send + Sync + 'static,
    ) {
        locked(&self.actions).push((Box::new(matches), Box::new(action)));
    }

    /// Forgets every gate, releasing what waits at one, every failure and every action.
    pub fn reset(&self) {
        for (_, gate) in locked(&self.gates).drain(..) {
            gate.release();
        }
        locked(&self.failures).clear();
        locked(&self.actions).clear();
    }
}
