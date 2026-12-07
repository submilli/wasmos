//! Test-only access to raw pages that reports a protection failure instead of faulting.
//!
//! Tests compare [`host_access`] against the permission table, so a mismatch between what the
//! table records and what the host enforces is caught directly, and they read and write page
//! content through [`peek`] and [`poke`] without needing `unsafe` of their own.

use std::ptr::NonNull;

use crate::access::Access;

/// The access the host really grants to the byte at `ptr`. Leaves the content unchanged.
pub(crate) fn host_access(ptr: NonNull<u8>) -> Access {
    match peek(ptr) {
        None => Access::None,
        Some(byte) if poke(ptr, byte) => Access::ReadWrite,
        Some(_) => Access::Read,
    }
}

#[cfg(unix)]
mod imp {
    use std::ptr::NonNull;

    /// A pipe: the kernel copies bytes in and out of user memory on our behalf and returns
    /// `EFAULT`, rather than raising a signal, when the page does not allow it.
    struct Pipe {
        rd: libc::c_int,
        wr: libc::c_int,
    }

    impl Pipe {
        fn new() -> Self {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` is a valid array of two descriptors for `pipe` to fill in.
            let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
            assert_eq!(rc, 0, "pipe failed");
            let [rd, wr] = fds;
            Self { rd, wr }
        }

        /// Copies one byte from `src` into the pipe. `false` when `src` is unreadable.
        fn push_from(&self, src: *const u8) -> bool {
            // SAFETY: `wr` is an open pipe. An inaccessible `src` makes `write` fail with
            // `EFAULT`; it is never dereferenced in user space.
            let n = unsafe { libc::write(self.wr, src.cast(), 1) };
            n == 1
        }

        /// Copies one byte from the pipe into `dst`. `false` when `dst` is unwritable.
        fn pop_into(&self, dst: *mut u8) -> bool {
            // SAFETY: `rd` is an open pipe holding a byte. An unwritable `dst` makes `read`
            // fail with `EFAULT`; it is never dereferenced in user space.
            let n = unsafe { libc::read(self.rd, dst.cast(), 1) };
            n == 1
        }
    }

    impl Drop for Pipe {
        fn drop(&mut self) {
            // SAFETY: `rd` is a descriptor this pipe opened and closes once.
            unsafe { libc::close(self.rd) };
            // SAFETY: `wr` is a descriptor this pipe opened and closes once.
            unsafe { libc::close(self.wr) };
        }
    }

    pub(super) fn peek(ptr: NonNull<u8>) -> Option<u8> {
        let pipe = Pipe::new();
        let mut byte = 0_u8;
        (pipe.push_from(ptr.as_ptr()) && pipe.pop_into(&mut byte)).then_some(byte)
    }

    pub(super) fn poke(ptr: NonNull<u8>, byte: u8) -> bool {
        let pipe = Pipe::new();
        pipe.push_from(&byte) && pipe.pop_into(ptr.as_ptr())
    }
}

#[cfg(windows)]
mod imp {
    use std::ptr::NonNull;

    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_READONLY, PAGE_READWRITE, VirtualQuery,
    };

    /// `(readable, writable)` for the page holding `ptr`, as the system reports it.
    fn query(ptr: NonNull<u8>) -> (bool, bool) {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        let size = size_of::<MEMORY_BASIC_INFORMATION>();
        // SAFETY: `info` is a valid, writable buffer of the size passed.
        let got = unsafe { VirtualQuery(ptr.as_ptr().cast(), &mut info, size) };
        assert_ne!(got, 0, "VirtualQuery failed");
        let committed = info.State == MEM_COMMIT;
        let writable = committed && info.Protect == PAGE_READWRITE;
        (writable || (committed && info.Protect == PAGE_READONLY), writable)
    }

    pub(super) fn peek(ptr: NonNull<u8>) -> Option<u8> {
        let (readable, _) = query(ptr);
        // SAFETY: the system just reported the page as committed and readable, and tests do
        // not change protections concurrently with a probe of the same page.
        readable.then(|| unsafe { ptr.as_ptr().read_volatile() })
    }

    pub(super) fn poke(ptr: NonNull<u8>, byte: u8) -> bool {
        let (_, writable) = query(ptr);
        if writable {
            // SAFETY: the system just reported the page as committed and writable, and tests
            // do not change protections concurrently with a probe of the same page.
            unsafe { ptr.as_ptr().write_volatile(byte) };
        }
        writable
    }
}

/// The byte at `ptr`, or `None` when the host does not allow reading it.
pub(crate) fn peek(ptr: NonNull<u8>) -> Option<u8> {
    imp::peek(ptr)
}

/// Writes `byte` at `ptr`. `false`, writing nothing, when the host does not allow it.
pub(crate) fn poke(ptr: NonNull<u8>, byte: u8) -> bool {
    imp::poke(ptr, byte)
}

/// Returns `(st_size, is_unlinked, has_fd_cloexec)` for an open Unix descriptor in tests.
#[cfg(unix)]
pub(crate) fn shm_fd_info(fd: libc::c_int) -> (u64, bool, bool) {
    // SAFETY: `stat` is a plain C struct; all-zero is valid prior to `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open descriptor owned by the live `SharedObject` under test, and `st`
    // is writable.
    let rc = unsafe { libc::fstat(fd, &mut st) };
    assert_eq!(rc, 0, "fstat on shared object fd failed");
    // SAFETY: `F_GETFD` reads descriptor flags without extra arguments.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0, "fcntl(F_GETFD) failed");
    let size = u64::try_from(st.st_size).unwrap_or(0);
    let unlinked = st.st_nlink == 0;
    let cloexec = (flags & libc::FD_CLOEXEC) != 0;
    (size, unlinked, cloexec)
}
