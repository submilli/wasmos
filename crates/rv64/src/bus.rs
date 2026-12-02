//! The memory the interpreter runs against.

/// An access that was not allowed, with the first address it was refused at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusFault {
    pub addr: u64,
}

/// Guest memory, as the interpreter sees it. Every access is little-endian bytes at a guest
/// address; the implementation decides what is mapped and with which permissions.
///
/// An access may have any alignment and may cross a page boundary. It either completes or
/// fails as a whole: a refused `store` leaves memory unchanged.
///
/// Other threads may use the same memory at the same time. A `load` or `store` of 4 or 8 bytes
/// at an address that is a multiple of its size must then be single-copy atomic, as RISC-V
/// requires of aligned accesses: another thread sees all of it or none of it.
pub trait Bus {
    /// Reads instruction bytes into `buf`. Needs execute permission.
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault>;

    /// Reads data into `buf`. Needs read permission.
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault>;

    /// Writes `bytes`. Needs write permission.
    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault>;

    /// One atomic step: if the bytes at `addr` equal `old`, replaces them with `new` and returns
    /// `true`; if not, copies what is there into `old`, writes nothing, and returns `false`.
    ///
    /// `old` and `new` are 4 or 8 bytes long, the same length, and `addr` is a multiple of
    /// that length. Needs read and write permission, whether or not the comparison succeeds;
    /// without them memory is unchanged. `sc` and every `amo*` are built on this alone.
    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault>;

    /// The monotonic clock in nanoseconds: what the counter CSRs read
    /// (`decode::COUNTER_CSRS`).
    fn time(&mut self) -> u64;
}
