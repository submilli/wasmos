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
pub trait Bus {
    /// Reads instruction bytes into `buf`. Needs execute permission.
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault>;

    /// Reads data into `buf`. Needs read permission.
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault>;

    /// Writes `bytes`. Needs write permission.
    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault>;

    /// The monotonic clock in nanoseconds: what the counter CSRs read
    /// (`decode::COUNTER_CSRS`).
    fn time(&mut self) -> u64;
}
