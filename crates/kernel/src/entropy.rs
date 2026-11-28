//! Pluggable entropy providers for guest randomness (`getrandom`, `/dev/urandom`,
//! `/dev/random`, and `AT_RANDOM`).

use std::sync::Mutex;

use wasmos_abi::Errno;

/// Source of random bytes for an OS instance.
///
/// Production OS instances default to [`HostEntropy`], backed by the host
/// CSPRNG. Tests can inject [`DeterministicEntropy`] (or any custom
/// implementation) for reproducible runs.
pub trait Entropy: Send + Sync {
    /// Fill `dest` completely with random bytes.
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno>;
}

/// Host CSPRNG entropy provider backed by `getrandom`.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostEntropy;

impl Entropy for HostEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if dest.is_empty() {
            return Ok(());
        }
        getrandom::fill(dest).map_err(|_| Errno::Eio)
    }
}

#[derive(Debug)]
struct DeterministicState {
    state: u64,
    buf: [u8; 8],
    pos: usize,
}

/// Deterministic, stream-consistent PRNG (SplitMix64) for reproducible tests.
#[derive(Debug)]
pub struct DeterministicEntropy {
    inner: Mutex<DeterministicState>,
}

impl DeterministicEntropy {
    /// Create a deterministic entropy stream seeded with `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            inner: Mutex::new(DeterministicState {
                state: seed,
                buf: [0; 8],
                pos: 8,
            }),
        }
    }
}

const fn next_splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl Entropy for DeterministicEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        let mut guard = self.inner.lock().map_err(|_| Errno::Eio)?;
        for out in dest.iter_mut() {
            if let Some(&b) = guard.buf.get(guard.pos) {
                *out = b;
                guard.pos = guard.pos.saturating_add(1);
            } else {
                let block = next_splitmix64(&mut guard.state).to_le_bytes();
                guard.buf = block;
                *out = block.first().copied().unwrap_or(0);
                guard.pos = 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{DeterministicEntropy, Entropy, HostEntropy};

    #[test]
    fn host_entropy_returns_different_bytes_across_calls() {
        let provider = HostEntropy;
        let mut a = [0_u8; 32];
        let mut b = [0_u8; 32];
        assert_eq!(provider.fill_bytes(&mut a), Ok(()));
        assert_eq!(provider.fill_bytes(&mut b), Ok(()));
        assert_ne!(a, b);
        assert_eq!(provider.fill_bytes(&mut []), Ok(()));
    }

    #[test]
    fn deterministic_entropy_is_reproducible_and_chunk_invariant() {
        let one_shot = DeterministicEntropy::new(0);
        let mut whole = [0_u8; 24];
        assert_eq!(one_shot.fill_bytes(&mut whole), Ok(()));

        // Pinned SplitMix64(0) output (little-endian words):
        // word 0 = 0xe220_a839_7b1d_cdaf
        // word 1 = 0x6e78_9e6a_a1b9_65f4
        // word 2 = 0x06c4_5d18_8009_454f
        let expected: [u8; 24] = [
            0xaf, 0xcd, 0x1d, 0x7b, 0x39, 0xa8, 0x20, 0xe2,
            0xf4, 0x65, 0xb9, 0xa1, 0x6a, 0x9e, 0x78, 0x6e,
            0x4f, 0x45, 0x09, 0x80, 0x18, 0x5d, 0xc4, 0x06,
        ];
        assert_eq!(whole, expected);

        let chunked = DeterministicEntropy::new(0);
        let mut c1 = [0_u8; 3];
        let mut c2 = [0_u8; 5];
        let mut c3 = [0_u8; 16];
        assert_eq!(chunked.fill_bytes(&mut c1), Ok(()));
        assert_eq!(chunked.fill_bytes(&mut c2), Ok(()));
        assert_eq!(chunked.fill_bytes(&mut c3), Ok(()));

        let mut combined = Vec::new();
        combined.extend_from_slice(&c1);
        combined.extend_from_slice(&c2);
        combined.extend_from_slice(&c3);
        assert_eq!(combined.as_slice(), expected.as_slice());
    }
}
