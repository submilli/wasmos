//! What riscv64 Linux numbers differently from this ABI (`docs/abi.md` §12.4, §16.3).
//!
//! RISC-V code makes Linux's riscv64 system calls: the `ecall`s of a translated executable
//! (§16) and of RV64 code in executable memory (§12). Both architectures take their UAPI from
//! `asm-generic`, so the numbers, the structures this ABI defines and nearly every constant are
//! the same. The open flags are not: this ABI follows aarch64 (`arch/arm64/include/uapi/asm/
//! fcntl.h`), which renumbers four of them, and riscv64 keeps the generic values. These four are
//! the whole difference; [`open_flags_to_abi`] and [`open_flags_from_abi`] translate it.
//!
//! `struct sigaction` is the other difference a system call can see: riscv64's has no
//! `sa_restorer`. A translated executable converts it itself (§16.3); an `ecall` of RV64 code in
//! a WebAssembly program passes this ABI's (§12.4).

use crate::linux;

/// `O_DIRECT` in `asm-generic/fcntl.h`; this ABI's is [`linux::O_DIRECT`].
pub const O_DIRECT: i32 = 0o40_000;
/// `O_LARGEFILE` in `asm-generic/fcntl.h`; this ABI's is [`linux::O_LARGEFILE`].
pub const O_LARGEFILE: i32 = 0o100_000;
/// `O_DIRECTORY` in `asm-generic/fcntl.h`; this ABI's is [`linux::O_DIRECTORY`].
pub const O_DIRECTORY: i32 = 0o200_000;
/// `O_NOFOLLOW` in `asm-generic/fcntl.h`; this ABI's is [`linux::O_NOFOLLOW`].
pub const O_NOFOLLOW: i32 = 0o400_000;

/// The open flags whose bit differs: riscv64's, then this ABI's. Every other bit, the
/// `__O_TMPFILE` in `O_TMPFILE` included, is the same in both.
pub const OPEN_FLAGS: [(i32, i32); 4] = [
    (O_DIRECT, linux::O_DIRECT),
    (O_LARGEFILE, linux::O_LARGEFILE),
    (O_DIRECTORY, linux::O_DIRECTORY),
    (O_NOFOLLOW, linux::O_NOFOLLOW),
];

/// The bits of the table on one side. Both sides are the same four bits in another order.
const DIFFERING: i32 = O_DIRECT | O_LARGEFILE | O_DIRECTORY | O_NOFOLLOW;

const fn renumber(flags: i32, from_riscv: bool) -> i32 {
    let mut out = flags & !DIFFERING;
    let mut rest: &[(i32, i32)] = &OPEN_FLAGS;
    while let [(riscv, abi), tail @ ..] = rest {
        let (from, to) = if from_riscv { (*riscv, *abi) } else { (*abi, *riscv) };
        if flags & from != 0 {
            out |= to;
        }
        rest = tail;
    }
    out
}

/// riscv64 open flags (`openat`, `openat2`, `fcntl(F_SETFL)`) as this ABI numbers them.
#[must_use]
pub const fn open_flags_to_abi(flags: i32) -> i32 {
    renumber(flags, true)
}

/// Open flags of this ABI (`fcntl(F_GETFL)`) as riscv64 numbers them.
#[must_use]
pub const fn open_flags_from_abi(flags: i32) -> i32 {
    renumber(flags, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_four_flags_trade_places() {
        assert_eq!(open_flags_to_abi(O_DIRECTORY), linux::O_DIRECTORY);
        assert_eq!(open_flags_to_abi(O_NOFOLLOW), linux::O_NOFOLLOW);
        assert_eq!(open_flags_to_abi(O_DIRECT), linux::O_DIRECT);
        assert_eq!(open_flags_to_abi(O_LARGEFILE), linux::O_LARGEFILE);
        // What musl's `open(path, O_RDONLY)` passes is not `O_NOFOLLOW` in this ABI.
        assert_eq!(O_LARGEFILE, linux::O_NOFOLLOW);
        assert_eq!(open_flags_to_abi(O_LARGEFILE) & linux::O_NOFOLLOW, 0);
        for (riscv, abi) in OPEN_FLAGS {
            assert_eq!(open_flags_from_abi(abi), riscv);
        }
    }

    #[test]
    fn every_other_bit_is_left_alone() {
        let same = linux::O_ACCMODE | linux::O_CREAT | linux::O_EXCL | linux::O_NOCTTY
            | linux::O_TRUNC | linux::O_APPEND | linux::O_NONBLOCK | linux::O_DSYNC | linux::FASYNC
            | linux::O_NOATIME | linux::O_CLOEXEC | linux::O_SYNC | linux::O_PATH | 0x4000_0000;
        assert_eq!(same & DIFFERING, 0);
        assert_eq!(open_flags_to_abi(same), same);
        assert_eq!(open_flags_from_abi(same), same);
        // `O_TMPFILE` is `__O_TMPFILE | O_DIRECTORY` on both sides.
        assert_eq!(linux::O_TMPFILE, 0o20_000_000 | linux::O_DIRECTORY);
        assert_eq!(open_flags_to_abi(0o20_000_000 | O_DIRECTORY), linux::O_TMPFILE);
        assert_eq!(open_flags_to_abi(-1), -1);
    }

    #[test]
    fn a_round_trip_gives_back_every_combination() {
        for bits in 0..16_u32 {
            let chosen = |i: u32| 1_u32.checked_shl(i).is_some_and(|bit| bits & bit != 0);
            let pick = |side: fn((i32, i32)) -> i32| {
                (0_u32..)
                    .zip(OPEN_FLAGS)
                    .filter(|&(i, _)| chosen(i))
                    .fold(linux::O_RDWR | linux::O_CLOEXEC, |acc, (_, pair)| acc | side(pair))
            };
            let (riscv, abi) = (pick(|p| p.0), pick(|p| p.1));
            assert_eq!(open_flags_to_abi(riscv), abi, "{riscv:#o}");
            assert_eq!(open_flags_from_abi(abi), riscv, "{abi:#o}");
            assert_eq!(open_flags_from_abi(open_flags_to_abi(riscv)), riscv);
        }
    }
}
