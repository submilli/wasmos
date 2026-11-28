//! `linux.SYS_spawn` argument and file-action ABI structures (`docs/abi.md` §9).

use crate::Errno;

pub const POSIX_SPAWN_RESETIDS: u64 = 1;
pub const POSIX_SPAWN_SETPGROUP: u64 = 2;
pub const POSIX_SPAWN_SETSIGDEF: u64 = 4;
pub const POSIX_SPAWN_SETSIGMASK: u64 = 8;
pub const POSIX_SPAWN_USEVFORK: u64 = 64;
pub const POSIX_SPAWN_SETSID: u64 = 128;

pub const POSIX_SPAWN_KNOWN_FLAGS: u64 = POSIX_SPAWN_RESETIDS
    | POSIX_SPAWN_SETPGROUP
    | POSIX_SPAWN_SETSIGDEF
    | POSIX_SPAWN_SETSIGMASK
    | POSIX_SPAWN_USEVFORK
    | POSIX_SPAWN_SETSID;

pub const SPAWN_ACTION_CLOSE: u32 = 1;
pub const SPAWN_ACTION_DUP2: u32 = 2;
pub const SPAWN_ACTION_OPEN: u32 = 3;
pub const SPAWN_ACTION_CHDIR: u32 = 4;
pub const SPAWN_ACTION_FCHDIR: u32 = 5;

/// `struct submilli_spawn_args` (56 bytes, `docs/abi.md` §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnArgs {
    pub size: u64,
    pub flags: u64,
    pub actions: u64,
    pub actions_len: u64,
    pub sigmask: u64,
    pub sigdefault: u64,
    pub pgroup: i32,
}

impl Default for SpawnArgs {
    fn default() -> Self {
        Self {
            size: Self::BYTES as u64,
            flags: 0,
            actions: 0,
            actions_len: 0,
            sigmask: 0,
            sigdefault: 0,
            pgroup: 0,
        }
    }
}

impl SpawnArgs {
    pub const BYTES: usize = 56;
    pub const SIZE_OFFSET: usize = 0;
    pub const FLAGS_OFFSET: usize = 8;
    pub const ACTIONS_OFFSET: usize = 16;
    pub const ACTIONS_LEN_OFFSET: usize = 24;
    pub const SIGMASK_OFFSET: usize = 32;
    pub const SIGDEFAULT_OFFSET: usize = 40;
    pub const PGROUP_OFFSET: usize = 48;
    pub const RESERVED_OFFSET: usize = 52;

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_u64_le(&mut out, Self::SIZE_OFFSET, self.size);
        write_u64_le(&mut out, Self::FLAGS_OFFSET, self.flags);
        write_u64_le(&mut out, Self::ACTIONS_OFFSET, self.actions);
        write_u64_le(&mut out, Self::ACTIONS_LEN_OFFSET, self.actions_len);
        write_u64_le(&mut out, Self::SIGMASK_OFFSET, self.sigmask);
        write_u64_le(&mut out, Self::SIGDEFAULT_OFFSET, self.sigdefault);
        write_i32_le(&mut out, Self::PGROUP_OFFSET, self.pgroup);
        out
    }

    /// Decode an extensible `submilli_spawn_args` buffer (`docs/abi.md` §9).
    ///
    /// Shorter buffers (at least 8 bytes) have missing trailing fields treated as zero.
    /// Longer buffers fail with `E2BIG` unless all extra trailing bytes are zero.
    pub fn decode_extensible(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < 8 {
            return Err(Errno::Einval);
        }
        if let Some(extra) = bytes.get(Self::BYTES..) {
            if extra.iter().any(|&b| b != 0) {
                return Err(Errno::E2big);
            }
        }
        let mut padded = [0_u8; Self::BYTES];
        let copy_len = bytes.len().min(Self::BYTES);
        if let (Some(dst), Some(src)) = (padded.get_mut(..copy_len), bytes.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        let size = read_u64_le(&padded, Self::SIZE_OFFSET)?;
        if size < 8 {
            return Err(Errno::Einval);
        }
        let flags = read_u64_le(&padded, Self::FLAGS_OFFSET)?;
        if (flags & !POSIX_SPAWN_KNOWN_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        let reserved = read_u32_le(&padded, Self::RESERVED_OFFSET)?;
        if reserved != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            size,
            flags,
            actions: read_u64_le(&padded, Self::ACTIONS_OFFSET)?,
            actions_len: read_u64_le(&padded, Self::ACTIONS_LEN_OFFSET)?,
            sigmask: read_u64_le(&padded, Self::SIGMASK_OFFSET)?,
            sigdefault: read_u64_le(&padded, Self::SIGDEFAULT_OFFSET)?,
            pgroup: read_i32_le(&padded, Self::PGROUP_OFFSET)?,
        })
    }
}

/// `struct submilli_spawn_action` (32 bytes, `docs/abi.md` §9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpawnAction {
    pub op: u32,
    pub fd: i32,
    pub newfd: i32,
    pub oflag: i32,
    pub mode: u32,
    pub path: u64,
}

impl SpawnAction {
    pub const BYTES: usize = 32;
    pub const OP_OFFSET: usize = 0;
    pub const FD_OFFSET: usize = 4;
    pub const NEWFD_OFFSET: usize = 8;
    pub const OFLAG_OFFSET: usize = 12;
    pub const MODE_OFFSET: usize = 16;
    pub const RESERVED_OFFSET: usize = 20;
    pub const PATH_OFFSET: usize = 24;

    #[must_use]
    pub fn encode(self) -> [u8; Self::BYTES] {
        let mut out = [0_u8; Self::BYTES];
        write_u32_le(&mut out, Self::OP_OFFSET, self.op);
        write_i32_le(&mut out, Self::FD_OFFSET, self.fd);
        write_i32_le(&mut out, Self::NEWFD_OFFSET, self.newfd);
        write_i32_le(&mut out, Self::OFLAG_OFFSET, self.oflag);
        write_u32_le(&mut out, Self::MODE_OFFSET, self.mode);
        write_u64_le(&mut out, Self::PATH_OFFSET, self.path);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() != Self::BYTES {
            return Err(Errno::Einval);
        }
        let reserved = read_u32_le(bytes, Self::RESERVED_OFFSET)?;
        if reserved != 0 {
            return Err(Errno::Einval);
        }
        Ok(Self {
            op: read_u32_le(bytes, Self::OP_OFFSET)?,
            fd: read_i32_le(bytes, Self::FD_OFFSET)?,
            newfd: read_i32_le(bytes, Self::NEWFD_OFFSET)?,
            oflag: read_i32_le(bytes, Self::OFLAG_OFFSET)?,
            mode: read_u32_le(bytes, Self::MODE_OFFSET)?,
            path: read_u64_le(bytes, Self::PATH_OFFSET)?,
        })
    }
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) {
    let end = offset.saturating_add(src.len());
    if let Some(slot) = dst.get_mut(offset..end) {
        slot.copy_from_slice(src);
    }
}

fn write_u32_le(dst: &mut [u8], offset: usize, val: u32) {
    write_slice(dst, offset, &val.to_le_bytes());
}

fn write_i32_le(dst: &mut [u8], offset: usize, val: i32) {
    write_slice(dst, offset, &val.to_le_bytes());
}

fn write_u64_le(dst: &mut [u8], offset: usize, val: u64) {
    write_slice(dst, offset, &val.to_le_bytes());
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.saturating_add(4);
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_i32_le(src: &[u8], offset: usize) -> Result<i32, Errno> {
    let end = offset.saturating_add(4);
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(i32::from_le_bytes(arr))
}

fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.saturating_add(8);
    let slice = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::{
        SpawnAction, SpawnArgs, POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSIGMASK, SPAWN_ACTION_OPEN,
    };
    use crate::Errno;

    #[test]
    fn spawn_args_and_action_roundtrip_and_extensibility() {
        let args = SpawnArgs {
            size: SpawnArgs::BYTES as u64,
            flags: POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK,
            actions: 0x10_0000,
            actions_len: 2,
            sigmask: 0x05,
            sigdefault: 0,
            pgroup: 7,
        };
        let encoded = args.encode();
        assert_eq!(SpawnArgs::decode_extensible(&encoded), Ok(args));

        // Shorter struct zero-extends missing fields.
        let mut short = [0_u8; 16];
        if let Some(s) = short.get_mut(0..8) {
            s.copy_from_slice(&16_u64.to_le_bytes());
        }
        assert_eq!(
            SpawnArgs::decode_extensible(&short),
            Ok(SpawnArgs {
                size: 16,
                ..SpawnArgs::default()
            })
        );

        // Longer struct with zero tail succeeds; non-zero tail fails with E2BIG.
        let mut longer = [0_u8; 64];
        if let Some(head) = longer.get_mut(..56) {
            head.copy_from_slice(&encoded);
        }
        assert_eq!(SpawnArgs::decode_extensible(&longer), Ok(args));
        if let Some(slot) = longer.get_mut(60) {
            *slot = 1;
        }
        assert_eq!(SpawnArgs::decode_extensible(&longer), Err(Errno::E2big));

        // Unknown flag rejected with EINVAL.
        let mut bad_flag = encoded;
        if let Some(slot) = bad_flag.get_mut(8..16) {
            slot.copy_from_slice(&(1_u64 << 20).to_le_bytes());
        }
        assert_eq!(SpawnArgs::decode_extensible(&bad_flag), Err(Errno::Einval));

        let act = SpawnAction {
            op: SPAWN_ACTION_OPEN,
            fd: 3,
            newfd: 0,
            oflag: 0o102,
            mode: 0o644,
            path: 0x20_0000,
        };
        let act_raw = act.encode();
        assert_eq!(SpawnAction::decode(&act_raw), Ok(act));
    }
}
