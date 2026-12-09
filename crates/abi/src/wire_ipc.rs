//! System V IPC LP64 / `wasm64` UAPI wire codecs (`asm-generic` `ipc64_perm`, `shmid64_ds`,
//! `msqid64_ds`, `semid64_ds`, `sembuf`, and the `*_INFO` structures; `docs/abi.md` §17).

#![forbid(unsafe_code)]

use super::{AbiDecode, AbiEncode, FieldCodec, put_slice};
use crate::Errno;

wire_structs! {
    /// `struct ipc64_perm` (48 bytes). `seq` is a 16-bit counter followed by 16 bits of padding.
    #[derive(Default)]
    pub struct IpcPerm(48) {
        0 => pub key: i32, 4 => pub uid: u32, 8 => pub gid: u32, 12 => pub cuid: u32,
        16 => pub cgid: u32, 20 => pub mode: u32, 24 => pub seq: u16,
    }
    /// `struct shmid64_ds` (112 bytes).
    #[derive(Default)]
    pub struct ShmidDs(112) {
        0 => pub perm: IpcPerm, 48 => pub segsz: u64, 56 => pub atime: i64, 64 => pub dtime: i64,
        72 => pub ctime: i64, 80 => pub cpid: i32, 84 => pub lpid: i32, 88 => pub nattch: u64,
    }
    /// `struct msqid64_ds` (120 bytes).
    #[derive(Default)]
    pub struct MsqidDs(120) {
        0 => pub perm: IpcPerm, 48 => pub stime: i64, 56 => pub rtime: i64, 64 => pub ctime: i64,
        72 => pub cbytes: u64, 80 => pub qnum: u64, 88 => pub qbytes: u64,
        96 => pub lspid: i32, 100 => pub lrpid: i32,
    }
    /// `struct semid64_ds` (88 bytes).
    #[derive(Default)]
    pub struct SemidDs(88) {
        0 => pub perm: IpcPerm, 48 => pub otime: i64, 56 => pub ctime: i64, 64 => pub nsems: u64,
    }
    /// `struct sembuf` (6 bytes).
    #[derive(Default)]
    pub struct SemBuf(6) { 0 => pub num: u16, 2 => pub op: i16, 4 => pub flg: i16 }
    /// `struct shminfo64` (`shmctl(IPC_INFO)`, 72 bytes).
    #[derive(Default)]
    pub struct ShmLimits(72) {
        0 => pub shmmax: u64, 8 => pub shmmin: u64, 16 => pub shmmni: u64, 24 => pub shmseg: u64,
        32 => pub shmall: u64,
    }
    /// `struct shm_info` (`shmctl(SHM_INFO)`, 48 bytes).
    #[derive(Default)]
    pub struct ShmInfo(48) {
        0 => pub used_ids: i32, 8 => pub shm_tot: u64, 16 => pub shm_rss: u64, 24 => pub shm_swp: u64,
    }
    /// `struct msginfo` (`msgctl(IPC_INFO | MSG_INFO)`, 32 bytes).
    #[derive(Default)]
    pub struct MsgInfo(32) {
        0 => pub msgpool: i32, 4 => pub msgmap: i32, 8 => pub msgmax: i32, 12 => pub msgmnb: i32,
        16 => pub msgmni: i32, 20 => pub msgssz: i32, 24 => pub msgtql: i32, 28 => pub msgseg: u16,
    }
    /// `struct seminfo` (`semctl(IPC_INFO | SEM_INFO)`, 40 bytes).
    #[derive(Default)]
    pub struct SemInfo(40) {
        0 => pub semmap: i32, 4 => pub semmni: i32, 8 => pub semmns: i32, 12 => pub semmnu: i32,
        16 => pub semmsl: i32, 20 => pub semopm: i32, 24 => pub semume: i32, 28 => pub semusz: i32,
        32 => pub semvmx: i32, 36 => pub semaem: i32,
    }
}

impl FieldCodec for IpcPerm {
    fn put(self, dst: &mut [u8], off: usize) {
        put_slice(dst, off, &self.encode());
    }
    fn get(src: &[u8], off: usize) -> Result<Self, Errno> {
        let raw = src.get(off..).ok_or(Errno::Efault)?;
        Self::decode(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_structs_match_asm_generic_offsets() {
        let perm = IpcPerm { key: 0x1234, uid: 1, gid: 2, cuid: 3, cgid: 4, mode: 0o1666, seq: 7 };
        let shm = ShmidDs { perm, segsz: 100, atime: 5, dtime: 6, ctime: 8, cpid: 9, lpid: 10, nattch: 2 };
        let raw = shm.encode();
        assert_eq!(raw.get(0..4), Some(&0x1234_i32.to_le_bytes()[..]));
        assert_eq!(raw.get(20..24), Some(&0o1666_u32.to_le_bytes()[..]));
        assert_eq!(raw.get(24..28), Some(&7_u32.to_le_bytes()[..]));
        assert_eq!(raw.get(48..56), Some(&100_u64.to_le_bytes()[..]));
        assert_eq!(raw.get(84..88), Some(&10_i32.to_le_bytes()[..]));
        assert_eq!(raw.get(88..96), Some(&2_u64.to_le_bytes()[..]));
        assert_eq!(ShmidDs::decode(&raw), Ok(shm));

        let msq = MsqidDs { perm, qnum: 3, qbytes: 16_384, lspid: 11, lrpid: 12, ..MsqidDs::default() };
        let raw = msq.encode();
        assert_eq!(raw.get(88..96), Some(&16_384_u64.to_le_bytes()[..]));
        assert_eq!(raw.get(100..104), Some(&12_i32.to_le_bytes()[..]));
        assert_eq!(MsqidDs::decode(&raw), Ok(msq));

        let sem = SemidDs { perm, otime: 1, ctime: 2, nsems: 3 };
        assert_eq!(sem.encode().get(64..72), Some(&3_u64.to_le_bytes()[..]));
        assert_eq!(SemidDs::decode(&sem.encode()), Ok(sem));

        let op = SemBuf { num: 1, op: -1, flg: 0x1800 };
        assert_eq!(op.encode(), [1, 0, 0xff, 0xff, 0x00, 0x18]);
        assert_eq!(SemBuf::decode(&op.encode()), Ok(op));
    }
}
