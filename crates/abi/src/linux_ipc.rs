//! Linux System V IPC UAPI constants (`<linux/ipc.h>`, `<linux/shm.h>`, `<linux/msg.h>`,
//! `<linux/sem.h>`) and the limits this kernel reports and enforces (`docs/abi.md` §17).

// `ipc_perm` flags and commands (`<linux/ipc.h>`)
pub const IPC_PRIVATE: i32 = 0;
pub const IPC_CREAT: i32 = 0o1000;
pub const IPC_EXCL: i32 = 0o2000;
pub const IPC_NOWAIT: i32 = 0o4000;
pub const IPC_RMID: i32 = 0;
pub const IPC_SET: i32 = 1;
pub const IPC_STAT: i32 = 2;
pub const IPC_INFO: i32 = 3;
/// Version bit a libc may OR into a `*ctl` command; asm-generic targets ignore it.
pub const IPC_64: i32 = 0x100;

// `shmat` flags and `shmctl` commands (`<linux/shm.h>`)
pub const SHM_RDONLY: i32 = 0o10000;
pub const SHM_RND: i32 = 0o20000;
pub const SHM_REMAP: i32 = 0o40000;
pub const SHM_EXEC: i32 = 0o100000;
pub const SHM_LOCK: i32 = 11;
pub const SHM_UNLOCK: i32 = 12;
pub const SHM_STAT: i32 = 13;
pub const SHM_INFO: i32 = 14;
pub const SHM_STAT_ANY: i32 = 15;
pub const SHM_HUGETLB: i32 = 0o4000;
pub const SHM_NORESERVE: i32 = 0o10000;
/// `shm_perm.mode` bits: marked for removal, locked.
pub const SHM_DEST: u32 = 0o1000;
pub const SHM_LOCKED: u32 = 0o2000;

// `msgrcv` flags and `msgctl` commands (`<linux/msg.h>`)
pub const MSG_STAT: i32 = 11;
pub const MSG_INFO: i32 = 12;
pub const MSG_STAT_ANY: i32 = 13;
pub const MSG_NOERROR: i32 = 0o10000;
pub const MSG_EXCEPT: i32 = 0o20000;
pub const MSG_COPY: i32 = 0o40000;

// `semop` flags and `semctl` commands (`<linux/sem.h>`)
pub const SEM_UNDO: i16 = 0x1000;
pub const GETPID: i32 = 11;
pub const GETVAL: i32 = 12;
pub const GETALL: i32 = 13;
pub const GETNCNT: i32 = 14;
pub const GETZCNT: i32 = 15;
pub const SETVAL: i32 = 16;
pub const SETALL: i32 = 17;
pub const SEM_STAT: i32 = 18;
pub const SEM_INFO: i32 = 19;
pub const SEM_STAT_ANY: i32 = 20;

/// Identifiers of one kind are `seq * IPC_SEQ_MULTIPLIER + index` (Linux `IPCMNI`).
pub const IPC_SEQ_MULTIPLIER: i32 = 32_768;

// Shared memory limits.
pub const SHMMIN: u64 = 1;
pub const SHMMNI: u64 = 4_096;
/// Largest segment: 64 GiB. The OS budget usually refuses one well before that.
pub const SHMMAX: u64 = 1 << 36;
/// Pages (of [`crate::PAGE_SIZE`]) all segments may hold together.
pub const SHMALL: u64 = 1 << 24;
pub const SHMSEG: u64 = SHMMNI;

// Message queue limits.
pub const MSGMAX: u64 = 8_192;
pub const MSGMNB: u64 = 16_384;
pub const MSGMNI: u64 = 32_000;

// Semaphore limits.
pub const SEMMSL: u64 = 32_000;
pub const SEMMNI: u64 = 32_000;
pub const SEMMNS: u64 = 1_024_000_000;
pub const SEMOPM: u64 = 500;
pub const SEMVMX: i32 = 32_767;
pub const SEMAEM: i32 = SEMVMX;
