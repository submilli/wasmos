//! Two engine process memories aliasing one [`SharedObject`] (`docs/arch.md` §11.1, §11.2,
//! §11.4; `docs/arch-plan.md` M6-01).

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

#[cfg(unix)]
mod unix_tests {
    use std::sync::Arc;

    use wasmos_hostmem::{Access, HostMemError, HostMemoryProvider, PageState, Reservation, SharedObject};
    use wasmos_wasm_engine::{Config, Engine, Memory, MemoryType, Store, StoreOptions};

    const PAGE: usize = 65_536;
    const RESERVATION: usize = 32 * PAGE;
    const GUARD: usize = 2 * PAGE;

    /// A store of its own provider, and the reservation of a process memory made in it.
    fn process(engine: &Engine, registry: &Arc<wasmos_hostmem::ReservationRegistry>, pages: u64) -> (Store, Arc<Reservation>) {
        let provider = Arc::new(HostMemoryProvider::kernel_managed_in(Arc::clone(registry)));
        let options = StoreOptions { memory: Some(Arc::clone(&provider) as _), limiter: None, data: None };
        let store = Store::with(engine, options);
        Memory::new(&store, MemoryType::new64(pages, None)).unwrap_or_else(|e| panic!("Memory::new: {e}"));
        let reservation = provider
            .reservations()
            .pop()
            .unwrap_or_else(|| panic!("the process memory is not a reservation"));
        (store, reservation)
    }

    #[test]
    fn two_process_memories_alias_one_shared_object_at_distinct_guest_offsets() {
        let config = Config { memory_guard: GUARD as u64, memory64_reservation: RESERVATION as u64, ..Config::default() };
        let engine = Engine::new(&config).unwrap_or_else(|e| panic!("engine: {e}"));
        let registry = Arc::new(wasmos_hostmem::ReservationRegistry::new());
        let (store_a, res_a) = process(&engine, &registry, 16);
        let (store_b, res_b) = process(&engine, &registry, 16);
        assert_ne!(res_a.base_addr(), res_b.base_addr());

        // Private pages at PAGE in each process stay isolated.
        res_a
            .commit(PAGE, PAGE, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("commit A: {e}"));
        res_b
            .commit(PAGE, PAGE, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("commit B: {e}"));

        // One shared object mapped at 2*PAGE..4*PAGE in A and at 5*PAGE..7*PAGE in B.
        let shm = SharedObject::new(2 * PAGE).unwrap_or_else(|e| panic!("shm: {e}"));
        res_a
            .map_shared(2 * PAGE, 2 * PAGE, &shm, 0, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("map_shared A: {e}"));
        res_b
            .map_shared(5 * PAGE, 2 * PAGE, &shm, 0, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("map_shared B: {e}"));

        assert_eq!(res_a.committed_bytes(), PAGE);
        assert_eq!(res_b.committed_bytes(), PAGE);
        assert_eq!(res_a.shared_bytes(), 2 * PAGE);
        assert_eq!(res_b.shared_bytes(), 2 * PAGE);
        assert_eq!(registry.committed_bytes(), (2 * PAGE) as u64);
        assert_eq!(shm.mapped_bytes(), 4 * PAGE);

        // Writes in A's shared mapping appear immediately in B's shared mapping, and vice versa.
        let msg_a = b"hello from process A across page boundary!";
        let cross_off = PAGE - 8;
        res_a
            .write_from(2 * PAGE + cross_off, msg_a)
            .unwrap_or_else(|e| panic!("write shared A: {e}"));
        let mut seen_b = vec![0_u8; msg_a.len()];
        res_b
            .read_into(5 * PAGE + cross_off, &mut seen_b)
            .unwrap_or_else(|e| panic!("read shared B: {e}"));
        assert_eq!(seen_b, msg_a);

        let msg_b = b"reply from process B";
        res_b
            .write_from(6 * PAGE + 256, msg_b)
            .unwrap_or_else(|e| panic!("write shared B: {e}"));
        let mut seen_a = vec![0_u8; msg_b.len()];
        res_a
            .read_into(3 * PAGE + 256, &mut seen_a)
            .unwrap_or_else(|e| panic!("read shared A: {e}"));
        assert_eq!(seen_a, msg_b);

        // Private pages never alias.
        res_a
            .write_from(PAGE + 16, &[0xAA, 0xBB, 0xCC, 0xDD])
            .unwrap_or_else(|e| panic!("write priv A: {e}"));
        let mut priv_b = [0_u8; 4];
        res_b
            .read_into(PAGE + 16, &mut priv_b)
            .unwrap_or_else(|e| panic!("read priv B: {e}"));
        assert_eq!(priv_b, [0, 0, 0, 0]);

        // Shrinking the object while aliased is refused.
        assert!(matches!(
            shm.grow(PAGE),
            Err(HostMemError::CannotShrink { current, requested: PAGE }) if current == 2 * PAGE
        ));

        // Growing the object allows mapping the new tail into B while A's mapping stays live.
        shm.grow(3 * PAGE).unwrap_or_else(|e| panic!("grow shm: {e}"));
        res_b
            .map_shared(7 * PAGE, PAGE, &shm, 2 * PAGE, Access::ReadWrite)
            .unwrap_or_else(|e| panic!("map_shared B tail: {e}"));
        res_a
            .map_shared(4 * PAGE, PAGE, &shm, 2 * PAGE, Access::Read)
            .unwrap_or_else(|e| panic!("map_shared A tail: {e}"));
        res_b
            .write_from(7 * PAGE + 4, &[1, 3, 5, 7])
            .unwrap_or_else(|e| panic!("write tail B: {e}"));
        let mut tail_a = [0_u8; 4];
        res_a
            .read_into(4 * PAGE + 4, &mut tail_a)
            .unwrap_or_else(|e| panic!("read tail A: {e}"));
        assert_eq!(tail_a, [1, 3, 5, 7]);
        assert!(res_a.check_access(4 * PAGE, PAGE, Access::ReadWrite).is_err());

        // Unmapping in A leaves B's view intact and returns A's pages to Reserved.
        res_a
            .unmap_shared(2 * PAGE, 3 * PAGE)
            .unwrap_or_else(|e| panic!("unmap_shared A: {e}"));
        assert_eq!(res_a.page_state(2 * PAGE).ok(), Some(PageState::Reserved));
        assert_eq!(res_a.shared_bytes(), 0);
        assert_eq!(shm.mapped_bytes(), 3 * PAGE);
        let mut still_in_b = vec![0_u8; msg_a.len()];
        res_b
            .read_into(5 * PAGE + cross_off, &mut still_in_b)
            .unwrap_or_else(|e| panic!("read B after A unmap: {e}"));
        assert_eq!(still_in_b, msg_a);

        drop((res_a, res_b, store_a, store_b));
        assert_eq!(registry.live_count(), 0);
        assert_eq!(shm.mapped_bytes(), 0);
        assert!(!shm.is_mapped());
    }
}

#[cfg(windows)]
#[test]
fn windows_shared_object_creation_is_unsupported() {
    match wasmos_hostmem::SharedObject::new(65_536) {
        Err(wasmos_hostmem::HostMemError::Host {
            op: "shm_create",
            source,
        }) => {
            assert_eq!(source.kind(), std::io::ErrorKind::Unsupported);
        }
        other => panic!("expected Host(Unsupported), got {other:?}"),
    }
}
