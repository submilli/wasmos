//! M8-04: a Host admits OSes until the memory limits of all of them, each with the per-OS
//! overhead, would pass what it is configured to admit, and refuses the next with an error
//! that says so; it reads the host's limits when it is made (`docs/arch.md` §13.4;
//! `docs/arch-plan.md` M8-04).

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use std::sync::Arc;

use support::{
    Host, KernelError, OsConfig, OsState, Tenant, WasmProg, busybox, busybox_config, start_os,
    test_runtime, wasm_config,
};
use wasmos_vm::{
    AdmissionResource, Console, GuestFault, HostConfig, MemoryAdmission, OS_OVERHEAD,
    Oversubscribed, admission_cost, console_output, reservation_va_cost,
};

const MEMORY_MAX: u64 = 64 << 20;

fn host(memory_admission: MemoryAdmission) -> Arc<Host> {
    let config = HostConfig { memory_admission, ..HostConfig::default() };
    Arc::new(Host::new(config).unwrap_or_else(|e| panic!("Host::new: {e:?}")))
}

/// A busybox shell that says `ready` and waits for a line on its console.
fn waiting_shell(busybox: &Arc<[u8]>) -> OsConfig {
    OsConfig {
        memory_max: MEMORY_MAX,
        ..busybox_config(busybox, "echo ready; read line; echo \"got $line\"")
    }
}

#[test]
fn an_os_past_the_hosts_share_is_refused_until_another_has_ended() {
    let cost = admission_cost(MEMORY_MAX);
    let host = host(MemoryAdmission::Bytes(3 * cost));
    assert_eq!(host.limits().admission_capacity, Some(3 * cost));
    let busybox = busybox();

    test_runtime().block_on(async {
        let mut running = Vec::new();
        for name in ["a", "b", "c"] {
            let mut tenant = Tenant::start(&host, name, waiting_shell(&busybox)).await;
            tenant.await_line("ready").await;
            running.push(tenant);
        }
        assert_eq!(host.admitted_memory(), 3 * cost);
        let ids: Vec<_> = host.oses().iter().map(|info| info.id).collect();

        // The fourth would pass the Host's share, however small its own limit.
        let refused = match host.create_os(OsConfig { memory_max: 1 << 20, ..waiting_shell(&busybox) }) {
            Err(KernelError::Oversubscribed(refused)) => refused,
            Err(other) => panic!("expected Oversubscribed, got {other:?}"),
            Ok(_) => panic!("a fourth OS was admitted past the Host's share"),
        };
        let expected = Oversubscribed {
            resource: AdmissionResource::Memory,
            requested: (1 << 20) + OS_OVERHEAD,
            admitted: 3 * cost,
            capacity: 3 * cost,
        };
        assert_eq!(refused, expected);
        let message = KernelError::Oversubscribed(refused).to_string();
        for part in ["no room for this OS", "3 MiB", "198 MiB", "leaves 0 MiB", "memory_admission"] {
            assert!(message.contains(part), "{part:?} not in {message:?}");
        }
        // The refusal made nothing and took nothing: the three run on as they were.
        assert_eq!(host.admitted_memory(), 3 * cost);
        assert_eq!(host.oses().iter().map(|info| info.id).collect::<Vec<_>>(), ids);
        assert!(host.oses().iter().all(|info| info.state == OsState::Running));

        // Once one has ended and is gone, there is room for one more, and it gets the next id.
        let first = running.remove(0);
        first.send("go").await;
        let (run, stdout) = first.finish().await;
        assert_eq!((run.exit_code, stdout.as_str()), (0, "ready\ngot go\n"), "{run:?}");
        assert_eq!(host.admitted_memory(), 2 * cost);
        let mut fourth = Tenant::start(&host, "d", waiting_shell(&busybox)).await;
        fourth.await_line("ready").await;
        assert!(ids.iter().all(|&id| fourth.handle.id() > id), "{:?}", fourth.handle.id());
        assert_eq!(host.admitted_memory(), 3 * cost);
        running.push(fourth);

        for tenant in running {
            tenant.send("go").await;
            let (run, stdout) = tenant.finish().await;
            assert_eq!((run.exit_code, stdout.as_str()), (0, "ready\ngot go\n"), "{run:?}");
        }
    });
    assert_eq!((host.os_count(), host.admitted_memory()), (0, 0));
}

#[test]
fn an_os_holds_its_share_from_create_os_until_it_is_dropped() {
    let cost = admission_cost(MEMORY_MAX);
    let host = host(MemoryAdmission::Bytes(cost));
    let wasm = WasmProg::new().finish();
    let config = || OsConfig { memory_max: MEMORY_MAX, ..wasm_config(&wasm, &[], &[], b"") };

    // A configuration that `create_os` refuses after admitting it gives its share back.
    let (stdout, _out) = console_output();
    let too_small = OsConfig {
        memory_max: 4096,
        console: Console { stdout: Some(stdout), ..Console::default() },
        ..wasm_config(&wasm, &[], &[], b"")
    };
    assert!(matches!(host.create_os(too_small), Err(KernelError::InvalidConfig(_))));
    assert_eq!(host.admitted_memory(), 0);

    // A created OS holds its share before it starts, and gives it back if it never does.
    let created = host.create_os(config()).unwrap_or_else(|e| panic!("create_os: {e:?}"));
    assert_eq!(host.admitted_memory(), cost);
    assert!(matches!(host.create_os(config()), Err(KernelError::Oversubscribed(_))));
    drop(created);
    assert_eq!(host.admitted_memory(), 0);

    // An OS that has ended still holds memory while something holds it, and its share too.
    let ended = test_runtime().block_on(async {
        let handle = start_os(&host, config()).await;
        let os = Arc::clone(handle.os());
        assert_eq!(handle.wait().await.exit_code, 0);
        os
    });
    assert_eq!(host.os_info(ended.id()).map(|info| info.state), Some(OsState::Ended));
    assert_eq!(host.admitted_memory(), cost);
    assert!(matches!(host.create_os(config()), Err(KernelError::Oversubscribed(_))));
    drop(ended);
    assert_eq!(host.admitted_memory(), 0);
    drop(host.create_os(config()).unwrap_or_else(|e| panic!("room again: {e:?}")));
}

#[test]
fn oses_created_at_once_from_many_threads_never_pass_the_share() {
    let cost = admission_cost(MEMORY_MAX);
    let host = host(MemoryAdmission::Bytes(4 * cost));
    let wasm = WasmProg::new().finish();
    let created: Vec<_> = std::thread::scope(|scope| {
        let tries: Vec<_> = (0..16)
            .map(|_| {
                let (host, wasm) = (&host, &wasm);
                scope.spawn(move || {
                    let config =
                        OsConfig { memory_max: MEMORY_MAX, ..wasm_config(wasm, &[], &[], b"") };
                    match host.create_os(config) {
                        Ok(os) => Some(os),
                        Err(KernelError::Oversubscribed(_)) => None,
                        Err(other) => panic!("create_os: {other:?}"),
                    }
                })
            })
            .collect();
        tries.into_iter().filter_map(|t| t.join().ok().flatten()).collect()
    });
    assert_eq!(created.len(), 4, "exactly as many as fit");
    assert_eq!((host.os_count(), host.admitted_memory()), (4, 4 * cost));
    drop(created);
    assert_eq!((host.os_count(), host.admitted_memory()), (0, 0));
}

#[test]
fn a_default_host_admits_a_share_of_the_host_it_reads_at_start_up() {
    let host = host(MemoryAdmission::default());
    let limits = *host.limits();
    let memory = limits.memory.unwrap_or_else(|| panic!("this host reports its memory"));
    let capacity = memory / 100 * 80 + memory % 100 * 80 / 100;
    assert_eq!(limits.admission_capacity, Some(capacity), "{limits:?}");
    assert_eq!(limits.mappings, wasmos_hostmem::host_mapping_limit());
    for warning in limits.warnings() {
        assert!(!warning.to_string().is_empty());
    }

    // An OS whose limit alone is past the share is refused; one that fits is not.
    let wasm = WasmProg::new().finish();
    let huge = OsConfig { memory_max: capacity, ..wasm_config(&wasm, &[], &[], b"") };
    match host.create_os(huge) {
        Err(KernelError::Oversubscribed(refused)) => {
            assert_eq!((refused.admitted, refused.capacity), (0, capacity), "{refused:?}");
        }
        other => panic!("expected Oversubscribed, got {:?}", other.map(|os| os.id())),
    }
    let fits = OsConfig { memory_max: MEMORY_MAX, ..wasm_config(&wasm, &[], &[], b"") };
    assert!(host.create_os(fits).is_ok());
}

#[test]
fn an_unlimited_host_admits_any_limit_and_a_share_must_be_something() {
    let host = host(MemoryAdmission::Unlimited);
    assert_eq!(host.limits().admission_capacity, None);
    let wasm = WasmProg::new().finish();
    let oses: Vec<_> = (0..3)
        .map(|_| {
            let config = OsConfig { memory_max: 1 << 50, ..wasm_config(&wasm, &[], &[], b"") };
            host.create_os(config).unwrap_or_else(|e| panic!("create_os: {e:?}"))
        })
        .collect();
    assert_eq!(host.admitted_memory(), 3 * admission_cost(1 << 50));
    drop(oses);

    for nothing in [MemoryAdmission::HostShare(0), MemoryAdmission::Bytes(0)] {
        let config = HostConfig { memory_admission: nothing, ..HostConfig::default() };
        assert!(matches!(Host::new(config), Err(KernelError::InvalidConfig(_))), "{nothing:?}");
    }
}

#[test]
fn create_os_refuses_oses_past_the_hosts_address_space_capacity() {
    let host_va = wasmos_hostmem::host_address_space()
        .unwrap_or_else(|| panic!("this host reports its address space"));
    // Pick a power-of-two `task_size` where at least 1 and at most 4 reservations fit in 90%
    // of the host process's virtual address space (e.g. 32 TiB on a 128 TiB host -> 3 OSes).
    let task_size = (host_va / 4).next_power_of_two();
    let host = Arc::new(
        Host::new(HostConfig {
            task_size,
            memory_admission: MemoryAdmission::Unlimited,
            ..HostConfig::default()
        })
        .unwrap_or_else(|e| panic!("Host::new: {e:?}")),
    );
    let max_oses = host
        .limits()
        .max_processes(task_size)
        .unwrap_or_else(|| panic!("expected max_processes"));
    assert!((1..=8).contains(&max_oses), "unexpected max_oses={max_oses} for host_va={host_va:#x}");

    let wasm = WasmProg::new().finish();
    let make = || OsConfig { memory_max: 8 << 20, ..wasm_config(&wasm, &[], &[], b"") };
    let mut held = Vec::new();
    for _ in 0..max_oses {
        held.push(host.create_os(make()).unwrap_or_else(|e| panic!("create_os: {e:?}")));
    }
    assert_eq!(host.admitted_address_space(), max_oses * reservation_va_cost(task_size));

    let refused = match host.create_os(make()) {
        Err(KernelError::Oversubscribed(refused)) => refused,
        Err(other) => panic!("expected Oversubscribed(AddressSpace), got {other:?}"),
        Ok(_) => panic!("admitted OS past address-space capacity"),
    };
    assert_eq!(refused.resource, AdmissionResource::AddressSpace);
    assert_eq!(refused.requested, reservation_va_cost(task_size));
    assert_eq!(refused.admitted, max_oses * reservation_va_cost(task_size));
    assert_eq!(Some(refused.capacity), host.limits().address_space_capacity);
    let msg = KernelError::Oversubscribed(refused).to_string();
    for part in ["virtual address space", "--task-size", "host process"] {
        assert!(msg.contains(part), "{part:?} not in {msg:?}");
    }
    assert!(!msg.contains("OS memory budget"), "VA refusal must not blame OS budget: {msg:?}");

    // Dropping one OS frees its address-space slot immediately.
    drop(held.pop());
    let next = host.create_os(make()).unwrap_or_else(|e| panic!("room again: {e:?}"));
    drop(next);
    drop(held);
    assert_eq!(host.admitted_address_space(), 0);

    // A failed host reservation reports address space, not OS memory budget, and maps to ENOMEM.
    let fault = GuestFault::address_space_exhausted("failed to reserve 32 GiB");
    assert_eq!(fault.errno(), wasmos_abi::Errno::Enomem);
    let fault_text = fault.to_string();
    assert!(fault_text.contains("host address space exhausted"), "{fault_text:?}");
    assert!(!fault_text.contains("OS memory budget"), "{fault_text:?}");
}
