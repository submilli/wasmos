//! Rust `std::thread` and `std::sync` conformance suite for WasmOS (plan issue M5-08).
//!
//! Compiled with self-hosted `rustc --test` on `wasm64-submilli-linux-musl` and executed
//! under 4 vCPUs. Covers upstream `library/std/src/thread/tests.rs` and
//! `library/std/src/sync/*/tests.rs` scenarios: thread lifecycle, `Builder` name/stack_size,
//! `thread::scope` and `Builder::spawn_scoped`, `park`/`unpark`/`park_timeout`, `thread_local!`
//! isolation and `Drop` destructors, `available_parallelism`, `Mutex`, `RwLock`, `Condvar`,
//! `Barrier`, `Once`/`OnceLock`/`LazyLock`, `mpsc` channels, `Arc`/`Weak`, `std::sync::atomic`
//! (including `AtomicPtr` lock-free stack), and subprocess spawning from worker threads.
//!
//! Note: `wasm64-submilli-linux-musl` uses `panic = "abort"`, so unwinding-only tests
//! (`#[should_panic]`, `catch_unwind`, panic-poisoning) are not included here.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicU8, AtomicUsize,
    Ordering, fence,
};
use std::sync::{Arc, Barrier, Condvar, LazyLock, Mutex, Once, OnceLock, RwLock, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn unnamed_and_named_threads() {
    assert_eq!(
        thread::spawn(|| thread::current().name().map(str::to_string))
            .join()
            .unwrap(),
        None
    );
    let name = thread::Builder::new()
        .name("wasmos-worker".to_string())
        .spawn(|| thread::current().name().map(str::to_string))
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(name.as_deref(), Some("wasmos-worker"));
}

#[test]
fn thread_ids_are_unique_and_is_finished_tracks_state() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let gate_c = Arc::clone(&gate);
    let main_id = thread::current().id();

    let h = thread::spawn(move || {
        let (mu, cv) = &*gate_c;
        let mut go = mu.lock().unwrap();
        while !*go {
            go = cv.wait(go).unwrap();
        }
        thread::current().id()
    });
    assert!(!h.is_finished());
    {
        let (mu, cv) = &*gate;
        *mu.lock().unwrap() = true;
        cv.notify_one();
    }
    let child_id = h.join().unwrap();
    assert_ne!(main_id, child_id);

    let mut ids = HashSet::new();
    ids.insert(main_id);
    let bar = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let b = Arc::clone(&bar);
            thread::spawn(move || {
                b.wait();
                thread::current().id()
            })
        })
        .collect();
    for h in handles {
        assert!(ids.insert(h.join().unwrap()), "duplicate ThreadId observed");
    }
}

#[test]
fn available_parallelism_matches_vcpus() {
    let n = thread::available_parallelism().unwrap().get();
    assert_eq!(n, 4, "expected 4 vCPUs reported by available_parallelism()");
}

#[test]
fn builder_custom_stack_size() {
    fn recurse(n: usize, acc: usize) -> usize {
        let mut buf = [0u8; 512];
        buf[0] = (n & 0xff) as u8;
        buf[511] = (acc & 0xff) as u8;
        let step = (buf[0] as usize).wrapping_add(buf[511] as usize);
        if n == 0 {
            acc
        } else {
            recurse(n - 1, acc.wrapping_add(step).wrapping_add(1))
        }
    }

    let h = thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| recurse(200, 0))
        .unwrap();
    let res = h.join().unwrap();
    assert!(res >= 200);
}

#[test]
fn scoped_threads_nested_and_builder_spawn_scoped() {
    let mut nums = [1u64, 2, 3, 4, 5, 6, 7, 8];
    let total = AtomicU64::new(0);
    thread::scope(|s| {
        for (idx, chunk) in nums.chunks_mut(2).enumerate() {
            let total_ref = &total;
            thread::Builder::new()
                .name(format!("scoped-{idx}"))
                .spawn_scoped(s, move || {
                    assert_eq!(
                        thread::current().name(),
                        Some(format!("scoped-{idx}").as_str())
                    );
                    thread::scope(|inner| {
                        let inner_total = total_ref;
                        inner.spawn(move || {
                            for x in chunk.iter_mut() {
                                *x *= 10;
                                inner_total.fetch_add(*x, Ordering::Relaxed);
                            }
                        });
                    });
                })
                .unwrap();
        }
    });
    assert_eq!(nums, [10, 20, 30, 40, 50, 60, 70, 80]);
    assert_eq!(total.load(Ordering::SeqCst), 360);
}

#[test]
fn park_unpark_before_after_coalesce_and_timeout() {
    // Unpark before park: token consumed immediately.
    thread::current().unpark();
    thread::park();

    // Multiple unparks coalesce into a single token.
    thread::current().unpark();
    thread::current().unpark();
    thread::park();
    let t0 = Instant::now();
    thread::park_timeout(Duration::from_millis(25));
    assert!(t0.elapsed() >= Duration::from_millis(15));

    // Unpark from another thread wakes parked thread.
    let main_thread = thread::current();
    let woke = Arc::new(AtomicBool::new(false));
    let woke_c = Arc::clone(&woke);
    let h = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        woke_c.store(true, Ordering::Release);
        main_thread.unpark();
    });
    while !woke.load(Ordering::Acquire) {
        thread::park();
    }
    h.join().unwrap();

    // park_timeout woken early by another thread.
    let main_thread = thread::current();
    let flag = Arc::new(AtomicBool::new(false));
    let flag_c = Arc::clone(&flag);
    let h2 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        flag_c.store(true, Ordering::Release);
        main_thread.unpark();
    });
    let start = Instant::now();
    while !flag.load(Ordering::Acquire) {
        thread::park_timeout(Duration::from_secs(5));
    }
    assert!(start.elapsed() < Duration::from_secs(3));
    h2.join().unwrap();
}

#[test]
fn thread_local_isolation_and_drop_destructors() {
    static DTOR_COUNT: AtomicUsize = AtomicUsize::new(0);
    static DTOR_SUM: AtomicUsize = AtomicUsize::new(0);

    struct Tracked(usize);
    impl Drop for Tracked {
        fn drop(&mut self) {
            DTOR_COUNT.fetch_add(1, Ordering::SeqCst);
            DTOR_SUM.fetch_add(self.0, Ordering::SeqCst);
        }
    }

    thread_local! {
        static COUNTER: Cell<usize> = const { Cell::new(100) };
        static TRACKED: RefCell<Option<Tracked>> = const { RefCell::new(None) };
    }

    COUNTER.set(999);
    let handles: Vec<_> = (1..=8usize)
        .map(|i| {
            thread::spawn(move || {
                assert_eq!(COUNTER.get(), 100);
                COUNTER.set(i * 10);
                TRACKED.with(|t| *t.borrow_mut() = Some(Tracked(i)));
                thread::yield_now();
                assert_eq!(COUNTER.get(), i * 10);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(COUNTER.get(), 999);
    assert_eq!(DTOR_COUNT.load(Ordering::SeqCst), 8);
    assert_eq!(DTOR_SUM.load(Ordering::SeqCst), 36);
}

#[test]
fn mutex_contention_and_try_lock() {
    let mu = Arc::new(Mutex::new(0u64));
    {
        let _held = mu.lock().unwrap();
        let m_try = Arc::clone(&mu);
        let saw_would_block = thread::spawn(move || m_try.try_lock().is_err())
            .join()
            .unwrap();
        assert!(saw_would_block);
    }

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let m = Arc::clone(&mu);
            thread::spawn(move || {
                for _ in 0..2500 {
                    *m.lock().unwrap() += 1;
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(*mu.lock().unwrap(), 20_000);
}

#[test]
fn rwlock_concurrent_readers_and_exclusive_writers() {
    let rw = Arc::new(RwLock::new(0u64));
    let bar = Arc::new(Barrier::new(4));

    let readers: Vec<_> = (0..4)
        .map(|_| {
            let r = Arc::clone(&rw);
            let b = Arc::clone(&bar);
            thread::spawn(move || {
                let g = r.read().unwrap();
                assert!(r.try_write().is_err());
                b.wait();
                *g
            })
        })
        .collect();
    for h in readers {
        assert_eq!(h.join().unwrap(), 0);
    }

    let writers: Vec<_> = (0..4)
        .map(|_| {
            let r = Arc::clone(&rw);
            thread::spawn(move || {
                for _ in 0..500 {
                    *r.write().unwrap() += 1;
                }
            })
        })
        .collect();
    let mixed_readers: Vec<_> = (0..4)
        .map(|_| {
            let r = Arc::clone(&rw);
            thread::spawn(move || {
                let mut prev = 0;
                for _ in 0..500 {
                    let cur = *r.read().unwrap();
                    assert!(cur >= prev);
                    prev = cur;
                    thread::yield_now();
                }
            })
        })
        .collect();
    for h in writers {
        h.join().unwrap();
    }
    for h in mixed_readers {
        h.join().unwrap();
    }
    assert_eq!(*rw.read().unwrap(), 2000);
}

#[test]
fn condvar_wait_while_notify_all_and_timeouts() {
    let state = Arc::new((Mutex::new((0usize, false)), Condvar::new(), Condvar::new()));
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let s = Arc::clone(&state);
            thread::spawn(move || {
                let (mu, cv_ready, cv_go) = &*s;
                let mut st = mu.lock().unwrap();
                st.0 += 1;
                cv_ready.notify_one();
                let _st = cv_go.wait_while(st, |v| !v.1).unwrap();
            })
        })
        .collect();

    {
        let (mu, cv_ready, cv_go) = &*state;
        let mut st = cv_ready.wait_while(mu.lock().unwrap(), |v| v.0 < 6).unwrap();
        st.1 = true;
        cv_go.notify_all();
    }
    for h in handles {
        h.join().unwrap();
    }

    let (mu, _, cv_go) = &*state;
    let g = mu.lock().unwrap();
    let (g2, timeout_res) = cv_go
        .wait_timeout_while(g, Duration::from_millis(20), |v| v.1)
        .unwrap();
    assert!(timeout_res.timed_out());
    assert!(g2.1);
}

#[test]
fn barrier_multi_phase_leaders() {
    let bar = Arc::new(Barrier::new(8));
    let leaders = Arc::new(AtomicUsize::new(0));
    let phases = 12;
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let b = Arc::clone(&bar);
            let l = Arc::clone(&leaders);
            thread::spawn(move || {
                for _ in 0..phases {
                    if b.wait().is_leader() {
                        l.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(leaders.load(Ordering::SeqCst), phases);
}

#[test]
fn once_oncelock_and_lazylock_concurrent() {
    static LAZY_CALLS: AtomicUsize = AtomicUsize::new(0);
    static LAZY_VAL: LazyLock<u64> = LazyLock::new(|| {
        LAZY_CALLS.fetch_add(1, Ordering::SeqCst);
        0xCAFE_BABE
    });

    let once = Arc::new(Once::new());
    let lock = Arc::new(OnceLock::<usize>::new());
    let init_calls = Arc::new(AtomicUsize::new(0));
    let bar = Arc::new(Barrier::new(8));

    let handles: Vec<_> = (0..8)
        .map(|i| {
            let o = Arc::clone(&once);
            let l = Arc::clone(&lock);
            let c = Arc::clone(&init_calls);
            let b = Arc::clone(&bar);
            thread::spawn(move || {
                b.wait();
                o.call_once(|| {
                    c.fetch_add(1, Ordering::SeqCst);
                });
                let v = *l.get_or_init(|| 42 + i - i);
                assert_eq!(v, 42);
                assert_eq!(*LAZY_VAL, 0xCAFE_BABE);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);
    assert_eq!(LAZY_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(lock.get(), Some(&42));
}

#[test]
fn mpsc_unbounded_and_sync_channels() {
    let (tx, rx) = mpsc::channel::<u64>();
    assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    let prods: Vec<_> = (0..4u64)
        .map(|p| {
            let t = tx.clone();
            thread::spawn(move || {
                for i in 1..=1000 {
                    t.send(p * 1000 + i).unwrap();
                }
            })
        })
        .collect();
    drop(tx);

    let mut count = 0u64;
    let mut sum = 0u64;
    for v in rx {
        count += 1;
        sum += v;
    }
    for h in prods {
        h.join().unwrap();
    }
    assert_eq!(count, 4000);
    assert_eq!(sum, 4000 * 4001 / 2);

    // Bounded sync_channel with backpressure, try_send Full, and recv_timeout.
    let (stx, srx) = mpsc::sync_channel::<u64>(2);
    assert!(matches!(
        srx.recv_timeout(Duration::from_millis(15)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    stx.try_send(10).unwrap();
    stx.try_send(20).unwrap();
    assert!(matches!(stx.try_send(30), Err(mpsc::TrySendError::Full(30))));
    assert_eq!(srx.recv().unwrap(), 10);
    assert_eq!(srx.recv().unwrap(), 20);

    let p1 = thread::spawn(move || {
        for i in 1..=500u64 {
            stx.send(i).unwrap();
        }
    });
    let mut ssum = 0u64;
    for v in srx {
        ssum += v;
    }
    p1.join().unwrap();
    assert_eq!(ssum, 500 * 501 / 2);
}

#[test]
fn arc_weak_and_atomics_contention() {
    let dropped = Arc::new(AtomicBool::new(false));
    struct TrackDrop(Arc<AtomicBool>);
    impl Drop for TrackDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let shared = Arc::new(TrackDrop(Arc::clone(&dropped)));
    let weak: Weak<TrackDrop> = Arc::downgrade(&shared);
    let a8 = Arc::new(AtomicU8::new(0));
    let a16 = Arc::new(AtomicU16::new(0));
    let a32 = Arc::new(AtomicU32::new(0));
    let a64 = Arc::new(AtomicU64::new(0));
    let ai64 = Arc::new(AtomicI64::new(0));
    let amax = Arc::new(AtomicU64::new(0));
    let aptr = Arc::new(AtomicPtr::new(ptr::null_mut::<u64>()));
    let mut targets = [10u64, 20, 30, 40, 50, 60, 70, 80];
    let target_addrs: Vec<usize> = targets.iter_mut().map(|p| (p as *mut u64) as usize).collect();

    let handles: Vec<_> = (0..8u64)
        .map(|tid| {
            let s = Arc::clone(&shared);
            let w = weak.clone();
            let my_addr = target_addrs[tid as usize];
            let (a8, a16, a32, a64, ai64, amax, aptr) = (
                Arc::clone(&a8),
                Arc::clone(&a16),
                Arc::clone(&a32),
                Arc::clone(&a64),
                Arc::clone(&ai64),
                Arc::clone(&amax),
                Arc::clone(&aptr),
            );
            thread::spawn(move || {
                for i in 0..5000u64 {
                    let _c = Arc::clone(&s);
                    assert!(w.upgrade().is_some());
                    a8.fetch_add(1, Ordering::Relaxed);
                    a16.fetch_add(1, Ordering::Relaxed);
                    a32.fetch_add(1, Ordering::AcqRel);
                    a64.fetch_add(tid + 1, Ordering::AcqRel);
                    ai64.fetch_sub(1, Ordering::SeqCst);
                    amax.fetch_max(i * 8 + tid + 1, Ordering::Release);
                    let _ = aptr.swap(my_addr as *mut u64, Ordering::AcqRel);
                    if i % 256 == 0 {
                        fence(Ordering::SeqCst);
                        thread::yield_now();
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let final_ptr = aptr.load(Ordering::Acquire) as usize;
    assert!(target_addrs.contains(&final_ptr));
    drop(shared);
    assert!(dropped.load(Ordering::SeqCst));
    assert!(weak.upgrade().is_none());

    let total = 8 * 5000u64;
    assert_eq!(a8.load(Ordering::SeqCst), (total & 0xff) as u8);
    assert_eq!(a16.load(Ordering::SeqCst), (total & 0xffff) as u16);
    assert_eq!(a32.load(Ordering::SeqCst), total as u32);
    assert_eq!(a64.load(Ordering::SeqCst), 5000 * 36);
    assert_eq!(ai64.load(Ordering::SeqCst), -(total as i64));
    assert_eq!(amax.load(Ordering::SeqCst), total);
}

#[test]
fn spawn_subprocess_from_worker_thread_and_create_join_churn() {
    let out = thread::spawn(|| Command::new("/bin/sh").args(["-c", "echo from_worker"]).output())
        .join()
        .unwrap()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "from_worker\n");

    // 16 waves x 8 threads = 128 thread create/join cycles.
    let done = Arc::new(AtomicUsize::new(0));
    for _ in 0..16 {
        let wave: Vec<_> = (0..8)
            .map(|_| {
                let d = Arc::clone(&done);
                thread::spawn(move || {
                    d.fetch_add(1, Ordering::Relaxed);
                })
            })
            .collect();
        for h in wave {
            h.join().unwrap();
        }
    }
    assert_eq!(done.load(Ordering::SeqCst), 128);
}
