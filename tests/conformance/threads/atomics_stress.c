/* High-contention multi-threaded C11 atomics stress test (plan issue M5-08).
 *
 * Exercises Wasm atomic RMW/CAS/fence instructions and compiler-rt 16-byte
 * atomics under heavy thread contention, explicit preemption, and concurrent
 * signal delivery (`SIGUSR1` via `pthread_kill`).
 */
#define _POSIX_C_SOURCE 200809L
#pragma clang diagnostic ignored "-Watomic-alignment"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

/* --- 1. Multi-width RMW + CAS + max-update stress --- */
#define RMW_THREADS 8
#define RMW_ITERS 25000

static _Atomic uint8_t g_u8_add;
static _Atomic uint16_t g_u16_add;
static _Atomic uint32_t g_u32_add;
static _Atomic uint64_t g_u64_add;
static _Atomic uint64_t g_u64_sub;
static _Atomic uint64_t g_u64_or;
static _Atomic uint64_t g_u64_and;
static _Atomic uint64_t g_u64_xor;
static _Atomic uint32_t g_cas_weak;
static _Atomic uint64_t g_cas_strong;
static _Atomic uint64_t g_cas_max;

static void *rmw_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint64_t bit = 1ULL << (unsigned)tid;
    for (int i = 0; i < RMW_ITERS; i++) {
        atomic_fetch_add_explicit(&g_u8_add, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_u16_add, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_u32_add, 1, memory_order_acq_rel);
        atomic_fetch_add_explicit(&g_u64_add, (uint64_t)(tid + 1), memory_order_acq_rel);
        atomic_fetch_sub_explicit(&g_u64_sub, 1, memory_order_acq_rel);
        atomic_fetch_or_explicit(&g_u64_or, bit, memory_order_relaxed);
        atomic_fetch_and_explicit(&g_u64_and, ~(1ULL << (unsigned)(tid + 8)), memory_order_relaxed);
        atomic_fetch_xor_explicit(&g_u64_xor, (uint64_t)(tid + 1), memory_order_relaxed);

        uint32_t c32 = atomic_load_explicit(&g_cas_weak, memory_order_relaxed);
        while (!atomic_compare_exchange_weak_explicit(
            &g_cas_weak, &c32, c32 + 1, memory_order_acq_rel, memory_order_relaxed)) {
        }

        uint64_t c64 = atomic_load_explicit(&g_cas_strong, memory_order_relaxed);
        while (!atomic_compare_exchange_strong_explicit(
            &g_cas_strong, &c64, c64 + 1, memory_order_seq_cst, memory_order_relaxed)) {
        }

        uint64_t cand = (uint64_t)i * RMW_THREADS + (uint64_t)tid + 1;
        uint64_t cur_max = atomic_load_explicit(&g_cas_max, memory_order_relaxed);
        while (cand > cur_max &&
               !atomic_compare_exchange_weak_explicit(
                   &g_cas_max, &cur_max, cand, memory_order_release, memory_order_relaxed)) {
        }

        if ((i & 511) == 0) {
            sched_yield();
        }
    }
    return NULL;
}

static void test_rmw_and_cas(void) {
    uint64_t total_ops = (uint64_t)RMW_THREADS * RMW_ITERS;
    atomic_store(&g_u8_add, 0);
    atomic_store(&g_u16_add, 0);
    atomic_store(&g_u32_add, 0);
    atomic_store(&g_u64_add, 0);
    atomic_store(&g_u64_sub, total_ops + 777);
    atomic_store(&g_u64_or, 0);
    atomic_store(&g_u64_and, ~0ULL);
    atomic_store(&g_u64_xor, 0);
    atomic_store(&g_cas_weak, 0);
    atomic_store(&g_cas_strong, 0);
    atomic_store(&g_cas_max, 0);

    pthread_t th[RMW_THREADS];
    for (int i = 0; i < RMW_THREADS; i++) {
        CHECK(pthread_create(&th[i], NULL, rmw_worker, (void *)(intptr_t)i) == 0,
              "pthread_create rmw");
    }
    for (int i = 0; i < RMW_THREADS; i++) {
        CHECK(pthread_join(th[i], NULL) == 0, "pthread_join rmw");
    }

    uint64_t exp_u64_add = (uint64_t)RMW_ITERS * ((uint64_t)RMW_THREADS * (RMW_THREADS + 1) / 2);
    uint64_t exp_xor = 0;
    if (RMW_ITERS & 1) {
        for (int i = 0; i < RMW_THREADS; i++) exp_xor ^= (uint64_t)(i + 1);
    }
    CHECK(atomic_load(&g_u8_add) == (uint8_t)(total_ops & 0xFF), "u8 fetch_add");
    CHECK(atomic_load(&g_u16_add) == (uint16_t)(total_ops & 0xFFFF), "u16 fetch_add");
    CHECK(atomic_load(&g_u32_add) == (uint32_t)total_ops, "u32 fetch_add");
    CHECK(atomic_load(&g_u64_add) == exp_u64_add, "u64 fetch_add");
    CHECK(atomic_load(&g_u64_sub) == 777, "u64 fetch_sub");
    CHECK(atomic_load(&g_u64_or) == ((1ULL << RMW_THREADS) - 1), "u64 fetch_or");
    CHECK(atomic_load(&g_u64_and) == ~(((1ULL << RMW_THREADS) - 1) << 8), "u64 fetch_and");
    CHECK(atomic_load(&g_u64_xor) == exp_xor, "u64 fetch_xor");
    CHECK(atomic_load(&g_cas_weak) == (uint32_t)total_ops, "cas_weak");
    CHECK(atomic_load(&g_cas_strong) == total_ops, "cas_strong");
    CHECK(atomic_load(&g_cas_max) == total_ops, "cas_max");
    printf("ok rmw_and_cas (%llu ops)\n", (unsigned long long)total_ops);
}

/* --- 2. Lock-free generation-tagged Treiber stack --- */
#define TREIBER_THREADS 8
#define TREIBER_NODES_PER_THREAD 3000
#define TREIBER_TOTAL (TREIBER_THREADS * TREIBER_NODES_PER_THREAD)
#define TREIBER_NULL 0xFFFFFFFFU

typedef struct {
    uint32_t next;
    uint32_t payload;
} TreiberNode;

static TreiberNode g_nodes[TREIBER_TOTAL];
static _Atomic uint64_t g_treiber_head;
static _Atomic uint32_t g_popped_flags[TREIBER_TOTAL];
static _Atomic uint64_t g_pop_sum;

static uint64_t pack_head(uint32_t gen, uint32_t idx) {
    return ((uint64_t)gen << 32) | (uint64_t)idx;
}

static void treiber_push(uint32_t idx) {
    uint64_t old = atomic_load_explicit(&g_treiber_head, memory_order_relaxed);
    for (;;) {
        uint32_t gen = (uint32_t)(old >> 32);
        uint32_t head_idx = (uint32_t)(old & 0xFFFFFFFFU);
        g_nodes[idx].next = head_idx;
        uint64_t next = pack_head(gen + 1, idx);
        if (atomic_compare_exchange_weak_explicit(
                &g_treiber_head, &old, next, memory_order_release, memory_order_relaxed)) {
            return;
        }
    }
}

static uint32_t treiber_pop(void) {
    uint64_t old = atomic_load_explicit(&g_treiber_head, memory_order_acquire);
    for (;;) {
        uint32_t gen = (uint32_t)(old >> 32);
        uint32_t head_idx = (uint32_t)(old & 0xFFFFFFFFU);
        if (head_idx == TREIBER_NULL) {
            return TREIBER_NULL;
        }
        uint32_t next_idx = g_nodes[head_idx].next;
        uint64_t next = pack_head(gen + 1, next_idx);
        if (atomic_compare_exchange_weak_explicit(
                &g_treiber_head, &old, next, memory_order_acq_rel, memory_order_acquire)) {
            return head_idx;
        }
    }
}

static void *treiber_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint32_t base = (uint32_t)(tid * TREIBER_NODES_PER_THREAD);
    uint64_t local_sum = 0;
    for (uint32_t i = 0; i < TREIBER_NODES_PER_THREAD; i++) {
        uint32_t idx = base + i;
        g_nodes[idx].payload = idx + 1;
        treiber_push(idx);
        if ((i & 3) == 0) {
            uint32_t popped = treiber_pop();
            if (popped != TREIBER_NULL) {
                uint32_t prev = atomic_fetch_add(&g_popped_flags[popped], 1);
                CHECK(prev == 0, "treiber double pop");
                local_sum += g_nodes[popped].payload;
            }
        }
        if ((i & 255) == 0) sched_yield();
    }
    for (;;) {
        uint32_t popped = treiber_pop();
        if (popped == TREIBER_NULL) break;
        uint32_t prev = atomic_fetch_add(&g_popped_flags[popped], 1);
        CHECK(prev == 0, "treiber double pop drain");
        local_sum += g_nodes[popped].payload;
    }
    atomic_fetch_add(&g_pop_sum, local_sum);
    return NULL;
}

static void test_treiber_stack(void) {
    atomic_store(&g_treiber_head, pack_head(0, TREIBER_NULL));
    atomic_store(&g_pop_sum, 0);
    for (uint32_t i = 0; i < TREIBER_TOTAL; i++) {
        atomic_store(&g_popped_flags[i], 0);
    }

    pthread_t th[TREIBER_THREADS];
    for (int i = 0; i < TREIBER_THREADS; i++) {
        CHECK(pthread_create(&th[i], NULL, treiber_worker, (void *)(intptr_t)i) == 0,
              "pthread_create treiber");
    }
    for (int i = 0; i < TREIBER_THREADS; i++) {
        CHECK(pthread_join(th[i], NULL) == 0, "pthread_join treiber");
    }

    /* Drain any nodes pushed after a thread finished its drain loop. */
    uint64_t rem = 0;
    for (;;) {
        uint32_t popped = treiber_pop();
        if (popped == TREIBER_NULL) break;
        uint32_t prev = atomic_fetch_add(&g_popped_flags[popped], 1);
        CHECK(prev == 0, "treiber double pop final");
        rem += g_nodes[popped].payload;
    }
    atomic_fetch_add(&g_pop_sum, rem);

    for (uint32_t i = 0; i < TREIBER_TOTAL; i++) {
        CHECK(atomic_load(&g_popped_flags[i]) == 1, "treiber missing node");
    }
    uint64_t expected_sum = (uint64_t)TREIBER_TOTAL * (TREIBER_TOTAL + 1) / 2;
    CHECK(atomic_load(&g_pop_sum) == expected_sum, "treiber sum mismatch");
    printf("ok treiber_stack (%u nodes)\n", (unsigned)TREIBER_TOTAL);
}

/* --- 3. Lock-free Vyukov bounded MPMC ring buffer --- */
#define MPMC_CAP 64
#define MPMC_MASK (MPMC_CAP - 1)
#define MPMC_PRODUCERS 4
#define MPMC_CONSUMERS 4
#define MPMC_PER_PROD 12000
#define MPMC_TOTAL (MPMC_PRODUCERS * MPMC_PER_PROD)

typedef struct {
    _Atomic uint64_t seq;
    uint64_t val;
} MpmcSlot;

static MpmcSlot g_mpmc_slots[MPMC_CAP];
static _Atomic uint64_t g_mpmc_enq;
static _Atomic uint64_t g_mpmc_deq;
static _Atomic uint64_t g_mpmc_cons_sum;
static _Atomic uint64_t g_mpmc_cons_cnt;

static void mpmc_push(uint64_t val) {
    uint64_t pos = atomic_load_explicit(&g_mpmc_enq, memory_order_relaxed);
    for (;;) {
        MpmcSlot *slot = &g_mpmc_slots[pos & MPMC_MASK];
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        int64_t diff = (int64_t)seq - (int64_t)pos;
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(
                    &g_mpmc_enq, &pos, pos + 1, memory_order_relaxed, memory_order_relaxed)) {
                slot->val = val;
                atomic_store_explicit(&slot->seq, pos + 1, memory_order_release);
                return;
            }
        } else if (diff < 0) {
            sched_yield();
            pos = atomic_load_explicit(&g_mpmc_enq, memory_order_relaxed);
        } else {
            pos = atomic_load_explicit(&g_mpmc_enq, memory_order_relaxed);
        }
    }
}

static uint64_t mpmc_pop(void) {
    uint64_t pos = atomic_load_explicit(&g_mpmc_deq, memory_order_relaxed);
    for (;;) {
        MpmcSlot *slot = &g_mpmc_slots[pos & MPMC_MASK];
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        int64_t diff = (int64_t)seq - (int64_t)(pos + 1);
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(
                    &g_mpmc_deq, &pos, pos + 1, memory_order_relaxed, memory_order_relaxed)) {
                uint64_t val = slot->val;
                atomic_store_explicit(&slot->seq, pos + MPMC_CAP, memory_order_release);
                return val;
            }
        } else if (diff < 0) {
            sched_yield();
            pos = atomic_load_explicit(&g_mpmc_deq, memory_order_relaxed);
        } else {
            pos = atomic_load_explicit(&g_mpmc_deq, memory_order_relaxed);
        }
    }
}

static void *mpmc_producer(void *arg) {
    uint64_t base = (uint64_t)(intptr_t)arg * MPMC_PER_PROD;
    for (uint64_t i = 1; i <= MPMC_PER_PROD; i++) {
        mpmc_push(base + i);
    }
    return NULL;
}

static void *mpmc_consumer(void *arg) {
    (void)arg;
    uint64_t local_sum = 0;
    for (uint64_t i = 0; i < MPMC_PER_PROD; i++) {
        local_sum += mpmc_pop();
    }
    atomic_fetch_add(&g_mpmc_cons_sum, local_sum);
    atomic_fetch_add(&g_mpmc_cons_cnt, MPMC_PER_PROD);
    return NULL;
}

static void test_mpmc_ring(void) {
    for (uint64_t i = 0; i < MPMC_CAP; i++) {
        atomic_store(&g_mpmc_slots[i].seq, i);
        g_mpmc_slots[i].val = 0;
    }
    atomic_store(&g_mpmc_enq, 0);
    atomic_store(&g_mpmc_deq, 0);
    atomic_store(&g_mpmc_cons_sum, 0);
    atomic_store(&g_mpmc_cons_cnt, 0);

    pthread_t prods[MPMC_PRODUCERS], cons[MPMC_CONSUMERS];
    for (int i = 0; i < MPMC_PRODUCERS; i++) {
        CHECK(pthread_create(&prods[i], NULL, mpmc_producer, (void *)(intptr_t)i) == 0,
              "pthread_create mpmc_prod");
    }
    for (int i = 0; i < MPMC_CONSUMERS; i++) {
        CHECK(pthread_create(&cons[i], NULL, mpmc_consumer, NULL) == 0,
              "pthread_create mpmc_cons");
    }
    for (int i = 0; i < MPMC_PRODUCERS; i++) {
        CHECK(pthread_join(prods[i], NULL) == 0, "pthread_join mpmc_prod");
    }
    for (int i = 0; i < MPMC_CONSUMERS; i++) {
        CHECK(pthread_join(cons[i], NULL) == 0, "pthread_join mpmc_cons");
    }

    uint64_t expected_sum = (uint64_t)MPMC_TOTAL * (MPMC_TOTAL + 1) / 2;
    CHECK(atomic_load(&g_mpmc_cons_cnt) == MPMC_TOTAL, "mpmc count");
    CHECK(atomic_load(&g_mpmc_cons_sum) == expected_sum, "mpmc sum");
    printf("ok mpmc_ring (%u items)\n", (unsigned)MPMC_TOTAL);
}

/* --- 4. SeqLock with acquire/release atomic_thread_fence --- */
#define SEQLOCK_WRITES 15000
#define SEQLOCK_READERS 6

static _Atomic uint64_t g_seq;
static _Atomic uint64_t g_seq_data[4];
static _Atomic int g_seq_done;
static _Atomic uint64_t g_seq_reads;

static void *seqlock_writer(void *arg) {
    (void)arg;
    for (uint64_t v = 1; v <= SEQLOCK_WRITES; v++) {
        uint64_t s = atomic_load_explicit(&g_seq, memory_order_relaxed);
        atomic_store_explicit(&g_seq, s + 1, memory_order_relaxed);
        atomic_thread_fence(memory_order_release);
        atomic_store_explicit(&g_seq_data[0], v, memory_order_relaxed);
        atomic_store_explicit(&g_seq_data[1], v * 3 + 1, memory_order_relaxed);
        atomic_store_explicit(&g_seq_data[2], v * 7 + 5, memory_order_relaxed);
        atomic_store_explicit(&g_seq_data[3], ~v, memory_order_relaxed);
        atomic_thread_fence(memory_order_release);
        atomic_store_explicit(&g_seq, s + 2, memory_order_relaxed);
        if ((v & 255) == 0) sched_yield();
    }
    atomic_store_explicit(&g_seq_done, 1, memory_order_release);
    return NULL;
}

static void *seqlock_reader(void *arg) {
    (void)arg;
    uint64_t ok_reads = 0;
    while (!atomic_load_explicit(&g_seq_done, memory_order_acquire) || ok_reads < 100) {
        uint64_t s1 = atomic_load_explicit(&g_seq, memory_order_relaxed);
        if (s1 & 1) {
            sched_yield();
            continue;
        }
        atomic_thread_fence(memory_order_acquire);
        uint64_t d0 = atomic_load_explicit(&g_seq_data[0], memory_order_relaxed);
        uint64_t d1 = atomic_load_explicit(&g_seq_data[1], memory_order_relaxed);
        uint64_t d2 = atomic_load_explicit(&g_seq_data[2], memory_order_relaxed);
        uint64_t d3 = atomic_load_explicit(&g_seq_data[3], memory_order_relaxed);
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&g_seq, memory_order_relaxed);
        if (s1 == s2) {
            if (d0 != 0) {
                CHECK(d1 == d0 * 3 + 1 && d2 == d0 * 7 + 5 && d3 == ~d0, "seqlock torn read");
            }
            ok_reads++;
            if ((ok_reads & 511) == 0) sched_yield();
        }
    }
    atomic_fetch_add(&g_seq_reads, ok_reads);
    return NULL;
}

static void test_seqlock(void) {
    atomic_store(&g_seq, 0);
    for (int i = 0; i < 4; i++) atomic_store(&g_seq_data[i], 0);
    atomic_store(&g_seq_done, 0);
    atomic_store(&g_seq_reads, 0);

    pthread_t w, rs[SEQLOCK_READERS];
    CHECK(pthread_create(&w, NULL, seqlock_writer, NULL) == 0, "pthread_create seq_w");
    for (int i = 0; i < SEQLOCK_READERS; i++) {
        CHECK(pthread_create(&rs[i], NULL, seqlock_reader, NULL) == 0, "pthread_create seq_r");
    }
    CHECK(pthread_join(w, NULL) == 0, "pthread_join seq_w");
    for (int i = 0; i < SEQLOCK_READERS; i++) {
        CHECK(pthread_join(rs[i], NULL) == 0, "pthread_join seq_r");
    }
    CHECK(atomic_load(&g_seq_reads) >= SEQLOCK_READERS * 100, "seqlock read count");
    printf("ok seqlock (%llu verified snapshots)\n",
           (unsigned long long)atomic_load(&g_seq_reads));
}

/* --- 5. Ticket spinlock + 16-byte atomics + exchange ring --- */
#define TICKET_THREADS 8
#define TICKET_ITERS 8000

static _Atomic uint32_t g_ticket_next;
static _Atomic uint32_t g_ticket_serving;
static _Atomic int g_in_cs;
static uint64_t g_cs_sum;
static _Atomic unsigned __int128 g_u128_sum;

static void *ticket_and_u128_worker(void *arg) {
    uint64_t id = (uint64_t)(intptr_t)arg + 1;
    for (int i = 0; i < TICKET_ITERS; i++) {
        uint32_t my_ticket = atomic_fetch_add_explicit(&g_ticket_next, 1, memory_order_relaxed);
        while (atomic_load_explicit(&g_ticket_serving, memory_order_acquire) != my_ticket) {
            sched_yield();
        }
        int prev = atomic_fetch_add_explicit(&g_in_cs, 1, memory_order_relaxed);
        CHECK(prev == 0, "ticket lock mutual exclusion violated");
        g_cs_sum += id;
        atomic_fetch_sub_explicit(&g_in_cs, 1, memory_order_relaxed);
        atomic_store_explicit(&g_ticket_serving, my_ticket + 1, memory_order_release);

        unsigned __int128 delta = ((unsigned __int128)id << 64) | 1ULL;
        unsigned __int128 cur = atomic_load(&g_u128_sum);
        while (!atomic_compare_exchange_weak(&g_u128_sum, &cur, cur + delta)) {
        }
    }
    return NULL;
}

static void test_ticket_and_u128(void) {
    atomic_store(&g_ticket_next, 0);
    atomic_store(&g_ticket_serving, 0);
    atomic_store(&g_in_cs, 0);
    g_cs_sum = 0;
    atomic_store(&g_u128_sum, 0);

    pthread_t th[TICKET_THREADS];
    for (int i = 0; i < TICKET_THREADS; i++) {
        CHECK(pthread_create(&th[i], NULL, ticket_and_u128_worker, (void *)(intptr_t)i) == 0,
              "pthread_create ticket");
    }
    for (int i = 0; i < TICKET_THREADS; i++) {
        CHECK(pthread_join(th[i], NULL) == 0, "pthread_join ticket");
    }

    uint64_t exp_sum = (uint64_t)TICKET_ITERS * ((uint64_t)TICKET_THREADS * (TICKET_THREADS + 1) / 2);
    uint64_t exp_cnt = (uint64_t)TICKET_THREADS * TICKET_ITERS;
    unsigned __int128 v128 = atomic_load(&g_u128_sum);
    CHECK(g_cs_sum == exp_sum, "ticket cs sum");
    CHECK((uint64_t)(v128 >> 64) == exp_sum, "u128 hi sum");
    CHECK((uint64_t)(v128 & 0xFFFFFFFFFFFFFFFFULL) == exp_cnt, "u128 lo count");
    printf("ok ticket_and_u128 (%llu ops)\n", (unsigned long long)exp_cnt);
}

/* --- 6. Atomic exchange token ring --- */
#define RING_THREADS 8
#define RING_ROUNDS 2000

static _Atomic int g_ring_slot[RING_THREADS];
static _Atomic uint64_t g_ring_hops;

static void *ring_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    int next = (id + 1) % RING_THREADS;
    for (int r = 0; r < RING_ROUNDS; r++) {
        while (atomic_exchange_explicit(&g_ring_slot[id], 0, memory_order_acq_rel) == 0) {
            sched_yield();
        }
        atomic_fetch_add_explicit(&g_ring_hops, 1, memory_order_relaxed);
        int prev = atomic_exchange_explicit(&g_ring_slot[next], 1, memory_order_release);
        CHECK(prev == 0, "token duplicated in ring");
    }
    return NULL;
}

static void test_exchange_ring(void) {
    for (int i = 0; i < RING_THREADS; i++) atomic_store(&g_ring_slot[i], 0);
    atomic_store(&g_ring_hops, 0);
    atomic_store(&g_ring_slot[0], 1);

    pthread_t th[RING_THREADS];
    for (int i = 0; i < RING_THREADS; i++) {
        CHECK(pthread_create(&th[i], NULL, ring_worker, (void *)(intptr_t)i) == 0,
              "pthread_create ring");
    }
    for (int i = 0; i < RING_THREADS; i++) {
        CHECK(pthread_join(th[i], NULL) == 0, "pthread_join ring");
    }
    CHECK(atomic_load(&g_ring_hops) == (uint64_t)RING_THREADS * RING_ROUNDS, "ring hops");
    CHECK(atomic_load(&g_ring_slot[0]) == 1, "token returned to slot 0");
    printf("ok exchange_ring (%llu hops)\n", (unsigned long long)atomic_load(&g_ring_hops));
}

/* --- 7. Atomics under concurrent SIGUSR1 delivery --- */
#define SIG_WORKERS 6
#define SIG_ITERS 25000

static _Atomic uint64_t g_sig_delivered;
static _Atomic uint64_t g_sig_work_add;
static _Atomic uint64_t g_sig_work_cas;
static _Atomic int g_sig_stop;

static void sigusr1_handler(int signo) {
    (void)signo;
    atomic_fetch_add_explicit(&g_sig_delivered, 1, memory_order_relaxed);
}

static void *sig_atomic_worker(void *arg) {
    (void)arg;
    for (int i = 0; i < SIG_ITERS; i++) {
        atomic_fetch_add_explicit(&g_sig_work_add, 1, memory_order_acq_rel);
        uint64_t cur = atomic_load_explicit(&g_sig_work_cas, memory_order_relaxed);
        while (!atomic_compare_exchange_weak_explicit(
            &g_sig_work_cas, &cur, cur + 1, memory_order_acq_rel, memory_order_relaxed)) {
        }
        if ((i & 511) == 0) sched_yield();
    }
    return NULL;
}

static void test_atomics_with_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigusr1_handler;
    sa.sa_flags = SA_RESTART;
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction SIGUSR1");

    atomic_store(&g_sig_delivered, 0);
    atomic_store(&g_sig_work_add, 0);
    atomic_store(&g_sig_work_cas, 0);
    atomic_store(&g_sig_stop, 0);

    pthread_t workers[SIG_WORKERS];
    for (int i = 0; i < SIG_WORKERS; i++) {
        CHECK(pthread_create(&workers[i], NULL, sig_atomic_worker, NULL) == 0,
              "pthread_create sig_worker");
    }

    int sent = 0;
    for (int round = 0; round < 200; round++) {
        int any_alive = 0;
        for (int i = 0; i < SIG_WORKERS; i++) {
            int rc = pthread_kill(workers[i], SIGUSR1);
            if (rc == 0) {
                sent++;
                any_alive = 1;
            }
        }
        if (!any_alive) break;
        sched_yield();
    }

    for (int i = 0; i < SIG_WORKERS; i++) {
        CHECK(pthread_join(workers[i], NULL) == 0, "pthread_join sig_worker");
    }

    uint64_t exp = (uint64_t)SIG_WORKERS * SIG_ITERS;
    CHECK(atomic_load(&g_sig_work_add) == exp, "sig worker fetch_add");
    CHECK(atomic_load(&g_sig_work_cas) == exp, "sig worker cas");
    CHECK(atomic_load(&g_sig_delivered) > 0, "expected at least one SIGUSR1 delivery");
    printf("ok atomics_with_signals (ops=%llu sent=%d delivered=%llu)\n",
           (unsigned long long)exp, sent, (unsigned long long)atomic_load(&g_sig_delivered));
}

int main(void) {
    test_rmw_and_cas();
    test_treiber_stack();
    test_mpmc_ring();
    test_seqlock();
    test_ticket_and_u128();
    test_exchange_ring();
    test_atomics_with_signals();
    printf("ALL ATOMICS STRESS TESTS PASSED\n");
    return 0;
}
