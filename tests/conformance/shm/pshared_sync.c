/* Process-shared synchronization conformance suite (plan issue M6-08).
 *
 * Exercises musl's `PTHREAD_PROCESS_SHARED` mutexes (normal, recursive,
 * errorcheck, robust, priority-inheritance, timedlock), condition variables
 * (`signal`, `broadcast`, `CLOCK_REALTIME` & `CLOCK_MONOTONIC` `timedwait`),
 * unnamed (`sem_init(pshared=1)`) and named (`sem_open`/`sem_unlink`) POSIX
 * semaphores, process-shared rwlocks and barriers, across `fork` AND
 * independent `execv` processes mapping `shm_open` / `memfd_create` /
 * `MAP_SHARED | MAP_ANONYMOUS` at distinct virtual addresses and VMA offsets.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL [%s:%d pid=%d]: %s (errno=%d %s)\n",            \
                    __FILE__, __LINE__, (int)getpid(), (msg), errno,              \
                    strerror(errno));                                             \
            _exit(1);                                                             \
        }                                                                         \
    } while (0)

#define CHECK_RC(rc, expected, msg)                                               \
    do {                                                                          \
        int _rc = (rc);                                                           \
        if (_rc != (expected)) {                                                  \
            fprintf(stderr, "FAIL [%s:%d pid=%d]: %s: got %d (%s), want %d\n",    \
                    __FILE__, __LINE__, (int)getpid(), (msg), _rc, strerror(_rc), \
                    (expected));                                                  \
            _exit(1);                                                             \
        }                                                                         \
    } while (0)

static const char *g_self_exe = NULL;

static struct timespec add_ms(clockid_t clk, long ms) {
    struct timespec ts;
    CHECK(clock_gettime(clk, &ts) == 0, "clock_gettime");
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}

static void sleep_ms(long ms) {
    struct timespec req = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

static void wait_child_ok(pid_t pid, const char *label) {
    int st = 0;
    pid_t r;
    do {
        r = waitpid(pid, &st, 0);
    } while (r == -1 && errno == EINTR);
    CHECK(r == pid, label);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: child %s (pid=%d) status=0x%x\n", label, (int)pid, st);
        _exit(1);
    }
}

static void spin_barrier(_Atomic int *count, int parties) {
    atomic_fetch_add_explicit(count, 1, memory_order_acq_rel);
    while (atomic_load_explicit(count, memory_order_acquire) < parties) {
        sched_yield();
    }
}

/* =========================================================================
 * 1. Process-shared normal mutex contention across 4 forked processes
 * ========================================================================= */
typedef struct {
    pthread_mutex_t mtx;
    _Atomic int ready;
    _Atomic int in_cs;
    _Atomic int overlaps;
    uint64_t counter;
} MutexStressShm;

static void test_pshared_mutex_fork_contention(void) {
    const int PROCS = 4;
    const int ITERS = 1500;
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    MutexStressShm *s = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(s != MAP_FAILED, "mmap shared anon");
    memset(s, 0, sizeof(*s));

    pthread_mutexattr_t attr;
    CHECK_RC(pthread_mutexattr_init(&attr), 0, "mutexattr_init");
    CHECK_RC(pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED), 0, "setpshared");
    CHECK_RC(pthread_mutex_init(&s->mtx, &attr), 0, "mutex_init");
    CHECK_RC(pthread_mutexattr_destroy(&attr), 0, "mutexattr_destroy");

    fflush(stdout);
    pid_t pids[4];
    for (int p = 0; p < PROCS; p++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork mutex stress");
        if (pid == 0) {
            spin_barrier(&s->ready, PROCS);
            for (int i = 0; i < ITERS; i++) {
                CHECK_RC(pthread_mutex_lock(&s->mtx), 0, "child mutex_lock");
                if (atomic_fetch_add(&s->in_cs, 1) != 0) {
                    atomic_fetch_add(&s->overlaps, 1);
                }
                uint64_t v = s->counter;
                if ((i & 15) == 0) {
                    sched_yield();
                }
                s->counter = v + 1;
                atomic_fetch_sub(&s->in_cs, 1);
                CHECK_RC(pthread_mutex_unlock(&s->mtx), 0, "child mutex_unlock");
            }
            _exit(0);
        }
        pids[p] = pid;
    }
    for (int p = 0; p < PROCS; p++) {
        wait_child_ok(pids[p], "mutex_stress");
    }

    CHECK(atomic_load(&s->overlaps) == 0, "mutex overlap detected");
    CHECK(s->counter == (uint64_t)PROCS * (uint64_t)ITERS, "mutex lost updates");
    CHECK_RC(pthread_mutex_destroy(&s->mtx), 0, "mutex_destroy");
    CHECK(munmap(s, ps) == 0, "munmap mutex stress");
    printf("ok pshared_mutex_fork_contention (%llu ops)\n",
           (unsigned long long)((uint64_t)PROCS * (uint64_t)ITERS));
}

/* =========================================================================
 * 2. Recursive, errorcheck, and timedlock mutex across processes
 * ========================================================================= */
typedef struct {
    pthread_mutex_t rec;
    pthread_mutex_t errchk;
    _Atomic int step;
} MutexTypesShm;

static void test_pshared_mutex_types_and_timedlock(void) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    MutexTypesShm *s = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(s != MAP_FAILED, "mmap mutex types");
    memset(s, 0, sizeof(*s));

    pthread_mutexattr_t attr;
    CHECK_RC(pthread_mutexattr_init(&attr), 0, "attr init");
    CHECK_RC(pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED), 0, "pshared");
    CHECK_RC(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE), 0, "recursive");
    CHECK_RC(pthread_mutex_init(&s->rec, &attr), 0, "rec init");
    CHECK_RC(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK), 0, "errorcheck");
    CHECK_RC(pthread_mutex_init(&s->errchk, &attr), 0, "errchk init");
    CHECK_RC(pthread_mutexattr_destroy(&attr), 0, "attr destroy");

    fflush(stdout);
    pid_t pid = fork();
    CHECK(pid >= 0, "fork mutex types");
    if (pid == 0) {
        /* Lock recursive twice, errorcheck once (verify EDEADLK on second). */
        CHECK_RC(pthread_mutex_lock(&s->rec), 0, "rec lock 1");
        CHECK_RC(pthread_mutex_lock(&s->rec), 0, "rec lock 2");
        CHECK_RC(pthread_mutex_lock(&s->errchk), 0, "errchk lock");
        CHECK_RC(pthread_mutex_lock(&s->errchk), EDEADLK, "errchk EDEADLK");

        atomic_store_explicit(&s->step, 1, memory_order_release);
        while (atomic_load_explicit(&s->step, memory_order_acquire) < 2) {
            sched_yield();
        }

        /* Release one recursive level; parent must still see EBUSY. */
        CHECK_RC(pthread_mutex_unlock(&s->rec), 0, "rec unlock 1");
        atomic_store_explicit(&s->step, 3, memory_order_release);
        while (atomic_load_explicit(&s->step, memory_order_acquire) < 4) {
            sched_yield();
        }

        /* Release both locks. */
        CHECK_RC(pthread_mutex_unlock(&s->rec), 0, "rec unlock 2");
        CHECK_RC(pthread_mutex_unlock(&s->errchk), 0, "errchk unlock");
        _exit(0);
    }

    while (atomic_load_explicit(&s->step, memory_order_acquire) < 1) {
        sched_yield();
    }

    CHECK_RC(pthread_mutex_trylock(&s->rec), EBUSY, "parent rec trylock EBUSY");
    CHECK_RC(pthread_mutex_trylock(&s->errchk), EBUSY, "parent errchk trylock EBUSY");
    CHECK_RC(pthread_mutex_unlock(&s->errchk), EPERM, "parent errchk unlock EPERM");

    struct timespec dl = add_ms(CLOCK_REALTIME, 35);
    CHECK_RC(pthread_mutex_timedlock(&s->rec, &dl), ETIMEDOUT, "parent rec timedlock ETIMEDOUT");

    atomic_store_explicit(&s->step, 2, memory_order_release);
    while (atomic_load_explicit(&s->step, memory_order_acquire) < 3) {
        sched_yield();
    }
    CHECK_RC(pthread_mutex_trylock(&s->rec), EBUSY, "parent rec still EBUSY after 1 unlock");

    atomic_store_explicit(&s->step, 4, memory_order_release);
    struct timespec dl2 = add_ms(CLOCK_REALTIME, 5000);
    CHECK_RC(pthread_mutex_timedlock(&s->rec, &dl2), 0, "parent rec timedlock acquires");
    CHECK_RC(pthread_mutex_lock(&s->errchk), 0, "parent errchk acquires");
    CHECK_RC(pthread_mutex_unlock(&s->rec), 0, "parent rec unlock");
    CHECK_RC(pthread_mutex_unlock(&s->errchk), 0, "parent errchk unlock");

    wait_child_ok(pid, "mutex_types");
    CHECK_RC(pthread_mutex_destroy(&s->rec), 0, "rec destroy");
    CHECK_RC(pthread_mutex_destroy(&s->errchk), 0, "errchk destroy");
    CHECK(munmap(s, ps) == 0, "munmap mutex types");
    printf("ok pshared_mutex_types_and_timedlock\n");
}

/* =========================================================================
 * 3. Process-shared ROBUST and PRIO_INHERIT mutexes (exit & SIGKILL death)
 * ========================================================================= */
typedef struct {
    pthread_mutex_t robust_recover;
    pthread_mutex_t robust_unrecov;
    pthread_mutex_t pi_mtx;
    _Atomic int ready;
    _Atomic int in_cs;
    _Atomic int overlaps;
    uint64_t pi_counter;
} RobustPiShm;

static void test_pshared_mutex_robust_and_pi(void) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    RobustPiShm *s = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(s != MAP_FAILED, "mmap robust pi");
    memset(s, 0, sizeof(*s));

    pthread_mutexattr_t attr;
    CHECK_RC(pthread_mutexattr_init(&attr), 0, "attr init");
    CHECK_RC(pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED), 0, "pshared");
    CHECK_RC(pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST), 0, "robust");
    CHECK_RC(pthread_mutex_init(&s->robust_recover, &attr), 0, "robust_recover init");
    CHECK_RC(pthread_mutex_init(&s->robust_unrecov, &attr), 0, "robust_unrecov init");

    CHECK_RC(pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT), 0, "pi");
    CHECK_RC(pthread_mutex_init(&s->pi_mtx, &attr), 0, "pi_mtx init");
    CHECK_RC(pthread_mutexattr_destroy(&attr), 0, "attr destroy");

    /* 3a: Child locks robust_recover and dies via _exit(0); parent recovers. */
    fflush(stdout);
    pid_t pid = fork();
    CHECK(pid >= 0, "fork robust exit");
    if (pid == 0) {
        CHECK_RC(pthread_mutex_lock(&s->robust_recover), 0, "child lock robust_recover");
        atomic_store_explicit(&s->ready, 1, memory_order_release);
        sleep_ms(15);
        _exit(0);
    }
    while (atomic_load_explicit(&s->ready, memory_order_acquire) < 1) {
        sched_yield();
    }
    CHECK_RC(pthread_mutex_lock(&s->robust_recover), EOWNERDEAD, "robust _exit EOWNERDEAD");
    CHECK_RC(pthread_mutex_consistent(&s->robust_recover), 0, "robust consistent");
    CHECK_RC(pthread_mutex_unlock(&s->robust_recover), 0, "robust unlock");
    wait_child_ok(pid, "robust_exit");
    /* Verify recovered mutex locks normally. */
    CHECK_RC(pthread_mutex_lock(&s->robust_recover), 0, "robust relock after consistent");
    CHECK_RC(pthread_mutex_unlock(&s->robust_recover), 0, "robust relock unlock");

    /* 3b: Child locks robust_unrecov and is killed with SIGKILL; parent unlocks
     * without consistent -> next lock must fail with ENOTRECOVERABLE. */
    atomic_store(&s->ready, 0);
    fflush(stdout);
    pid = fork();
    CHECK(pid >= 0, "fork robust kill");
    if (pid == 0) {
        CHECK_RC(pthread_mutex_lock(&s->robust_unrecov), 0, "child lock robust_unrecov");
        atomic_store_explicit(&s->ready, 1, memory_order_release);
        for (;;) {
            pause();
        }
    }
    while (atomic_load_explicit(&s->ready, memory_order_acquire) < 1) {
        sched_yield();
    }
    CHECK(kill(pid, SIGKILL) == 0, "kill SIGKILL robust holder");
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid, "waitpid robust killed");
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "child killed by SIGKILL");

    CHECK_RC(pthread_mutex_lock(&s->robust_unrecov), EOWNERDEAD, "robust SIGKILL EOWNERDEAD");
    CHECK_RC(pthread_mutex_unlock(&s->robust_unrecov), 0, "robust unlock without consistent");
    CHECK_RC(pthread_mutex_lock(&s->robust_unrecov), ENOTRECOVERABLE, "robust ENOTRECOVERABLE");

    /* 3c: PI + robust contention across 3 forked processes, then PI owner death. */
    atomic_store(&s->ready, 0);
    const int PI_PROCS = 3;
    const int PI_ITERS = 600;
    fflush(stdout);
    pid_t pids[3];
    for (int p = 0; p < PI_PROCS; p++) {
        pid_t cp = fork();
        CHECK(cp >= 0, "fork pi stress");
        if (cp == 0) {
            spin_barrier(&s->ready, PI_PROCS);
            for (int i = 0; i < PI_ITERS; i++) {
                CHECK_RC(pthread_mutex_lock(&s->pi_mtx), 0, "pi lock");
                if (atomic_fetch_add(&s->in_cs, 1) != 0) {
                    atomic_fetch_add(&s->overlaps, 1);
                }
                uint64_t v = s->pi_counter;
                if ((i & 15) == 0) {
                    sched_yield();
                }
                s->pi_counter = v + 1;
                atomic_fetch_sub(&s->in_cs, 1);
                CHECK_RC(pthread_mutex_unlock(&s->pi_mtx), 0, "pi unlock");
            }
            _exit(0);
        }
        pids[p] = cp;
    }
    for (int p = 0; p < PI_PROCS; p++) {
        wait_child_ok(pids[p], "pi_stress");
    }
    CHECK(atomic_load(&s->overlaps) == 0, "pi overlap");
    CHECK(s->pi_counter == (uint64_t)PI_PROCS * (uint64_t)PI_ITERS, "pi lost updates");

    /* PI + robust owner death while parent waits. */
    atomic_store(&s->ready, 0);
    fflush(stdout);
    pid = fork();
    CHECK(pid >= 0, "fork pi death");
    if (pid == 0) {
        CHECK_RC(pthread_mutex_lock(&s->pi_mtx), 0, "child pi lock");
        atomic_store_explicit(&s->ready, 1, memory_order_release);
        sleep_ms(15);
        _exit(0);
    }
    while (atomic_load_explicit(&s->ready, memory_order_acquire) < 1) {
        sched_yield();
    }
    CHECK_RC(pthread_mutex_lock(&s->pi_mtx), EOWNERDEAD, "pi EOWNERDEAD");
    CHECK_RC(pthread_mutex_consistent(&s->pi_mtx), 0, "pi consistent");
    CHECK_RC(pthread_mutex_unlock(&s->pi_mtx), 0, "pi unlock");
    wait_child_ok(pid, "pi_death");

    CHECK_RC(pthread_mutex_destroy(&s->robust_recover), 0, "destroy robust_recover");
    CHECK_RC(pthread_mutex_destroy(&s->robust_unrecov), 0, "destroy robust_unrecov");
    CHECK_RC(pthread_mutex_destroy(&s->pi_mtx), 0, "destroy pi_mtx");
    CHECK(munmap(s, ps) == 0, "munmap robust pi");
    printf("ok pshared_mutex_robust_and_pi (%llu pi ops)\n",
           (unsigned long long)((uint64_t)PI_PROCS * (uint64_t)PI_ITERS));
}

/* =========================================================================
 * 4. Process-shared condvar: bounded queue (signal) + broadcast + timedwait
 * ========================================================================= */
#define RING_CAP 8

typedef struct {
    pthread_mutex_t mtx;
    pthread_cond_t not_full;
    pthread_cond_t not_empty;
    uint64_t ring[RING_CAP];
    int head;
    int tail;
    int count;
    int done_producers;
    _Atomic uint64_t consumed_count;
    _Atomic uint64_t consumed_sum;

    /* Broadcast & timedwait state */
    pthread_mutex_t b_mtx;
    pthread_cond_t b_cond_rt;
    pthread_cond_t b_cond_mono;
    int b_waiting;
    int b_gen;
    int b_woken;
    int mono_ready;
} CondShm;

static void test_pshared_condvar(void) {
    const int PRODS = 2;
    const int CONS = 2;
    const int ITEMS_PER_PROD = 1000;
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    CondShm *s = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(s != MAP_FAILED, "mmap cond shm");
    memset(s, 0, sizeof(*s));

    pthread_mutexattr_t mattr;
    CHECK_RC(pthread_mutexattr_init(&mattr), 0, "mattr init");
    CHECK_RC(pthread_mutexattr_setpshared(&mattr, PTHREAD_PROCESS_SHARED), 0, "mattr pshared");
    CHECK_RC(pthread_mutex_init(&s->mtx, &mattr), 0, "mtx init");
    CHECK_RC(pthread_mutex_init(&s->b_mtx, &mattr), 0, "b_mtx init");
    CHECK_RC(pthread_mutexattr_destroy(&mattr), 0, "mattr destroy");

    pthread_condattr_t cattr;
    CHECK_RC(pthread_condattr_init(&cattr), 0, "cattr init");
    CHECK_RC(pthread_condattr_setpshared(&cattr, PTHREAD_PROCESS_SHARED), 0, "cattr pshared");
    CHECK_RC(pthread_cond_init(&s->not_full, &cattr), 0, "not_full init");
    CHECK_RC(pthread_cond_init(&s->not_empty, &cattr), 0, "not_empty init");
    CHECK_RC(pthread_cond_init(&s->b_cond_rt, &cattr), 0, "b_cond_rt init");
    CHECK_RC(pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC), 0, "cattr monotonic");
    CHECK_RC(pthread_cond_init(&s->b_cond_mono, &cattr), 0, "b_cond_mono init");
    CHECK_RC(pthread_condattr_destroy(&cattr), 0, "cattr destroy");

    /* 4a: 2 producers + 2 consumers over bounded ring buffer. */
    fflush(stdout);
    pid_t pids[4];
    int n_kids = 0;
    for (int p = 0; p < PRODS; p++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork prod");
        if (pid == 0) {
            for (int i = 1; i <= ITEMS_PER_PROD; i++) {
                uint64_t val = (uint64_t)(p + 1) * 100000ULL + (uint64_t)i;
                CHECK_RC(pthread_mutex_lock(&s->mtx), 0, "prod lock");
                while (s->count == RING_CAP) {
                    CHECK_RC(pthread_cond_wait(&s->not_full, &s->mtx), 0, "prod wait");
                }
                s->ring[s->tail] = val;
                s->tail = (s->tail + 1) % RING_CAP;
                s->count++;
                CHECK_RC(pthread_cond_signal(&s->not_empty), 0, "prod signal");
                CHECK_RC(pthread_mutex_unlock(&s->mtx), 0, "prod unlock");
            }
            CHECK_RC(pthread_mutex_lock(&s->mtx), 0, "prod done lock");
            s->done_producers++;
            CHECK_RC(pthread_cond_broadcast(&s->not_empty), 0, "prod done broadcast");
            CHECK_RC(pthread_mutex_unlock(&s->mtx), 0, "prod done unlock");
            _exit(0);
        }
        pids[n_kids++] = pid;
    }
    for (int c = 0; c < CONS; c++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork cons");
        if (pid == 0) {
            uint64_t local_cnt = 0;
            uint64_t local_sum = 0;
            for (;;) {
                CHECK_RC(pthread_mutex_lock(&s->mtx), 0, "cons lock");
                while (s->count == 0 && s->done_producers < PRODS) {
                    CHECK_RC(pthread_cond_wait(&s->not_empty, &s->mtx), 0, "cons wait");
                }
                if (s->count == 0 && s->done_producers == PRODS) {
                    CHECK_RC(pthread_mutex_unlock(&s->mtx), 0, "cons exit unlock");
                    break;
                }
                uint64_t val = s->ring[s->head];
                s->head = (s->head + 1) % RING_CAP;
                s->count--;
                CHECK_RC(pthread_cond_signal(&s->not_full), 0, "cons signal");
                CHECK_RC(pthread_mutex_unlock(&s->mtx), 0, "cons unlock");
                local_cnt++;
                local_sum += val;
            }
            atomic_fetch_add(&s->consumed_count, local_cnt);
            atomic_fetch_add(&s->consumed_sum, local_sum);
            _exit(0);
        }
        pids[n_kids++] = pid;
    }
    for (int i = 0; i < n_kids; i++) {
        wait_child_ok(pids[i], "cond_prod_cons");
    }

    uint64_t exp_count = (uint64_t)PRODS * (uint64_t)ITEMS_PER_PROD;
    uint64_t exp_sum = 0;
    for (int p = 0; p < PRODS; p++) {
        for (int i = 1; i <= ITEMS_PER_PROD; i++) {
            exp_sum += (uint64_t)(p + 1) * 100000ULL + (uint64_t)i;
        }
    }
    CHECK(atomic_load(&s->consumed_count) == exp_count, "cond consumed count");
    CHECK(atomic_load(&s->consumed_sum) == exp_sum, "cond consumed sum");

    /* 4b: Multi-process broadcast across 4 children x 5 rounds. */
    const int B_PROCS = 4;
    const int B_ROUNDS = 5;
    fflush(stdout);
    for (int i = 0; i < B_PROCS; i++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork broadcast");
        if (pid == 0) {
            CHECK_RC(pthread_mutex_lock(&s->b_mtx), 0, "b child lock");
            for (int r = 1; r <= B_ROUNDS; r++) {
                s->b_waiting++;
                while (s->b_gen < r) {
                    CHECK_RC(pthread_cond_wait(&s->b_cond_rt, &s->b_mtx), 0, "b child wait");
                }
                s->b_woken++;
            }
            CHECK_RC(pthread_mutex_unlock(&s->b_mtx), 0, "b child unlock");
            _exit(0);
        }
        pids[i] = pid;
    }
    for (int r = 1; r <= B_ROUNDS; r++) {
        for (;;) {
            CHECK_RC(pthread_mutex_lock(&s->b_mtx), 0, "b parent poll lock");
            int w = s->b_waiting;
            if (w == r * B_PROCS) {
                s->b_gen = r;
                CHECK_RC(pthread_cond_broadcast(&s->b_cond_rt), 0, "b broadcast");
                CHECK_RC(pthread_mutex_unlock(&s->b_mtx), 0, "b parent unlock");
                break;
            }
            CHECK_RC(pthread_mutex_unlock(&s->b_mtx), 0, "b parent poll unlock");
            sched_yield();
        }
    }
    for (int i = 0; i < B_PROCS; i++) {
        wait_child_ok(pids[i], "cond_broadcast");
    }
    CHECK(s->b_woken == B_PROCS * B_ROUNDS, "broadcast woken count");

    /* 4c: timedwait ETIMEDOUT and timely cross-process wakeup (RT + MONOTONIC). */
    CHECK_RC(pthread_mutex_lock(&s->b_mtx), 0, "tw lock");
    struct timespec dl_rt = add_ms(CLOCK_REALTIME, 30);
    CHECK_RC(pthread_cond_timedwait(&s->b_cond_rt, &s->b_mtx, &dl_rt), ETIMEDOUT, "rt ETIMEDOUT");
    struct timespec dl_mono = add_ms(CLOCK_MONOTONIC, 30);
    CHECK_RC(pthread_cond_timedwait(&s->b_cond_mono, &s->b_mtx, &dl_mono), ETIMEDOUT,
             "mono ETIMEDOUT");
    CHECK_RC(pthread_mutex_unlock(&s->b_mtx), 0, "tw unlock");

    fflush(stdout);
    pid_t waker = fork();
    CHECK(waker >= 0, "fork mono waker");
    if (waker == 0) {
        sleep_ms(15);
        CHECK_RC(pthread_mutex_lock(&s->b_mtx), 0, "waker lock");
        s->mono_ready = 1;
        CHECK_RC(pthread_cond_signal(&s->b_cond_mono), 0, "waker signal");
        CHECK_RC(pthread_mutex_unlock(&s->b_mtx), 0, "waker unlock");
        _exit(0);
    }
    CHECK_RC(pthread_mutex_lock(&s->b_mtx), 0, "parent mono lock");
    struct timespec dl_long = add_ms(CLOCK_MONOTONIC, 5000);
    while (!s->mono_ready) {
        CHECK_RC(pthread_cond_timedwait(&s->b_cond_mono, &s->b_mtx, &dl_long), 0,
                 "parent mono timedwait woken");
    }
    CHECK_RC(pthread_mutex_unlock(&s->b_mtx), 0, "parent mono unlock");
    wait_child_ok(waker, "mono_waker");

    CHECK_RC(pthread_cond_destroy(&s->not_full), 0, "destroy not_full");
    CHECK_RC(pthread_cond_destroy(&s->not_empty), 0, "destroy not_empty");
    CHECK_RC(pthread_cond_destroy(&s->b_cond_rt), 0, "destroy b_cond_rt");
    CHECK_RC(pthread_cond_destroy(&s->b_cond_mono), 0, "destroy b_cond_mono");
    CHECK_RC(pthread_mutex_destroy(&s->mtx), 0, "destroy mtx");
    CHECK_RC(pthread_mutex_destroy(&s->b_mtx), 0, "destroy b_mtx");
    CHECK(munmap(s, ps) == 0, "munmap cond shm");
    printf("ok pshared_condvar (%llu items, %d broadcasts, rt+mono timedwait)\n",
           (unsigned long long)exp_count, B_PROCS * B_ROUNDS);
}

/* =========================================================================
 * 5. Unnamed process-shared semaphores (`sem_init(pshared=1)`)
 * ========================================================================= */
typedef struct {
    sem_t ping;
    sem_t pong;
    sem_t prod_sem;
    uint64_t val;
    _Atomic int consumed;
} UnnamedSemShm;

static void test_pshared_sem_unnamed(void) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    /* Back with memfd_create to cover memfd + pshared semaphores too. */
    int mfd = memfd_create("wasmos_m608_sem", MFD_CLOEXEC);
    CHECK(mfd >= 0, "memfd_create");
    CHECK(ftruncate(mfd, (off_t)ps) == 0, "memfd ftruncate");
    UnnamedSemShm *s = mmap(NULL, ps, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    CHECK(s != MAP_FAILED, "mmap memfd");
    memset(s, 0, sizeof(*s));

    CHECK(sem_init(&s->ping, 1, 0) == 0, "sem_init ping");
    CHECK(sem_init(&s->pong, 1, 0) == 0, "sem_init pong");
    CHECK(sem_init(&s->prod_sem, 1, 0) == 0, "sem_init prod_sem");

    int sv = -1;
    CHECK(sem_getvalue(&s->ping, &sv) == 0 && sv == 0, "sem_getvalue == 0");
    CHECK(sem_trywait(&s->ping) == -1 && errno == EAGAIN, "sem_trywait EAGAIN");
    struct timespec dl = add_ms(CLOCK_REALTIME, 30);
    CHECK(sem_timedwait(&s->ping, &dl) == -1 && errno == ETIMEDOUT, "sem_timedwait ETIMEDOUT");

    /* 5a: 500-round ping-pong across fork. */
    const int ROUNDS = 500;
    fflush(stdout);
    pid_t pid = fork();
    CHECK(pid >= 0, "fork sem pingpong");
    if (pid == 0) {
        for (int r = 1; r <= ROUNDS; r++) {
            while (sem_wait(&s->ping) == -1 && errno == EINTR) {
            }
            CHECK(s->val == (uint64_t)r, "sem ping value");
            s->val = (uint64_t)r * 3ULL;
            CHECK(sem_post(&s->pong) == 0, "child sem_post pong");
        }
        _exit(0);
    }
    for (int r = 1; r <= ROUNDS; r++) {
        s->val = (uint64_t)r;
        CHECK(sem_post(&s->ping) == 0, "parent sem_post ping");
        struct timespec dl2 = add_ms(CLOCK_REALTIME, 5000);
        CHECK(sem_timedwait(&s->pong, &dl2) == 0, "parent sem_timedwait pong");
        CHECK(s->val == (uint64_t)r * 3ULL, "sem pong value");
    }
    wait_child_ok(pid, "sem_pingpong");

    /* 5b: 2 producers x 2 consumers (2000 posts/waits). */
    const int POSTS = 1000;
    fflush(stdout);
    pid_t pids[4];
    for (int p = 0; p < 2; p++) {
        pid_t cp = fork();
        CHECK(cp >= 0, "fork sem prod");
        if (cp == 0) {
            for (int i = 0; i < POSTS; i++) {
                CHECK(sem_post(&s->prod_sem) == 0, "prod sem_post");
                if ((i & 31) == 0) {
                    sched_yield();
                }
            }
            _exit(0);
        }
        pids[p] = cp;
    }
    for (int c = 0; c < 2; c++) {
        pid_t cp = fork();
        CHECK(cp >= 0, "fork sem cons");
        if (cp == 0) {
            for (int i = 0; i < POSTS; i++) {
                while (sem_wait(&s->prod_sem) == -1 && errno == EINTR) {
                }
                atomic_fetch_add(&s->consumed, 1);
            }
            _exit(0);
        }
        pids[2 + c] = cp;
    }
    for (int i = 0; i < 4; i++) {
        wait_child_ok(pids[i], "sem_unnamed_mp");
    }
    CHECK(atomic_load(&s->consumed) == 2 * POSTS, "sem_unnamed consumed");
    CHECK(sem_getvalue(&s->prod_sem, &sv) == 0 && sv == 0, "sem_getvalue final 0");

    CHECK(sem_destroy(&s->ping) == 0, "sem_destroy ping");
    CHECK(sem_destroy(&s->pong) == 0, "sem_destroy pong");
    CHECK(sem_destroy(&s->prod_sem) == 0, "sem_destroy prod_sem");
    CHECK(munmap(s, ps) == 0, "munmap memfd");
    CHECK(close(mfd) == 0, "close memfd");
    printf("ok pshared_sem_unnamed (%d pingpong, %d posts)\n", ROUNDS, 2 * POSTS);
}

/* =========================================================================
 * 6. Named POSIX semaphores (`sem_open`/`sem_close`/`sem_unlink`) across
 *    fork AND independent execv processes
 * ========================================================================= */
static int run_named_sem_worker(const char *name_a, const char *name_b, int rounds) {
    sem_t *sa = sem_open(name_a, 0);
    CHECK(sa != SEM_FAILED, "worker sem_open a");
    sem_t *sb = sem_open(name_b, 0);
    CHECK(sb != SEM_FAILED, "worker sem_open b");
    for (int r = 0; r < rounds; r++) {
        struct timespec dl = add_ms(CLOCK_REALTIME, 5000);
        CHECK(sem_timedwait(sa, &dl) == 0, "worker sem_timedwait a");
        CHECK(sem_post(sb) == 0, "worker sem_post b");
    }
    CHECK(sem_close(sa) == 0, "worker sem_close a");
    CHECK(sem_close(sb) == 0, "worker sem_close b");
    return 0;
}

static void test_pshared_sem_named(void) {
    char name_a[64], name_b[64];
    int mypid = (int)getpid();
    snprintf(name_a, sizeof(name_a), "/wasmos_m608_sa_%d", mypid);
    snprintf(name_b, sizeof(name_b), "/wasmos_m608_sb_%d", mypid);
    sem_unlink(name_a);
    sem_unlink(name_b);

    sem_t *sa = sem_open(name_a, O_CREAT | O_EXCL, 0600, 0);
    CHECK(sa != SEM_FAILED, "sem_open a");
    sem_t *sb = sem_open(name_b, O_CREAT | O_EXCL, 0600, 0);
    CHECK(sb != SEM_FAILED, "sem_open b");

    /* Duplicate O_EXCL must fail with EEXIST. */
    CHECK(sem_open(name_a, O_CREAT | O_EXCL, 0600, 0) == SEM_FAILED && errno == EEXIST,
          "sem_open EEXIST");

    /* Spawn independent execv worker opening both named semaphores by name. */
    const int ROUNDS = 300;
    char rounds_buf[16];
    snprintf(rounds_buf, sizeof(rounds_buf), "%d", ROUNDS);
    fflush(stdout);
    pid_t pid = fork();
    CHECK(pid >= 0, "fork named sem worker");
    if (pid == 0) {
        char *argv[] = {
            (char *)g_self_exe, "--sem-worker", name_a, name_b, rounds_buf, NULL
        };
        execv(g_self_exe, argv);
        perror("execv sem-worker");
        _exit(127);
    }
    for (int r = 0; r < ROUNDS; r++) {
        CHECK(sem_post(sa) == 0, "parent sem_post a");
        struct timespec dl = add_ms(CLOCK_REALTIME, 5000);
        CHECK(sem_timedwait(sb, &dl) == 0, "parent sem_timedwait b");
    }
    wait_child_ok(pid, "named_sem_exec_worker");

    /* Unlink while open: new opens fail with ENOENT, existing handles still work across fork. */
    CHECK(sem_unlink(name_a) == 0, "sem_unlink a");
    CHECK(sem_unlink(name_b) == 0, "sem_unlink b");
    CHECK(sem_open(name_a, 0) == SEM_FAILED && errno == ENOENT, "sem_open ENOENT after unlink");

    fflush(stdout);
    pid = fork();
    CHECK(pid >= 0, "fork unlinked sem");
    if (pid == 0) {
        CHECK(sem_wait(sa) == 0, "child wait unlinked sa");
        CHECK(sem_post(sb) == 0, "child post unlinked sb");
        _exit(0);
    }
    CHECK(sem_post(sa) == 0, "parent post unlinked sa");
    CHECK(sem_wait(sb) == 0, "parent wait unlinked sb");
    wait_child_ok(pid, "unlinked_named_sem");

    CHECK(sem_close(sa) == 0, "sem_close a");
    CHECK(sem_close(sb) == 0, "sem_close b");
    printf("ok pshared_sem_named (%d exec pingpong + unlinked survival)\n", ROUNDS);
}

/* =========================================================================
 * 7. Process-shared rwlock and barrier across 4 processes
 * ========================================================================= */
typedef struct {
    pthread_rwlock_t rwl;
    pthread_barrier_t bar;
    _Atomic int active_readers;
    _Atomic int active_writers;
    _Atomic int violations;
    uint64_t seq;
    uint64_t round_slots[4];
    _Atomic int serial_counts[100];
} RwBarShm;

static void test_pshared_rwlock_and_barrier(void) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    RwBarShm *s = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(s != MAP_FAILED, "mmap rwbar");
    memset(s, 0, sizeof(*s));

    pthread_rwlockattr_t rwattr;
    CHECK_RC(pthread_rwlockattr_init(&rwattr), 0, "rwattr init");
    CHECK_RC(pthread_rwlockattr_setpshared(&rwattr, PTHREAD_PROCESS_SHARED), 0, "rw pshared");
    CHECK_RC(pthread_rwlock_init(&s->rwl, &rwattr), 0, "rwl init");
    CHECK_RC(pthread_rwlockattr_destroy(&rwattr), 0, "rwattr destroy");

    const int BAR_PROCS = 4;
    const int BAR_ROUNDS = 100;
    pthread_barrierattr_t battr;
    CHECK_RC(pthread_barrierattr_init(&battr), 0, "battr init");
    CHECK_RC(pthread_barrierattr_setpshared(&battr, PTHREAD_PROCESS_SHARED), 0, "bar pshared");
    CHECK_RC(pthread_barrier_init(&s->bar, &battr, (unsigned)BAR_PROCS), 0, "bar init");
    CHECK_RC(pthread_barrierattr_destroy(&battr), 0, "battr destroy");

    /* 7a: 2 writers + 2 readers under pshared rwlock. */
    const int WR_ITERS = 400;
    const int RD_ITERS = 600;
    fflush(stdout);
    pid_t pids[4];
    for (int i = 0; i < 2; i++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork writer");
        if (pid == 0) {
            for (int k = 0; k < WR_ITERS; k++) {
                CHECK_RC(pthread_rwlock_wrlock(&s->rwl), 0, "wrlock");
                int w = atomic_fetch_add(&s->active_writers, 1);
                int r = atomic_load(&s->active_readers);
                if (w != 0 || r != 0) {
                    atomic_fetch_add(&s->violations, 1);
                }
                uint64_t prev = s->seq;
                if ((k & 15) == 0) {
                    sched_yield();
                }
                s->seq = prev + 1;
                atomic_fetch_sub(&s->active_writers, 1);
                CHECK_RC(pthread_rwlock_unlock(&s->rwl), 0, "wrunlock");
            }
            _exit(0);
        }
        pids[i] = pid;
    }
    for (int i = 0; i < 2; i++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork reader");
        if (pid == 0) {
            uint64_t last_seen = 0;
            for (int k = 0; k < RD_ITERS; k++) {
                CHECK_RC(pthread_rwlock_rdlock(&s->rwl), 0, "rdlock");
                atomic_fetch_add(&s->active_readers, 1);
                if (atomic_load(&s->active_writers) != 0) {
                    atomic_fetch_add(&s->violations, 1);
                }
                uint64_t cur = s->seq;
                if (cur < last_seen) {
                    atomic_fetch_add(&s->violations, 1);
                }
                last_seen = cur;
                if ((k & 31) == 0) {
                    sched_yield();
                }
                atomic_fetch_sub(&s->active_readers, 1);
                CHECK_RC(pthread_rwlock_unlock(&s->rwl), 0, "rdunlock");
            }
            _exit(0);
        }
        pids[2 + i] = pid;
    }
    for (int i = 0; i < 4; i++) {
        wait_child_ok(pids[i], "rwlock");
    }
    CHECK(atomic_load(&s->violations) == 0, "rwlock violation");
    CHECK(s->seq == (uint64_t)(2 * WR_ITERS), "rwlock lost writes");

    /* 7b: 4-process barrier across 100 rounds. */
    fflush(stdout);
    for (int i = 0; i < BAR_PROCS; i++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork barrier");
        if (pid == 0) {
            for (int r = 0; r < BAR_ROUNDS; r++) {
                s->round_slots[i] = (uint64_t)(r + 1) * 10ULL + (uint64_t)i;
                int rc = pthread_barrier_wait(&s->bar);
                CHECK(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD, "barrier_wait");
                if (rc == PTHREAD_BARRIER_SERIAL_THREAD) {
                    atomic_fetch_add(&s->serial_counts[r], 1);
                }
                /* Every peer's write from this round must now be visible. */
                for (int j = 0; j < BAR_PROCS; j++) {
                    CHECK(s->round_slots[j] == (uint64_t)(r + 1) * 10ULL + (uint64_t)j,
                          "barrier visibility");
                }
                int rc2 = pthread_barrier_wait(&s->bar);
                CHECK(rc2 == 0 || rc2 == PTHREAD_BARRIER_SERIAL_THREAD, "barrier_wait 2");
            }
            _exit(0);
        }
        pids[i] = pid;
    }
    for (int i = 0; i < BAR_PROCS; i++) {
        wait_child_ok(pids[i], "barrier");
    }
    for (int r = 0; r < BAR_ROUNDS; r++) {
        CHECK(atomic_load(&s->serial_counts[r]) == 1, "exactly one serial thread per round");
    }

    CHECK_RC(pthread_barrier_destroy(&s->bar), 0, "barrier destroy");
    CHECK_RC(pthread_rwlock_destroy(&s->rwl), 0, "rwlock destroy");
    CHECK(munmap(s, ps) == 0, "munmap rwbar");
    printf("ok pshared_rwlock_and_barrier (%d writes, %d barrier rounds)\n",
           2 * WR_ITERS, BAR_ROUNDS);
}

/* =========================================================================
 * 8. Independent execv process over shm_open at a different VMA offset & VA
 * ========================================================================= */
typedef struct {
    pthread_mutex_t mtx;
    pthread_cond_t cond;
    sem_t sem;
    uint64_t request;
    uint64_t response;
    int done;
} ExecShm;

static int run_shm_exec_worker(const char *shm_name, size_t page_size) {
    int fd = shm_open(shm_name, O_RDWR, 0);
    CHECK(fd >= 0, "worker shm_open");
    /* Map ONLY page 1 (file offset = page_size), so both VA and VMA offset differ
     * from the parent's 2-page mapping at offset 0. */
    ExecShm *s = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)page_size);
    CHECK(s != MAP_FAILED, "worker mmap page 1");
    CHECK(close(fd) == 0, "worker close shm fd");

    CHECK_RC(pthread_mutex_lock(&s->mtx), 0, "worker lock");
    s->response = s->request ^ 0x5A5A5A5A12345678ULL;
    s->done = 1;
    CHECK_RC(pthread_cond_signal(&s->cond), 0, "worker cond_signal");
    CHECK_RC(pthread_mutex_unlock(&s->mtx), 0, "worker unlock");
    CHECK(sem_post(&s->sem) == 0, "worker sem_post");

    CHECK(munmap(s, page_size) == 0, "worker munmap");
    return 0;
}

static void test_shm_open_cross_exec_offset_alias(void) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    char shm_name[64];
    snprintf(shm_name, sizeof(shm_name), "/wasmos_m608_exec_%d", (int)getpid());
    shm_unlink(shm_name);

    int fd = shm_open(shm_name, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0, "parent shm_open");
    CHECK(ftruncate(fd, (off_t)(2 * ps)) == 0, "parent ftruncate 2 pages");
    uint8_t *base = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(base != MAP_FAILED, "parent mmap 2 pages");

    ExecShm *s = (ExecShm *)(base + ps);
    memset(s, 0, sizeof(*s));

    pthread_mutexattr_t mattr;
    CHECK_RC(pthread_mutexattr_init(&mattr), 0, "mattr init");
    CHECK_RC(pthread_mutexattr_setpshared(&mattr, PTHREAD_PROCESS_SHARED), 0, "mattr pshared");
    CHECK_RC(pthread_mutex_init(&s->mtx, &mattr), 0, "exec mtx init");
    CHECK_RC(pthread_mutexattr_destroy(&mattr), 0, "mattr destroy");

    pthread_condattr_t cattr;
    CHECK_RC(pthread_condattr_init(&cattr), 0, "cattr init");
    CHECK_RC(pthread_condattr_setpshared(&cattr, PTHREAD_PROCESS_SHARED), 0, "cattr pshared");
    CHECK_RC(pthread_cond_init(&s->cond, &cattr), 0, "exec cond init");
    CHECK_RC(pthread_condattr_destroy(&cattr), 0, "cattr destroy");

    CHECK(sem_init(&s->sem, 1, 0) == 0, "exec sem_init");
    s->request = 0xCAFEBABEDEADBEEFULL;

    /* Also verify read/write coherence on the shared file descriptor. */
    uint64_t magic = 0x1122334455667788ULL;
    CHECK(pwrite(fd, &magic, sizeof(magic), 0) == (ssize_t)sizeof(magic), "pwrite page 0");
    uint64_t mapped_magic = 0;
    memcpy(&mapped_magic, base, sizeof(mapped_magic));
    CHECK(mapped_magic == magic, "pwrite visible via mmap");

    char ps_buf[32];
    snprintf(ps_buf, sizeof(ps_buf), "%zu", ps);
    fflush(stdout);
    pid_t pid = fork();
    CHECK(pid >= 0, "fork exec shm worker");
    if (pid == 0) {
        char *argv[] = { (char *)g_self_exe, "--shm-worker", shm_name, ps_buf, NULL };
        execv(g_self_exe, argv);
        perror("execv shm-worker");
        _exit(127);
    }

    CHECK_RC(pthread_mutex_lock(&s->mtx), 0, "parent exec lock");
    struct timespec dl = add_ms(CLOCK_REALTIME, 5000);
    while (!s->done) {
        CHECK_RC(pthread_cond_timedwait(&s->cond, &s->mtx, &dl), 0, "parent exec cond wait");
    }
    uint64_t resp = s->response;
    CHECK_RC(pthread_mutex_unlock(&s->mtx), 0, "parent exec unlock");
    CHECK(sem_timedwait(&s->sem, &dl) == 0, "parent exec sem wait");
    CHECK(resp == (0xCAFEBABEDEADBEEFULL ^ 0x5A5A5A5A12345678ULL), "exec shm response");

    /* Verify mmap write is visible via pread on the same shm fd. */
    uint64_t read_resp = 0;
    off_t resp_off = (off_t)ps + (off_t)offsetof(ExecShm, response);
    CHECK(pread(fd, &read_resp, sizeof(read_resp), resp_off) == (ssize_t)sizeof(read_resp),
          "pread response");
    CHECK(read_resp == resp, "mmap write visible via pread");

    wait_child_ok(pid, "shm_exec_worker");
    CHECK(sem_destroy(&s->sem) == 0, "exec sem destroy");
    CHECK_RC(pthread_cond_destroy(&s->cond), 0, "exec cond destroy");
    CHECK_RC(pthread_mutex_destroy(&s->mtx), 0, "exec mtx destroy");
    CHECK(munmap(base, 2 * ps) == 0, "parent munmap");
    CHECK(close(fd) == 0, "parent close shm fd");
    CHECK(shm_unlink(shm_name) == 0, "parent shm_unlink");
    CHECK(shm_open(shm_name, O_RDONLY, 0) == -1 && errno == ENOENT, "shm_open ENOENT after unlink");
    printf("ok shm_open_cross_exec_offset_alias\n");
}

int main(int argc, char **argv) {
    g_self_exe = argv[0];
    if (argc == 5 && strcmp(argv[1], "--sem-worker") == 0) {
        return run_named_sem_worker(argv[2], argv[3], atoi(argv[4]));
    }
    if (argc == 4 && strcmp(argv[1], "--shm-worker") == 0) {
        return run_shm_exec_worker(argv[2], (size_t)strtoull(argv[3], NULL, 10));
    }

    test_pshared_mutex_fork_contention();
    test_pshared_mutex_types_and_timedlock();
    test_pshared_mutex_robust_and_pi();
    test_pshared_condvar();
    test_pshared_sem_unnamed();
    test_pshared_sem_named();
    test_pshared_rwlock_and_barrier();
    test_shm_open_cross_exec_offset_alias();
    printf("ALL PSHARED SYNC TESTS PASSED\n");
    return 0;
}
