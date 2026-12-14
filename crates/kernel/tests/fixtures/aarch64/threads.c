// A `linux/aarch64` program with threads (`docs/abi.md` section 18): `pthread_create` and
// `pthread_join`, a mutex and a condition variable, thread-local storage, the atomic
// instructions between threads that preempt each other (the exclusive pairs, and the LSE
// instructions where `AT_HWCAP` has them), a signal sent to one thread, `fork` from a
// thread, and threads made with a raw `clone` the way the Go runtime makes them: no
// `CLONE_SETTLS`, the new thread's arguments kept below the stack pointer it starts with, a
// null stack, and a `fork` before the new thread has run.
//
// Only the main thread prints, so the output has one order.
// See README.md for how the binary was built.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *s) { write(1, s, strlen(s)); }

// Prints "label value\n".
static void sayn(const char *label, long v) {
    char buf[32];
    int i = 30;
    int neg = v < 0;
    unsigned long u = neg ? -(unsigned long)v : (unsigned long)v;
    buf[31] = '\n';
    do {
        buf[i--] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    if (neg) buf[i--] = '-';
    say(label);
    say(" ");
    write(1, buf + i + 1, (size_t)(31 - i));
}

#define THREADS 4

// --- create and join ---

static pid_t tids[8];

static void *square(void *arg) {
    long n = (long)arg;
    tids[n] = (pid_t)syscall(SYS_gettid);
    if (n == 7) pthread_exit((void *)(n * n));
    return (void *)(n * n);
}

static void test_join(void) {
    pthread_t t[8];
    long sum = 0, distinct = 1;
    for (long i = 0; i < 8; i++) {
        if (pthread_create(&t[i], 0, square, (void *)i)) say("pthread_create failed\n");
    }
    for (long i = 0; i < 8; i++) {
        void *ret;
        pthread_join(t[i], &ret);
        sum += (long)ret;
    }
    for (int i = 0; i < 8; i++) {
        if (tids[i] <= 0 || tids[i] == getpid()) distinct = 0;
        for (int j = 0; j < i; j++) {
            if (tids[i] == tids[j]) distinct = 0;
        }
    }
    sayn("eight threads returned squares that sum to", sum);
    sayn("each had a thread id of its own", distinct);
    sayn("the main thread's id is the process id", syscall(SYS_gettid) == getpid());
}

// --- threads preempt each other in loops that make no system call ---

static volatile long progress[2];
static atomic_int running;

static void *spin(void *arg) {
    long me = (long)arg, other = 1 - me;
    long last = progress[other], seen = 0;
    atomic_fetch_add(&running, 1);
    while (atomic_load(&running) < 2) sched_yield();
    // Each time the other thread's count has moved, it ran while this one was stopped.
    for (long i = 0; i < 4000000000L && seen < 3; i++) {
        long now = progress[other];
        progress[me]++;
        if (now != last) {
            last = now;
            seen++;
        }
    }
    return (void *)seen;
}

static void test_preemption(void) {
    pthread_t t[2];
    void *seen[2];
    for (long i = 0; i < 2; i++) pthread_create(&t[i], 0, spin, (void *)i);
    for (int i = 0; i < 2; i++) pthread_join(t[i], &seen[i]);
    sayn("two busy threads take turns", (long)seen[0] == 3 && (long)seen[1] == 3);
}

// --- mutex ---

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static volatile long guarded;

static void *add_locked(void *arg) {
    (void)arg;
    for (int i = 0; i < 300000; i++) {
        pthread_mutex_lock(&lock);
        guarded = guarded + 1;
        pthread_mutex_unlock(&lock);
    }
    return 0;
}

static void test_mutex(void) {
    pthread_t t[THREADS];
    for (int i = 0; i < THREADS; i++) pthread_create(&t[i], 0, add_locked, 0);
    for (int i = 0; i < THREADS; i++) pthread_join(t[i], 0);
    sayn("counter under a mutex", guarded);
}

// --- condition variable: a bounded queue ---

#define SLOTS 4
#define ITEMS 2000

static pthread_mutex_t qlock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
static pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;
static long queue[SLOTS];
static int queued, head, producers_left;

static void *produce(void *arg) {
    long base = (long)arg;
    for (long i = 1; i <= ITEMS; i++) {
        pthread_mutex_lock(&qlock);
        while (queued == SLOTS) pthread_cond_wait(&not_full, &qlock);
        queue[(head + queued++) % SLOTS] = base + i;
        pthread_cond_signal(&not_empty);
        pthread_mutex_unlock(&qlock);
    }
    pthread_mutex_lock(&qlock);
    producers_left--;
    pthread_cond_broadcast(&not_empty);
    pthread_mutex_unlock(&qlock);
    return 0;
}

static void *consume(void *arg) {
    long sum = 0;
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&qlock);
        while (queued == 0 && producers_left) pthread_cond_wait(&not_empty, &qlock);
        if (queued == 0) {
            pthread_mutex_unlock(&qlock);
            return (void *)sum;
        }
        sum += queue[head];
        head = (head + 1) % SLOTS;
        queued--;
        pthread_cond_signal(&not_full);
        pthread_mutex_unlock(&qlock);
    }
}

static void test_condvar(void) {
    pthread_t p[2], c[2];
    long sum = 0;
    producers_left = 2;
    for (long i = 0; i < 2; i++) pthread_create(&c[i], 0, consume, 0);
    for (long i = 0; i < 2; i++) pthread_create(&p[i], 0, produce, (void *)(i * 1000000));
    for (int i = 0; i < 2; i++) pthread_join(p[i], 0);
    for (int i = 0; i < 2; i++) {
        void *part;
        pthread_join(c[i], &part);
        sum += (long)part;
    }
    // 2 * (1 + ... + 2000), and 2000 times the second producer's base.
    sayn("two consumers took everything two producers made", sum == 2 * 2001000L + 2000 * 1000000L);
}

// --- thread-local storage ---

static __thread long tls_init = 7;
static __thread long tls_zero;
static __thread char tls_name[16] = "template";
static long *tls_addr[THREADS];
static atomic_int tls_ok;
static pthread_barrier_t tls_barrier;

static void *use_tls(void *arg) {
    long n = (long)arg;
    int ok = tls_init == 7 && tls_zero == 0 && !strcmp(tls_name, "template");
    tls_init += n;
    tls_zero = n * 100;
    tls_name[0] = (char)('A' + n);
    tls_addr[n] = &tls_init;
    errno = (int)(40 + n);
    // Every thread has written before any thread reads back.
    pthread_barrier_wait(&tls_barrier);
    ok = ok && tls_init == 7 + n && tls_zero == n * 100 && tls_name[0] == 'A' + n && errno == 40 + n;
    atomic_fetch_add(&tls_ok, ok);
    return 0;
}

static void test_tls(void) {
    pthread_t t[THREADS];
    int distinct = 1;
    errno = 5;
    pthread_barrier_init(&tls_barrier, 0, THREADS);
    for (long i = 0; i < THREADS; i++) pthread_create(&t[i], 0, use_tls, (void *)i);
    for (int i = 0; i < THREADS; i++) pthread_join(t[i], 0);
    for (int i = 0; i < THREADS; i++) {
        if (tls_addr[i] == &tls_init) distinct = 0;
        for (int j = 0; j < i; j++) {
            if (tls_addr[i] == tls_addr[j]) distinct = 0;
        }
    }
    sayn("threads that saw their own thread-local values", atomic_load(&tls_ok));
    sayn("each at an address of its own", distinct);
    sayn("the main thread's are untouched", tls_init == 7 && tls_zero == 0 && !strcmp(tls_name, "template") && errno == 5);
}

static pthread_key_t key;
static atomic_long destroyed;

static void destroy(void *value) { atomic_fetch_add(&destroyed, (long)value); }

static void *set_key(void *arg) {
    pthread_setspecific(key, arg);
    return pthread_getspecific(key);
}

static void test_keys(void) {
    pthread_t t[THREADS];
    long got = 0;
    pthread_key_create(&key, destroy);
    for (long i = 0; i < THREADS; i++) pthread_create(&t[i], 0, set_key, (void *)(i + 1));
    for (int i = 0; i < THREADS; i++) {
        void *value;
        pthread_join(t[i], &value);
        got += (long)value;
    }
    sayn("thread-specific values", got);
    sayn("their destructors ran at thread exit", atomic_load(&destroyed));
}

// --- atomic instructions between threads ---

#define ROUNDS 200000

// The body of a thread that works on four words shared with the others: an atomic add, a
// compare-and-swap loop, a spinlock that guards a plain counter, and an atomic maximum.
#define HAMMER_BODY                                                                              \
    long n = (long)arg;                                                                          \
    for (long i = 0; i < ROUNDS; i++) {                                                          \
        atomic_fetch_add(&added, 1);                                                             \
                                                                                                 \
        long old = atomic_load(&swapped);                                                        \
        while (!atomic_compare_exchange_weak(&swapped, &old, old + 2)) {}                        \
                                                                                                 \
        int unlocked = 0;                                                                        \
        while (!atomic_compare_exchange_strong(&spinlock, &unlocked, 1)) {                       \
            unlocked = 0;                                                                        \
            sched_yield();                                                                       \
        }                                                                                        \
        under_spinlock = under_spinlock + 1;                                                     \
        atomic_exchange(&spinlock, 0);                                                           \
                                                                                                 \
        long seen = atomic_load(&maximum), mine = n * ROUNDS + i;                                \
        while (seen < mine && !atomic_compare_exchange_weak(&maximum, &seen, mine)) {}           \
    }                                                                                            \
    return 0;

static atomic_long added;
static atomic_long swapped;
static atomic_int spinlock;
static volatile long under_spinlock;
static atomic_long maximum;

// With `ldxr`/`stxr` loops, the instructions every AArch64 processor has.
__attribute__((target("no-lse,no-outline-atomics"))) static void *hammer(void *arg) { HAMMER_BODY }

// With the instructions of the Large System Extensions: `ldadd`, `cas`, `swp`.
__attribute__((target("lse"))) static void *hammer_lse(void *arg) { HAMMER_BODY }

static void run_hammer(void *(*body)(void *)) {
    pthread_t t[THREADS];
    atomic_store(&added, 0);
    atomic_store(&swapped, 0);
    under_spinlock = 0;
    atomic_store(&maximum, 0);
    for (long i = 0; i < THREADS; i++) pthread_create(&t[i], 0, body, (void *)i);
    for (int i = 0; i < THREADS; i++) pthread_join(t[i], 0);
    sayn("atomic adds", atomic_load(&added));
    sayn("compare-and-swap adds of two", atomic_load(&swapped));
    sayn("counter under a spinlock", under_spinlock);
    sayn("atomic maximum", atomic_load(&maximum));
}

static void test_atomics(void) {
    say("with exclusive pairs\n");
    run_hammer(hammer);
    // A processor without the extension runs the exclusive pairs again: the lines are the same.
    say("with the LSE instructions, if the processor has them\n");
    run_hammer(getauxval(AT_HWCAP) & HWCAP_ATOMICS ? hammer_lse : hammer);
}

// --- a reservation does not outlive the thread's turn ---

// ldxr_wait_stxr(word, armed, turn): `ldxr` on `word`, then a loop until `*turn` is set,
// then `stxr` of the loaded value plus 100. Returns what `stxr` did: 0 if it stored.
long ldxr_wait_stxr(int *word, volatile int *armed, volatile int *turn);
// ldxr_syscall_stxr(word): the same with a system call in between instead of a loop.
long ldxr_syscall_stxr(int *word);
__asm__(
    ".text\n"
    ".globl ldxr_wait_stxr\n"
    ".type ldxr_wait_stxr, %function\n"
    "ldxr_wait_stxr:\n"
    "    ldxr w9, [x0]\n"
    "    mov w10, #1\n"
    "    str w10, [x1]\n"
    "1:\n"
    "    ldr w10, [x2]\n"
    "    cbz w10, 1b\n"
    "    add w9, w9, #100\n"
    "    stxr w11, w9, [x0]\n"
    "    mov w0, w11\n"
    "    ret\n"
    ".size ldxr_wait_stxr, .-ldxr_wait_stxr\n"
    ".globl ldxr_syscall_stxr\n"
    ".type ldxr_syscall_stxr, %function\n"
    "ldxr_syscall_stxr:\n"
    "    mov x12, x0\n"
    "    ldxr w9, [x12]\n"
    "    mov x8, #124\n" // sched_yield
    "    svc #0\n"
    "    add w9, w9, #100\n"
    "    stxr w11, w9, [x12]\n"
    "    mov w0, w11\n"
    "    ret\n"
    ".size ldxr_syscall_stxr, .-ldxr_syscall_stxr\n");

static int reserved_word = 1000;
static volatile int armed, turn;

// Changes the word and puts the old value back while the other thread sits between its
// `ldxr` and its `stxr`: a store the value alone does not show.
static void *write_it_back(void *arg) {
    (void)arg;
    while (!armed) sched_yield();
    reserved_word = 5;
    reserved_word = 1000;
    turn = 1;
    return 0;
}

static void test_reservation(void) {
    pthread_t t;
    pthread_create(&t, 0, write_it_back, 0);
    long failed = ldxr_wait_stxr(&reserved_word, &armed, &turn);
    pthread_join(t, 0);
    sayn("stxr fails after another thread wrote the word back", failed != 0 && reserved_word == 1000);
    failed = ldxr_syscall_stxr(&reserved_word);
    sayn("stxr fails after a system call", failed != 0 && reserved_word == 1000);
}

// --- a signal sent to one thread ---

static pthread_t handled_on;
static atomic_int handled;
static sem_t ready;

static void on_usr1(int sig) {
    (void)sig;
    handled_on = pthread_self();
    atomic_store(&handled, 1);
}

static void *wait_for_signal(void *arg) {
    (void)arg;
    sem_post(&ready);
    while (!atomic_load(&handled)) {}
    return 0;
}

static void test_signal(void) {
    pthread_t t;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, 0);
    sem_init(&ready, 0, 0);
    pthread_create(&t, 0, wait_for_signal, 0);
    sem_wait(&ready);
    pthread_kill(t, SIGUSR1);
    pthread_join(t, 0);
    sayn("pthread_kill ran the handler on that thread", pthread_equal(handled_on, t) && !pthread_equal(handled_on, pthread_self()));
}

// --- fork from a thread ---

static void *fork_here(void *arg) {
    int status = 0;
    tls_zero = (long)arg;
    pid_t pid = fork();
    if (pid == 0) {
        // The child is this thread alone, with this thread's stack and thread-local storage.
        _exit(tls_zero == (long)arg && syscall(SYS_gettid) == getpid() ? 23 : 1);
    }
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    return (void *)(long)(pid > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static void test_fork(void) {
    pthread_t t;
    void *status;
    pthread_create(&t, 0, fork_here, (void *)99);
    pthread_join(t, &status);
    sayn("fork in a thread: child exited with", (long)status);
}

// --- a detached thread, and many threads one after another ---

static sem_t detached_done;

static void *detached(void *arg) {
    (void)arg;
    sem_post(&detached_done);
    return 0;
}

static void *nothing(void *arg) { return arg; }

static void test_many(void) {
    pthread_attr_t attr;
    pthread_t t;
    long made = 0;
    sem_init(&detached_done, 0, 0);
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &attr, detached, 0);
    sem_wait(&detached_done);
    say("a detached thread ran\n");

    // Enough of them that anything left behind by each one would exhaust memory.
    for (long i = 0; i < 6000; i++) {
        void *ret = 0;
        if (pthread_create(&t, 0, nothing, (void *)i)) break;
        pthread_join(t, &ret);
        made += ret == (void *)i;
    }
    sayn("threads made one after another", made);
}

// --- raw clone, as a runtime without a libc makes a thread ---

// raw_thread(flags, stack_top, fn, arg, ptid, ctid) -> thread id or negative errno.
//
// The Go runtime's `clone`: what the new thread needs is stored below the stack pointer it
// starts with, and read back from there. Nothing else may write to that stack before the
// thread does. `x19` and `d8` are set first: the new thread must start with every register
// its creator had, and it passes these two on to `fn(arg, x19, d8)`.
long raw_thread(unsigned long flags, void *stack_top, void (*fn)(void *, long, double), void *arg, pid_t *ptid, pid_t *ctid);
__asm__(
    ".text\n"
    ".globl raw_thread\n"
    ".type raw_thread, %function\n"
    "raw_thread:\n"
    "    sub sp, sp, #16\n"
    "    str x19, [sp]\n"
    "    str d8, [sp, #8]\n"
    "    str x2, [x1, #-8]\n"
    "    str x3, [x1, #-16]\n"
    "    mov x9, #1234\n"
    "    str x9, [x1, #-24]\n"
    "    mov x19, #0x5eed\n"
    "    scvtf d8, x19\n"
    "    mov x2, x4\n"
    "    mov x3, #0\n"
    "    mov x4, x5\n"
    "    mov x8, #220\n" // clone
    "    svc #0\n"
    "    cbz x0, 1f\n"
    "    ldr x19, [sp]\n"
    "    ldr d8, [sp, #8]\n"
    "    add sp, sp, #16\n"
    "    ret\n"
    "1:\n"
    "    ldr x9, [sp, #-24]\n"
    "    cmp x9, #1234\n"
    "    b.ne 2f\n"
    "    ldr x10, [sp, #-8]\n"
    "    ldr x0, [sp, #-16]\n"
    "    mov x1, x19\n"
    "    fmov d0, d8\n"
    "    blr x10\n"
    "2:\n"
    "    mov x0, #0\n"
    "    mov x8, #93\n" // exit
    "    svc #0\n"
    "    b 2b\n"
    ".size raw_thread, .-raw_thread\n");

// What the Go runtime passes: memory, filesystem state, descriptors, signal handlers and
// System V semaphore undo lists shared, in the same thread group.
#define GO_FLAGS 0x50f00UL

struct raw_result {
    atomic_int done;
    pid_t tid;
    long x19;
    double d8;
    long *tls;
    uintptr_t stack_var;
};

static long shared_global = 31;

// Runs with its creator's thread pointer, so it stays away from anything in libc that
// belongs to a thread.
static void raw_child(void *arg, long x19, double d8) {
    struct raw_result *r = arg;
    char here;
    r->tid = (pid_t)syscall(SYS_gettid);
    r->x19 = x19;
    r->d8 = d8;
    r->tls = &tls_init;
    r->stack_var = (uintptr_t)&here;
    shared_global += 11;
    atomic_store(&r->done, 1);
    syscall(SYS_futex, &r->done, FUTEX_WAKE, 1, 0, 0, 0);
}

static void *new_stack(size_t size) {
    char *base = mmap(0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return base == MAP_FAILED ? 0 : base + size;
}

static void test_raw_clone(void) {
    static struct raw_result r, r2;
    static pid_t ptid, ctid;
    size_t size = 256 << 10;
    char *top = new_stack(size);
    long tid = raw_thread(GO_FLAGS, top, raw_child, &r, 0, 0);
    while (!atomic_load(&r.done)) syscall(SYS_futex, &r.done, FUTEX_WAIT, 0, 0, 0, 0);
    sayn("raw clone returned a new thread id", tid > 0 && tid != getpid());
    sayn("the thread saw that id", r.tid == tid);
    sayn("it ran on the stack it was given", r.stack_var < (uintptr_t)top && r.stack_var > (uintptr_t)top - size);
    sayn("it found what was left below the stack pointer", r.done);
    sayn("it started with its creator's x19", r.x19 == 0x5eed);
    sayn("and d8", r.d8 == (double)0x5eed);
    sayn("and thread pointer", r.tls == &tls_init);
    sayn("it shares memory", shared_global);

    // The same with the thread ids the kernel stores and clears.
    ctid = -1;
    top = new_stack(size);
    tid = raw_thread(GO_FLAGS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID, top, raw_child, &r2, &ptid, &ctid);
    sayn("CLONE_PARENT_SETTID stored the id", tid > 0 && ptid == tid);
    // Cleared, with a wake, when the thread has exited.
    for (pid_t now; (now = ctid) != 0;) syscall(SYS_futex, &ctid, FUTEX_WAIT, now, 0, 0, 0);
    sayn("CLONE_CHILD_CLEARTID cleared it at exit", ctid == 0 && atomic_load(&r2.done));

    // Calls the kernel refuses leave nothing behind, however many there are.
    long refused = 0;
    for (int i = 0; i < 6000; i++) {
        // A thread has to share its creator's signal handlers.
        refused += raw_thread(CLONE_VM | CLONE_THREAD, top, raw_child, &r2, 0, 0) == -EINVAL;
    }
    sayn("clone calls refused with EINVAL", refused);
    // Linux gives such a thread a descriptor table of its own; the kernel has one per process.
    sayn("a thread has to share descriptors", raw_thread(GO_FLAGS & ~CLONE_FILES, top, raw_child, &r2, 0, 0) == -EINVAL);
}

// --- a thread with a null stack starts on its creator's stack pointer ---

// null_stack_thread(flags, done, sps) -> thread id or negative errno. The creator stores its
// stack pointer at the `svc` in sps[0], the new thread its own in sps[1], then sets *done
// and exits. The two share one stack, so the new thread writes nothing to it.
long null_stack_thread(unsigned long flags, atomic_int *done, uintptr_t *sps);
__asm__(
    ".text\n"
    ".globl null_stack_thread\n"
    ".type null_stack_thread, %function\n"
    "null_stack_thread:\n"
    "    mov x12, x1\n"
    "    mov x13, x2\n"
    "    mov x9, sp\n"
    "    str x9, [x13]\n"
    "    mov x1, #0\n"
    "    mov x2, #0\n"
    "    mov x3, #0\n"
    "    mov x4, #0\n"
    "    mov x8, #220\n" // clone
    "    svc #0\n"
    "    cbz x0, 1f\n"
    "    ret\n"
    "1:\n"
    "    mov x9, sp\n"
    "    str x9, [x13, #8]\n"
    "    mov w9, #1\n"
    "    dmb ish\n"
    "    str w9, [x12]\n"
    "    mov x0, x12\n"
    "    mov x1, #1\n"
    "    mov x2, #1\n"
    "    mov x8, #98\n" // futex
    "    svc #0\n"
    "2:\n"
    "    mov x0, #0\n"
    "    mov x8, #93\n" // exit
    "    svc #0\n"
    "    b 2b\n"
    ".size null_stack_thread, .-null_stack_thread\n");

static void test_null_stack(void) {
    static atomic_int done;
    static uintptr_t sps[2];
    long tid = null_stack_thread(GO_FLAGS, &done, sps);
    while (tid > 0 && !atomic_load(&done)) syscall(SYS_futex, &done, FUTEX_WAIT, 0, 0, 0, 0);
    sayn("a thread with a null stack started", tid > 0);
    sayn("on its creator's stack pointer", sps[1] != 0 && sps[1] == sps[0]);
}

// --- fork between clone and the new thread's first step ---

// The process's mapped size in pages, the first field of /proc/self/statm. Nothing here maps
// memory: no stdio, no malloc.
static long mapped_pages(void) {
    static char buf[128];
    int fd = open("/proc/self/statm", O_RDONLY);
    long n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
    if (fd >= 0) close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    return strtol(buf, 0, 10);
}

// The new thread runs before its creator does, and its first step unmaps the page its
// registers came in. So the `fork` comes from a third thread that was already waiting to run
// when `clone` returned. A `fork` from a thread leaves out the other threads' kernel regions,
// so the child's size is compared with that of a child forked the same way before.
static atomic_int forker_ready, forker_go;
static long forker_base;
static struct raw_result fork_raw;

// The size of a child forked here, sent back through a pipe.
static long child_pages(void) {
    int fds[2], status;
    long pages = -1;
    if (pipe(fds)) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        long now = mapped_pages();
        _exit(write(fds[1], &now, sizeof now) == sizeof now ? 0 : 1);
    }
    close(fds[1]);
    while (read(fds[0], &pages, sizeof pages) == -1 && errno == EINTR) {}
    close(fds[0]);
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    return pages;
}

static void *forker(void *arg) {
    int status = 0;
    (void)arg;
    forker_base = child_pages();
    atomic_store(&forker_ready, 1);
    while (!atomic_load(&forker_go)) {}
    pid_t pid = fork();
    if (pid == 0) {
        long now = mapped_pages();
        // 100: the new thread had already run, so there was nothing to leave behind.
        _exit(fork_raw.tid != 0 ? 100 : forker_base > 0 && now == forker_base ? 0 : now > forker_base ? 1 : 2);
    }
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    return (void *)(long)(pid > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static void test_fork_before_start(void) {
    pthread_t t;
    void *status;
    char *top = new_stack(256 << 10);
    pthread_create(&t, 0, forker, 0);
    while (!atomic_load(&forker_ready)) sched_yield();
    atomic_store(&forker_go, 1);
    long tid = raw_thread(GO_FLAGS, top, raw_child, &fork_raw, 0, 0);
    while (tid > 0 && !atomic_load(&fork_raw.done)) syscall(SYS_futex, &fork_raw.done, FUTEX_WAIT, 0, 0, 0, 0);
    pthread_join(t, &status);
    sayn("a fork before a new thread ran: the child exited with", (long)status);
}

int main(void) {
    test_join();
    test_preemption();
    test_mutex();
    test_condvar();
    test_tls();
    test_keys();
    test_atomics();
    test_reservation();
    test_signal();
    test_fork();
    test_many();
    test_raw_clone();
    test_null_stack();
    test_fork_before_start();
    say("done\n");
    return 0;
}
