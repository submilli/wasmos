/* Focused C11 atomics + POSIX lock primitive conformance test.
 * Covers 1/2/4/8/16/24-byte atomics, fences, mutexes, spinlocks, semaphores, pthread_once.
 * Output is deterministic and identical on aarch64-linux-musl and wasm64-submilli-linux-musl. */
#pragma clang diagnostic ignored "-Watomic-alignment"
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int once_runs;
static void once_fn(void)
{
	once_runs++;
}

struct triple {
	long a, b, c;
};

static _Atomic uint8_t a8;
static _Atomic uint16_t a16;
static _Atomic uint32_t a32;
static _Atomic uint64_t a64;
static _Atomic __int128 a128;
static _Atomic long double ald;
static _Atomic struct triple atri;

int main(void)
{
	/* 1-byte atomics */
	atomic_store(&a8, 10);
	uint8_t prev8 = atomic_fetch_add(&a8, 5);
	uint8_t exp8 = 15;
	int cas8_ok = atomic_compare_exchange_strong(&a8, &exp8, 42);
	uint8_t xchg8 = atomic_exchange(&a8, 7);
	printf("a8: prev=%u cas=%d xchg=%u cur=%u\n",
	       prev8, cas8_ok, xchg8, atomic_load(&a8));

	/* 2-byte atomics */
	atomic_store(&a16, 0x100);
	atomic_fetch_or(&a16, 0x055);
	atomic_fetch_and(&a16, 0x10f);
	atomic_fetch_xor(&a16, 0x00a);
	printf("a16: cur=0x%x\n", atomic_load(&a16));

	/* 4-byte atomics */
	atomic_store(&a32, 100);
	uint32_t prev32 = atomic_fetch_sub(&a32, 37);
	uint32_t exp32 = 999;
	int cas32_fail = atomic_compare_exchange_strong(&a32, &exp32, 500);
	printf("a32: prev=%u cas_fail=%d saw=%u\n", prev32, cas32_fail, exp32);

	/* 8-byte atomics + fence */
	atomic_store_explicit(&a64, 0x1234567800000000ULL, memory_order_release);
	atomic_thread_fence(memory_order_seq_cst);
	atomic_fetch_add_explicit(&a64, 0x9abcdefULL, memory_order_acq_rel);
	printf("a64: cur=0x%llx lockfree8=%d\n",
	       (unsigned long long)atomic_load_explicit(&a64, memory_order_acquire),
	       atomic_is_lock_free(&a64));

	/* 16-byte atomics (__int128) */
	__int128 hi = (__int128)1 << 100;
	atomic_store(&a128, hi + 5);
	__int128 exp128 = hi + 5;
	int cas128_ok = atomic_compare_exchange_strong(&a128, &exp128, hi + 7);
	exp128 = 0;
	int cas128_fail = atomic_compare_exchange_strong(&a128, &exp128, 1);
	atomic_fetch_add(&a128, (__int128)1 << 64);
	__int128 now128 = atomic_load(&a128);
	__int128 old128 = atomic_exchange(&a128, 3);
	printf("a128: cas_ok=%d cas_fail=%d saw_hi=%ld saw_lo=%ld add_hi=%ld add_lo=%ld old_lo=%ld new=%ld\n",
	       cas128_ok, cas128_fail,
	       (long)(exp128 >> 100), (long)(exp128 & 0xff),
	       (long)(now128 >> 64), (long)(now128 & 0xffffffffffffffffULL),
	       (long)(old128 & 0xff), (long)atomic_load(&a128));

	/* long double atomic */
	atomic_store(&ald, 1.5L);
	ald += 2.25L;
	printf("ald: x100=%ld\n", (long)(atomic_load(&ald) * 100));

	/* 24-byte generic atomic */
	struct triple t1 = {1, 2, 3}, t2 = {4, 5, 6}, seen;
	atomic_store(&atri, t1);
	seen = t1;
	int cas24 = atomic_compare_exchange_strong(&atri, &seen, t2);
	seen = atomic_load(&atri);
	printf("a24: cas=%d val=%ld\n", cas24, seen.a * 100 + seen.b * 10 + seen.c);

	/* POSIX lock primitives */
	pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
	int m1 = pthread_mutex_trylock(&m);
	int m2 = pthread_mutex_trylock(&m) == EBUSY;
	int m3 = pthread_mutex_unlock(&m);
	int m4 = pthread_mutex_lock(&m);
	int m5 = pthread_mutex_unlock(&m);
	printf("mutex: %d %d %d %d %d\n", m1, m2, m3, m4, m5);

	pthread_spinlock_t s;
	pthread_spin_init(&s, PTHREAD_PROCESS_PRIVATE);
	int s1 = pthread_spin_trylock(&s);
	int s2 = pthread_spin_trylock(&s) == EBUSY;
	int s3 = pthread_spin_unlock(&s);
	pthread_spin_destroy(&s);
	printf("spin: %d %d %d\n", s1, s2, s3);

	sem_t sem;
	int sval = -1;
	sem_init(&sem, 0, 1);
	int r_tw1 = sem_trywait(&sem);
	int r_tw2 = (sem_trywait(&sem) == -1 && errno == EAGAIN);
	sem_post(&sem);
	sem_getvalue(&sem, &sval);
	sem_destroy(&sem);
	printf("sem: %d %d val=%d\n", r_tw1, r_tw2, sval);

	pthread_once_t o = PTHREAD_ONCE_INIT;
	pthread_once(&o, once_fn);
	pthread_once(&o, once_fn);
	printf("once: %d\n", once_runs);
	return 0;
}
