/* Focused multi-threaded atomics and lock contention test.
 * Output is deterministic and identical on aarch64-linux-musl and wasm64-submilli-linux-musl. */
#pragma clang diagnostic ignored "-Watomic-alignment"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define NTHREADS 4
#define ITERS 5000

static _Atomic uint64_t g_fetch_add;
static _Atomic uint32_t g_cas_count;
static _Atomic __int128 g_u128;
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_mutex_count;
static pthread_spinlock_t g_spin;
static uint64_t g_spin_count;

static void *worker(void *arg)
{
	(void)arg;
	for (int i = 0; i < ITERS; i++) {
		atomic_fetch_add_explicit(&g_fetch_add, 1, memory_order_relaxed);

		uint32_t cur = atomic_load_explicit(&g_cas_count, memory_order_relaxed);
		while (!atomic_compare_exchange_weak_explicit(
			&g_cas_count, &cur, cur + 1,
			memory_order_acq_rel, memory_order_relaxed)) {
		}

		atomic_fetch_add(&g_u128, ((__int128)1 << 64) + 1);

		pthread_mutex_lock(&g_mutex);
		g_mutex_count++;
		pthread_mutex_unlock(&g_mutex);

		pthread_spin_lock(&g_spin);
		g_spin_count++;
		pthread_spin_unlock(&g_spin);
	}
	return NULL;
}

int main(void)
{
	pthread_t tids[NTHREADS];
	pthread_spin_init(&g_spin, PTHREAD_PROCESS_PRIVATE);

	for (int i = 0; i < NTHREADS; i++) {
		if (pthread_create(&tids[i], NULL, worker, NULL) != 0) {
			perror("pthread_create");
			return 1;
		}
	}
	for (int i = 0; i < NTHREADS; i++)
		pthread_join(tids[i], NULL);

	pthread_spin_destroy(&g_spin);

	__int128 v128 = atomic_load(&g_u128);
	printf("fetch_add=%llu\n", (unsigned long long)atomic_load(&g_fetch_add));
	printf("cas=%u\n", atomic_load(&g_cas_count));
	printf("u128_hi=%llu u128_lo=%llu\n",
	       (unsigned long long)(v128 >> 64),
	       (unsigned long long)(v128 & 0xffffffffffffffffULL));
	printf("mutex=%llu\n", (unsigned long long)g_mutex_count);
	printf("spin=%llu\n", (unsigned long long)g_spin_count);
	return 0;
}
