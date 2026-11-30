/* Focused pthreads synchronization primitives test:
 * recursive & errorcheck mutexes, condvar signal/broadcast/timedwait,
 * rwlock, barrier, and semaphore producer/consumer ring buffer.
 * Output is deterministic and identical on aarch64-linux-musl and wasm64-submilli-linux-musl. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static void check_mutex_types(void)
{
	pthread_mutexattr_t attr;
	pthread_mutex_t m;

	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&m, &attr);
	int r1 = pthread_mutex_lock(&m);
	int r2 = pthread_mutex_lock(&m);
	int r3 = pthread_mutex_unlock(&m);
	int r4 = pthread_mutex_unlock(&m);
	pthread_mutex_destroy(&m);
	pthread_mutexattr_destroy(&attr);
	printf("mutex_recursive: %d %d %d %d\n", r1, r2, r3, r4);

	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
	pthread_mutex_init(&m, &attr);
	int e1 = pthread_mutex_lock(&m);
	int e2 = (pthread_mutex_lock(&m) == EDEADLK);
	int e3 = pthread_mutex_unlock(&m);
	int e4 = (pthread_mutex_unlock(&m) == EPERM);
	pthread_mutex_destroy(&m);
	pthread_mutexattr_destroy(&attr);
	printf("mutex_errorcheck: %d %d %d %d\n", e1, e2, e3, e4);
}

static pthread_mutex_t cv_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv_ready = PTHREAD_COND_INITIALIZER;
static pthread_cond_t cv_start = PTHREAD_COND_INITIALIZER;
static int cv_waiters_ready;
static int cv_go;
static int cv_woken;

static void *cv_waiter(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&cv_mu);
	cv_waiters_ready++;
	pthread_cond_signal(&cv_ready);
	while (!cv_go)
		pthread_cond_wait(&cv_start, &cv_mu);
	cv_woken++;
	pthread_mutex_unlock(&cv_mu);
	return NULL;
}

static void check_condvar(void)
{
	pthread_t tids[3];
	for (int i = 0; i < 3; i++)
		pthread_create(&tids[i], NULL, cv_waiter, NULL);

	pthread_mutex_lock(&cv_mu);
	while (cv_waiters_ready < 3)
		pthread_cond_wait(&cv_ready, &cv_mu);
	cv_go = 1;
	pthread_cond_broadcast(&cv_start);
	pthread_mutex_unlock(&cv_mu);

	for (int i = 0; i < 3; i++)
		pthread_join(tids[i], NULL);

	/* timedwait timeout */
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_nsec += 20000000L; /* +20ms */
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec += 1;
		ts.tv_nsec -= 1000000000L;
	}
	pthread_mutex_lock(&cv_mu);
	int tr = pthread_cond_timedwait(&cv_ready, &cv_mu, &ts);
	pthread_mutex_unlock(&cv_mu);
	printf("condvar: woken=%d timedout=%d\n", cv_woken, tr == ETIMEDOUT);
}

static void check_rwlock(void)
{
	pthread_rwlock_t rw;
	pthread_rwlock_init(&rw, NULL);
	int rd1 = pthread_rwlock_rdlock(&rw);
	int rd2 = pthread_rwlock_tryrdlock(&rw);
	int wr_busy = (pthread_rwlock_trywrlock(&rw) == EBUSY);
	pthread_rwlock_unlock(&rw);
	pthread_rwlock_unlock(&rw);

	int wr1 = pthread_rwlock_wrlock(&rw);
	int rd_busy = (pthread_rwlock_tryrdlock(&rw) == EBUSY);
	int wr_busy2 = (pthread_rwlock_trywrlock(&rw) == EBUSY);
	pthread_rwlock_unlock(&rw);
	pthread_rwlock_destroy(&rw);
	printf("rwlock: rd=%d,%d wr_busy=%d wr=%d rd_busy=%d wr_busy2=%d\n",
	       rd1, rd2, wr_busy, wr1, rd_busy, wr_busy2);
}

static pthread_barrier_t g_bar;
static _Atomic int g_serial_count;
static _Atomic int g_phase_sum;

static void *barrier_worker(void *arg)
{
	(void)arg;
	for (int p = 0; p < 3; p++) {
		int r = pthread_barrier_wait(&g_bar);
		if (r == PTHREAD_BARRIER_SERIAL_THREAD)
			atomic_fetch_add(&g_serial_count, 1);
		atomic_fetch_add(&g_phase_sum, 1);
	}
	return NULL;
}

static void check_barrier(void)
{
	pthread_barrier_init(&g_bar, NULL, 4);
	pthread_t tids[4];
	for (int i = 0; i < 4; i++)
		pthread_create(&tids[i], NULL, barrier_worker, NULL);
	for (int i = 0; i < 4; i++)
		pthread_join(tids[i], NULL);
	pthread_barrier_destroy(&g_bar);
	printf("barrier: serial=%d total=%d\n",
	       atomic_load(&g_serial_count), atomic_load(&g_phase_sum));
}

#define RING_CAP 8
#define ITEMS_PER_PROD 50
static int ring_buf[RING_CAP];
static int ring_head, ring_tail;
static pthread_mutex_t ring_mu = PTHREAD_MUTEX_INITIALIZER;
static sem_t ring_empty, ring_full;
static _Atomic long cons_sum;

static void *producer(void *arg)
{
	int base = (int)(intptr_t)arg;
	for (int i = 1; i <= ITEMS_PER_PROD; i++) {
		sem_wait(&ring_empty);
		pthread_mutex_lock(&ring_mu);
		ring_buf[ring_tail] = base + i;
		ring_tail = (ring_tail + 1) % RING_CAP;
		pthread_mutex_unlock(&ring_mu);
		sem_post(&ring_full);
	}
	return NULL;
}

static void *consumer(void *arg)
{
	(void)arg;
	for (int i = 0; i < ITEMS_PER_PROD; i++) {
		sem_wait(&ring_full);
		pthread_mutex_lock(&ring_mu);
		int v = ring_buf[ring_head];
		ring_head = (ring_head + 1) % RING_CAP;
		pthread_mutex_unlock(&ring_mu);
		sem_post(&ring_empty);
		atomic_fetch_add(&cons_sum, v);
	}
	return NULL;
}

static void check_sem_ring(void)
{
	sem_init(&ring_empty, 0, RING_CAP);
	sem_init(&ring_full, 0, 0);
	pthread_t p1, p2, c1, c2;
	pthread_create(&p1, NULL, producer, (void *)(intptr_t)0);
	pthread_create(&p2, NULL, producer, (void *)(intptr_t)100);
	pthread_create(&c1, NULL, consumer, NULL);
	pthread_create(&c2, NULL, consumer, NULL);
	pthread_join(p1, NULL);
	pthread_join(p2, NULL);
	pthread_join(c1, NULL);
	pthread_join(c2, NULL);
	sem_destroy(&ring_empty);
	sem_destroy(&ring_full);
	/* sum(1..50) + sum(101..150) = 1275 + 6275 = 7550 */
	printf("sem_ring: sum=%ld\n", atomic_load(&cons_sum));
}

int main(void)
{
	check_mutex_types();
	check_condvar();
	check_rwlock();
	check_barrier();
	check_sem_ring();
	return 0;
}
