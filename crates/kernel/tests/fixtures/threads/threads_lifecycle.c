/* Focused pthreads lifecycle, TLS, pthread_key destructors, pthread_once, and errno test.
 * Output is deterministic and identical on aarch64-linux-musl and wasm64-submilli-linux-musl. */
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static _Thread_local int tls_zero;
static _Thread_local int tls_init = 77;
static pthread_key_t g_key;
static _Atomic int g_dtor_calls;
static _Atomic int g_dtor_sum;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static _Atomic int g_once_calls;
static sem_t g_detach_sem;

static void key_dtor(void *val)
{
	atomic_fetch_add(&g_dtor_calls, 1);
	atomic_fetch_add(&g_dtor_sum, (int)(intptr_t)val);
}

static void once_init(void)
{
	atomic_fetch_add(&g_once_calls, 1);
}

struct worker_arg {
	int id;
	pthread_t parent;
};

static void *join_worker(void *raw)
{
	struct worker_arg *a = (struct worker_arg *)raw;
	pthread_once(&g_once, once_init);

	int self_eq = pthread_equal(pthread_self(), pthread_self()) != 0;
	int diff_parent = pthread_equal(pthread_self(), a->parent) == 0;

	int tls_ok = (tls_zero == 0 && tls_init == 77);
	tls_zero = a->id * 10;
	tls_init = a->id * 100 + 7;

	errno = 10 + a->id;
	pthread_setspecific(g_key, (void *)(intptr_t)(a->id + 1));
	int key_ok = ((intptr_t)pthread_getspecific(g_key) == (intptr_t)(a->id + 1));
	int tls_after = (tls_zero == a->id * 10 && tls_init == a->id * 100 + 7);
	int errno_ok = (errno == 10 + a->id);

	int score = (self_eq && diff_parent && tls_ok && key_ok && tls_after && errno_ok)
		    ? (a->id + 100) : -1;
	return (void *)(intptr_t)score;
}

static void *detach_worker(void *raw)
{
	(void)raw;
	pthread_setspecific(g_key, (void *)(intptr_t)50);
	sem_post(&g_detach_sem);
	return NULL;
}

int main(void)
{
	pthread_key_create(&g_key, key_dtor);
	sem_init(&g_detach_sem, 0, 0);

	const int N = 6;
	pthread_t tids[6];
	struct worker_arg args[6];
	pthread_t me = pthread_self();

	errno = 42;
	tls_zero = 1234;
	tls_init = 5678;

	for (int i = 0; i < N; i++) {
		args[i].id = i;
		args[i].parent = me;
		if (pthread_create(&tids[i], NULL, join_worker, &args[i]) != 0) {
			perror("pthread_create");
			return 1;
		}
	}
	int all_ok = 1;
	for (int i = 0; i < N; i++) {
		void *ret = NULL;
		pthread_join(tids[i], &ret);
		if ((intptr_t)ret != (intptr_t)(i + 100))
			all_ok = 0;
	}
	printf("join_workers: ok=%d once=%d main_tls=%d main_errno=%d\n",
	       all_ok,
	       atomic_load(&g_once_calls),
	       tls_zero == 1234 && tls_init == 5678,
	       errno == 42);
	printf("join_dtors: calls=%d sum=%d\n",
	       atomic_load(&g_dtor_calls),
	       atomic_load(&g_dtor_sum));

	pthread_t dt;
	if (pthread_create(&dt, NULL, detach_worker, NULL) != 0) {
		perror("pthread_create detach");
		return 1;
	}
	int dr = pthread_detach(dt);
	sem_wait(&g_detach_sem);
	printf("detach: rc=%d sem_done=1\n", dr);

	sem_destroy(&g_detach_sem);
	pthread_key_delete(g_key);
	return 0;
}
