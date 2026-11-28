/* A blocked read interrupted by a signal from another thread: reissued when the handler has
 * SA_RESTART, EINTR when it does not. */
#include <pthread.h>
#include <time.h>
#include "t.h"

static int fds[2];
static pthread_t main_thread;

static void handler(int sig)
{
	(void)sig;
	say("handler\n");
	write(fds[1], "x", 1);
}

static void *poker(void *arg)
{
	struct timespec ts = { 0, 30 * 1000 * 1000 };
	(void)arg;
	nanosleep(&ts, 0);
	pthread_kill(main_thread, SIGUSR1);
	return 0;
}

int main(void)
{
	struct sigaction sa;
	pthread_t th;
	char c = '?';
	long n;

	pipe(fds);
	main_thread = pthread_self();
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = handler;
	sa.sa_flags = SA_RESTART;
	sigaction(SIGUSR1, &sa, 0);
	pthread_create(&th, 0, poker, 0);
	n = read(fds[0], &c, 1);
	sayn("read", n);
	sayn("got x", c == 'x');
	pthread_join(th, 0);

	sa.sa_flags = 0;
	sigaction(SIGUSR1, &sa, 0);
	pthread_create(&th, 0, poker, 0);
	errno = 0;
	n = read(fds[0], &c, 1);
	sayn("read", n);
	sayn("errno is EINTR", errno == EINTR);
	pthread_join(th, 0);
	return 0;
}
