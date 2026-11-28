/* fork is refused inside a signal handler: the frames under it cannot be unwound. */
#include "t.h"

static void handler(int sig)
{
	pid_t p;
	(void)sig;
	errno = 0;
	p = fork();
	sayn("fork in handler", p);
	sayn("errno is ENOSYS", errno == ENOSYS);
}

int main(void)
{
	signal(SIGUSR1, handler);
	raise(SIGUSR1);
	say("done\n");
	return 0;
}
