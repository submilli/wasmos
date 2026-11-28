/* sigsuspend runs the handler under the temporary mask and puts the original mask back. */
#include "t.h"

static void handler(int sig)
{
	(void)sig;
	sayn("in handler: USR1 blocked", blocked(SIGUSR1));
	sayn("in handler: USR2 blocked", blocked(SIGUSR2));
}

int main(void)
{
	sigset_t set, temp;
	int r;
	signal(SIGUSR1, handler);
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, 0);
	raise(SIGUSR1);
	say("suspending\n");
	/* While suspended, USR1 is open and USR2 is closed. */
	sigemptyset(&temp);
	sigaddset(&temp, SIGUSR2);
	errno = 0;
	r = sigsuspend(&temp);
	sayn("sigsuspend", r);
	sayn("errno is EINTR", errno == EINTR);
	sayn("after: USR1 blocked", blocked(SIGUSR1));
	sayn("after: USR2 blocked", blocked(SIGUSR2));
	return 0;
}
