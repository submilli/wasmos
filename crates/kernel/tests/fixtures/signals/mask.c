/* A blocked signal stays pending; it is delivered when unblocked, with the handler's mask. */
#include "t.h"

static void handler(int sig)
{
	(void)sig;
	sayn("in handler: USR1 blocked", blocked(SIGUSR1));
	sayn("in handler: USR2 blocked", blocked(SIGUSR2));
	sayn("in handler: TERM blocked", blocked(SIGTERM));
}

int main(void)
{
	struct sigaction sa;
	sigset_t set, pend;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = handler;
	sigemptyset(&sa.sa_mask);
	sigaddset(&sa.sa_mask, SIGUSR2);
	sigaction(SIGUSR1, &sa, 0);

	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, 0);
	raise(SIGUSR1);
	sigpending(&pend);
	sayn("pending", sigismember(&pend, SIGUSR1));
	say("unblocking\n");
	sigprocmask(SIG_UNBLOCK, &set, 0);
	say("unblocked\n");
	sayn("after: USR1 blocked", blocked(SIGUSR1));
	sayn("after: USR2 blocked", blocked(SIGUSR2));
	return 0;
}
