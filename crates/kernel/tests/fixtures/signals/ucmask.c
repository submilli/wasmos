/* A handler can change the mask it returns to by editing uc_sigmask. */
#include "t.h"

static void handler(int sig, siginfo_t *info, void *ctx)
{
	ucontext_t *uc = ctx;
	(void)sig;
	(void)info;
	sigaddset(&uc->uc_sigmask, SIGUSR2);
	say("handler\n");
}

int main(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGUSR1, &sa, 0);
	sayn("before: USR2 blocked", blocked(SIGUSR2));
	raise(SIGUSR1);
	sayn("after: USR2 blocked", blocked(SIGUSR2));
	sayn("after: USR1 blocked", blocked(SIGUSR1));
	return 0;
}
