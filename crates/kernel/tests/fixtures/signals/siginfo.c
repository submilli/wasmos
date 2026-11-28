/* A three-argument handler gets siginfo and a ucontext that describes the interrupted stack. */
#include "t.h"

static void handler(int sig, siginfo_t *info, void *ctx)
{
	ucontext_t *uc = ctx;
	char here;
	sayn("sig", sig);
	sayn("si_signo", info->si_signo);
	sayn("si_code is SI_TKILL", info->si_code == SI_TKILL);
	/* The frame sits below the interrupted stack pointer, and this handler below the frame. */
	sayn("handler below interrupted sp", (unsigned long)&here < uc->uc_mcontext.sp);
	sayn("info inside frame below sp", (unsigned long)info < uc->uc_mcontext.sp);
	sayn("uc_link", (long)uc->uc_link);
}

int main(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGUSR1, &sa, 0);
	raise(SIGUSR1);
	say("done\n");
	return 0;
}
