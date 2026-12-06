/* A handler is called the way its own type says, whatever SA_SIGINFO says. Node.js installs
 * its SIGINT and SIGTERM handler, which takes three arguments, as sa_sigaction without
 * SA_SIGINFO; on a native ABI it gets the signal number and ignores the rest. A WebAssembly
 * indirect call of the other type would trap instead (docs/abi.md section 10.5). */
#include "t.h"

static void three(int sig, siginfo_t *info, void *ctx)
{
	sayn("three-argument handler without SA_SIGINFO", sig);
	sayn("  si_signo", info->si_signo);
	sayn("  has ucontext", ctx != 0);
}

static void one(int sig)
{
	sayn("one-argument handler with SA_SIGINFO", sig);
}

int main(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = three;
	sigaction(SIGTERM, &sa, 0);
	raise(SIGTERM);

	memset(&sa, 0, sizeof sa);
	sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))(void (*)(void))one;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGUSR1, &sa, 0);
	raise(SIGUSR1);
	say("done\n");
	return 0;
}
