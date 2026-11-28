/* fork called through a function pointer, in a gated and fork-instrumented binary: the call
 * through the pointer is a fork call site, and it goes through a gate. */
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *s)
{
	write(1, s, strlen(s));
}

static pid_t forker(int marker)
{
	pid_t p = fork();
	if (p == 0 && marker != 5)
		say("child lost its argument\n");
	return p;
}

int main(void)
{
	pid_t (*volatile through_pointer)(int) = forker;
	long kept = 1234;
	int status = 0;
	pid_t p = through_pointer(5);

	if (p == 0) {
		say(kept == 1234 ? "child\n" : "child lost a local\n");
		_exit(7);
	}
	if (p < 0) {
		say("fork failed\n");
		return 1;
	}
	waitpid(p, &status, 0);
	say(WIFEXITED(status) && WEXITSTATUS(status) == 7 && kept == 1234
		? "parent: child exited with 7\n" : "parent: wrong\n");
	return 0;
}
