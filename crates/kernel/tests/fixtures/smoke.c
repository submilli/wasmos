#include <errno.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <linux/version.h>

static _Thread_local int tls_counter = 41;
static jmp_buf env_buf;

__attribute__((constructor))
static void bump_tls_in_ctor(void)
{
	tls_counter += 1;
}

static void jump_helper(int v)
{
	longjmp(env_buf, v);
}

int main(int argc, char **argv)
{
	struct utsname uts;
	memset(&uts, 0, sizeof(uts));
	uname(&uts);

	int jumped = setjmp(env_buf);
	if (jumped == 0) {
		jump_helper(7);
	}

	pid_t pid = fork();
	if (pid == 0) {
		printf("child: tls=%d jumped=%d linux=%d sys=%s\n",
		       tls_counter, jumped, LINUX_VERSION_CODE, uts.sysname);
		_exit(0);
	}
	printf("parent: argc=%d argv0=%s child=%d tls=%d jumped=%d errno=%d\n",
	       argc, argc > 0 ? argv[0] : "?", (int)pid, tls_counter, jumped, errno);
	return 0;
}
