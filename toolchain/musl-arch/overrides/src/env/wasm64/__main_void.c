#include <unistd.h>
#include "libc.h"

weak int __main_void(void);

int __main_argc_argv(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	if (__main_void)
		return __main_void();
	__builtin_trap();
}
