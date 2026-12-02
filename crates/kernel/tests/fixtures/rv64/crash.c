// A `linux/riscv64` program that dies on a wild store, several calls down. The binary is
// stripped, so the crash report names its functions by address.
// See README.md for how the binary was built.
#include <stdio.h>

__attribute__((noinline)) static long store(volatile long *where, long value) {
    *where = value;
    return value + 1;
}

__attribute__((noinline)) static long middle(long depth) {
    volatile long *wild = (volatile long *)0x30000000;
    return depth == 0 ? store(wild, 42) + 1 : middle(depth - 1) + 1;
}

int main(void) {
    puts("about to crash");
    fflush(stdout);
    return (int)middle(2);
}
