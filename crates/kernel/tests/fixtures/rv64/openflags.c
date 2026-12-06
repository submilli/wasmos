// Open flags as riscv64 numbers them, which differ from the WasmOS ABI's in four bits
// (docs/abi.md sections 12.4, 16.3): O_DIRECTORY, O_NOFOLLOW, O_DIRECT and O_LARGEFILE. musl
// adds O_LARGEFILE to every open, so a kernel that read it as the ABI's O_NOFOLLOW could open
// no path through a symlink.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct open_how {
    uint64_t flags, mode, resolve;
};

static const char *outcome(int fd) {
    if (fd >= 0) {
        close(fd);
        return "ok";
    }
    switch (errno) {
    case ENOTDIR: return "ENOTDIR";
    case ELOOP: return "ELOOP";
    case EINVAL: return "EINVAL";
    case ENOENT: return "ENOENT";
    default: return "other error";
    }
}

static int openat2(const char *path, int flags) {
    struct open_how how = {(uint64_t)(unsigned)flags, 0, 0};
    return (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof how);
}

static void read_through(const char *what, const char *path) {
    char buf[16] = {0};
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("%s: %s\n", what, outcome(fd));
        return;
    }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    printf("%s: read %zd \"%s\"\n", what, n, buf);
    close(fd);
}

int main(void) {
    mkdir("/tmp/of", 0755);
    int fd = open("/tmp/of/file", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "hello", 5) != 5) {
        printf("setup failed\n");
        return 1;
    }
    close(fd);
    symlink("file", "/tmp/of/link");
    symlink("/tmp/of", "/tmp/of/dirlink");

    printf("O_LARGEFILE %#o O_DIRECTORY %#o O_NOFOLLOW %#o O_DIRECT %#o\n", O_LARGEFILE, O_DIRECTORY,
           O_NOFOLLOW, O_DIRECT);
    read_through("open through a symlink", "/tmp/of/link");
    read_through("open through a link in the path", "/tmp/of/dirlink/file");
    printf("open /proc/self/exe: %s\n", outcome(open("/proc/self/exe", O_RDONLY)));
    printf("O_DIRECTORY on a file: %s\n", outcome(open("/tmp/of/file", O_RDONLY | O_DIRECTORY)));
    printf("O_DIRECTORY on a directory: %s\n", outcome(open("/tmp/of", O_RDONLY | O_DIRECTORY)));
    printf("O_DIRECTORY through a symlink: %s\n", outcome(open("/tmp/of/dirlink", O_RDONLY | O_DIRECTORY)));
    printf("O_NOFOLLOW on a symlink: %s\n", outcome(open("/tmp/of/link", O_RDONLY | O_NOFOLLOW)));
    printf("O_NOFOLLOW on a file: %s\n", outcome(open("/tmp/of/file", O_RDONLY | O_NOFOLLOW)));
    printf("O_DIRECT on a file: %s\n", outcome(open("/tmp/of/file", O_RDONLY | O_DIRECT)));

    printf("openat2 through a symlink: %s\n", outcome(openat2("/tmp/of/link", O_RDONLY)));
    printf("openat2 O_DIRECTORY on a file: %s\n", outcome(openat2("/tmp/of/file", O_RDONLY | O_DIRECTORY)));
    printf("openat2 O_NOFOLLOW on a symlink: %s\n", outcome(openat2("/tmp/of/link", O_RDONLY | O_NOFOLLOW)));

    // F_GETFL reports what open was given, in riscv64's numbers: musl's O_LARGEFILE.
    fd = open("/tmp/of/file", O_RDWR);
    int fl = fcntl(fd, F_GETFL);
    printf("F_GETFL: accmode %d largefile %d nofollow %d nonblock %d\n", fl & O_ACCMODE,
           !!(fl & O_LARGEFILE), !!(fl & O_NOFOLLOW), !!(fl & O_NONBLOCK));
    printf("F_SETFL O_NONBLOCK: %d\n", fcntl(fd, F_SETFL, fl | O_NONBLOCK));
    fl = fcntl(fd, F_GETFL);
    printf("F_GETFL: accmode %d largefile %d nofollow %d nonblock %d\n", fl & O_ACCMODE,
           !!(fl & O_LARGEFILE), !!(fl & O_NOFOLLOW), !!(fl & O_NONBLOCK));
    close(fd);
    return 0;
}
