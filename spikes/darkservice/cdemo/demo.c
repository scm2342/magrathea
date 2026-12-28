/* The C program of the spike dark-service: a dark echo service without root. Throwaway code. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include "libdark.h"

static char *read_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    char *b = malloc(n + 1);
    if (fread(b, 1, n, f) != (size_t)n) { perror("read"); exit(1); }
    b[n] = 0; fclose(f);
    return b;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: demo <config.yml> <port>\n"); return 2; }
    /* The identity of this process: no root and an empty effective capability set. */
    struct { unsigned int version; int pid; } hdr = { 0x20080522, 0 };
    struct { unsigned int effective, permitted, inheritable; } data[2] = {{0}};
    if (syscall(SYS_capget, &hdr, data) != 0) perror("capget");
    fprintf(stdout, "demo: uid %d euid %d CapEff %08x%08x\n", getuid(), geteuid(), data[1].effective,
            data[0].effective);
    int h = embed_start(read_file(argv[1]));
    if (h < 0) return 1;
    int l = embed_listen(h, atoi(argv[2]));
    if (l < 0) return 1;
    fprintf(stdout, "demo: listening\n"); fflush(stdout);
    for (;;) {
        int fd; char *id;
        if (embed_accept(l, &fd, &id) != 0) return 1;
        fprintf(stdout, "demo: caller %s\n", id); fflush(stdout);
        char buf[512]; ssize_t n = read(fd, buf, sizeof buf - 1);
        if (n > 0) {
            buf[n] = 0;
            char out[1200];
            int m = snprintf(out, sizeof out, "hello %s: %s", id, buf);
            if (write(fd, out, m) != m) perror("write");
        }
        close(fd);
        embed_free(id);
    }
}
