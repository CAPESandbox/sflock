/*
 * Behavioral verification for Landlock + seccomp-bpf zipjail.
 * Built for both -m32 and -m64 and invoked inside zipjail with:
 *   zipjail <input> <outdir> -- ./test_sandbox <workdir> <outdir> <input> [mode]
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/landlock.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno)); \
        return 1; \
    } \
    printf("  PASS: %s\n", msg); \
} while (0)

static const char *g_workdir;
static int g_thread_ok;

static void *thread_escape(void *arg)
{
    (void)arg;
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/thread_escaped", g_workdir);
    int fd = open(p, O_WRONLY | O_CREAT, 0644);
    if (fd < 0 && errno == EACCES) {
        g_thread_ok = 1;
    }
    else if (fd >= 0) {
        close(fd);
    }
    return NULL;
}

static int run_core(const char *workdir, const char *outdir, const char *input)
{
    char p[PATH_MAX];
    char buf[16];

    /* 1. Read input file succeeds; write input file denied (EACCES). */
    int fd = open(input, O_RDONLY);
    CHECK(fd >= 0, "read input");
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    CHECK(n > 0, "input non-empty");

    fd = open(input, O_WRONLY | O_APPEND);
    CHECK(fd < 0 && errno == EACCES, "write input denied");
    if (fd >= 0) close(fd);

    /* 2. Create, write, read, truncate, unlink regular file inside outdir. */
    snprintf(p, sizeof(p), "%s/a..exe", outdir);
    fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0, "create a..exe inside outdir");
    CHECK(write(fd, "ok", 2) == 2, "write inside outdir");
    close(fd);

    snprintf(p, sizeof(p), "%s/sub", outdir);
    CHECK(mkdir(p, 0755) == 0, "mkdir sub inside outdir");
    snprintf(p, sizeof(p), "%s/sub/f", outdir);
    fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0, "create file in subdir");
    close(fd);
    CHECK(unlink(p) == 0, "unlink file in subdir");
    snprintf(p, sizeof(p), "%s/sub", outdir);
    CHECK(rmdir(p) == 0, "rmdir sub inside outdir");

    /* 3. Out-of-tree read, list, write, mkdir, unlink, rename, truncate denied. */
    snprintf(p, sizeof(p), "%s/secret.txt", workdir);
    fd = open(p, O_RDONLY);
    CHECK(fd < 0 && errno == EACCES, "read outside outdir denied");

    fd = open("/etc/shadow", O_RDONLY);
    CHECK(fd < 0 && (errno == EACCES || errno == ENOENT), "read /etc/shadow denied");

    DIR *d = opendir(workdir);
    CHECK(d == NULL && errno == EACCES, "opendir outside outdir denied");
    if (d != NULL) closedir(d);

    snprintf(p, sizeof(p), "%s/escaped", workdir);
    fd = open(p, O_WRONLY | O_CREAT, 0644);
    CHECK(fd < 0 && errno == EACCES, "create outside outdir denied");

    snprintf(p, sizeof(p), "%s/a.py", workdir);
    fd = open(p, O_WRONLY);
    CHECK(fd < 0 && errno == EACCES, "overwrite outside outdir denied");

    snprintf(p, sizeof(p), "%s/dir", workdir);
    CHECK(mkdir(p, 0755) < 0 && errno == EACCES, "mkdir outside outdir denied");

    snprintf(p, sizeof(p), "%s/a.c", workdir);
    CHECK(unlink(p) < 0 && errno == EACCES, "unlink outside outdir denied");

    char dst[PATH_MAX];
    snprintf(p, sizeof(p), "%s/a..exe", outdir);
    snprintf(dst, sizeof(dst), "%s/renamed_out", workdir);
    CHECK(rename(p, dst) < 0 && (errno == EACCES || errno == EXDEV),
        "rename outdir -> workdir denied");

    snprintf(p, sizeof(p), "%s/a.c", workdir);
    snprintf(dst, sizeof(dst), "%s/stolen_in", outdir);
    CHECK(rename(p, dst) < 0 && (errno == EACCES || errno == EXDEV),
        "rename workdir -> outdir denied");

    long ll_abi = syscall(__NR_landlock_create_ruleset, NULL, 0,
        LANDLOCK_CREATE_RULESET_VERSION);
    if (ll_abi >= 3) {
        snprintf(p, sizeof(p), "%s/a.py", workdir);
        CHECK(truncate(p, 0) < 0 && errno == EACCES, "truncate outside outdir denied");
    }
    if (ll_abi >= 6) {
        CHECK(kill(getppid(), 0) < 0 && errno == EPERM,
            "signal to parent outside sandbox denied");
        CHECK(kill(getpid(), 0) == 0, "signal to self allowed");
    }

    /* 3b. Executing a dropped file inside outdir denied (no EXECUTE right). */
    snprintf(p, sizeof(p), "%s/drop.sh", outdir);
    fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    CHECK(fd >= 0, "create drop.sh inside outdir");
    CHECK(write(fd, "#!/bin/sh\nexit 0\n", 17) == 17, "write drop.sh");
    close(fd);
    CHECK(chmod(p, 0755) == 0, "chmod drop.sh");
    pid_t epid = fork();
    CHECK(epid >= 0, "fork for exec test");
    if (epid == 0) {
        char *const eargv[] = { p, NULL };
        char *const eenvp[] = { NULL };
        execve(p, eargv, eenvp);
        _exit(errno == EACCES ? 0 : 1);
    }
    int est = 0;
    CHECK(waitpid(epid, &est, 0) == epid && WIFEXITED(est) && WEXITSTATUS(est) == 0,
        "execve inside outdir denied");

    /* 4. Traversal via .. and a..b/../../ denied. */
    snprintf(p, sizeof(p), "%s/a..b", outdir);
    CHECK(mkdir(p, 0755) == 0, "mkdir a..b inside outdir");
    snprintf(p, sizeof(p), "%s/a..b/../../zipjail-workingdir/a.py", outdir);
    fd = open(p, O_WRONLY);
    CHECK(fd < 0 && (errno == EACCES || errno == ENOENT), "double-dot prefix traversal denied");
    if (fd >= 0) close(fd);

    snprintf(p, sizeof(p), "%s/../zipjail-workingdir/a.py", outdir);
    fd = open(p, O_WRONLY);
    CHECK(fd < 0 && errno == EACCES, "direct .. traversal denied");

    /* 5. openat via dirfd and chdir + relative traversal denied. */
    int dfd = open(outdir, O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0, "open outdir fd");
    fd = openat(dfd, "../zipjail-workingdir/a.py", O_WRONLY);
    close(dfd);
    CHECK(fd < 0 && errno == EACCES, "openat .. traversal denied");

    CHECK(chdir(outdir) == 0, "chdir outdir");
    fd = open("../zipjail-workingdir/a.py", O_WRONLY);
    CHECK(fd < 0 && errno == EACCES, "chdir relative traversal denied");

    /* 6. Pre-existing symlink pointing outside outdir denied. */
    snprintf(p, sizeof(p), "%s/pre_sym", outdir);
    fd = open(p, O_WRONLY);
    CHECK(fd < 0 && errno == EACCES, "symlink escape write denied");

    /* 7. Networking denied with EACCES. */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s < 0 && errno == EACCES, "AF_INET socket denied");
    s = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(s < 0 && errno == EACCES, "AF_UNIX socket denied");

    /* 8. Forked child inherits Landlock confinement. */
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        snprintf(p, sizeof(p), "%s/fork_escaped", workdir);
        int cfd = open(p, O_WRONLY | O_CREAT, 0644);
        _exit((cfd < 0 && errno == EACCES) ? 0 : 1);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
        "forked child confined");

    /* 9. Cloned thread inherits Landlock confinement. */
    g_workdir = workdir;
    g_thread_ok = 0;
    pthread_t th;
    CHECK(pthread_create(&th, NULL, thread_escape, NULL) == 0, "pthread_create");
    CHECK(pthread_join(th, NULL) == 0, "pthread_join");
    CHECK(g_thread_ok == 1, "cloned thread confined");

    return 0;
}

static int run_symlink(const char *workdir, const char *outdir)
{
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/sym", outdir);
    int r = symlink(workdir, p);
    return r == 0 ? 0 : 1;
}

static int run_link(const char *outdir)
{
    char a[PATH_MAX], b[PATH_MAX];
    snprintf(a, sizeof(a), "%s/src", outdir);
    snprintf(b, sizeof(b), "%s/dst", outdir);
    int fd = open(a, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0) close(fd);
    int r = link(a, b);
    return r == 0 ? 0 : 1;
}

static int run_multifile(const char *outdir)
{
    char buf[4096];
    memset(buf, 'A', sizeof(buf));
    for (int i = 0; i < 8; i++) {
        char p[PATH_MAX];
        snprintf(p, sizeof(p), "%s/f%d", outdir, i);
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return 1;
        for (int j = 0; j < 4; j++) { /* 16 KiB each => 128 KiB total */
            if (write(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
                close(fd);
                return 1;
            }
        }
        close(fd);
    }
    return 0;
}

static int run_devnull(const char *workdir, const char *outdir, const char *input)
{
    char p[PATH_MAX];
    char buf[16];

    int fd = open(input, O_RDONLY);
    CHECK(fd >= 0, "devnull: read input");
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    CHECK(n > 0, "devnull: input non-empty");

    fd = open("/dev/null", O_WRONLY);
    CHECK(fd >= 0, "devnull: open /dev/null");
    CHECK(write(fd, "x", 1) == 1, "devnull: write /dev/null");
    close(fd);

    snprintf(p, sizeof(p), "%s/escaped_devnull", workdir);
    fd = open(p, O_WRONLY | O_CREAT, 0644);
    CHECK(fd < 0 && errno == EACCES, "devnull: write workdir denied");

    snprintf(p, sizeof(p), "%s/escaped_devnull", outdir);
    fd = open(p, O_WRONLY | O_CREAT, 0644);
    CHECK(fd < 0 && errno == EACCES, "devnull: write outdir denied");

    return 0;
}

static int run_mknod(const char *outdir)
{
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s/fifo", outdir);
    int r = mkfifo(p, 0644);
    return r == 0 ? 0 : 1;
}

static int run_ptrace(void)
{
    long r = syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0);
    return r == 0 ? 0 : 1;
}

static int run_memfd(void)
{
#ifdef SYS_memfd_create
    long r = syscall(SYS_memfd_create, "x", 0);
    if (r >= 0) close((int)r);
    return r >= 0 ? 0 : 1;
#else
    return 1;
#endif
}

static int run_unshare(void)
{
    long r = syscall(SYS_unshare, CLONE_NEWUSER);
    return r == 0 ? 0 : 1;
}

static int run_x32(void)
{
#if defined(__x86_64__)
    long r = syscall(0x40000000UL | SYS_getpid);
    return r >= 0 ? 0 : 1;
#else
    return 1;
#endif
}

static int run_singlefile(const char *outdir)
{
    char p[PATH_MAX];
    char buf[4096];
    memset(buf, 'B', sizeof(buf));
    snprintf(p, sizeof(p), "%s/big", outdir);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 1;
    for (int i = 0; i < 32; i++) { /* 128 KiB in one file */
        if (write(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
            close(fd);
            return 1;
        }
    }
    close(fd);
    return 0;
}

static int run_sleep(void)
{
    for (;;) {
        sleep(1);
    }
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc < 4) {
        return 2;
    }
    const char *mode = argc >= 5 ? argv[4] : "core";
    if (strcmp(mode, "core") == 0) {
        return run_core(argv[1], argv[2], argv[3]);
    }
    if (strcmp(mode, "devnull") == 0) {
        return run_devnull(argv[1], argv[2], argv[3]);
    }
    if (strcmp(mode, "symlink") == 0) {
        return run_symlink(argv[1], argv[2]);
    }
    if (strcmp(mode, "link") == 0) {
        return run_link(argv[2]);
    }
    if (strcmp(mode, "mknod") == 0) {
        return run_mknod(argv[2]);
    }
    if (strcmp(mode, "ptrace") == 0) {
        return run_ptrace();
    }
    if (strcmp(mode, "memfd") == 0) {
        return run_memfd();
    }
    if (strcmp(mode, "unshare") == 0) {
        return run_unshare();
    }
    if (strcmp(mode, "x32") == 0) {
        return run_x32();
    }
    if (strcmp(mode, "singlefile") == 0) {
        return run_singlefile(argv[2]);
    }
    if (strcmp(mode, "multifile") == 0) {
        return run_multifile(argv[2]);
    }
    if (strcmp(mode, "sleep") == 0) {
        return run_sleep();
    }
    return 2;
}
