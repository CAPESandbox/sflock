/*
    zipjail - safe unpacking of potentially unsafe archives using Linux
    Landlock LSM (kernel-enforced inode confinement) and seccomp-bpf.

        DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE
                    Version 2, December 2004

 Copyright (C) 2004 Sam Hocevar <sam@hocevar.net>

 Everyone is permitted to copy and distribute verbatim or modified
 copies of this license document, and changing it is allowed as long
 as the name is changed.

            DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE
   TERMS AND CONDITIONS FOR COPYING, DISTRIBUTION AND MODIFICATION

  0. You just DO WHAT THE FUCK YOU WANT TO.
*/

#if !defined(__linux__) || (!defined(__x86_64__) && !defined(__aarch64__))
#error "zipjail requires Linux on x86_64 or aarch64"
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>

#ifdef __x86_64__
#include "syscalls_32.h"

#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000U
#endif
#endif

#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif

#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif

#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)
#endif

#ifndef LANDLOCK_ACCESS_NET_CONNECT_TCP
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#endif

#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#endif

#ifndef LANDLOCK_SCOPE_SIGNAL
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
#endif

/* ABI-compatible ruleset attr supporting Landlock ABI v1..v6 regardless of
 * installed kernel headers. */
struct zipjail_landlock_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS SECCOMP_RET_KILL
#endif

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif

#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif

#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

#define EXIT_USAGE 64
#define EXIT_SANDBOX_ERR 125
#define EXIT_TIMEOUT 124

#define MAX_WALK_DEPTH 256
#define POLL_INTERVAL_NS 25000000L /* 25 ms */

#define dprintf(...) \
    do { if (g_verbose != 0) { fprintf(stderr, __VA_ARGS__); } } while (0)

static int g_verbose;
static uint64_t g_max_write = 1024ULL * 1024ULL * 1024ULL; /* 1 GiB */

static long sys_landlock_create_ruleset(
    const void *attr, size_t size, uint32_t flags)
{
    return syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static long sys_landlock_add_rule(
    int ruleset_fd, enum landlock_rule_type rule_type,
    const void *rule_attr, uint32_t flags)
{
    return syscall(__NR_landlock_add_rule, ruleset_fd, rule_type, rule_attr, flags);
}

static long sys_landlock_restrict_self(int ruleset_fd, uint32_t flags)
{
    return syscall(__NR_landlock_restrict_self, ruleset_fd, flags);
}

static int ll_allow_path(
    int ruleset_fd, uint64_t handled_fs, const char *path,
    uint64_t dir_access, uint64_t file_access, int required)
{
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (!required && (errno == ENOENT || errno == ENOTDIR || errno == ELOOP)) {
            return 0;
        }
        fprintf(stderr, "zipjail: failed to open %s: %s\n", path, strerror(errno));
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        fprintf(stderr, "zipjail: failed to stat %s: %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }

    uint64_t access = (S_ISDIR(st.st_mode) ? dir_access : file_access) & handled_fs;
    if (access != 0) {
        struct landlock_path_beneath_attr rule = {
            .allowed_access = access,
            .parent_fd = fd,
        };
        if (sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) < 0) {
            fprintf(stderr, "zipjail: landlock_add_rule(%s) failed: %s\n",
                path, strerror(errno));
            close(fd);
            return -1;
        }
        dprintf("zipjail: allow %s (0x%llx)\n", path, (unsigned long long)access);
    }

    close(fd);
    return 0;
}

static int ll_allow_executable(int ruleset_fd, uint64_t handled_fs, const char *cmd)
{
    uint64_t exec_ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE;
    if (strchr(cmd, '/') != NULL) {
        return ll_allow_path(ruleset_fd, handled_fs, cmd, 0, exec_ro, 1);
    }

    const char *path_env = getenv("PATH");
    if (path_env == NULL) {
        path_env = "/usr/bin:/bin";
    }

    char candidate[PATH_MAX];
    const char *p = path_env;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dir_len = colon != NULL ? (size_t)(colon - p) : strlen(p);
        int n = snprintf(candidate, sizeof(candidate), "%.*s/%s",
            (int)(dir_len > 0 ? dir_len : 1), dir_len > 0 ? p : ".", cmd);
        if (n > 0 && (size_t)n < sizeof(candidate) && access(candidate, X_OK) == 0) {
            return ll_allow_path(ruleset_fd, handled_fs, candidate, 0, exec_ro, 1);
        }
        if (colon == NULL) {
            break;
        }
        p = colon + 1;
    }

    /* Fall through to execvp(), which will report ENOENT. */
    return 0;
}

static int apply_landlock(const char *filepath, const char *dirpath,
    int dirpath_is_dir, const char *cmd)
{
    errno = 0;
    long abi = sys_landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) {
        fprintf(stderr, "zipjail: Landlock is unavailable on this kernel (abi=%ld, errno=%d)\n",
            abi, errno);
        return -1;
    }
    dprintf("zipjail: Landlock ABI v%ld\n", abi);

    uint64_t handled_fs =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;

    if (abi >= 2) {
        handled_fs |= LANDLOCK_ACCESS_FS_REFER;
    }
    if (abi >= 3) {
        handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if (abi >= 5) {
        handled_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }

    struct zipjail_landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = handled_fs;

    size_t attr_size = offsetof(struct zipjail_landlock_ruleset_attr, handled_access_fs) +
        sizeof(attr.handled_access_fs);
    if (abi >= 4) {
        attr.handled_access_net =
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
        attr_size = offsetof(struct zipjail_landlock_ruleset_attr, handled_access_net) +
            sizeof(attr.handled_access_net);
    }
    if (abi >= 6) {
        attr.scoped =
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
        attr_size = offsetof(struct zipjail_landlock_ruleset_attr, scoped) +
            sizeof(attr.scoped);
    }

    int ruleset_fd = (int)sys_landlock_create_ruleset(&attr, attr_size, 0);
    if (ruleset_fd < 0) {
        fprintf(stderr, "zipjail: landlock_create_ruleset failed: %s\n", strerror(errno));
        return -1;
    }

    uint64_t rx_dir = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_EXECUTE;
    uint64_t rx_file = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE;
    uint64_t ro_dir = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    uint64_t ro_file = LANDLOCK_ACCESS_FS_READ_FILE;
    uint64_t rw_file = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_TRUNCATE;

    static const char *const sys_rx_paths[] = {
        "/usr", "/lib", "/lib64", "/lib32", "/libx32", "/bin", "/sbin",
        NULL,
    };
    static const char *const sys_ro_paths[] = {
        "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
        "/etc/ld.so.preload", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf",
        "/etc/localtime", "/etc/timezone", "/etc/locale.alias",
        "/sys/devices/system/cpu", "/proc/self", "/proc/cpuinfo", "/proc/meminfo",
        "/dev/zero", "/dev/urandom", "/dev/random",
        NULL,
    };

    for (const char *const *p = sys_rx_paths; *p != NULL; p++) {
        if (ll_allow_path(ruleset_fd, handled_fs, *p, rx_dir, rx_file, 0) < 0) {
            goto fail;
        }
    }
    for (const char *const *p = sys_ro_paths; *p != NULL; p++) {
        if (ll_allow_path(ruleset_fd, handled_fs, *p, ro_dir, ro_file, 0) < 0) {
            goto fail;
        }
    }
    if (ll_allow_path(ruleset_fd, handled_fs, "/dev/null", 0, rw_file, 0) < 0) {
        goto fail;
    }

    if (ll_allow_executable(ruleset_fd, handled_fs, cmd) < 0) {
        goto fail;
    }

    /* Input archive: read-only (optional if caller expects unpacker ENOENT). */
    if (ll_allow_path(ruleset_fd, handled_fs, filepath, 0, ro_file, 0) < 0) {
        goto fail;
    }

    /* Output directory: read/write regular files & subdirs only (no symlinks,
     * special files, cross-dir REFER, or EXECUTE). */
    if (dirpath_is_dir) {
        uint64_t out_dir =
            LANDLOCK_ACCESS_FS_READ_FILE |
            LANDLOCK_ACCESS_FS_WRITE_FILE |
            LANDLOCK_ACCESS_FS_READ_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_FILE |
            LANDLOCK_ACCESS_FS_MAKE_DIR |
            LANDLOCK_ACCESS_FS_MAKE_REG |
            LANDLOCK_ACCESS_FS_TRUNCATE;
        if (ll_allow_path(ruleset_fd, handled_fs, dirpath, out_dir, 0, 1) < 0) {
            goto fail;
        }
    }

    if (sys_landlock_restrict_self(ruleset_fd, 0) < 0) {
        fprintf(stderr, "zipjail: landlock_restrict_self failed: %s\n", strerror(errno));
        goto fail;
    }

    close(ruleset_fd);
    return 0;

fail:
    close(ruleset_fd);
    return -1;
}

struct bpf_buf {
    struct sock_filter insns[256];
    size_t len;
};

static int bpf_emit(struct bpf_buf *b, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k)
{
    if (b->len >= sizeof(b->insns) / sizeof(b->insns[0])) {
        return -1;
    }
    b->insns[b->len++] = (struct sock_filter){ code, jt, jf, k };
    return 0;
}

static int apply_seccomp(void)
{
    static const uint32_t kill_64[] = {
#ifdef SYS_symlink
        SYS_symlink,
#endif
        SYS_symlinkat,
#ifdef SYS_link
        SYS_link,
#endif
        SYS_linkat,
#ifdef SYS_mknod
        SYS_mknod,
#endif
        SYS_mknodat,
        SYS_ptrace, SYS_process_vm_readv, SYS_process_vm_writev,
#ifdef SYS_io_uring_setup
        SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register,
#endif
#ifdef SYS_bpf
        SYS_bpf,
#endif
#ifdef SYS_userfaultfd
        SYS_userfaultfd,
#endif
#ifdef SYS_perf_event_open
        SYS_perf_event_open,
#endif
        SYS_kexec_load, SYS_init_module, SYS_finit_module, SYS_delete_module,
#ifdef SYS_kexec_file_load
        SYS_kexec_file_load,
#endif
#ifdef SYS_memfd_create
        SYS_memfd_create,
#endif
        SYS_mount, SYS_umount2, SYS_pivot_root, SYS_chroot,
        SYS_unshare, SYS_setns,
        SYS_keyctl, SYS_add_key, SYS_request_key,
        SYS_open_by_handle_at, SYS_name_to_handle_at,
#ifdef SYS_move_mount
        SYS_move_mount, SYS_open_tree, SYS_fsopen, SYS_fsconfig,
        SYS_fsmount, SYS_fspick,
#endif
#ifdef SYS_mount_setattr
        SYS_mount_setattr,
#endif
        SYS_fanotify_init, SYS_personality, SYS_syslog, SYS_reboot,
        SYS_swapon, SYS_swapoff, SYS_acct, SYS_quotactl, SYS_kcmp,
#ifdef SYS_memfd_secret
        SYS_memfd_secret,
#endif
    };

    static const uint32_t eacces_64[] = {
        SYS_socket, SYS_socketpair, SYS_connect, SYS_bind, SYS_listen,
        SYS_accept, SYS_accept4, SYS_sendto, SYS_recvfrom, SYS_sendmsg,
        SYS_recvmsg, SYS_sendmmsg, SYS_recvmmsg, SYS_setsockopt,
        SYS_getsockopt, SYS_shutdown,
    };

    size_t n_k64 = sizeof(kill_64) / sizeof(kill_64[0]);
    size_t n_e64 = sizeof(eacces_64) / sizeof(eacces_64[0]);

    struct bpf_buf b = { .len = 0 };
    int err = 0;

#ifdef __x86_64__
    static const uint32_t kill_32[] = {
        NR32_symlink, NR32_symlinkat, NR32_link, NR32_linkat,
        NR32_mknod, NR32_mknodat,
        NR32_ptrace, NR32_process_vm_readv, NR32_process_vm_writev,
#ifdef NR32_io_uring_setup
        NR32_io_uring_setup, NR32_io_uring_enter, NR32_io_uring_register,
#endif
#ifdef NR32_bpf
        NR32_bpf,
#endif
#ifdef NR32_userfaultfd
        NR32_userfaultfd,
#endif
#ifdef NR32_perf_event_open
        NR32_perf_event_open,
#endif
        NR32_kexec_load, NR32_init_module, NR32_finit_module, NR32_delete_module,
#ifdef NR32_memfd_create
        NR32_memfd_create,
#endif
        NR32_mount, NR32_umount2, NR32_pivot_root, NR32_chroot,
        NR32_unshare, NR32_setns,
        NR32_keyctl, NR32_add_key, NR32_request_key,
        NR32_open_by_handle_at, NR32_name_to_handle_at,
#ifdef NR32_move_mount
        NR32_move_mount, NR32_open_tree, NR32_fsopen, NR32_fsconfig,
        NR32_fsmount, NR32_fspick,
#endif
#ifdef NR32_mount_setattr
        NR32_mount_setattr,
#endif
        NR32_fanotify_init, NR32_personality, NR32_syslog, NR32_reboot,
        NR32_swapon, NR32_swapoff, NR32_acct, NR32_quotactl, NR32_kcmp,
#ifdef NR32_memfd_secret
        NR32_memfd_secret,
#endif
    };

    static const uint32_t eacces_32[] = {
        NR32_socketcall, NR32_socket, NR32_socketpair, NR32_connect,
        NR32_bind, NR32_listen, NR32_accept4, NR32_sendto, NR32_recvfrom,
        NR32_sendmsg, NR32_recvmsg, NR32_sendmmsg, NR32_recvmmsg,
        NR32_setsockopt, NR32_getsockopt, NR32_shutdown,
    };

    size_t n_k32 = sizeof(kill_32) / sizeof(kill_32[0]);
    size_t n_e32 = sizeof(eacces_32) / sizeof(eacces_32[0]);

    /* Dispatch on audit arch. */
    size_t x64_block_len = n_k64 + n_e64 + 7;
    if (1 + x64_block_len > 255 || n_k64 + 1 > 255 || n_k32 > 255 ||
            n_e64 > 255 || n_e32 > 255) {
        fprintf(stderr, "zipjail: seccomp BPF jump offset overflow\n");
        return -1;
    }

    err |= bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
        (uint32_t)offsetof(struct seccomp_data, arch));
    err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 2, 0, AUDIT_ARCH_X86_64);
    err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
        (uint8_t)(1 + x64_block_len), 0, AUDIT_ARCH_I386);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);

    /* x86_64 block */
    err |= bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
        (uint32_t)offsetof(struct seccomp_data, nr));
    /* Reject x32 ABI syscall numbers on x86_64. */
    err |= bpf_emit(&b, BPF_JMP | BPF_JGE | BPF_K,
        (uint8_t)(n_k64 + 1), 0, __X32_SYSCALL_BIT);
    for (size_t i = 0; i < n_k64; i++) {
        err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
            (uint8_t)(n_k64 - i), 0, kill_64[i]);
    }
    err |= bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 1);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
    for (size_t i = 0; i < n_e64; i++) {
        err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
            (uint8_t)(n_e64 - i), 0, eacces_64[i]);
    }
    err |= bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 1);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EACCES);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

    /* i386 block */
    err |= bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
        (uint32_t)offsetof(struct seccomp_data, nr));
    for (size_t i = 0; i < n_k32; i++) {
        err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
            (uint8_t)(n_k32 - i), 0, kill_32[i]);
    }
    err |= bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 1);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
    for (size_t i = 0; i < n_e32; i++) {
        err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
            (uint8_t)(n_e32 - i), 0, eacces_32[i]);
    }
    err |= bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 1);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EACCES);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
#elif defined(__aarch64__)
    if (n_k64 > 255 || n_e64 > 255) {
        fprintf(stderr, "zipjail: seccomp BPF jump offset overflow\n");
        return -1;
    }

    /* Only permit native aarch64 syscalls. */
    err |= bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
        (uint32_t)offsetof(struct seccomp_data, arch));
    err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_AARCH64);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);

    err |= bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
        (uint32_t)offsetof(struct seccomp_data, nr));
    for (size_t i = 0; i < n_k64; i++) {
        err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
            (uint8_t)(n_k64 - i), 0, kill_64[i]);
    }
    err |= bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 1);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
    for (size_t i = 0; i < n_e64; i++) {
        err |= bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
            (uint8_t)(n_e64 - i), 0, eacces_64[i]);
    }
    err |= bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 1);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EACCES);
    err |= bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
#endif

    if (err != 0) {
        fprintf(stderr, "zipjail: seccomp BPF buffer overflow\n");
        return -1;
    }

    struct sock_fprog prog = {
        .len = (unsigned short)b.len,
        .filter = b.insns,
    };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) {
        fprintf(stderr, "zipjail: prctl(PR_SET_SECCOMP) failed: %s\n", strerror(errno));
        return -1;
    }
    dprintf("zipjail: loaded seccomp-bpf filter (%zu insns)\n", b.len);
    return 0;
}

static int walk_dir_bytes(int dirfd, int depth, uint64_t limit, uint64_t *total)
{
    if (depth > MAX_WALK_DEPTH) {
        return 0;
    }

    DIR *d = fdopendir(dirfd);
    if (d == NULL) {
        close(dirfd);
        return 0;
    }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            continue;
        }
        if (S_ISREG(st.st_mode) && st.st_size > 0) {
            uint64_t sz = (uint64_t)st.st_size;
            if (sz > limit || *total > limit - sz) {
                closedir(d);
                return 1;
            }
            *total += sz;
        }
        else if (S_ISDIR(st.st_mode)) {
            int subfd = openat(dirfd, ent->d_name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd >= 0 && walk_dir_bytes(subfd, depth + 1, limit, total) != 0) {
                closedir(d);
                return 1;
            }
        }
    }

    closedir(d);
    return 0;
}

static int dir_exceeds_limit(const char *dirpath, uint64_t limit)
{
    int fd = open(dirpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    uint64_t total = 0;
    return walk_dir_bytes(fd, 0, limit, &total);
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void kill_group_and_reap(pid_t child)
{
    if (child > 0) {
        kill(-child, SIGKILL);
        int status;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
        }
    }
}

static int parse_u64(const char *s, uint64_t *out)
{
    if (s == NULL || *s == '\0' || *s == '-') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc < 4) {
        fprintf(stderr,
            "zipjail 0.7.0 - safe unpacking of potentially unsafe archives.\n"
            "Confines the child process with Linux Landlock LSM and seccomp-bpf.\n"
            "\n"
            "Usage: %s <input> <output> [options...] -- <command...>\n"
            "  input:   input archive file (read-only)\n"
            "  output:  directory to extract files to (or /dev/null)\n"
            "\n"
            "Options:\n"
            "  -v           verbose logging to stderr\n"
            "  -a=X         terminates process group after X seconds (default: 120)\n"
            "  --alarm=X    same as -a=X\n"
            "  -c=N         accepted for CLI compatibility (ignored; all threads are confined)\n"
            "  --clone=N    same as -c=N\n"
            "  -w=X         maximum total extracted size in bytes (default: 1GiB)\n"
            "  --write=X    same as -w=X\n",
            argv[0]
        );
        return EXIT_USAGE;
    }

    const char *filepath = *++argv;
    const char *dirpath = *++argv;
    uint32_t alarm_seconds = 120;

    while (*++argv != NULL && strcmp(*argv, "--") != 0) {
        if (strcmp(*argv, "-v") == 0) {
            g_verbose = 1;
        }
        else if (strncmp(*argv, "-a=", 3) == 0 || strncmp(*argv, "--alarm=", 8) == 0) {
            uint64_t v = 0;
            const char *val = (*argv)[1] == '-' ? *argv + 8 : *argv + 3;
            if (parse_u64(val, &v) < 0 || v > UINT32_MAX) {
                fprintf(stderr, "Error parsing command-line option!\n");
                return EXIT_USAGE;
            }
            alarm_seconds = (uint32_t)v;
        }
        else if (strncmp(*argv, "-c=", 3) == 0 || strncmp(*argv, "--clone=", 8) == 0) {
            /* Retained for CLI compatibility; Landlock + seccomp apply to all threads. */
        }
        else if (strncmp(*argv, "-w=", 3) == 0 || strncmp(*argv, "--write=", 8) == 0) {
            uint64_t v = 0;
            const char *val = (*argv)[1] == '-' ? *argv + 8 : *argv + 3;
            if (parse_u64(val, &v) < 0) {
                fprintf(stderr, "Error parsing command-line option!\n");
                return EXIT_USAGE;
            }
            g_max_write = v;
        }
        else {
            fprintf(stderr, "Error parsing command-line option!\n");
            return EXIT_USAGE;
        }
    }

    if (*argv == NULL || argv[1] == NULL) {
        fprintf(stderr, "Error parsing command-line!\n");
        return EXIT_USAGE;
    }

    int dirpath_is_dir = 0;
    if (strcmp(dirpath, "/dev/null") != 0) {
        if (mkdir(dirpath, 0775) < 0 && errno != EEXIST) {
            fprintf(stderr, "zipjail: failed to create output directory %s: %s\n",
                dirpath, strerror(errno));
            return EXIT_SANDBOX_ERR;
        }
        struct stat st;
        if (stat(dirpath, &st) < 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "zipjail: output path is not a directory: %s\n", dirpath);
            return EXIT_SANDBOX_ERR;
        }
        dirpath_is_dir = 1;
    }

    char **cmd = &argv[1];
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return EXIT_SANDBOX_ERR;
    }

    if (child == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        signal(SIGXFSZ, SIG_DFL);

        rlim_t fsize_lim = g_max_write < UINT64_MAX ? (rlim_t)(g_max_write + 1) : (rlim_t)g_max_write;
        struct rlimit rl = { .rlim_cur = fsize_lim, .rlim_max = fsize_lim };
        if (setrlimit(RLIMIT_FSIZE, &rl) < 0) {
            fprintf(stderr, "zipjail: setrlimit(RLIMIT_FSIZE) failed: %s\n",
                strerror(errno));
            _exit(EXIT_SANDBOX_ERR);
        }

        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
            fprintf(stderr, "zipjail: prctl(PR_SET_NO_NEW_PRIVS) failed: %s\n",
                strerror(errno));
            _exit(EXIT_SANDBOX_ERR);
        }

        if (apply_landlock(filepath, dirpath, dirpath_is_dir, cmd[0]) < 0) {
            _exit(EXIT_SANDBOX_ERR);
        }

        if (apply_seccomp() < 0) {
            _exit(EXIT_SANDBOX_ERR);
        }

        execvp(cmd[0], cmd);
        perror("execvp");
        _exit(127);
    }

    setpgid(child, child);

    uint64_t deadline_ms = alarm_seconds > 0
        ? monotonic_ms() + (uint64_t)alarm_seconds * 1000ULL
        : 0;
    struct timespec sleep_ts = { .tv_sec = 0, .tv_nsec = POLL_INTERVAL_NS };

    int status = 0;
    for (;;) {
        pid_t r = waitpid(child, &status, WNOHANG);
        if (r == child) {
            break;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("waitpid");
            kill_group_and_reap(child);
            return EXIT_SANDBOX_ERR;
        }

        if (deadline_ms > 0 && monotonic_ms() >= deadline_ms) {
            kill_group_and_reap(child);
            fprintf(stderr, "zipjail: timed out after %u seconds\n", alarm_seconds);
            return EXIT_TIMEOUT;
        }

        if (dirpath_is_dir && g_max_write > 0 && dir_exceeds_limit(dirpath, g_max_write)) {
            kill_group_and_reap(child);
            fprintf(stderr, "Excessive writing caused incomplete unpacking!\n");
            return 1;
        }

        nanosleep(&sleep_ts, NULL);
    }

    /* Ensure any lingering child/grandchild in the process group is terminated. */
    kill(-child, SIGKILL);

    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        if (sig == SIGXFSZ) {
            fprintf(stderr, "Excessive writing caused incomplete unpacking!\n");
            return 1;
        }
        if (sig == SIGSYS) {
            fprintf(stderr, "zipjail: blocked system call (SIGSYS)\n");
        }
        return 128 + sig;
    }

    int code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    if (dirpath_is_dir && g_max_write > 0 && dir_exceeds_limit(dirpath, g_max_write)) {
        fprintf(stderr, "Excessive writing caused incomplete unpacking!\n");
        return 1;
    }

    return code;
}
