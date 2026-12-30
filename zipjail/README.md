# ZipJail

ZipJail (`0.7.0`) is a standalone usermode sandbox for safely unpacking untrusted archives with native tools (`unzip`, `tar`, `rar`, `7z`, `unace`, `poweriso`, etc.).

It confines the child process (and all of its threads and descendants) using Linux **Landlock LSM** (kernel-enforced inode confinement) and **seccomp-bpf**:

- **Filesystem confinement (Landlock)**: read-only access to the input archive and system runtime paths, read/write access restricted strictly to the output directory (regular files and subdirectories only — no symlinks, special files, cross-directory `REFER`, or execution inside the output directory).
- **Syscall filtering (seccomp-bpf)**: kills the process (`SIGSYS`) on dangerous syscalls (`symlink`/`symlinkat`, `link`/`linkat`, `mknod`/`mknodat`, `ptrace`, `io_uring`, `bpf`, `mount`, `unshare`, `setns`, etc.) and denies all networking syscalls with `EACCES`.
- **Resource limits**: enforces a total extracted-size limit (`--write`, default 1 GiB, via `RLIMIT_FSIZE` and output directory monitoring) and a wall-clock timeout (`--alarm`, default 120s) that terminates the entire process group.

## Requirements

- Linux on **`x86_64`** or **`aarch64`**
- Linux kernel **5.13+** with Landlock LSM and seccomp-bpf enabled

## Compilation

ZipJail builds as a single **statically linked, stripped** ELF binary with no runtime library dependencies.

### Native build (Linux `x86_64` or `aarch64`)

```bash
make
```

### Cross-build & test via Docker (macOS / Linux)

```bash
# Build static Linux x86_64 binary
make docker-build-amd64

# Build static Linux aarch64 binary
make docker-build-arm64

# Build and run Landlock + seccomp sandbox tests
make docker-test-arm64
make docker-test-amd64
```

You can override the compiler image or container CLI with `DOCKER_IMAGE=...` and `DOCKER=...` (defaults: `gcc:latest`, `docker`).

## Usage

```text
zipjail 0.7.0 - safe unpacking of potentially unsafe archives.
Confines the child process with Linux Landlock LSM and seccomp-bpf.

Usage: zipjail <input> <output> [options...] -- <command...>
  input:   input archive file (read-only)
  output:  directory to extract files to (or /dev/null)

Options:
  -v           verbose logging to stderr
  -a=X         terminates process group after X seconds (default: 120)
  --alarm=X    same as -a=X
  -c=N         accepted for CLI compatibility (ignored; all threads are confined)
  --clone=N    same as -c=N
  -w=X         maximum total extracted size in bytes (default: 1GiB)
  --write=X    same as -w=X
```

### Examples

**unzip**
```bash
zipjail file.zip /tmp/unpacked -- unzip -o -d /tmp/unpacked file.zip
```

**tar**
```bash
zipjail file.tar     /tmp/unpacked -- tar xfv  file.tar     -C /tmp/unpacked
zipjail file.tar.gz  /tmp/unpacked -- tar xfvz file.tar.gz  -C /tmp/unpacked
zipjail file.tar.bz2 /tmp/unpacked -- tar xfvj file.tar.bz2 -C /tmp/unpacked
```

**rar**
```bash
zipjail file.rar /tmp/unpacked -- rar x -mt1 file.rar /tmp/unpacked
```

**7z**
```bash
zipjail file.7z /tmp/unpacked -- 7z x -mmt=off -o/tmp/unpacked file.7z
zipjail pw.7z   /tmp/unpacked -- 7z x -mmt=off -Pinfected -o/tmp/unpacked pw.7z
```

**unace** *(requires absolute input path and slash-terminated output path)*
```bash
zipjail /tmp/file.ace /tmp/unpacked -- unace x /tmp/file.ace /tmp/unpacked/
```

**poweriso** *(x86_64 only)*
```bash
zipjail file.daa /tmp/unpacked -- poweriso extract file.daa -od /tmp/unpacked
```

## Troubleshooting

Pass `-v` before `--` to log the detected Landlock ABI version, allowed paths, and loaded seccomp-bpf instruction count to `stderr`:

```bash
zipjail sample.zip /tmp/unpacked -v -- /usr/bin/7z x -o/tmp/unpacked -pinfected sample.zip
```

## Background & References

Archive unpackers have historically been a common attack surface for directory traversal, symlink escapes, and memory corruption vulnerabilities:

- [PlayingWithFire by Felix Wilhelm — directory traversal through symlinks leading to RCE](https://www.ernw.de/download/ERNW_44CON_PlayingWithFire_signed.pdf)
- [Various 7-Zip vulnerabilities, Cisco Talos](http://blog.talosintel.com/2016/05/multiple-7-zip-vulnerabilities.html)
- [Various libarchive vulnerabilities, Cisco Talos](http://blog.talosintel.com/2016/06/the-poisoned-archives.html)
