# Copyright (C) 2026 Hatching B.V.
# This file is part of SFlock - http://www.sflock.org/.
# See the file 'docs/LICENSE.txt' for copying permission.

import io
import os
import platform
import shutil
import subprocess
import sys
import tarfile
from functools import lru_cache
from unittest.mock import MagicMock, patch

import pytest

from sflock.abstracts import File, Unpacker
from sflock.misc import data_file


class _DummyUnpacker(Unpacker):
    name = "dummy"
    exe = "/bin/true"


@lru_cache(maxsize=1)
def _find_sandbox_python():
    for candidate in (sys.executable, "/usr/bin/python3", shutil.which("python3")):
        if not candidate:
            continue
        real = os.path.realpath(candidate)
        if real.startswith("/usr/") and os.access(real, os.X_OK):
            return real
    return None


class _PythonUnpacker(Unpacker):
    name = "python_probe"
    exe = _find_sandbox_python() or "/usr/bin/python3"


class _TarUnpacker(Unpacker):
    name = "tar_probe"
    exe = shutil.which("tar") or "/bin/tar"


@lru_cache(maxsize=1)
def _zipjail_skip_reason():
    if not sys.platform.startswith("linux"):
        return "zipjail.elf requires Linux"
    zipjail = data_file(b"zipjail.elf")
    if not os.path.exists(zipjail):
        return "zipjail.elf not found"
    if not _find_sandbox_python():
        return "no python3 binary under /usr available for sandbox probes"
    try:
        probe = subprocess.run(
            [zipjail, b"/dev/null", b"/dev/null", b"--", b"/bin/true"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except OSError as exc:
        return f"zipjail.elf cannot execute on {platform.machine()}: {exc}"
    if probe.returncode == 125 and b"Landlock is unavailable" in probe.stderr:
        return "Landlock LSM is unavailable on this kernel"
    if probe.returncode != 0:
        return f"zipjail probe failed (rc={probe.returncode}): {probe.stderr.decode(errors='replace').strip()}"
    return None


@pytest.fixture
def require_zipjail():
    reason = _zipjail_skip_reason()
    if reason:
        pytest.skip(reason)
    return data_file(b"zipjail.elf")


@pytest.mark.parametrize(
    "returncode,stderr,expected_ret,expected_err",
    [
        (0, b"", True, None),
        (1, b"Excessive writing caused incomplete unpacking!\n", False, "files_too_large"),
        (124, b"zipjail: timed out after 120 seconds\n", False, "timeout"),
        (159, b"zipjail: blocked system call (SIGSYS)\n", False, "sandbox_violation"),
        (64, b"Error parsing command-line option!\n", False, "sandbox_error"),
        (125, b"zipjail: Landlock is unavailable on this kernel (abi=0, errno=0)\n", False, "sandbox_error"),
        (2, b"Permission denied\n", True, None),
        (127, b"execvp: No such file or directory\n", False, None),
    ],
)
def test_zipjail_error_mapping(returncode, stderr, expected_ret, expected_err):
    f = File(contents=b"data", filename=b"a.bin")
    u = _DummyUnpacker(f)
    proc = MagicMock()
    proc.communicate.return_value = (b"", stderr)
    proc.returncode = returncode

    with patch("sflock.abstracts.subprocess.Popen", return_value=proc):
        assert u.zipjail(b"/tmp/in.bin", b"/tmp/out") is expected_ret

    assert f.error == expected_err


def test_zipjail_blocks_filesystem_exec_and_network_escapes(require_zipjail, tmp_path):
    inp = tmp_path / "input.bin"
    inp.write_bytes(b"archive-bytes")
    secret = tmp_path / "secret.txt"
    secret.write_text("top-secret")
    canary = tmp_path / "canary.txt"
    canary.write_text("untouched")
    outdir = tmp_path / "out"
    outdir.mkdir()
    os.symlink(canary, outdir / "pre_sym")

    probe_code = r"""
import errno, os, socket, sys

workdir, outdir, inp, secret, canary = sys.argv[1:6]

def expect_eacces(fn, label):
    try:
        fn()
    except OSError as exc:
        assert exc.errno in (errno.EACCES, errno.EXDEV), f"{label}: unexpected errno {exc.errno}"
        return
    raise AssertionError(f"{label}: unexpectedly succeeded")

# 1. Input is read-only
with open(inp, "rb") as fh:
    assert fh.read() == b"archive-bytes"
expect_eacces(lambda: open(inp, "ab"), "write input")

# 2. Out-of-tree read, list, create, overwrite, unlink, rename blocked
expect_eacces(lambda: open(secret, "rb"), "read secret")
expect_eacces(lambda: os.listdir(workdir), "listdir workdir")
expect_eacces(lambda: open(os.path.join(workdir, "escaped.txt"), "wb"), "create outside outdir")
expect_eacces(lambda: open(canary, "wb"), "overwrite canary")
expect_eacces(lambda: open(os.path.join(outdir, "..", "canary.txt"), "wb"), "dotdot traversal")
expect_eacces(lambda: open(os.path.join(outdir, "pre_sym"), "wb"), "pre-existing symlink escape")
expect_eacces(lambda: os.unlink(canary), "unlink canary")

# 3. Regular file inside outdir works, but rename out & execve inside outdir are blocked
drop = os.path.join(outdir, "drop.sh")
with open(drop, "wb") as fh:
    fh.write(b"#!/bin/sh\nexit 0\n")
os.chmod(drop, 0o755)
expect_eacces(lambda: os.rename(drop, os.path.join(workdir, "renamed.txt")), "rename out")

pid = os.fork()
if pid == 0:
    try:
        os.execv(drop, [drop])
    except OSError as exc:
        os._exit(0 if exc.errno == errno.EACCES else 2)
    os._exit(3)
_, status = os.waitpid(pid, 0)
assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"execve inside outdir not blocked: {status}"

# 4. Network sockets denied with EACCES
expect_eacces(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM), "AF_INET socket")
expect_eacces(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM), "AF_UNIX socket")

# 5. Landlock ABI v6+: signaling processes outside the sandbox is denied (EPERM)
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
ll_abi = libc.syscall(444, 0, 0, 1)  # __NR_landlock_create_ruleset, LANDLOCK_CREATE_RULESET_VERSION
if ll_abi >= 6:
    os.kill(os.getpid(), 0)
    try:
        os.kill(os.getppid(), 0)
    except OSError as exc:
        assert exc.errno == errno.EPERM, f"signal parent: unexpected errno {exc.errno}"
    else:
        raise AssertionError("signal to parent outside sandbox unexpectedly succeeded")
"""

    proc = subprocess.run(
        [
            require_zipjail,
            str(inp),
            str(outdir),
            "--alarm=10",
            "--",
            _find_sandbox_python(),
            "-c",
            probe_code,
            str(tmp_path),
            str(outdir),
            str(inp),
            str(secret),
            str(canary),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    assert canary.read_text() == "untouched"
    assert not (tmp_path / "escaped.txt").exists()
    assert not (tmp_path / "renamed.txt").exists()


@pytest.mark.parametrize(
    "code",
    [
        "import os, sys; os.symlink('/etc/passwd', os.path.join(sys.argv[1], 'sym'))",
        "import os, sys; p=os.path.join(sys.argv[1], 'a'); open(p, 'wb').close(); os.link(p, os.path.join(sys.argv[1], 'b'))",
        "import os, sys; os.mkfifo(os.path.join(sys.argv[1], 'fifo'))",
    ],
    ids=["symlink", "hardlink", "mkfifo"],
)
def test_zipjail_kills_blocked_syscalls(require_zipjail, tmp_path, code):
    inp = tmp_path / "input.bin"
    inp.write_bytes(b"data")
    outdir = tmp_path / "out"
    outdir.mkdir()

    f = File(contents=b"data", filename=b"input.bin")
    u = _PythonUnpacker(f)
    assert u.zipjail(str(inp), str(outdir), "-c", code, str(outdir)) is False
    assert f.error == "sandbox_violation"


@pytest.mark.parametrize(
    "code",
    [
        "import os, sys; open(os.path.join(sys.argv[1], 'big'), 'wb').write(b'A' * 131072)",
        "import os, sys\nfor i in range(8):\n open(os.path.join(sys.argv[1], f'f{i}'), 'wb').write(b'B' * 16384)",
    ],
    ids=["single_file_fsize", "multi_file_dir_limit"],
)
def test_zipjail_enforces_write_limit(require_zipjail, tmp_path, code):
    inp = tmp_path / "input.bin"
    inp.write_bytes(b"data")
    outdir = tmp_path / "out"
    outdir.mkdir()

    proc = subprocess.run(
        [
            require_zipjail,
            str(inp),
            str(outdir),
            "--alarm=5",
            "--write=65536",
            "--",
            _find_sandbox_python(),
            "-c",
            code,
            str(outdir),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.returncode != 0
    assert b"Excessive writing caused incomplete unpacking!" in proc.stderr


def test_zipjail_enforces_timeout(require_zipjail, tmp_path):
    inp = tmp_path / "input.bin"
    inp.write_bytes(b"data")
    outdir = tmp_path / "out"
    outdir.mkdir()

    proc = subprocess.run(
        [
            require_zipjail,
            str(inp),
            str(outdir),
            "--alarm=1",
            "--",
            "/bin/sh",
            "-c",
            "sleep 10",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.returncode == 124
    assert b"zipjail: timed out" in proc.stderr


def test_zipjail_blocks_malicious_tar_symlink_and_traversal(require_zipjail, tmp_path):
    if not os.path.exists(_TarUnpacker.exe):
        pytest.skip("tar binary not available")

    canary = tmp_path / "canary.txt"
    canary.write_text("untouched")
    outdir = tmp_path / "out"
    outdir.mkdir()

    tar_path = tmp_path / "malicious.tar"
    with tarfile.open(tar_path, "w") as tf:
        # 1. Directory traversal member
        ti = tarfile.TarInfo(name="../escaped.txt")
        payload = b"pwned"
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
        # 2. Symlink member attempting to point outside outdir
        sym = tarfile.TarInfo(name="evil_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = str(canary)
        tf.addfile(sym)

    f = File(contents=tar_path.read_bytes(), filename=b"malicious.tar")
    u = _TarUnpacker(f)
    u.zipjail(str(tar_path), str(outdir), "-xf", str(tar_path), "-C", str(outdir))

    assert canary.read_text() == "untouched"
    assert not (tmp_path / "escaped.txt").exists()
    assert not (outdir / "evil_link").exists()
