# Copyright (C) 2026 Hatching B.V.
# This file is part of SFlock - http://www.sflock.org/.
# See the file 'docs/LICENSE.txt' for copying permission.

from unittest.mock import MagicMock, patch

import pytest

from sflock.abstracts import File, Unpacker


class _DummyUnpacker(Unpacker):
    name = "dummy"
    exe = "/bin/true"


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
