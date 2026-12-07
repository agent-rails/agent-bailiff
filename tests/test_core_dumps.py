import errno
import subprocess
import sys
from pathlib import Path

import pytest

import agent_bailiff
from agent_bailiff import core_dumps

PACKAGE_ROOT = str(Path(agent_bailiff.__file__).resolve().parent.parent)
PR_GET_DUMPABLE = 3


class RefusingLibc:
    def __init__(self):
        self.calls = []

    def prctl(self, *arguments):
        self.calls.append(arguments)
        return -1


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux turns off dumping")
def test_a_process_that_turns_off_dumping_is_not_dumpable():
    probe = (
        "import ctypes, sys; sys.path.insert(0, sys.argv[1]); from agent_bailiff.core_dumps import turn_off_dumping; "
        f"turn_off_dumping(); print(ctypes.CDLL(None).prctl({PR_GET_DUMPABLE}, 0, 0, 0, 0))"
    )
    found = subprocess.run(
        [sys.executable, "-I", "-c", probe, PACKAGE_ROOT], capture_output=True, env={}, cwd="/", timeout=30, check=True
    )
    assert found.stdout == b"0\n"


def test_a_refused_prctl_raises_with_its_errno(monkeypatch):
    libc = RefusingLibc()
    monkeypatch.setattr(core_dumps.sys, "platform", "linux")
    monkeypatch.setattr(core_dumps.ctypes, "CDLL", lambda name, use_errno: libc)
    monkeypatch.setattr(core_dumps.ctypes, "get_errno", lambda: errno.EPERM)
    with pytest.raises(OSError, match=r"prctl\(PR_SET_DUMPABLE, 0\)") as raised:
        core_dumps.turn_off_dumping()
    assert (raised.value.errno, libc.calls) == (errno.EPERM, [(core_dumps.PR_SET_DUMPABLE, 0, 0, 0, 0)])


def test_other_platforms_do_not_call_prctl(monkeypatch):
    libc = RefusingLibc()
    monkeypatch.setattr(core_dumps.sys, "platform", "darwin")
    monkeypatch.setattr(core_dumps.ctypes, "CDLL", lambda name, use_errno: libc)
    core_dumps.turn_off_dumping()
    assert libc.calls == []
