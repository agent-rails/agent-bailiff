import os
import signal
import struct
import subprocess
import sys
from pathlib import Path

import pytest

import agent_bailiff
from agent_bailiff.scan_filter import (
    ALLOWED_SYSCALLS,
    AUDIT_ARCH,
    SECCOMP_RET_ALLOW,
    SECCOMP_RET_KILL_PROCESS,
    X32_SYSCALL_BIT,
    FilterUnavailable,
    filter_program,
    status_count,
)

PACKAGE_ROOT = str(Path(agent_bailiff.__file__).resolve().parent.parent)
AUDIT_ARCH_I386 = 0x40000003
UNLISTED = {
    "aarch64": {"openat": 56, "socket": 198, "clone": 220},
    "x86_64": {"openat": 257, "socket": 41, "clone": 56},
}
linux = pytest.mark.skipif(sys.platform != "linux", reason="seccomp filters install only on Linux")


def instructions(program):
    return list(struct.iter_unpack("=HBBI", program))


def verdict(program, arch, number):
    data = {0: number, 4: arch}
    code = instructions(program)
    at = 0
    accumulator = 0
    while True:
        operation, true_jump, false_jump, constant = code[at]
        if operation == 0x20:
            accumulator = data[constant]
            at += 1
        elif operation == 0x15:
            at += 1 + (true_jump if accumulator == constant else false_jump)
        elif operation == 0x35:
            at += 1 + (true_jump if accumulator >= constant else false_jump)
        elif operation == 0x06:
            return constant
        else:
            raise AssertionError(f"unexpected BPF operation {operation:#x}")


@pytest.mark.parametrize("machine", sorted(AUDIT_ARCH))
def test_the_program_loads_the_arch_first_and_kills_any_other(machine):
    program = filter_program(machine)
    assert instructions(program)[:3] == [
        (0x20, 0, 0, 4),
        (0x15, 1, 0, AUDIT_ARCH[machine]),
        (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
    ]
    for other in [*(arch for name, arch in AUDIT_ARCH.items() if name != machine), AUDIT_ARCH_I386]:
        for number in ALLOWED_SYSCALLS[machine].values():
            assert verdict(program, other, number) == SECCOMP_RET_KILL_PROCESS


@pytest.mark.parametrize("machine", sorted(AUDIT_ARCH))
def test_the_program_allows_each_listed_syscall_and_kills_the_rest(machine):
    program = filter_program(machine)
    for number in ALLOWED_SYSCALLS[machine].values():
        assert verdict(program, AUDIT_ARCH[machine], number) == SECCOMP_RET_ALLOW
    for number in [*UNLISTED[machine].values(), 4095, 2**32 - 1]:
        assert verdict(program, AUDIT_ARCH[machine], number) == SECCOMP_RET_KILL_PROCESS
    assert instructions(program)[-2:] == [(0x06, 0, 0, SECCOMP_RET_KILL_PROCESS), (0x06, 0, 0, SECCOMP_RET_ALLOW)]


def test_the_x86_64_program_kills_x32_syscalls_before_the_allowlist():
    program = filter_program("x86_64")
    assert instructions(program)[3:6] == [
        (0x20, 0, 0, 0),
        (0x35, 0, 1, X32_SYSCALL_BIT),
        (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
    ]
    for number in ALLOWED_SYSCALLS["x86_64"].values():
        assert verdict(program, AUDIT_ARCH["x86_64"], X32_SYSCALL_BIT | number) == SECCOMP_RET_KILL_PROCESS


def test_both_arches_allow_the_same_syscalls_and_nothing_that_opens_forks_or_connects():
    assert ALLOWED_SYSCALLS["aarch64"].keys() == ALLOWED_SYSCALLS["x86_64"].keys()
    for machine, numbers in ALLOWED_SYSCALLS.items():
        assert len(set(numbers.values())) == len(numbers)
        assert not set(numbers.values()) & set(UNLISTED[machine].values())


@pytest.mark.parametrize("machine", ["i686", "armv7l", "riscv64", ""])
def test_a_machine_without_a_table_raises(machine):
    with pytest.raises(FilterUnavailable, match=f"^no scan filter for machine {machine!r}$"):
        filter_program(machine)


def filtered(after, before="", argv=(), given=b""):
    script = (
        "import ctypes, os, sys\n"
        f"sys.path.insert(0, {PACKAGE_ROOT!r})\n"
        "from agent_bailiff.scan_filter import install_filter\n"
        f"{before}\n"
        "install_filter()\n"
        f"{after}\n"
        "os.write(1, b'alive')\n"
    )
    return subprocess.run([sys.executable, "-I", "-c", script, *argv], input=given, capture_output=True, timeout=30)


@linux
def test_a_filtered_child_can_read_write_and_allocate():
    run = filtered(
        "data = os.read(0, 5); block = bytearray(64 * 1024 * 1024); block[-1] = 1; del block; os.write(1, data)",
        given=b"hello",
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout == b"helloalive"


@linux
@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("path = sys.argv[1]", "open(path, 'rb')"),
        ("import socket", "socket.socket()"),
        ("", "os.fork()"),
        ("parent = os.getppid()", "os.kill(parent, 0)"),
        ("libc = ctypes.CDLL(None)", "libc.mprotect(0, 0, 0)"),
        (
            "import platform; libc = ctypes.CDLL(None); write = {'aarch64': 64, 'x86_64': 1}[platform.machine()]",
            f"libc.syscall({X32_SYSCALL_BIT} | write, 1, b'x', 1)",
        ),
    ],
    ids=["open a key file", "socket", "fork", "signal the parent", "mprotect", "x32 write"],
)
def test_a_filtered_child_is_killed_by_an_escape(tmp_path, before, after):
    key = tmp_path / "signing.key"
    key.write_bytes(b"secret")
    key.chmod(0o600)
    run = filtered(after, before, argv=(str(key),))
    assert run.returncode == -signal.SIGSYS
    assert run.stdout == b""


@linux
def test_a_program_for_another_arch_kills_the_next_syscall():
    other = {"aarch64": "x86_64", "x86_64": "aarch64"}[os.uname().machine]
    run = filtered("", f"os.uname = lambda: type('Uname', (), {{'machine': {other!r}}})")
    assert run.returncode == -signal.SIGSYS
    assert run.stdout == b""


@linux
def test_a_second_thread_refuses_the_install():
    before = "import threading; held = threading.Event(); threading.Thread(target=held.wait, daemon=True).start()"
    script = (
        f"import sys; sys.path.insert(0, {PACKAGE_ROOT!r})\n"
        "from agent_bailiff.scan_filter import FilterUnavailable, install_filter\n"
        f"{before}\n"
        "try:\n"
        "    install_filter()\n"
        "except FilterUnavailable as error:\n"
        "    print(error)\n"
    )
    run = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    assert run.stdout == "the scan filter needs one thread, found 2\n"


def test_install_off_linux_raises(monkeypatch):
    from agent_bailiff import scan_filter

    monkeypatch.setattr(scan_filter.sys, "platform", "darwin")
    with pytest.raises(FilterUnavailable, match="^the scan filter needs Linux$"):
        scan_filter.install_filter()


@linux
def test_a_status_count_reads_the_named_field():
    assert status_count("self", "Pid") == os.getpid()
    with subprocess.Popen([sys.executable, "-I", "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE) as child:
        assert status_count(str(child.pid), "Pid") == child.pid
        child.stdin.close()


@linux
def test_a_missing_status_field_raises():
    with pytest.raises(FilterUnavailable, match="^/proc/self/status has no Seccomp_missing field$"):
        status_count("self", "Seccomp_missing")


@linux
def test_an_unreadable_status_raises():
    with pytest.raises(FilterUnavailable, match="^could not read /proc/0/status: No such file or directory$"):
        status_count("0", "Seccomp_filters")
