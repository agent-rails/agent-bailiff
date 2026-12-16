from __future__ import annotations

import ctypes
import errno
import os
import struct
import sys

AUDIT_ARCH = {"aarch64": 0xC00000B7, "x86_64": 0xC000003E}
X32_SYSCALL_BIT = 0x40000000
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ALLOW = 0x7FFF0000
PR_SET_SECCOMP = 22
PR_SET_NO_NEW_PRIVS = 38
SECCOMP_MODE_FILTER = 2
BPF_LD_W_ABS = 0x20
BPF_JEQ_K = 0x15
BPF_JGE_K = 0x35
BPF_RET_K = 0x06
SYSCALL_NUMBER_OFFSET = 0
ARCH_OFFSET = 4
INSTRUCTION = struct.Struct("=HBBI")

ALLOWED_SYSCALLS: dict[str, dict[str, int]] = {
    "aarch64": {
        "read": 63,
        "write": 64,
        "close": 57,
        "mmap": 222,
        "munmap": 215,
        "brk": 214,
        "mremap": 216,
        "madvise": 233,
        "exit": 93,
        "exit_group": 94,
        "rt_sigreturn": 139,
        "rt_sigprocmask": 135,
        "rt_sigaction": 134,
        "futex": 98,
        "setitimer": 103,
        "clock_gettime": 113,
    },
    "x86_64": {
        "read": 0,
        "write": 1,
        "close": 3,
        "mmap": 9,
        "munmap": 11,
        "brk": 12,
        "mremap": 25,
        "madvise": 28,
        "exit": 60,
        "exit_group": 231,
        "rt_sigreturn": 15,
        "rt_sigprocmask": 14,
        "rt_sigaction": 13,
        "futex": 202,
        "setitimer": 38,
        "clock_gettime": 228,
    },
}


class FilterUnavailable(Exception):
    pass


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def filter_program(machine: str) -> bytes:
    if machine not in AUDIT_ARCH:
        raise FilterUnavailable(f"no scan filter for machine {machine!r}")
    allowed = sorted(ALLOWED_SYSCALLS[machine].values())
    program = [
        (BPF_LD_W_ABS, 0, 0, ARCH_OFFSET),
        (BPF_JEQ_K, 1, 0, AUDIT_ARCH[machine]),
        (BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        (BPF_LD_W_ABS, 0, 0, SYSCALL_NUMBER_OFFSET),
    ]
    if machine == "x86_64":
        program += [(BPF_JGE_K, 0, 1, X32_SYSCALL_BIT), (BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS)]
    program += [(BPF_JEQ_K, len(allowed) - index, 0, number) for index, number in enumerate(allowed)]
    program += [(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS), (BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW)]
    return b"".join(INSTRUCTION.pack(*instruction) for instruction in program)


def install_filter() -> None:
    if sys.platform != "linux":
        raise FilterUnavailable("the scan filter needs Linux")
    program = filter_program(os.uname().machine)
    threads = status_count("self", "Threads")
    if threads != 1:
        raise FilterUnavailable(f"the scan filter needs one thread, found {threads}")
    code = ctypes.create_string_buffer(program, len(program))
    fprog = _SockFprog(len(program) // INSTRUCTION.size, ctypes.addressof(code))
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    prctl.restype = ctypes.c_int
    if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise FilterUnavailable(f"PR_SET_NO_NEW_PRIVS failed with {errno.errorcode[ctypes.get_errno()]}")
    if prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(fprog), 0, 0) != 0:
        raise FilterUnavailable(f"PR_SET_SECCOMP failed with {errno.errorcode[ctypes.get_errno()]}")


def status_count(pid: str, field: str) -> int:
    path = f"/proc/{pid}/status"
    try:
        with open(path, encoding="ascii") as status:
            for line in status:
                if line.startswith(f"{field}:"):
                    return int(line.split(":", 1)[1])
    except OSError as error:
        raise FilterUnavailable(f"could not read {path}: {error.strerror}") from error
    raise FilterUnavailable(f"{path} has no {field} field")
