import ctypes
import json
import os
import resource
import signal
import sys
import threading
import time

sys.path.insert(0, sys.argv[1])

from agent_bailiff import scan_worker, scan_zygote  # noqa: E402

HOOKS = dict(hook.partition("=")[::2] for hook in filter(None, sys.argv[2].split(",")))
PR_GET_DUMPABLE = 3
LOWERED_SOFT = 64
SLOW_READY = 0.5
ZYGOTE = os.getpid()


def report():
    fds = sorted(int(fd) for fd in os.listdir("/proc/self/fd") if os.path.lexists(f"/proc/self/fd/{fd}"))
    with open("/proc/self/maps", encoding="ascii") as maps:
        shared_writable = [line.strip() for line in maps if line.split()[1][1] == "w" and line.split()[1][3] == "s"]
    with open("/proc/self/oom_score_adj", encoding="ascii") as score:
        oom = score.read().strip()
    libc = ctypes.CDLL(None)
    return {
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "fds": fds,
        "stderr": os.readlink("/proc/self/fd/2"),
        "shared_writable": shared_writable,
        "dumpable": libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0),
        "address_space": resource.getrlimit(resource.RLIMIT_AS),
        "core": resource.getrlimit(resource.RLIMIT_CORE),
        "oom_score_adj": oom,
        "modules": sorted(name for name in sys.modules if name.startswith("agent_bailiff")),
        "environ": dict(os.environ),
        "hash": hash("abc"),
        "libc": ctypes.cast(libc.printf, ctypes.c_void_p).value,
    }


if "report" in HOOKS:
    install_filter = scan_zygote.install_filter

    def reported_then_filtered():
        os.write(1, json.dumps(report()).encode() + b"\n")
        install_filter()

    scan_zygote.install_filter = reported_then_filtered

if "high_fd" in HOOKS:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    high_fd = min(soft, 4096) - 1
    if high_fd <= LOWERED_SOFT:
        raise SystemExit(f"open file soft limit {soft} leaves no room above {LOWERED_SOFT}")
    opened = os.open("/dev/null", os.O_RDONLY)
    os.dup2(opened, high_fd)
    os.close(opened)
    resource.setrlimit(resource.RLIMIT_NOFILE, (LOWERED_SOFT, hard))

if "thread" in HOOKS:
    received = scan_zygote._received

    def threaded(control):
        threading.Thread(target=threading.Event().wait, daemon=True).start()
        return received(control)

    scan_zygote._received = threaded

if "opening" in HOOKS:
    scan_worker.locate_strings = lambda result: open(scan_worker.__file__, "rb").read()

if "marker" in HOOKS:
    collect_strings = scan_worker.collect_strings

    def opening_on_marker(result):
        if b"hostile" in result:
            open(scan_worker.__file__, "rb").read()
        return collect_strings(result)

    scan_worker.collect_strings = opening_on_marker

if "slow_ready" in HOOKS:
    parse_limits = scan_zygote.parse_limits

    def slow_limits():
        time.sleep(SLOW_READY)
        return parse_limits()

    scan_zygote.parse_limits = slow_limits

FIXED_REPLIES = {"pid_zero": lambda: 0, "own_pid": os.getpid, "pid_one": lambda: 1}
fixed = [reply for name, reply in FIXED_REPLIES.items() if name in HOOKS]
if fixed:
    scan_zygote._forked = lambda control, fds, deadline: fixed[0]()

requests = 0
if "kill_intermediate" in HOOKS:
    forked = scan_zygote._forked

    def counted(control, fds, deadline):
        global requests
        requests += 1
        return forked(control, fds, deadline)

    scan_zygote._forked = counted

REPLY_DELAYS = {"slow_reply": 0.4, "stalled_reply": 3.0}
if {"slow_intermediate", "kill_intermediate", "kill_at_reply"} & HOOKS.keys() or REPLY_DELAYS.keys() & HOOKS.keys():
    pid_format = scan_zygote.PID

    class HookedPid:
        size = pid_format.size

        def pack(self, pid):
            if os.getpid() == ZYGOTE:
                for name, delay in REPLY_DELAYS.items():
                    if name in HOOKS:
                        time.sleep(delay)
                if "kill_at_reply" in HOOKS and pid:
                    os.kill(os.getpid(), signal.SIGKILL)
            else:
                if "slow_intermediate" in HOOKS:
                    time.sleep(2)
                if "kill_intermediate" in HOOKS and requests <= int(HOOKS["kill_intermediate"] or 1):
                    os.kill(os.getpid(), signal.SIGKILL)
            return pid_format.pack(pid)

        def unpack(self, data):
            return pid_format.unpack(data)

    scan_zygote.PID = HookedPid()

sys.exit(scan_zygote.main(sys.argv[3:]))
