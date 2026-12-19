import ctypes
import json
import os
import resource
import sys
import threading
import time

sys.path.insert(0, sys.argv[1])

from agent_bailiff import scan_zygote  # noqa: E402

HOOKS = set(filter(None, sys.argv[2].split(",")))
PR_GET_DUMPABLE = 3
LOWERED_SOFT = 64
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

if "slow_intermediate" in HOOKS:
    pid_format = scan_zygote.PID

    class SlowInIntermediate:
        size = pid_format.size

        def pack(self, pid):
            if os.getpid() != ZYGOTE:
                time.sleep(2)
            return pid_format.pack(pid)

        def unpack(self, data):
            return pid_format.unpack(data)

    scan_zygote.PID = SlowInIntermediate()

sys.exit(scan_zygote.main(sys.argv[3:]))
