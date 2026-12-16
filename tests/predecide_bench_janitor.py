import contextlib
import ctypes
import errno
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

LEADER = "import os\nos.read(0, 1)\n"
REMOVE_ATTEMPTS = 10
REMOVE_PAUSE_SECONDS = 0.2
LINUX_START_TICKS_FIELD = 19
PROC_PIDTBSDINFO = 3
BSDINFO_BYTES = 136
BSDINFO_START_OFFSET = 120
BSDINFO_START = struct.Struct("=QQ")
MAX_WORKER_RECORDS = 4096
MAX_RECORD_BYTES = 64
WORKER_RECORD = re.compile(rb"worker ([1-9][0-9]{0,6}) ([0-9]{1,20}(?:\.[0-9]{6})?)\n")


def parse_worker(line):
    record = WORKER_RECORD.fullmatch(line)
    if record is None:
        raise ValueError(f"malformed worker record {line!r}")
    return int(record[1]), record[2].decode()


def kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def linux_started_at(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return stat.rpartition(b")")[2].split()[LINUX_START_TICKS_FIELD].decode()


def darwin_started_at(pid):
    info = ctypes.create_string_buffer(BSDINFO_BYTES)
    ctypes.set_errno(0)
    returned = LIBPROC.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, info, BSDINFO_BYTES)
    if returned == BSDINFO_BYTES:
        seconds, microseconds = BSDINFO_START.unpack_from(info, BSDINFO_START_OFFSET)
        return f"{seconds}.{microseconds:06d}"
    if returned > 0:
        raise OSError(f"proc_pidinfo({pid}) returned {returned} bytes, expected {BSDINFO_BYTES}")
    error = ctypes.get_errno()
    if error == errno.ESRCH:
        return None
    raise OSError(error, f"proc_pidinfo({pid}): {os.strerror(error)}")


def darwin_kill_worker(pid, started):
    if started_at(pid) == started:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def linux_kill_worker(pid, started):
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        if started_at(pid) == started:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        os.close(pidfd)


if sys.platform == "darwin":
    LIBPROC = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    LIBPROC.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    LIBPROC.proc_pidinfo.restype = ctypes.c_int
    started_at = darwin_started_at
    kill_worker = darwin_kill_worker
elif sys.platform == "linux":
    started_at = linux_started_at
    kill_worker = linux_kill_worker
else:
    raise ImportError(f"no process start time source for {sys.platform}")


def remove(workdir):
    for attempt in range(REMOVE_ATTEMPTS):
        try:
            shutil.rmtree(workdir)
            return
        except FileNotFoundError:
            return
        except OSError:
            if attempt == REMOVE_ATTEMPTS - 1:
                raise
            time.sleep(REMOVE_PAUSE_SECONDS)


class Leader:
    def __init__(self):
        self.process = subprocess.Popen(
            [sys.executable, "-I", "-c", LEADER],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            process_group=0,
        )
        self.pgid = self.process.pid
        self.lock = threading.Lock()
        self.reaped = False

    def watch(self):
        try:
            os.waitid(os.P_PID, self.pgid, os.WEXITED | os.WNOWAIT)
        except ChildProcessError:
            return
        with self.lock:
            if not self.reaped:
                kill_group(self.pgid)

    def stop(self):
        with self.lock:
            kill_group(self.pgid)
            self.process.wait()
            self.reaped = True
        self.process.stdin.close()


def main(workdir):
    leader = Leader()
    print(leader.pgid, flush=True)
    threading.Thread(target=leader.watch, daemon=True).start()
    workers = {}
    finished = False

    def remove_unless_finished():
        if not finished:
            remove(workdir)

    with contextlib.ExitStack() as cleanup:
        cleanup.callback(remove_unless_finished)
        cleanup.callback(kill_workers, workers)
        cleanup.callback(leader.stop)
        for line in iter(lambda: sys.stdin.buffer.readline(MAX_RECORD_BYTES), b""):
            if line == b"done\n":
                finished = True
                break
            pid, started = parse_worker(line)
            if pid not in workers and len(workers) == MAX_WORKER_RECORDS:
                raise ValueError(f"more than {MAX_WORKER_RECORDS} worker records")
            workers[pid] = started


def kill_workers(workers):
    failures = []
    for pid, started in workers.items():
        try:
            kill_worker(pid, started)
        except Exception as error:
            failures.append(error)
    if failures:
        raise ExceptionGroup("could not kill every recorded scan worker", failures)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
