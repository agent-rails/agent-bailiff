import contextlib
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

LEADER = "import os\nos.read(0, 1)\n"
REMOVE_ATTEMPTS = 10
REMOVE_PAUSE_SECONDS = 0.2
PS = "/bin/ps"
PS_SECONDS = 5


def kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def started_at(pid):
    result = subprocess.run(
        [PS, "-o", "lstart=", "-p", str(pid)],
        capture_output=True,
        text=True,
        check=False,
        timeout=PS_SECONDS,
        env={"LC_ALL": "C", "TZ": "UTC"},
    )
    return result.stdout.strip()


def kill_worker(pid, started):
    if started and started_at(pid) == started:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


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
        for line in sys.stdin.buffer:
            word, _, value = line.decode().strip().partition(" ")
            if word == "done":
                finished = True
                break
            if word == "worker":
                pid, _, started = value.partition(" ")
                workers[int(pid)] = started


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
