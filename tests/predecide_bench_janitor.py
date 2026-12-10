import contextlib
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

LEADER = "import signal\nsignal.pause()\n"
REMOVE_ATTEMPTS = 10
REMOVE_PAUSE_SECONDS = 0.2


def kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def started_at(pid):
    result = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True, check=False)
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


def main(workdir):
    leader = subprocess.Popen(
        [sys.executable, "-I", "-c", LEADER],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        process_group=0,
    )
    pgid = leader.pid
    print(pgid, flush=True)

    def watch_leader():
        try:
            os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOWAIT)
        except ChildProcessError:
            return
        kill_group(pgid)

    threading.Thread(target=watch_leader, daemon=True).start()
    workers = {}
    finished = False

    def stop_leader():
        kill_group(pgid)
        leader.wait()

    def remove_unless_finished():
        if not finished:
            remove(workdir)

    with contextlib.ExitStack() as cleanup:
        cleanup.callback(remove_unless_finished)
        cleanup.callback(kill_workers, workers)
        cleanup.callback(stop_leader)
        for line in sys.stdin.buffer:
            word, _, value = line.decode().strip().partition(" ")
            if word == "done":
                finished = True
                break
            if word == "worker":
                workers[int(value)] = started_at(int(value))


def kill_workers(workers):
    for pid, started in workers.items():
        kill_worker(pid, started)


main(Path(sys.argv[1]))
