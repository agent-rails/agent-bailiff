import os
import signal
import sys
import time

sys.path.insert(0, sys.argv[1])

from agent_bailiff import scan_worker  # noqa: E402

CRASH = b"scan-worker-bench-crash"
STALL = b"scan-worker-bench-stall"
collect_strings = scan_worker.collect_strings


def failing_collect_strings(result):
    if CRASH in result:
        os.kill(os.getpid(), signal.SIGKILL)
    if STALL in result:
        time.sleep(3600)
    return collect_strings(result)


scan_worker.collect_strings = failing_collect_strings
sys.exit(scan_worker.main(sys.argv[2:]))
