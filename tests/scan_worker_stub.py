import json
import os
import resource
import signal
import sys
import time

sys.path.insert(0, sys.argv[1])

from agent_bailiff import scan_worker  # noqa: E402

RUNS = sys.argv[2]
RUN = len(os.listdir(RUNS))
RECORD = os.path.join(RUNS, str(RUN))
OUT = sys.stdout.buffer
ALL_BUSY = 8
ALL_BUSY_WAIT = 2.0


def note(text):
    with open(RECORD, "a", encoding="ascii") as record:
        record.write(text + "\n")


def limits(**changed):
    return json.dumps(scan_worker.parse_limits() | {"pid": os.getpid()} | changed).encode()


def ready(**changed):
    scan_worker.write_frame(OUT, scan_worker.READY, limits(**changed))
    if not changed:
        _kind, probe = scan_worker.read_frame(sys.stdin.buffer, scan_worker.MAX_RESULT_BYTES)
        scan_worker.write_frame(OUT, scan_worker.TEXT, scan_worker.collect_strings(probe))


def dies_at_probe():
    scan_worker.write_frame(OUT, scan_worker.READY, limits())
    frame()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    os.kill(os.getpid(), signal.SIGTERM)


def wrong_probe_answer():
    scan_worker.write_frame(OUT, scan_worker.READY, limits())
    frame()
    scan_worker.write_frame(OUT, scan_worker.TEXT, b"other")
    hang()


def unreadable_probe():
    scan_worker.write_frame(OUT, scan_worker.READY, limits())
    frame()
    scan_worker.write_frame(OUT, scan_worker.UNREADABLE, b"")
    hang()


def silent_at_probe():
    scan_worker.write_frame(OUT, scan_worker.READY, limits())
    frame()
    hang()


def frame():
    result = scan_worker.read_frame(sys.stdin.buffer, scan_worker.MAX_RESULT_BYTES)
    note("busy")
    return result


def reply(raw):
    OUT.write(raw)
    OUT.flush()


def hang():
    time.sleep(60)


def idle():
    ready()
    hang()


def never_replies():
    ready()
    frame()
    hang()


def trailing_byte():
    ready()
    frame()
    reply(b"T" + scan_worker.LENGTH.pack(1) + b"ab")
    hang()


def unknown_status():
    ready()
    frame()
    reply(b"X" + scan_worker.LENGTH.pack(0))
    hang()


def second_ready():
    ready()
    frame()
    ready()
    hang()


def oversize_text():
    ready()
    frame()
    reply(b"T" + scan_worker.LENGTH.pack(scan_worker.MAX_RESULT_BYTES + 1))
    hang()


def unreadable_with_a_body():
    ready()
    frame()
    reply(b"U" + scan_worker.LENGTH.pack(1) + b"x")
    hang()


def exits_mid_reply():
    ready()
    frame()
    reply(b"T" + scan_worker.LENGTH.pack(10) + b"abc")
    sys.exit(7)


def sigsys_at_scan():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    ready()
    frame()
    os.kill(os.getpid(), signal.SIGSYS)


def busy_runs():
    count = 0
    for name in os.listdir(RUNS):
        with open(os.path.join(RUNS, name), encoding="ascii") as record:
            count += "busy" in record.read().split()
    return count


def sigsys_when_all_busy():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    ready()
    frame()
    limit = time.monotonic() + ALL_BUSY_WAIT
    while busy_runs() < ALL_BUSY and time.monotonic() < limit:
        time.sleep(0.01)
    os.kill(os.getpid(), signal.SIGSYS)


def scanned():
    ready()
    _kind, result = frame()
    scan_worker.write_frame(OUT, scan_worker.TEXT, scan_worker.collect_strings(result))
    frame()


def exits_at_locate():
    scanned()
    sys.exit(7)


def oversize_located():
    scanned()
    reply(scan_worker.LOCATED + scan_worker.LENGTH.pack(scan_worker.MAX_LOCATED_BYTES + 1))
    hang()


def unreadable_at_locate():
    scanned()
    scan_worker.write_frame(OUT, scan_worker.UNREADABLE, b"")
    hang()


def text_at_locate():
    scanned()
    scan_worker.write_frame(OUT, scan_worker.TEXT, b"")
    hang()


def silent_at_locate():
    scanned()
    hang()


def exits_before_ready():
    sys.exit(3)


def other_module():
    ready(module="/elsewhere/agent_bailiff/scan_worker.py")
    hang()


def other_digit_limit():
    ready(int_max_str_digits=0)
    hang()


def other_recursion_limit():
    ready(recursion_limit=5000)
    hang()


def other_pid():
    ready(pid=os.getppid())
    hang()


def no_pid():
    scan_worker.write_frame(OUT, scan_worker.READY, json.dumps(scan_worker.parse_limits()).encode())
    hang()


def unreadable_ready():
    reply(b"R" + scan_worker.LENGTH.pack(1) + b"x")
    hang()


def text_at_start():
    reply(b"T" + scan_worker.LENGTH.pack(0))
    hang()


def late_ready():
    time.sleep(1)
    serve()


def serve():
    sys.exit(scan_worker.serve(sys.stdin.buffer, OUT, 5, os.getpid()))


BEHAVIOURS = {
    behaviour.__name__: behaviour
    for behaviour in (
        idle,
        hang,
        never_replies,
        trailing_byte,
        unknown_status,
        second_ready,
        oversize_text,
        unreadable_with_a_body,
        exits_mid_reply,
        sigsys_at_scan,
        sigsys_when_all_busy,
        exits_at_locate,
        oversize_located,
        unreadable_at_locate,
        text_at_locate,
        silent_at_locate,
        exits_before_ready,
        other_module,
        other_digit_limit,
        other_recursion_limit,
        other_pid,
        no_pid,
        unreadable_ready,
        text_at_start,
        late_ready,
        dies_at_probe,
        wrong_probe_answer,
        unreadable_probe,
        silent_at_probe,
        serve,
    )
}

note(str(os.getpid()))
planned = sys.argv[3:]
BEHAVIOURS[planned[RUN]]() if RUN < len(planned) else serve()
