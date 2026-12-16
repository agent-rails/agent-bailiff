import glob
import json
import subprocess
import sys
import time

INTERVAL = 1.0
REFRESH_EVERY = 2


def containers() -> dict[str, tuple[str, str]]:
    listed = subprocess.run(
        ["docker", "ps", "--no-trunc", "--format", '{{.ID}} {{.Label "com.docker.compose.service"}}'],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    found = {}
    for line in listed.splitlines():
        container, _, service = line.partition(" ")
        paths = glob.glob(f"/sys/fs/cgroup/system.slice/docker-{container}.scope/cpu.stat") + glob.glob(
            f"/sys/fs/cgroup/docker/{container}/cpu.stat"
        )
        if len(paths) > 1:
            raise SystemExit(f"several cpu.stat files for container {container}: {paths}")
        if paths:
            found[container[:12]] = (service or "unlabelled", paths[0])
    return found


def usage(path: str) -> int | None:
    try:
        with open(path, encoding="ascii") as stat:
            for line in stat:
                if line.startswith("usage_usec "):
                    return int(line.split()[1])
    except FileNotFoundError:
        return None
    raise SystemExit(f"{path} has no usage_usec")


def host() -> list[int]:
    with open("/proc/stat", encoding="ascii") as stat:
        fields = [int(value) for value in stat.readline().split()[1:]]
    total = sum(fields[:8])
    idle = fields[3] + fields[4]
    return [total - idle, total]


def main() -> None:
    tracked: dict[str, tuple[str, str]] = {}
    tick = 0
    with open(sys.argv[1], "a", encoding="ascii") as out:
        while True:
            if tick % REFRESH_EVERY == 0:
                tracked = containers()
            sampled = {}
            for container, (service, path) in tracked.items():
                used = usage(path)
                if used is not None:
                    sampled[container] = [service, used]
            out.write(json.dumps({"t": time.time(), "host": host(), "containers": sampled}) + "\n")
            out.flush()
            tick += 1
            time.sleep(INTERVAL)


main()
