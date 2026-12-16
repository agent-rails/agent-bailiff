import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

SLOP = 1.5
TIMESTAMP = re.compile(r"\| (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z (.*)$")
NUMBERS = re.compile(r"[0-9a-fA-F-]{8,}|\d+")


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def milliseconds(values: list[float]) -> dict[str, Any]:
    p50, p99 = percentile(values, 0.50), percentile(values, 0.99)
    return {
        "n": len(values),
        "p50_ms": None if p50 is None else round(p50 * 1000, 1),
        "p99_ms": None if p99 is None else round(p99 * 1000, 1),
        "max_ms": round(max(values) * 1000, 1) if values else None,
    }


def log_lines(path: Path) -> list[tuple[float, str]]:
    lines = []
    for line in path.read_text(errors="replace").splitlines():
        match = TIMESTAMP.search(line)
        if match is None:
            continue
        fraction = (match.group(2) or ".0")[:7]
        stamp = datetime.fromisoformat(match.group(1) + fraction + "+00:00").timestamp()
        lines.append((stamp, match.group(3)))
    return lines


def cpu_window(samples: list[dict[str, Any]], start: float, end: float) -> dict[str, Any]:
    inside = [sample for sample in samples if start - 1 <= sample["t"] <= end + 1]
    busy = []
    cores: dict[str, list[float]] = {}
    for before, after in zip(inside, inside[1:], strict=False):
        seconds = after["t"] - before["t"]
        busy.append((after["host"][0] - before["host"][0]) / (after["host"][1] - before["host"][1]))
        per_service: Counter[str] = Counter()
        for container, (service, used) in after["containers"].items():
            if container in before["containers"]:
                per_service[service] += (used - before["containers"][container][1]) / 1e6 / seconds
        for service, value in per_service.items():
            cores.setdefault(service, []).append(value)
    intervals = len(busy)
    return {
        "intervals": intervals,
        "host_busy_mean_pct": round(100 * sum(busy) / intervals, 1) if intervals else None,
        "host_busy_max_pct": round(100 * max(busy), 1) if intervals else None,
        "seconds_at_or_over_95_pct": sum(1 for value in busy if value >= 0.95),
        "cores_mean": {
            service: round(sum(values) / intervals, 2)
            for service, values in sorted(cores.items(), key=lambda item: -sum(item[1]))
        },
        "cores_max": {service: round(max(values), 2) for service, values in sorted(cores.items())},
    }


def diag_window(lines: list[tuple[float, str]], start: float, end: float) -> dict[str, Any]:
    dumps = [json.loads(text.split("DIAG ", 1)[1]) for _, text in lines if "DIAG {" in text]
    before = [dump for dump in dumps if dump["t"] <= start]
    upto = [dump for dump in dumps if dump["t"] <= end + SLOP]
    first = before[-1]["counts"] if before else {}
    last = upto[-1]["counts"] if upto else {}
    counts = {name: value - first.get(name, 0) for name, value in sorted(last.items()) if value != first.get(name, 0)}
    samples: dict[str, list[float]] = {}
    for dump in dumps:
        if start < dump["t"] <= end + SLOP:
            for name, values in dump["samples"].items():
                samples.setdefault(name, []).extend(values)
    seconds = end - start
    starts = {name: value for name, value in counts.items() if name.startswith("start:")}
    return {
        "counts": counts,
        "starts_per_second": round(sum(starts.values()) / seconds, 1),
        "timings": {name: milliseconds(values) for name, values in sorted(samples.items())},
    }


def warnings_window(lines: list[tuple[float, str]], start: float, end: float) -> dict[str, int]:
    found: Counter[str] = Counter()
    for stamp, text in lines:
        if start <= stamp <= end + SLOP and "DIAG {" not in text:
            found[NUMBERS.sub("N", text)[:200]] += 1
    return dict(found.most_common(15))


def main() -> None:
    folder = Path(sys.argv[1])
    levels = json.loads((folder / "diag-levels.json").read_text())
    samples = [json.loads(line) for line in (folder / "cpu.jsonl").read_text().splitlines()]
    custodian = log_lines(folder / "custodian.log")
    gateway = log_lines(folder / "gateway.log")
    summary = []
    for level in levels:
        start, end = level["started_at"], level["ended_at"]
        summary.append(
            {
                "clients": level["clients"],
                "seconds": level["seconds"],
                "calls_per_second": level["calls_per_second"],
                "p50_ms": level["p50_ms"],
                "p99_ms": level["p99_ms"],
                "outcomes": level["outcomes"],
                "unknown_details": level["unknown_details"],
                "cpu": cpu_window(samples, start, end),
                "pool": diag_window(custodian, start, end),
                "custodian_lines": warnings_window(custodian, start, end),
                "gateway_lines": warnings_window(gateway, start, end),
            }
        )
    print(json.dumps(summary, indent=2))


main()
