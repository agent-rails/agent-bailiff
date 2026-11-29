"""Host launcher for the live run: builds the image, passes the token and a minified kubeconfig on stdin, runs the
harness in one container and writes its result JSON. See README.md."""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import json
import math
import os
import queue
import re
import secrets
import select
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent.parent
IMAGE_REPO = "agent-bailiff-live-run"
IMAGE_TAG = f"{IMAGE_REPO}:local"
WEBHOOK_REPO = "agent-bailiff-webhook"
WEBHOOK_TAG = f"{WEBHOOK_REPO}:live"
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
DIGEST_REF = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")
ALLOWED_CONTEXTS = frozenset({"orbstack"})
GKE_PROBE = re.compile(r"gke_(?P<project>[a-z0-9-]+)_(?P<location>[a-z0-9-]+)_bailiff-probe")
PROBE_CLUSTER = "bailiff-probe"
PROBE_LABEL = "purpose"
ORBSTACK_HOST = "k8s.orb.local"
ORBSTACK_HOSTS = frozenset({"127.0.0.1", ORBSTACK_HOST})
CLUSTER_KEYS = frozenset({"server", "certificate-authority-data"})
USER_KEYS = frozenset({"client-certificate-data", "client-key-data", "token"})
TOKEN_FORM = frozenset({"token"})
CERTIFICATE_FORM = frozenset({"client-certificate-data", "client-key-data"})
GKE_PORTS = (None, 443)
READ_CATALOG = "kubernetes-read"
ROOT = "/live"
TOKEN_VARIABLE = "CLAUDE_CODE_OAUTH_TOKEN"
LOCK = "agent-bailiff-lock"
RUN_SECONDS = 3600
STOP_SECONDS = 300
STOP_RETRY_SECONDS = 30
STOP_POLL_SECONDS = 1
BUILT_LABEL = "agent-bailiff/built"
CONTEXT_LABEL = "agent-bailiff/context"
RECLAIM_FLOOR_SECONDS = 7200
LOOKUP_SECONDS = 30
INSPECT_BATCH = 200
RECLAIM_DESCRIPTION = "Print, or with --apply remove, per-run image tags no run can still need."
RUN_TAG = re.compile(rf"(?P<repository>{IMAGE_REPO}|{WEBHOOK_REPO}):(?P<run_id>[0-9a-f]{{16}})")
BUILT_TIME = re.compile(r"[0-9]{1,12}")
RUN_ID = re.compile(r"[0-9a-f]{16}")
OWNER_ANNOTATION = "agent-bailiff/owner"
STDOUT_BYTES = 1 << 20
STDERR_BYTES = 1 << 16
STDERR_DRAIN_SECONDS = 1
READ_BYTES = 1 << 16
TERMINAL_TEXT = bytes(byte if byte in b"\t\n" or 0x20 <= byte < 0x7F else ord("?") for byte in range(256))
RESULT_KEYS = frozenset({"run_id", "status", "failures", "model", "outcomes", "final"})
RESULT_DEPTH = 128


class OutputLimitExceeded(RuntimeError):
    pass


@dataclass(frozen=True)
class RunSpec:
    script: str
    context: str | None
    model: str
    out: Path
    run_id: str
    archiver_uid: int
    docker_context: str
    webhook_image: str | None = None
    catalog: str = "kubernetes"
    platform: str = "upstream"


def build_image(
    docker_context: str,
    dockerfile: str,
    tag: str,
    platform: str | None = None,
    run_tag: str | None = None,
    context: str | None = None,
) -> str:
    target = ["--platform", platform] if platform else []
    tags = ["-t", tag, *(["-t", run_tag] if run_tag else [])]
    built = ["--label", f"{BUILT_LABEL}={int(time.time())}"]
    cluster = ["--label", f"{CONTEXT_LABEL}={context}"] if context else []
    with tempfile.TemporaryDirectory() as scratch:
        iidfile = Path(scratch) / "iid"
        subprocess.run(
            ["docker", "--context", docker_context, "build", *target, "--iidfile", str(iidfile), "-f", dockerfile,
             *built, *cluster, *tags, "."],
            cwd=REPO,
            check=True,
            timeout=1800,
        )  # fmt: skip
        image_id = iidfile.read_text().strip() if iidfile.is_file() else ""
    if IMAGE_ID.fullmatch(image_id) is None:
        raise RuntimeError(f"the build of {tag} reported no image ID ({image_id!r})")
    return image_id


def resolve_digest(docker_context: str, image_id: str, repository: str) -> str:
    output = subprocess.run(
        ["docker", "--context", docker_context, "image", "inspect", image_id, "--format", "{{json .RepoDigests}}"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout
    digests = json.loads(output) or []
    matching = [
        digest for digest in digests if DIGEST_REF.fullmatch(digest) is not None and digest.startswith(f"{repository}@")
    ]
    if not matching:
        raise RuntimeError(
            f"{image_id} has no {repository}@sha256 repo digest ({digests}); the live run needs OrbStack's image store"
        )
    return str(matching[0])


def remove_tags(docker_context: str, tags: list[str]) -> list[str]:
    failed: list[str] = []
    for tag in tags:
        try:
            removal = subprocess.run(
                ["docker", "--context", docker_context, "rmi", tag],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
        except (subprocess.TimeoutExpired, OSError) as error:
            print(f"could not remove image tag {tag}: {error}", file=sys.stderr)
            failed.append(tag)
            continue
        if removal.returncode != 0:
            print(f"could not remove image tag {tag}: {removal.stderr.strip()}", file=sys.stderr)
            failed.append(tag)
    return failed


def platform_of(context: str) -> str:
    return "gke" if GKE_PROBE.fullmatch(context) else "upstream"


def check_user(user: dict[str, Any]) -> None:
    if "exec" in user or "auth-provider" in user:
        raise RuntimeError("the kubeconfig user runs a credential plugin; the container needs a static credential")
    extra = sorted(set(user) - USER_KEYS)
    if extra:
        raise RuntimeError(f"the kubeconfig user sets {extra}; only {sorted(USER_KEYS)} are allowed")
    if not all(isinstance(value, str) and value and value.isprintable() for value in user.values()):
        raise RuntimeError("the kubeconfig user values must be non-empty printable strings")
    if set(user) not in (TOKEN_FORM, CERTIFICATE_FORM):
        raise RuntimeError("the kubeconfig user must hold a token alone or a client certificate and key")
    for key in CERTIFICATE_FORM & set(user):
        try:
            base64.b64decode(user[key], validate=True)
        except binascii.Error as error:
            raise RuntimeError(f"the kubeconfig {key} is not base64") from error


def check_cluster(cluster: dict[str, Any]) -> tuple[str, int | None]:
    extra = sorted(set(cluster) - CLUSTER_KEYS)
    if extra:
        raise RuntimeError(f"the kubeconfig cluster sets {extra}; only {sorted(CLUSTER_KEYS)} are allowed")
    authority = cluster.get("certificate-authority-data")
    if not isinstance(authority, str) or not authority:
        raise RuntimeError("the kubeconfig cluster has no certificate-authority-data")
    try:
        base64.b64decode(authority, validate=True)
    except binascii.Error as error:
        raise RuntimeError("the kubeconfig certificate-authority-data is not base64") from error
    text = cluster.get("server")
    if not isinstance(text, str) or not text.isprintable() or text != text.strip():
        raise RuntimeError("the kubeconfig server is not a printable string without surrounding whitespace")
    server = urllib.parse.urlsplit(text)
    if (
        server.scheme != "https"
        or not server.hostname
        or ":" in server.hostname
        or server.username is not None
        or server.path not in ("", "/")
        or server.query
        or server.fragment
    ):
        raise RuntimeError("the kubeconfig server is not https://<host>[:<port>] with no user info, path or query")
    try:
        return server.hostname, server.port
    except ValueError as error:
        raise RuntimeError("the kubeconfig server has an invalid port") from error


def check_gke_probe(project: str, location: str, host: str, port: int | None) -> None:
    output = subprocess.run(
        ["gcloud", "container", "clusters", "describe", PROBE_CLUSTER, "--project", project, "--location", location,
         "--format", "json"],
        capture_output=True, text=True, check=True, timeout=60,
    ).stdout  # fmt: skip
    cluster = json.loads(output)
    if (cluster.get("resourceLabels") or {}).get(PROBE_LABEL) != PROBE_CLUSTER:
        raise RuntimeError(f"cluster {PROBE_CLUSTER} in {project} has no label {PROBE_LABEL}={PROBE_CLUSTER}")
    if host != cluster.get("endpoint") or port not in GKE_PORTS:
        raise RuntimeError(f"the kubeconfig server {host}:{port} is not the endpoint of {PROBE_CLUSTER} in {project}")


def minify_kubeconfig(
    context: str,
    allowed: frozenset[str] = ALLOWED_CONTEXTS,
    applier_token: str | None = None,
    gke_project: str | None = None,
) -> dict[str, Any]:
    probe = GKE_PROBE.fullmatch(context)
    if context not in allowed and probe is None:
        raise RuntimeError(
            f"context {context!r} is not a disposable cluster; allowed: {sorted(allowed)} or a GKE bailiff-probe"
        )
    if probe is not None and probe["project"] != gke_project:
        raise RuntimeError(f"context {context!r} is not in the probe project given by --gke-project ({gke_project})")
    output = subprocess.run(
        ["kubectl", "config", "view", "--minify", "--flatten", "--context", context, "-o", "json"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout
    view: dict[str, Any] = json.loads(output)
    for key in ("contexts", "clusters", "users"):
        if len(view.get(key) or []) != 1:
            raise RuntimeError(f"the minified kubeconfig must hold exactly one of {key}")
    if view["contexts"][0]["name"] != context:
        raise RuntimeError(f"the minified kubeconfig names context {view['contexts'][0]['name']!r}, not {context!r}")
    if applier_token is not None:
        view["users"][0]["user"] = {"token": applier_token}
    check_user(view["users"][0].get("user") or {})
    cluster = view["clusters"][0]["cluster"]
    host, port = check_cluster(cluster)
    if probe is not None:
        check_gke_probe(probe["project"], probe["location"], host, port)
        cluster["server"] = f"https://{host}"
        return view
    if host not in ORBSTACK_HOSTS or port is None:
        raise RuntimeError(f"the kubeconfig server host {host} is not one of {sorted(ORBSTACK_HOSTS)} with a port")
    cluster["server"] = f"https://{ORBSTACK_HOST}:{port}"
    return view


def read_token() -> str:
    if "ANTHROPIC_API_KEY" in os.environ:
        raise RuntimeError("unset ANTHROPIC_API_KEY; the live run authenticates only with CLAUDE_CODE_OAUTH_TOKEN")
    token = os.environ.pop(TOKEN_VARIABLE, "").strip()
    if not token:
        raise RuntimeError(f"set {TOKEN_VARIABLE} (claude setup-token)")
    return token


def stdin_bundle(token: str, kubeconfig: dict[str, Any] | None) -> bytes:
    secret = token.encode()
    config = json.dumps(kubeconfig).encode() if kubeconfig is not None else b""
    return f"{len(secret)} {len(config)}\n".encode() + secret + config


def container_command(spec: RunSpec, image: str) -> list[str]:
    command = [
        "docker", "--context", spec.docker_context, "run", "--rm", "-i", "--init",
        "--name", f"bl-{spec.run_id}", "--label", f"agent-bailiff/run={spec.run_id}",
        "--stop-timeout", str(STOP_SECONDS), "--platform", "linux/amd64",
        "--log-driver", "json-file", "--log-opt", "max-size=1m", "--log-opt", "max-file=1",
        "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "KILL",
        "--tmpfs", f"{ROOT}:size=512m",
        "-e", f"ROOT={ROOT}", "-e", f"ARCHIVER_UID={spec.archiver_uid}", "-e", f"SCRIPT={spec.script}.py",
        image, "--run-id", spec.run_id, "--model", spec.model,
    ]  # fmt: skip
    if spec.script != "kubernetes":
        return command
    if spec.context is None:
        raise RuntimeError("the kubernetes run needs a context")
    if spec.catalog == READ_CATALOG:
        return [*command, "--context", spec.context, "--catalog", READ_CATALOG, "--platform", spec.platform]
    if spec.platform != "upstream":
        raise RuntimeError(f"platform {spec.platform} supports the {READ_CATALOG} catalog only")
    if spec.webhook_image is None:
        raise RuntimeError("the kubernetes catalog needs a webhook image")
    return [*command, "--context", spec.context, "--webhook-image", spec.webhook_image]


class StderrRelay:
    def __init__(self) -> None:
        self.seen = 0
        self.texts: queue.SimpleQueue[str | None] = queue.SimpleQueue()
        self.writer = threading.Thread(target=self.write, daemon=True)
        self.writer.start()

    def forward(self, chunk: bytes) -> None:
        shown = chunk[: max(0, STDERR_BYTES - self.seen)]
        if shown:
            self.texts.put(shown.translate(TERMINAL_TEXT).decode("ascii"))
        if self.seen <= STDERR_BYTES < self.seen + len(chunk):
            self.texts.put(f"\nthe container wrote more than {STDERR_BYTES} bytes to stderr; the rest is not shown\n")
        self.seen += len(chunk)

    def close(self) -> None:
        self.texts.put(None)
        self.writer.join(STDERR_DRAIN_SECONDS)

    def write(self) -> None:
        for text in iter(self.texts.get, None):
            try:
                sys.stderr.write(text)
                sys.stderr.flush()
            except (OSError, ValueError):
                return


def read_output(process: subprocess.Popen[bytes], data: bytes, limit: int, seconds: float) -> bytes:
    if process.stdin is None or process.stdout is None or process.stderr is None:
        raise RuntimeError("the container needs piped stdin, stdout and stderr")
    deadline = time.monotonic() + seconds
    output = bytearray()
    sent = 0
    relay = StderrRelay()
    with selectors.DefaultSelector() as selector:
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            selector.register(process.stderr, selectors.EVENT_READ)
            selector.register(process.stdin, selectors.EVENT_WRITE)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(process.args, seconds)
                for key, _ in selector.select(remaining):
                    if key.fileobj is process.stdin:
                        try:
                            sent += os.write(key.fd, data[sent : sent + select.PIPE_BUF])
                        except BrokenPipeError:
                            sent = len(data)
                        if sent == len(data):
                            selector.unregister(process.stdin)
                            process.stdin.close()
                        continue
                    if key.fileobj is process.stderr:
                        chunk = os.read(key.fd, READ_BYTES)
                        if not chunk:
                            selector.unregister(process.stderr)
                        relay.forward(chunk)
                        continue
                    chunk = os.read(key.fd, min(READ_BYTES, limit + 1 - len(output)))
                    if not chunk:
                        selector.unregister(process.stdout)
                    output += chunk
                    if len(output) > limit:
                        raise OutputLimitExceeded(f"the container wrote more than {limit} bytes to stdout")
        finally:
            process.stdin.close()
            process.stdout.close()
            process.stderr.close()
            relay.close()
    process.wait(max(0.0, deadline - time.monotonic()))
    return bytes(output)


@contextlib.contextmanager
def sigterm_ignored() -> Iterator[None]:
    handler = signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, handler)


def stop_outcome(stopped: bool) -> str:
    return "was stopped" if stopped else "may still be running"


def container_running(docker_context: str, name: str) -> bool:
    names = subprocess.run(
        ["docker", "--context", docker_context, "ps", "--filter", f"name=^{name}$", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout.split()
    return bool(names)


def stop_container(docker_context: str, run_id: str, process: subprocess.Popen[bytes] | None) -> bool:
    name = f"bl-{run_id}"
    with sigterm_ignored():
        try:
            deadline = time.monotonic() + STOP_RETRY_SECONDS
            while True:
                stop = subprocess.run(
                    ["docker", "--context", docker_context, "stop", "--time", str(STOP_SECONDS), name],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=STOP_SECONDS + 30,
                )
                if stop.returncode == 0:
                    if process is not None:
                        process.wait(30)
                    return True
                exited = process is not None and process.poll() is not None
                if exited and not container_running(docker_context, name):
                    return True
                if time.monotonic() >= deadline:
                    break
                time.sleep(STOP_POLL_SECONDS)
        except (subprocess.SubprocessError, OSError) as error:
            print(f"container {name} may still be running: {error}", file=sys.stderr)
            return False
    print(
        f"container {name} may still be running: docker stop exited {stop.returncode}: {stop.stderr.strip()}",
        file=sys.stderr,
    )
    return False


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate key")
    return document


def reject_constant(name: str) -> float:
    raise ValueError(f"{name} is not JSON")


def read_finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("number out of range")
    return number


def reject_deep_nesting(document: Any) -> None:
    pending = [(document, 1)]
    while pending:
        value, depth = pending.pop()
        if isinstance(value, dict):
            children = list(value.values())
        elif isinstance(value, list):
            children = value
        else:
            continue
        if depth > RESULT_DEPTH:
            raise ValueError("nesting too deep")
        pending.extend((child, depth + 1) for child in children)


def read_result(stdout: bytes, run_id: str) -> dict[str, Any]:
    lines = stdout.strip().splitlines()
    if not lines:
        raise RuntimeError("the harness printed no result")
    try:
        result = json.loads(
            lines[-1].decode("ascii"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
            parse_float=read_finite,
        )
        reject_deep_nesting(result)
    except (ValueError, RecursionError):
        raise RuntimeError("the last stdout line is not compact result JSON") from None
    if not isinstance(result, dict) or set(result) != RESULT_KEYS or result["run_id"] != run_id:
        raise RuntimeError(f"the last stdout line is not a result for run {run_id}")
    failures = result["failures"]
    if (
        result["status"] not in ("ok", "failed")
        or not isinstance(failures, list)
        or not all(isinstance(failure, str) for failure in failures)
        or (result["status"] == "ok") == bool(failures)
    ):
        raise RuntimeError(f"the result for run {run_id} has a status that does not follow its failures")
    return result


def lock_command(context: str) -> list[str]:
    return ["kubectl", "--context", context, "get", "namespace", LOCK, "--ignore-not-found", "-o",
            "jsonpath={.metadata.annotations.agent-bailiff/owner}"]  # fmt: skip


def lock_owner(context: str) -> str:
    return subprocess.run(
        lock_command(context), capture_output=True, text=True, check=True, timeout=LOOKUP_SECONDS
    ).stdout.strip()


def report_lock(context: str, docker_context: str) -> str:
    owner = lock_owner(context)
    if not owner:
        return f"namespace {LOCK} is absent or has no owner"
    if RUN_ID.fullmatch(owner) is None:
        return f"namespace {LOCK} has an owner that is not a run id; inspect it before deleting it"
    if container_running(docker_context, f"bl-{owner}"):
        return f"namespace {LOCK} is held by run {owner}, and container bl-{owner} is running; wait for it"
    return (
        f"namespace {LOCK} is held by run {owner}, and container bl-{owner} is not running; delete the namespaces "
        f"labelled agent-bailiff/run={owner}, then namespace {LOCK}"
    )


def lookup(command: list[str]) -> str:
    try:
        return subprocess.run(command, capture_output=True, text=True, check=True, timeout=LOOKUP_SECONDS).stdout
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"{command[0]} lookup failed with exit {error.returncode}; nothing was removed") from None
    except (subprocess.TimeoutExpired, OSError) as error:
        raise SystemExit(f"{command[0]} lookup failed: {error}; nothing was removed") from None


def read_labels(line: str) -> dict[str, Any]:
    try:
        labels = json.loads(line)
    except ValueError:
        raise SystemExit("docker image inspect printed labels that are not JSON; nothing was removed") from None
    if labels is None:
        return {}
    if not isinstance(labels, dict):
        raise SystemExit("docker image inspect printed labels that are not an object; nothing was removed")
    return labels


def labels_of(docker_context: str, tags: list[str]) -> dict[str, dict[str, Any]]:
    labels: dict[str, dict[str, Any]] = {}
    for start in range(0, len(tags), INSPECT_BATCH):
        batch = tags[start : start + INSPECT_BATCH]
        printed = lookup(
            ["docker", "--context", docker_context, "image", "inspect", *batch, "--format", "{{json .Config.Labels}}"]
        )
        lines = printed.removesuffix("\n").split("\n")
        if len(lines) != len(batch):
            raise SystemExit(
                f"docker image inspect printed {len(lines)} lines for {len(batch)} tags; nothing was removed"
            )
        for tag, line in zip(batch, lines, strict=True):
            labels[tag] = read_labels(line)
    return labels


def built_seconds(labels: dict[str, Any]) -> int | None:
    built = labels.get(BUILT_LABEL)
    return int(built) if isinstance(built, str) and BUILT_TIME.fullmatch(built) else None


def lock_owner_in(context: str) -> str | None:
    text = lookup(
        ["kubectl", "--context", context, "get", "namespace", LOCK, "--ignore-not-found", "-o", "json"]
    ).strip()
    if not text:
        return None
    refusal = f"namespace {LOCK} in {context} exists without a valid owner; nothing was removed"
    try:
        namespace = json.loads(text)
    except ValueError:
        raise SystemExit(refusal) from None
    metadata = namespace.get("metadata") if isinstance(namespace, dict) else None
    annotations = metadata.get("annotations") if isinstance(metadata, dict) else None
    owner = annotations.get(OWNER_ANNOTATION) if isinstance(annotations, dict) else None
    if not isinstance(owner, str) or RUN_ID.fullmatch(owner) is None:
        raise SystemExit(refusal)
    return owner


def run_tags(docker_context: str) -> dict[str, tuple[str, str]]:
    listing = lookup(
        ["docker", "--context", docker_context, "image", "ls", "--format", "{{.Repository}}:{{.Tag}}",
         "--filter", f"reference={IMAGE_REPO}", "--filter", f"reference={WEBHOOK_REPO}"],
    )  # fmt: skip
    found = {}
    for line in sorted(set(listing.splitlines())):
        match = RUN_TAG.fullmatch(line)
        if match is not None:
            found[line] = (match["repository"], match["run_id"])
    return found


def container_run_ids_in_any_state(docker_context: str) -> set[str]:
    names = (
        lookup(["docker", "--context", docker_context, "ps", "-a", "--filter", "name=^bl-", "--format", "{{.Names}}"])
        .replace(",", " ")
        .split()
    )
    return {name.removeprefix("bl-") for name in names if name.startswith("bl-")}


def reclaim(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="launch.py reclaim", description=RECLAIM_DESCRIPTION)
    parser.add_argument("--context", required=True, help="kube context whose lock namespace protects a webhook tag")
    parser.add_argument("--docker-context", default="orbstack")
    parser.add_argument("--apply", action="store_true", help="remove the listed tags instead of printing them")
    args = parser.parse_args(argv)
    if not args.context:
        parser.error("--context must name a kube context")
    tags = run_tags(args.docker_context)
    containers = container_run_ids_in_any_state(args.docker_context)
    owner = lock_owner_in(args.context)
    held = {
        tag
        for tag, (repository, run_id) in tags.items()
        if run_id in containers or (repository == WEBHOOK_REPO and run_id == owner)
    }
    labels = labels_of(args.docker_context, [tag for tag in tags if tag not in held])
    now = time.time()
    removable: list[str] = []
    for tag, (repository, run_id) in tags.items():
        if run_id in containers:
            print(f"keep {tag}: container bl-{run_id} exists")
        elif repository == WEBHOOK_REPO and run_id == owner:
            print(f"keep {tag}: run {run_id} owns the lock in {args.context}")
        elif repository == WEBHOOK_REPO and labels[tag].get(CONTEXT_LABEL) != args.context:
            print(f"keep {tag}: its {CONTEXT_LABEL} label does not name {args.context}")
        elif (built := built_seconds(labels[tag])) is None:
            print(f"keep {tag}: no valid {BUILT_LABEL} label, so its age is unknown")
        elif now - built < RECLAIM_FLOOR_SECONDS:
            print(f"keep {tag}: built {int(now - built)} s ago, under {RECLAIM_FLOOR_SECONDS} s")
        else:
            removable.append(tag)
            print(f"{'remove' if args.apply else 'would remove'} {tag}")
    if not args.apply:
        return 0
    return 1 if remove_tags(args.docker_context, removable) else 0


def write_result(path: Path, result: dict[str, Any]) -> None:
    data = json.dumps(result, separators=(",", ":")).encode()
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class Terminated(SystemExit):
    pass


def end_on_sigterm(signum: int, frame: Any) -> None:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise Terminated(128 + signum)


def main() -> None:
    if sys.argv[1:2] == ["reclaim"]:
        raise SystemExit(reclaim(sys.argv[2:]))
    previous = signal.signal(signal.SIGTERM, end_on_sigterm)
    try:
        launch()
    finally:
        signal.signal(signal.SIGTERM, previous)


def launch() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--script", choices=("run", "kubernetes"), required=True)
    parser.add_argument("--context", default="orbstack", help="disposable cluster context for the kubernetes run")
    parser.add_argument("--docker-context", default="orbstack")
    parser.add_argument("--model", default="claude-sonnet-5-5")
    parser.add_argument("--archiver-uid", type=int, default=10009)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--catalog", choices=("kubernetes", READ_CATALOG), default="kubernetes")
    parser.add_argument("--applier-token-file", type=Path, help="static applier token for a context that uses exec")
    parser.add_argument("--gke-project", help="project of the GKE bailiff-probe cluster the context must name")
    args = parser.parse_args()
    if args.out.exists():
        raise SystemExit(f"{args.out} already exists")
    if args.out.resolve().is_relative_to(REPO):
        raise SystemExit(f"{args.out} is inside the repo, which is the image build context; write it elsewhere")
    token = read_token()
    kubernetes = args.script == "kubernetes"
    applier_token = args.applier_token_file.read_text().strip() if args.applier_token_file else None
    kubeconfig = (
        minify_kubeconfig(args.context, applier_token=applier_token, gke_project=args.gke_project)
        if kubernetes
        else None
    )
    run_id = secrets.token_hex(8)
    run_tags: list[str] = []
    held_tag = None
    try:
        webhook = None
        if kubernetes and args.catalog != READ_CATALOG:
            webhook_tag = f"{WEBHOOK_REPO}:{run_id}"
            webhook_id = build_image(
                args.docker_context,
                "deploy/kubernetes/Dockerfile.webhook",
                WEBHOOK_TAG,
                run_tag=webhook_tag,
                context=args.context,
            )
            run_tags.append(webhook_tag)
            held_tag = webhook_tag
            webhook = resolve_digest(args.docker_context, webhook_id, WEBHOOK_REPO)
        image_tag = f"{IMAGE_REPO}:{run_id}"
        image = build_image(
            args.docker_context, "examples/live-run/Dockerfile", IMAGE_TAG, "linux/amd64", run_tag=image_tag
        )
        run_tags.append(image_tag)
        spec = RunSpec(
            script=args.script,
            context=args.context if kubernetes else None,
            model=args.model,
            out=args.out,
            run_id=run_id,
            archiver_uid=args.archiver_uid,
            docker_context=args.docker_context,
            webhook_image=webhook,
            catalog=args.catalog,
            platform=platform_of(args.context),
        )
        if held_tag is not None:
            run_tags.remove(held_tag)
        process: subprocess.Popen[bytes] | None = None
        try:
            try:
                process = subprocess.Popen(
                    container_command(spec, image),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                stdout = read_output(process, stdin_bundle(token, kubeconfig), STDOUT_BYTES, RUN_SECONDS)
            except (subprocess.TimeoutExpired, OutputLimitExceeded) as error:
                limit = (
                    f"passed {RUN_SECONDS} s"
                    if isinstance(error, subprocess.TimeoutExpired)
                    else f"wrote more than {STDOUT_BYTES} bytes to stdout"
                )
                outcome = stop_outcome(stop_container(spec.docker_context, spec.run_id, process))
                raise SystemExit(f"run {spec.run_id} {limit} and {outcome}") from None
        except Terminated:
            stop_container(spec.docker_context, spec.run_id, process)
            raise
        if process.returncode != 0:
            if kubernetes:
                print(report_lock(args.context, args.docker_context), file=sys.stderr)
            raise SystemExit(process.returncode)
        result = read_result(stdout, spec.run_id)
        if held_tag is not None:
            run_tags.insert(0, held_tag)
            held_tag = None
        write_result(spec.out, result)
        print(f"run {spec.run_id}: wrote {spec.out}")
        if result["status"] != "ok":
            raise SystemExit(
                f"run {spec.run_id} failed {len(result['failures'])} checks, listed under failures in {spec.out}"
            )

    finally:
        with sigterm_ignored():
            if held_tag is not None and held_tag not in run_tags:
                print(
                    f"keeping image tag {held_tag}: the run did not complete with exit 0, so its cluster may use it",
                    file=sys.stderr,
                )
            remove_tags(args.docker_context, run_tags)


if __name__ == "__main__":
    main()
