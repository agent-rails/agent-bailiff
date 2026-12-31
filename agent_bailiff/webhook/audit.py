from __future__ import annotations

import copy
import functools
import hashlib
import heapq
import itertools
import json
import math
import random
import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, NamedTuple, TypeVar

from agent_bailiff.effector.drift import MAX_PAGES, AuditTransport
from agent_bailiff.effector.kubernetes import (
    TIMEOUT_SECONDS,
    DeadlinePassed,
    KubernetesUnavailable,
    Throttled,
    expired,
    token_times,
)
from agent_bailiff.webhook.guard import (
    CONTROLLERS,
    NAMESPACE_GUARD,
    REGISTRATION_GUARD,
    guard_policies,
)

NAME = "bailiff-release-webhook"
CONTAINER_DEFAULTS = {
    "terminationMessagePath": "/dev/termination-log",
    "terminationMessagePolicy": "File",
}
POD_DEFAULTS = {
    "dnsPolicy": "ClusterFirst",
    "enableServiceLinks": True,
    "preemptionPolicy": "PreemptLowerPriority",
    "restartPolicy": "Always",
    "schedulerName": "default-scheduler",
    "serviceAccountName": "default",
    "terminationGracePeriodSeconds": 30,
}
DEPLOYMENT_DEFAULTS = {"progressDeadlineSeconds": 600, "revisionHistoryLimit": 10}
PROBE_DEFAULTS = {"failureThreshold": 3, "periodSeconds": 10, "successThreshold": 1, "timeoutSeconds": 1}
PORT_DEFAULTS = {"protocol": "TCP"}
SCHEDULED_TOLERATIONS = [
    {"effect": "NoExecute", "key": "node.kubernetes.io/not-ready", "operator": "Exists", "tolerationSeconds": 300},
    {"effect": "NoExecute", "key": "node.kubernetes.io/unreachable", "operator": "Exists", "tolerationSeconds": 300},
]
REQUIRED_KINDS = (
    "ConfigMap",
    "Deployment",
    "PodDisruptionBudget",
    "Service",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
    "ValidatingAdmissionPolicyBinding",
    "ValidatingWebhookConfiguration",
)
POLICY_KINDS = ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")
WRITE_VERBS = ("create", "update", "patch", "delete", "deletecollection")
WEBHOOK_NAMESPACE = "<webhook>"
CONSTRAINED = "authentication.k8s.io"
NODE_VERBS = ("impersonate:arbitrary-node", "impersonate:associated-node")
SERVICE_ACCOUNT = "system:serviceaccount:"
REVIEW_WORKERS = 8
DEADLINE_SECONDS = 300.0
TOKEN_SKEW_SECONDS = 5
THROTTLE_RETRIES = 5
TOTAL_THROTTLE_RETRIES = 100
MAX_LIST_OBJECTS = 25_000
MAX_INVENTORY_OBJECTS = 50_000
MAX_SLICE_BYTES = 1 << 20
MAX_BOUND_GROUPS = 5_000
MAX_CONTINUE_LENGTH = 4096
MAX_ENDPOINTS = 100
MAX_FINDINGS = 100
REDACTED_FRAGMENT = 8
PERCENT_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
NODE_NAME_MAX_LENGTH = 253
LONG_NODE_NAME = f"webhook audit API returned a node name longer than {NODE_NAME_MAX_LENGTH} characters"
GROUP_NAME_MAX_LENGTH = 1024
REVIEW_BATCH = 500
RETRY_BASE_SECONDS = 0.5
RETRY_MAX_SECONDS = 8.0
RETRY_AFTER_MAX_SECONDS = 30.0
NODES_PATH = "/api/v1/nodes?limit=500"
BINDING_PATHS = (
    "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=500",
    "/apis/rbac.authorization.k8s.io/v1/rolebindings?limit=500",
)
BINDING_KINDS = ("cluster role binding", "role binding")
FIELD_LIMIT = 253
PATH_LIMIT = 512
REVIEWED_GROUPS = (None, "system:nodes", "system:masters")
METADATA_LIST = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json"
POD_NAME = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")
POD_NAME_MAX_LENGTH = 253
NODE_RBAC = "grant the audit account list on nodes with agent-bailiff effector manifests, then rerun audit"
BINDING_RBAC = "grant the audit account list on role bindings with agent-bailiff effector manifests, then rerun audit"
SLICE_RBAC = (
    "grant the audit account list on EndpointSlices with agent-bailiff effector manifests --webhook-namespace, "
    "then rerun audit"
)
Review = tuple[str, str, str | None, str | None, str | None, tuple[str, ...]]
Kept = TypeVar("Kept")


def _impersonation(identity: str) -> tuple[Review, Review]:
    if identity.startswith(SERVICE_ACCOUNT):
        namespace, account = identity.removeprefix(SERVICE_ACCOUNT).split(":", 1)
        return (
            ("", "serviceaccounts", None, namespace, account, ("impersonate",)),
            (CONSTRAINED, "serviceaccounts", None, namespace, account, ("impersonate:serviceaccount",)),
        )
    return (
        ("", "users", None, None, identity, ("impersonate",)),
        (CONSTRAINED, "users", None, None, identity, ("impersonate:user-info",)),
    )


def _proxy_names(name: str, ports: Sequence[str]) -> list[str]:
    forms = ("", *ports)
    return [
        name,
        *(f"{name}:{port}" for port in forms),
        *(f"{scheme}:{name}:{port}" for scheme in ("", "http", "https") for port in forms),
    ]


def _ports(ports: Sequence[Mapping[str, Any]], number: str) -> list[str]:
    return sorted({str(port[key]) for port in ports for key in (number, "name") if key in port})


PROTECTED_REVIEWS: tuple[Review, ...] = (
    ("admissionregistration.k8s.io", "validatingwebhookconfigurations", None, None, NAME, WRITE_VERBS),
    ("", "namespaces", None, None, "<namespace>", WRITE_VERBS),
    ("apps", "deployments", None, WEBHOOK_NAMESPACE, NAME, WRITE_VERBS),
    ("apps", "deployments", "scale", WEBHOOK_NAMESPACE, NAME, ("update", "patch")),
    ("policy", "poddisruptionbudgets", None, WEBHOOK_NAMESPACE, NAME, WRITE_VERBS),
    ("", "services", None, WEBHOOK_NAMESPACE, NAME, WRITE_VERBS),
    ("", "configmaps", None, WEBHOOK_NAMESPACE, NAME + "-pins", WRITE_VERBS),
    ("", "secrets", None, WEBHOOK_NAMESPACE, NAME + "-tls", WRITE_VERBS + ("get", "list", "watch")),
    ("", "pods", None, WEBHOOK_NAMESPACE, None, ("create", "update", "patch")),
    ("", "pods", "status", WEBHOOK_NAMESPACE, None, ("update", "patch")),
    ("", "pods", "portforward", WEBHOOK_NAMESPACE, None, ("create", "get")),
    ("", "pods", "proxy", WEBHOOK_NAMESPACE, None, ("create", "get")),
    ("", "serviceaccounts", "token", WEBHOOK_NAMESPACE, None, ("create",)),
    ("apps", "replicasets", None, WEBHOOK_NAMESPACE, None, ("create", "update", "patch")),
    ("apps", "statefulsets", None, WEBHOOK_NAMESPACE, None, ("create",)),
    ("apps", "daemonsets", None, WEBHOOK_NAMESPACE, None, ("create",)),
    ("batch", "jobs", None, WEBHOOK_NAMESPACE, None, ("create",)),
    ("batch", "cronjobs", None, WEBHOOK_NAMESPACE, None, ("create",)),
    ("", "replicationcontrollers", None, WEBHOOK_NAMESPACE, None, ("create",)),
    ("rbac.authorization.k8s.io", "roles", None, WEBHOOK_NAMESPACE, None, ("create", "update", "patch")),
    ("rbac.authorization.k8s.io", "rolebindings", None, WEBHOOK_NAMESPACE, None, ("create", "update", "patch")),
    ("", "pods", "exec", WEBHOOK_NAMESPACE, None, ("create", "get")),
    ("", "nodes", "proxy", None, None, ("create", "get")),
    ("", "pods", "attach", WEBHOOK_NAMESPACE, None, ("create", "get")),
    ("", "pods", "ephemeralcontainers", WEBHOOK_NAMESPACE, None, ("update", "patch")),
    ("discovery.k8s.io", "endpointslices", None, WEBHOOK_NAMESPACE, None, ("create", "update", "patch")),
    ("", "endpoints", None, WEBHOOK_NAMESPACE, None, ("create", "update", "patch")),
    ("admissionregistration.k8s.io", "mutatingwebhookconfigurations", None, None, None, ("create", "update", "patch")),
    ("admissionregistration.k8s.io", "mutatingadmissionpolicies", None, None, None, ("create", "update", "patch")),
    (
        "admissionregistration.k8s.io",
        "mutatingadmissionpolicybindings",
        None,
        None,
        None,
        ("create", "update", "patch"),
    ),
    *(
        ("admissionregistration.k8s.io", resource, None, None, guard, WRITE_VERBS)
        for resource in ("validatingadmissionpolicies", "validatingadmissionpolicybindings")
        for guard in (NAMESPACE_GUARD, REGISTRATION_GUARD)
    ),
    ("", "serviceaccounts", None, "kube-system", None, ("create",)),
    ("", "serviceaccounts", "token", "kube-system", None, ("create",)),
    ("", "pods", None, "kube-system", None, ("create",)),
    ("", "secrets", None, "kube-system", None, ("get", "list", "watch")),
    *(review for user in CONTROLLERS for review in _impersonation(user)),
    ("", "users", None, None, None, ("impersonate",)),
    (CONSTRAINED, "users", None, None, None, ("impersonate:user-info",)),
    (CONSTRAINED, "nodes", None, None, None, NODE_VERBS),
    *(
        review
        for group in REVIEWED_GROUPS
        for review in (
            ("", "groups", None, None, group, ("impersonate",)),
            (CONSTRAINED, "groups", None, None, group, ("impersonate:user-info",)),
        )
    ),
    ("certificates.k8s.io", "certificatesigningrequests", "approval", None, None, ("update", "patch")),
    ("certificates.k8s.io", "signers", None, None, "kubernetes.io/kube-apiserver-client-kubelet", ("approve",)),
)


def _contains(expected: object, actual: object) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and _contains(value, actual[key]) for key, value in expected.items()
        )
    if isinstance(expected, list):
        return (
            isinstance(actual, list)
            and len(expected) == len(actual)
            and all(_contains(left, right) for left, right in zip(expected, actual, strict=True))
        )
    return expected == actual


def _security_drift(kind: str, expected: Mapping[str, Any], actual: Mapping[str, Any]) -> bool:
    if kind == "ValidatingWebhookConfiguration":
        # Extra selectors, rules or conditions can silently take bailiff writes
        # out of the webhook's scope, so this list must match exactly.
        expected_webhooks = copy.deepcopy(expected.get("webhooks"))
        actual_webhooks = copy.deepcopy(actual.get("webhooks"))
        if not isinstance(expected_webhooks, list) or not isinstance(actual_webhooks, list):
            return True
        # Kubernetes defaults omitted selectors to empty objects on create.
        for expected_webhook, actual_webhook in zip(expected_webhooks, actual_webhooks, strict=False):
            if not isinstance(expected_webhook, dict) or not isinstance(actual_webhook, dict):
                return True
            for selector in ("namespaceSelector", "objectSelector"):
                if selector not in expected_webhook and actual_webhook.get(selector) == {}:
                    actual_webhook.pop(selector)
        return expected_webhooks != actual_webhooks
    if kind in POLICY_KINDS:
        return bool(expected["spec"] != actual.get("spec"))
    if kind == "ConfigMap":
        return expected.get("data") != actual.get("data")
    if kind == "Service":
        spec = actual.get("spec")
        if not isinstance(spec, dict):
            return True
        return (
            spec.get("selector") != expected["spec"]["selector"]
            or spec.get("type", "ClusterIP") != "ClusterIP"
            or bool(spec.get("externalIPs"))
            or bool(spec.get("externalName"))
            or bool(spec.get("loadBalancerClass"))
            or spec.get("publishNotReadyAddresses", False) is not False
        )
    if kind != "Deployment":
        return False
    expected_spec = expected.get("spec")
    actual_spec = actual.get("spec")
    if not isinstance(expected_spec, dict) or not isinstance(actual_spec, dict):
        return True
    if any(key not in expected_spec and value != DEPLOYMENT_DEFAULTS.get(key) for key, value in actual_spec.items()):
        return True
    expected_template = expected_spec.get("template")
    actual_template = actual_spec.get("template")
    if not isinstance(expected_template, dict) or not isinstance(actual_template, dict):
        return True
    expected_pod = expected_template.get("spec")
    actual_pod = actual_template.get("spec")
    if not isinstance(expected_pod, dict) or not isinstance(actual_pod, dict):
        return True
    return _pod_spec_drift(expected_pod, actual_pod)


def _without_defaults(
    actual: Mapping[str, Any], expected: Mapping[str, Any], defaults: Mapping[str, Any]
) -> dict[str, Any]:
    return {key: value for key, value in actual.items() if key in expected or value != defaults.get(key)}


def _normalized_container(actual: Mapping[str, Any], expected: Mapping[str, Any]) -> dict[str, Any]:
    container = _without_defaults(copy.deepcopy(dict(actual)), expected, CONTAINER_DEFAULTS)
    for probe in ("readinessProbe", "livenessProbe", "startupProbe"):
        if isinstance(container.get(probe), dict) and isinstance(expected.get(probe), dict):
            container[probe] = _without_defaults(container[probe], expected[probe], PROBE_DEFAULTS)
    ports = container.get("ports")
    expected_ports = expected.get("ports")
    if isinstance(ports, list) and isinstance(expected_ports, list) and len(ports) == len(expected_ports):
        container["ports"] = [
            _without_defaults(port, expected_port, PORT_DEFAULTS) if isinstance(port, dict) else port
            for port, expected_port in zip(ports, expected_ports, strict=True)
        ]
    return container


def _pod_spec_drift(expected_pod: Mapping[str, Any], actual_pod: Mapping[str, Any]) -> bool:
    pod = _without_defaults(copy.deepcopy(dict(actual_pod)), expected_pod, POD_DEFAULTS)
    expected_containers = expected_pod.get("containers")
    containers = pod.get("containers")
    if not isinstance(expected_containers, list) or not isinstance(containers, list):
        return True
    if len(expected_containers) != len(containers):
        return True
    if not all(isinstance(container, dict) for container in containers):
        return True
    pod["containers"] = [
        _normalized_container(container, expected_container)
        for container, expected_container in zip(containers, expected_containers, strict=True)
    ]
    expected_volumes = expected_pod.get("volumes")
    volumes = pod.get("volumes")
    if not isinstance(expected_volumes, list) or not isinstance(volumes, list):
        return True
    if len(expected_volumes) != len(volumes) or not all(isinstance(volume, dict) for volume in volumes):
        return True
    for expected_volume, volume in zip(expected_volumes, volumes, strict=True):
        for source in ("configMap", "secret"):
            expected_source = expected_volume.get(source)
            actual_source = volume.get(source)
            if (
                isinstance(expected_source, dict)
                and isinstance(actual_source, dict)
                and "defaultMode" not in expected_source
                and actual_source.get("defaultMode") == 420
            ):
                actual_source.pop("defaultMode")
    return pod != expected_pod


def _unscheduled_pod_spec(spec: Mapping[str, Any]) -> dict[str, Any] | None:
    unscheduled = dict(spec)
    if not isinstance(unscheduled.pop("nodeName", ""), str):
        return None
    if unscheduled.pop("priority", 0) != 0:
        return None
    if unscheduled.pop("serviceAccount", spec.get("serviceAccountName")) != spec.get("serviceAccountName"):
        return None
    if unscheduled.pop("tolerations", SCHEDULED_TOLERATIONS) != SCHEDULED_TOLERATIONS:
        return None
    pull_secrets = unscheduled.pop("imagePullSecrets", [])
    if not isinstance(pull_secrets, list) or not all(
        isinstance(secret, dict) and set(secret) == {"name"} and isinstance(secret["name"], str)
        for secret in pull_secrets
    ):
        return None
    return unscheduled


def _pod_ips(pod: Mapping[str, Any]) -> set[str] | None:
    status = pod.get("status")
    entries = status.get("podIPs") if isinstance(status, dict) else None
    if entries is None:
        return set()
    if not isinstance(entries, list) or not all(
        isinstance(entry, dict) and isinstance(entry.get("ip"), str) for entry in entries
    ):
        return None
    return {entry["ip"] for entry in entries}


class PodFacts(NamedTuple):
    matches_template: bool
    ips: set[str]
    node: object


def _is_webhook_pod(pod: Mapping[str, Any], template: Mapping[str, Any]) -> bool:
    metadata = pod.get("metadata")
    spec = pod.get("spec")
    status = pod.get("status")
    if not isinstance(metadata, dict) or not isinstance(spec, dict) or not isinstance(status, dict):
        return False
    if not _contains(template["metadata"]["labels"], metadata.get("labels")):
        return False
    unscheduled = _unscheduled_pod_spec(spec)
    expected = template["spec"]
    return unscheduled is not None and not _pod_spec_drift(expected, unscheduled)


def _guard_specs(items: Sequence[Mapping[str, Any]]) -> dict[tuple[str, str], Any]:
    return {(item["kind"], item["metadata"]["name"]): item["spec"] for item in items if item["kind"] in POLICY_KINDS}


def _deployers(manifests: Mapping[str, Any], namespace: str) -> list[str]:
    guards = _guard_specs(manifests["items"])
    prefix = "variables.user in "
    validations = guards.get(("ValidatingAdmissionPolicy", REGISTRATION_GUARD), {}).get("validations") or [{}]
    expression = validations[0].get("expression", "")
    actions = guards.get(("ValidatingAdmissionPolicyBinding", REGISTRATION_GUARD), {}).get("validationActions")
    deployers: list[str] = []
    generated: list[dict[str, Any]] = []
    if expression.startswith(prefix):
        try:
            deployers = json.loads(expression.removeprefix(prefix))
            generated = guard_policies(namespace, NAME, deployers, actions == ["Deny"])
        except (ValueError, TypeError):
            generated = []
    if not generated or guards != _guard_specs(generated):
        raise ValueError(
            "webhook guards differ from the generated guards; render the manifests again, then rerun audit"
        )
    return deployers


def _path(item: Mapping[str, Any]) -> str:
    kind = item["kind"]
    name = item["metadata"]["name"]
    namespace = item["metadata"].get("namespace")
    if kind == "ValidatingWebhookConfiguration":
        return f"/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/{name}"
    if kind in POLICY_KINDS:
        plural = (
            "validatingadmissionpolicies"
            if kind == "ValidatingAdmissionPolicy"
            else "validatingadmissionpolicybindings"
        )
        return f"/apis/admissionregistration.k8s.io/v1/{plural}/{name}"
    prefix = f"/namespaces/{namespace}"
    if kind == "Deployment":
        return f"/apis/apps/v1{prefix}/deployments/{name}"
    if kind == "PodDisruptionBudget":
        return f"/apis/policy/v1{prefix}/poddisruptionbudgets/{name}"
    if kind in {"ConfigMap", "Service"}:
        return f"/api/v1{prefix}/{kind.lower()}s/{name}"
    raise ValueError(f"unexpected webhook object kind {kind}")


class ReviewNotStarted(Exception):
    pass


class AuditIncomplete(Exception):
    def __init__(self, message: str, findings: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.findings = list(findings)


class AuditDeadlineExceeded(AuditIncomplete):
    pass


class RequestRefused(RuntimeError):
    def __init__(self, status: int, shown: str) -> None:
        super().__init__(f"webhook audit API returned {status} for {shown}")
        self.status = status


class ThrottleExhausted(RuntimeError):
    pass


class TokenExpired(RuntimeError):
    pass


class PageFailed(RuntimeError):
    def __init__(self, failure: RuntimeError) -> None:
        super().__init__(str(failure))
        self.failure = failure

    def remedy(self, grant: str) -> str | None:
        if isinstance(self.failure, ThrottleExhausted | TokenExpired):
            return None
        if isinstance(self.failure, RequestRefused) and self.failure.status == 403:
            return grant
        return "rerun audit"


def _incomplete(inventory: str, problem: object, remedy: str | None = "rerun audit") -> AuditIncomplete:
    message = f"webhook audit incomplete, cannot read the {inventory} list: {problem}"
    return AuditIncomplete(f"{message}; {remedy}" if remedy else message)


def _percent_decoded(text: str) -> tuple[str, Sequence[int]]:
    if "%" not in text:
        return text, range(len(text) + 1)
    characters: list[str] = []
    starts: list[int] = []
    index = 0
    while index < len(text):
        escape = PERCENT_ESCAPE.match(text, index)
        code = int(escape[1], 16) if escape else 0x80
        characters.append(chr(code) if code < 0x80 else text[index])
        starts.append(index)
        index += 3 if code < 0x80 else 1
    starts.append(index)
    return "".join(characters), starts


def _occurrences(text: str, needle: str) -> Iterator[tuple[int, int]]:
    start = text.find(needle)
    while start != -1:
        yield start, start + len(needle)
        start = text.find(needle, start + 1)


def _merged(runs: Iterable[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    begin, end = 0, -1
    for start, stop in runs:
        if start > end:
            if end >= 0:
                yield begin, end
            begin = start
        end = max(end, stop)
    if end >= 0:
        yield begin, end


def _capped(groups: Sequence[Sequence[str]], limit: int) -> tuple[list[str], int]:
    quotas = [0] * len(groups)
    for _ in range(limit):
        open_groups = [index for index, group in enumerate(groups) if quotas[index] < len(group)]
        if not open_groups:
            break
        quotas[min(open_groups, key=quotas.__getitem__)] += 1
    kept = [problem for group, quota in zip(groups, quotas, strict=True) for problem in group[:quota]]
    return kept, sum(len(group) for group in groups) - len(kept)


def _review_failure(failure: BaseException) -> BaseException:
    if isinstance(failure, RuntimeError):
        return AuditIncomplete(f"webhook audit incomplete, an access review failed: {failure}")
    return failure


def _escape_character(character: str) -> str:
    code = ord(character)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _escaped(text: str) -> str:
    text = text.replace("\\", "\\\\")
    return "".join(character if character.isprintable() else _escape_character(character) for character in text)


def _whole(item: Any) -> Any:
    return item


def _node_name(node: Mapping[str, Any]) -> str:
    metadata = node.get("metadata")
    name = metadata.get("name") if isinstance(metadata, dict) else None
    if not isinstance(name, str) or not name:
        raise ValueError("webhook audit API returned a node without a name")
    if len(name) > NODE_NAME_MAX_LENGTH:
        raise ValueError(LONG_NODE_NAME)
    return name


def _binding_groups(kind: str, binding: Mapping[str, Any]) -> list[str]:
    subjects = binding.get("subjects", [])
    if not isinstance(subjects, list) or not all(isinstance(subject, dict) for subject in subjects):
        raise ValueError(f"webhook audit API returned a {kind} with invalid subjects")
    names: list[str] = []
    for subject in subjects:
        if subject.get("kind") != "Group":
            continue
        name = subject.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("webhook audit API returned a group subject without a name")
        if len(name) > GROUP_NAME_MAX_LENGTH:
            raise ValueError(
                f"webhook audit API returned a group subject name longer than {GROUP_NAME_MAX_LENGTH} characters"
            )
        names.append(name)
    return names


def _retry_delay(attempt: int, retry_after: float | None, path: str) -> float:
    if retry_after is None:
        return random.uniform(0, min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * 2**attempt))
    if retry_after > RETRY_AFTER_MAX_SECONDS:
        raise RuntimeError(
            f"webhook audit API asked for {retry_after:.0f} seconds before a retry of {path}, more than the "
            f"{RETRY_AFTER_MAX_SECONDS:.0f} the audit waits; rerun audit after that time"
        )
    return retry_after + random.uniform(0, RETRY_BASE_SECONDS)


class WebhookAudit:
    def __init__(
        self,
        transport: AuditTransport,
        token: str,
        manifests: Mapping[str, Any],
        effector_namespace: str,
        effector_account: str,
        synthetic_users: Sequence[str],
        tenant_namespaces: Sequence[str],
        review_workers: int = REVIEW_WORKERS,
        deadline: float = DEADLINE_SECONDS,
        clock: Callable[[], float] = lambda: time.time(),
    ) -> None:
        times = token_times(token)
        if times is None:
            raise ValueError("the webhook audit token must be a service account token with iat and exp claims")
        self._expires = times[1]
        self._transport = transport
        self._clock = clock
        self._token = token
        self._fragments = {
            token[start : start + REDACTED_FRAGMENT] for start in range(len(token) - REDACTED_FRAGMENT + 1)
        }
        self._short_secrets = {part for part in (token, *token.split(".")) if 0 < len(part) < REDACTED_FRAGMENT}
        self._manifests = manifests
        self._namespace = effector_namespace
        self._account = effector_account
        self._users = synthetic_users
        self._tenant_namespaces = tenant_namespaces
        if isinstance(review_workers, bool) or not isinstance(review_workers, int) or review_workers < 1:
            raise ValueError("review_workers must be a positive integer")
        if (
            isinstance(deadline, bool)
            or not isinstance(deadline, (int, float))
            or not math.isfinite(deadline)
            or deadline <= 0
        ):
            raise ValueError("deadline must be a positive number of seconds")
        self._review_workers = review_workers
        self._deadline_seconds = deadline
        self._limit: float = deadline
        self._deadline = math.inf
        if sorted(item["kind"] for item in manifests["items"]) != list(REQUIRED_KINDS):
            raise ValueError(
                "audit needs the full webhook manifest set; render it without --phase in Audit mode "
                "or with --enforce --phase target, never a prepare or register phase"
            )
        namespaces = {item["metadata"].get("namespace") for item in manifests["items"]} - {None}
        if len(namespaces) != 1:
            raise ValueError("webhook manifests must place every namespaced object in one namespace")
        self._webhook_namespace = namespaces.pop()
        self._deployers = _deployers(manifests, self._webhook_namespace)
        self._nodes: set[str] = set()
        self._groups: set[str] = set()
        self._serving_pods: set[str] = set()
        self._access: list[str] = []
        self._objects: list[str] = []
        self._serving: list[str] = []
        self._omitted = 0
        self._objects_read = 0
        self._retries_used = 0
        self._retry_lock = threading.Lock()
        items = manifests["items"]
        service = next(item for item in items if item["kind"] == "Service")
        deployment = next(item for item in items if item["kind"] == "Deployment")
        containers = deployment["spec"]["template"]["spec"]["containers"]
        self._service_ports = _ports(service["spec"]["ports"], "port")
        self._pod_ports = _ports(
            [port for container in containers for port in container.get("ports", [])], "containerPort"
        )

    def _field(self, value: object, limit: int = FIELD_LIMIT) -> str:
        text = self._redact(str(value))
        if len(text) <= limit:
            return text
        return f"{text[:limit]}...[cut {len(text) - limit} more characters]"

    def _shown_path(self, path: str) -> str:
        base, separator, _ = path.partition("&continue=")
        shown = self._field(base, PATH_LIMIT)
        return f"{shown} (next page)" if separator else shown

    def _malformed_slice(self, endpoint_slice: object) -> str | None:
        if not isinstance(endpoint_slice, dict):
            return "an EndpointSlice that is not an object"
        metadata = endpoint_slice.get("metadata", {})
        if not isinstance(metadata, dict):
            return "an EndpointSlice whose metadata is not an object"
        name = metadata.get("name", "<unnamed>")
        if not isinstance(name, str):
            return "an EndpointSlice whose name is not a string"
        shown = self._field(name)
        endpoints = endpoint_slice.get("endpoints") or []
        if not isinstance(endpoints, list):
            return f"EndpointSlice {shown} whose endpoints are not a list"
        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                return f"EndpointSlice {shown} with an endpoint that is not an object"
            addresses = endpoint.get("addresses") or []
            if not isinstance(addresses, list) or not all(isinstance(address, str) for address in addresses):
                return f"EndpointSlice {shown} with endpoint addresses that are not a list of strings"
            if not isinstance(endpoint.get("conditions") or {}, dict):
                return f"EndpointSlice {shown} with endpoint conditions that are not an object"
            if not isinstance(endpoint.get("targetRef") or {}, dict):
                return f"EndpointSlice {shown} with an endpoint targetRef that is not an object"
        return None

    def _request(
        self,
        method: str,
        path: str,
        body: object | None = None,
        stop: threading.Event | None = None,
        accept: str = "application/json",
    ) -> dict[str, Any]:
        return self._parsed(self._response(method, path, body, stop, accept), path)

    def _response(
        self,
        method: str,
        path: str,
        body: object | None = None,
        stop: threading.Event | None = None,
        accept: str = "application/json",
    ) -> bytes:
        stop = stop or threading.Event()
        shown = self._shown_path(path)
        headers = {"Authorization": f"Bearer {self._token}", "Accept": accept}
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            headers["Content-Type"] = "application/json"
        for attempt in range(THROTTLE_RETRIES + 1):
            if stop.is_set():
                raise RuntimeError(f"webhook audit stopped before {shown}; the audit has already failed")
            if expired(self._token, self._clock()):
                raise TokenExpired(
                    f"the webhook audit token expired before {method} {shown}; install a fresh token, then rerun audit"
                )
            timeout = min(TIMEOUT_SECONDS, self._remaining())
            try:
                status, response = self._transport.request(
                    method, path, headers, data, timeout=timeout, deadline=self._deadline
                )
            except Throttled as exc:
                if attempt == THROTTLE_RETRIES:
                    raise ThrottleExhausted(
                        f"webhook audit API returned 429 for {shown} after {THROTTLE_RETRIES} retries; "
                        "lower --review-workers, then rerun audit"
                    ) from None
                delay = _retry_delay(attempt, exc.retry_after, shown)
                if delay >= self._remaining():
                    raise self._overrun() from None
                self._spend_retry(shown)
                if stop.wait(delay):
                    raise RuntimeError(
                        f"webhook audit stopped retrying {shown}; the audit has already failed"
                    ) from None
                continue
            except DeadlinePassed:
                raise self._overrun() from None
            except KubernetesUnavailable as exc:
                raise RuntimeError(f"webhook audit request for {shown} failed: {self._field(exc)}") from None
            break
        if status not in (200, 201):
            raise RequestRefused(status, shown)
        return response

    def _parsed(self, response: bytes, path: str) -> dict[str, Any]:
        try:
            result = json.loads(response)
        except (ValueError, RecursionError):
            raise AuditIncomplete(
                "webhook audit incomplete, the API server returned a response that is not JSON for "
                f"{self._shown_path(path)}"
            ) from None
        if not isinstance(result, dict):
            raise RuntimeError("webhook audit API returned a non-object")
        return result

    def _spend_retry(self, shown: str) -> None:
        with self._retry_lock:
            if self._retries_used >= TOTAL_THROTTLE_RETRIES:
                raise ThrottleExhausted(
                    f"webhook audit API returned 429 for {shown} after the audit used its {TOTAL_THROTTLE_RETRIES} "
                    "retries; lower --review-workers, then rerun audit"
                ) from None
            self._retries_used += 1

    def _remaining(self) -> float:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise self._overrun()
        return left

    def _overrun(self) -> AuditDeadlineExceeded:
        if self._limit < self._deadline_seconds:
            return AuditDeadlineExceeded(
                f"webhook audit passed its {max(self._limit, 0):g} s deadline, the token's exp less "
                f"{TOKEN_SKEW_SECONDS} s; install a fresh token, then rerun audit"
            )
        return AuditDeadlineExceeded(
            f"webhook audit passed its {self._deadline_seconds:g} s deadline; "
            "check API server latency, then rerun audit with a longer --deadline"
        )

    def check(self) -> list[str]:
        try:
            self._check()
        except AuditIncomplete as exc:
            raise type(exc)(_escaped(self._redact(str(exc))), self._shown()) from None
        return self._shown()

    def _shown(self) -> list[str]:
        problems, omitted = _capped([self._access, self._objects, self._serving], MAX_FINDINGS)
        omitted += self._omitted
        shown = [_escaped(self._redact(problem)) for problem in problems]
        if omitted:
            shown.append(f"findings: {omitted} more findings not shown; fix the findings above, then rerun audit")
        return shown

    def _redact(self, text: str) -> str:
        decoded, starts = _percent_decoded(text)
        fragments = (
            (start, start + REDACTED_FRAGMENT)
            for start in range(len(decoded) - REDACTED_FRAGMENT + 1)
            if decoded[start : start + REDACTED_FRAGMENT] in self._fragments
        )
        runs = [_merged(fragments), *(_merged(_occurrences(decoded, secret)) for secret in self._short_secrets)]
        shown: list[str] = []
        last = 0
        for begin, end in _merged(heapq.merge(*runs)):
            shown.append(text[last : starts[begin]])
            shown.append("[redacted]")
            last = starts[end]
        shown.append(text[last:])
        return "".join(shown)

    def _check(self) -> None:
        self._access = []
        self._objects = []
        self._serving = []
        self._omitted = 0
        self._limit = min(self._deadline_seconds, self._expires - TOKEN_SKEW_SECONDS - self._clock())
        if self._limit <= 0:
            raise self._overrun()
        self._deadline = time.monotonic() + self._limit
        problems = self._objects
        self._nodes = set()
        self._groups = set()
        self._serving_pods = set()
        self._objects_read = 0
        self._retries_used = 0
        if self._webhook_namespace == self._namespace:
            problems.append(
                f"namespace: webhook namespace {self._webhook_namespace} is also the effector namespace; "
                "move the webhook to a dedicated namespace, then rerun audit"
            )
        if self._webhook_namespace in self._tenant_namespaces:
            problems.append(
                f"namespace: webhook namespace {self._webhook_namespace} is also a tenant namespace; "
                "move the webhook to a dedicated namespace, then rerun audit"
            )
        for item in self._manifests["items"]:
            path = _path(item)
            try:
                live = self._request("GET", path)
            except RuntimeError as exc:
                problems.append(str(exc))
                continue
            if item["kind"] == "Deployment":
                self._serving.extend(self._rollout(live))
                self._serving_endpoints(item["spec"]["template"])
            fields = {key: item[key] for key in ("spec", "data", "webhooks") if key in item}
            if not _contains(fields, live) or _security_drift(item["kind"], item, live):
                problems.append(
                    f"drift: {item['kind']} {item['metadata'].get('namespace', '<cluster>')}/"
                    f"{item['metadata']['name']} differs from generated manifest; restore the generated object "
                    "or move webhook to Audit mode, investigate, then rerun audit"
                )
        self._cluster_nodes()
        self._bound_groups()
        self._access_reviews()

    def _list(
        self,
        path: str,
        kind: str,
        keep: Callable[[Any], Kept],
        accept: str = "application/json",
        objects_only: bool = True,
        max_bytes: float = math.inf,
    ) -> list[Kept]:
        listed: list[Kept] = []
        page_path = path
        received = 0
        tokens: set[bytes] = set()
        for _ in range(MAX_PAGES):
            try:
                response = self._response("GET", page_path, accept=accept)
                received += len(response)
                if received > max_bytes:
                    raise ValueError(f"webhook audit API returned {kind} larger than {max_bytes} bytes")
                page = self._parsed(response, page_path)
            except RuntimeError as exc:
                raise PageFailed(exc) from None
            items = page.get("items")
            metadata = page.get("metadata", {})
            if not isinstance(items, list) or not isinstance(metadata, dict):
                raise ValueError(f"webhook audit API returned {kind} without items")
            if objects_only and not all(isinstance(item, dict) for item in items):
                raise ValueError(f"webhook audit API returned {kind} that are not objects")
            self._objects_read += len(items)
            if len(listed) + len(items) > MAX_LIST_OBJECTS:
                raise ValueError(f"webhook audit API returned {kind} with more than {MAX_LIST_OBJECTS} objects")
            if self._objects_read > MAX_INVENTORY_OBJECTS:
                raise ValueError(
                    f"webhook audit API returned more than {MAX_INVENTORY_OBJECTS} objects across its lists"
                )
            listed.extend(keep(item) for item in items)
            token = metadata.get("continue", "")
            if not isinstance(token, str):
                raise ValueError(f"webhook audit API returned {kind} with an invalid continue token")
            if not token:
                return listed
            if len(token) > MAX_CONTINUE_LENGTH:
                raise ValueError(
                    f"webhook audit API returned {kind} with a continue token longer than {MAX_CONTINUE_LENGTH} "
                    "characters"
                )
            digest = hashlib.sha256(token.encode(errors="surrogatepass")).digest()
            if digest in tokens:
                raise ValueError(f"webhook audit API returned {kind} with a continue token it returned before")
            tokens.add(digest)
            page_path = f"{path}&continue={urllib.parse.quote(token, safe='')}"
        raise ValueError(f"webhook audit API returned {kind} with more than {MAX_PAGES} pages")

    def _cluster_nodes(self) -> None:
        try:
            nodes = self._list(NODES_PATH, "nodes", _node_name, METADATA_LIST)
        except ValueError as exc:
            raise _incomplete("node", exc) from None
        except PageFailed as exc:
            raise _incomplete("node", exc, exc.remedy(NODE_RBAC)) from None
        self._nodes.update(nodes)

    def _bound_groups(self) -> None:
        for kind, path in zip(BINDING_KINDS, BINDING_PATHS, strict=True):
            try:
                self._list(path, f"{kind}s", functools.partial(self._keep_groups, kind))
            except ValueError as exc:
                raise _incomplete(kind, exc) from None
            except PageFailed as exc:
                raise _incomplete(kind, exc, exc.remedy(BINDING_RBAC)) from None

    def _keep_groups(self, kind: str, binding: Mapping[str, Any]) -> None:
        new = set(_binding_groups(kind, binding)) - self._groups
        if len(self._groups) + len(new) > MAX_BOUND_GROUPS:
            raise ValueError(f"webhook audit API returned bindings that name more than {MAX_BOUND_GROUPS} groups")
        self._groups.update(new)

    def _rollout(self, live: Mapping[str, Any]) -> list[str]:
        status = live.get("status")
        spec = live.get("spec")
        metadata = live.get("metadata")
        if not isinstance(status, dict) or not isinstance(spec, dict) or not isinstance(metadata, dict):
            return [
                f"rollout: Deployment {self._webhook_namespace}/{NAME} has no status; wait for it, then rerun audit"
            ]
        replicas = spec.get("replicas")
        counts = [status.get(field) for field in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas")]
        if status.get("observedGeneration") != metadata.get("generation") or any(count != replicas for count in counts):
            return [
                f"rollout: Deployment {self._webhook_namespace}/{NAME} has not converged on the generated template; "
                "wait for rollout status to complete, then rerun audit"
            ]
        return []

    def _serving_endpoints(self, template: Mapping[str, Any]) -> None:
        try:
            slices = self._list(
                f"/apis/discovery.k8s.io/v1/namespaces/{self._webhook_namespace}/endpointslices"
                f"?labelSelector=kubernetes.io%2Fservice-name%3D{NAME}&limit=500",
                "EndpointSlices",
                _whole,
                objects_only=False,
                max_bytes=MAX_SLICE_BYTES,
            )
        except ValueError as exc:
            raise _incomplete("EndpointSlice", exc) from None
        except PageFailed as exc:
            raise _incomplete("EndpointSlice", exc, exc.remedy(SLICE_RBAC)) from None
        checked = [(endpoint_slice, self._malformed_slice(endpoint_slice)) for endpoint_slice in slices]
        total = sum(len(item.get("endpoints") or []) for item, malformed in checked if not malformed)
        problems = self._serving
        if total > MAX_ENDPOINTS:
            problems.append(
                f"endpoint: EndpointSlices of Service {self._webhook_namespace}/{NAME} hold {total} endpoints, "
                f"{total - MAX_ENDPOINTS} more than the {MAX_ENDPOINTS} the audit checks; it checked the first "
                f"{MAX_ENDPOINTS} in list order and no pod past them; delete the endpoints that do not belong, "
                "find who created them, then rerun audit"
            )
        budget = MAX_ENDPOINTS
        pods: dict[str, PodFacts | str] = {}
        ready = 0
        for endpoint_slice, malformed in checked:
            if malformed:
                problems.append(
                    f"endpoint: webhook audit API returned {malformed}; inspect the EndpointSlices of Service "
                    f"{self._webhook_namespace}/{NAME} and the API response that returned them, then rerun audit"
                )
                continue
            slice_name = self._field(endpoint_slice.get("metadata", {}).get("name", "<unnamed>"))
            endpoints = (endpoint_slice.get("endpoints") or [])[:budget]
            budget -= len(endpoints)
            for endpoint in endpoints:
                addresses = endpoint.get("addresses") or []
                reference = endpoint.get("targetRef") or {}
                pod_name = reference.get("name")
                if (
                    reference.get("kind") != "Pod"
                    or reference.get("namespace") != self._webhook_namespace
                    or not isinstance(pod_name, str)
                    or len(pod_name) > POD_NAME_MAX_LENGTH
                    or not POD_NAME.fullmatch(pod_name)
                ):
                    problems.append(
                        f"endpoint: {self._field(addresses)} in EndpointSlice {self._webhook_namespace}/{slice_name} "
                        "does not target a webhook pod; delete the EndpointSlice, find who created it, then rerun audit"
                    )
                    continue
                if pod_name not in pods:
                    pods[pod_name] = self._pod_facts(pod_name, template)
                    if isinstance(pods[pod_name], str):
                        problems.append(str(pods[pod_name]))
                facts = pods[pod_name]
                if isinstance(facts, str):
                    continue
                if not facts.matches_template or not addresses or not set(addresses) <= facts.ips:
                    problems.append(
                        f"endpoint: pod {self._webhook_namespace}/{self._field(pod_name)} serves the webhook Service "
                        "but does not match the generated pod template; delete the pod, find who created it, "
                        "then rerun audit"
                    )
                    continue
                self._serving_pods.add(pod_name)
                node = facts.node
                if isinstance(node, str) and node:
                    if len(node) > NODE_NAME_MAX_LENGTH:
                        raise AuditIncomplete(
                            f"webhook audit incomplete, cannot read the node of Pod {self._webhook_namespace}/"
                            f"{self._field(pod_name)}: {LONG_NODE_NAME}; rerun audit"
                        )
                    self._nodes.add(node)
                if (endpoint.get("conditions") or {}).get("ready") is not False:
                    ready += 1
        if ready == 0 and total <= MAX_ENDPOINTS:
            problems.append(
                f"endpoint: no ready webhook pod serves {self._webhook_namespace}/{NAME}; in Enforce every bailiff "
                "write is denied and in Audit none is checked; fix the rollout, then rerun audit"
            )
        elif ready == 0:
            problems.append(
                f"endpoint: no ready webhook pod among the first {MAX_ENDPOINTS} endpoints checked for "
                f"{self._webhook_namespace}/{NAME}; if none serves it, in Enforce every bailiff write is denied and "
                "in Audit none is checked; delete the endpoints that do not belong, fix the rollout, then rerun audit"
            )

    def _pod_facts(self, pod_name: str, template: Mapping[str, Any]) -> PodFacts | str:
        try:
            pod = self._request("GET", f"/api/v1/namespaces/{self._webhook_namespace}/pods/{pod_name}")
        except RuntimeError as exc:
            return str(exc)
        pod_ips = _pod_ips(pod)
        if pod_ips is None:
            return (
                f"endpoint: webhook audit API returned Pod {self._webhook_namespace}/{self._field(pod_name)} "
                "whose status.podIPs is not a list of objects with a string ip; inspect the Pod and the API "
                "response that returned it, then rerun audit"
            )
        if not _is_webhook_pod(pod, template):
            return PodFacts(False, pod_ips, None)
        return PodFacts(True, pod_ips, pod["spec"].get("nodeName"))

    def _reviews(self) -> list[Review]:
        reviews = list(PROTECTED_REVIEWS)
        reviews.extend(review for deployer in self._deployers for review in _impersonation(deployer))
        reviews.extend(
            ("", "services", "proxy", WEBHOOK_NAMESPACE, name, ("create", "get"))
            for name in _proxy_names(NAME, self._service_ports)
        )
        for pod in sorted(self._serving_pods):
            reviews.extend(
                (group, resource, subresource, namespace, pod, tuple(verb for verb in verbs if verb != "create"))
                if subresource is None
                else (group, resource, subresource, namespace, pod, verbs)
                for group, resource, subresource, namespace, name, verbs in PROTECTED_REVIEWS
                if resource == "pods" and namespace == WEBHOOK_NAMESPACE and name is None and subresource != "proxy"
            )
            reviews.extend(
                ("", "pods", "proxy", WEBHOOK_NAMESPACE, name, ("create", "get"))
                for name in _proxy_names(pod, self._pod_ports)
            )
        for node in sorted(self._nodes):
            reviews.append(("", "users", None, None, f"system:node:{node}", ("impersonate",)))
            reviews.append((CONSTRAINED, "nodes", None, None, node, NODE_VERBS))
        for group in sorted(self._groups - set(REVIEWED_GROUPS)):
            reviews.append(("", "groups", None, None, group, ("impersonate",)))
            reviews.append((CONSTRAINED, "groups", None, None, group, ("impersonate:user-info",)))
        return reviews

    def _access_reviews(self) -> None:
        stop = threading.Event()
        failures: list[BaseException] = []
        executor = ThreadPoolExecutor(max_workers=self._review_workers, thread_name_prefix="webhook-audit-review")
        try:
            for batch in itertools.batched(self._access_requests(), REVIEW_BATCH, strict=False):
                denied = list(
                    executor.map(
                        functools.partial(self._denied, stop=stop, failures=failures),
                        [review for _, review in batch],
                        timeout=self._remaining(),
                    )
                )
                found = [problem for (problem, _), refused in zip(batch, denied, strict=True) if not refused]
                kept = found[: max(MAX_FINDINGS - len(self._access), 0)]
                self._access.extend(kept)
                self._omitted += len(found) - len(kept)
                self._remaining()
        except TimeoutError:
            if failures:
                raise _review_failure(failures[0]) from None
            raise self._overrun() from None
        except Exception:
            if failures:
                raise _review_failure(failures[0]) from None
            raise
        finally:
            stop.set()
            executor.shutdown(wait=False, cancel_futures=True)

    def _denied(self, review: Mapping[str, Any], stop: threading.Event, failures: list[BaseException]) -> bool:
        if failures:
            raise ReviewNotStarted
        try:
            result = self._request("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", review, stop)
        except BaseException as exc:
            failures.append(exc)
            stop.set()
            raise
        status = result.get("status")
        return isinstance(status, dict) and status.get("allowed") is False

    def _access_requests(self) -> Iterator[tuple[str, dict[str, Any]]]:
        effector = f"system:serviceaccount:{self._namespace}:{self._account}"
        for user in [effector, *self._users]:
            groups = (
                ["system:serviceaccounts", f"system:serviceaccounts:{self._namespace}", "system:authenticated"]
                if user == effector
                else ["system:authenticated"]
            )
            for group, resource, subresource, namespace, name, verbs in self._reviews():
                target = self._webhook_namespace if name == "<namespace>" else name
                scope = self._webhook_namespace if namespace == WEBHOOK_NAMESPACE else namespace
                for verb in verbs:
                    attributes = {"group": group, "resource": resource, "verb": verb}
                    if subresource:
                        attributes["subresource"] = subresource
                    if scope:
                        attributes["namespace"] = scope
                    if target is not None and (
                        subresource or verb not in {"create", "deletecollection", "list", "watch"}
                    ):
                        attributes["name"] = target
                    review = {
                        "apiVersion": "authorization.k8s.io/v1",
                        "kind": "SubjectAccessReview",
                        "spec": {"user": user, "groups": groups, "resourceAttributes": attributes},
                    }
                    shown = f"{resource}/{subresource}" if subresource else resource
                    problem = (
                        f"access: {user} may {verb} {shown}/{self._field(target) if target else '*'} "
                        f"in {scope or 'cluster scope'}; "
                        "remove the grant, keep webhook in Enforce only after a clean audit, then rerun audit"
                    )
                    yield problem, review
