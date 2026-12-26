from __future__ import annotations

import copy
import json
import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from agent_bailiff.custodian.release import RELEASE_LIFETIME
from agent_bailiff.effector.catalog import LABEL, RESTART_OP, RESTARTED_AT, OperationCatalog, restarted_at
from agent_bailiff.effector.kubernetes import OP_ID_EXTRA, RELEASE_EXTRA
from agent_bailiff.effector.release import ReleaseCheckConfig, ReleaseRefused, verify_operation
from agent_bailiff.strict_json import parse_strict_json

logger = logging.getLogger(__name__)
MAX_BODY_BYTES = 3 << 20
MAX_SKEW_SECONDS = 2
RESTART_FUTURE_TOLERANCE = RELEASE_LIFETIME + MAX_SKEW_SECONDS
RESTART_INTERVAL_BOUNDS = (RESTART_FUTURE_TOLERANCE, 86400)
RFC3339 = re.compile(
    r"([0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9])(?:\.([0-9]{1,9}))?"
    r"(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
TOO_RECENT = "restart_too_recent"
ANNOTATION_INVALID = "restart_annotation_invalid"
DENIAL_ACTION = (
    "verify the approved operation and release; if unexpected, suspend the task, "
    "revoke the effector token, and investigate Kubernetes audit events"
)
RESTART_EVENTS = {
    TOO_RECENT: (
        "bailiff_restart_too_recent",
        "bailiff_restart_would_be_too_recent",
        "expected after a recent restart; no incident; do not revoke the effector token or suspend the task; "
        "check the rollout before restarting again",
    ),
    ANNOTATION_INVALID: (
        "bailiff_restart_annotation_invalid",
        "bailiff_restart_annotation_would_be_invalid",
        "restartedAt is unreadable, in the future, or not the value the stored restart-op wrote; "
        "if managedFields and Kubernetes audit events show another writer, correct it; "
        "if they show only Bailiff, this op-id was possibly released twice; "
        "check custodian release records and restore history, then issue a new operation",
    ),
}


class MalformedReview(ValueError):
    pass


def _reason_code(reason: str) -> str:
    if reason in RESTART_EVENTS:
        return reason
    if "bailiff.dev/release" in reason or "bailiff.dev/op-id" in reason:
        return "release_identity_mismatch"
    if reason.startswith("release_") or reason.startswith("clearance_"):
        return "invalid_release"
    if reason == "catalog_mismatch":
        return "catalog_mismatch"
    if reason in {"resource_mismatch", "arguments_mismatch", "malformed_arguments"}:
        return "released_arguments_mismatch"
    if "operation tuple" in reason:
        return "operation_not_allowed"
    if "object" in reason or "change" in reason or "identity" in reason:
        return "object_change_mismatch"
    if "extra" in reason or "op-id" in reason:
        return "release_identity_mismatch"
    return "malformed_or_unreleased_operation"


def _map(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise MalformedReview("expected an object")
    return value


def _string(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise MalformedReview("expected a nonempty string")
    return value


def _extra(user: Mapping[str, Any], name: str) -> str:
    extras = _map(user.get("extra"))
    values = extras.get(name)
    if not isinstance(values, list) or len(values) != 1:
        raise MalformedReview(f"missing or duplicate {name}")
    return _string(values[0])


def _restarted_at(value: object) -> datetime:
    match = RFC3339.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise MalformedReview(ANNOTATION_INVALID)
    seconds, fraction, offset = match.groups()
    try:
        return datetime.fromisoformat(seconds + ("." + fraction[:6] if fraction else "") + offset)
    except ValueError:
        raise MalformedReview(ANNOTATION_INVALID) from None


def _gvk(value: object) -> tuple[str, str, str]:
    item = _map(value)
    group = item.get("group", "")
    if not isinstance(group, str):
        raise MalformedReview("kind group must be a string")
    return (
        group,
        _string(item.get("version")),
        _string(item.get("kind")),
    )


def _gvr(value: object) -> tuple[str, str, str]:
    item = _map(value)
    group = item.get("group", "")
    if not isinstance(group, str):
        raise MalformedReview("resource group must be a string")
    return (
        group,
        _string(item.get("version")),
        _string(item.get("resource")),
    )


class Admission:
    def __init__(
        self, config: ReleaseCheckConfig, catalog: OperationCatalog, *, enforce: bool, restart_min_interval: int
    ) -> None:
        if config.skew_seconds > MAX_SKEW_SECONDS:
            raise ValueError(f"webhook clock skew bound must be at most {MAX_SKEW_SECONDS} seconds")
        low, high = RESTART_INTERVAL_BOUNDS
        if type(restart_min_interval) is not int or not low <= restart_min_interval <= high:
            raise ValueError(f"restart_min_interval_seconds must be {low}..{high}")
        self._config = config
        self._catalog = catalog
        self._enforce = enforce
        self._restart_min_interval = timedelta(seconds=restart_min_interval)

    @property
    def enforce(self) -> bool:
        return self._enforce

    def review(self, body: bytes, now: int) -> dict[str, Any]:
        if len(body) > MAX_BODY_BYTES:
            raise MalformedReview("review too large")
        try:
            document = _map(parse_strict_json(body))
            if document.get("apiVersion") != "admission.k8s.io/v1" or document.get("kind") != "AdmissionReview":
                raise MalformedReview("wrong review version")
            request = _map(document.get("request"))
            uid = _string(request.get("uid"))
        except (ValueError, UnicodeDecodeError, TypeError) as exc:
            raise MalformedReview("invalid AdmissionReview") from exc
        try:
            self._verify(request, now)
            reason = None
        except (MalformedReview, ReleaseRefused) as exc:
            reason = str(exc) if isinstance(exc, MalformedReview) else exc.reason
            logger.warning("%s", json.dumps(self._denial_event(request, uid, reason), sort_keys=True))
        allowed = reason is None or not self._enforce
        response: dict[str, Any] = {"uid": uid, "allowed": allowed}
        if not allowed:
            response["status"] = {"code": 403, "message": "released operation required"}
        return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": response}

    def _denial_event(self, request: Mapping[str, Any], uid: str, reason: str) -> dict[str, Any]:
        user_info = request.get("userInfo")
        username = user_info.get("username") if isinstance(user_info, dict) else None
        resource = request.get("resource")
        resource_key = None
        if isinstance(resource, dict):
            resource_key = "/".join(str(resource.get(key, "")) for key in ("group", "version", "resource"))
        operation = request.get("operation")
        namespace = request.get("namespace")
        name = request.get("name")
        subresource = request.get("subResource", "")
        code = _reason_code(reason)
        enforce_event, audit_event, action = RESTART_EVENTS.get(
            code, ("bailiff_admission_denied", "bailiff_admission_would_deny", DENIAL_ACTION)
        )
        return {
            "event": enforce_event if self._enforce else audit_event,
            "reason_code": code,
            "mode": "enforce" if self._enforce else "audit",
            "request_uid": uid,
            "username": username if isinstance(username, str) and len(username) <= 160 else None,
            "operation": operation if isinstance(operation, str) and len(operation) <= 32 else None,
            "resource": resource_key if resource_key is None or len(resource_key) <= 160 else None,
            "subresource": subresource if isinstance(subresource, str) and len(subresource) <= 64 else None,
            "namespace": namespace if isinstance(namespace, str) and len(namespace) <= 63 else None,
            "name": name if isinstance(name, str) and len(name) <= 253 else None,
            "action": action,
        }

    def _verify(self, request: dict[str, Any], now: int) -> None:
        user = _map(request.get("userInfo"))
        username = _string(user.get("username"))
        if not username.startswith("bailiff:"):
            raise MalformedReview("unexpected user")
        token = _extra(user, RELEASE_EXTRA)
        op_id = _extra(user, OP_ID_EXTRA)
        namespace = _string(request.get("namespace"))
        name = _string(request.get("name"))
        operation_type = request.get("operation")
        if not isinstance(operation_type, str):
            raise MalformedReview("operation must be a string")
        if LABEL.fullmatch(namespace) is None or LABEL.fullmatch(name) is None:
            raise MalformedReview("invalid resource name")
        subresource = request.get("subResource")
        if subresource is None:
            subresource = ""
        if not isinstance(subresource, str):
            raise MalformedReview("subresource must be a string")
        key = (operation_type, *_gvr(request.get("resource")), subresource, *_gvk(request.get("kind")))
        operations = {
            ("UPDATE", "apps", "v1", "deployments", "scale", "autoscaling", "v1", "Scale"): "scale_deployment",
            ("UPDATE", "apps", "v1", "deployments", "", "apps", "v1", "Deployment"): "restart_deployment",
        }
        operation_name = operations.get(key)
        if operation_name is None:
            raise MalformedReview("operation tuple not allowed")
        obj = _map(request.get("object"))
        old = _map(request.get("oldObject"))
        api_version, kind = (
            ("autoscaling/v1", "Scale") if operation_name == "scale_deployment" else ("apps/v1", "Deployment")
        )
        if (obj.get("apiVersion"), obj.get("kind")) != (api_version, kind):
            raise MalformedReview("object kind not allowed")
        if (old.get("apiVersion"), old.get("kind")) != (api_version, kind):
            raise MalformedReview("old object kind not allowed")
        for item in (obj, old):
            metadata = _map(item.get("metadata"))
            if metadata.get("namespace") != namespace or metadata.get("name") != name:
                raise MalformedReview("object identity mismatch")
        operation = self._catalog.operation(operation_name)
        if operation is None or operation.call.verb != "patch":
            raise MalformedReview("write operation absent")
        if operation_name == "scale_deployment":
            replicas = _map(obj.get("spec")).get("replicas")
            if isinstance(replicas, bool) or not isinstance(replicas, int):
                raise MalformedReview("replicas must be an integer")
            expected = copy.deepcopy(old)
            _map(expected.get("spec"))["replicas"] = replicas
            if expected != obj:
                raise MalformedReview("unexpected object change")
            arguments = {"namespace": namespace, "name": name, "replicas": replicas}
        else:
            arguments = {"namespace": namespace, "name": name}
        checked = verify_operation(self._config, self._catalog, operation.name, arguments, token, now)
        if username != f"bailiff:{checked.release.tenant}:{operation.identity}" or op_id != checked.release.op_id:
            raise MalformedReview("release identity mismatch")
        if operation_name == "restart_deployment":
            self._verify_restart_change(old, obj, checked.release.iat, checked.release.op_id)
            self._verify_recent_restart(old, checked.release.iat, checked.release.op_id)

    def _verify_recent_restart(self, old: dict[str, Any], issued_at: int, op_id: str) -> None:
        annotations = _map(_map(_map(old.get("spec")).get("template")).get("metadata")).get("annotations", {})
        value = annotations.get(RESTARTED_AT)
        if annotations.get(RESTART_OP) == op_id:
            if value != restarted_at(issued_at):
                raise MalformedReview(ANNOTATION_INVALID)
            return
        if value is None:
            return
        age = datetime.fromtimestamp(issued_at, UTC) - _restarted_at(value)
        if -age > timedelta(seconds=RESTART_FUTURE_TOLERANCE):
            raise MalformedReview(ANNOTATION_INVALID)
        if age < self._restart_min_interval:
            raise MalformedReview(TOO_RECENT)

    @staticmethod
    def _verify_restart_change(old: dict[str, Any], obj: dict[str, Any], issued_at: int, op_id: str) -> None:
        expected = copy.deepcopy(old)
        actual = copy.deepcopy(obj)
        for item in (expected, actual):
            metadata = _map(item.get("metadata"))
            for field in ("resourceVersion", "generation", "managedFields"):
                metadata.pop(field, None)
        template = _map(_map(_map(expected.get("spec")).get("template")).get("metadata"))
        annotations = template.get("annotations", {})
        if not isinstance(annotations, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in annotations.items()
        ):
            raise MalformedReview("template annotations must be an object of strings")
        annotations = copy.deepcopy(annotations)
        annotations[RESTARTED_AT] = restarted_at(issued_at)
        annotations[RESTART_OP] = op_id
        template["annotations"] = annotations
        if expected != actual:
            raise MalformedReview("restart changed fields outside its released annotations")
