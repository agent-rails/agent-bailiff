"""Drafts a route table from an upstream's tools/list. Tool names are untrusted upstream input, so each becomes a
concrete scope id or is rejected; resources are left empty for the owner to fill, never guessed. Arguments the
upstream annotates with x-mcp-header become schema arguments and a headers map, which the owner reviews too."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_warrant.scope import validate_entry

from agent_bailiff.effector.catalog import ARGUMENT_NAME, CATALOG_TOOL_PREFIX
from agent_bailiff.routes import PARAM_HEADER_NAME

GENERATED_MODE = 0o644
MAX_TOOLS_BYTES = 4 * 1024 * 1024
DUPLICATE = "the upstream lists this name more than once"
HEADER_ANNOTATION = "x-mcp-header"
NESTED_ANNOTATION = f"nested {HEADER_ANNOTATION} is unsupported"


@dataclass(frozen=True)
class Rejected:
    name: str
    reason: str


@dataclass(frozen=True)
class DraftedHeaders:
    schema: list[dict[str, str]]
    headers: dict[str, str]


def draft_param_headers(input_schema: object) -> DraftedHeaders | str:
    if not isinstance(input_schema, dict):
        return DraftedHeaders([], {})
    properties = input_schema.get("properties", {})
    if not isinstance(properties, dict):
        return NESTED_ANNOTATION if has_annotation(properties) else DraftedHeaders([], {})
    if any(has_annotation(value) for key, value in input_schema.items() if key != "properties"):
        return NESTED_ANNOTATION
    required = input_schema.get("required", [])
    headers: dict[str, str] = {}
    for argument, prop in properties.items():
        if not isinstance(prop, dict):
            if has_annotation(prop):
                return NESTED_ANNOTATION
            continue
        if any(has_annotation(value) for key, value in prop.items() if key != HEADER_ANNOTATION):
            return NESTED_ANNOTATION
        if HEADER_ANNOTATION not in prop:
            continue
        problem = annotation_problem(argument, prop, required)
        if problem:
            return f"argument {argument!r:.80}: {problem}"
        headers[argument] = prop[HEADER_ANNOTATION]
    folded = [header.lower() for header in headers.values()]
    if len(set(folded)) != len(folded):
        return "two annotated arguments name the same header, ignoring case"
    schema = [{"name": argument, "kind": "identifier"} for argument in sorted(headers)]
    return DraftedHeaders(schema, dict(sorted(headers.items())))


def annotation_problem(argument: str, prop: dict[str, Any], required: object) -> str | None:
    header = prop[HEADER_ANNOTATION]
    if not isinstance(header, str) or not PARAM_HEADER_NAME.fullmatch(header):
        return f"the header name {header!r:.80} does not match {PARAM_HEADER_NAME.pattern}"
    if not ARGUMENT_NAME.fullmatch(argument):
        return f"the argument name is not a resource placeholder name {ARGUMENT_NAME.pattern}"
    if prop.get("type") != "string":
        return "an annotated argument that is not a string cannot be routed"
    if not isinstance(required, list) or argument not in required:
        return "an annotated argument that is optional cannot be routed"
    return None


def has_annotation(node: object) -> bool:
    pending = [node]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if HEADER_ANNOTATION in item:
                return True
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return False


def generate_routes(tools: object, service: str) -> tuple[dict[str, Any], list[Rejected]]:
    if not isinstance(tools, dict) or set(tools) != {"tools"} or not isinstance(tools["tools"], list):
        raise ValueError('the tools document must be an object with exactly a "tools" list')
    problem = service_problem(service)
    if problem:
        raise ValueError(problem)
    names: set[str] = set()
    drafts: dict[str, DraftedHeaders] = {}
    rejected: list[Rejected] = []
    for item in tools["tools"]:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str):
            rejected.append(Rejected(repr(name)[:80], "the tool has no string name"))
            continue
        reason = name_problem(service, name, names)
        if reason:
            rejected.append(Rejected(name[:80], reason))
            continue
        names.add(name)
        drafted = draft_param_headers(item.get("inputSchema"))
        if isinstance(drafted, str):
            rejected.append(Rejected(name[:80], drafted))
            continue
        drafts[name] = drafted
    duplicates = {item.name for item in rejected if item.reason == DUPLICATE}
    routes = [draft_route(service, name, drafts[name]) for name in sorted(drafts) if name not in duplicates]
    return {"routes": routes}, rejected


def draft_route(service: str, name: str, drafted: DraftedHeaders) -> dict[str, Any]:
    route: dict[str, Any] = {"service": service, "name": name, "tool": f"{service}.{name}", "resource": ""}
    if drafted.headers:
        route["schema"] = drafted.schema
        route["headers"] = drafted.headers
    return route


def service_problem(service: str) -> str | None:
    if f"{service}.".startswith(CATALOG_TOOL_PREFIX):
        return f"{CATALOG_TOOL_PREFIX}* tools are routed only from their catalog"
    if not service or not all("!" <= character <= "~" for character in service) or "*" in service:
        return "the service must be a non-empty ASCII printable name without whitespace or wildcards"
    return None


def name_problem(service: str, name: str, accepted: set[str]) -> str | None:
    if name in accepted:
        return DUPLICATE
    if not name or not all("!" <= character <= "~" for character in name):
        return "the name is not ASCII printable without whitespace"
    if "*" in name:
        return "the name contains a wildcard"
    problem = validate_entry(f"{service}.{name}")
    return f"the name is not a scope id: {problem}" if problem else None


def write_new(path: Path, content: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, GENERATED_MODE)
    try:
        written = os.write(fd, content)
        if written != len(content):
            raise OSError(f"wrote {written} of {len(content)} bytes to {path}")
        os.fsync(fd)
    except OSError:
        os.close(fd)
        os.unlink(path)
        raise
    os.close(fd)
