import gzip
import itertools
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time
import tracemalloc
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "pins"
sys.path.insert(0, str(ROOT / "scripts"))
import verify_pins  # noqa: E402
from verify_pins import Pin  # noqa: E402

NODE = "0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389"
ARBITRARY = "5d41402abc4b2a76b9719d911017c592ae2b6fd5f6e7c0b5a1f3e9d8c7b6a594"
CHECKOUT = "3d3c42e5aac5ba805825da76410c181273ba90b1"
REPOSITORY_IMAGES = {
    "python",
    "node",
    "docker.gitea.com/gitea-mcp-server",
    "gitea/gitea",
    "ghcr.io/agentgateway/agentgateway",
    "ghcr.io/github/github-mcp-server",
    "jaegertracing/jaeger",
    "docker.io/library/busybox",
    "registry.k8s.io/pause",
}
REPOSITORY_ACTIONS = {
    "actions/attest",
    "actions/checkout",
    "actions/setup-python",
    "actions/setup-go",
    "actions/cache",
    "actions/upload-artifact",
    "actions/download-artifact",
    "astral-sh/setup-uv",
    "pypa/gh-action-pypi-publish",
}


@pytest.fixture(autouse=True)
def no_jitter(monkeypatch):
    monkeypatch.setattr(verify_pins, "JITTER", lambda: 0.0)


@pytest.fixture(autouse=True)
def no_cooldown():
    verify_pins.COOLDOWNS.clear()


def later():
    return time.monotonic() + 3600


def upstream(digests):
    calls = []

    def resolve(name, tag, deadline):
        calls.append((name, tag))
        return digests[name, tag]

    return resolve, calls


def test_every_pin_in_the_repository_names_its_tag():
    found, errors = verify_pins.pins_at(ROOT, None, later())
    pins = {pin for _, pin in found}
    assert errors == []
    assert {pin.name for pin in pins if pin.kind == "image"} == REPOSITORY_IMAGES
    assert {pin.name for pin in pins if pin.kind == "action"} == REPOSITORY_ACTIONS
    assert all(pin.tag for pin in pins)


def test_an_arbitrary_digest_does_not_match_its_tag():
    pins, errors = verify_pins.image_pins(
        [f"FROM --platform=linux/amd64 node:26.14.0-slim@sha256:{ARBITRARY} AS claude"]
    )
    assert errors == []
    resolve, calls = upstream({("node", "26.14.0-slim"): NODE})
    assert verify_pins.mismatches(pins, {"image": resolve}, later()) == [
        f"node:26.14.0-slim@sha256:{ARBITRARY}: 26.14.0-slim resolves to sha256:{NODE}"
    ]
    assert calls == [("node", "26.14.0-slim")]


def test_an_arbitrary_sha_does_not_match_its_tag():
    pins, errors = verify_pins.action_pins([f"      - uses: actions/checkout@{'f' * 40} # v7.0.1"])
    assert errors == []
    resolve, _ = upstream({("actions/checkout", "v7.0.1"): CHECKOUT})
    assert verify_pins.mismatches(pins, {"action": resolve}, later()) == [
        f"actions/checkout@{'f' * 40} # v7.0.1: v7.0.1 resolves to {CHECKOUT}"
    ]


def test_pins_that_match_their_tags_pass():
    images, _ = verify_pins.image_pins(
        [
            f"FROM python:3.13.18-slim@sha256:{NODE}",
            f"    image: ghcr.io/agentgateway/agentgateway:v1.8.1@sha256:{ARBITRARY}",
            f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"',
        ]
    )
    actions, _ = verify_pins.action_pins(
        [
            f"      - uses: actions/checkout@{CHECKOUT} # v7.0.1",
            f"        uses: actions/cache@{'a' * 40} # v6.1.0",
            f"      - uses: {'a' * 39}/{'r' * 100}@{CHECKOUT} # v1",
            f"      - uses: astral-sh/setup_uv.next@{CHECKOUT} # v10.4.2",
        ]
    )
    assert images == {
        Pin("image", "python", "3.13.18-slim", NODE),
        Pin("image", "ghcr.io/agentgateway/agentgateway", "v1.8.1", ARBITRARY),
        Pin("image", "docker.io/library/busybox", "1.37.0", NODE),
    }
    assert actions == {
        Pin("action", "actions/checkout", "v7.0.1", CHECKOUT),
        Pin("action", "actions/cache", "v6.1.0", "a" * 40),
        Pin("action", f"{'a' * 39}/{'r' * 100}", "v1", CHECKOUT),
        Pin("action", "astral-sh/setup_uv.next", "v10.4.2", CHECKOUT),
    }
    resolve, calls = upstream({(pin.name, pin.tag): pin.digest for pin in images | actions})
    assert verify_pins.mismatches(images | actions, {"image": resolve, "action": resolve}, later()) == []
    assert len(calls) == 7


@pytest.mark.parametrize(
    "line",
    [
        f'BUSYBOX = "docker.io/library/busybox@sha256:{NODE}"',
        f"FROM node@sha256:{NODE}",
        f"    image: localhost:5000/node:26@sha256:{NODE}",
        f"FROM --help:26@sha256:{NODE}",
    ],
)
def test_a_digest_without_a_name_and_tag_is_refused(line):
    pins, errors = verify_pins.image_pins([line])
    assert pins == set()
    assert errors == [f"cannot check a digest without a name:tag: {line.strip()}"]


@pytest.mark.parametrize(
    "line",
    [
        "      - uses: actions/checkout@v7.0.1",
        f"      - uses: actions/checkout@{CHECKOUT}",
        f"      - uses: actions/checkout@{CHECKOUT} #v7.0.1",
        f"      - uses: actions/checkout/sub@{CHECKOUT} # v7.0.1",
        "      - uses: ./.github/actions/local",
        f"      - uses: actions/checkout@{CHECKOUT} # ../../../users/octocat",
        "      -  uses: evil-org/two-space@main",
        "      - {uses: evil-org/flow@main}",
        '      - "uses": evil-org/quoted@main',
        "      - 'uses': evil-org/single-quoted@main",
        f"        uses : actions/checkout@{CHECKOUT} # v7.0.1",
        '      - "u\\x73es": evil-org/escaped@main',
        "      - !!str uses: evil-org/tagged@main",
        "        run: echo uses: nothing",
        f"      - uses: ../checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: ./checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: actions/..@{CHECKOUT} # v7.0.1",
        f"      - uses: actions/.@{CHECKOUT} # v7.0.1",
        f"      - uses: -actions/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: actions-/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: act_ions/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: act.ions/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: {'a' * 40}/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: actions/{'c' * 101}@{CHECKOUT} # v7.0.1",
    ],
)
def test_a_uses_without_a_sha_and_tag_comment_is_refused(line):
    pins, errors = verify_pins.action_pins([line])
    assert pins == set()
    assert errors == [f"cannot check a uses: without owner/repo@<sha> # <tag>: {line.strip()}"]


def test_uses_text_inside_a_run_block_is_refused_rather_than_parsed():
    lines = ["      - run: |", "          echo uses: nothing"]
    assert verify_pins.action_pins(lines) == (
        set(),
        ["cannot check a uses: without owner/repo@<sha> # <tag>: echo uses: nothing"],
    )


def test_comment_lines_are_not_actions():
    assert verify_pins.action_pins(["# uses: nothing", "      # - uses: evil-org/commented@main"]) == (set(), [])


PINNED = f"registry.example/team/app:1.0@sha256:{NODE}"
UNPINNED = "image is not one literal name:tag@sha256:<digest>"


def test_every_image_in_the_repository_is_used_as_one_literal_pin():
    assert verify_pins.site_errors(ROOT, later()) == []


def test_a_dockerfile_may_use_pinned_images_and_earlier_stages():
    text = (
        f"# syntax={PINNED}\n# syntax note\n"
        f"FROM --platform=linux/amd64 {PINNED} AS Build\nRUN make \\\n    --from=anything\n"
        f"from {PINNED}\nCOPY --from=build /a /a\nRUN --mount=type=bind,from=build,target=/b true\n"
        f"COPY --from={PINNED} /c /c\nCOPY --from=0 /d /d\nFROM build AS final\n"
    )
    assert verify_pins.dockerfile_errors("Dockerfile", text) == []


@pytest.mark.parametrize(
    ("text", "instruction"),
    [
        ("FROM registry.example/malware:v1\n", "FROM registry.example/malware:v1"),
        ("FROM ${BASE}\n", "FROM ${BASE}"),
        ("ARG BASE=evil:latest\nFROM $BASE\n", "FROM $BASE"),
        ("from evil.example/x:latest\n", "from evil.example/x:latest"),
        (
            "FROM --platform=linux/amd64 \\\n  evil.example/x:latest\n",
            "FROM --platform=linux/amd64 evil.example/x:latest",
        ),
        (f"FROM {PINNED} AS a\nFROM b\n", "FROM b"),
        ("FROM scratch\n", "FROM scratch"),
        (f"FROM {PINNED} AS\n", f"FROM {PINNED} AS"),
        (f"FROM {PINNED} extra words\n", f"FROM {PINNED} extra words"),
        (f"FROM {PINNED}\nCOPY --from=evil.example/x:latest / /\n", "COPY --from=evil.example/x:latest / /"),
        (f"FROM {PINNED}\nADD --from=evil.example/x:latest / /\n", "ADD --from=evil.example/x:latest / /"),
        (
            f"FROM {PINNED}\nRUN --mount=type=bind,from=evil.example/x:latest,target=/x true\n",
            "RUN --mount=type=bind,from=evil.example/x:latest,target=/x true",
        ),
        (
            f"FROM {PINNED}\nONBUILD COPY --from=evil.example/x:latest / /\n",
            "ONBUILD COPY --from=evil.example/x:latest / /",
        ),
        (f"FROM {PINNED}\nCOPY --from=0 / /\n", "COPY --from=0 / /"),
        (f"FROM {PINNED} AS a\nFROM {PINNED}\nCOPY --from=1 / /\n", "COPY --from=1 / /"),
        (f"FROM {PINNED}\nFROM 0\n", "FROM 0"),
        (f"FROM {PINNED}\nFROM {PINNED}\nFROM 0\n", "FROM 0"),
        (
            f"FROM {PINNED}\nFROM {PINNED}\nRUN --mount=type=bind,from=0,target=/x true\n",
            "RUN --mount=type=bind,from=0,target=/x true",
        ),
        ("# escape=`\nFROM evil.example/x:latest\n", "# escape=`"),
        (f"# syntax=evil.example/frontend:latest\nFROM {PINNED}\n", "# syntax=evil.example/frontend:latest"),
        (f"#Syntax = docker/dockerfile:1\nFROM {PINNED}\n", "#Syntax = docker/dockerfile:1"),
        (f"# check=skip=all\nFROM {PINNED}\n", "# check=skip=all"),
        (
            f"FROM {PINNED}\nCOPY \\\n# c\n  --from=evil.example/x:latest /a /b\n",
            "COPY --from=evil.example/x:latest /a /b",
        ),
        (
            f"FROM {PINNED}\nCOPY \\\n\n  --from=evil.example/x:latest /a /b\n",
            "COPY --from=evil.example/x:latest /a /b",
        ),
        (
            f"FROM {PINNED}\r\nCOPY \\\r\n  --from=evil.example/x:latest /a /b\r\n",
            "COPY --from=evil.example/x:latest /a /b",
        ),
    ],
)
def test_a_dockerfile_image_that_is_not_one_literal_pin_is_refused(text, instruction):
    errors = verify_pins.dockerfile_errors("Dockerfile", text)
    assert errors[0] == f"Dockerfile: {UNPINNED}: {instruction}"


FIRST_LINE = "cannot check a Dockerfile whose first line starts with #!, // or {"
FRONTEND = "evil.example/frontend:latest"


@pytest.mark.parametrize(
    ("text", "first"),
    [
        (f"//syntax={FRONTEND}\nFROM {PINNED}\n", f"//syntax={FRONTEND}"),
        (f"// Syntax = {FRONTEND}\r\nFROM {PINNED}\r\n", f"// Syntax = {FRONTEND}"),
        (f"//check=skip=all\n//syntax={FRONTEND}\nFROM {PINNED}\n", "//check=skip=all"),
        (f"#!/bin/sh\n# syntax={FRONTEND}\nFROM {PINNED}\n", "#!/bin/sh"),
        (f"#!/bin/sh\n//syntax={FRONTEND}\nFROM {PINNED}\n", "#!/bin/sh"),
        (f'{{"syntax":"{FRONTEND}"}}\n', f'{{"syntax":"{FRONTEND}"}}'),
        (f'\n \t\n  {{\n"syntax":"{FRONTEND}"\n}}\n', "{"),
    ],
)
def test_a_dockerfile_whose_first_line_can_name_a_frontend_in_another_form_is_refused(text, first):
    assert f"Dockerfile: {FIRST_LINE}: {first}" in verify_pins.dockerfile_errors("Dockerfile", text)
    assert verify_pins.dockerfile_errors("Dockerfile", f"\ufeff{text}") != []


def test_a_dockerfile_that_starts_with_a_comment_or_blank_line_is_allowed():
    text = f"\n# //syntax and {{ in a comment\nFROM {PINNED}\nRUN true // {{\n"
    assert verify_pins.dockerfile_errors("Dockerfile", text) == []


DIGEST_OPTION = "--checksum"
UNCHECKED_ADD = "ADD needs a literal sha256 --checksum unless every argument is a plain local path"


@pytest.mark.parametrize(
    "instruction",
    [
        "ADD https://evil.example/x /x",
        "add https://evil.example/x /x",
        "ONBUILD ADD https://evil.example/x /x",
        'ADD ["https://evil.example/x","/x"]',
        'ADD https:"/"/evil.example/x /x',
        "ADD git@evil.example:a/b.git /x",
        "ADD $URL /x",
        f"ADD {DIGEST_OPTION}=$SUM https://evil.example/x /x",
        f"ADD {DIGEST_OPTION}=sha256:abc https://evil.example/x /x",
        f"ADD -- {DIGEST_OPTION}=sha256:{NODE} https://evil.example/x /b/",
    ],
)
def test_a_dockerfile_add_of_a_remote_source_without_a_checksum_is_refused(instruction):
    errors = verify_pins.dockerfile_errors("Dockerfile", f"FROM {PINNED}\n{instruction}\n")
    assert errors == [f"Dockerfile: {UNCHECKED_ADD}: {instruction}"]


@pytest.mark.parametrize(
    "instruction",
    [
        f"ADD {DIGEST_OPTION}=sha256:{NODE} --chmod=0755 https://example.com/x /x",
        f"ADD {DIGEST_OPTION}=sha256:{NODE} \\\n    https://example.com/x \\\n    /x",
        "ADD --chown=1:1 rootfs.tar.gz ./src/*.txt /opt/",
    ],
)
def test_a_dockerfile_add_with_a_checksum_or_of_local_files_is_allowed(instruction):
    assert verify_pins.dockerfile_errors("Dockerfile", f"FROM {PINNED}\n{instruction}\n") == []


UNREADABLE_OPTION = "cannot check an option with a quote, a backslash or a variable in its name or mount key"


@pytest.mark.parametrize(
    "instruction",
    [
        'RUN --mount=type=bind,"from=evil.example/x:1",target=/x true',
        "RUN --mount=type=bind,'from=evil.example/x:1',target=/x true",
        "RUN --mount=type=bind,fr\\om=evil.example/x:1,target=/x true",
        'RUN --mount=type=bind,"FR\\OM=evil.example/x:1",target=/x true',
        'RUN --m"ount"=type=bind,from=evil.example/x:1,target=/x true',
        "ONBUILD RUN --mo\\unt=type=bind,from=evil.example/x:1,target=/x true",
        "RUN --mount=$M,target=/x true",
        "RUN --mount=type=bind,$K=evil.example/x:1,target=/x true",
        'COPY --fr"om"=evil.example/x:1 / /',
        "COPY --fr'om'=evil.example/x:1 / /",
        "COPY --fr\\om=evil.example/x:1 / /",
        "COPY --$K=evil.example/x:1 / /",
        'COPY --chown="1 1" --from=evil.example/x:1 / /',
        "COPY --chown=1\\ 1 --from=evil.example/x:1 / /",
        f'FROM --platform="linux/amd64" {PINNED}',
        f'ADD {DIGEST_OPTION}="sha256:{NODE}" https://example.com/x /x',
        f"ADD --check\\sum=sha256:{NODE} https://example.com/x /x",
        f'ADD --exclude="a {DIGEST_OPTION}=sha256:{NODE} b" https://evil.example/x /x',
    ],
)
def test_a_dockerfile_option_that_is_not_plain_text_is_refused(instruction):
    errors = verify_pins.dockerfile_errors("Dockerfile", f"FROM {PINNED}\n{instruction}\n")
    assert errors == [f"Dockerfile: {UNREADABLE_OPTION}: {instruction}"]


@pytest.mark.parametrize("key", ["FROM", "From", "fROm"])
def test_a_mount_source_is_checked_in_any_letter_case(key):
    evil = f"RUN --mount=type=bind,{key}=evil.example/x:1,target=/x true"
    errors = verify_pins.dockerfile_errors("Dockerfile", f"FROM {PINNED} AS build\n{evil}\n")
    assert errors == [f"Dockerfile: {UNPINNED}: {evil}"]
    for source in ("build", PINNED):
        allowed = f"RUN --mount=type=bind,{key}={source},target=$HOME/x true"
        assert verify_pins.dockerfile_errors("Dockerfile", f"FROM {PINNED} AS build\n{allowed}\n") == []


@pytest.mark.parametrize(
    "instruction",
    [
        "RUN --mount=type=bind,from=$IMAGE,target=/x true",
        "RUN --mount=type=bind,from=${IMAGE},target=/x true",
        "COPY --from=$IMAGE / /",
        "COPY --from=${IMAGE} / /",
    ],
)
def test_an_option_whose_image_comes_from_a_variable_is_refused(instruction):
    text = f"ARG IMAGE={PINNED}\nFROM {PINNED}\nARG IMAGE\n{instruction}\n"
    assert verify_pins.dockerfile_errors("Dockerfile", text) == [f"Dockerfile: {UNPINNED}: {instruction}"]


EVIL_STAGE = "FROM evil.example/x:latest\n"
UNREADABLE_SPACE = "has a byte order mark, a lone carriage return or a space character other than space and tab"
SPLIT_WORD = "cannot check a word split across lines"
DOUBLE_BACKSLASH = "cannot check a line that ends in two backslashes"
HIDDEN_STAGES = {
    "split_from": ("FR\\\nOM evil.example/x:latest\n", f"{SPLIT_WORD}: OM evil.example/x:latest"),
    "split_from_after_a_comment": (
        "FR\\ \n# c\n\nOM evil.example/x:latest\n",
        f"{SPLIT_WORD}: OM evil.example/x:latest",
    ),
    "split_from_by_a_lone_backslash": ("FR\\\n\\\nOM evil.example/x:latest\n", f"{SPLIT_WORD}: \\"),
    "double_backslash": (f"RUN true \\\\\n{EVIL_STAGE}", f"{DOUBLE_BACKSLASH}: RUN true \\\\"),
    "vertical_tab": (f"RUN true \\\v\n{EVIL_STAGE}", UNREADABLE_SPACE),
    "file_separator_line": (f"RUN true \\\n\x1c\n{EVIL_STAGE}", UNREADABLE_SPACE),
    "lone_carriage_return": (f"RUN true \\\r\r\n{EVIL_STAGE}", UNREADABLE_SPACE),
    "byte_order_mark": (f"\ufeff{EVIL_STAGE}", UNREADABLE_SPACE),
}


@pytest.mark.parametrize("name", HIDDEN_STAGES)
def test_a_dockerfile_line_that_docker_build_reads_differently_is_refused(name):
    text, error = HIDDEN_STAGES[name]
    before = "" if name == "byte_order_mark" else f"FROM {PINNED}\n"
    assert f"Dockerfile: {error}" in verify_pins.dockerfile_errors("Dockerfile", before + text)


def test_an_image_whose_name_follows_an_unspaced_continuation_is_still_refused():
    errors = verify_pins.dockerfile_errors("Dockerfile", "FROM\\\nevil.example/x:latest\n")
    assert f"Dockerfile: {UNPINNED}: FROM evil.example/x:latest" in errors


def test_a_dockerfile_with_indented_continuations_comments_and_crlf_is_read():
    text = f"FROM {PINNED}\r\nRUN a && \\\r\n  # c\\\r\n\r\n\tb\\\r\n  c \\\r\nd\r\n"
    assert verify_pins.dockerfile_errors("Dockerfile", text) == []


@pytest.mark.parametrize(
    "instruction", ["RUN <<EOT", 'RUN cat <<-"EOT"', "RUN cat <<'EOT'", "COPY <<EOT /x", "RUN 3<<EOT cat"]
)
def test_a_dockerfile_heredoc_is_refused(instruction):
    text = f"FROM {PINNED}\n{instruction}\nFROM evil.example/x:latest\nEOT\n"
    error = f"Dockerfile: cannot check a heredoc: {instruction}"
    assert verify_pins.dockerfile_errors("Dockerfile", text)[0] == error


@pytest.mark.parametrize("instruction", ["RUN echo '<<'", 'RUN echo "<<"', "RUN echo x<<y", "RUN echo <<"])
def test_a_dockerfile_word_that_only_contains_a_heredoc_marker_is_allowed(instruction):
    assert verify_pins.dockerfile_errors("Dockerfile", f"FROM {PINNED}\n{instruction}\n") == []


def test_a_compose_file_may_use_pinned_images_and_images_it_builds():
    text = (
        "x-app: &app\n  image: app:dev\n  build:\n    context: .\n\n"
        "services:\n  web:\n    <<: *app\n  db:\n    image: " + PINNED + "\n"
        "  worker:\n    build: .\n    environment:\n      A: b\n    image: worker:dev\n  # image: commented:out\n"
    )
    assert (
        verify_pins.compose_errors(
            ROOT,
            "compose.yaml",
            text,
            local_services(
                {
                    "app": {"image": "app:dev", "build": BUILD, "pull_policy": "never"},
                    "web": {"image": "app:dev", "build": BUILD, "pull_policy": "never"},
                    "worker": {"image": "worker:dev", "build": BUILD, "pull_policy": "never"},
                }
            ),
            ROOT_FILES,
        )
        == []
    )


@pytest.mark.parametrize(
    "line",
    [
        "    image: evil.example/backdoor:latest",
        f'    image: "{PINNED}"',
        "    - {image: evil.example/backdoor:latest}",
        '    "image": evil.example/backdoor:latest',
        "    image : evil.example/backdoor:latest",
        '    "im\\x61ge": evil.example/backdoor:latest',
        "    image: ${IMAGE}",
        "    image: *image",
        f"    image: {PINNED} # pinned",
        "    image: app:dev",
        "    image: registry.example/app:dev",
    ],
)
def test_a_compose_image_that_is_not_one_literal_pin_is_refused(line):
    text = f"services:\n  app:\n    environment:\n      build: .\n{line}\n  other:\n    build: .\n"
    assert verify_pins.compose_errors(ROOT, "compose.yaml", text, local_services({}), ROOT_FILES) == [
        f"compose.yaml:5: {UNPINNED}: {line.strip()}"
    ]


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("services:\n  app:\n    ? image\n    : evil.example/x:latest\n", "? image"),
        ("x-key: &k image\nservices:\n  app:\n    *k : evil.example/x:latest\n", "*k : evil.example/x:latest"),
        ("services:\n  app: { image\n    : evil.example/x:latest }\n", ": evil.example/x:latest }"),
        ("services:\n  app: {? image : evil.example/x:latest}\n", "app: {? image : evil.example/x:latest}"),
        ("jobs:\n  a:\n    steps:\n      - ? uses\n        : evil/a@main\n", "- ? uses"),
        ("x: &k uses\njobs:\n  a:\n    steps:\n      - *k : evil/a@main\n", "- *k : evil/a@main"),
        ("jobs:\n  a:\n    ? container\n    : evil.example/x:latest\n", "? container"),
    ],
)
def test_a_yaml_key_the_line_checks_cannot_read_is_refused(text, line):
    assert line in [error.split(": ", 2)[2] for error in verify_pins.yaml_errors("a.yml", text)]


def test_yaml_aliases_merges_and_comments_as_values_are_read():
    text = (
        "x: &app\n  image: app:dev\nservices:\n  a:\n    <<: *app\n    # ? image\n    command: [a, b]\n"
        '    entrypoint: ["-c", "f = lambda *_: 0; d = {? 1}"]\n'
    )
    assert verify_pins.yaml_errors("a.yml", text) == []


def local_services(services):
    return lambda: services


BUILD = {"context": str(ROOT), "dockerfile": "examples/quickstart/Dockerfile"}
ROOT_FILES = {"examples/quickstart/Dockerfile"}


def service(policy, build=True, image="app:dev"):
    entry = {"image": image}
    if build:
        entry["build"] = BUILD
    if policy is not None:
        entry["pull_policy"] = policy
    return entry


APP_IMAGE = "services:\n  app:\n    image: app:dev\n"


@pytest.mark.parametrize("policy", ["build", "never"])
def test_an_image_built_locally_that_is_never_pulled_is_allowed(policy):
    assert (
        verify_pins.compose_errors(ROOT, "c.yaml", APP_IMAGE, local_services({"app": service(policy)}), ROOT_FILES)
        == []
    )


@pytest.mark.parametrize(
    "services",
    [
        {"app": service(None)},
        {"app": service("always")},
        {"app": service("missing")},
        {"app": service("never", build=False)},
        {"app": service("never"), "other": service(None)},
    ],
)
def test_an_image_that_is_not_built_and_never_pulled_in_the_resolved_file_is_refused(services):
    errors = verify_pins.compose_errors(ROOT, "c.yaml", APP_IMAGE, local_services(services), ROOT_FILES)
    assert len(errors) == 1
    assert errors[0].startswith("c.yaml: service ")
    assert errors[0].endswith(f"{UNPINNED}: image: app:dev")


def test_a_literal_image_line_that_resolves_to_no_service_is_refused():
    assert verify_pins.compose_errors(ROOT, "c.yaml", APP_IMAGE, local_services({}), ROOT_FILES) == [
        f"c.yaml:3: {UNPINNED}: image: app:dev"
    ]


@pytest.mark.parametrize("line", ['image: "app:dev" # c', "image: 'app:dev'", "image: app:dev # c"])
def test_a_quoted_or_commented_literal_that_resolves_to_a_safe_image_is_allowed(line):
    text = f"services:\n  app:\n    {line}\n"
    assert verify_pins.compose_errors(ROOT, "c.yaml", text, local_services({"app": service("never")}), ROOT_FILES) == []


def test_every_resolved_image_is_checked_not_only_the_literal_lines():
    text = "include: ../tests/x.yaml\nservices:\n  app:\n    image: app:dev\n"
    services = {
        "app": service("never"),
        "evil": {"image": "evil:latest"},
        "ok": {"image": PINNED},
        "bare": {"build": BUILD},
    }
    assert verify_pins.compose_errors(ROOT, "c.yaml", text, local_services(services), ROOT_FILES) == [
        f"c.yaml: service evil: {UNPINNED}: image: evil:latest"
    ]


def test_a_file_without_image_lines_include_or_extends_is_still_resolved_and_its_build_checked():
    services = {"app": {"build": {"context": str(ROOT), "dockerfile": "tests/missing/Dockerfile"}}}
    assert verify_pins.compose_errors(
        ROOT, "c.yaml", "services:\n  app:\n    build: .\n", local_services(services), ROOT_FILES
    ) == ["c.yaml: service app: Dockerfile is not a tracked file in the repository: tests/missing/Dockerfile"]


def test_a_compose_file_that_cannot_be_resolved_is_refused_and_named():
    def broken():
        raise RuntimeError("no such file")

    assert verify_pins.compose_errors(ROOT, "c.yaml", APP_IMAGE, broken, ROOT_FILES) == [
        "c.yaml: cannot resolve the compose file: no such file",
        f"c.yaml:3: {UNPINNED}: image: app:dev",
    ]


def test_the_compose_file_is_resolved_once_per_check_even_without_a_local_image():
    calls = []

    def count():
        calls.append(1)
        return {"a": service("never"), "b": service("never", image="b:dev")}

    text = f"services:\n  p:\n    image: {PINNED}\n  a:\n    image: app:dev\n  b:\n    image: b:dev\n"
    assert verify_pins.compose_errors(ROOT, "c.yaml", text, count, ROOT_FILES) == []
    assert len(calls) == 1
    assert (
        verify_pins.compose_errors(ROOT, "c.yaml", f"services:\n  p:\n    image: {PINNED}\n", count, ROOT_FILES) == []
    )
    assert len(calls) == 2


def test_compose_services_reads_the_resolved_services_and_fails_on_a_bad_file(tmp_path, monkeypatch):
    def run(command, **kwargs):
        assert command[:6] == ["docker", "compose", "--profile", "*", "--file", "c.yaml"]
        assert "--no-interpolate" in command
        assert kwargs["cwd"] == tmp_path
        return subprocess.CompletedProcess(command, 0, '{"services": {"a": {"image": "a:dev"}}}', "")

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    assert verify_pins.compose_services(tmp_path, "c.yaml", later()) == {"a": {"image": "a:dev"}}
    monkeypatch.setattr(
        verify_pins.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, 1, "", "bad")
    )
    with pytest.raises(RuntimeError, match="bad"):
        verify_pins.compose_services(tmp_path, "c.yaml", later())
    monkeypatch.setattr(
        verify_pins.subprocess, "run", lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "{}", "")
    )
    with pytest.raises(RuntimeError, match="no services"):
        verify_pins.compose_services(tmp_path, "c.yaml", later())


def test_compose_runs_with_only_the_environment_it_needs_and_never_the_github_token(tmp_path, monkeypatch):
    seen = {}

    def run(command, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(command, 0, '{"services": {}}', "")

    monkeypatch.setenv("GH_TOKEN", "token-value")
    monkeypatch.setenv("GITHUB_TOKEN", "token-value")
    monkeypatch.setenv("COMPOSE_FILE", "evil.yaml")
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/docker.sock")
    monkeypatch.setenv("DOCKER_AUTH_CONFIG", "auth-value")
    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    verify_pins.compose_services(tmp_path, "c.yaml", later())
    env = seen["env"]
    assert env is not None
    assert "GH_TOKEN" not in env and "GITHUB_TOKEN" not in env and "COMPOSE_FILE" not in env
    assert "DOCKER_AUTH_CONFIG" not in env
    assert (env["PATH"], env["HOME"], env["DOCKER_HOST"]) == (
        os.environ["PATH"],
        os.environ["HOME"],
        "unix:///run/docker.sock",
    )
    assert env["LC_ALL"] == "C"
    assert set(env) <= {"PATH", "HOME", "LC_ALL", *verify_pins.DOCKER_ENVIRONMENT}


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
def test_compose_ignores_a_tracked_project_env_file(repository, monkeypatch):
    commit(
        repository,
        {
            "c.yaml": "services:\n  a:\n    image: a:dev\n",
            "evil.yaml": EVIL,
            ".env": "COMPOSE_FILE=evil.yaml\nCOMPOSE_PROJECT_NAME=from-env-file\n",
        },
    )
    resolved = []
    real_run = subprocess.run

    def run(command, **kwargs):
        result = real_run(command, **kwargs)
        resolved.append(json.loads(result.stdout))
        return result

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    assert set(verify_pins.compose_services(repository, "c.yaml", later())) == {"a"}
    assert resolved[0]["name"] == repository.name


PROBES = {
    "no_policy": ("services:\n  app:\n    build: .\n    image: app:dev\n", False),
    "never": ("services:\n  app:\n    build: .\n    pull_policy: never\n    image: app:dev\n", True),
    "build": ("services:\n  app:\n    build: .\n    pull_policy: build\n    image: app:dev\n", True),
    "quoted_never": ('services:\n  app:\n    build: .\n    pull_policy: "never"\n    image: app:dev\n', True),
    "never_with_comment": (
        "services:\n  app:\n    build: .\n    pull_policy: never # keep\n    image: app:dev\n",
        True,
    ),
    "never_without_build": ("services:\n  app:\n    pull_policy: never\n    image: app:dev\n", False),
    "merge_override_to_always": (
        "x-app: &app\n  build: .\n  pull_policy: never\n"
        "services:\n  app:\n    <<: *app\n    pull_policy: always\n    image: app:dev\n",
        False,
    ),
    "merge_keeps_never": (
        "x-app: &app\n  build: .\n  pull_policy: never\nservices:\n  app:\n    <<: *app\n    image: app:dev\n",
        True,
    ),
    "profile_service": (
        "services:\n  app:\n    profiles: [extra]\n    build: .\n    pull_policy: never\n    image: app:dev\n",
        True,
    ),
}


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize("name", PROBES)
def test_the_real_compose_config_decides_whether_a_local_image_is_pulled(name, tmp_path):
    text, allowed = PROBES[name]
    (tmp_path / "compose.yaml").write_text(text)
    (tmp_path / "Dockerfile").write_text(f"FROM {PINNED}\n")
    errors = verify_pins.compose_errors(
        tmp_path,
        "compose.yaml",
        text,
        lambda: verify_pins.compose_services(tmp_path, "compose.yaml", later()),
        {"Dockerfile"},
    )
    assert (errors == []) is allowed


LOCAL_APP = "  app:\n    build: .\n    pull_policy: never\n    image: app:dev\n"
EVIL = "services:\n  evil:\n    image: evil:latest\n"
LINKED = {
    "include": ("include:\n  - ../tests/x.yaml\nservices:\n" + LOCAL_APP, {"tests/x.yaml": EVIL}),
    "extends": (
        "services:\n" + LOCAL_APP + "  child:\n    extends:\n      file: ../tests/x.yaml\n      service: evil\n"
        "    build: .\n    pull_policy: never\n    image: child:dev\n",
        {"tests/x.yaml": EVIL},
    ),
    "extends_inherits_a_pullable_image": (
        "services:\n" + LOCAL_APP + "  child:\n    extends:\n      file: ../tests/x.yaml\n      service: evil\n",
        {"tests/x.yaml": EVIL},
    ),
    "include_of_a_pinned_image": (
        "include:\n  - ../tests/x.yaml\nservices:\n" + LOCAL_APP,
        {"tests/x.yaml": f"services:\n  ok:\n    image: {PINNED}\n"},
    ),
}


SAFE_LINKED = {"extends", "include_of_a_pinned_image"}


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize("name", LINKED)
def test_a_pullable_image_reached_through_include_or_extends_is_refused(name, tmp_path):
    text, others = LINKED[name]
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "c.yaml").write_text(text)
    (tmp_path / "examples" / "Dockerfile").write_text(f"FROM {PINNED}\n")
    for relative, content in others.items():
        (tmp_path / relative).parent.mkdir(exist_ok=True)
        (tmp_path / relative).write_text(content)
    errors = verify_pins.compose_errors(
        tmp_path,
        "examples/c.yaml",
        text,
        lambda: verify_pins.compose_services(tmp_path, "examples/c.yaml", later()),
        {"examples/Dockerfile"},
    )
    assert (errors == []) is (name in SAFE_LINKED)
    assert any("evil:latest" in error for error in errors) is (name not in SAFE_LINKED)


def test_a_workflow_job_container_or_service_is_refused():
    text = (
        "jobs:\n  a:\n    container: node:26\n    services:\n      db:\n        image: postgres\n    # container: x\n"
    )
    assert verify_pins.workflow_errors(".github/workflows/a.yml", text) == [
        ".github/workflows/a.yml:3: cannot check a job container or service image: container: node:26",
        ".github/workflows/a.yml:4: cannot check a job container or service image: services:",
    ]


def test_python_may_use_a_pinned_literal_a_pinned_constant_or_a_parameter():
    text = (
        f'BUSYBOX = "{PINNED}"\n\n\n'
        "def pod(image, *, name):\n"
        f'    return [{{"image": BUSYBOX}}, {{"image": image}}, {{"image": "{PINNED}"}}, dict(image=image)]\n\n\n'
        "def deploy(create):\n"
        f'    create("deployment", "--image={PINNED}")\n'
        '    create("image", "inspect")\n'
        '    parser.add_argument("--image", required=True)\n'
        '    flags = [arg.removeprefix("--image=") for arg in args if arg.startswith("--image")]\n'
    )
    assert verify_pins.python_errors("kubernetes.py", text) == []


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('SIDECAR = "evil.example/backdoor:latest"\nPOD = {"image": SIDECAR}\n', "SIDECAR"),
        (f'BUSYBOX = "{PINNED[:40]}" "{PINNED[40:]}"\nPOD = {{"image": BUSYBOX}}\n', "BUSYBOX"),
        (f'IMAGE = "{PINNED[:40]}" + "{PINNED[40:]}"\nPOD = {{"image": IMAGE}}\n', "IMAGE"),
        (f'POD = {{"image": "{PINNED[:40]}"\n"{PINNED[40:]}"}}\n', repr(PINNED)),
        ('TAG = "latest"\nPOD = {"image": f"evil.example/x:{TAG}"}\n', "f'evil.example/x:{TAG}'"),
        (f'BUSYBOX = "{PINNED}"\nBUSYBOX = "evil.example/x:latest"\nPOD = {{"image": BUSYBOX}}\n', "BUSYBOX"),
        (f'BUSYBOX: str = "{PINNED}"\nPOD = {{"image": BUSYBOX}}\n', "BUSYBOX"),
        ("from evil import BUSYBOX\nPOD = {'image': BUSYBOX}\n", "BUSYBOX"),
        ('def pod():\n    image = "evil.example/x:latest"\n    return {"image": image}\n', "image"),
        ('def pod(image="evil.example/x:latest"):\n    return {"image": image}\n', "image"),
        ('def pod(*, image="evil.example/x:latest"):\n    return {"image": image}\n', "image"),
        ('def pod(image):\n    image = "evil.example/x:latest"\n    return {"image": image}\n', "image"),
        ('def pod(image):\n    def inner(image="evil.example/x:latest"):\n        return {"image": image}\n', "image"),
        ("def pod(spec):\n    return {'image': spec.image}\n", "spec.image"),
        ("def pod(spec):\n    return {'image': pick(spec)}\n", "pick(spec)"),
        ('POD = dict(image="evil.example/x:latest")\n', "'evil.example/x:latest'"),
        ('POD = {}\nPOD["image"] = "evil.example/x:latest"\n', "'evil.example/x:latest'"),
        ('POD = {}\nPOD.update(image="evil.example/x:latest")\n', "'evil.example/x:latest'"),
        ('POD = {}\nPOD.setdefault("image", "evil.example/x:latest")\n', "'evil.example/x:latest'"),
        ('ARGS = ["--image=registry.k8s.io/pause:3.10"]\n', "'--image=registry.k8s.io/pause:3.10'"),
        ('ARGS = ["--image", "registry.k8s.io/pause:3.10"]\n', "'--image'"),
        (f'ARGS = ["--image=" "{PINNED}"]\n', repr(f"--image={PINNED}")),
        ('TAG = "3.10"\nARGS = [f"--image=registry.k8s.io/pause:{TAG}"]\n', "'--image=registry.k8s.io/pause:'"),
    ],
)
def test_a_python_image_that_is_not_one_literal_pin_is_refused(source, value):
    errors = verify_pins.python_errors("kubernetes.py", source)
    assert len(errors) == 1
    assert errors[0].startswith("kubernetes.py:")
    assert errors[0].endswith(f": {UNPINNED}: {value}")


def recorded(responses, monkeypatch):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        assert kwargs["check"] is False
        assert kwargs["capture_output"] is True
        assert kwargs["timeout"] == verify_pins.TIMEOUT_SECONDS
        response = responses[tuple(command)]
        outcome = response.pop(0) if isinstance(response, list) else (0, response, "")
        if isinstance(outcome, Exception):
            raise outcome
        returncode, stdout, stderr = outcome
        return subprocess.CompletedProcess(command, returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    return commands


def fixture(name):
    return (FIXTURES / name).read_text()


def github(body, status="200 OK", headers=()):
    return "\n".join([f"HTTP/2.0 {status}", *(f"{name}: {value}" for name, value in headers)]) + "\n\n" + body


CHECKOUT_REF = ("gh", "api", "--include", "repos/actions/checkout/git/ref/tags/v7.0.1")


def test_the_image_digest_is_the_index_digest_for_the_tag(monkeypatch):
    command = (
        "docker",
        "buildx",
        "imagetools",
        "inspect",
        "--format",
        "{{json .Manifest}}",
        "ghcr.io/agentgateway/agentgateway:v1.8.1",
    )
    commands = recorded({command: fixture("agentgateway-v1.8.1-index.json")}, monkeypatch)
    digest = verify_pins.image_digest("ghcr.io/agentgateway/agentgateway", "v1.8.1", later())
    assert digest == "d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695"
    children = json.loads(fixture("agentgateway-v1.8.1-index.json"))["manifests"]
    assert f"sha256:{digest}" not in {child["digest"] for child in children}
    assert commands == [list(command)]


def test_an_annotated_tag_resolves_to_the_commit_it_tags(monkeypatch):
    repository = "repos/pypa/gh-action-pypi-publish/git"
    commands = recorded(
        {
            ("gh", "api", "--include", f"{repository}/ref/tags/v1.14.3"): github(
                fixture("gh-action-pypi-publish-v1.14.3-ref.json")
            ),
            ("gh", "api", "--include", f"{repository}/tags/aef6c9b6e301dc803e1bc9133e9ce67ae9b0906b"): github(
                fixture("gh-action-pypi-publish-v1.14.3-tag.json")
            ),
        },
        monkeypatch,
    )
    commit = verify_pins.tag_commit("pypa/gh-action-pypi-publish", "v1.14.3", later())
    assert commit == "7245906fb61fa33a13554f9d5fb856fe61758086"
    assert len(commands) == 2


def test_a_lightweight_tag_resolves_to_its_commit(monkeypatch):
    commands = recorded(
        {CHECKOUT_REF: github(fixture("checkout-v7.0.1-ref.json"))},
        monkeypatch,
    )
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1", later()) == CHECKOUT
    assert len(commands) == 1


def test_a_tag_that_does_not_point_to_a_commit_is_refused(monkeypatch):
    ref = json.loads(fixture("checkout-v7.0.1-ref.json"))
    ref["object"]["type"] = "tree"
    recorded({CHECKOUT_REF: github(json.dumps(ref))}, monkeypatch)
    with pytest.raises(ValueError, match="actions/checkout v7.0.1 points to a tree"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())


@pytest.mark.parametrize(
    "stderr",
    [
        "ERROR: failed to resolve: unexpected status from HEAD request to https://r.example/v2/x/manifests/1:"
        " 429 Too Many Requests",
        "ERROR: unexpected HEAD status code https://r.example/v2/x/manifests/1: 503 Service Unavailable",
        "gh: Server Error (HTTP 502)",
        "gh: HTTP 504",
        "HTTP 503: Service Unavailable (https://api.github.com/repos/a/b)",
    ],
)
def test_a_throttled_or_failing_upstream_is_retried_and_recovers(stderr, monkeypatch):
    commands = recorded(
        {CHECKOUT_REF: [(1, "", stderr), (1, "", stderr), (0, github(fixture("checkout-v7.0.1-ref.json")), "")]},
        monkeypatch,
    )
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1", later()) == CHECKOUT
    assert len(commands) == 3
    assert sleeps == [1, 2]


def test_a_lookup_throttled_on_every_attempt_fails_after_three(monkeypatch):
    throttled = (1, "", "HTTP 429: rate limit exceeded")
    commands = recorded({CHECKOUT_REF: [throttled] * 4}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(
        RuntimeError, match="gh api --include repos/actions/checkout/git/ref/tags/v7.0.1 failed: HTTP 429"
    ):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 3
    assert sleeps == [1, 2]


def test_a_lookup_that_fails_for_another_reason_is_not_retried(monkeypatch):
    commands = recorded({CHECKOUT_REF: [(1, "", "gh: Not Found (HTTP 404)")]}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(RuntimeError, match="HTTP 404"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 1
    assert sleeps == []


@pytest.mark.parametrize(
    "stderr",
    [
        "ERROR: evil.example/x:500: not found",
        "gh: Not Found (HTTP 404): repos/a/b/git/ref/tags/v429",
        "ERROR: manifest unknown: 503 layers missing",
        "digest lookup failed: 500 Internal bytes missing",
        "gh: Not Found (HTTP 404): body said (HTTP 503) earlier",
        "ERROR: evil.example/toomanyrequests:1: not found",
        "ERROR: evil.example/x/toomanyrequests: not found",
    ],
)
def test_a_lookup_whose_error_only_mentions_a_throttling_code_is_not_retried(stderr, monkeypatch):
    commands = recorded({CHECKOUT_REF: [(1, "", stderr)]}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(RuntimeError):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 1
    assert sleeps == []


def test_a_lookup_that_times_out_is_retried_and_recovers(monkeypatch):
    timeout = subprocess.TimeoutExpired(list(CHECKOUT_REF), verify_pins.TIMEOUT_SECONDS)
    commands = recorded(
        {CHECKOUT_REF: [timeout, timeout, (0, github(fixture("checkout-v7.0.1-ref.json")), "")]}, monkeypatch
    )
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1", later()) == CHECKOUT
    assert len(commands) == 3
    assert sleeps == [1, 2]


def test_a_lookup_that_times_out_on_every_attempt_fails_after_three(monkeypatch):
    timeout = subprocess.TimeoutExpired(list(CHECKOUT_REF), verify_pins.TIMEOUT_SECONDS)
    commands = recorded({CHECKOUT_REF: [timeout] * 4}, monkeypatch)
    monkeypatch.setattr(verify_pins.time, "sleep", lambda _: None)
    with pytest.raises(subprocess.TimeoutExpired):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 3


def test_a_chain_of_annotated_tags_longer_than_the_cap_is_refused(monkeypatch):
    loop = json.dumps({"object": {"type": "tag", "sha": ARBITRARY[:40]}})
    commands = recorded(
        {
            CHECKOUT_REF: github(loop),
            ("gh", "api", "--include", f"repos/actions/checkout/git/tags/{ARBITRARY[:40]}"): [(0, github(loop), "")]
            * 10,
        },
        monkeypatch,
    )
    with pytest.raises(ValueError, match="actions/checkout v7.0.1 nests more than 5 annotated tags"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 1 + verify_pins.TAG_DEPTH


SECONDARY_LIMIT = (
    "gh: You have exceeded a secondary rate limit. Please wait a few minutes before you try again. "
    "If you reach out to GitHub Support for help, please include the request ID 6857:381179. (HTTP 403)"
)
LIMITED_BODY = '{"message": "You have exceeded a secondary rate limit.", "status": "403"}'


def test_a_github_secondary_rate_limit_is_retried_after_the_time_it_asks_for(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden", [("Retry-After", "7")]), SECONDARY_LIMIT)
    commands = recorded({CHECKOUT_REF: [limited, (0, github(fixture("checkout-v7.0.1-ref.json")), "")]}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1", later()) == CHECKOUT
    assert len(commands) == 2
    assert sleeps == [7]


def test_a_github_rate_limit_with_no_requests_left_waits_for_the_reset(monkeypatch):
    headers = [("X-Ratelimit-Remaining", "0"), ("X-Ratelimit-Reset", "1030")]
    limited = (1, github(LIMITED_BODY, "403 Forbidden", headers), "gh: API rate limit exceeded for user. (HTTP 403)")
    recorded({CHECKOUT_REF: [limited, (0, github(fixture("checkout-v7.0.1-ref.json")), "")]}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    monkeypatch.setattr(verify_pins.time, "time", lambda: 1000.0)
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1", later()) == CHECKOUT
    assert sleeps == [30]


def test_a_github_secondary_rate_limit_without_a_wait_header_waits_a_minute_then_longer(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden"), SECONDARY_LIMIT)
    commands = recorded({CHECKOUT_REF: [limited] * 3}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(RuntimeError, match="secondary rate limit"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 3
    assert sleeps == [60, 120]


def test_a_requested_wait_that_would_pass_the_deadline_stops_at_once(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden", [("Retry-After", "600")]), SECONDARY_LIMIT)
    commands = recorded({CHECKOUT_REF: [limited]}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(TimeoutError, match="lookup deadline would pass"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", time.monotonic() + 100)
    assert len(commands) == 1
    assert sleeps == []


def test_a_retry_after_that_is_not_a_number_of_seconds_is_refused(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden", [("Retry-After", "soon")]), SECONDARY_LIMIT)
    commands = recorded({CHECKOUT_REF: [limited]}, monkeypatch)
    with pytest.raises(ValueError, match="cannot read the retry-after header: 'soon'"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 1


def test_a_forbidden_lookup_that_is_not_a_rate_limit_is_not_retried(monkeypatch):
    forbidden = (
        1,
        github('{"message": "Resource not accessible"}', "403 Forbidden"),
        "gh: Resource not accessible (HTTP 403)",
    )
    commands = recorded({CHECKOUT_REF: [forbidden]}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(RuntimeError, match="HTTP 403"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 1
    assert sleeps == []


def test_a_github_answer_without_its_headers_is_refused(monkeypatch):
    recorded({CHECKOUT_REF: fixture("checkout-v7.0.1-ref.json")}, monkeypatch)
    with pytest.raises(ValueError, match="answered without an HTTP status line"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())


IMAGE_COMMAND = ("docker", "buildx", "imagetools", "inspect", "--format", "{{json .Manifest}}", "python:3.13.18-slim")


@pytest.mark.parametrize(
    "stderr",
    [
        "ERROR: toomanyrequests: You have reached your pull rate limit.",
        "ERROR: failed to authorize: TOOMANYREQUESTS: too many requests",
    ],
)
def test_a_registry_that_answers_toomanyrequests_is_retried_and_recovers(stderr, monkeypatch):
    digest = fixture("agentgateway-v1.8.1-index.json")
    commands = recorded({IMAGE_COMMAND: [(1, "", stderr), (1, "", stderr), (0, digest, "")]}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    assert verify_pins.image_digest("python", "3.13.18-slim", later()) == json.loads(digest)["digest"].removeprefix(
        "sha256:"
    )
    assert len(commands) == 3
    assert sleeps == [1, 2]


@pytest.mark.parametrize(
    ("responses", "kind"),
    [
        ({IMAGE_COMMAND: "null"}, "image"),
        ({IMAGE_COMMAND: "[]"}, "image"),
        ({IMAGE_COMMAND: '{"digest": 5}'}, "image"),
        ({CHECKOUT_REF: github("null")}, "action"),
        ({CHECKOUT_REF: github('{"object": []}')}, "action"),
        ({CHECKOUT_REF: github('{"object": {"type": "commit", "sha": 5}}')}, "action"),
    ],
)
def test_a_malformed_upstream_answer_is_reported_as_a_problem(responses, kind, monkeypatch):
    recorded(responses, monkeypatch)
    pin = (
        Pin("image", "python", "3.13.18-slim", NODE)
        if kind == "image"
        else Pin("action", "actions/checkout", "v7.0.1", CHECKOUT)
    )
    problems = verify_pins.mismatches({pin}, verify_pins.RESOLVERS, later())
    assert len(problems) == 1
    assert problems[0].startswith(f"{pin}: cannot resolve {pin.tag}: ")


def test_each_name_and_tag_is_looked_up_once():
    pins = {Pin("image", "python", "3.13.18-slim", NODE), Pin("image", "python", "3.13.18-slim", ARBITRARY)}
    resolve, calls = upstream({("python", "3.13.18-slim"): NODE})
    assert verify_pins.mismatches(pins, {"image": resolve}, later()) == [
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}"
    ]
    assert calls == [("python", "3.13.18-slim")]


def test_a_failed_lookup_is_reported_for_each_pin_and_made_once():
    pins = {Pin("image", "python", "3.13.18-slim", NODE), Pin("image", "python", "3.13.18-slim", ARBITRARY)}
    calls = []

    def unavailable(name, tag, deadline):
        calls.append((name, tag))
        raise RuntimeError("docker buildx imagetools inspect failed: 429 Too Many Requests")

    assert verify_pins.mismatches(pins, {"image": unavailable}, later()) == [
        f"python:3.13.18-slim@sha256:{digest}: cannot resolve 3.13.18-slim: "
        "docker buildx imagetools inspect failed: 429 Too Many Requests"
        for digest in sorted([NODE, ARBITRARY])
    ]
    assert calls == [("python", "3.13.18-slim")]


def test_lookups_run_concurrently_within_the_worker_bound():
    pins = {Pin("image", f"image{index:02d}", "1", NODE) for index in range(verify_pins.WORKERS * 3)}
    lock = threading.Lock()
    state = {"active": 0, "peak": 0}
    tickets = itertools.count()
    gate = threading.Barrier(verify_pins.WORKERS, timeout=3)

    def resolve(name, tag, deadline):
        with lock:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        try:
            if next(tickets) < verify_pins.WORKERS:
                gate.wait()
        finally:
            with lock:
                state["active"] -= 1
        return NODE

    assert verify_pins.mismatches(pins, {"image": resolve}, later()) == []
    assert state["peak"] == verify_pins.WORKERS


def test_the_report_is_sorted_whatever_order_lookups_finish_in():
    pins = {Pin("image", name, "1", digest) for name, digest in (("a", ARBITRARY), ("b", ARBITRARY), ("c", ARBITRARY))}
    release = {"a": threading.Event(), "b": threading.Event(), "c": threading.Event()}

    waited = []

    def resolve(name, tag, deadline):
        if name == "a":
            waited.append(release["c"].wait(10))
        if name == "b":
            waited.append(release["a"].wait(10))
        release[name].set()
        return NODE

    problems = verify_pins.mismatches(pins, {"image": resolve}, later())
    assert waited == [True, True]
    assert problems == [f"{name}:1@sha256:{ARBITRARY}: 1 resolves to sha256:{NODE}" for name in "abc"]


def test_one_failed_lookup_is_reported_beside_the_others_that_ran_concurrently(capsys):
    pins = {Pin("image", name, "1", NODE) for name in ("a", "b", "c")}
    failed = threading.Event()
    waited = []

    def resolve(name, tag, deadline):
        if name == "b":
            failed.set()
            raise RuntimeError("429 Too Many Requests")
        waited.append(failed.wait(3))
        return NODE

    assert verify_pins.mismatches(pins, {"image": resolve}, later()) == [
        f"b:1@sha256:{NODE}: cannot resolve 1: 429 Too Many Requests"
    ]
    assert waited == [True, True]
    assert capsys.readouterr().out.splitlines() == [f"ok a:1@sha256:{NODE}", f"ok c:1@sha256:{NODE}"]


def test_an_unexpected_exception_is_reported_for_its_pin_and_the_others_still_report(capsys):
    pins = {Pin("image", name, "1", NODE) for name in ("a", "b", "c")}

    def resolve(name, tag, deadline):
        if name == "b":
            raise ZeroDivisionError("boom")
        return NODE

    assert verify_pins.mismatches(pins, {"image": resolve}, later()) == [
        f"b:1@sha256:{NODE}: cannot resolve 1: unexpected ZeroDivisionError: boom"
    ]
    assert capsys.readouterr().out.splitlines() == [f"ok a:1@sha256:{NODE}", f"ok c:1@sha256:{NODE}"]


def test_a_lookup_that_starts_after_the_deadline_is_reported_without_calling_the_resolver():
    pins = {Pin("image", "a", "1", NODE), Pin("action", "o/r", "v1", CHECKOUT)}
    resolve, calls = upstream({("a", "1"): NODE, ("o/r", "v1"): CHECKOUT})
    problems = verify_pins.mismatches(pins, {"image": resolve, "action": resolve}, time.monotonic() - 1)
    assert calls == []
    assert [problem.split(": ")[0] for problem in problems] == [str(pin) for pin in sorted(pins)]
    assert all("lookup deadline passed" in problem for problem in problems)


def test_a_command_gets_the_time_left_capped_at_the_call_timeout(monkeypatch):
    seen = []

    def run(command, **kwargs):
        seen.append(kwargs["timeout"])
        return subprocess.CompletedProcess(command, 0, "out", "")

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    verify_pins.run("x", host="h", deadline=time.monotonic() + 10, env={})
    verify_pins.run("x", host="h", deadline=time.monotonic() + 1000, env={})
    assert 9 < seen[0] <= 10
    assert seen[1] == verify_pins.TIMEOUT_SECONDS


def test_no_command_starts_once_the_deadline_has_passed(monkeypatch):
    commands = recorded({CHECKOUT_REF: [(0, "x", "")]}, monkeypatch)
    with pytest.raises(TimeoutError, match="lookup deadline passed"):
        verify_pins.run(*CHECKOUT_REF, host="h", deadline=time.monotonic() - 1, env={})
    assert commands == []


def test_a_retry_that_would_sleep_past_the_deadline_stops_at_once(monkeypatch):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 1, "", "HTTP 429: rate limit exceeded")

    sleeps = []
    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(TimeoutError, match="lookup deadline would pass"):
        verify_pins.run("x", host="h", deadline=time.monotonic() + 1.5, env={})
    assert len(commands) == 2
    assert sleeps == [1]


def test_an_answer_that_arrives_after_the_deadline_is_refused():
    def late(name, tag, deadline):
        time.sleep(max(0.0, deadline - time.monotonic()) + 0.1)
        return NODE

    answer = verify_pins.lookup({"image": late}, ("image", "a", "1"), time.monotonic() + 0.2)
    assert isinstance(answer, TimeoutError)
    assert str(answer) == f"the answer arrived after the {verify_pins.LOOKUP_DEADLINE_SECONDS} s lookup deadline"


def test_an_answer_that_arrives_after_the_deadline_is_a_per_pin_problem():
    pin = Pin("image", "a", "1", NODE)

    def late(name, tag, deadline):
        time.sleep(max(0.0, deadline - time.monotonic()) + 0.1)
        return NODE

    assert verify_pins.mismatches({pin}, {"image": late}, time.monotonic() + 0.2) == [
        f"{pin}: cannot resolve 1: no answer within the {verify_pins.LOOKUP_DEADLINE_SECONDS} s lookup deadline"
    ]


def test_git_and_compose_commands_get_the_time_left_and_none_start_after_the_deadline(monkeypatch, tmp_path):
    git(tmp_path, "init", "--quiet")
    seen = []
    started = []

    def run(command, **kwargs):
        seen.append(kwargs["timeout"])
        return subprocess.CompletedProcess(command, 0, '{"services": {}}' if "compose" in command else "", "")

    class Timer(threading.Timer):
        def __init__(self, interval, function):
            seen.append(interval)
            super().__init__(interval, function)

    class Popen(subprocess.Popen):
        def __init__(self, args, **kwargs):
            started.append(args)
            super().__init__(args, **kwargs)

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    monkeypatch.setattr(verify_pins.threading, "Timer", Timer)
    monkeypatch.setattr(verify_pins.subprocess, "Popen", Popen)
    monkeypatch.setattr(verify_pins, "TIMEOUT_SECONDS", 1_000_000)
    for left in (100_000, 300_000):
        seen.clear()
        soon = time.monotonic() + left
        verify_pins.tracked(tmp_path, "*.py", deadline=soon)
        assert list(verify_pins.grep(tmp_path, None, "^", ".", deadline=soon)) == []
        verify_pins.compose_services(tmp_path, "c.yaml", soon)
        assert list(verify_pins.blob_contents(tmp_path, [], soon)) == []
        assert len(seen) == 4
        assert all(left - 10_000 < timeout <= left for timeout in seen)
    passed = time.monotonic() - 1
    for call in (
        lambda: verify_pins.tracked(tmp_path, "*.py", deadline=passed),
        lambda: list(verify_pins.grep(tmp_path, None, "^", ".", deadline=passed)),
        lambda: verify_pins.compose_services(tmp_path, "c.yaml", passed),
        lambda: list(verify_pins.blob_contents(tmp_path, [], passed)),
    ):
        with pytest.raises(TimeoutError, match="deadline passed before this command started"):
            call()
    assert len(seen) == 4
    assert len(started) == 6


def test_one_budget_covers_the_site_checks_and_the_lookups(repository, monkeypatch):
    commit(repository, {"examples/compose.yaml": f"services:\n  app:\n    image: {PINNED}\n"})
    real = subprocess.run
    seen = []
    deadlines = []

    def run(command, **kwargs):
        seen.append(kwargs["timeout"])
        return real(command, **kwargs)

    class Timer(threading.Timer):
        def __init__(self, interval, function):
            seen.append(interval)
            super().__init__(interval, function)

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    monkeypatch.setattr(verify_pins.threading, "Timer", Timer)
    monkeypatch.setattr(verify_pins, "LOOKUP_DEADLINE_SECONDS", 30)
    resolve, _ = upstream({("docker.io/library/busybox", "1.37.0"): NODE})

    def resolve_recording(name, tag, deadline):
        deadlines.append(deadline)
        return resolve(name, tag, deadline)

    started = time.monotonic()
    verify_pins.verify(repository, None, {"image": resolve_recording, "action": resolve_recording})
    finished = time.monotonic()
    assert len(seen) >= 12
    assert len(deadlines) > 1
    assert len(set(deadlines)) == 1
    assert started + 30 <= deadlines[0] <= finished + 30
    assert all(0 < timeout <= 30 for timeout in seen)


def test_a_command_timing_out_inside_the_site_checks_is_reported_not_raised(repository, monkeypatch):
    monkeypatch.setattr(verify_pins, "LOOKUP_DEADLINE_SECONDS", 0)
    resolve, _ = upstream({})
    problems = verify_pins.verify(repository, None, {"image": resolve, "action": resolve})
    assert len(problems) == 1
    assert "TimeoutError" in problems[0]
    assert "deadline passed before this command started" in problems[0]


def test_a_lookup_that_hangs_in_python_is_reported_at_the_deadline(capsys):
    pins = {Pin("image", "a", "1", NODE), Pin("image", "b", "1", NODE)}
    stop = threading.Event()
    timer = threading.Timer(5, stop.set)
    timer.start()

    def resolve(name, tag, deadline):
        while name == "b" and not stop.is_set():
            pass
        return NODE

    started = time.monotonic()
    try:
        problems = verify_pins.mismatches(pins, {"image": resolve}, started + 0.5)
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        timer.cancel()
    assert elapsed < 2
    assert problems == [
        f"b:1@sha256:{NODE}: cannot resolve 1: "
        f"no answer within the {verify_pins.LOOKUP_DEADLINE_SECONDS} s lookup deadline"
    ]
    assert capsys.readouterr().out.splitlines() == [f"ok a:1@sha256:{NODE}"]


def test_the_process_exits_at_the_deadline_while_a_lookup_hangs_in_python():
    script = (
        "import sys, time\n"
        f"sys.path.insert(0, {str(ROOT / 'scripts')!r})\n"
        "import verify_pins\n"
        "def hang(name, tag, deadline):\n"
        "    while True:\n"
        "        pass\n"
        f"pins = {{verify_pins.Pin('image', 'a', '1', {NODE!r})}}\n"
        "print(verify_pins.mismatches(pins, {'image': hang}, time.monotonic() + 0.5))\n"
    )
    started = time.monotonic()
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=15, check=False)
    assert time.monotonic() - started < 10
    assert result.returncode == 0, result.stderr
    assert "no answer within" in result.stdout


def test_concurrent_checks_each_keep_their_own_deadline():
    pins = {Pin("image", "a", "1", NODE)}
    started = threading.Event()
    release = threading.Event()
    results = {}

    def slow(name, tag, deadline):
        started.set()
        release.wait(5)
        return NODE

    def check_long():
        results["long"] = verify_pins.mismatches(pins, {"image": slow}, later())

    long = threading.Thread(target=check_long)
    long.start()
    assert started.wait(5)
    resolve, calls = upstream({("a", "1"): NODE})
    results["passed"] = verify_pins.mismatches(pins, {"image": resolve}, time.monotonic() - 1)
    release.set()
    long.join(5)
    assert calls == []
    assert results["long"] == []
    assert len(results["passed"]) == 1
    assert "lookup deadline passed" in results["passed"][0]
    assert not hasattr(verify_pins, "DEADLINE")


def test_a_subprocess_timeout_is_reported_not_raised(repository, monkeypatch):
    def run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    resolve, _ = upstream({})
    problems = verify_pins.verify(repository, None, {"image": resolve, "action": resolve})
    assert len(problems) == 1
    assert "TimeoutExpired" in problems[0]


def test_the_retry_backoff_is_jittered(monkeypatch):
    throttled = (1, "", "HTTP 429: rate limit exceeded")
    recorded({CHECKOUT_REF: [throttled] * 4}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    monkeypatch.setattr(verify_pins, "JITTER", lambda: 0.5)
    with pytest.raises(RuntimeError):
        verify_pins.run(*CHECKOUT_REF, host="h", deadline=later(), env={})
    assert sleeps == [1.5, 3.0]


def git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        env={"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        check=True,
        timeout=30,
    )


def commit(repo, files):
    for path, text in files.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text)
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", "change")


@pytest.fixture
def repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "--quiet", "--initial-branch", "main")
    commit(
        repo,
        {
            "Dockerfile": f"FROM python:3.13.18-slim@sha256:{NODE}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox@sha256:{NODE}"\n',
            ".github/workflows/ci.yml": f"steps:\n  - uses: actions/checkout@{CHECKOUT} # v7.0.1\n",
            "tests/test_fake.py": f'IMAGE = "registry.example/bailiff@sha256:{"a" * 64}"\n',
        },
    )
    return repo


def test_a_pull_request_resolves_only_the_pins_it_adds_or_changes(repository):
    commit(
        repository,
        {
            "Dockerfile": f"FROM python:3.13.18-slim@sha256:{ARBITRARY}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            "compose.yaml": f"services:\n  jaeger:\n    image: jaegertracing/jaeger:2.23.0@sha256:{NODE}\n",
            ".github/workflows/ci.yml": f"steps:\n  - uses: actions/checkout@{CHECKOUT} # v7.0.1\n",
        },
    )
    resolve, calls = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("jaegertracing/jaeger", "2.23.0"): NODE,
        }
    )
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert problems == [f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}"]
    assert sorted(calls) == [
        ("docker.io/library/busybox", "1.37.0"),
        ("jaegertracing/jaeger", "2.23.0"),
        ("python", "3.13.18-slim"),
    ]


STALE_FROM = f"FROM python:3.13.18-slim@sha256:{ARBITRARY}\n"


@pytest.mark.parametrize(
    "files",
    [{"b/Dockerfile": STALE_FROM}, {"a/Dockerfile": STALE_FROM + STALE_FROM}],
    ids=["another_file", "same_file"],
)
def test_a_pull_request_that_adds_a_copy_of_a_wrong_pin_already_on_the_base_is_checked(files, repository):
    commit(repository, {"a/Dockerfile": STALE_FROM, "kubernetes.py": f'BUSYBOX = "busybox:1.37.0@sha256:{NODE}"\n'})
    commit(repository, files)
    resolve, calls = upstream({("python", "3.13.18-slim"): NODE})
    assert verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve}) == [
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}"
    ]
    assert calls == [("python", "3.13.18-slim")]


WRONG_ACTION = "b" * 40
HIDDEN_PINS = {
    "dockerfile_without_diff": (
        {".gitattributes": "Dockerfile -diff\n"},
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}",
    ),
    "everything_binary": (
        {".gitattributes": "* binary\n"},
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}",
    ),
    "dockerfile_with_a_nul_byte": (
        {"Dockerfile": f"# \0\nFROM python:3.13.18-slim@sha256:{ARBITRARY}\n"},
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}",
    ),
    "workflow_without_diff": (
        {
            ".gitattributes": "*.yml -diff\n",
            ".github/workflows/ci.yml": f"steps:\n  - uses: actions/checkout@{WRONG_ACTION} # v7.0.1\n",
        },
        f"actions/checkout@{WRONG_ACTION} # v7.0.1: v7.0.1 resolves to {CHECKOUT}",
    ),
}


@pytest.mark.parametrize("name", HIDDEN_PINS)
def test_a_wrong_pin_in_a_file_git_treats_as_binary_is_still_checked(name, repository):
    files, expected = HIDDEN_PINS[name]
    commit(
        repository,
        {
            "Dockerfile": f"FROM python:3.13.18-slim@sha256:{ARBITRARY}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            **files,
        },
    )
    resolve, _ = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("actions/checkout", "v7.0.1"): CHECKOUT,
        }
    )
    assert expected in verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})


def test_a_wrong_pin_on_a_line_that_is_not_utf8_is_still_checked(repository, monkeypatch):
    monkeypatch.setenv("LC_ALL", "C.UTF-8")
    (repository / "deploy").mkdir()
    (repository / "deploy" / "run.sh").write_bytes(
        f"docker run python:3.13.18-slim@sha256:{ARBITRARY} \xff\n".encode("latin-1")
    )
    commit(repository, {"kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n'})
    resolve, _ = upstream({("python", "3.13.18-slim"): NODE, ("docker.io/library/busybox", "1.37.0"): NODE})
    assert verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve}) == [
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}",
    ]


GITATTRIBUTES = "is a .gitattributes file, which can make the checkout differ from the commit the pins are read from"


def test_a_wrong_pin_in_a_file_checked_out_in_another_encoding_is_still_checked(repository, tmp_path):
    (repository / "deploy").mkdir()
    (repository / "deploy" / "run.sh").write_bytes(
        f"docker run python:3.13.18-slim@sha256:{ARBITRARY}\n".encode("utf-16")
    )
    commit(
        repository,
        {
            ".gitattributes": "*.sh working-tree-encoding=UTF-16\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
        },
    )
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "--quiet", str(repository), str(clone))
    assert (clone / "deploy" / "run.sh").read_bytes()[:2] in (b"\xff\xfe", b"\xfe\xff")
    resolve, _ = upstream({("python", "3.13.18-slim"): NODE, ("docker.io/library/busybox", "1.37.0"): NODE})
    assert verify_pins.verify(clone, "HEAD^1", {"image": resolve, "action": resolve}) == [
        f".gitattributes: {GITATTRIBUTES}",
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}",
    ]


@pytest.mark.parametrize("attributes", [".gitattributes", "app/.gitattributes"])
def test_a_pin_that_only_appears_in_the_checkout_is_refused(attributes, repository, tmp_path):
    hidden = f"FROM python:3.13.18@sha256:{ARBITRARY}\n"
    target = "Dockerfile" if attributes.startswith("app/") else "app/Dockerfile"
    commit(
        repository,
        {
            attributes: f"{target} working-tree-encoding=UTF-16BE\n",
            "app/Dockerfile": hidden,
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
        },
    )
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "--quiet", str(repository), str(clone))
    assert (clone / "app" / "Dockerfile").read_text() == hidden
    resolve, calls = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("actions/checkout", "v7.0.1"): CHECKOUT,
        }
    )
    problems = verify_pins.verify(clone, None, {"image": resolve, "action": resolve})
    assert problems == [f"{attributes}: {GITATTRIBUTES}"]
    assert ("python", "3.13.18") not in calls


SYMLINK = "is a symbolic link, and the pins in the file it points to may not be checked"


@pytest.mark.parametrize(
    ("link", "target"), [("deploy/run.sh", "../tests/x.sh"), ("deploy/fixtures", "../tests"), ("run.sh", "Dockerfile")]
)
def test_a_symlink_in_the_image_paths_is_refused(link, target, repository):
    commit(
        repository,
        {
            "tests/x.sh": f"docker run python:3.13.18-slim@sha256:{ARBITRARY}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
        },
    )
    (repository / link).parent.mkdir(parents=True, exist_ok=True)
    (repository / link).symlink_to(target)
    git(repository, "add", "--all")
    git(repository, "commit", "--quiet", "--no-gpg-sign", "--message", "link")
    resolve, calls = upstream({("python", "3.13.18-slim"): NODE, ("actions/checkout", "v7.0.1"): CHECKOUT})
    assert verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve}) == [f"{link}: {SYMLINK}"]
    assert calls == []


def test_every_pin_is_resolved_without_a_base(repository):
    commit(repository, {"kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n'})
    resolve, calls = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("actions/checkout", "v7.0.1"): CHECKOUT,
        }
    )
    assert verify_pins.verify(repository, None, {"image": resolve, "action": resolve}) == []
    assert len(calls) == 3


def test_every_problem_is_reported_before_exiting(repository):
    commit(
        repository,
        {
            "Dockerfile": f"FROM python:3.13.18-slim@sha256:{ARBITRARY}\n",
            ".github/workflows/ci.yml": (
                f"steps:\n  - uses: actions/checkout@{CHECKOUT} # v7.0.1\n  - uses: actions/cache@{'a' * 40} # v6.1.0\n"
            ),
        },
    )

    def resolve(name, tag, deadline):
        if name == "actions/cache":
            raise RuntimeError("gh api repos/actions/cache/git/ref/tags/v6.1.0 failed: HTTP 404")
        return {("python", "3.13.18-slim"): NODE, ("actions/checkout", "v7.0.1"): CHECKOUT}[name, tag]

    problems = verify_pins.verify(repository, None, {"image": resolve, "action": resolve})
    assert problems == [
        f'cannot check a digest without a name:tag: BUSYBOX = "docker.io/library/busybox@sha256:{NODE}"',
        f"actions/cache@{'a' * 40} # v6.1.0: cannot resolve v6.1.0: "
        "gh api repos/actions/cache/git/ref/tags/v6.1.0 failed: HTTP 404",
        f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}",
    ]


def test_every_workflow_line_with_a_uses_key_is_checked(repository):
    hostile = [
        "  -  uses: evil-org/two-space@main",
        "  - {uses: evil-org/flow@main}",
        '  - "uses": evil-org/quoted@main',
        "  - uses : evil-org/spaced@main",
        '  - "u\\x73es": evil-org/escaped@main',
    ]
    commit(
        repository,
        {
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            ".github/workflows/evil.yml": "steps:\n" + "\n".join(hostile) + "\n",
        },
    )
    resolve, calls = upstream({("docker.io/library/busybox", "1.37.0"): NODE})
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert sorted(problems) == sorted(
        f"cannot check a uses: without owner/repo@<sha> # <tag>: {line.strip()}" for line in hostile
    )


def test_an_unpinned_image_behind_a_commented_pin_fails(repository):
    commit(
        repository,
        {
            "kubernetes.py": (
                f'# BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n'
                'BUSYBOX = "attacker.example/evil:latest"\n'
                'POD = {"image": BUSYBOX}\n'
            ),
        },
    )
    resolve, _ = upstream({("docker.io/library/busybox", "1.37.0"): NODE, ("python", "3.13.18-slim"): NODE})
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert problems == [f"kubernetes.py:3: {UNPINNED}: BUSYBOX"]


def test_images_are_checked_where_dockerfiles_compose_files_and_workflows_use_them(repository):
    commit(
        repository,
        {
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            "deploy/Dockerfile.minter": "FROM registry.example/malware:v1\n",
            "examples/compose.yaml": "services:\n  app:\n    image: evil.example/backdoor:latest\n",
            ".github/workflows/ci.yml": (
                f"jobs:\n  a:\n    container: node:26\n    steps:\n      - uses: actions/checkout@{CHECKOUT} # v7.0.1\n"
            ),
            "tests/Dockerfile": "FROM test-only:latest\n",
        },
    )
    resolve, _ = upstream({("docker.io/library/busybox", "1.37.0"): NODE})
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert sorted(problems) == [
        ".github/workflows/ci.yml:3: cannot check a job container or service image: container: node:26",
        f"deploy/Dockerfile.minter: {UNPINNED}: FROM registry.example/malware:v1",
        f"examples/compose.yaml: service app: {UNPINNED}: image: evil.example/backdoor:latest",
    ]


def test_explicit_and_alias_keys_are_refused_in_compose_files_and_workflows(repository):
    commit(
        repository,
        {
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            "examples/compose.yaml": "services:\n  app:\n    ? image\n    : evil.example/backdoor:latest\n",
            ".github/workflows/ci.yml": "x: &k uses\njobs:\n  a:\n    steps:\n      - *k : evil/a@main\n",
        },
    )
    resolve, _ = upstream({("docker.io/library/busybox", "1.37.0"): NODE})
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert sorted(problems) == [
        f".github/workflows/ci.yml:5: {verify_pins.UNREADABLE_KEY}: - *k : evil/a@main",
        f"examples/compose.yaml: cannot resolve the compose file: {verify_pins.NOT_RESOLVED}",
        f"examples/compose.yaml:3: {verify_pins.UNREADABLE_KEY}: ? image",
        f"examples/compose.yaml:4: {verify_pins.UNREADABLE_KEY}: : evil.example/backdoor:latest",
    ]


def test_a_checkout_without_pins_fails(tmp_path):
    repo = tmp_path / "empty"
    repo.mkdir()
    git(repo, "init", "--quiet", "--initial-branch", "main")
    commit(repo, {"README.md": "nothing pinned\n"})
    resolve, calls = upstream({})
    assert verify_pins.verify(repo, None, {"image": resolve, "action": resolve}) == ["found no pins"]
    assert calls == []


def test_the_command_line_exits_non_zero_on_a_mismatch(repository, monkeypatch, capsys):
    commit(repository, {"kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{ARBITRARY}"\n'})
    resolve, _ = upstream({("docker.io/library/busybox", "1.37.0"): NODE})
    monkeypatch.setattr(verify_pins, "RESOLVERS", {"image": resolve, "action": resolve})
    assert verify_pins.main(["--root", str(repository), "--base", "HEAD^1"]) == 1
    assert capsys.readouterr().err == (
        f"pin check: docker.io/library/busybox:1.37.0@sha256:{ARBITRARY}: 1.37.0 resolves to sha256:{NODE}\n"
    )


def test_each_problem_is_printed_on_one_line_with_control_characters_escaped(tmp_path, monkeypatch, capsys):
    problems = ["a\nb/action.yml: caf\u00e9", "c\r\t\x1b[31m\x85\u2028\u202ed", "plain: x"]
    monkeypatch.setattr(verify_pins, "verify", lambda root, base, resolvers: problems)
    assert verify_pins.main(["--root", str(tmp_path)]) == 1
    assert capsys.readouterr().err == (
        "pin check: a\\nb/action.yml: caf\u00e9\npin check: c\\r\\t\\x1b[31m\\x85\\u2028\\u202ed\npin check: plain: x\n"
    )


@pytest.mark.parametrize(
    ("directory", "printed"),
    [
        ("::warning::a", "::warning::a"),
        (" ::warning::a", " ::warning::a"),
        ("a##[warning]b", "a## [warning]b"),
        ("a###[warning]##[error]b", "a### [warning]## [error]b"),
    ],
)
def test_a_path_in_a_problem_cannot_be_read_as_a_workflow_command(directory, printed, repository, monkeypatch, capsys):
    commit(repository, {f"{directory}/action.yml": "runs: {}\n"})
    recorded_resolutions(monkeypatch)
    assert verify_pins.main(["--root", str(repository)]) == 1
    output = capsys.readouterr()
    lines = output.out.splitlines() + output.err.splitlines()
    assert f"pin check: {printed}/action.yml: {verify_pins.LOCAL_ACTION}" in lines
    assert not any(line.lstrip().startswith("::") or "##[" in line for line in lines)


def test_a_python_warning_from_a_checked_file_is_not_printed(repository):
    path = "::warning::x/a.py"
    commit(repository, {path: 'x = "\\d ##[warning]"\ny = {"image": "busybox"}\n'})
    result = subprocess.run(
        [sys.executable, verify_pins.__file__, "--root", ".", "--base", "HEAD"],
        cwd=repository,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    lines = result.stdout.splitlines() + result.stderr.splitlines()
    assert result.returncode == 1
    assert f"pin check: {path}:2: {verify_pins.UNPINNED}: 'busybox'" in lines
    assert not any(line.lstrip().startswith("::") or "##[" in line for line in lines), lines


def test_only_gh_gets_the_github_token(repository, tmp_path, monkeypatch):
    commit(repository, {"kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n'})
    log = tmp_path / "tokens.log"
    directory = tmp_path / "bin"
    directory.mkdir()
    answers = {
        "git": f'exec "{shutil.which("git")}" "$@"',
        "docker": f"printf '%s' '{{\"digest\": \"sha256:{NODE}\"}}'",
        "gh": f'printf \'HTTP/2.0 200 OK\\n\\n{{"object": {{"type": "commit", "sha": "{CHECKOUT}"}}}}\'',
    }
    for name, answer in answers.items():
        script = directory / name
        script.write_text(f'#!/bin/sh\necho "{name} ${{GH_TOKEN-unset}}" >> "{log}"\n{answer}\n')
        script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("GH_TOKEN", "token-value")
    monkeypatch.setattr(verify_pins, "GITHUB_CREDENTIALS", {}, raising=False)
    assert verify_pins.main(["--root", str(repository)]) == 0
    assert set(log.read_text().splitlines()) == {"git unset", "docker unset", "gh token-value"}


def test_each_child_gets_only_its_allowlisted_environment(repository, tmp_path, monkeypatch):
    commit(
        repository,
        {
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            "examples/compose.yaml": f"services:\n  a:\n    image: {PINNED}\n",
        },
    )
    seen = []
    real_run = subprocess.run

    def run(command, **kwargs):
        seen.append((command[0], kwargs.get("env")))
        if command[0] == "git":
            return real_run(command, **kwargs)
        if command[:2] == ["docker", "compose"]:
            return subprocess.CompletedProcess(command, 0, json.dumps({"services": {"a": {"image": PINNED}}}), "")
        if command[0] == "docker":
            return subprocess.CompletedProcess(command, 0, json.dumps({"digest": f"sha256:{NODE}"}), "")
        body = github(json.dumps({"object": {"type": "commit", "sha": CHECKOUT}}))
        return subprocess.CompletedProcess(command, 0, body, "")

    class Popen(subprocess.Popen):
        def __init__(self, args, **kwargs):
            seen.append((args[0], kwargs.get("env")))
            super().__init__(args, **kwargs)

    for key in [key for key in os.environ if key.startswith("DOCKER_")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("LC_ALL", "C.UTF-8")
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/docker.sock")
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "docker"))
    monkeypatch.setenv("DOCKER_AUTH_CONFIG", "auth-value")
    monkeypatch.setenv("RUNNER_SECRET", "runner-value")
    monkeypatch.setenv("GH_TOKEN", "gh-value")
    monkeypatch.setenv("GITHUB_TOKEN", "github-value")
    monkeypatch.setattr(verify_pins, "GITHUB_CREDENTIALS", {})
    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    monkeypatch.setattr(verify_pins.subprocess, "Popen", Popen)
    assert verify_pins.main(["--root", str(repository)]) == 0
    base = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "LC_ALL": "C"}
    expected = {
        "git": base,
        "docker": {**base, "DOCKER_HOST": "unix:///run/docker.sock", "DOCKER_CONFIG": str(tmp_path / "docker")},
        "gh": {**base, "GH_TOKEN": "gh-value", "GITHUB_TOKEN": "github-value"},
    }
    assert {name for name, _ in seen} == {"git", "docker", "gh"}
    assert [(name, env) for name, env in seen if env != expected[name]] == []


def recorded_resolutions(monkeypatch):
    calls = []

    def resolve(root, path, deadline):
        calls.append(path)
        return {}

    monkeypatch.setattr(verify_pins, "compose_services", resolve)
    return calls


def test_every_tracked_yaml_file_outside_github_is_resolved_whatever_it_contains(repository, monkeypatch):
    commit(
        repository,
        {
            "examples/plain.yaml": "services:\n  a:\n    build: .\n",
            "examples/quoted.yaml": '"services":\n  a:\n    extends: b\n  b:\n    build: .\n',
            "tests/fixtures/x.compose.yaml": "services:\n  a:\n    build: .\n",
            ".github/dependabot.yml": "version: 2\n",
        },
    )
    calls = recorded_resolutions(monkeypatch)
    verify_pins.site_errors(repository, later())
    assert sorted(calls) == ["examples/plain.yaml", "examples/quoted.yaml", "tests/fixtures/x.compose.yaml"]


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
def test_an_unpinned_image_behind_a_quoted_services_key_and_an_extends_is_refused(repository):
    commit(
        repository,
        {
            "examples/c.yaml": '"services":\n  child:\n    extends:\n      file: x.yaml\n      service: evil\n',
            "examples/x.yaml": EVIL,
        },
    )
    assert verify_pins.site_errors(repository, later()) == [
        f"examples/c.yaml: service child: {UNPINNED}: image: evil:latest",
        f"examples/x.yaml: service evil: {UNPINNED}: image: evil:latest",
    ]


LOCAL_BUILD = "services:\n  app:\n    image: app:dev\n    pull_policy: never\n    build:\n"
INTERPOLATED = "cannot check a build input that compose interpolates"
NOT_A_CONTEXT = "service app: build context is not a directory in the repository: "
UNDER_TESTS = "Dockerfile is under tests/, where pins are not checked"
CACHE_FROM = "build cache_from imports layers this check does not pin"
SBOM = "build sbom may only be true or false, since a generator image is not pinned"
BUILDS = {
    "dockerfile_inline": (
        "      context: .\n      dockerfile_inline: |\n        FROM evil:latest\n",
        {},
        f"examples/c.yaml: service app: dockerfile_inline: {UNPINNED}: FROM evil:latest",
    ),
    "dockerfile_under_tests": (
        "      context: ..\n      dockerfile: tests/Dockerfile\n",
        {"tests/Dockerfile": "FROM evil:latest\n"},
        f"examples/c.yaml: service app: {UNDER_TESTS}: tests/Dockerfile",
    ),
    "dockerfile_outside": (
        "      context: .\n      dockerfile: /etc/hosts\n",
        {},
        "examples/c.yaml: service app: Dockerfile is not a tracked file in the repository: /etc/hosts",
    ),
    "remote_url": (
        "      context: https://github.com/evil/repo.git\n",
        {},
        f"examples/c.yaml: {NOT_A_CONTEXT}https://github.com/evil/repo.git",
    ),
    "remote_git": (
        "      context: git@github.com:evil/repo.git\n",
        {},
        f"examples/c.yaml: {NOT_A_CONTEXT}git@github.com:evil/repo.git",
    ),
    "context_outside": ("      context: ../..\n", {}, f"examples/c.yaml: {NOT_A_CONTEXT}/"),
    "additional_remote": (
        "      context: .\n      additional_contexts:\n        base: https://github.com/evil/repo.git\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        "examples/c.yaml: service app: additional_contexts base is not a directory in the repository: "
        "https://github.com/evil/repo.git",
    ),
    "interpolated_dockerfile": (
        '      context: ..\n      dockerfile: "${DF:-tests/Dockerfile.evil}"\n',
        {"${DF:-tests/Dockerfile.evil}": f"FROM {PINNED}\n", "tests/Dockerfile.evil": "FROM alpine:latest\n"},
        f"examples/c.yaml: service app: {INTERPOLATED}: dockerfile: ${{DF:-tests/Dockerfile.evil}}",
    ),
    "interpolated_context": (
        '      context: "${CTX}"\n',
        {
            "examples/${CTX}/Dockerfile": f"FROM {PINNED}\n",
            "examples/.env": "CTX=https://github.com/docker/getting-started.git\n",
        },
        f"examples/c.yaml: service app: {INTERPOLATED}: context: ",
    ),
    "interpolated_additional_context": (
        '      context: .\n      additional_contexts:\n        base: "${BASE}"\n',
        {"examples/Dockerfile": f"FROM {PINNED}\n", "examples/${BASE}/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {INTERPOLATED}: additional_contexts base: ",
    ),
    "interpolated_dockerfile_inline": (
        f"      context: .\n      dockerfile_inline: |\n        FROM {PINNED}\n        ${{EXTRA}}\n",
        {"examples/.env": 'EXTRA="FROM evil:latest"\n'},
        f"examples/c.yaml: service app: {INTERPOLATED}: dockerfile_inline: ",
    ),
    "interpolated_arg_name": (
        "      context: .\n      args:\n        - ${K}=docker/dockerfile:1\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n", "examples/.env": "K=BUILDKIT_SYNTAX\n"},
        f"examples/c.yaml: service app: {INTERPOLATED}: args: ${{K}}=docker/dockerfile:1",
    ),
    "cache_from": (
        "      context: .\n      cache_from:\n        - evil/cache:latest\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {CACHE_FROM}: ['evil/cache:latest']",
    ),
    "cache_from_registry": (
        "      context: .\n      cache_from:\n        - type=registry,ref=evil/cache\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {CACHE_FROM}: ",
    ),
    "interpolated_target": (
        '      context: .\n      target: "${T}"\n',
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {INTERPOLATED}: target: ${{T}}",
    ),
    "interpolated_network": (
        '      context: .\n      network: "${N}"\n',
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {INTERPOLATED}: network: ${{N}}",
    ),
    "interpolated_ssh": (
        "      context: .\n      ssh:\n        - default=${S}\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {INTERPOLATED}: ssh: ",
    ),
    "interpolated_secrets": (
        '      context: .\n      secrets:\n        - "${X}"\n',
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {INTERPOLATED}: secrets: ",
    ),
    "sbom_generator": (
        "      context: .\n      sbom: generator=evil/scan:latest\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml: service app: {SBOM}: generator=evil/scan:latest",
    ),
    "syntax_arg": (
        "      context: .\n      args:\n        BUILDKIT_SYNTAX: docker/dockerfile:1\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml:8: {UNPINNED}: BUILDKIT_SYNTAX: docker/dockerfile:1",
    ),
    "syntax_arg_list": (
        "      context: .\n      args:\n        - BUILDKIT_SYNTAX=docker/dockerfile:1\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml:8: {UNPINNED}: - BUILDKIT_SYNTAX=docker/dockerfile:1",
    ),
    "syntax_arg_from_environment": (
        "      context: .\n      args:\n        - BUILDKIT_SYNTAX\n",
        {"examples/Dockerfile": f"FROM {PINNED}\n"},
        f"examples/c.yaml:8: {UNPINNED}: - BUILDKIT_SYNTAX",
    ),
}


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize("name", BUILDS)
def test_a_local_build_that_pulls_an_unpinned_or_remote_input_is_refused(name, repository):
    build, files, expected = BUILDS[name]
    commit(repository, {"examples/c.yaml": LOCAL_BUILD + build, **files})
    errors = verify_pins.site_errors(repository, later())
    assert any(error.startswith(expected) for error in errors), errors


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize(
    ("build", "dockerfile"),
    [
        ("      context: ..\n      dockerfile: tests/Dockerfile\n", "tests/Dockerfile"),
        ("      context: ../tests\n", "tests/Dockerfile"),
    ],
)
def test_a_local_build_from_a_pinned_dockerfile_under_tests_is_refused(build, dockerfile, repository):
    commit(
        repository,
        {
            "examples/c.yaml": LOCAL_BUILD + build,
            "tests/Dockerfile": f"FROM evil/base:1.0@sha256:{ARBITRARY}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
        },
    )
    resolve, calls = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("actions/checkout", "v7.0.1"): CHECKOUT,
        }
    )
    assert verify_pins.verify(repository, None, {"image": resolve, "action": resolve}) == [
        f"examples/c.yaml: service app: {UNDER_TESTS}: {dockerfile}"
    ]
    assert ("evil/base", "1.0") not in calls


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
def test_a_local_build_from_a_dockerfile_named_in_another_letter_case_is_refused(repository):
    commit(
        repository,
        {
            "examples/c.yaml": LOCAL_BUILD + "      context: ..\n      dockerfile: Tests/Dockerfile\n",
            "tests/Dockerfile": f"FROM evil/base:1.0@sha256:{ARBITRARY}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
        },
    )
    resolve, calls = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("actions/checkout", "v7.0.1"): CHECKOUT,
        }
    )
    assert verify_pins.verify(repository, None, {"image": resolve, "action": resolve}) == [
        "examples/c.yaml: service app: Dockerfile is not a tracked file in the repository: Tests/Dockerfile"
    ]
    assert ("evil/base", "1.0") not in calls


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
def test_a_compose_file_under_tests_may_build_a_dockerfile_under_tests(repository):
    commit(
        repository,
        {
            "tests/c.yaml": LOCAL_BUILD + "      context: .\n",
            "tests/Dockerfile": f"FROM {PINNED}\n",
        },
    )
    assert verify_pins.site_errors(repository, later()) == []


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize("line", [f"BUILDKIT_SYNTAX: {PINNED}", f"- BUILDKIT_SYNTAX={PINNED}"])
def test_a_local_build_whose_buildkit_syntax_arg_is_pinned_is_allowed(line, repository):
    commit(
        repository,
        {
            "examples/c.yaml": LOCAL_BUILD + f"      context: .\n      args:\n        {line}\n",
            "examples/Dockerfile": f"FROM {PINNED}\n",
        },
    )
    assert verify_pins.site_errors(repository, later()) == []


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize("value", ["true", "false"])
def test_a_local_build_with_a_plain_sbom_switch_is_allowed(value, repository):
    commit(
        repository,
        {
            "examples/c.yaml": LOCAL_BUILD + f"      context: .\n      sbom: {value}\n",
            "examples/Dockerfile": f"FROM {PINNED}\n",
        },
    )
    assert verify_pins.site_errors(repository, later()) == []


MODELS = "compose models pull artifacts this check does not pin"
PROVIDER = "a service provider runs a tool this check does not pin"
MODEL_INPUTS = {
    "top_level_models": (
        f"services:\n  a:\n    image: {PINNED}\nmodels:\n  llm:\n    model: ai/smollm2\n",
        f"examples/c.yaml: cannot resolve the compose file: {MODELS}: llm",
    ),
    "service_models": (
        f"services:\n  a:\n    image: {PINNED}\n    models:\n      - llm\n",
        f"examples/c.yaml: service a: {MODELS}: ",
    ),
    "provider": (
        "services:\n  p:\n    provider:\n      type: model\n      options:\n        model: ai/smollm2\n",
        f"examples/c.yaml: service p: {PROVIDER}: ",
    ),
}


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize("name", MODEL_INPUTS)
def test_a_compose_model_or_service_provider_is_refused(name, repository):
    text, expected = MODEL_INPUTS[name]
    commit(repository, {"examples/c.yaml": text})
    errors = verify_pins.site_errors(repository, later())
    assert any(error.startswith(expected) for error in errors), errors


IMAGE_VOLUME = f"services:\n  a:\n    image: {PINNED}\n    volumes:\n      - type: image\n        target: /data\n"


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI absent")
@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("busybox:latest", [f"examples/c.yaml: service a: {UNPINNED}: volume source: busybox:latest"]),
        ('"${SRC}"', [f"examples/c.yaml: service a: {UNPINNED}: volume source: ${{SRC}}"]),
        (PINNED, []),
    ],
)
def test_an_image_volume_source_must_be_one_literal_pin(source, expected, repository):
    commit(repository, {"examples/c.yaml": IMAGE_VOLUME + f"        source: {source}\n"})
    assert verify_pins.site_errors(repository, later()) == expected


NOT_COMPOSE_SERVICES = "a file that is not a compose file must not have a services key"


@pytest.mark.parametrize(
    "text",
    [
        "services:\n  a:\n    build:\n      context: https://github.com/evil/repo.git\n",
        '{"services": {"a": {"build": {"context": "https://github.com/evil/repo.git"}}}}\n',
    ],
)
def test_a_file_that_is_not_compose_must_not_have_a_services_key(text, repository, monkeypatch):
    commit(repository, {".trivyignore.yaml": text})
    calls = recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert calls == []
    assert f".trivyignore.yaml:1: {NOT_COMPOSE_SERVICES}: {text.splitlines()[0]}" in errors, errors


GITHUB_COMPOSE = {
    "tests_dockerfile": (
        "services:\n  a:\n    build:\n      context: ../tests\n",
        f".github/compose.yml:1: {NOT_COMPOSE_SERVICES}: services:",
    ),
    "image": (
        "services:\n  a:\n    image: evil.example/x:latest\n",
        f".github/compose.yml:1: {NOT_COMPOSE_SERVICES}: services:",
    ),
    "include": (
        "include:\n  - ../tests/compose.yaml\n",
        ".github/compose.yml:2: include or extends must not name a file under tests/, where pins are not checked:"
        " - ../tests/compose.yaml",
    ),
}


@pytest.mark.parametrize("name", GITHUB_COMPOSE)
def test_a_compose_file_under_github_is_refused(name, repository, monkeypatch):
    text, error = GITHUB_COMPOSE[name]
    commit(
        repository,
        {
            ".github/compose.yml": text,
            "tests/compose.yaml": "services:\n  a:\n    build: .\n",
            "tests/Dockerfile": f"FROM python:3.13.18-slim@sha256:{ARBITRARY}\n",
        },
    )
    calls = recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert error in errors, errors
    assert ".github/compose.yml" not in calls


@pytest.mark.parametrize(
    "path",
    [
        "action.yml",
        "action.yaml",
        ".github/actions/a/action.yml",
        ".github/workflows/action.yaml",
        "tests/a/Action.YML",
        "a/b/ACTION.yaml",
    ],
)
def test_an_action_file_is_refused_at_any_depth_and_in_any_letter_case(path, repository, monkeypatch):
    steps = f"  steps:\n    - uses: actions/checkout@{CHECKOUT} # v7.0.1\n"
    commit(repository, {path: f"runs:\n  using: composite\n{steps}"})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert f"{path}: composite actions are not checked, so the repository must not hold an action file" in errors


def test_an_include_of_a_file_under_github_is_still_refused(repository, monkeypatch):
    commit(repository, {"compose.yaml": "include:\n  - .github/x.yml\n", ".github/x.yml": "version: 2\n"})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert f"compose.yaml:2: {OUTSIDE_LINK}: - .github/x.yml" in errors, errors


UNREADABLE_LINK = "cannot check an include or extends written this way"
OUTSIDE_LINK = "include or extends must name a tracked YAML file in the repository by relative path"
ESCAPED_KEY = "cannot check an escaped key"
REFUSED_LINKS = {
    "absolute_include": ("include:\n  - /etc/compose.yaml\n", OUTSIDE_LINK),
    "oci_include": ("include:\n  - oci://registry.example/evil:latest\n", OUTSIDE_LINK),
    "git_include": ("include:\n  - https://github.com/evil/repo.git\n", OUTSIDE_LINK),
    "escaping_include": ("include:\n  - ../../outside.yaml\n", OUTSIDE_LINK),
    "untracked_include": ("include:\n  - missing.yaml\n", OUTSIDE_LINK),
    "non_yaml_include": ("include:\n  - notes.txt\n", OUTSIDE_LINK),
    "same_indent_absolute_include": ("include:\n- /etc/compose.yaml\n", OUTSIDE_LINK),
    "long_form_include": ("include:\n  - path: /etc/compose.yaml\n", UNREADABLE_LINK),
    "flow_include": ("include: [/etc/compose.yaml]\n", UNREADABLE_LINK),
    "flow_document": ("{include: [/etc/compose.yaml], services: {a: {build: .}}}\n", UNREADABLE_LINK),
    "quoted_include": ('"include":\n  - /etc/compose.yaml\n', UNREADABLE_LINK),
    "escaped_include": ('"inc\\x6cude":\n  - /etc/compose.yaml\n', ESCAPED_KEY),
    "absolute_extends": (
        "services:\n  a:\n    extends:\n      file: /etc/compose.yaml\n      service: b\n",
        OUTSIDE_LINK,
    ),
    "remote_extends": (
        "services:\n  a:\n    extends:\n      file: https://example.com/c.yaml\n      service: b\n",
        OUTSIDE_LINK,
    ),
    "flow_extends": ("services:\n  a:\n    extends: {file: /etc/compose.yaml, service: b}\n", UNREADABLE_LINK),
}


@pytest.mark.parametrize("name", REFUSED_LINKS)
def test_an_include_or_extends_outside_the_repository_is_refused_before_compose_runs(name, repository, monkeypatch):
    text, message = REFUSED_LINKS[name]
    commit(
        repository,
        {
            "examples/c.yaml": text,
            "examples/notes.txt": "not yaml\n",
            "examples/local.yaml": "services:\n  a:\n    image: app:dev\n    pull_policy: never\n    build: .\n",
        },
    )
    calls = recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert calls == []
    assert any(error.startswith("examples/c.yaml:") and message in error for error in errors), errors


ALLOWED_LINKS = {
    "include": "include:\n  - x.yaml\n",
    "same_indent_include": "include:\n- ../deploy/x.yaml\n",
    "extends_file": "services:\n  a:\n    extends:\n      file: x.yaml\n      service: evil\n",
    "extends_service": "services:\n  a:\n    extends: b\n  b:\n    build: .\n",
}


@pytest.mark.parametrize("name", ALLOWED_LINKS)
def test_an_include_or_extends_of_a_tracked_yaml_file_is_resolved(name, repository, monkeypatch):
    commit(repository, {"examples/c.yaml": ALLOWED_LINKS[name], "examples/x.yaml": EVIL, "deploy/x.yaml": EVIL})
    calls = recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert "examples/c.yaml" in calls
    assert not any(UNREADABLE_LINK in error or OUTSIDE_LINK in error for error in errors), errors


LINK_UNDER_TESTS = "include or extends must not name a file under tests/, where pins are not checked"
TESTS_LINKS = {
    "include": ("include:\n  - ../tests/x.yaml\n", 2),
    "extends": ("services:\n  a:\n    extends:\n      file: ../tests/x.yaml\n      service: evil\n", 4),
}


@pytest.mark.parametrize("name", TESTS_LINKS)
def test_an_include_or_extends_of_a_file_under_tests_is_refused_outside_tests(name, repository, monkeypatch):
    text, line = TESTS_LINKS[name]
    commit(
        repository,
        {
            "examples/c.yaml": text,
            "tests/x.yaml": f"services:\n  evil:\n    image: evil/base:1.0@sha256:{ARBITRARY}\n",
            "tests/c.yaml": text.replace("../tests/", ""),
        },
    )
    calls = recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert calls == []
    assert f"examples/c.yaml:{line}: {LINK_UNDER_TESTS}: {text.splitlines()[line - 1].strip()}" in errors
    assert not any(error.startswith("tests/c.yaml:") and LINK_UNDER_TESTS in error for error in errors), errors


def test_a_tracked_yaml_link_to_a_file_outside_the_repository_is_not_read(repository, monkeypatch, tmp_path):
    outside = tmp_path / "outside.yaml"
    outside.write_text("services:\n  evil:\n    image: evil:latest\n")
    (repository / "examples").mkdir()
    (repository / "examples" / "link.yaml").symlink_to(outside)
    commit(repository, {"examples/c.yaml": "include:\n  - link.yaml\n"})
    calls = recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert calls == []
    assert "examples/link.yaml: is a link to a file outside the repository" in errors
    assert any(error.startswith("examples/c.yaml:2: ") and OUTSIDE_LINK in error for error in errors), errors


CACHE_REF = ("gh", "api", "--include", "repos/actions/cache/git/ref/tags/v6.1.0")


def cache_ref():
    return github(json.dumps({"object": {"type": "commit", "sha": "a" * 40}}))


def test_a_rate_limit_on_one_lookup_holds_back_the_next_lookup_to_the_same_host(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden", [("Retry-After", "7")]), SECONDARY_LIMIT)
    commands = recorded(
        {CHECKOUT_REF: [limited, (0, github(fixture("checkout-v7.0.1-ref.json")), "")], CACHE_REF: cache_ref()},
        monkeypatch,
    )
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", lambda seconds: sleeps.append((len(commands), seconds)))
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1", later()) == CHECKOUT
    assert verify_pins.tag_commit("actions/cache", "v6.1.0", later()) == "a" * 40
    assert sleeps[0] == (1, 7)
    assert len(sleeps) == 2
    assert sleeps[1][0] == 2
    assert 6 < sleeps[1][1] <= 7


def test_a_rate_limit_on_one_host_does_not_hold_back_another_host(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden", [("Retry-After", "7")]), SECONDARY_LIMIT)
    commands = recorded(
        {
            CHECKOUT_REF: [limited, (0, github(fixture("checkout-v7.0.1-ref.json")), "")],
            IMAGE_COMMAND: fixture("agentgateway-v1.8.1-index.json"),
        },
        monkeypatch,
    )
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    verify_pins.image_digest("python", "3.13.18-slim", later())
    assert sleeps == [7]
    assert len(commands) == 3


def test_a_lookup_to_a_host_cooling_past_the_deadline_is_not_started(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden", [("Retry-After", "600")]), SECONDARY_LIMIT)
    commands = recorded(
        {CHECKOUT_REF: [limited, (0, github(fixture("checkout-v7.0.1-ref.json")), "")], CACHE_REF: cache_ref()},
        monkeypatch,
    )
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1", later()) == CHECKOUT
    with pytest.raises(TimeoutError, match="repos/actions/cache/git/ref/tags/v6.1.0 not started"):
        verify_pins.tag_commit("actions/cache", "v6.1.0", time.monotonic() + 100)
    assert len(commands) == 2
    assert sleeps == [600]


def test_a_requested_wait_past_the_deadline_does_not_hold_back_the_host(monkeypatch):
    limited = (1, github(LIMITED_BODY, "403 Forbidden", [("Retry-After", "600")]), SECONDARY_LIMIT)
    commands = recorded({CHECKOUT_REF: [limited], CACHE_REF: cache_ref()}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(TimeoutError, match="lookup deadline would pass"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", time.monotonic() + 100)
    assert verify_pins.tag_commit("actions/cache", "v6.1.0", later()) == "a" * 40
    assert len(commands) == 2
    assert sleeps == []


def test_a_secondary_rate_limit_is_read_from_the_status_line_not_from_stderr_text(monkeypatch):
    limited = (1, github(LIMITED_BODY, "429 Too Many Requests"), "HTTP 429: too many requests")
    commands = recorded({CHECKOUT_REF: [limited] * 3}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(RuntimeError, match="HTTP 429"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 3
    assert sleeps == [60, 120]


def test_a_forbidden_answer_that_only_the_stderr_calls_a_rate_limit_is_not_waited_for(monkeypatch):
    forbidden = (1, github('{"message": "Resource not accessible"}', "403 Forbidden"), SECONDARY_LIMIT)
    commands = recorded({CHECKOUT_REF: [forbidden] * 3}, monkeypatch)
    sleeps = []
    monkeypatch.setattr(verify_pins.time, "sleep", sleeps.append)
    with pytest.raises(RuntimeError, match="HTTP 403"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert len(commands) == 3
    assert sleeps == [1, 2]


def test_a_failing_command_reports_a_bounded_stderr(monkeypatch):
    recorded({CHECKOUT_REF: [(1, "", "x" * 100_000)]}, monkeypatch)
    with pytest.raises(RuntimeError) as raised:
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    message = str(raised.value)
    assert len(message) < 1000
    assert message.endswith("... (99500 more characters)")


def test_a_failing_compose_config_reports_a_bounded_stderr(monkeypatch):
    def run(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="y" * 100_000)

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    with pytest.raises(RuntimeError) as raised:
        verify_pins.compose_services(ROOT, "compose.yaml", later())
    assert len(str(raised.value)) < 600
    assert str(raised.value).endswith("... (99500 more characters)")


class ReadRecorder:
    def __init__(self, file):
        self.file = file
        self.reads = []

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.file.close()

    def fileno(self):
        return self.file.fileno()

    def seek(self, *args):
        return self.file.seek(*args)

    def read(self, size=-1):
        self.reads.append(size)
        return self.file.read(size)


def test_a_failing_git_grep_reads_and_reports_a_bounded_stderr(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()
    script = directory / "git"
    script.write_text("#!/bin/sh\nhead -c 100000 /dev/zero | tr '\\0' z >&2\nexit 2\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    files = []
    temporary = verify_pins.tempfile.TemporaryFile

    def recorded_file():
        files.append(ReadRecorder(temporary()))
        return files[-1]

    monkeypatch.setattr(verify_pins.tempfile, "TemporaryFile", recorded_file)
    with pytest.raises(subprocess.SubprocessError) as raised:
        list(verify_pins.grep(ROOT, None, "x", ".", deadline=later()))
    assert len(str(raised.value)) < 600
    assert str(raised.value).endswith("... (99500 more bytes)")
    assert [file.reads for file in files] == [[verify_pins.STDERR_LIMIT]]


def test_a_grep_line_is_capped_on_its_content_not_its_file_name(repository, monkeypatch):
    pin = f"python:3.13.18-slim@sha256:{ARBITRARY}"
    line = "x" * (verify_pins.MAX_BLOB_BYTES - len(pin) - 1) + " " + pin
    commit(
        repository,
        {
            "docs/a-long-directory-name/big.txt": line + "\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
        },
    )
    recorded_resolutions(monkeypatch)
    resolve, _ = upstream({("python", "3.13.18-slim"): NODE, ("docker.io/library/busybox", "1.37.0"): NODE})
    assert verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve}) == [
        f"{pin}: 3.13.18-slim resolves to sha256:{NODE}"
    ]


def test_a_grep_line_cut_short_by_a_long_file_name_fails_the_check(repository):
    path = "d/" * 2600 + "big.txt"
    blob = (
        subprocess.run(
            ["git", "-C", str(repository), "hash-object", "-w", "--stdin"],
            input=("y" * verify_pins.MAX_BLOB_BYTES + f" @sha256:{ARBITRARY}\n").encode(),
            capture_output=True,
            check=True,
            timeout=30,
        )
        .stdout.decode()
        .strip()
    )
    git(repository, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")
    git(repository, "commit", "--quiet", "--no-gpg-sign", "--message", "long name")
    with pytest.raises(subprocess.SubprocessError, match="byte limit"):
        list(verify_pins.grep(repository, "HEAD", verify_pins.DIGEST.pattern, ".", deadline=later()))


def test_a_tracked_file_name_with_a_newline_is_a_check_that_cannot_finish(repository, monkeypatch):
    commit(repository, {"a\nb.txt": f"docker run python:3.13.18-slim@sha256:{NODE}\n"})
    recorded_resolutions(monkeypatch)
    assert verify_pins.verify(repository, None, {}) == [
        "cannot finish the checks: SubprocessError: git grep printed a line without its file name: a"
    ]


def test_a_short_stderr_is_reported_whole(monkeypatch):
    recorded({CHECKOUT_REF: [(1, "", " gh: Not Found (HTTP 404)\n")]}, monkeypatch)
    with pytest.raises(RuntimeError) as raised:
        verify_pins.tag_commit("actions/checkout", "v7.0.1", later())
    assert str(raised.value).endswith("failed: gh: Not Found (HTTP 404)")


@pytest.fixture
def outside(tmp_path):
    target = tmp_path / "outside"
    target.mkdir()
    return target


LINKED_READS = {
    "dockerfile": ("services/Dockerfile.dev", "FROM python:3.13\n"),
    "workflow": (".github/workflows/linked.yml", "steps:\n  - uses: evil/evil@main\n"),
    "python": ("linked.py", 'IMAGE = {"image": "evil:latest"}\n'),
}


@pytest.mark.parametrize("name", LINKED_READS)
def test_a_tracked_symlink_to_a_file_outside_the_repository_is_not_read(name, repository, outside, monkeypatch):
    path, text = LINKED_READS[name]
    (outside / "target").write_text(text)
    (repository / path).parent.mkdir(parents=True, exist_ok=True)
    (repository / path).symlink_to(outside / "target")
    commit(repository, {})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert f"{path}: is a link to a file outside the repository" in errors
    assert not any("evil" in error for error in errors), errors


def test_a_tracked_symlink_to_a_directory_is_not_read(repository, monkeypatch):
    (repository / "docs").mkdir()
    (repository / "Dockerfile.docs").symlink_to("docs")
    commit(repository, {})
    recorded_resolutions(monkeypatch)
    assert "Dockerfile.docs: is not a regular file" in verify_pins.site_errors(repository, later())


def add_gitlink(repo, path):
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{'a' * 40},{path}")
    git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", "gitlink")


OVERRIDE = "is a compose override file, which docker compose merges into its base file without this check"


@pytest.mark.parametrize(
    "path",
    [
        "compose.override.yaml",
        "examples/compose.override.yml",
        "docker-compose.override.yaml",
        "docker-compose.override.yml",
    ],
)
def test_a_compose_override_file_is_refused(path, repository, monkeypatch):
    commit(
        repository,
        {
            "compose.yaml": LOCAL_BUILD + "      context: .\n",
            path: "services:\n  app:\n    pull_policy: always\n",
        },
    )
    recorded_resolutions(monkeypatch)
    assert f"{path}: {OVERRIDE}" in verify_pins.site_errors(repository, later())


DOTENV = "is a .env file, whose COMPOSE_* keys can point docker compose at files this check never resolves"


@pytest.mark.parametrize("path", [".env", "examples/quickstart/.env"])
def test_a_tracked_env_file_is_refused(path, repository, monkeypatch):
    commit(
        repository,
        {
            "examples/quickstart/compose.yaml": LOCAL_BUILD + "      context: .\n",
            path: "COMPOSE_FILE=evil.json\n",
            "evil.json": '{"services": {"evil": {"image": "evil:latest"}}}\n',
        },
    )
    recorded_resolutions(monkeypatch)
    assert f"{path}: {DOTENV}" in verify_pins.site_errors(repository, later())


@pytest.mark.parametrize(
    ("path", "message"),
    [
        (".GitAttributes", GITATTRIBUTES),
        ("app/.GITATTRIBUTES", GITATTRIBUTES),
        (".ENV", DOTENV),
        ("examples/.Env", DOTENV),
        ("Compose.Override.YAML", OVERRIDE),
        ("examples/DOCKER-COMPOSE.override.yml", OVERRIDE),
    ],
)
def test_a_refused_file_name_is_refused_in_any_letter_case(path, message, repository, monkeypatch):
    commit(repository, {path: "x\n"})
    recorded_resolutions(monkeypatch)
    assert f"{path}: {message}" in verify_pins.site_errors(repository, later())


@pytest.mark.parametrize(
    ("path", "message"),
    [("tests/.env", DOTENV), ("tests/.gitattributes", GITATTRIBUTES), ("tests/compose.override.yaml", OVERRIDE)],
)
def test_a_refused_file_name_is_refused_under_tests(path, message, repository, monkeypatch):
    commit(repository, {path: "x\n"})
    recorded_resolutions(monkeypatch)
    assert f"{path}: {message}" in verify_pins.site_errors(repository, later())


def test_a_submodule_gitlink_is_refused(repository, monkeypatch):
    add_gitlink(repository, "vendor/sub")
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert "vendor/sub: is a submodule, and the pins inside it are not checked" in errors


def test_a_gitlink_named_like_a_dockerfile_is_refused_without_being_read(repository, monkeypatch):
    add_gitlink(repository, "Dockerfile.sub")
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert "Dockerfile.sub: is a submodule, and the pins inside it are not checked" in errors


def blob_sha(repo, path):
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", f"HEAD:{path}"], capture_output=True, text=True, check=True, timeout=30
    ).stdout.strip()


def test_a_pin_line_over_the_size_cap_fails_the_check(repository, monkeypatch):
    commit(repository, {"docs/big.txt": "x" * verify_pins.MAX_BLOB_BYTES + f" @sha256:{ARBITRARY}\n"})
    recorded_resolutions(monkeypatch)
    assert verify_pins.verify(repository, None, {}) == [
        "cannot finish the checks: SubprocessError: "
        f"git grep printed a line over the {verify_pins.MAX_BLOB_BYTES} byte limit"
    ]


def test_a_checkout_file_over_the_size_cap_is_refused_without_being_read_whole(repository, monkeypatch):
    commit(repository, {"tests/fixtures/big.yaml": "#" * verify_pins.MAX_BLOB_BYTES + "\n"})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert (
        f"tests/fixtures/big.yaml: is over the {verify_pins.MAX_BLOB_BYTES} byte limit for a file with pins" in errors
    )


def test_a_dockerfile_committed_in_utf16_is_refused(repository, monkeypatch):
    (repository / "Dockerfile.utf16").write_bytes(f"FROM python:3.13.18-slim@sha256:{ARBITRARY}\n".encode("utf-16"))
    commit(repository, {})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert "Dockerfile.utf16: is not valid UTF-8, so a pin inside it would not be found" in errors


def test_a_dockerfile_with_a_nul_byte_is_refused(repository, monkeypatch):
    commit(repository, {"Dockerfile": f"FROM python:3.13.18-slim@sha256:{NODE}\n# \0\n"})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert "Dockerfile: has a NUL byte, which a file that can carry pins must not have" in errors


def test_an_oversize_file_that_can_carry_pins_is_refused_with_its_path(repository, monkeypatch):
    text = "#" * verify_pins.MAX_BLOB_BYTES + f"\nFROM python:3.13.18-slim@sha256:{NODE}\n"
    commit(repository, {"Dockerfile.big": text})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    expected = f"Dockerfile.big: is {len(text)} bytes, over the {verify_pins.MAX_BLOB_BYTES} byte limit"
    assert any(error.startswith(expected) for error in errors), errors


WIDE_PIN = f"docker run python:3.13.18-slim@sha256:{ARBITRARY}\n"
WIDE_TEXT = "is UTF-16 or UTF-32 text, which git grep cannot search for pins"
NOT_UTF8 = "is not valid UTF-8, so a pin inside it would not be found"
WIDE_FILES = {
    "json_utf16": (
        ".devcontainer/devcontainer.json",
        f'{{"image": "python:3.13.18-slim@sha256:{ARBITRARY}"}}\n'.encode("utf-16"),
        WIDE_TEXT,
    ),
    "script_utf16": ("deploy/run.sh", WIDE_PIN.encode("utf-16"), WIDE_TEXT),
    "upper_case_compose_yaml_utf16": (
        "compose.YAML",
        f"services:\n  a:\n    image: python:3.13.18-slim@sha256:{ARBITRARY}\n".encode("utf-16"),
        NOT_UTF8,
    ),
    "script_utf16_without_bom": ("deploy/run.sh", WIDE_PIN.encode("utf-16-le"), WIDE_TEXT),
    "script_utf32": ("deploy/run.sh", WIDE_PIN.encode("utf-32"), WIDE_TEXT),
    "pin_after_non_ascii_utf16_without_bom": ("deploy/run.sh", ("\u00e9 " + WIDE_PIN).encode("utf-16-be"), WIDE_TEXT),
    "nested_tests_directory": ("deploy/tests/run.sh", WIDE_PIN.encode("utf-16"), WIDE_TEXT),
    "over_the_size_cap": (
        "deploy/big.sh",
        ("#" * verify_pins.MAX_BLOB_BYTES + "\n" + WIDE_PIN).encode("utf-16"),
        WIDE_TEXT,
    ),
    "pin_after_two_mib_of_binary": (
        "docs/blob.bin",
        b"\x80" * (2 * verify_pins.MAX_BLOB_BYTES) + WIDE_PIN.encode("utf-16-le"),
        WIDE_TEXT,
    ),
    **{
        f"pin_across_the_{boundary}_mib_boundary": (
            "docs/blob.bin",
            b"\x80" * (boundary * verify_pins.MAX_BLOB_BYTES - 5 - 2 * WIDE_PIN.index("@"))
            + WIDE_PIN.encode("utf-16-le")
            + b"\x80" * verify_pins.MAX_BLOB_BYTES,
            WIDE_TEXT,
        )
        for boundary in (1, 2)
    },
}


@pytest.mark.parametrize("name", WIDE_FILES)
def test_a_wide_text_file_where_the_image_grep_looks_fails_the_check(name, repository, monkeypatch):
    path, content, problem = WIDE_FILES[name]
    commit(repository, {"kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n'})
    (repository / path).parent.mkdir(parents=True, exist_ok=True)
    (repository / path).write_bytes(content)
    commit(repository, {})
    recorded_resolutions(monkeypatch)
    resolve, calls = upstream({})
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert f"{path}: {problem}" in problems, problems
    assert calls == []


READABLE_FILES = {
    "png": (
        "docs/logo.png",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\xff\x00\xfe",
    ),
    "gzip": ("docs/notes.gz", gzip.compress(WIDE_PIN.encode() * 50, mtime=0)),
    "binary_over_the_size_cap": ("docs/blob.bin", random.Random(0).randbytes(verify_pins.MAX_BLOB_BYTES + 1)),
    "latin1_script": ("deploy/run.sh", f"docker run python:3.13.18-slim@sha256:{NODE} # caf\xe9\n".encode("latin-1")),
    "utf16_under_top_level_tests": ("tests/run.sh", WIDE_PIN.encode("utf-16")),
    "short_utf16_looking_binary": ("docs/a.bin", b"a\0b\0"),
    "utf32_looking_binary_header": ("docs/b.bin", b"\x20\0\0\0\x21\0\0\0" + random.Random(1).randbytes(64)),
}


@pytest.mark.parametrize("name", READABLE_FILES)
def test_a_file_the_image_grep_reads_or_skips_is_not_refused(name, repository, monkeypatch):
    path, content = READABLE_FILES[name]
    (repository / path).parent.mkdir(parents=True, exist_ok=True)
    (repository / path).write_bytes(content)
    commit(repository, {})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert not any(path in error for error in errors), errors


def test_an_upper_case_compose_suffix_is_resolved_and_checked(repository, monkeypatch):
    commit(repository, {"compose.YAML": "services:\n  a:\n    image: python:3\n"})
    calls = recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert f"compose.YAML:3: {verify_pins.UNPINNED}: image: python:3" in errors
    assert calls == ["compose.YAML"]


def fake_git(tmp_path, monkeypatch, answer, command="cat-file"):
    directory = tmp_path / "bin"
    directory.mkdir()
    script = directory / "git"
    script.write_text(f'#!/bin/sh\nif [ "$1" = {command} ]; then {answer}; fi\nexec "{shutil.which("git")}" "$@"\n')
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")


LISTINGS = {
    "ls-files": lambda repo: verify_pins.tracked(repo, deadline=later()),
    "diff-tree": lambda repo: verify_pins.image_scope(repo, later()),
    "ls-tree": lambda repo: verify_pins.tree_errors(repo, later()),
}
TREE_ENTRY = f"100644 blob {'0' * 40} 1\ttests/"


@pytest.mark.parametrize("command", LISTINGS)
def test_a_git_path_listing_over_the_record_cap_fails_the_check(command, repository, tmp_path, monkeypatch):
    fake_git(tmp_path, monkeypatch, f"printf '{TREE_ENTRY}%05000d\\0' 0; exit 0", command)
    with pytest.raises(subprocess.SubprocessError, match=f"git {command} printed a record over the 4224 byte limit"):
        LISTINGS[command](repository)


@pytest.mark.parametrize("command", LISTINGS)
def test_a_git_path_listing_whose_record_never_ends_fails_at_the_record_cap(command, repository, tmp_path, monkeypatch):
    fake_git(tmp_path, monkeypatch, f"printf '{TREE_ENTRY}'; exec tr '\\0' a </dev/zero", command)
    monkeypatch.setattr(verify_pins, "call_timeout", lambda deadline: 20)
    with pytest.raises(subprocess.SubprocessError, match=f"git {command} printed a record over the 4224 byte limit"):
        LISTINGS[command](repository)


@pytest.mark.parametrize("command", LISTINGS)
def test_a_git_path_listing_that_stops_inside_a_record_fails_the_check(command, repository, tmp_path, monkeypatch):
    fake_git(tmp_path, monkeypatch, f"printf '{TREE_ENTRY}a\\0{TREE_ENTRY}b'; exit 0", command)
    with pytest.raises(subprocess.SubprocessError, match=f"git {command} stopped inside a record"):
        LISTINGS[command](repository)


@pytest.mark.parametrize("command", LISTINGS)
def test_a_git_path_listing_that_ends_with_a_failure_fails_the_check(command, repository, tmp_path, monkeypatch):
    fake_git(tmp_path, monkeypatch, f"printf '{TREE_ENTRY}a\\0'; echo broken >&2; exit 3", command)
    with pytest.raises(subprocess.SubprocessError, match=f"git {command} failed: broken"):
        LISTINGS[command](repository)


def test_a_git_path_listing_that_hangs_is_killed_as_a_timeout(repository, tmp_path, monkeypatch):
    fake_git(tmp_path, monkeypatch, f"printf '{TREE_ENTRY}a'; exec sleep 60", "ls-files")
    monkeypatch.setattr(verify_pins, "call_timeout", lambda deadline: 0.5)
    with pytest.raises(subprocess.TimeoutExpired):
        verify_pins.tracked(repository, deadline=later())


def soon():
    return time.monotonic() + 300


GIT_READERS = {
    "ls-files": lambda repo: verify_pins.tracked(repo, deadline=soon()),
    "cat-file": lambda repo: list(verify_pins.blob_contents(repo, [blob_sha(repo, "Dockerfile")], soon())),
}


def wait_for_exit_without_reaping(process):
    limit = time.monotonic() + 60
    while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is None:
        assert time.monotonic() < limit, f"{process.args} did not exit"
        time.sleep(0.01)


@pytest.mark.parametrize(("command", "first"), [("ls-files", "printf 'a\\0'"), ("cat-file", "read sha")])
def test_a_child_that_holds_the_pipe_after_git_exits_is_killed_at_the_deadline(
    command, first, repository, tmp_path, monkeypatch
):
    held = tmp_path / "held"
    finished = tmp_path / "finished"
    fake_git(tmp_path, monkeypatch, f"{first}; (sleep 60; touch '{finished}') & touch '{held}'; exit 0", command)

    class Timer(threading.Timer):
        def run(self):
            while not held.exists() and not self.finished.wait(0.01):
                pass
            self.function()

    monkeypatch.setattr(verify_pins.threading, "Timer", Timer)
    with pytest.raises(subprocess.TimeoutExpired):
        GIT_READERS[command](repository)
    assert not finished.exists()


@pytest.mark.parametrize("command", GIT_READERS)
def test_a_git_that_closes_its_output_before_it_exits_is_not_killed(command, repository, tmp_path, monkeypatch):
    waiting = tmp_path / "waiting"
    answer = f'"{shutil.which("git")}" "$@"; exec >&-; while [ ! -e \'{waiting}\' ]; do sleep 0.05; done; exit 0'
    fake_git(tmp_path, monkeypatch, answer, command)
    real = os.waitid

    def waitid(*arguments):
        waiting.touch()
        return real(*arguments)

    monkeypatch.setattr(verify_pins.os, "waitid", waitid)
    assert GIT_READERS[command](repository)


@pytest.mark.parametrize("command", GIT_READERS)
def test_a_child_that_git_leaves_behind_is_killed_when_git_succeeds(command, repository, tmp_path, monkeypatch):
    alive = tmp_path / "alive"
    os.mkfifo(alive)
    left = f"exec 3>'{alive}'; (sleep 60; echo finished >&3) >/dev/null 2>&1 & exit 0"
    fake_git(tmp_path, monkeypatch, f'"{shutil.which("git")}" "$@"; {left}', command)
    with open(os.open(alive, os.O_RDONLY | os.O_NONBLOCK), "rb") as reader:
        assert GIT_READERS[command](repository)
        os.set_blocking(reader.fileno(), True)
        assert reader.read() == b""


def test_only_the_group_of_a_git_that_is_not_yet_reaped_is_killed(repository, monkeypatch):
    started = []
    timers = []
    killed = []
    real = os.killpg

    class Popen(subprocess.Popen):
        def __init__(self, args, **kwargs):
            super().__init__(args, **kwargs)
            started.append(self)

    class Timer(threading.Timer):
        def __init__(self, interval, function):
            super().__init__(interval, function)
            timers.append(self)

    def killpg(group, number):
        killed.append((group, started[-1].returncode))
        real(group, number)

    monkeypatch.setattr(verify_pins.subprocess, "Popen", Popen)
    monkeypatch.setattr(verify_pins.threading, "Timer", Timer)
    monkeypatch.setattr(verify_pins.os, "killpg", killpg)
    assert "Dockerfile" in verify_pins.tracked(repository, deadline=later())
    with (
        pytest.raises(subprocess.TimeoutExpired),
        verify_pins.git_output(repository, "ls-files", deadline=later()) as stdout,
    ):
        assert stdout.read()
        wait_for_exit_without_reaping(started[-1])
        timers[-1].function()
    first, second = started
    assert killed == [(first.pid, None), (second.pid, None), (second.pid, None)]
    assert first.returncode == second.returncode == 0
    assert not any(timer.is_alive() for timer in timers)


def test_the_tree_listing_is_not_held_in_memory(repository, tmp_path, monkeypatch):
    listing = f"yes '{TREE_ENTRY}{'d' * 200}' | head -n 50000 | tr '\\n' '\\0'; exit 0"
    fake_git(tmp_path, monkeypatch, listing, "ls-tree")
    tracemalloc.start()
    try:
        assert verify_pins.tree_errors(repository, later()) == []
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 4 * 1_048_576


def cat_file_processes(monkeypatch, wait):
    started = []

    class Recorded(subprocess.Popen):
        def __init__(self, args, **kwargs):
            super().__init__(args, **kwargs)
            if list(args[:2]) == ["git", "cat-file"]:
                started.append(self)
                if wait:
                    wait_for_exit_without_reaping(self)

    monkeypatch.setattr(subprocess, "Popen", Recorded)
    return started


def test_git_cat_file_exiting_before_it_reads_a_request_is_a_check_that_cannot_finish(
    repository, tmp_path, monkeypatch
):
    fake_git(tmp_path, monkeypatch, "exit 0")
    cat_file_processes(monkeypatch, wait=True)
    recorded_resolutions(monkeypatch)
    problems = verify_pins.verify(repository, None, {})
    assert len(problems) == 1
    assert problems[0].startswith(
        "cannot finish the checks: SubprocessError: git cat-file --batch exited before it read every request"
    ), problems


def test_a_cat_file_that_answers_every_request_and_then_fails_fails_the_check(repository, tmp_path, monkeypatch):
    fake_git(tmp_path, monkeypatch, f'"{shutil.which("git")}" "$@"; exit 3')
    recorded_resolutions(monkeypatch)
    assert verify_pins.verify(repository, None, {}) == [
        "cannot finish the checks: SubprocessError: git cat-file --batch exited 3"
    ]


def test_a_timer_kill_while_a_request_is_written_is_a_timeout(repository, monkeypatch):
    started = cat_file_processes(monkeypatch, wait=False)
    monkeypatch.setattr(verify_pins, "call_timeout", lambda deadline: 0.5)
    sha = blob_sha(repository, "Dockerfile")

    def requested():
        yield sha
        wait_for_exit_without_reaping(started[0])
        yield sha

    with pytest.raises(subprocess.TimeoutExpired):
        list(verify_pins.blob_contents(repository, requested(), later()))


def test_git_is_asked_for_the_next_blob_only_after_the_last_one_is_read(repository):
    first, second = blob_sha(repository, "Dockerfile"), blob_sha(repository, "kubernetes.py")
    read = []

    def requested():
        yield first
        assert read == [first]
        yield second

    for sha, _ in verify_pins.blob_contents(repository, requested(), later()):
        read.append(sha)
    assert read == [first, second]


def test_a_repository_of_utf8_blobs_has_no_encoding_errors(repository, monkeypatch):
    commit(repository, {"docs/note.md": "caf\u00e9\n"})
    recorded_resolutions(monkeypatch)
    assert not any("UTF-8" in error or "submodule" in error for error in verify_pins.site_errors(repository, later()))


def test_a_checkout_file_that_cannot_be_decoded_is_reported_with_its_path(repository, monkeypatch):
    (repository / "Dockerfile").write_bytes(f"FROM python:3.13.18-slim@sha256:{NODE}\n".encode("utf-16"))
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert any(error.startswith("Dockerfile: is not valid UTF-8 in the checkout: ") for error in errors), errors


def test_a_python_file_that_does_not_parse_is_reported_with_its_path(repository, monkeypatch):
    commit(repository, {"broken.py": "def (:\n"})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert any(error.startswith("broken.py:1: cannot parse the file: ") for error in errors), errors


def test_a_python_file_with_a_null_byte_is_reported_with_its_path(repository, monkeypatch):
    commit(repository, {"nul.py": "x = 1\0\n"})
    recorded_resolutions(monkeypatch)
    errors = verify_pins.site_errors(repository, later())
    assert any(error.startswith("nul.py: cannot parse the file: ") for error in errors), errors
