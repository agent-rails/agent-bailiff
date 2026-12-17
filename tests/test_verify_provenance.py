import sys
import time
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import verify_pins  # noqa: E402
import verify_provenance  # noqa: E402
from verify_pins import Pin  # noqa: E402
from verify_provenance import CheckError, Signed, Unsigned  # noqa: E402

NODE = "0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389"
ACTIONS = "https://token.actions.githubusercontent.com"
GOOGLE = "https://accounts.google.com"
GATEWAY = "ghcr.io/agentgateway/agentgateway"
GATEWAY_IDENTITY = "https://github.com/agentgateway/agentgateway/.github/workflows/release.yml@refs/tags/{tag}"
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


def later():
    return time.monotonic() + 3600


def test_the_repository_policy_loads():
    policy = verify_provenance.base_policy()
    signed = {key: entry for key, entry in policy.items() if isinstance(entry, Signed)}
    assert signed == {
        ("image", GATEWAY): Signed(ACTIONS, GATEWAY_IDENTITY, None),
        ("image", "ghcr.io/github/github-mcp-server"): Signed(
            ACTIONS,
            "https://github.com/github/github-mcp-server/.github/workflows/docker-publish.yml@refs/tags/{tag}",
            None,
        ),
        ("image", "registry.k8s.io/pause"): Signed(GOOGLE, "krel-trust@k8s-releng-prod.iam.gserviceaccount.com", None),
    }
    assert {key for key, entry in policy.items() if entry == Unsigned()} == {
        ("image", name)
        for name in (
            "python",
            "node",
            "gitea/gitea",
            "docker.gitea.com/gitea-mcp-server",
            "jaegertracing/jaeger",
            "docker.io/library/busybox",
        )
    }


SIGNED_IMAGE = f'[image."{GATEWAY}"]\nissuer = "{ACTIONS}"\nidentity = "{GATEWAY_IDENTITY}"\n'
SIGNED_BLOB = f'[blob."dl.k8s.io/release"]\nissuer = "{GOOGLE}"\nidentity = "krel-staging@x"\nsignature = "sig-cert"\n'


def test_a_policy_with_signed_and_unsigned_entries_parses():
    text = SIGNED_IMAGE + SIGNED_BLOB + '[unsigned]\nimage = ["python"]\nnpm = ["left-pad"]\n'
    assert verify_provenance.parse_policy(text, "test.toml") == {
        ("image", GATEWAY): Signed(ACTIONS, GATEWAY_IDENTITY, None),
        ("blob", "dl.k8s.io/release"): Signed(GOOGLE, "krel-staging@x", "sig-cert"),
        ("image", "python"): Unsigned(),
        ("npm", "left-pad"): Unsigned(),
    }


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('[images."python"]\nissuer = "https://a"\nidentity = "b"\n', "unknown table images"),
        (SIGNED_IMAGE + 'subject = "x"\n', f"image {GATEWAY}: needs exactly issuer, identity"),
        (f'[image."{GATEWAY}"]\nidentity = "x"\n', f"image {GATEWAY}: needs exactly issuer, identity"),
        ('[npm."left-pad"]\nissuer = "https://a"\nidentity = "b"\n', "unknown table npm"),
        (
            '[blob."dl.k8s.io/release"]\nissuer = "https://a"\nidentity = "b"\n',
            "needs exactly issuer, identity, signature",
        ),
        (SIGNED_IMAGE + 'signature = "bundle"\n', f"image {GATEWAY}: needs exactly issuer, identity"),
        (SIGNED_BLOB.replace("sig-cert", "pgp"), "signature must be one of sig-cert, bundle"),
        (SIGNED_IMAGE.replace("{tag}", "{version}"), "identity may hold no placeholder other than {tag}"),
        (SIGNED_IMAGE.replace(ACTIONS, "http://issuer"), "issuer must start with https://"),
        (SIGNED_IMAGE.replace(ACTIONS, ""), "issuer must be a non-empty string"),
        (SIGNED_IMAGE + f'[unsigned]\nimage = ["{GATEWAY}"]\n', f"image {GATEWAY}: is both signed and unsigned"),
        ('[unsigned]\nimage = ["python", "python"]\n', "unsigned image: names must be unique non-empty strings"),
        ('[unsigned]\nimage = [""]\n', "unsigned image: names must be unique non-empty strings"),
        ('[unsigned]\naction = ["x"]\n', "unsigned: unknown kind action"),
        ('[unsigned]\nimage = "python"\n', "unsigned image: names must be unique non-empty strings"),
        (f"# python:3@sha256:{NODE}\n", "must not hold an @sha256: digest"),
        ("[unsigned\n", "Expected ']'"),
    ],
)
def test_a_policy_is_refused_with_a_reason_that_names_its_source(text, reason):
    with pytest.raises(CheckError) as caught:
        verify_provenance.parse_policy(text, "test.toml")
    assert str(caught.value).startswith("test.toml: ")
    assert reason in str(caught.value)


def test_every_image_pinned_in_the_repository_has_a_policy_entry():
    found = Counter({entry: count for entry, count in verify_pins.pins_at(ROOT, "HEAD", later())[0].items()})
    images = Counter({(path, pin): count for (path, pin), count in found.items() if pin.kind == "image"})
    assert {pin.name for _, pin in images} == REPOSITORY_IMAGES
    assert verify_provenance.coverage_errors(images, verify_provenance.base_policy()) == []


def test_an_item_without_an_entry_is_named_once_with_its_first_path():
    pin = Pin("image", "evil/image", "1", NODE)
    found = Counter(
        {("b/compose.yaml", pin): 1, ("a/Dockerfile", pin): 2, ("a/Dockerfile", Pin("image", "python", "3", NODE)): 1}
    )
    policy = {("image", "python"): Unsigned()}
    assert verify_provenance.coverage_errors(found, policy) == [
        f"a/Dockerfile: {pin}: no entry in .github/upstream-signers.toml"
    ]


def test_the_checker_passes_the_python_image_scan_that_covers_it():
    path = "scripts/verify_provenance.py"
    assert verify_pins.python_errors(path, (ROOT / path).read_text()) == []
