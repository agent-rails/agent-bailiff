import os
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements-ci.txt"
INSTALL_TIMEOUT_SECONDS = 600
RUN_TIMEOUT_SECONDS = 60
needs_install = pytest.mark.skipif(
    os.environ.get("AGENT_BAILIFF_TEST_INSTALL") != "1" or shutil.which("uv") is None,
    reason="set AGENT_BAILIFF_TEST_INSTALL=1 and install uv to install the package from git",
)


def build_command(source, out, lock=LOCK):
    return [
        "uv",
        "build",
        "--no-python-downloads",
        "--python",
        "3.13",
        "--build-constraints",
        str(lock),
        "--require-hashes",
        "--wheel",
        "--out-dir",
        str(out),
        str(source),
    ]


def dependencies_command(python, lock=LOCK):
    return ["uv", "pip", "install", "--python", str(python), "--require-hashes", "-r", str(lock)]


def uv(command, work):
    return subprocess.run(
        command,
        env={**os.environ, "UV_CACHE_DIR": str(work / "cache")},
        capture_output=True,
        text=True,
        timeout=INSTALL_TIMEOUT_SECONDS,
        check=False,
    )


def committed_source(work):
    revision = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True, timeout=60
    ).stdout.strip()
    archive = work / "source.tar"
    subprocess.run(["git", "-C", str(ROOT), "archive", "--output", str(archive), revision], check=True, timeout=60)
    source = work / "source"
    with tarfile.open(archive) as tar:
        tar.extractall(source, filter="data")
    return source


def test_every_install_step_requires_hashes(tmp_path):
    build = build_command(tmp_path / "source", tmp_path / "dist")
    dependencies = dependencies_command(tmp_path / "python")
    assert build[:2] == ["uv", "build"] and "--require-hashes" in build
    assert build[build.index("--build-constraints") + 1] == str(LOCK)
    assert dependencies[:3] == ["uv", "pip", "install"] and "--require-hashes" in dependencies
    assert dependencies[dependencies.index("-r") + 1] == str(LOCK)


@needs_install
def test_a_build_dependency_missing_from_the_lock_fails_the_build(tmp_path):
    lock = tmp_path / "requirements.txt"
    lock.write_text(re.sub(r"^setuptools==.*?(?=^\S)", "", LOCK.read_text(), flags=re.MULTILINE | re.DOTALL))
    assert "setuptools==" not in lock.read_text()
    done = uv(build_command(committed_source(tmp_path), tmp_path / "dist", lock), tmp_path)
    assert done.returncode != 0
    assert "setuptools" in done.stderr


@needs_install
def test_a_build_dependency_with_a_wrong_hash_in_the_lock_fails_the_build(tmp_path):
    lock = tmp_path / "requirements.txt"
    wrong = re.sub(
        r"^setuptools==.*?(?=^\S)",
        lambda block: re.sub(r"sha256:[0-9a-f]{64}", "sha256:" + "0" * 64, block.group()),
        LOCK.read_text(),
        flags=re.MULTILINE | re.DOTALL,
    )
    lock.write_text(wrong)
    assert "sha256:" + "0" * 64 in wrong
    done = uv(build_command(committed_source(tmp_path), tmp_path / "dist", lock), tmp_path)
    assert done.returncode != 0
    assert "Hash mismatch for `setuptools==" in done.stderr


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    work = tmp_path_factory.mktemp("install")
    built = uv(build_command(committed_source(work), work / "dist"), work)
    assert built.returncode == 0, built.stderr
    (wheel,) = (work / "dist").glob("*.whl")
    venv = work / "venv"
    python = venv / "bin" / "python"
    for command in (
        ["uv", "venv", "--no-python-downloads", "--python", "3.13", str(venv)],
        dependencies_command(python),
        ["uv", "pip", "install", "--python", str(python), "--no-deps", "--no-index", str(wheel)],
        ["uv", "pip", "check", "--python", str(python)],
    ):
        done = uv(command, work)
        assert done.returncode == 0, done.stderr
    return venv / "bin" / "agent-bailiff"


@needs_install
@pytest.mark.parametrize("arguments", [["--help"], ["proxy", "--help"]])
def test_the_installed_cli_starts(installed, arguments):
    done = subprocess.run(
        [str(installed), *arguments], capture_output=True, text=True, timeout=RUN_TIMEOUT_SECONDS, check=False
    )
    assert done.returncode == 0, done.stderr
    assert "usage: agent-bailiff" in done.stdout
