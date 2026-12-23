import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_pins import CI_YML, PIN_CHECK_YML, RELEASE_YML

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "adapters" / "agentgateway" / "scripts" / "generate_proto.sh"
PROTO = ROOT / "adapters" / "agentgateway" / "proto" / "ext_mcp.proto"
STUBS = ROOT / "agent_bailiff" / "adapters" / "agentgateway" / "_proto"
SCAN_IGNORES = ROOT / ".trivyignore.yaml"
IMAGE_SCAN = ROOT / ".github" / "workflows" / "image-scan.yml"
MAX_IGNORE_DAYS = 31
DEBIAN = ROOT / "deploy" / "debian"
FLOORS = DEBIAN / "floors.txt"
UPGRADE = DEBIAN / "upgrade.sh"
FLOOR_ROW_ERE = (
    "^[a-z0-9][a-z0-9.+-]*[a-z0-9] ([0-9]+:)?[0-9][A-Za-z0-9.+~-]*"
    " CVE-[0-9]{4}-[0-9]+(,CVE-[0-9]{4}-[0-9]+)* [0-9]{4}-[0-9]{2}-[0-9]{2}$"
)
FLOOR_ROW = re.compile(FLOOR_ROW_ERE)
DEBIAN_UPGRADE = (
    "COPY deploy/debian/upgrade.sh deploy/debian/floors.txt /tmp/debian/\n"
    "RUN sh /tmp/debian/upgrade.sh /tmp/debian/floors.txt && rm -r /tmp/debian\n"
)
PYTHON_STAGES = 4


def pinned_sha256():
    return re.search(r"^SHA256=([0-9a-f]{64})$", SCRIPT.read_text(), re.MULTILINE).group(1)


def copy_layout(tmp_path):
    scripts = tmp_path / "adapters" / "agentgateway" / "scripts"
    proto = tmp_path / "adapters" / "agentgateway" / "proto"
    scripts.mkdir(parents=True)
    proto.mkdir(parents=True)
    shutil.copy(SCRIPT, scripts)
    shutil.copy(PROTO, proto)
    return scripts / SCRIPT.name, proto / PROTO.name


def generate(script, out):
    return subprocess.run(
        ["sh", str(script)],
        env={"PYTHON": sys.executable, "OUT": str(out), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_the_vendored_proto_matches_the_pinned_sha256():
    assert hashlib.sha256(PROTO.read_bytes()).hexdigest() == pinned_sha256()


def test_the_script_generates_the_stubs(tmp_path):
    script, _ = copy_layout(tmp_path)
    result = generate(script, tmp_path / "out")
    assert result.returncode == 0, result.stderr
    assert sorted(path.name for path in (tmp_path / "out").iterdir()) == [
        "__init__.py",
        "ext_mcp_pb2.py",
        "ext_mcp_pb2.pyi",
    ]


def test_the_script_refuses_a_changed_proto(tmp_path):
    script, proto = copy_layout(tmp_path)
    proto.write_text(proto.read_text() + "\n")
    out = tmp_path / "out"
    out.mkdir()
    (out / "kept").touch()
    result = generate(script, out)
    assert result.returncode == 1
    assert "does not match" in result.stderr
    assert (out / "kept").exists()


def test_the_committed_stubs_match_a_fresh_generation(tmp_path):
    result = generate(SCRIPT, tmp_path / "out")
    assert result.returncode == 0, result.stderr
    names = ["__init__.py", "ext_mcp_pb2.py", "ext_mcp_pb2.pyi"]
    assert sorted(path.name for path in (tmp_path / "out").iterdir()) == names
    tracked = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "--", str(STUBS.relative_to(ROOT))],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert sorted(Path(path).name for path in tracked) == names
    assert {name: (tmp_path / "out" / name).read_bytes() for name in names} == {
        name: (STUBS / name).read_bytes() for name in names
    }


def tracked_image_files():
    return subprocess.run(
        ["git", "ls-files", ":(icase)*dockerfile*", ":(icase)*containerfile*"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()


def test_every_image_builds_from_one_digest_pinned_python_base():
    tracked = tracked_image_files()
    images = [
        match
        for path in tracked
        for match in re.findall(r"^FROM (?:--platform=\S+ )?(\S+)", (ROOT / path).read_text(), re.MULTILINE)
    ]
    bases = {image for image in images if image.startswith("python:")}
    assert len(tracked) >= 4 and len(bases) == 1, bases
    assert re.fullmatch(r"python:3\.13\.\d+-slim@sha256:[0-9a-f]{64}", bases.pop())


def test_every_image_scan_exception_is_scoped_explained_and_expiring():
    entries = json.loads(SCAN_IGNORES.read_text())["vulnerabilities"]
    assert entries
    for entry in entries:
        assert set(entry) == {"id", "paths", "purls", "statement", "expired_at"}, entry
        assert re.fullmatch(r"CVE-\d{4}-\d+", entry["id"])
        assert entry["paths"] and all(entry["paths"]), entry
        assert entry["purls"] and all(re.fullmatch(r"pkg:\w+/\S+@\S+", purl) for purl in entry["purls"]), entry
        assert entry["statement"].strip(), entry
        expires = datetime.strptime(entry["expired_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        now = datetime.now(UTC)
        assert now < expires <= now + timedelta(days=MAX_IGNORE_DAYS), entry


def written_paths(image_file):
    text = re.sub(r"\\\n\s*", " ", (ROOT / image_file).read_text())
    return {args.split()[-1].lstrip("/") for args in re.findall(r"^(?:COPY|ADD)\s+(.+)$", text, re.MULTILINE)}


def test_every_image_scan_exception_names_a_literal_path_an_image_writes():
    written = {path for image_file in tracked_image_files() for path in written_paths(image_file)}
    for entry in json.loads(SCAN_IGNORES.read_text())["vulnerabilities"]:
        for path in entry["paths"]:
            assert not re.search(r"[*?\[\]{}]", path), entry
            assert path in written, entry


def test_only_the_live_run_image_writes_kubectl():
    writers = [path for path in tracked_image_files() if "usr/local/bin/kubectl" in written_paths(path)]
    assert writers == ["examples/live-run/Dockerfile"]


def test_the_image_scan_applies_and_reports_the_exceptions():
    text = IMAGE_SCAN.read_text()
    assert "--ignorefile .trivyignore.yaml --show-suppressed" in text


def test_every_trivy_run_ignores_a_trivy_config_in_the_checkout():
    runs = re.findall(r'"\$RUNNER_TEMP/trivy" image .*', IMAGE_SCAN.read_text())
    assert len(runs) == 2
    assert all("--config /dev/null" in run for run in runs), runs


def test_the_image_scan_ignores_a_secret_config_in_the_checkout():
    runs = re.findall(r'"\$RUNNER_TEMP/trivy" image .*', IMAGE_SCAN.read_text())
    scans = [run for run in runs if "--download-db-only" not in run]
    assert len(scans) == 1
    assert '--config /dev/null --secret-config "" ' in scans[0], scans


def excluded_from_the_changes():
    diff = re.search(
        r"^changed=\"\$\(git diff --name-only HEAD\^1 HEAD -- \. \\\n((?:  ':\(exclude\)[^']+'(?: \\|\)\")\n)+)",
        changes_script(),
        re.MULTILINE,
    )
    assert diff
    excluded = re.findall(r"^  ':\(exclude\)([^']+)'(?: \\|\)\")$", diff.group(1), re.MULTILINE)
    assert len(excluded) == len(diff.group(1).splitlines())
    return excluded


def test_the_image_scan_runs_on_every_pull_request_and_scans_unless_it_changes_only_docs_or_tests():
    text = IMAGE_SCAN.read_text()
    assert "on:\n  pull_request:\n  schedule:\n" in text
    assert '    - cron: "23 5 * * *"\n  workflow_dispatch:\n' in text
    assert "\nconcurrency:\n  group: image-scan-${{ github.ref }}\n  cancel-in-progress: true\n\n" in text
    excluded = excluded_from_the_changes()
    assert excluded == ["docs", "tests"]
    ignored = (ROOT / ".dockerignore").read_text().splitlines()
    included = [line[1:] for line in ignored if line.startswith("!")]
    assert included
    for path in excluded:
        assert path in ignored
        assert not any(entry.split("/")[0] == path for entry in included), included
        assert not any(image.split("/")[0] == path for image in tracked_image_files())
    assert "          persist-credentials: false\n          fetch-depth: 2\n" in text
    assert "      - id: diff\n        env:\n          EVENT: ${{ github.event_name }}\n        run: |\n" in text
    assert "  db:\n    needs: changes\n    if: needs.changes.outputs.images == 'true'\n" in text
    assert "  scan:\n    needs: db\n" in text


def changes_script():
    block = re.search(
        r"^      - id: diff\n(?:        .*\n)*?        run: \|\n((?:          .*\n)+)",
        IMAGE_SCAN.read_text(),
        re.MULTILINE,
    )
    assert block
    return textwrap.dedent(block.group(1))


def git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        env={"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        check=True,
        timeout=30,
    )


def commit_file(repo, path, message):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f"{message}\n")
    git(repo, "add", path)
    git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", message)


def new_repository(tmp_path, name):
    repo = tmp_path / name
    repo.mkdir()
    git(repo, "init", "--quiet", "--initial-branch", "main")
    commit_file(repo, "README.md", "base")
    return repo


def merged_pull_request(tmp_path, name, path, moved_from=None):
    repo = new_repository(tmp_path, name)
    if moved_from:
        commit_file(repo, moved_from, "base")
    git(repo, "switch", "--quiet", "--create", "pull")
    if moved_from:
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        git(repo, "mv", moved_from, path)
        git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", "pull")
    else:
        commit_file(repo, path, "pull")
    git(repo, "switch", "--quiet", "main")
    commit_file(repo, "agent_bailiff/main_only.py", "main")
    git(repo, "switch", "--quiet", "--detach")
    git(repo, "merge", "--quiet", "--no-ff", "--no-gpg-sign", "--message", "merge", "pull")
    return repo


def run_changes(repo, event):
    output = repo.parent / f"{repo.name}-{event}.output"
    output.touch()
    result = subprocess.run(
        ["bash", "-e", "-c", changes_script()],
        cwd=repo,
        env={"PATH": os.environ["PATH"], "HOME": str(repo), "EVENT": event, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result.returncode, output.read_text()


@pytest.mark.parametrize("path", ["docs/guide.md", "tests/test_policy.py"])
def test_the_changes_job_skips_the_scan_when_a_pull_request_changes_only_docs_or_tests(tmp_path, path):
    repo = merged_pull_request(tmp_path, "skipped", path)
    assert run_changes(repo, "pull_request") == (0, "images=false\n")


@pytest.mark.parametrize("path", ["trivy-secret.yaml", "scripts/build.sh", "docsite/guide.md", ".github/CODEOWNERS"])
def test_the_changes_job_scans_when_a_pull_request_changes_any_other_path(tmp_path, path):
    repo = merged_pull_request(tmp_path, "other", path)
    assert run_changes(repo, "pull_request") == (0, "images=true\n")


@pytest.mark.parametrize("path", ["docs/rule.py", "tests/rule.py"])
def test_the_changes_job_scans_when_a_pull_request_moves_an_image_input_into_docs_or_tests(tmp_path, path):
    repo = merged_pull_request(tmp_path, "moved", path, moved_from="examples/quickstart/rule.py")
    assert run_changes(repo, "pull_request") == (0, "images=true\n")


def test_the_changes_job_scans_when_a_pull_request_deletes_an_image_input(tmp_path):
    repo = new_repository(tmp_path, "deleted")
    commit_file(repo, "examples/quickstart/rule.py", "base")
    git(repo, "rm", "--quiet", "examples/quickstart/rule.py")
    git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", "pull")
    assert run_changes(repo, "pull_request") == (0, "images=true\n")


def test_the_changes_job_scans_a_case_variant_of_an_excluded_directory(tmp_path):
    repo = new_repository(tmp_path, "case")
    git(repo, "config", "core.ignorecase", "false")
    commit_file(repo, "Docs/guide.md", "pull")
    assert run_changes(repo, "pull_request") == (0, "images=true\n")


def test_the_changes_job_scans_when_a_pull_request_changes_an_image_input(tmp_path):
    repo = merged_pull_request(tmp_path, "image", "agent_bailiff/policy.py")
    assert run_changes(repo, "pull_request") == (0, "images=true\n")


def test_the_changes_job_fails_without_the_merge_parent(tmp_path):
    repo = new_repository(tmp_path, "shallow")
    returncode, output = run_changes(repo, "pull_request")
    assert returncode != 0
    assert output == ""


def test_the_changes_job_scans_on_schedule_and_dispatch(tmp_path):
    repo = new_repository(tmp_path, "scheduled")
    assert run_changes(repo, "schedule") == (0, "images=true\n")
    assert run_changes(repo, "workflow_dispatch") == (0, "images=true\n")


def test_the_image_scan_builds_and_scans_every_tracked_image_in_its_own_job():
    text = IMAGE_SCAN.read_text()
    assert set(re.findall(r"^            build: --file (\S+)", text, re.MULTILINE)) == set(tracked_image_files())
    assert "    strategy:\n      fail-fast: false\n      matrix:\n" in text
    assert "          BUILD: ${{ matrix.build }}\n" in text
    assert 'read -ra build <<< "$BUILD"\n          docker build "${build[@]}" --tag "$IMAGE" .\n' in text
    runs = re.findall(r"^ +(?:- )?run: (?:[|>]-?\n((?:(?: {10,}.*)?\n)+)|(.*)\n)", text, re.MULTILINE)
    assert runs and not any("${{" in block + line for block, line in runs)
    assert "    if: always()\n    needs: [changes, db, scan]\n" in text
    assert (
        '      - run: test "$RESULTS" = "success true success success"'
        ' || test "$RESULTS" = "success false skipped skipped"\n'
        "        env:\n"
        "          RESULTS: ${{ needs.changes.result }} ${{ needs.changes.outputs.images }}"
        " ${{ needs.db.result }} ${{ needs.scan.result }}\n"
    ) in text


def test_the_image_scan_downloads_the_database_once_per_day():
    text = IMAGE_SCAN.read_text()
    assert "key=trivy-db-${TRIVY_VERSION}-$(date -u +%F)" in text
    assert "--download-db-only --cache-dir" in text
    assert "--download-java-db-only" not in text
    assert "trivy-cache/java-db" not in text
    cached = "          path: ${{ runner.temp }}/trivy-cache/db\n"
    assert text.count(cached) == 2
    assert f"{cached}          key: ${{{{ steps.key.outputs.key }}}}\n" in text
    assert f"{cached}          key: ${{{{ needs.db.outputs.key }}}}\n          fail-on-cache-miss: true\n" in text
    assert "--skip-db-update --skip-java-db-update\n" in text


def test_the_image_scan_refuses_a_database_older_than_two_days():
    text = IMAGE_SCAN.read_text()
    assert (
        '          metadata="$RUNNER_TEMP/trivy-cache/db/metadata.json"\n'
        '          jq . "$metadata"\n'
        '          updated="$(jq -er .UpdatedAt "$metadata")"\n'
        '          test "$(date -u -d "$updated" +%s)" -ge "$(( $(date -u +%s) - DB_MAX_AGE_SECONDS ))"\n'
        "        env:\n"
        "          DB_MAX_AGE_SECONDS: 172800\n"
        "\n"
        "  scan:\n"
    ) in text


def test_the_image_scan_reads_the_floors_from_the_table():
    text = IMAGE_SCAN.read_text()
    assert "          done < deploy/debian/floors.txt\n" in text
    assert not any(floor in text for _, floor, *_ in floor_rows())


def floor_rows(path=FLOORS):
    data = path.read_bytes()
    assert data.endswith(b"\n"), data
    assert re.fullmatch(rb"[ -~\n]+", data), data
    rows = data.decode("ascii").split("\n")[:-1]
    assert all(FLOOR_ROW.fullmatch(row) for row in rows), data
    return [tuple(row.split(" ")) for row in rows]


FLOOR_PACKAGES = [package for package, *_ in floor_rows()]


def join_the_last_two_rows(data, separator):
    split = data.rstrip(b"\n").rfind(b"\n")
    return data[:split] + separator + data[split + 1 :]


def edit_the_last_row(data, edit):
    split = data.rstrip(b"\n").rfind(b"\n") + 1
    return data[:split] + edit(data[split:-1]) + b"\n"


MALFORMED_TABLES = {
    "empty": lambda data: b"",
    "cut_mid_row": lambda data: data[:-10],
    "no_final_newline": lambda data: data[:-1],
    "lone_cr": lambda data: join_the_last_two_rows(data, b"\r"),
    "form_feed": lambda data: join_the_last_two_rows(data, b"\x0c"),
    "vertical_tab": lambda data: join_the_last_two_rows(data, b"\x0b"),
    "line_separator": lambda data: join_the_last_two_rows(data, " ".encode()),
    "crlf": lambda data: data.replace(b"\n", b"\r\n"),
    "nul_join": lambda data: join_the_last_two_rows(data, b"\x00"),
    "nul_last": lambda data: data[:-1] + b"\x00",
    "two_fields": lambda data: edit_the_last_row(data, lambda row: b" ".join(row.split(b" ")[:2])),
    "extra_field": lambda data: edit_the_last_row(data, lambda row: row + b" extra"),
    "trailing_space": lambda data: edit_the_last_row(data, lambda row: row + b" "),
    "blank_last_line": lambda data: data + b"\n",
}


def malformed_table(tmp_path, name):
    table = tmp_path / "floors.txt"
    table.write_bytes(MALFORMED_TABLES[name](FLOORS.read_bytes()))
    return table


APT_ACTION_SUFFIXES = ["-", "+"]


def table_with_a_package_ending_in(tmp_path, suffix):
    table = tmp_path / "floors.txt"
    table.write_bytes(FLOORS.read_bytes().replace(b" ", suffix.encode() + b" ", 1))
    return table


@pytest.mark.parametrize("name", MALFORMED_TABLES)
def test_the_floor_table_check_refuses_a_malformed_table(tmp_path, name):
    with pytest.raises(AssertionError):
        floor_rows(malformed_table(tmp_path, name))


def test_the_shell_floor_readers_check_each_row_with_the_parser_pattern():
    check = f"grep -cvE '{FLOOR_ROW_ERE}'"
    assert check in UPGRADE.read_text()
    assert check in IMAGE_SCAN.read_text()


@pytest.mark.parametrize("suffix", APT_ACTION_SUFFIXES)
def test_the_floor_table_check_refuses_a_package_name_apt_reads_as_an_action(tmp_path, suffix):
    with pytest.raises(AssertionError):
        floor_rows(table_with_a_package_ending_in(tmp_path, suffix))


def test_every_debian_floor_names_its_advisories_and_a_recheck_date():
    rows = floor_rows()
    packages = [package for package, *_ in rows]
    assert len(packages) == len(set(packages))
    now = datetime.now(UTC)
    for row in rows:
        recheck = datetime.strptime(row[3], "%Y-%m-%d").replace(tzinfo=UTC)
        assert now < recheck <= now + timedelta(days=MAX_IGNORE_DAYS), row


def test_every_python_stage_installs_the_fixed_debian_packages():
    tracked = tracked_image_files()
    stages = [
        stage
        for path in tracked
        for stage in re.split(r"^(?=FROM )", (ROOT / path).read_text(), flags=re.MULTILINE)
        if re.match(r"FROM (?:--platform=\S+ )?python:", stage)
    ]
    assert len(stages) >= PYTHON_STAGES
    for stage in stages:
        assert re.search(r"^FROM \S.*\n\n" + re.escape(DEBIAN_UPGRADE), stage, re.MULTILINE), stage


def test_no_image_file_carries_its_own_debian_floor():
    for path in tracked_image_files():
        text = (ROOT / path).read_text()
        assert "dpkg" not in text, path
        assert not any(floor in text for _, floor, *_ in floor_rows()), path


def test_the_floor_table_and_everything_that_reads_it_need_the_owner():
    entries = [line.split() for line in (ROOT / ".github" / "CODEOWNERS").read_text().splitlines() if line]
    owners = {pattern: rest for pattern, *rest in entries}
    for pattern in ["/deploy/debian/", "**/Dockerfile*", "/.github/workflows/", "/tests/test_proto_vendored.py"]:
        assert owners.get(pattern) == ["@voltagebots"], pattern


def stub(directory, name, body):
    path = directory / name
    path.write_text(f"#!/bin/sh\n{body}")
    path.chmod(0o755)


def run_upgrade(tmp_path, versions, floors=FLOORS):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub(bin_dir, "apt-get", 'echo "$*" >> "$APT_LOG"\n')
    stub(
        bin_dir,
        "dpkg-query",
        'awk -v package="$3" \'$1 == package { print $2; found = 1 } END { exit !found }\' "$VERSIONS"\n',
    )
    (tmp_path / "versions").write_text("".join(f"{package} {version}\n" for package, version in versions.items()))
    result = subprocess.run(
        ["sh", str(UPGRADE), str(floors)],
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "APT_LOG": str(tmp_path / "apt.log"),
            "VERSIONS": str(tmp_path / "versions"),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    log = tmp_path / "apt.log"
    return result.returncode, log.read_text().splitlines() if log.exists() else []


needs_dpkg = pytest.mark.skipif(shutil.which("dpkg") is None, reason="dpkg compares Debian versions")
LOWEST_FLOORS = {
    "libzstd1": "1.5.7+dfsg-1+deb13u1",
    "libssl3t64": "3.5.10-1~deb13u1",
    "openssl": "3.5.10-1~deb13u1",
    "openssl-provider-legacy": "3.5.10-1~deb13u1",
    "libc6": "2.41-12+deb13u6",
    "libc-bin": "2.41-12+deb13u6",
    "login.defs": "1:4.17.5-0+deb13u1",
    "passwd": "1:4.17.5-0+deb13u1",
}


def test_the_floor_table_keeps_every_package_that_has_a_lowest_floor():
    assert set(LOWEST_FLOORS) <= {package for package, *_ in floor_rows()}


@needs_dpkg
@pytest.mark.parametrize("package", LOWEST_FLOORS)
def test_no_debian_floor_is_below_its_lowest_floor(package):
    floor = {name: floor for name, floor, *_ in floor_rows()}[package]
    result = subprocess.run(
        ["dpkg", "--compare-versions", floor, "ge", LOWEST_FLOORS[package]], timeout=30, check=False
    )
    assert result.returncode == 0, (package, floor)


@needs_dpkg
def test_the_debian_upgrade_raises_every_package_in_the_table_and_passes_at_the_floor(tmp_path):
    rows = floor_rows()
    returncode, log = run_upgrade(tmp_path, {package: floor for package, floor, *_ in rows})
    assert returncode == 0
    packages = " ".join(package for package, *_ in rows)
    assert log == ["update", f"install --yes --no-install-recommends --only-upgrade {packages}", "dist-clean"]


@needs_dpkg
@pytest.mark.parametrize("package", FLOOR_PACKAGES)
def test_the_debian_upgrade_fails_when_a_package_stays_below_its_floor(tmp_path, package):
    versions = {name: floor for name, floor, *_ in floor_rows()}
    versions[package] += "~"
    returncode, log = run_upgrade(tmp_path, versions)
    assert returncode != 0
    assert "dist-clean" not in log


@needs_dpkg
@pytest.mark.parametrize("name", MALFORMED_TABLES)
def test_the_debian_upgrade_fails_on_a_malformed_table(tmp_path, name):
    versions = {package: floor for package, floor, *_ in floor_rows()}
    returncode, log = run_upgrade(tmp_path, versions, malformed_table(tmp_path, name))
    assert returncode != 0
    assert log == []


@needs_dpkg
@pytest.mark.parametrize("suffix", APT_ACTION_SUFFIXES)
def test_the_debian_upgrade_refuses_a_package_name_apt_reads_as_an_action(tmp_path, suffix):
    versions = {package: floor for package, floor, *_ in floor_rows()}
    versions[FLOOR_PACKAGES[0] + suffix] = versions[FLOOR_PACKAGES[0]]
    returncode, log = run_upgrade(tmp_path, versions, table_with_a_package_ending_in(tmp_path, suffix))
    assert returncode != 0
    assert log == []


@needs_dpkg
def test_the_debian_upgrade_fails_when_a_package_is_not_installed(tmp_path):
    rows = floor_rows()
    returncode, log = run_upgrade(tmp_path, {package: floor for package, floor, *_ in rows[1:]})
    assert returncode != 0
    assert "dist-clean" not in log


CHECK_STEPS = ["Check Debian package floors"]
WORKFLOW_HEADER = r"""name: image-scan

on:
  pull_request:
  schedule:
    - cron: "23 5 * * *"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: image-scan-${{ github.ref }}
  cancel-in-progress: true

env:
  TRIVY_VERSION: 0.76.2
  TRIVY_SHA256: bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf

jobs:
"""
CHANGES_JOB = r"""  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      images: ${{ steps.diff.outputs.images }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 2
      - id: diff
        env:
          EVENT: ${{ github.event_name }}
        run: |
          if [ "$EVENT" != pull_request ]; then
            echo "images=true" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          changed="$(git diff --name-only HEAD^1 HEAD -- . \
            ':(exclude)docs' \
            ':(exclude)tests')"
          echo "$changed"
          if [ -n "$changed" ]; then
            echo "images=true" >> "$GITHUB_OUTPUT"
          else
            echo "images=false" >> "$GITHUB_OUTPUT"
          fi
"""
DB_JOB = (
    r"""  db:
    needs: changes
    if: needs.changes.outputs.images == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    outputs:
      key: ${{ steps.key.outputs.key }}
    steps:
      - id: key
        run: echo "key=trivy-db-${TRIVY_VERSION}-$(date -u +%F)" >> "$GITHUB_OUTPUT"
      - id: cache
        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/trivy-cache/db
          key: ${{ steps.key.outputs.key }}
      - name: Install trivy
        if: steps.cache.outputs.cache-hit != 'true'
        run: |
          archive="$RUNNER_TEMP/trivy.tar.gz"
          curl -fsSL -o "$archive" "https://github.com/aquasecurity/trivy/releases/download/"""
    r"""v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
          printf '%s  %s\n' "$TRIVY_SHA256" "$archive" > "$RUNNER_TEMP/trivy.sha256"
          sha256sum --check --strict "$RUNNER_TEMP/trivy.sha256"
          tar -xzf "$archive" -C "$RUNNER_TEMP" trivy
      - name: Download the vulnerability database
        if: steps.cache.outputs.cache-hit != 'true'
        run: '"$RUNNER_TEMP/trivy" image --config /dev/null --download-db-only --cache-dir"""
    r""" "$RUNNER_TEMP/trivy-cache" --no-progress'
      - name: Check the vulnerability database is fresh
        run: |
          metadata="$RUNNER_TEMP/trivy-cache/db/metadata.json"
          jq . "$metadata"
          updated="$(jq -er .UpdatedAt "$metadata")"
          test "$(date -u -d "$updated" +%s)" -ge "$(( $(date -u +%s) - DB_MAX_AGE_SECONDS ))"
        env:
          DB_MAX_AGE_SECONDS: 172800
"""
)
SCAN_JOB = (
    r"""  scan:
    needs: db
    runs-on: ubuntu-latest
    timeout-minutes: 30
    strategy:
      fail-fast: false
      matrix:
        include:
          - image: quickstart
            build: --file examples/quickstart/Dockerfile --target quickstart
          - image: quickstart-trace
            build: --file examples/quickstart/Dockerfile --target quickstart --build-arg"""
    r""" REQUIREMENTS=examples/quickstart/trace-requirements.txt
          - image: webhook
            build: --file deploy/kubernetes/Dockerfile.webhook
          - image: minter
            build: --file deploy/gke/Dockerfile.minter
          - image: live-run
            build: --file examples/live-run/Dockerfile
    env:
      IMAGE: agent-bailiff-${{ matrix.image }}:scan
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Install trivy
        run: |
          archive="$RUNNER_TEMP/trivy.tar.gz"
          curl -fsSL -o "$archive" "https://github.com/aquasecurity/trivy/releases/download/"""
    r"""v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
          printf '%s  %s\n' "$TRIVY_SHA256" "$archive" > "$RUNNER_TEMP/trivy.sha256"
          sha256sum --check --strict "$RUNNER_TEMP/trivy.sha256"
          tar -xzf "$archive" -C "$RUNNER_TEMP" trivy
      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/trivy-cache/db
          key: ${{ needs.db.outputs.key }}
          fail-on-cache-miss: true
      - name: Build image
        env:
          BUILD: ${{ matrix.build }}
        run: |
          read -ra build <<< "$BUILD"
          docker build "${build[@]}" --tag "$IMAGE" .
      - name: Check Debian package floors
        run: |
          created="$(docker create "$IMAGE")"
          docker cp "$created:/var/lib/dpkg/status" - > "$RUNNER_TEMP/dpkg.tar"
          docker rm "$created"
          mkdir "$RUNNER_TEMP/dpkg"
          tar -xOf "$RUNNER_TEMP/dpkg.tar" status > "$RUNNER_TEMP/dpkg/status"
          test -s deploy/debian/floors.txt
          test "$(tail -c 1 deploy/debian/floors.txt | wc -l)" -eq 1
          test "$(LC_ALL=C tr -d '\n -~' < deploy/debian/floors.txt | wc -c)" -eq 0
          test "$(LC_ALL=C grep -cvE '^[a-z0-9][a-z0-9.+-]*[a-z0-9] ([0-9]+:)?[0-9][A-Za-z0-9.+~-]*"""
    r""" CVE-[0-9]{4}-[0-9]+(,CVE-[0-9]{4}-[0-9]+)* [0-9]{4}-[0-9]{2}-[0-9]{2}$' deploy/debian/floors.txt)" -eq 0
          rows=0
          while read -r package floor _; do
            status="$(dpkg-query --admindir "$RUNNER_TEMP/dpkg" --show"""
    r""" --showformat='${db:Status-Abbrev} ${Version}\n' "$package")"
            echo "$package $status"
            test "$(wc -l <<< "$status")" -eq 1
            test "${status:0:4}" = "ii  "
            dpkg --compare-versions "${status:4}" ge "$floor"
            rows=$((rows + 1))
          done < deploy/debian/floors.txt
          test "$rows" -eq "$(wc -l < deploy/debian/floors.txt)"
      - name: Scan image
        run: >-
          "$RUNNER_TEMP/trivy" image --config /dev/null --secret-config "" --cache-dir"""
    r""" "$RUNNER_TEMP/trivy-cache" --skip-db-update --skip-java-db-update
          --severity HIGH,CRITICAL --ignore-unfixed --ignorefile .trivyignore.yaml --show-suppressed
          --exit-code 1 --no-progress "$IMAGE"
"""
)
AGGREGATOR_JOB = (
    r"""  image-scan:
    if: always()
    needs: [changes, db, scan]
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: test "$RESULTS" = "success true success success" || test "$RESULTS" = "success false skipped"""
    r""" skipped"
        env:
          RESULTS: ${{ needs.changes.result }} ${{ needs.changes.outputs.images }} ${{ needs.db.result }}"""
    r""" ${{ needs.scan.result }}
"""
)
FLOORS_STEP = r"^      - name: Check Debian package floors\n        run: \|\n"
FLOOR_COMPARISON = r'^            dpkg --compare-versions "\$\{status:4\}" ge "\$floor"$'
FLOOR_TABLE = r"^          done < deploy/debian/floors\.txt$"
BUILD = r'^          docker build "\$\{build\[@\]\}" --tag "\$IMAGE" \.\n'
SCAN_NEEDS = r"^  scan:\n    needs: db\n"
DB_LAST_LINE = r"^          DB_MAX_AGE_SECONDS: 172800\n"
CHANGES_HEAD_CONTINUATION = r"^          changed=.* \\$"
CHANGES_DOCS_CONTINUATION = r"^            ':\(exclude\)docs' \\$"
DB_FRESH = r"^      - name: Check the vulnerability database is fresh\n"
DB_FRESH_TEST = r'^          test "\$\(date -u -d "\$updated" \+%s\)" .*$'
MUTATIONS = {
    "workflow_env_bash_env": [(r"^  TRIVY_SHA256: .*\n", "\\g<0>  BASH_ENV: .github/check-env\n")],
    "workflow_defaults_shell": [(r"^jobs:\n", "defaults:\n  run:\n    shell: bash {0}\n\n\\g<0>")],
    "workflow_key_after_jobs": [(r"\Z", "defaults:\n  run:\n    shell: bash {0}\n")],
    "changes_checkout_ref": [(r"^          fetch-depth: 2\n", "\\g<0>          ref: 0420623\n")],
    "changes_event_constant": [(r"^          EVENT: \$\{\{ github\.event_name \}\}$", "          EVENT: pull_request")],
    "changes_env_extra": [(r"^          EVENT: .*\n", "\\g<0>          GIT_DIR: /nonexistent\n")],
    "changes_false": [(r'^          if \[ -n "\$changed" \]; then$', "          if false; then")],
    "changes_output_constant": [
        (r"^      images: \$\{\{ steps\.diff\.outputs\.images \}\}$", "      images: ${{ 'false' }}")
    ],
    "db_if_false": [(r"^    if: needs\.changes\.outputs\.images == 'true'$", "    if: false")],
    "db_job_key_after_steps": [(DB_LAST_LINE, "\\g<0>    continue-on-error: true\n")],
    "db_unicode_line_break": [
        (DB_LAST_LINE, "          DB_MAX_AGE_SECONDS: 172800\u2028    continue-on-error: true\n")
    ],
    "changes_space_after_head_continuation": [(CHANGES_HEAD_CONTINUATION, "\\g<0> ")],
    "changes_tab_after_head_continuation": [(CHANGES_HEAD_CONTINUATION, "\\g<0>\t")],
    "changes_space_after_docs_continuation": [(CHANGES_DOCS_CONTINUATION, "\\g<0> ")],
    "changes_tab_after_docs_continuation": [(CHANGES_DOCS_CONTINUATION, "\\g<0>\t")],
    "db_fresh_or_true": [(DB_FRESH_TEST, "\\g<0> || true")],
    "db_fresh_continue_on_error": [(DB_FRESH, "\\g<0>        continue-on-error: true\n")],
    "db_fresh_if_false": [(DB_FRESH, "\\g<0>        if: false\n")],
    "db_max_age_raised": [(DB_LAST_LINE, "          DB_MAX_AGE_SECONDS: 999999999\n")],
    "db_key_old_date": [(r"\$\(date -u \+%F\)", "2026-01-01")],
    "db_fresh_removed": [(DB_FRESH + r"(?:        .*\n)+", "")],
    "db_overwrite_after_fresh": [
        (DB_LAST_LINE, '\\g<0>      - run: cp "$RUNNER_TEMP/old.db" "$RUNNER_TEMP/trivy-cache/db/trivy.db"\n')
    ],
    "db_install_unchecked": [
        (r'^          sha256sum --check --strict "\$RUNNER_TEMP/trivy\.sha256"\n(?=.*\n      - name: Download)', "")
    ],
    "scan_job_if": [(SCAN_NEEDS, "\\g<0>    if: false\n")],
    "scan_job_defaults_shell": [(SCAN_NEEDS, "\\g<0>    defaults:\n      run:\n        shell: bash {0}\n")],
    "scan_env_bash_env": [(r"^      IMAGE: .*\n", "\\g<0>      BASH_ENV: deploy/debian/floors.txt\n")],
    "floors_from_another_table": [(FLOOR_TABLE, "          done < .github/floors.txt")],
    "floors_from_no_table": [(FLOOR_TABLE, "          done < /dev/null")],
    "floors_first_row_only": [(FLOOR_TABLE, "          done < <(head -n 1 deploy/debian/floors.txt)")],
    "floors_status_from_the_image": [
        (
            r'"\$\(dpkg-query --admindir "\$RUNNER_TEMP/dpkg" ',
            '"$(docker run --rm --entrypoint dpkg-query "$IMAGE" ',
        )
    ],
    "floors_status_from_the_runner": [
        (r"^          tar -xOf .*\n", '          cp /var/lib/dpkg/status "$RUNNER_TEMP/dpkg/status"\n')
    ],
    "matrix_drops_an_image": [(r"^          - image: live-run\n            build: .*\n", "")],
    "matrix_builds_another_file": [(r"Dockerfile\.minter$", "Dockerfile.webhook")],
    "build_quoted_if": [(r"^      - name: Build image\n", '\\g<0>        "if": false\n')],
    "build_writes_bash_env": [
        (
            BUILD,
            '\\g<0>          echo "dpkg() { :; }" > "$RUNNER_TEMP/e"\n'
            '          echo "BASH_ENV=$RUNNER_TEMP/e" >> "$GITHUB_ENV"\n',
        )
    ],
    "build_lowers_a_floor": [
        (BUILD, "\\g<0>          echo 'libc6 0 CVE-2026-1 2027-01-15' > deploy/debian/floors.txt\n")
    ],
    "build_writes_image": [(BUILD, '\\g<0>          echo "IMAGE=debian:trixie" >> "$GITHUB_ENV"\n')],
    "build_writes_path": [(BUILD, '\\g<0>          echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"\n')],
    "check_if_false": [(FLOORS_STEP, "      - name: Check Debian package floors\n        if: false\n        run: |\n")],
    "check_continue_on_error": [
        (FLOORS_STEP, "      - name: Check Debian package floors\n        continue-on-error: true\n        run: |\n")
    ],
    "check_shell_no_e": [
        (FLOORS_STEP, "      - name: Check Debian package floors\n        shell: bash {0}\n        run: |\n")
    ],
    "check_or_true": [(FLOOR_COMPARISON, "\\g<0> || true")],
    "check_pipe_cat": [(FLOOR_COMPARISON, "\\g<0> | cat")],
    "check_background": [(FLOOR_COMPARISON, "\\g<0> &")],
    "check_leading_comment": [(FLOOR_COMPARISON, '            # dpkg --compare-versions "${status:4}" ge "$floor"')],
    "check_trailing_comment": [
        (FLOOR_COMPARISON, '            echo checked # dpkg --compare-versions "${status:4}" ge "$floor"')
    ],
    "check_until": [
        (FLOOR_COMPARISON, '            until dpkg --compare-versions "${status:4}" ge "$floor"; do break; done')
    ],
    "check_command_substitution": [
        (FLOOR_COMPARISON, '            echo "$(dpkg --compare-versions "${status:4}" ge "$floor")"')
    ],
    "check_exec_first": [(FLOORS_STEP, "\\g<0>          exec echo ok\n")],
    "check_dpkg_function": [(FLOORS_STEP, "\\g<0>          dpkg() { :; }\n")],
    "check_test_function": [(FLOORS_STEP, "\\g<0>          test() { :; }\n")],
    "scan_image_continue_on_error": [(r"^      - name: Scan image\n", "\\g<0>        continue-on-error: true\n")],
    "scan_image_exit_code_zero": [(r"--exit-code 1 ", "--exit-code 0 ")],
    "aggregator_step_if": [(r"^          RESULTS: .*\n", "\\g<0>        if: false\n")],
    "aggregator_job_continue_on_error": [
        (r"^  image-scan:\n    if: always\(\)\n", "\\g<0>    continue-on-error: true\n")
    ],
}


def assert_the_image_checks_gate(content):
    pin = WORKFLOW_HEADER + CHANGES_JOB + "\n" + DB_JOB + "\n" + SCAN_JOB + "\n" + AGGREGATOR_JOB
    assert content == pin.encode()


def assert_the_image_scan_file_gates(path):
    assert_the_image_checks_gate(path.read_bytes())


def test_the_pinned_scan_job_runs_every_image_check_as_a_plain_step():
    assert re.findall(r"^      - name: (Check .*)\n        run: \|\n", SCAN_JOB, re.MULTILINE) == CHECK_STEPS
    assert re.findall(r"^ *(?:- )?name: (Check .*)$", SCAN_JOB, re.MULTILINE) == CHECK_STEPS


def test_every_image_check_step_and_its_route_to_the_required_check_gates_the_build():
    assert_the_image_scan_file_gates(IMAGE_SCAN)


LINE_ENDINGS = {
    "crlf_everywhere": (rb"\n", b"\r\n", 0),
    "crlf_on_one_line": (rb"\n", b"\r\n", 1),
    "lone_cr": (rb"\n(?=[^\n])", b"\r", 1),
}


@pytest.mark.parametrize("ending", LINE_ENDINGS.values(), ids=LINE_ENDINGS.keys())
def test_the_gate_check_refuses_the_workflow_with_other_line_endings(tmp_path, ending):
    pattern, replacement, count = ending
    copy = tmp_path / IMAGE_SCAN.name
    copy.write_bytes(re.sub(pattern, replacement, IMAGE_SCAN.read_bytes(), count=count))
    with pytest.raises(AssertionError):
        assert_the_image_scan_file_gates(copy)


REQUIRED_IMAGE_CHECK = "image-scan"
OTHER_WORKFLOWS = {"ci.yml": CI_YML, "pins.yml": PIN_CHECK_YML, "release.yml": RELEASE_YML}
CHECK_NAME_REUSES = [
    rf"""(?:^|[{{,])\s*["']?{REQUIRED_IMAGE_CHECK}["']?\s*:""",
    rf"""\bname\s*:\s*["']?{REQUIRED_IMAGE_CHECK}["']?\s*(?:[,}}#]|$)""",
]
SHADOW_WORKFLOWS = {
    "job_id": "jobs:\n  image-scan:\n    runs-on: ubuntu-latest\n",
    "quoted_job_id": 'jobs:\n  "image-scan":\n    runs-on: ubuntu-latest\n',
    "job_name": "jobs:\n  other:\n    name: image-scan\n    runs-on: ubuntu-latest\n",
    "quoted_job_name": "jobs:\n  other:\n    name: 'image-scan' # required\n    runs-on: ubuntu-latest\n",
    "flow_job_id": "jobs: {image-scan: {runs-on: ubuntu-latest}}\n",
    "flow_job_name": "jobs: {other: {name: image-scan, runs-on: ubuntu-latest}}\n",
    "upper_case_job_id": "jobs:\n  Image-Scan:\n    runs-on: ubuntu-latest\n",
}


def assert_no_other_workflow_reuses_the_image_check_name(workflows):
    others = {
        path.relative_to(workflows).as_posix(): path.read_bytes()
        for path in sorted(workflows.rglob("*"))
        if path.is_file() and path != workflows / IMAGE_SCAN.name
    }
    assert others == {name: pin.encode() for name, pin in OTHER_WORKFLOWS.items()}
    for name, pin in OTHER_WORKFLOWS.items():
        for reuse in CHECK_NAME_REUSES:
            assert not re.search(reuse, pin, re.MULTILINE | re.IGNORECASE), name


def test_no_other_workflow_reuses_the_required_image_check_name():
    assert_no_other_workflow_reuses_the_image_check_name(IMAGE_SCAN.parent)


@pytest.mark.parametrize("shadow", SHADOW_WORKFLOWS.values(), ids=SHADOW_WORKFLOWS.keys())
def test_the_check_name_check_refuses_another_workflow_that_reuses_it(tmp_path, shadow):
    workflows = tmp_path / "workflows"
    shutil.copytree(IMAGE_SCAN.parent, workflows)
    (workflows / "shadow.yml").write_text(f"name: shadow\non:\n  pull_request:\n{shadow}")
    with pytest.raises(AssertionError):
        assert_no_other_workflow_reuses_the_image_check_name(workflows)


RESOLVED_SHADOW_JOBS = {
    "escaped_dash_job_id": '  "image\\x2dscan":\n    runs-on: ubuntu-latest\n',
    "escaped_dash_name": '  shadow:\n    name: "image\\x2dscan"\n    runs-on: ubuntu-latest\n',
    "folded_name": "  shadow:\n    name: >-\n      image-scan\n    runs-on: ubuntu-latest\n",
    "anchored_name": "  shadow:\n    name: &check image-scan\n    runs-on: ubuntu-latest\n",
    "tagged_name": "  shadow:\n    name: !!str image-scan\n    runs-on: ubuntu-latest\n",
    "expression_name": "  shadow:\n    name: ${{ 'image-scan' }}\n    runs-on: ubuntu-latest\n",
    "matrix_name": (
        "  shadow:\n    strategy:\n      matrix:\n        check: [image-scan]\n"
        "    name: ${{ matrix.check }}\n    runs-on: ubuntu-latest\n"
    ),
}


@pytest.mark.parametrize("job", RESOLVED_SHADOW_JOBS.values(), ids=RESOLVED_SHADOW_JOBS.keys())
def test_the_check_name_check_refuses_a_ci_job_that_resolves_to_it(tmp_path, job):
    workflows = tmp_path / "workflows"
    shutil.copytree(IMAGE_SCAN.parent, workflows)
    ci = workflows / "ci.yml"
    ci.write_bytes(ci.read_bytes() + b"\n" + job.encode())
    with pytest.raises(AssertionError):
        assert_no_other_workflow_reuses_the_image_check_name(workflows)


@pytest.mark.parametrize("mutation", MUTATIONS.values(), ids=MUTATIONS.keys())
def test_the_gate_check_refuses_a_change_that_stops_an_image_check_gating_the_build(mutation):
    text = IMAGE_SCAN.read_text()
    for pattern, replacement in mutation:
        text, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
        assert count == 1, pattern
    with pytest.raises(AssertionError):
        assert_the_image_checks_gate(text.encode())


def floor_check_script():
    block = re.search(
        r"^      - name: Check Debian package floors\n        run: \|\n((?:          .*\n)+)",
        IMAGE_SCAN.read_text(),
        re.MULTILINE,
    )
    assert block
    return textwrap.dedent(block.group(1))


def dpkg_status(versions):
    return "".join(
        f"Package: {package}\nStatus: {state}\nArchitecture: all\nVersion: {version}\n\n"
        for package, (state, version) in versions.items()
    )


def status_archive(tmp_path, versions, symlink=False):
    status = tmp_path / "status"
    archive = tmp_path / "status.tar"
    with tarfile.open(archive, "w") as tar:
        if symlink:
            member = tarfile.TarInfo("status")
            member.type = tarfile.SYMTYPE
            member.linkname = str(tmp_path / "elsewhere")
            tar.addfile(member)
        else:
            status.write_text(dpkg_status(versions))
            tar.add(status, arcname="status")
    return archive


def run_floor_check(tmp_path, installed, claimed=None, symlink=False, floors=FLOORS):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub(
        bin_dir,
        "docker",
        'case "$1" in\n'
        "  create) echo container ;;\n"
        '  cp) cat "$STATUS_TAR" ;;\n'
        "  rm) ;;\n"
        '  run) awk -v package="${8}" \'$1 == package { print "ii  " $2; found = 1 } END { exit !found }\''
        ' "$CLAIMED" ;;\n'
        "  *) exit 64 ;;\n"
        "esac\n",
    )
    claims = installed if claimed is None else claimed
    (tmp_path / "claimed").write_text("".join(f"{package} {version}\n" for package, (_, version) in claims.items()))
    workspace = tmp_path / "workspace"
    (workspace / "deploy" / "debian").mkdir(parents=True)
    shutil.copyfile(floors, workspace / "deploy" / "debian" / "floors.txt")
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    return subprocess.run(
        ["bash", "-e", "-c", floor_check_script()],
        cwd=workspace,
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "IMAGE": "agent-bailiff-test:scan",
            "RUNNER_TEMP": str(runner_temp),
            "STATUS_TAR": str(status_archive(tmp_path, installed, symlink)),
            "CLAIMED": str(tmp_path / "claimed"),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def at_the_floors():
    return {package: ("install ok installed", floor) for package, floor, *_ in floor_rows()}


@needs_dpkg
def test_the_floor_check_passes_an_image_at_every_floor(tmp_path):
    result = run_floor_check(tmp_path, at_the_floors())
    assert result.returncode == 0, result.stderr


@needs_dpkg
@pytest.mark.parametrize("package", FLOOR_PACKAGES)
def test_the_floor_check_fails_an_image_below_a_floor(tmp_path, package):
    installed = at_the_floors()
    state, floor = installed[package]
    installed[package] = (state, f"{floor}~")
    assert run_floor_check(tmp_path, installed).returncode != 0


@needs_dpkg
@pytest.mark.parametrize("name", MALFORMED_TABLES)
def test_the_floor_check_fails_on_a_malformed_table(tmp_path, name):
    floors = malformed_table(tmp_path, name)
    assert run_floor_check(tmp_path, at_the_floors(), floors=floors).returncode != 0


@needs_dpkg
@pytest.mark.parametrize("suffix", APT_ACTION_SUFFIXES)
def test_the_floor_check_refuses_a_package_name_apt_reads_as_an_action(tmp_path, suffix):
    installed = at_the_floors()
    installed[FLOOR_PACKAGES[0] + suffix] = installed[FLOOR_PACKAGES[0]]
    floors = table_with_a_package_ending_in(tmp_path, suffix)
    assert run_floor_check(tmp_path, installed, floors=floors).returncode != 0


@needs_dpkg
def test_the_floor_check_fails_an_image_without_a_package(tmp_path):
    installed = at_the_floors()
    del installed["libc-bin"]
    assert run_floor_check(tmp_path, installed).returncode != 0


@needs_dpkg
def test_the_floor_check_reads_the_status_file_not_what_the_image_answers(tmp_path):
    installed = at_the_floors()
    claimed = dict(installed)
    installed["libzstd1"] = ("install ok installed", "1.5.7+dfsg-1")
    assert run_floor_check(tmp_path, installed, claimed).returncode != 0


@needs_dpkg
def test_the_floor_check_fails_when_the_status_file_is_a_link(tmp_path):
    assert run_floor_check(tmp_path, at_the_floors(), symlink=True).returncode != 0


@needs_dpkg
def test_the_floor_check_fails_a_package_that_is_not_fully_installed(tmp_path):
    installed = at_the_floors()
    installed["libc6"] = ("deinstall ok config-files", installed["libc6"][1])
    assert run_floor_check(tmp_path, installed).returncode != 0
