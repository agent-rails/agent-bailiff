import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "agent_bailiff"
PROCESS_MODULES = {"custodian/scan_workers.py", "custodian/zygote.py", "scan_zygote.py"}
WILDCARD_WAITS = {"wait", "wait3", "wait4"}
WIDE_ID_TYPES = {"P_ALL", "P_PGID"}
CHILD_SIGNALS = {"SIGCHLD", "SIGCLD"}
PROCESS_IMPORTS = {"subprocess", "multiprocessing", "pty", "concurrent.futures.process"}
DYNAMIC_IMPORTS = {"__import__", "import_module"}
PROCESS_CALLS = {
    "fork",
    "forkpty",
    "posix_spawn",
    "posix_spawnp",
    "system",
    "popen",
    "create_subprocess_exec",
    "create_subprocess_shell",
    "subprocess_exec",
    "subprocess_shell",
    "ProcessPoolExecutor",
}
PROCESS_PREFIXES = ("exec", "spawn")


def name_of(node):
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def at_most_zero(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value <= 0
    return isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub)


def imported_modules(node):
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.module is not None:
        return [node.module, *(f"{node.module}.{alias.name}" for alias in node.names)]
    return []


def getsignal_arguments(tree):
    return {
        id(argument)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and name_of(node.func) == "getsignal"
        for argument in node.args
    }


def wait_violations(tree):
    allowed_signal_reads = getsignal_arguments(tree)
    for node in ast.walk(tree):
        name = name_of(node)
        if isinstance(node, (ast.Attribute, ast.Name)) and name in WILDCARD_WAITS:
            if isinstance(node, ast.Name) or name_of(node.value) == "os":
                yield node.lineno, f"os.{name} reaps any child"
        if isinstance(node, (ast.Attribute, ast.Name)) and name in WIDE_ID_TYPES:
            yield node.lineno, f"{name} waits on more than one child"
        if (
            isinstance(node, (ast.Attribute, ast.Name))
            and name in CHILD_SIGNALS
            and id(node) not in allowed_signal_reads
        ):
            yield node.lineno, f"{name} handlers can reap children"
        if isinstance(node, ast.Call) and name_of(node.func) == "waitpid" and node.args and at_most_zero(node.args[0]):
            yield node.lineno, "waitpid with a pid of zero or less reaps any child"


def process_violations(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.alias) and node.name.split(".")[0] in PROCESS_IMPORTS:
            yield node.lineno, f"imports {node.name}"
        if isinstance(node, ast.Attribute) and node.attr in PROCESS_IMPORTS:
            yield node.lineno, f"reaches {node.attr}"
        if (
            isinstance(node, ast.Call)
            and name_of(node.func) in DYNAMIC_IMPORTS
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and str(node.args[0].value).split(".")[0] in PROCESS_IMPORTS
        ):
            yield node.lineno, f"imports {node.args[0].value}"
        for module in imported_modules(node):
            if module in PROCESS_IMPORTS or module.split(".")[0] in PROCESS_IMPORTS:
                yield node.lineno, f"imports {module}"
            if module in {"os", "asyncio"}:
                continue
            leaf = module.rsplit(".", 1)[-1]
            if isinstance(node, ast.ImportFrom) and (leaf in PROCESS_CALLS or leaf.startswith(PROCESS_PREFIXES)):
                yield node.lineno, f"imports {module}"
        if isinstance(node, ast.Call):
            name = name_of(node.func)
            if name is None:
                continue
            owner = name_of(node.func.value) if isinstance(node.func, ast.Attribute) else None
            creates = name in PROCESS_CALLS or (owner == "os" and name.startswith(PROCESS_PREFIXES))
            if creates:
                yield node.lineno, f"calls {name}"


def violations(source, relative):
    tree = ast.parse(source)
    found = list(wait_violations(tree))
    if relative not in PROCESS_MODULES:
        found += process_violations(tree)
    return sorted(found)


def package_modules():
    return sorted(PACKAGE.rglob("*.py"))


def test_no_wildcard_wait_in_package():
    found = {
        f"{path.relative_to(PACKAGE)}:{line}": reason
        for path in package_modules()
        for line, reason in violations(path.read_text(), path.relative_to(PACKAGE).as_posix())
    }
    assert found == {}


def test_the_scan_also_reads_the_process_modules():
    relatives = {path.relative_to(PACKAGE).as_posix() for path in package_modules()}
    assert PROCESS_MODULES <= relatives


@pytest.mark.parametrize(
    "snippet",
    [
        "import os\nos.wait()",
        "import os\nos.wait3(0)",
        "import os\nos.wait4(-1, 0)",
        "from os import wait\nwait()",
        "import os\nos.waitpid(-1, 0)",
        "import os\nos.waitpid(0, os.WNOHANG)",
        "import os\nos.waitpid(-group, 0)",
        "import os\nos.waitid(os.P_ALL, 0, os.WEXITED)",
        "import os\nos.waitid(os.P_PGID, 0, os.WEXITED)",
        "from os import P_ALL\nP_ALL",
        "import signal\nsignal.signal(signal.SIGCHLD, signal.SIG_IGN)",
        "import signal\nsignal.signal(signal.SIGCLD, handler)",
        "import signal\nfor number in (signal.SIGTERM, signal.SIGCHLD):\n    signal.signal(number, stop)",
        "from signal import SIGCHLD, signal\nsignal(SIGCHLD, handler)",
    ],
)
def test_a_wildcard_wait_anywhere_is_found(snippet):
    assert violations(snippet, "custodian/zygote.py")
    assert violations(snippet, "service/run.py")


@pytest.mark.parametrize(
    "snippet",
    [
        "import subprocess",
        "import subprocess as sp",
        "from subprocess import run",
        "import multiprocessing",
        "from multiprocessing import Process",
        "import pty",
        "from concurrent.futures import ProcessPoolExecutor",
        "from concurrent.futures.process import ProcessPoolExecutor",
        "import os\nos.fork()",
        "import os\nos.forkpty()",
        "import os\nos.posix_spawn('/bin/true', [], {})",
        "import os\nos.posix_spawnp('true', [], {})",
        "import os\nos.system('true')",
        "import os\nos.popen('true')",
        "import os\nos.execv('/bin/true', [])",
        "import os\nos.spawnl(os.P_NOWAIT, '/bin/true')",
        "from os import fork\nfork()",
        "import asyncio\nasyncio.create_subprocess_exec('true')",
        "import asyncio\nasyncio.create_subprocess_shell('true')",
        "loop.subprocess_exec(factory, 'true')",
        "from agent_bailiff.custodian.scan_workers import subprocess\nsubprocess.run(['true'])",
        "from agent_bailiff.custodian import scan_workers\nscan_workers.subprocess.run(['true'])",
        "import importlib\nimportlib.import_module('subprocess').run(['true'])",
        "__import__('multiprocessing').Process().start()",
    ],
)
def test_process_creation_outside_the_process_modules_is_found(snippet):
    assert violations(snippet, "service/run.py")
    assert not violations(snippet, "custodian/zygote.py")


@pytest.mark.parametrize(
    "snippet",
    [
        "import os\nos.waitpid(intermediate, 0)",
        "import os\nos.waitid(os.P_PIDFD, pidfd, os.WEXITED)",
        "import os\nos.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)",
        "import signal\nsignal.getsignal(signal.SIGCHLD)",
        "import signal\nsignal.signal(signal.SIGTERM, stop)",
        "import os\nos.execute = 1",
        "from asyncio import run\nrun(main())",
    ],
)
def test_specific_waits_and_other_calls_are_allowed_anywhere(snippet):
    assert violations(snippet, "service/run.py") == []
