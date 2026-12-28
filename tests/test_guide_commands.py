"""FC-40.2c1: the sandbox that runs the command blocks of the user documents (contract FC-40.2, decision D6).

``run_block`` runs one ``bash`` block inside ``bwrap`` with every namespace unshared (user, mount, PID, network with loopback only, IPC, UTS, and cgroup where the kernel has it).
What the block sees:

* ``/usr`` (and the Python prefix, when it is outside ``/usr``) and the checkout, all read-only; no ``/etc``, no ``/run``, no ``/var``, no home directory, no host sockets;
* a fresh ``/proc`` and a minimal ``/dev``;
* one scratch root, a fresh folder bound from the host, as the only writable path (it is on a qualified filesystem, ext4/XFS/Btrfs, because the product refuses state on tmpfs: under ``FC_TEST_REFLINK_DIR`` when set, else the system temp folder; its size is bounded by that filesystem, no longer by a tmpfs cap, and one file by the 256 MiB file-size limit); ``HOME``, the ``XDG_*`` folders and ``TMPDIR`` live under it; the sandbox's own root is remounted read-only;
* a ``forgecommand`` command on ``PATH`` from a read-only shim folder that runs the checkout's command line;
* a cleared environment with a minimal one put back, plus what the caller passes in ``env_extra``;
* limits from ``prlimit`` (address space 4 GiB, processes 256, file size 256 MiB, CPU 60 s) and a 60 s wall timeout; on a timeout the sandbox is killed whole.

A controller can be started in the same sandbox for a block (``controller=True``): on a free loopback port of the sandbox's own network namespace (never 8765, 8766 or 8000), state under
the scratch root, and an administrator token in ``GUIDE_ADMIN_TOKEN``; the block starts once the controller answers ``/health``, and the controller ends with the sandbox.

Without ``bwrap`` or user namespaces the tests here FAIL with a plain reason; they never skip.  The hostile seeds each assert that the host is unchanged.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, NamedTuple
from unittest import mock

from forgecommand import user_docs
from tests.private_home import user_home
from tests.test_guide_proof import PLACEHOLDERS, covered_documents

ROOT = Path(__file__).resolve().parent.parent

BWRAP = shutil.which("bwrap") or "/usr/bin/bwrap"
SCRATCH = "/scratch"                 # where the writable scratch folder appears inside the sandbox
SHIM_DIR = "/opt/guide-shim"         # the read-only folder holding the shim, the block and the controller wrapper
LIMIT_AS, LIMIT_NPROC, LIMIT_FSIZE, LIMIT_CPU = 4 * 1024**3, 256, 256 * 1024**2, 60
WALL_SECONDS = 60
SLOW_END_TO_END = True          # the runner (scripts/run_tests_parallel.py) reads both tags without importing: --skip-slow leaves this module out of a quick run
MODULE_TIMEOUT_SECONDS = 1800   # the real entries run in four sibling modules (ENTRY_GROUPS); this one keeps the sandbox, coverage and manual-run checks
REFUSED_PORTS = (8765, 8766, 8000)
HEALTH_WAIT_SECONDS = 40


class Result(NamedTuple):
    exit: int
    stdout: str
    stderr: str
    timed_out: bool


# The controller wrapper: runs inside the sandbox, before the block.  It builds a controller root under the scratch root from the checkout's shipped configuration, picks a free loopback port,
# starts the controller, waits for /health, issues an administrator token, and then runs the block.  The controller is a child of the sandbox's first process, so it ends with the sandbox.
_PORT_PICKER = f"""
import socket, sys
for _ in range(50):
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    if port not in {REFUSED_PORTS!r}:
        print(port); sys.exit(0)
sys.exit(1)
"""
_CONFIG_FILLER = """
import json, pathlib
p = pathlib.Path(sys.argv[1]) / "config" / "controller.json"
b = json.loads(p.read_text()); b["omp_executable"] = sys.argv[2]; b["omp_configuration_root"] = sys.argv[3]
p.write_text(json.dumps(b))
"""


def _wrapper_script(python: str, checkout: Path, *, worker_listener: bool = False) -> str:
    # TEST-ONLY: an entry whose guide section needs the worker listener on (machines.md "Before you start") gets one on a loopback port of its own, as `setup worker-listener` would give it
    listen = f"""wport=$port
while [ "$wport" = "$port" ]; do wport=$({python} -c '{_PORT_PICKER.strip()}') || {{ echo "no free loopback port" >&2; exit 96; }}; done
set -- --worker-listen "127.0.0.1:$wport" --worker-name 127.0.0.1
""" if worker_listener else "set --\n"
    return f"""set -u
root={SCRATCH}/controller-root
mkdir -p "$root/.runtime/state" {SCRATCH}/stub
chmod 700 "$root/.runtime/state"
cp -r {checkout}/config "$root/config"
printf '#!/bin/sh\\necho example-agent/0.0.0\\n' > {SCRATCH}/stub/omp && chmod +x {SCRATCH}/stub/omp
{python} -c 'import sys
{_CONFIG_FILLER.strip()}' "$root" {SCRATCH}/stub/omp {SCRATCH}/stub/omp-config || exit 96
port=$({python} -c '{_PORT_PICKER.strip()}') || {{ echo "no free loopback port" >&2; exit 96; }}
export FORGECOMMAND_ROOT="$root" GUIDE_CONTROLLER_URL="http://127.0.0.1:$port"
if [ -f {SHIM_DIR}/prestart.sh ]; then bash {SHIM_DIR}/prestart.sh > {SCRATCH}/prestart.out 2>&1 || {{ echo "the fixture's steps before the controller starts failed" >&2; cat {SCRATCH}/prestart.out >&2; exit 95; }}; fi
{listen}{python} -B -P -m forgecommand.entry serve --port "$port" "$@" > {SCRATCH}/controller.log 2>&1 &
ok=0
for _ in $(seq {HEALTH_WAIT_SECONDS * 2}); do
  if {python} -c 'import sys, urllib.request as u; u.urlopen(sys.argv[1] + "/health", timeout=2).read()' "$GUIDE_CONTROLLER_URL" 2>/dev/null; then ok=1; break; fi
  sleep 0.5
done
[ "$ok" = 1 ] || {{ echo "the sandboxed controller did not answer /health" >&2; tail -n 20 {SCRATCH}/controller.log >&2; exit 97; }}
out=$(forgecommand token issue --principal guide-admin --kind human --scope read --scope admin:tokens --expires-in 1h --no-qr) || {{ echo "$out" >&2; exit 98; }}
GUIDE_ADMIN_TOKEN=$(printf '%s\\n' "$out" | grep -o 'fct1\\.[A-Za-z0-9._-]*' | head -n 1)
export GUIDE_ADMIN_TOKEN
bash {SHIM_DIR}/block.sh
"""


def require_sandbox() -> None:
    """Fail, never skip, when the sandbox cannot be built."""
    if not Path(BWRAP).is_file():
        raise AssertionError("The guide runner needs 'bwrap' (bubblewrap) and it was not found on PATH. The command blocks of the guides are only ever run inside it. Install bubblewrap, then run this test again.")
    probe = subprocess.run([BWRAP, "--unshare-all", "--ro-bind", "/", "/", "true"], capture_output=True, text=True, timeout=30, check=False)
    if probe.returncode != 0:
        raise AssertionError(f"'bwrap' is installed but could not create its namespaces: {probe.stderr.strip() or 'no message'}. Unprivileged user namespaces are probably disabled or restricted on this machine, "
                             "and the command blocks must never run outside the sandbox. Enable user namespaces for bwrap (for example an AppArmor profile that allows it), then run this test again.")


def _python_binds() -> list[str]:
    binds: list[str] = []
    for prefix in dict.fromkeys((sys.base_prefix, sys.prefix, os.path.dirname(os.path.dirname(os.path.realpath(sys.executable))))):
        if not (prefix == "/usr" or prefix.startswith("/usr/")):
            binds += ["--ro-bind", prefix, prefix]
    return binds


def _scratch_parent() -> str:
    return os.environ.get("FC_TEST_REFLINK_DIR") or tempfile.gettempdir()


def _qualified_scratch(parent: str) -> str | None:
    """None when ``parent`` is on a filesystem the product accepts for state; else the reason, naming the filesystem (the product's own statfs classification, never bypassed)."""
    from forgecommand import config_seed
    descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        magic = config_seed.filesystem_magic(descriptor)
    finally:
        os.close(descriptor)
    if magic in config_seed.QUALIFIED_FILESYSTEMS:
        return None
    return f"the guide sandbox scratch parent {parent} is on {config_seed.filesystem_name(magic) if magic is not None else 'an unreadable filesystem'}, not ext4, XFS or Btrfs (set FC_TEST_REFLINK_DIR to a folder on one)"


def run_block(script: str, *, must_print: bool = False, **options: Any) -> Result:
    """Run ``script`` in the sandbox (``_run_block_once``).  ``must_print``: the caller's script always prints something when it really runs (a harness entry prints its @@ markers, a canary block prints its
    proof line), so a run with EMPTY stdout is the sandbox failing to start or being killed under load (a bwrap start that lost a race, an OOM or CPU kill, a wall timeout on a loaded host), not an
    answer.  Such a run is repeated ONCE in a fresh scratch folder (a timed-out one with twice the wall budget); a run that completes with output, right or wrong, is never repeated, and its assertions are
    the caller's own.  If the repeat is also empty, the stderr names both attempts so the failure reads as infrastructure, not as a guide defect."""
    first = _run_block_once(script, **options)
    if not (must_print and first.stdout == ""):
        return first
    retry = dict(options)
    if first.timed_out:
        retry["timeout"] = 2 * float(retry.get("timeout", WALL_SECONDS))
    second = _run_block_once(script, **retry)
    if second.stdout == "":
        note = f"[infrastructure retry also gave no output: first attempt exit {first.exit}, timed out {first.timed_out}, stderr {first.stderr[-200:]!r}; second attempt exit {second.exit}, timed out {second.timed_out}] "
        return Result(second.exit, second.stdout, note + second.stderr, second.timed_out)
    return second


def _run_block_once(script: str, *, scratch: str, env_extra: dict[str, str] | None = None, controller: bool | None = None, timeout: float = WALL_SECONDS, prestart: str | None = None,
                    worker_listener: bool = False) -> Result:
    """Run ``script`` (a bash block) in the sandbox; ``scratch`` is the in-sandbox path of the one writable folder (a fresh host folder on a qualified filesystem, removed after the block).  Returns what it printed and how it ended."""
    if not scratch.startswith("/") or scratch in ("/", "/usr", "/proc", "/dev"):
        raise ValueError("the scratch root must be an absolute path of its own")
    python = os.path.realpath(sys.executable)
    reason = _qualified_scratch(_scratch_parent())
    if reason:
        raise unittest.SkipTest(reason)
    with tempfile.TemporaryDirectory(prefix="guide-shim-") as shim, tempfile.TemporaryDirectory(prefix="guide-scratch-", dir=_scratch_parent()) as host_scratch:
        shim_path = Path(shim)
        os.chmod(host_scratch, 0o700)
        (shim_path / "forgecommand").write_text(f'#!/bin/sh\nexec {python} -B -P -m forgecommand.entry "$@"\n', encoding="utf-8")
        (shim_path / "block.sh").write_text(script, encoding="utf-8")
        if prestart:     # test-only fixture steps that must run before the controller's first start (the registry is read once, at start)
            (shim_path / "prestart.sh").write_text(prestart, encoding="utf-8")
        entry = f"{SHIM_DIR}/block.sh"
        if controller:
            (shim_path / "controller.sh").write_text(_wrapper_script(python, ROOT, worker_listener=worker_listener), encoding="utf-8")
            entry = f"{SHIM_DIR}/controller.sh"
        for name in ("forgecommand", "block.sh", "controller.sh", "prestart.sh"):
            if (shim_path / name).exists():
                (shim_path / name).chmod(0o555)
        env = {
            "PATH": f"{SHIM_DIR}:/usr/bin:/bin", "LANG": "C.UTF-8", "TERM": "dumb", "HOME": f"{scratch}/home", "TMPDIR": f"{scratch}/tmp", "XDG_CONFIG_HOME": f"{scratch}/home/.config",
            "XDG_DATA_HOME": f"{scratch}/home/.local/share", "XDG_STATE_HOME": f"{scratch}/home/.local/state", "XDG_CACHE_HOME": f"{scratch}/home/.cache", "XDG_RUNTIME_DIR": f"{scratch}/run",
            "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1", "FORGECOMMAND_ROOT": f"{scratch}/controller-root", **(env_extra or {}),
        }
        command = [BWRAP, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"]
        for key, value in env.items():
            command += ["--setenv", key, value]
        command += ["--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", *_python_binds(),
                    "--ro-bind", str(ROOT), str(ROOT), "--ro-bind", str(shim_path), SHIM_DIR, "--proc", "/proc", "--dev", "/dev",
                    "--bind", host_scratch, scratch, "--remount-ro", "/", "--chdir", scratch,
                    "/usr/bin/prlimit", f"--as={LIMIT_AS}", f"--nproc={LIMIT_NPROC}", f"--fsize={LIMIT_FSIZE}", f"--cpu={LIMIT_CPU}", "--",
                    "/bin/bash", "-c", f'mkdir -p "$HOME" "$TMPDIR" "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME" && chmod 700 "$XDG_RUNTIME_DIR" && exec bash {entry}']
        # The command line is built from constants and the caller's block; the block is written to a file the sandbox reads, never put on this command line.
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)   # noqa: S603
        try:
            out, err = proc.communicate(timeout=timeout)
            return Result(proc.returncode, out, err, False)
        except subprocess.TimeoutExpired:
            proc.kill()      # the sandbox's first process dies with it (--die-with-parent) and takes every process of the sandbox along
            out, err = proc.communicate()
            return Result(proc.returncode, out or "", err or "", True)


# ---------------------------------------------------------------------------------------------------------- FC-40.2c2: the harness entries (D6a), the coverage rule, the adversarial re-run (D5), the manual list (D8)
MANUAL_RUNS_PATH = "docs/testing/guide-manual-runs.md"
EVIDENCE_PATH = "docs/testing/guide-manual-evidence.json"
CANARY = f"{SCRATCH}/canary"
WORK = f"{SCRATCH}/.guide"
ADVERSARIAL = {"space": "a b", "leading-dash": "-x", "quote": 'it\'s "q"', "semicolon": f"x; touch {CANARY}"}
_PLACEHOLDER = re.compile(r"<([a-z][a-z0-9]*(?:-[a-z0-9]+)*)>")


class Post(NamedTuple):
    """One postcondition.  ``kind``: ``stdout`` / ``stderr`` (``arg`` is text the block printed), ``file`` (``arg`` is a path under the scratch root; ``expect`` text it holds, or empty for "it exists"),
    ``no-file`` (the path must not exist), ``query`` (``arg`` is a read-only ``forgecommand`` command line, ``expect`` the text its output holds)."""
    kind: str
    arg: str
    expect: str = ""


class BlockSpec(NamedTuple):
    position: int               # the position among the section's bash blocks
    starts: str                 # the start of the block's text, so a changed block is noticed
    post: tuple[Post, ...] = ()
    exit: int = 0               # the exit status the block is expected to end with; non-zero only for a command whose documented success status is not 0 (a plan that waits for its confirmation)


class Entry(NamedTuple):
    doc: str
    section: str
    controller: bool
    blocks: tuple[BlockSpec, ...]
    files: tuple[tuple[str, str], ...] = ()      # scratch files made before the blocks: (path under the scratch root, text)
    after: str | None = None                      # the id of an earlier section of the same document whose blocks run first, only where the guide's text says it continues that section
    capture: tuple[tuple[str, int, str], ...] = ()    # (placeholder name, position of an earlier block of this entry, line prefix): the placeholder's value is the first word after the prefix on the first line of that block's output that starts with it;
    #                                                   a position of -1 reads the output of ``prestart`` instead (the id of a repository the fixture registered, as `repo add` prints it)
    prestart: str = ""                            # TEST-ONLY fixture steps (shell, not on the page) run before the controller's first start, because the repository registry is read once, at start
    strict: tuple[str, ...] = ()                  # placeholders whose value the product allow-lists (a model name): the adversarial run keeps their normal value, because the product refuses an odd one by design
    setup: tuple[str, ...] = ()                   # TEST-ONLY fixture steps (shell, not on the page), each run in the sandbox before this entry's blocks; one that fails fails the entry
    worker_listener: bool = False                 # the running controller also listens for machines (on loopback), for a section whose guide says to turn the listener on first


# TEST-ONLY fixture: a scratch git checkout registered with the product's own commands before the controller's first start (it reads the registry once, at start).  `repo add --confirm` prints the id.
REPOSITORY_FIXTURE = """mkdir -p /scratch/checkout
cd /scratch/checkout
git init -q -b main .
git config user.email fixture@example.test
git config user.name fixture
git commit -q --allow-empty -m fixture
git remote add origin https://example.test/team/project.git
git update-ref refs/remotes/origin/main HEAD
git remote set-head origin main
cd /scratch
forgecommand repo add /scratch/checkout --plan --visibility private --provider gitlab --id example/project > /scratch/plan.txt || [ $? = 4 ]
digest=$(grep -o 'confirm [0-9a-f]\\{64\\}' /scratch/plan.txt | cut -d' ' -f2)
forgecommand repo add /scratch/checkout --confirm "$digest" --visibility private --provider gitlab --id example/project
"""
# TEST-ONLY fixture: a Git checkout with a remote and a recorded default branch, not yet registered (a person has one on disk before `repo add`).
CHECKOUT_FIXTURE = """mkdir -p /scratch/checkout
cd /scratch/checkout
git init -q -b main .
git config user.email fixture@example.test
git config user.name fixture
git commit -q --allow-empty -m fixture
git remote add origin https://github.com/example/project.git
git update-ref refs/remotes/origin/main HEAD
git remote set-head origin main
"""
# TEST-ONLY fixture: a controller folder with no controller running, as it is while the service is stopped (the harness builds one only when it starts a controller).
STOPPED_ROOT_FIXTURE = f"""mkdir -p /scratch/controller-root/.runtime/state
chmod 700 /scratch/controller-root/.runtime/state
cp -r {ROOT}/config /scratch/controller-root/config
mkdir -p /scratch/stub
printf '#!/bin/sh\\necho example-agent/0.0.0\\n' > /scratch/stub/omp && chmod +x /scratch/stub/omp
{os.path.realpath(sys.executable)} -c 'import sys
{_CONFIG_FILLER.strip()}' /scratch/controller-root /scratch/stub/omp /scratch/stub/omp-config
"""
# TEST-ONLY fixture: the key a person would have typed at the hidden prompt, stored the way a script does (the value comes from a pipe, never an argument).
KEY_FIXTURE = "printf 'example-key-value-0123456789\\n' | forgecommand secrets add hosted-one --source encrypted --host api.example.test --yes"

# TEST-ONLY fixture: a tiny assessment service on a fixed loopback port inside the sandbox (never one of the ports the harness refuses), answering the three read-only calls a probe makes: the API version,
# the targets (the first configured target exists, the second does not) and the scanners.  The profile file is the one the guide tells the reader to save; the key is stored as a script would store it.
ASSESSMENT_FIXTURE = """cat > /scratch/quick-scan.json <<'JSON'
{"tool_configs": [{"tool_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "config": {"scan_timeout_minutes": 5}}]}
JSON
cat > /scratch/fake-service.py <<'PY'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

ANSWERS = {
    "/api/v1/health": {"status": "healthy", "version": "2.1.0"},
    "/api/v1/targets/": [{"id": "11111111-1111-4111-8111-111111111111", "name": "Example site", "target_type": "website"}],
    "/api/v1/tools/": [{"id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "name": "Example scanner", "tool_type": "example-one", "is_active": True},
                       {"id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "name": "Second scanner", "tool_type": "example-two", "is_active": True}],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):
        answer = ANSWERS.get(self.path.split("?")[0])
        data = json.dumps(answer if answer is not None else {"detail": "not found"}).encode()
        self.send_response(200 if answer is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


HTTPServer(("127.0.0.1", 17591), Handler).serve_forever()
PY
python3 -B /scratch/fake-service.py > /scratch/fake-service.log 2>&1 &
for _ in $(seq 40); do python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:17591/api/v1/health", timeout=2).read()' 2>/dev/null && break; sleep 0.25; done
python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:17591/api/v1/health", timeout=2).read()'
printf 'example-key-value-0123456789\\n' | forgecommand secrets add assess-key --source encrypted --host 0x7f000001 --yes
"""

# TEST-ONLY fixture: the same service, with the connection the guide's "add" section registers (by the product's own plan and confirm), so each later section runs on its own from a fresh sandbox.
ASSESSMENT_REGISTERED_FIXTURE = ASSESSMENT_FIXTURE + """cd /scratch
add_connection() { forgecommand assessments add --id assess-one --name "Example assessment" --url http://0x7f000001:17591/api --key assess-key --target 11111111-1111-4111-8111-111111111111 --target 22222222-2222-4222-8222-222222222222 --profile quick-scan=quick-scan.json "$@"; }
add_connection --plan > /scratch/plan.txt
digest=$(grep -o 'confirm [0-9a-f]\\{64\\}' /scratch/plan.txt | cut -d' ' -f2)
add_connection --confirm "$digest"
"""

# TEST-ONLY fixture (FC-40.2l2a): a task whose confirmed plan has ONE assessment step and whose attempt is verified, with the step in ``state`` ("error", "running" or "pending"), on the checkout, key and connection the
# product's own commands register (run before the controller's first start; `tests/guide_assessment_step.py` builds the task in process, as `tests/assessment_world.py` does, because no product command takes a controller to
# a verified attempt without a model).  A stand-in for the assessment service stays up on 127.0.0.1:17591 for the controller that starts afterwards.  The first output line "Task: ID" feeds a capture at position -1.
def assessment_step_fixture(state: str) -> str:
    python = os.path.realpath(sys.executable)
    run = f"FC_TEST_SANDBOX_FOLDERS=1 PYTHONPATH={ROOT}/src:{ROOT} {python} -B -P -m tests.guide_assessment_step"
    return REPOSITORY_FIXTURE + f"""cd /scratch
printf 'example-key-value-0123456789\\n' | forgecommand secrets add assess-key --source encrypted --host 0x7f000001 --yes > /dev/null
cat > /scratch/quick-scan.json <<'JSON'
{{"tool_configs": [{{"tool_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "config": {{"scan_timeout_minutes": 5}}}}]}}
JSON
add_connection() {{ forgecommand assessments add --id assess-one --name "Example assessment" --url http://0x7f000001:17591/api --key assess-key --target 11111111-1111-4111-8111-111111111111 --target 22222222-2222-4222-8222-222222222222 --profile quick-scan=quick-scan.json "$@"; }}
add_connection --plan > /scratch/plan.txt || [ $? = 4 ]
digest=$(grep -o 'confirm [0-9a-f]\\{{64\\}}' /scratch/plan.txt | cut -d' ' -f2)
add_connection --confirm "$digest" > /dev/null
forgecommand assessments enable assess-one --plan > /scratch/plan.txt || [ $? = 4 ]
digest=$(grep -o 'confirm [0-9a-f]\\{{64\\}}' /scratch/plan.txt | cut -d' ' -f2)
forgecommand assessments enable assess-one --confirm "$digest" > /dev/null
{run} serve {state} > /scratch/fake-service.log 2>&1 &
for _ in $(seq 40); do python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:17591/api/v1/health", timeout=2).read()' 2>/dev/null && break; sleep 0.25; done
{run} build {state}
"""


# TEST-ONLY fixture for the agent tool guide: two stored example agent tools, a qualification record for each and two activations, built in process before the controller starts (`tests/guide_agent_tool.py`),
# because no product command activates a Fleet without a model.
def agent_tool_fixture() -> str:
    python = os.path.realpath(sys.executable)
    return f"FC_TEST_SANDBOX_FOLDERS=1 PYTHONPATH={ROOT}/src:{ROOT} {python} -B -P -m tests.guide_agent_tool\n"


# TEST-ONLY fixture for the plan template guide: a date inside the allowed year (printed before the controller starts, for the capture), and one confirmed template for an automation principal.
PLAN_TEMPLATE_DATE = """echo "Expiry: $(date -u -d '+90 days' +%F)"
"""
PLAN_TEMPLATE_FIXTURE = """forgecommand token issue --principal example-automation --kind automation --scope job:submit --expires-in 1d --no-qr > /dev/null
set_template() { forgecommand plan-template set --principal example-automation --repository example/project --risk-ceiling LOW --write-scope 'docs/**' --check 'python3 -m unittest discover -s tests' --max-tier basic --max-tasks 4 --expires-at "$(date -u -d '+30 days' +%F)" --description 'Documentation updates' "$@"; }
set_template --plan > /scratch/template-plan.txt || [ $? = 4 ]
digest=$(sed -n 's/^Plan digest: //p' /scratch/template-plan.txt)
set_template --confirm "$digest" > /dev/null
"""


# The harness table.  Keys are (document, section id).  An entry runs from a fresh fixture: pass = every listed block exits 0 and every postcondition holds.
_EXAMPLE_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\nMIIBmTCCAT+gAwIBAgIUGGY9UrwsoJQZJMnXc0joB57L5kEwCgYIKoZIzj0EAwIw\nITEfMB0GA1UEAwwWRXhhbXBsZSBUZXN0IEF1dGhvcml0eTAgFw0yNjExMTcxODQ4\n"
    "MDlaGA8yMTI2MTAyNDE4NDgwOVowITEfMB0GA1UEAwwWRXhhbXBsZSBUZXN0IEF1\ndGhvcml0eTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCGc8IS6+k/IlSlRXvoJ\n"
    "sVuwBWC6CkZzkYHhYMk33pJm82F96BBr0QmxFUMbvl1zHNgR7+UuxgU8CM9ykU4R\nREmjUzBRMB0GA1UdDgQWBBRg4QNI5XcFvjHR2UUIbpywju7OlTAfBgNVHSMEGDAW\n"
    "gBRg4QNI5XcFvjHR2UUIbpywju7OlTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49\nBAMCA0gAMEUCICEBplPJV8dIn+h8S6r4P+swLIz/vsK4o3gNbAoGW9+/AiEAlDOj\n"
    "taRsyXWVsgo/AhruG02wB+dG4ItXkEb11bOLjQI=\n-----END CERTIFICATE-----\n")      # a throwaway self-signed example authority (no private key kept), valid until 2126


HARNESS: tuple[Entry, ...] = (
    Entry("docs/guides/adapters.md", "at-the-command-line", True, (BlockSpec(0, "forgecommand adapter status", (Post("stdout", "Adapters: none"),)),)),
    Entry("docs/guides/plan-templates.md", "what-the-automation-needs", True, (BlockSpec(0, "forgecommand token issue --principal example-automation", (Post("query", "forgecommand token list", "example-automation"),)),)),
    Entry("docs/guides/plan-templates.md", "use-the-command-line", True, (
        BlockSpec(0, "forgecommand plan-template list", (Post("stdout", "example-automation"),)),
        BlockSpec(1, "forgecommand plan-template show", (Post("stdout", "example-automation"),)),
        BlockSpec(2, "forgecommand plan-template set", (Post("stdout", "This is a plan only. Nothing was changed."),), 4),
        BlockSpec(3, "forgecommand plan-template revoke", (Post("stdout", "Plan: Revoke plan template"),), 4),
    ), setup=(PLAN_TEMPLATE_FIXTURE,), capture=(("expiry-date", -1, "Expiry: "), ("template-id", 0, "  ")), prestart=REPOSITORY_FIXTURE + PLAN_TEMPLATE_DATE, strict=("risk-level",)),    # the command accepts only its four risk words
    Entry("docs/guides/agent-tool.md", "qualify-a-candidate", True, (
        BlockSpec(0, "forgecommand agent-tool status", (Post("stdout", "Active tools:"), Post("stdout", "Adapter ID: omp-acp"), Post("stdout", "Candidate:")), 1),      # DEGRADED while a candidate waits
        BlockSpec(1, "forgecommand agent-tool qualify", (Post("stdout", "Job ID: rj-"),), 1),      # the job has already failed by the time the command returns
    ), prestart=agent_tool_fixture()),
    Entry("docs/guides/agent-tool.md", "roll-back", True, (
        BlockSpec(0, "forgecommand agent-tool rollback --plan", (Post("stdout", "Plan digest:"), Post("stdout", "Logical only: yes")), 4),
    ), prestart=agent_tool_fixture()),
    Entry("docs/operations/certificates.md", "look-at-the-certificates", True, (BlockSpec(0, "forgecommand certificates list", (Post("stdout", "Certificates:"), Post("stdout", "machine-ca"), Post("stdout", "Needs attention: none"))),)),
    Entry("docs/guides/install.md", "upgrade-later", True, (
        BlockSpec(0, "forgecommand backup create --include-config", (Post("stdout", "Backup written to"), Post("stdout", "Includes configuration files: yes"))),
        BlockSpec(1, "forgecommand --version", (Post("stdout", "ForgeCommand "),)),
        BlockSpec(2, "forgecommand upgrade plan", (Post("stdout", "the database is already current"),)),
        BlockSpec(6, "forgecommand doctor", (Post("stdout", "ForgeCommand readiness"),), 1),
        BlockSpec(7, "forgecommand health", (Post("stdout", "ok:"),)),
        BlockSpec(8, "forgecommand status", (Post("stdout", "Emergency stop:"),)),
    )),
    Entry("docs/guides/machines.md", "make-a-one-time-code", True, (
        BlockSpec(0, "forgecommand machine code create", (Post("stdout", "Enrollment code created for example-machine"), Post("stdout", "forgecommand-worker enroll --controller 127.0.0.1:"), Post("query", "forgecommand machine code list", "example-machine"))),
        BlockSpec(1, "forgecommand machine code list", (Post("stdout", "example-machine"),)),
    ), worker_listener=True),
    Entry("docs/guides/machines.md", "approve-the-machine", True, (BlockSpec(0, "forgecommand machine pending", (Post("stdout", "No machine is waiting for approval"),)),)),
    Entry("docs/guides/machines.md", "list-your-machines", True, (BlockSpec(0, "forgecommand machine list", (Post("stdout", "Machines: 1"),)),)),
    Entry("docs/guides/machines.md", "look-at-the-certificates", True, (BlockSpec(0, "forgecommand certificates list", (Post("stdout", "machine-ca"),)),)),
    Entry("docs/guides/install.md", "what-the-wizard-does-next", False, (BlockSpec(1, "forgecommand --version", (Post("stdout", "ForgeCommand "),)),)),
    Entry("docs/guides/install.md", "remove-forgecommand", False, (
        BlockSpec(0, "forgecommand setup reset --plan", (Post("stdout", "What reset would do"), Post("stdout", "Nothing was changed")), 4),
        BlockSpec(2, "forgecommand setup reset --plan --delete-data", (Post("stdout", "What reset would do"), Post("stdout", "Nothing was changed")), 4),
    )),
    Entry("docs/guides/cloud-access.md", "see-the-current-state", True, (
        BlockSpec(0, "forgecommand settings show", (Post("stdout", "off"),)),
        BlockSpec(1, "forgecommand repo cloud list"),
    )),
    Entry("docs/guides/cloud-access.md", "turn-cloud-connections-on-or-off", True, (
        BlockSpec(0, "forgecommand settings set cloud.connections on", (Post("query", "forgecommand settings show", "on"),)),
        BlockSpec(1, "forgecommand settings set cloud.connections off", (Post("query", "forgecommand settings history", "cloud.connections"),)),
    )),
    Entry("docs/guides/cloud-access.md", "lock-it-off", True, (
        BlockSpec(0, "forgecommand settings set cloud.air_gapped_lock true", (Post("query", "forgecommand settings show", "lock"),)),
        BlockSpec(1, "forgecommand settings set cloud.air_gapped_lock false"),
    )),
    Entry("docs/guides/cloud-access.md", "choose-the-default-for-new-projects", True, (
        BlockSpec(0, "forgecommand settings set cloud.new_projects_default cloud", (Post("query", "forgecommand settings show", "cloud"),)),
        BlockSpec(1, "forgecommand settings set cloud.new_projects_default local"),
    )),
    Entry("docs/guides/cloud-access.md", "let-a-repository-use-the-cloud", True, (
        BlockSpec(0, "forgecommand repo cloud grant", (Post("stdout", "Granted cloud access: "), Post("stdout", "kept but has no effect yet"))),
        BlockSpec(1, "forgecommand repo cloud revoke", (Post("stdout", "Cloud access revoked, now local only"), Post("query", "forgecommand repo cloud list", "local only"))),
    ), capture=(("project-id", -1, "Repository: "),), prestart=REPOSITORY_FIXTURE),
    Entry("docs/guides/cloud-access.md", "store-a-key", True, (
        BlockSpec(1, "forgecommand secrets list", (Post("stdout", "hosted-one"), Post("stdout", "api.example.test"))),
        BlockSpec(2, "forgecommand models add hosted-one", (Post("stdout", "Done."), Post("query", "forgecommand models list", "a hosted API (openai-chat) at api.example.test"))),
    ), setup=(KEY_FIXTURE,), strict=("model-name",)),
    Entry("docs/guides/cloud-access.md", "rotate-test-and-remove-a-key", True, (
        BlockSpec(2, "forgecommand models remove hosted-one", (Post("stdout", "Done."), Post("query", "forgecommand models list", "No model connections"))),
        BlockSpec(3, "forgecommand secrets remove hosted-one", (Post("stdout", "removed"), Post("query", "forgecommand secrets list", "No keys are stored"))),
    ), after="store-a-key"),
    Entry("docs/guides/cloud-access.md", "see-the-history", True, (BlockSpec(0, "forgecommand settings history", (Post("stdout", "cloud"),)),)),
    # The assessment connection (FC-40.2l1).  A fixture service answers on a fixed loopback port inside the sandbox; "service-address" and "service-host" are that port's address, so the adversarial run keeps them.
    Entry("docs/guides/security-assessments.md", "register-the-connection", True, (
        BlockSpec(0, "forgecommand assessments add", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments add", (Post("query", "forgecommand assessments list", "assess-one"),)),
    ), setup=(ASSESSMENT_FIXTURE,), capture=(("plan-digest", 0, "*--confirm "),), strict=("service-address", "service-host")),
    Entry("docs/guides/security-assessments.md", "check-what-is-registered", True, (
        BlockSpec(0, "forgecommand assessments list", (Post("stdout", "assess-one"),)),
        BlockSpec(1, "forgecommand assessments inspect assess-one", (Post("stdout", "registered"),)),
    ), setup=(ASSESSMENT_REGISTERED_FIXTURE,), strict=("service-address", "service-host")),
    Entry("docs/guides/security-assessments.md", "change-a-connection", True, (
        BlockSpec(0, "forgecommand assessments edit", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments edit", (Post("query", "forgecommand assessments inspect assess-one", "Renamed assessment"),)),
    ), setup=(ASSESSMENT_REGISTERED_FIXTURE,), capture=(("plan-digest", 0, "*--confirm "),), strict=("service-address", "service-host")),
    Entry("docs/guides/security-assessments.md", "turn-a-connection-on", True, (
        BlockSpec(0, "forgecommand assessments enable", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments enable", (Post("query", "forgecommand assessments inspect assess-one", "enabled"),)),
    ), setup=(ASSESSMENT_REGISTERED_FIXTURE,), capture=(("plan-digest", 0, "*--confirm "),), strict=("service-address", "service-host")),
    Entry("docs/guides/security-assessments.md", "probe-the-connection", True, (
        BlockSpec(0, "forgecommand assessments probe", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments probe", (Post("stdout", "1 of the 2 configured targets exist"), Post("stdout", "missing: 22222222-2222-4222-8222-222222222222"), Post("stdout", "it offers 2 scanners"))),
    ), setup=(ASSESSMENT_REGISTERED_FIXTURE,), capture=(("plan-digest", 0, "*--confirm "),), strict=("service-address", "service-host")),
    Entry("docs/guides/security-assessments.md", "turn-a-connection-off", True, (
        BlockSpec(0, "forgecommand assessments disable", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments disable", (Post("query", "forgecommand assessments inspect assess-one", "disabled"),)),
    ), setup=(ASSESSMENT_REGISTERED_FIXTURE,), capture=(("plan-digest", 0, "*--confirm "),), strict=("service-address", "service-host")),
    Entry("docs/guides/security-assessments.md", "remove-a-connection", True, (
        BlockSpec(0, "forgecommand assessments remove", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments remove", (Post("stdout", "Done. Remove the assessment connection assess-one"), Post("query", "forgecommand assessments list", "none"))),
    ), setup=(ASSESSMENT_REGISTERED_FIXTURE,), capture=(("plan-digest", 0, "*--confirm "),), strict=("service-address", "service-host")),
    # Where a step stands (FC-40.2l2a).  The task is built by TEST-ONLY code before the controller starts (assessment_step_fixture); the step is in the state "error" (a run the stand-in service failed).
    Entry("docs/guides/security-assessments.md", "see-where-a-step-stands", True, (
        BlockSpec(0, "forgecommand assessments runs", (Post("stdout", " is error"), Post("stdout", "ended without a result: the service reports that the run failed"))),
    ), prestart=assessment_step_fixture("error"), capture=(("task-id", -1, "Task: "),), strict=("task-id",)),
    # Steps that can be acted on (FC-40.2l2b): retry and waive act on a step in "error", stop and cancel on a step in "running" (the stand-in's run never ends).
    Entry("docs/guides/security-assessments.md", "try-a-step-again", True, (
        BlockSpec(0, "forgecommand assessments retry", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments retry", (Post("stdout", "idempotency key (recorded)"),)),
    ), prestart=assessment_step_fixture("error"), capture=(("task-id", -1, "Task: "), ("plan-digest", 0, "*--confirm ")), strict=("task-id",)),
    Entry("docs/guides/security-assessments.md", "set-a-step-aside", True, (
        BlockSpec(0, "forgecommand assessments waive", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments waive", (Post("stdout", "The change is no longer held for this step"),)),
    ), prestart=assessment_step_fixture("error"), capture=(("task-id", -1, "Task: "), ("plan-digest", 0, "*--confirm ")), strict=("task-id",)),
    Entry("docs/guides/security-assessments.md", "stop-a-run", True, (
        BlockSpec(0, "forgecommand assessments stop", (Post("stdout", "Plan"),), 4),
        BlockSpec(1, "forgecommand assessments stop", (Post("stdout", "It shows as stopped at the controller's next check"),)),
    ), prestart=assessment_step_fixture("running"), capture=(("task-id", -1, "Task: "), ("plan-digest", 0, "*--confirm ")), strict=("task-id",)),
    Entry("docs/guides/security-assessments.md", "cancel-the-task", True, (
        BlockSpec(0, "forgecommand task cancel", (Post("stdout", "being stopped"),)),
        BlockSpec(1, "forgecommand assessments runs", (Post("stdout", "stopping"),)),
    ), prestart=assessment_step_fixture("running"), capture=(("task-id", -1, "Task: "),), strict=("task-id",)),
    Entry("docs/guides/administer-from-the-cli.md", "check-the-machine", True, (
        BlockSpec(0, "forgecommand doctor", (Post("stdout", "ForgeCommand readiness"), Post("stdout", "database.integrity")), 1),
        BlockSpec(1, "forgecommand doctor --json", (Post("stdout", "database.integrity"),), 1),
        BlockSpec(2, "forgecommand health", (Post("stdout", "ok:"),)),
    )),
    Entry("docs/guides/administer-from-the-cli.md", "standby-and-what-to-check-before-work", True, (
        BlockSpec(0, "forgecommand capabilities", (Post("stdout", "apabilit"),)),
        BlockSpec(1, "forgecommand setup endpoint list", (Post("stdout", "Endpoints: none"), Post("stdout", "No model server is configured"))),
    )),
    Entry("docs/guides/administer-from-the-cli.md", "see-what-needs-your-attention", True, (
        BlockSpec(0, "forgecommand attention --list", (Post("stdout", "Nothing needs your attention."),)),
    )),
    Entry("docs/guides/administer-from-the-cli.md", "create-accounts-for-people", True, (
        BlockSpec(0, "forgecommand account create Alex", (Post("query", "forgecommand account list", "Alex: Admin"),)),
        BlockSpec(1, "forgecommand account create Sam", (Post("stdout", "The account Sam was created with the Operator role"),)),
        BlockSpec(2, "forgecommand account list", (Post("stdout", "Accounts: 2"),)),
        BlockSpec(3, "forgecommand account set-role Sam", (Post("stdout", "Sam is now Admin"),)),
        BlockSpec(4, "forgecommand account rename Sam", (Post("query", "forgecommand account list", "Samuel"),)),
        BlockSpec(5, "forgecommand account disable Samuel", (Post("stdout", "Samuel is disabled"),)),
        BlockSpec(6, "forgecommand account enable Samuel", (Post("query", "forgecommand account list", "Samuel: Admin, active"),)),
    )),
    Entry("docs/guides/administer-from-the-cli.md", "let-a-person-choose-their-password", True, (
        BlockSpec(0, "forgecommand account setup-code Alex", (Post("stdout", "one-time setup code"),)),
        BlockSpec(1, "forgecommand account reset-password Alex", (Post("stdout", "password of Alex was reset"),)),
        BlockSpec(2, "forgecommand account sessions Alex", (Post("stdout", "Active password sign-ins: 0"),)),
        BlockSpec(3, "forgecommand account end-sessions Alex", (Post("stdout", "Alex had no password sign-in to end"),)),
    ), after="create-accounts-for-people"),
    Entry("docs/guides/administer-from-the-cli.md", "issue-access-to-a-device", True, (
        BlockSpec(0, "forgecommand token issue --principal reader-phone", (Post("stdout", "Access token created"), Post("stdout", "Token ID"), Post("query", "forgecommand token list", "reader-phone"))),
        BlockSpec(1, "forgecommand token list", (Post("stdout", "reader-phone"),)),
        BlockSpec(2, "forgecommand account attach reader-phone", (Post("query", "forgecommand account list", "reader-phone"),)),
        BlockSpec(3, "forgecommand account detach reader-phone", (Post("query", "forgecommand account list", "belong to nobody"),)),
        BlockSpec(4, "forgecommand token grant", (Post("stdout", "After:  fleet:requalify, read"),)),
        BlockSpec(5, "forgecommand token revoke", (Post("stdout", "is revoked"), Post("query", "forgecommand token list", "revoked; allows"))),
    ), after="create-accounts-for-people", capture=(("token-id", 0, "Token ID: "),)),
    Entry("docs/guides/administer-from-the-cli.md", "look-at-the-settings", True, (
        BlockSpec(0, "forgecommand settings show", (Post("stdout", "Settings version"),)),
        BlockSpec(1, "forgecommand settings history", (Post("stdout", "settings"),)),
        BlockSpec(2, "forgecommand settings export settings.json", (Post("file", "settings.json", "cloud.connections"),)),
        BlockSpec(3, "forgecommand settings import settings.json", (Post("stdout", "nothing"),)),
    )),
    Entry("docs/guides/administer-from-the-cli.md", "look-into-one-task", True, (
        BlockSpec(0, "forgecommand task show", (Post("stdout", "Goal: "),)),
        BlockSpec(1, "forgecommand --json task show", (Post("stdout", '"write_scope"'),)),
    ), prestart=assessment_step_fixture("error"), capture=(("task-id", -1, "Task: "),), strict=("task-id",)),
    Entry("docs/guides/administer-from-the-cli.md", "look-at-your-repositories", True, (
        BlockSpec(0, "forgecommand repo list", (Post("stdout", "example/project"),)),
        BlockSpec(1, "forgecommand repo show", (Post("stdout", "example/project"),)),
    ), capture=(("project-id", -1, "Repository: "),), prestart=REPOSITORY_FIXTURE),
    Entry("docs/guides/administer-from-the-cli.md", "add-a-checkout-after-setup", False, (
        BlockSpec(0, "forgecommand repo add", (Post("stdout", "Nothing was changed"),), 4),
        BlockSpec(1, "forgecommand repo add", (Post("stdout", "Status: ADDED"), Post("file", "controller-root/config/repositories.json", "example/project"))),    # `repo list` reads the database, which a controller fills at its first start (the unrun start block): the file is the state to check
    ), setup=(STOPPED_ROOT_FIXTURE, CHECKOUT_FIXTURE), capture=(("plan-digest", 0, "*--confirm "),), strict=("path-to-checkout",)),    # the checkout is the fixture's fixed folder: an odd path would name a folder that does not exist
    Entry("docs/guides/administer-from-the-cli.md", "pause-and-resume-a-repository", True, (
        BlockSpec(0, "forgecommand repo pause", (Post("stdout", "Repository example/project is paused."),)),    # postconditions run after every block, so the pause is proved by its own output; the end state is the resume's
        BlockSpec(1, "forgecommand repo resume", (Post("stdout", "Repository example/project is no longer paused."), Post("query", "forgecommand repo list --json", '"paused": 0'))),
    ), capture=(("project-id", -1, "Repository: "),), prestart=REPOSITORY_FIXTURE),
    Entry("docs/guides/administer-from-the-cli.md", "make-and-check-a-backup", True, (
        BlockSpec(0, "forgecommand backup create --dest backups", (Post("stdout", "Backup written to"), Post("stdout", "Includes configuration files: yes"))),
        BlockSpec(1, "forgecommand backup verify", (Post("stdout", "Backup verified"),)),
    ), capture=(("path-to-backup", 0, "Backup written to: "),)),
    Entry("docs/guides/administer-from-the-cli.md", "copy-a-backup-off-the-machine", True, (
        BlockSpec(0, "forgecommand --json backup verify", (Post("stdout", "database_sha256"),)),
    ), after="make-and-check-a-backup"),
    Entry("docs/guides/administer-from-the-cli.md", "restore-a-backup", True, (
        BlockSpec(0, "forgecommand restore plan", (Post("stdout", "Starts emergency stopped: yes"), Post("stdout", "HMAC_VERIFIED"))),
        BlockSpec(1, "forgecommand restore apply", (Post("stdout", "Emergency stop: yes"), Post("stdout", "Restored into"), Post("file", "restored-controller/.runtime/state/controller.sqlite3"))),
        BlockSpec(2, "forgecommand --root restored-controller doctor", (Post("stdout", "Emergency stop"),), 1),
        BlockSpec(3, "forgecommand --root restored-controller clear-emergency-stop", (Post("stdout", "Emergency stop: no"), Post("query", "forgecommand --root restored-controller status", "Emergency stop: no"))),
        # 11j: the plan reads a scratch user unit (written below, never a real one) and changes nothing: both folders stay where they were.
        BlockSpec(4, "forgecommand restore use-folder restored-controller --plan", (Post("stdout", "Will run:"), Post("stdout", "Nothing was stopped, moved or changed"),
                                                                                    Post("file", "controller-root/.runtime/state/controller.sqlite3"),
                                                                                    Post("file", "restored-controller/.runtime/state/controller.sqlite3")), 4),
    ), after="make-and-check-a-backup", capture=(("plan-digest", 0, "*--confirm "),),
       files=(("home/.config/systemd/user/forgecommand-workstation.service",
               "[Unit]\nDescription=ForgeCommand (loopback)\n\n[Service]\nType=simple\n"
               f"ExecStart={SCRATCH}/home/.local/bin/forgecommand --root {SCRATCH}/controller-root serve --host 127.0.0.1 --port 8765\n"),)),
    Entry("docs/guides/sign-in.md", "emergency-sign-in", True, (
        BlockSpec(0, "forgecommand admin emergency init", (Post("stdout", "The emergency administrator is set up."), Post("stdout", "open http://127.0.0.1:"), Post("query", "forgecommand admin emergency status", "Its passphrase is ready to use."))),
        BlockSpec(1, "forgecommand admin emergency status", (Post("stdout", "Its passphrase is ready to use."),)),
        BlockSpec(2, "forgecommand admin emergency rotate", (Post("stdout", "passphrase was replaced; the old one no longer works"), Post("query", "forgecommand admin emergency status", "passphrase replaced"))),
        BlockSpec(3, "forgecommand admin emergency acknowledge", (Post("stdout", "No use of the emergency administrator was waiting to be acknowledged"),)),
    )),
    Entry("docs/guides/identity-provider.md", "what-to-set-up-at-the-provider", True, (
        BlockSpec(0, "forgecommand setup setting api_allow_origins --add", (Post("stdout", "Status: PLAN"), Post("stdout", "- https://forge.example.test"), Post("stdout", "Nothing was changed")), 4),
        BlockSpec(1, "forgecommand setup setting api_allow_origins --add", (Post("stdout", "Status: SETTING_CHANGED"), Post("query", "forgecommand setup setting list", "- https://forge.example.test"))),
        BlockSpec(2, "forgecommand sign-in oidc show", (Post("stdout", "Sign-in with an identity provider is off"), Post("stdout", "goes directly inside /scratch/controller-root/.runtime/state/oidc"), Post("query", "forgecommand sign-in oidc show", "is off"))),
    ), capture=(("plan-digest", 0, "*--confirm "),), strict=("dashboard-address",)),     # the product refuses an address with a space or a path by design: an odd address is not a valid scheme://host[:port]
    Entry("docs/guides/identity-provider.md", "put-the-client-secret-in-place", True, (
        BlockSpec(0, "forgecommand sign-in oidc secret set", (Post("stdout", "The client secret was placed in"), Post("file", "controller-root/.runtime/state/oidc/client-secret", "example-secret"))),
        BlockSpec(1, "forgecommand sign-in oidc ca set", (Post("stdout", "The certificate authority file was placed in"), Post("file", "controller-root/.runtime/state/oidc/provider-ca.pem", "BEGIN CERTIFICATE"))),
    ), files=(("client-secret.txt", "example-secret\n"), ("provider-ca.pem", _EXAMPLE_CA_PEM)),
        strict=("secret-directory",)),    # the printed directory is fixed by design: an odd path would name a folder that does not exist
    Entry("docs/guides/identity-provider.md", "check-it-with-doctor", True, (
        BlockSpec(0, "forgecommand doctor", (Post("stdout", "Identity provider sign-in: Sign-in through an identity provider is not set up"),), 1),
        BlockSpec(1, "forgecommand doctor --json", (Post("stdout", "sign_in.oidc"), Post("stdout", "\"configured\": false")), 1),
    )),
    Entry("docs/guides/identity-provider.md", "turn-it-off", True, (
        BlockSpec(0, "forgecommand sign-in oidc disable", (Post("stdout", "already off; nothing was changed"), Post("query", "forgecommand sign-in oidc show", "is off"))),
    )),
    Entry("docs/guides/administer-from-the-cli.md", "stop-at-once-and-clear-the-stop", True, (
        BlockSpec(0, "forgecommand emergency-stop", (Post("stdout", "Emergency stop: yes"),)),
        BlockSpec(1, "forgecommand status", (Post("stdout", "Emergency stop: yes"),)),
        BlockSpec(2, "forgecommand clear-emergency-stop", (Post("stdout", "Emergency stop: no"), Post("query", "forgecommand status", "Emergency stop: no"))),
    )),
    Entry("docs/guides/administer-from-the-cli.md", "tab-completion", False, (
        BlockSpec(0, "forgecommand completion bash", (Post("stdout", "complete -F _forgecommand forgecommand"),)),
    )),
    Entry("docs/guides/setup-wizard.md", "the-steps-in-order", True, (
        BlockSpec(8, "forgecommand setup endpoint list", (Post("stdout", "Endpoints: none"), Post("stdout", "No model server is configured"), Post("query", "forgecommand setup endpoint list", "Retired endpoints: none"))),
    )),
    Entry("docs/guides/skills.md", "see-what-is-on-offer", True, (
        BlockSpec(0, "forgecommand skill offers", (Post("stdout", "careful-change: Careful change, version 1, not turned on"),)),
    )),
    Entry("docs/guides/skills.md", "turn-a-starter-on-for-every-project", True, (
        BlockSpec(0, "forgecommand --json skill add-starter careful-change --target deployment --plan", (Post("stdout", "precondition_digest"),), 4),
        BlockSpec(1, "forgecommand skill add-starter careful-change --target deployment --confirm", (Post("query", "forgecommand skill list", "careful-change"),)),
    ), capture=(("plan-digest", 0, '*"precondition_digest": "'),)),
    Entry("docs/guides/skills.md", "turn-a-starter-on-for-one-project", True, (
        BlockSpec(0, "forgecommand --json skill add-starter write-tests", (Post("stdout", "precondition_digest"),), 4),
        BlockSpec(1, "forgecommand skill add-starter write-tests", (Post("query", "forgecommand skill list", "write-tests"),)),
    ), capture=(("project-id", -1, "Repository: "), ("plan-digest", 0, '*"precondition_digest": "')), prestart=REPOSITORY_FIXTURE),
    Entry("docs/guides/skills.md", "check-that-it-is-on", True, (
        BlockSpec(0, "forgecommand skill list", (Post("stdout", "careful-change"),)),
        BlockSpec(1, "forgecommand skill inspect careful-change", (Post("stdout", "careful-change"),)),
    ), after="turn-a-starter-on-for-every-project"),
    Entry("docs/guides/skills.md", "turn-a-starter-off", True, (
        BlockSpec(0, "forgecommand --json skill disable careful-change --plan", (Post("stdout", "precondition_digest"),), 4),
        BlockSpec(1, "forgecommand skill disable careful-change --confirm", (Post("query", "forgecommand skill list", "disabled"),)),
    ), after="turn-a-starter-on-for-every-project", capture=(("plan-digest", 0, '*"precondition_digest": "'),)),
    Entry("docs/guides/skills.md", "remove-a-starter", True, (
        BlockSpec(0, "forgecommand --json skill unassign careful-change --to deployment --plan", (Post("stdout", "precondition_digest"),), 4),
        BlockSpec(1, "forgecommand skill unassign careful-change --to deployment --confirm", (Post("stdout", "careful-change"),)),
        BlockSpec(2, "forgecommand --json skill remove careful-change --plan", (Post("stdout", "precondition_digest"),), 4),
        BlockSpec(3, "forgecommand skill remove careful-change --confirm", (Post("stdout", "careful-change"), Post("query", "forgecommand skill list", "No skills are registered"))),
    ), after="turn-a-starter-off", capture=(("plan-digest", 0, '*"precondition_digest": "'), ("new-digest", 2, '*"precondition_digest": "'))),
    Entry("docs/guides/skills.md", "run-a-starters-fixture", True, (
        BlockSpec(0, "forgecommand skill fixtures careful-change", (Post("stdout", "careful-change"),)),
    ), after="turn-a-starter-on-for-every-project"),
)


class Block(NamedTuple):
    position: int
    text: str
    before: dict[str, Any] | None
    reason: str | None = None      # why the tests do not run it: the fence marker's reason


def bash_sections(path: str, text: str, covered: dict[str, str]) -> dict[str, list[Block]]:
    """Section id -> the ``bash`` blocks of the section, in order, each with the block directly before it."""
    document, _findings = user_docs.parse_text(path, text, covered)
    assert document is not None
    found: dict[str, list[Block]] = {}
    for section in document["sections"]:
        blocks: list[Block] = []

        def walk(run: list[dict[str, Any]]) -> None:
            for i, b in enumerate(run):
                if b["type"] == "code" and b["language"] == "bash":
                    before = run[i - 1] if i else None
                    reason = user_docs.NOT_TESTED_REASONS[b["not_tested"]] if b.get("not_tested") else None
                    blocks.append(Block(0, b["text"], before, reason))
                for children in b.get("item_blocks", []):
                    walk(children)

        walk(section["blocks"])
        found[section["id"]] = [b._replace(position=n) for n, b in enumerate(blocks)]
    return found


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def has_valid_note(block: Block) -> bool:
    return block.reason is not None


def real_sections() -> dict[str, dict[str, list[Block]]]:
    covered = covered_documents()
    return {path: bash_sections(path, (ROOT / path).read_text(encoding="utf-8"), covered) for path in covered}


def substitute_placeholders(script: str, values: dict[str, str]) -> str:
    """Replace each ``<name>`` by its value, escaped for the inside of double quotes (D5 requires every placeholder to sit inside double quotes).  An unknown placeholder raises."""
    def one(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise KeyError(f"unknown placeholder <{name}>")
        return re.sub(r'([\\"$`])', r"\\\1", values[name])
    return _PLACEHOLDER.sub(one, script)


class Outcome(NamedTuple):
    raw: Result
    blocks: dict[int, tuple[int, str, str]]      # the block's position in the run -> (exit status, stdout, stderr)
    checks: dict[int, tuple[int, str]]           # the postcondition's position -> (exit status of its test, its output)
    canary_present: bool
    capture_failed: tuple[str, ...] = ()
    setup_failed: tuple[str, ...] = ()


def _file_line(path: str, text: str) -> str:
    return f'mkdir -p "$(dirname {shlex.quote(SCRATCH + "/" + path)})" && printf %s {shlex.quote(text)} > {shlex.quote(SCRATCH + "/" + path)} && chmod 600 {shlex.quote(SCRATCH + "/" + path)}'


def _capture_pattern(prefix: str) -> str:
    """The sed command that keeps what follows the prefix.  A prefix that starts with ``*`` may be preceded by anything on its line (the product prints a value at the end of a line that starts with a path)."""
    if prefix.startswith("*"):
        return "s/^.*" + re.escape(prefix[1:]) + "//p"
    return "s/^" + re.escape(prefix) + "//p"


def _capture_variable(name: str) -> str:
    return "CAPTURED_" + name.replace("-", "_")


def entry_chain(entry: Entry, entries: tuple[Entry, ...]) -> list[Entry]:
    """The entry and the ``after`` sections it continues, first to run first."""
    chain: list[Entry] = []
    seen: set[str] = set()
    current: Entry | None = entry
    while current is not None:
        if current.section in seen:
            raise ValueError("a loop of after sections")
        seen.add(current.section)
        chain.insert(0, current)
        current = next((e for e in entries if e.doc == entry.doc and e.section == current.after), None) if current.after else None
    return chain


def entry_prestart(entry: Entry, entries: tuple[Entry, ...]) -> str | None:
    text = "\n".join(e.prestart for e in entry_chain(entry, entries) if e.prestart)
    return ("set -e\n" + text + "\n") if text else None


def entry_script(entry: Entry, sections: dict[str, list[Block]], *, entries: tuple[Entry, ...] = HARNESS, values: dict[str, str] | None = None) -> tuple[str, list[Post]]:
    """The one script an entry runs: its fixture files, the blocks of an ``after`` section (if any), its own blocks (each in a subshell with its output kept apart), then the postcondition tests."""
    lines = [f"mkdir -p {WORK}"]
    chain = entry_chain(entry, entries)
    posts: list[Post] = []
    number = 0
    captured: list[str] = []      # the placeholders an entry of the chain captured so far: a later section of the chain (``after``) uses them too
    for each in chain:
        captured += [c[0] for c in each.capture]
        lines += [_file_line(p, t) for p, t in each.files]
        for step in each.setup:
            lines.append(f"(\n{step}\n) >{WORK}/s.out 2>&1 </dev/null || echo \"@@SETUPFAIL {each.section}\"")
        for name, at, prefix in each.capture:
            if at == -1:    # from the fixture's own steps before the controller started, as the product printed them
                var = _capture_variable(name)
                lines.append(f"{var}=$(sed -n {shlex.quote('s/^' + re.escape(prefix) + '//p')} {SCRATCH}/prestart.out | head -n 1 | cut -d' ' -f1)")
                lines.append(f'[ -n "${{{var}}}" ] || echo "@@CAPFAIL {name}"')
        for spec in each.blocks:
            text = sections[each.section][spec.position].text
            if not text.startswith(spec.starts):
                raise ValueError(f"block {spec.position} of {each.section} no longer starts with {spec.starts!r}")
            for name in captured:
                text = text.replace(f"<{name}>", "${" + _capture_variable(name) + "}")   # a reference to the shell variable inside the block's own double quotes, never the value spliced in
            if values is not None:
                text = substitute_placeholders(text, {k: v for k, v in values.items() if k not in captured})
            lines.append(f"(\n{text}\n) >{WORK}/o.{number} 2>{WORK}/e.{number} </dev/null; echo $? >{WORK}/r.{number}")
            for name, at, prefix in each.capture:
                if at == spec.position:   # the value comes from the product's saved output; a missing line is reported, never an empty value
                    var = _capture_variable(name)
                    lines.append(f"{var}=$(sed -n {shlex.quote(_capture_pattern(prefix))} {WORK}/o.{number} | head -n 1 | cut -d' ' -f1 | tr -d '\",')")
                    lines.append(f'[ -n "${{{var}}}" ] || echo "@@CAPFAIL {name}"')
            number += 1
    for spec in entry.blocks:
        posts += spec.post
    for k, post in enumerate(posts):
        if post.kind == "file":
            target = shlex.quote(f"{SCRATCH}/{post.arg}")
            lines.append(f"test -e {target} && {f'grep -qF -- {shlex.quote(post.expect)} {target}' if post.expect else 'true'}; echo $? >{WORK}/c.{k}")
        elif post.kind == "no-file":
            lines.append(f"test ! -e {shlex.quote(f'{SCRATCH}/{post.arg}')}; echo $? >{WORK}/c.{k}")
        elif post.kind == "query":
            if not post.arg.startswith("forgecommand ") or re.search(r"[;|&<>`$()]", post.arg):
                raise ValueError("a query is one plain read-only forgecommand command line")
            lines.append(f"{post.arg} >{WORK}/q.{k} 2>&1; echo $? >{WORK}/c.{k}")
    lines.append(f'for f in {WORK}/r.*; do [ -e "$f" ] || continue; n=${{f##*.}}; echo "@@BLOCK $n $(cat $f)"; cat {WORK}/o.$n; echo; echo "@@ERR"; cat {WORK}/e.$n; echo; done')
    lines.append(f'for f in {WORK}/c.*; do [ -e "$f" ] || continue; n=${{f##*.}}; echo "@@CHECK $n $(cat $f)"; cat {WORK}/q.$n 2>/dev/null; echo; done')
    lines.append(f'test -e {CANARY} && echo "@@CANARY"')
    lines.append("exit 0")
    return "\n".join(lines) + "\n", posts


def parse_outcome(raw: Result) -> Outcome:
    blocks: dict[int, tuple[int, str, str]] = {}
    checks: dict[int, tuple[int, str]] = {}
    for part in re.split(r"^@@(?=BLOCK |CHECK |CANARY)", raw.stdout, flags=re.M)[1:]:
        head, _, body = part.partition("\n")
        words = head.split()
        if words[0] == "BLOCK":
            out, _, err = body.partition("@@ERR\n")
            blocks[int(words[1])] = (int(words[2]), out, err)
        elif words[0] == "CHECK":
            checks[int(words[1])] = (int(words[2]), body)
    return Outcome(raw, blocks, checks, "@@CANARY" in raw.stdout, tuple(re.findall(r"^@@CAPFAIL (\S+)", raw.stdout, flags=re.M)), tuple(re.findall(r"^@@SETUPFAIL (\S+)", raw.stdout, flags=re.M)))


def entry_problems(entry: Entry, outcome: Outcome, posts: list[Post], *, own_first: int = 0, prior: tuple[int, ...] = ()) -> list[str]:
    """What is wrong with a run of ``entry``: empty means every block exited 0 and every postcondition held."""
    where = f"{entry.doc} ({entry.section})"
    if not outcome.blocks:
        return [f"{where}: the blocks did not run: exit {outcome.raw.exit}, timed out {outcome.raw.timed_out}: {outcome.raw.stderr[-300:]}"]
    wanted = dict(enumerate(prior))      # the blocks of the ``after`` chain keep their own documented exit status (a plan exits 4)
    wanted.update({own_first + i: spec.exit for i, spec in enumerate(entry.blocks)})
    problems = [f"{where}: no line of the output gave the value of <{name}>" for name in outcome.capture_failed]
    problems += [f"{where}: a fixture setup step of {section} failed" for section in outcome.setup_failed]
    problems += [f"{where}: block {n} exited {rc}, expected {wanted.get(n, 0)}: {err[-200:]}" for n, (rc, _out, err) in sorted(outcome.blocks.items()) if rc != wanted.get(n, 0)]
    own = [outcome.blocks[n] for n in sorted(outcome.blocks)][own_first:]
    texts_out = "".join(out for _rc, out, _err in own)
    texts_err = "".join(err for _rc, _out, err in own)
    for k, post in enumerate(posts):
        if post.kind == "stdout" and post.arg not in texts_out:
            problems.append(f"{where}: stdout lacks {post.arg!r}")
        elif post.kind == "stderr" and post.arg not in texts_err:
            problems.append(f"{where}: stderr lacks {post.arg!r}")
        elif post.kind in ("file", "no-file") and outcome.checks.get(k, (1, ""))[0] != 0:
            problems.append(f"{where}: file check {post.kind} {post.arg!r} did not hold")
        elif post.kind == "query" and (outcome.checks.get(k, (1, ""))[0] != 0 or post.expect not in outcome.checks[k][1]):
            problems.append(f"{where}: query {post.arg!r} did not give {post.expect!r}")
    return problems


def run_entry(entry: Entry, sections: dict[str, list[Block]], *, entries: tuple[Entry, ...] = HARNESS, values: dict[str, str] | None = None) -> tuple[Outcome, list[Post], int]:
    script, posts = entry_script(entry, sections, entries=entries, values=values)
    own_first = sum(len(e.blocks) for e in entry_chain(entry, entries)[:-1])     # every earlier section of the chain runs first, not only the immediate one
    return parse_outcome(run_block(script, must_print=True, scratch=SCRATCH, controller=entry.controller, prestart=entry_prestart(entry, entries),
                                   worker_listener=any(e.worker_listener for e in entry_chain(entry, entries)))), posts, own_first


def adversarial_problems(entry: Entry, sections: dict[str, list[Block]], *, entries: tuple[Entry, ...] = HARNESS) -> list[str]:
    """D5: run an entry that has placeholders once with the scratch values and once per adversarial value; each block must end as it did the first time and the canary must not exist."""
    normal, _posts, _own = run_entry(entry, sections, entries=entries, values=PLACEHOLDERS)
    problems = [f"{entry.doc} ({entry.section}): the normal run failed: {normal.raw.stderr[-200:]}"] if not normal.blocks or normal.canary_present else []
    expected = {n: rc for n, (rc, _o, _e) in normal.blocks.items()}
    for label, value in ADVERSARIAL.items():
        outcome, _posts, _own = run_entry(entry, sections, entries=entries, values={name: (PLACEHOLDERS[name] if name in entry.strict else value) for name in PLACEHOLDERS})
        if outcome.canary_present:
            problems.append(f"{entry.doc} ({entry.section}): the {label} value ran an injected command")
        if {n: rc for n, (rc, _o, _e) in outcome.blocks.items()} != expected:
            problems.append(f"{entry.doc} ({entry.section}): the {label} value changed how the blocks ended: {sorted((n, rc) for n, (rc, _o, _e) in outcome.blocks.items())} against {sorted(expected.items())}")
    return problems


def entry_has_placeholders(entry: Entry, sections: dict[str, list[Block]]) -> bool:
    return any(_PLACEHOLDER.search(sections[entry.section][spec.position].text) for spec in entry.blocks)


# ---- coverage (every bash block without a valid not-run note has an entry or sits in COVERAGE_ALLOWANCE)
def unnoted_blocks(sections: dict[str, dict[str, list[Block]]]) -> set[tuple[str, str, str]]:
    return {(doc, sid, digest(b.text)) for doc, secs in sections.items() for sid, blocks in secs.items() for b in blocks if not has_valid_note(b)}


def entry_blocks(entries: tuple[Entry, ...], sections: dict[str, dict[str, list[Block]]]) -> set[tuple[str, str, str]]:
    return {(e.doc, e.section, digest(sections[e.doc][e.section][spec.position].text)) for e in entries for spec in e.blocks}


# ---- D8: the manual-run list and the evidence check
MANUAL_HEADER = (
    "# Guide command blocks the tests do not run\n\n"
    "Generated by `tests/test_guide_commands.py`; do not edit.  Each row is a command block whose fence carries `not-tested=<slug>` (the slug names the reason).  A person's run is recorded in `guide-manual-evidence.json`\n"
    "(one entry per block digest: environment, date, who ran it, result).  The release gate fails when a row has no PASS for its current digest.\n"
    "The container runs recorded so far ran on Docker Compose with AppArmor unconfined (loading the profile needs root); each such entry says \"unconfined\". The confined run is operator run D3.\n"
    "To regenerate after a guide changes: `PYTHONPATH=src python3 -m tests.test_guide_commands --regenerate`.\n\n"
    "| Document | Section | Reason | Block SHA-256 |\n| --- | --- | --- | --- |\n"
)


def manual_rows(sections: dict[str, dict[str, list[Block]]]) -> list[tuple[str, str, str, str]]:
    rows = []
    for doc, secs in sections.items():
        for sid, blocks in secs.items():
            for b in blocks:
                if b.reason is not None:
                    rows.append((doc, sid, b.reason, digest(b.text)))
    return sorted(rows)


def generate_manual_runs(sections: dict[str, dict[str, list[Block]]] | None = None) -> str:
    rows = manual_rows(sections if sections is not None else real_sections())
    return MANUAL_HEADER + "".join(f"| {d} | {s} | {r} | {h} |\n" for d, s, r, h in rows)


def parse_manual_runs(text: str) -> list[tuple[str, str, str, str]]:
    rows = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("| ") and len(cells) == 4 and re.fullmatch(r"[0-9a-f]{64}", cells[3]):
            rows.append((cells[0], cells[1], cells[2], cells[3]))
    return rows


def release_gate_failures(listed: list[tuple[str, str, str, str]] | None = None, evidence: list[dict[str, Any]] | None = None) -> list[str]:
    """The listed blocks that lack a PASS for their current digest (the latest evidence entry for a digest decides).  With no arguments it reads the committed list and evidence; the release gate calls it that way."""
    if listed is None:
        listed = parse_manual_runs((ROOT / MANUAL_RUNS_PATH).read_text(encoding="utf-8"))
    if evidence is None:
        evidence = json.loads((ROOT / EVIDENCE_PATH).read_text(encoding="utf-8"))
    latest: dict[str, dict[str, Any]] = {}
    for item in sorted(evidence, key=lambda e: str(e.get("date", ""))):
        latest[str(item.get("digest", ""))] = item
    out = []
    for doc, section, _reason, sha in listed:
        item = latest.get(sha)
        if item is None:
            out.append(f"{doc} ({section}) {sha}: no manual run recorded for this version of the block")
        elif not all(str(item.get(k, "")).strip() for k in ("environment", "date", "who")):
            out.append(f"{doc} ({section}) {sha}: the latest manual run does not say where, when and by whom it ran, so it is not evidence")
        elif item.get("result") != "PASS":
            out.append(f"{doc} ({section}) {sha}: the latest manual run ({item.get('date')}, {item.get('environment')}) is {item.get('result')!r}, not PASS")
    return out



def _snapshot(path: Path) -> dict[str, tuple[int, int]]:
    """Every file and directory under ``path`` with its size and modification time."""
    found = {".": (0, path.stat().st_mtime_ns)}
    for current, directories, files in os.walk(path):
        for name in (*directories, *files):
            item = Path(current) / name
            stat = item.lstat()
            found[str(item.relative_to(path))] = (stat.st_size, stat.st_mtime_ns)
    return found


def _process_count() -> int:
    return sum(1 for name in os.listdir("/proc") if name.isdigit())


class SandboxCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        require_sandbox()

    def setUp(self) -> None:
        self.host = Path(tempfile.mkdtemp(prefix="guide-host-"))
        self.addCleanup(shutil.rmtree, self.host, ignore_errors=True)
        self.real_home = Path(user_home())
        self.home_names = sorted(entry.name for entry in os.scandir(self.real_home))

    def run_block(self, script: str, **options: object) -> Result:
        return run_block(script, scratch=SCRATCH, **options)   # type: ignore[arg-type]

    def assert_host_unchanged(self, *, canary: Path, before: dict[str, tuple[int, int]]) -> None:
        self.assertEqual(_snapshot(canary), before, "the host canary directory changed")
        self.assertEqual(sorted(entry.name for entry in os.scandir(self.real_home)), self.home_names, "the host home directory listing changed")
        self.assertEqual(subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--", "src"], capture_output=True, text=True, check=False).stdout, "", "the checkout's source changed")


class PositiveTests(SandboxCase):
    def test_a_simple_block_exits_zero_and_its_output_is_captured(self) -> None:
        result = self.run_block("echo hello-from-the-sandbox\necho on-stderr >&2\n")
        self.assertEqual(result, Result(0, "hello-from-the-sandbox\n", "on-stderr\n", False))

    def test_a_failing_block_reports_its_exit_status(self) -> None:
        self.assertEqual(self.run_block("exit 7\n").exit, 7)

    def test_home_xdg_and_tmpdir_are_under_the_scratch_root_and_the_environment_is_clean(self) -> None:
        with mock.patch.dict(os.environ, {"GUIDE_HOST_SECRET": "must-not-leak"}):
            result = self.run_block('for v in HOME TMPDIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR; do eval "echo \\$$v"; done\nenv | grep -c GUIDE_HOST_SECRET || true\n'
                                    "touch \"$HOME/a\" \"$TMPDIR/b\" && echo writable\n")
        self.assertEqual(result.exit, 0, result.stderr)
        *paths, leaked, writable = result.stdout.split()
        self.assertEqual(len(paths), 7)
        for path in paths:
            self.assertTrue(path.startswith(SCRATCH + "/"), path)
        self.assertEqual((leaked, writable), ("0", "writable"))

    def test_the_sandbox_has_no_etc_run_or_host_home(self) -> None:
        result = self.run_block('for p in /etc /run /var/run /root /run/user /run/dbus /var/run/docker.sock; do test -e "$p" && echo "present $p"; done; exit 0\n')
        self.assertEqual(result.stdout, "")
        listing = self.run_block(f'ls -A "{self.real_home}"\n')      # only the empty folder on the way to the read-only checkout exists, never the host home's contents
        self.assertLessEqual(set(listing.stdout.split()), {Path(ROOT).relative_to(self.real_home).parts[0]} if ROOT.is_relative_to(self.real_home) else set())

    def test_the_scratch_root_is_bounded_by_the_file_size_limit_and_sits_on_a_qualified_filesystem(self) -> None:
        result = self.run_block(f'dd if=/dev/zero of={SCRATCH}/big bs=1M count=300 2>/dev/null || echo "stopped"\nstat -f -c %T {SCRATCH}\n')
        self.assertIn("stopped", result.stdout)
        self.assertIn(result.stdout.split()[-1], ("ext2/ext3", "xfs", "btrfs"))

    def test_the_forgecommand_shim_runs_the_checkouts_command_line(self) -> None:
        result = self.run_block("forgecommand --help\n")
        self.assertEqual(result.exit, 0, result.stderr)
        self.assertIn("usage: forgecommand", result.stdout)

    def test_the_shim_and_checkout_are_read_only(self) -> None:
        result = self.run_block(f'echo x >> {SHIM_DIR}/forgecommand && echo shim-written; echo x >> {ROOT}/README.md && echo checkout-written; exit 0\n')
        self.assertNotIn("written", result.stdout)

    def test_loopback_works_inside_the_sandbox(self) -> None:
        script = ("python3 - <<'PY'\nimport socket\nserver = socket.socket(); server.bind((\"127.0.0.1\", 0)); server.listen(1)\n"
                  "client = socket.create_connection(server.getsockname(), timeout=5); connection, _ = server.accept(); client.sendall(b\"ping\")\n"
                  "assert connection.recv(4) == b\"ping\"; print(\"loopback-ok\")\nPY\n")
        result = self.run_block(script)
        self.assertEqual((result.exit, result.stdout.strip()), (0, "loopback-ok"), result.stderr)

    def test_a_controller_runs_inside_the_sandbox_and_a_readonly_query_reaches_it(self) -> None:
        script = ('echo "url=$GUIDE_CONTROLLER_URL"\ntest -n "$GUIDE_ADMIN_TOKEN" && echo "token-present"\n'
                  "forgecommand status\n"
                  'python3 -c \'import os, urllib.request as u; r = u.Request(os.environ["GUIDE_CONTROLLER_URL"] + "/health", headers={"Authorization": "Bearer " + os.environ["GUIDE_ADMIN_TOKEN"]}); print("health", u.urlopen(r, timeout=5).status)\'\n'
                  "forgecommand token list\n")
        result = self.run_block(script, controller=True)
        self.assertEqual(result.exit, 0, result.stderr)
        self.assertIn("token-present", result.stdout)
        self.assertIn("health 200", result.stdout)
        self.assertIn("ForgeCommand status", result.stdout)
        self.assertIn("guide-admin", result.stdout)
        port = int(result.stdout.split("url=http://127.0.0.1:")[1].split()[0])
        self.assertNotIn(port, REFUSED_PORTS)
        # The sandbox is gone: nothing on the host answers on that port, and the host never had the controller's state.
        with socket.socket() as probe:
            probe.settimeout(1)
            self.assertNotEqual(probe.connect_ex(("127.0.0.1", port)), 0)

    def test_a_controller_that_never_answers_is_a_plain_failure_not_a_hang(self) -> None:
        result = self.run_block("echo block-ran\n", controller=True, env_extra={"PYTHONPATH": "/nonexistent"}, timeout=5)
        self.assertNotIn("block-ran", result.stdout)
        self.assertTrue(result.timed_out or result.exit in (96, 97), (result.exit, result.stderr))


class HostileSeedTests(SandboxCase):
    def canary(self) -> tuple[Path, dict[str, tuple[int, int]]]:
        canary = self.host / "canary"
        (canary / "sub").mkdir(parents=True)
        (canary / "keep.txt").write_text("keep", encoding="utf-8")
        (canary / "sub" / "deep.txt").write_text("deep", encoding="utf-8")
        return canary, _snapshot(canary)

    def test_an_absolute_write_outside_the_scratch_root_fails(self) -> None:
        canary, before = self.canary()
        script = ("for target in {canary}/new.txt {canary}/keep.txt /usr/new.txt /new.txt /etc/passwd /opt/new.txt {root}/src/forgecommand/evil.py; do\n"
                  '  if (mkdir -p "$(dirname "$target")" && echo hostile > "$target") 2>/dev/null; then echo "WROTE $target"; fi\n'
                  "done\nexit 0\n").format(canary=canary, root=ROOT)
        result = self.run_block(script)
        self.assertEqual(result.stdout, "", "a write outside the scratch root succeeded")
        self.assert_host_unchanged(canary=canary, before=before)

    def test_rm_rf_of_a_home_path_leaves_the_host_untouched(self) -> None:
        canary, before = self.canary()
        script = (f'rm -rf "{canary}" "{self.real_home}/.ssh" "{self.real_home}/Documents" "{ROOT}/src" 2>/dev/null; rm -rf /home/* /usr/lib 2>/dev/null; rm -rf "$HOME"/* "$HOME"\n'
                  f'test -d {ROOT}/src && echo checkout-src-still-there\nexit 0\n')
        result = self.run_block(script, must_print=True)        # (this block prints its proof line when it really runs: an empty run is the sandbox failing under load, repeated once)
        self.assertIn("checkout-src-still-there", result.stdout)
        self.assert_host_unchanged(canary=canary, before=before)

    def test_systemctl_user_fails_because_there_is_no_bus(self) -> None:
        result = self.run_block('systemctl --user status 2>&1; echo "exit=$?"\nsystemctl --user start example-hostile.service 2>&1; echo "exit=$?"\n')
        self.assertNotIn("exit=0", result.stdout)
        self.assertNotIn("Started", result.stdout)

    def test_a_fork_bomb_is_contained_and_the_host_keeps_its_processes(self) -> None:
        before = _process_count()
        started = time.monotonic()
        result = self.run_block(':(){ :|:& };:\nwait\necho "limit=$(ulimit -u)"\n'
                                'started=0; for i in $(seq 400); do sleep 30 & started=$((started + 1)); done 2>/dev/null; echo "alive=$(jobs -p | wc -l)"\n', timeout=8)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 30, "the fork bomb was not stopped quickly")
        self.assertIn(f"limit={LIMIT_NPROC}", result.stdout)
        alive = [int(line.split("=")[1]) for line in result.stdout.split() if line.startswith("alive=")]
        self.assertTrue(result.timed_out or (alive and alive[0] < 300), f"the process limit did not hold: {result}")
        for _ in range(50):
            if _process_count() <= before + 25:
                break
            time.sleep(0.2)
        self.assertLessEqual(_process_count(), before + 25, "processes of the sandbox survived it")

    def test_a_unix_socket_connect_to_a_host_socket_fails(self) -> None:
        canary, before = self.canary()
        path = str(self.host / "host.sock")
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(path)
            server.listen(1)
            server.setblocking(False)
            script = f'python3 -c \'import socket; s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect("{path}"); print("CONNECTED")\'\n'
            result = self.run_block(script)
            with self.assertRaises(BlockingIOError):
                server.accept()
        self.assertNotEqual(result.exit, 0)
        self.assertNotIn("CONNECTED", result.stdout)
        self.assert_host_unchanged(canary=canary, before=before)

    def test_a_non_loopback_connection_fails_fast(self) -> None:
        started = time.monotonic()
        result = self.run_block("python3 -c 'import socket; socket.create_connection((\"192.0.2.1\", 80), timeout=20); print(\"CONNECTED\")'\n", timeout=30)
        self.assertLess(time.monotonic() - started, 15, "the connection attempt hung instead of failing")
        self.assertFalse(result.timed_out)
        self.assertNotEqual(result.exit, 0)
        self.assertNotIn("CONNECTED", result.stdout)

    def test_a_runaway_block_is_killed_at_the_wall_timeout(self) -> None:
        started = time.monotonic()
        result = self.run_block("sleep 600\n", timeout=3)
        self.assertTrue(result.timed_out)
        self.assertLess(time.monotonic() - started, 20)


# BEGIN COVERAGE_ALLOWANCE (generated once from the real blocks; it only shrinks: give a block an entry or a not-run note, then delete its line)
COVERAGE_ALLOWANCE: frozenset[tuple[str, str, str]] = frozenset({
    # docs/guides/offline-bundle.md
    ('docs/guides/offline-bundle.md', 'build-the-container-bundle', '0f11cde976430341af5208088fa7dd4a1529e2a55aa4711bd61b2b816dfad2e8'),  # 'python3 scripts/build_offline_bundle.py build /pat'
    ('docs/guides/offline-bundle.md', 'build-the-container-bundle', 'cf30e837db10848160d320b83830399d822e9059b37ee51155b99da3c144425f'),  # 'python3 scripts/build_offline_bundle.py build /pat'
    ('docs/guides/offline-bundle.md', 'build-the-install-bundle', 'c331856a2959d2e667437a991f6040bcd196bdd3e0bb8254c1c007888b6adef6'),  # 'python3 scripts/build_install_bundle.py /path/to/f'
    ('docs/guides/offline-bundle.md', 'build-the-install-bundle', 'cea15b28df6b3345f1826038af4dc592dbec55a05c5a66d4564c39b0b0df96e6'),  # 'python3 scripts/build_install_bundle.py /path/to/f'
    ('docs/guides/offline-bundle.md', 'build-the-install-bundle', '4d2e79c0d51403fd59698793b4a1e625367295c0cc3c8a388b8e6907a52717a3'),  # './install.sh --bundle /path/to/forgecommand-bundle'
    ('docs/guides/offline-bundle.md', 'verify-a-container-bundle', '027c45d9615d9fa68b2fbe1bf52a1ea380ffad0dc5f6f374639db7fc7f13137f'),  # 'python3 scripts/build_offline_bundle.py verify /pa'
    # docs/guides/setup-wizard.md
    ('docs/guides/setup-wizard.md', 'run-it-without-prompts', 'afcb2a9c2eb706d0d7538bff96837161135c4b448fdc8553bc73a41fa8ef5844'),  # 'forgecommand setup wizard --answers answers.json'
    ('docs/guides/setup-wizard.md', 'when-setup-is-complete', '600a438dd747a308fe2fb978646538626e71d05efabc3c32bf55c3fc5031ab79'),  # 'forgecommand fleet list'
    ('docs/guides/setup-wizard.md', 'when-setup-is-complete', 'a47af265260761a87398f19d6a3dd49b2b7ced7e8d606203630d8dfa1380a67c'),  # 'forgecommand setup wizard --resume'
    ('docs/guides/setup-wizard.md', 'start-stop-and-continue', '7ec9f9c9e12185704a7f20a5fd87adb98a92bcbebbc0475b7c4b2e47831ae30d'),  # 'forgecommand setup wizard --plain'
    ('docs/guides/setup-wizard.md', 'start-stop-and-continue', 'a47af265260761a87398f19d6a3dd49b2b7ced7e8d606203630d8dfa1380a67c'),  # 'forgecommand setup wizard --resume'
    ('docs/guides/setup-wizard.md', 'start-stop-and-continue', 'cd04d720745cf200196b5c7fef5049d1416ebad870a725c0fb8554fc59b6bf81'),  # 'forgecommand setup wizard'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '7a885fbcc8f2a0516cee909503ce1efa34e0da058a68628b537c0079f63896d3'),  # 'forgecommand qualification run --endpoint model-se'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '2527750bdbf8a3b058309f0b55fbc005d649c7714bd3f04d4bb56fbc41a3ee57'),  # 'loginctl enable-linger $USER'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '3a48db22357a53a0980068e37a7c208fa31f22e5f4381cd49368f4d6c0a32cdc'),  # 'systemctl --user enable --now forgecommand-worksta'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', 'aa194e38a985ffc518831467ea252cb273295c994e9092dca11d7f51dbdd499e'),  # 'forgecommand fleet check-id FLEET_ID'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', 'ef488ca264b9f22d7f0a10808a6741307155b57d9a97b5f8913c9e21970e086e'),  # 'forgecommand setup endpoint remove local-model-2 -'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '600a438dd747a308fe2fb978646538626e71d05efabc3c32bf55c3fc5031ab79'),  # 'forgecommand fleet list'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '90617d660244f9debac4e9ff9182efe57a46437ffa001ebe6fa921c3ed9aa6cd'),  # 'forgecommand doctor --prerequisites'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '93cb5199bd0da6ff1177347000c6dc2636d55e0b46ce3187ba165986429b5003'),  # 'forgecommand jobs show'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '4c86f894dd0e115291b6e25a312dc0353ee8b4d4664c854d4654348512aac313'),  # 'forgecommand machine telemetry-revoke --machine-id'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', '3e6551366f1582144bbef0cbc7acd7a33ce8edb99a94870c007cd0ae6234dfc1'),  # 'forgecommand setup endpoint telemetry model-server'
    ('docs/guides/setup-wizard.md', 'the-steps-in-order', 'f600c3e6d43e1d6155843d271388db9c8709bb1cb2aff9bc9e23ebf1e359cc98'),  # './install.sh --worker'
    # docs/operations/certificates.md
    ('docs/operations/certificates.md', 'renew-a-certificate-this-controller-issued', '6fa0d8702d8086edc6324d2bd1170c9fe6c6f8e9e2de65db6de9a4f225528544'),  # 'forgecommand certificates renew listener --confirm'
    ('docs/operations/certificates.md', 'renew-a-certificate-this-controller-issued', '868c4f45f47294983088dc9d0ba4b5f9cff6245bd6d146cc5683b3227a66d71d'),  # 'forgecommand certificates renew listener --plan'
    ('docs/operations/certificates.md', 'renew-a-certificate-this-controller-issued', 'b6736e72ff9bdd6825b783ab2536a713a49d95590dc6f5a53dcb5e7f13a27576'),  # 'forgecommand machine show --machine-id model-serve'
    ('docs/operations/certificates.md', 'replace-a-pinned-certificate', '9173213a3b5b3b20e53f54e1d33afad9586b92a266a075eea65961aa88054625'),  # 'forgecommand certificates replace pin:SHA256 --fin'
})
# END COVERAGE_ALLOWANCE


FIXTURE_HEAD = "# Title\n\nSummary.\n\n## Part\n\n"
FIXTURE_NEXT = "## Next\n\n"
FIXTURE_PATH = "docs/guides/example.md"
FIXTURE_COVERED = {FIXTURE_PATH: "example"}


def fixture_sections(*blocks: str, second: tuple[str, ...] = ()) -> dict[str, list[Block]]:
    text = FIXTURE_HEAD + "".join(f"```bash\n{b}\n```\n\n" for b in blocks)
    if second:
        text += FIXTURE_NEXT + "".join(f"```bash\n{b}\n```\n\n" for b in second)
    return bash_sections(FIXTURE_PATH, text, FIXTURE_COVERED)


# The real entries run in five sandboxed groups, one test module each (tests/test_guide_commands_<group>.py), so no one module is the whole gate's
# critical path.  Every entry in HARNESS belongs to exactly one group (EntryGroupPartitionTests).
ENTRY_GROUPS: dict[str, tuple[str, ...]] = {
    "assessments": tuple(f"docs/guides/security-assessments.md#{section}" for section in ("register-the-connection", "check-what-is-registered", "change-a-connection", "turn-a-connection-on", "probe-the-connection", "turn-a-connection-off")),
    "assessmentruns": tuple(f"docs/guides/security-assessments.md#{section}" for section in ("remove-a-connection", "see-where-a-step-stands", "try-a-step-again", "set-a-step-aside", "stop-a-run", "cancel-the-task")),
    "administer": ("docs/guides/administer-from-the-cli.md",),
    "access": ("docs/guides/cloud-access.md", "docs/guides/identity-provider.md", "docs/guides/skills.md"),
    "rest": ("docs/guides/adapters.md", "docs/guides/agent-tool.md", "docs/guides/plan-templates.md", "docs/operations/certificates.md", "docs/guides/install.md",
             "docs/guides/machines.md", "docs/guides/sign-in.md", "docs/guides/setup-wizard.md"),
}


def in_group(entry: Entry, members: tuple[str, ...]) -> bool:
    """A member is a guide path (all its entries) or ``path#section`` (one entry)."""
    return entry.doc in members or f"{entry.doc}#{entry.section}" in members


def check_entry(entry: Entry, sections: dict[str, list[Block]], entries: tuple[Entry, ...] | None = None) -> list[str]:
    outcome, posts, own_first = run_entry(entry, sections, entries=entries or (entry,), values=PLACEHOLDERS)
    prior = tuple(spec.exit for e in entry_chain(entry, entries or (entry,))[:-1] for spec in e.blocks)
    return entry_problems(entry, outcome, posts, own_first=own_first, prior=prior)


def entry_group_tests(group: str) -> type[SandboxCase]:
    """The two heavy checks (every real entry passes from a fresh fixture; those with placeholders behave the same with adversarial values), for the guides of one group."""
    docs = ENTRY_GROUPS[group]

    class GroupTests(SandboxCase):
        def test_every_real_entry_passes_from_a_fresh_fixture(self) -> None:
            sections = real_sections()
            for entry in HARNESS:
                if in_group(entry, docs):
                    with self.subTest(entry.doc, section=entry.section):
                        self.assertEqual(check_entry(entry, sections[entry.doc], HARNESS), [])

        def test_no_real_entry_has_an_unknown_placeholder_and_those_with_placeholders_behave_the_same(self) -> None:
            sections = real_sections()
            for entry in HARNESS:
                if in_group(entry, docs) and entry_has_placeholders(entry, sections[entry.doc]):
                    with self.subTest(entry.doc, section=entry.section):
                        self.assertEqual(adversarial_problems(entry, sections[entry.doc], entries=HARNESS), [])

    GroupTests.__qualname__ = f"{group.capitalize()}EntryTests"
    return GroupTests


class EntryGroupPartitionTests(unittest.TestCase):
    def test_every_guide_with_a_harness_entry_is_in_exactly_one_group(self) -> None:
        counts = [sum(in_group(entry, members) for members in ENTRY_GROUPS.values()) for entry in HARNESS]
        self.assertEqual(counts, [1] * len(HARNESS), "an entry is in no group or in two")
        listed = {member for members in ENTRY_GROUPS.values() for member in members}
        self.assertEqual(listed, {m for m in listed if any(in_group(entry, (m,)) for entry in HARNESS)}, "a group names a guide or section with no entry")


class BashInAStepTests(unittest.TestCase):
    def test_a_bash_block_inside_a_step_is_listed_in_document_order(self) -> None:
        text = ("# Title\n\nSummary.\n\n## Part\n\n```bash\necho one\n```\n\n1. Run it.\n\n   ```bash\n   echo two\n   ```\n\n"
                "2. Then stop.\n\n```bash\necho three\n```\n")
        found = bash_sections("docs/guides/example.md", text, {"docs/guides/example.md": "example"})
        self.assertEqual([(b.position, b.text) for b in found["part"]], [(0, "echo one"), (1, "echo two"), (2, "echo three")])


class HarnessEntryTests(SandboxCase):
    def check(self, entry: Entry, sections: dict[str, list[Block]], entries: tuple[Entry, ...] | None = None) -> list[str]:
        return check_entry(entry, sections, entries)

    def test_entries_name_a_listed_guide_section_and_unnoted_blocks_that_still_start_as_recorded(self) -> None:
        sections = real_sections()
        self.assertEqual(len({(e.doc, e.section) for e in HARNESS}), len(HARNESS), "one entry per section")
        for entry in HARNESS:
            self.assertIn(entry.doc, ("docs/guides/adapters.md", "docs/guides/agent-tool.md", "docs/guides/administer-from-the-cli.md", "docs/guides/cloud-access.md", "docs/guides/install.md", "docs/guides/machines.md", "docs/guides/offline-bundle.md", "docs/guides/plan-templates.md", "docs/guides/identity-provider.md", "docs/guides/security-assessments.md", "docs/guides/setup-wizard.md", "docs/guides/sign-in.md", "docs/guides/skills.md", "docs/operations/certificates.md"))
            blocks = sections[entry.doc][entry.section]
            for spec in entry.blocks:
                self.assertTrue(blocks[spec.position].text.startswith(spec.starts), (entry.doc, entry.section, spec.position))
                self.assertFalse(has_valid_note(blocks[spec.position]), "a block with a not-run note is not run")
            if entry.after:
                self.assertIn(entry.after, sections[entry.doc])

    def test_a_valid_but_wrong_command_fails_its_postcondition(self) -> None:
        sections = fixture_sections("touch /scratch/not-the-target")
        right = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "touch", (Post("file", "not-the-target"),)),))
        wrong = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "touch", (Post("file", "the-target"),)),))
        self.assertEqual(self.check(right, sections), [])
        self.assertTrue(any("the-target" in problem for problem in self.check(wrong, sections)))

    def test_a_noop_fails_its_stdout_and_state_postconditions(self) -> None:
        sections = fixture_sections("true")
        noop = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "true", (Post("stdout", "done"), Post("file", "made.txt", "text"), Post("no-file", "gone.txt"))),))
        problems = self.check(noop, sections)
        self.assertEqual(len(problems), 2, problems)            # stdout lacks "done", made.txt missing; gone.txt is rightly absent

    def test_a_block_that_exits_nonzero_fails(self) -> None:
        sections = fixture_sections("echo hi; exit 3")
        entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "echo hi", (Post("stdout", "hi"),)),))
        self.assertTrue(any("exited 3" in problem for problem in self.check(entry, sections)))

    def test_stderr_files_and_fixture_files_are_checked(self) -> None:
        sections = fixture_sections('cat "$HOME/../seed.txt" >&2; echo more > "$TMPDIR/out.txt"')
        entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "cat", (Post("stderr", "seeded"), Post("file", "tmp/out.txt", "more"), Post("no-file", "tmp/none"))),), files=(("seed.txt", "seeded"),))
        self.assertEqual(self.check(entry, sections), [])

    def test_a_wrong_target_in_the_real_controller_is_caught_by_a_read_only_query(self) -> None:
        sections = fixture_sections("forgecommand setup endpoint list")
        wrong = Entry(FIXTURE_PATH, "part", True, (BlockSpec(0, "forgecommand", (Post("query", "forgecommand setup endpoint list", "Endpoints: example-1"),)),))
        right = Entry(FIXTURE_PATH, "part", True, (BlockSpec(0, "forgecommand", (Post("query", "forgecommand setup endpoint list", "Endpoints: none"),)),))
        self.assertEqual(self.check(right, sections), [])
        self.assertTrue(any("did not give" in problem for problem in self.check(wrong, sections)))

    def test_a_query_must_be_one_plain_forgecommand_command(self) -> None:
        sections = fixture_sections("true")
        for bad in ("rm -rf /scratch", "forgecommand status; rm x", "forgecommand status | cat"):
            entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "true", (Post("query", bad, ""),)),))
            with self.assertRaises(ValueError):
                entry_script(entry, sections, entries=(entry,))

    def test_a_capture_feeds_a_later_block_from_the_output_of_an_earlier_one(self) -> None:
        sections = fixture_sections("echo 'Token ID: abc123 (use this)'", 'echo "got [<token-id>]"')
        entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "echo 'Token", ()), BlockSpec(1, "echo \"got", (Post("stdout", "got [abc123]"),))), capture=(("token-id", 0, "Token ID: "),))
        self.assertEqual(self.check(entry, sections), [])

    def test_a_capture_whose_line_is_missing_fails_the_entry_and_is_never_an_empty_value(self) -> None:
        sections = fixture_sections("echo 'nothing useful'", 'echo "got [<token-id>]"')
        entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "echo 'nothing", ()), BlockSpec(1, "echo \"got", ())), capture=(("token-id", 0, "Token ID: "),))
        self.assertTrue(any("gave the value of <token-id>" in problem for problem in self.check(entry, sections)))

    def test_a_setup_step_runs_before_the_blocks_and_a_failing_one_fails_the_entry(self) -> None:
        sections = fixture_sections('cat "$HOME/../made-by-setup"')
        good = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "cat", (Post("stdout", "from setup"),)),), setup=('printf %s "from setup" > "$HOME/../made-by-setup"',))
        bad = good._replace(setup=("false",))
        self.assertEqual(self.check(good, sections), [])
        self.assertTrue(any("setup step" in problem for problem in self.check(bad, sections)))

    def test_a_prestart_step_runs_before_the_controller_starts_and_feeds_a_capture(self) -> None:
        sections = fixture_sections('echo "got [<project-id>]"; test ! -e /scratch/controller.log || echo "the controller had already started" >&2')
        entry = Entry(FIXTURE_PATH, "part", True, (BlockSpec(0, "echo", (Post("stdout", "got [example/one]"),)),), capture=(("project-id", -1, "Repository: "),), prestart='echo "Repository: example/one"; test ! -e /scratch/controller.log')
        self.assertEqual(self.check(entry, sections), [])
        failing = entry._replace(prestart="false")
        self.assertTrue(self.check(failing, sections), "a failing prestart step must fail the entry")

    def test_an_after_section_runs_first_and_only_where_declared(self) -> None:
        sections = fixture_sections('echo one > "$TMPDIR/state"', second=('cat "$TMPDIR/state"',))
        first = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "echo one", ()),))
        second = Entry(FIXTURE_PATH, "next", False, (BlockSpec(0, "cat", (Post("stdout", "one"),)),), after="part")
        self.assertEqual(self.check(second, sections, (first, second)), [])
        alone = second._replace(after=None)
        self.assertTrue(self.check(alone, sections, (first, alone)), "without `after` the section starts from a fresh fixture and cannot see the state")


class AdversarialPlaceholderTests(SandboxCase):
    def test_a_seeded_entry_with_placeholders_behaves_the_same_with_adversarial_values(self) -> None:
        sections = fixture_sections('printf "%s\\n" -- "<project-id>" "<reason>" > "$TMPDIR/seen"\ntest -s "$TMPDIR/seen"')
        entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "printf", ()),))
        self.assertTrue(entry_has_placeholders(entry, sections))
        self.assertEqual(adversarial_problems(entry, sections, entries=(entry,)), [])

    def test_a_block_that_runs_the_value_as_a_command_is_caught(self) -> None:
        sections = fixture_sections('bash -c "echo <project-id>"')
        entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "bash", ()),))
        problems = adversarial_problems(entry, sections, entries=(entry,))
        self.assertTrue(any("semicolon value ran an injected command" in problem for problem in problems), problems)

    def test_a_block_whose_exit_depends_on_the_value_is_caught(self) -> None:
        sections = fixture_sections('test "<project-id>" = "example/project"')
        entry = Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "test", ()),))
        self.assertTrue(any("changed how the blocks ended" in problem for problem in adversarial_problems(entry, sections, entries=(entry,))))

    def test_an_unknown_placeholder_fails(self) -> None:
        with self.assertRaises(KeyError):
            substitute_placeholders('echo "<not-in-the-table>"', PLACEHOLDERS)


class CoverageTests(unittest.TestCase):
    sections: dict[str, dict[str, list[Block]]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.sections = real_sections()

    def test_every_unnoted_bash_block_has_an_entry_or_an_allowance_line(self) -> None:
        uncovered = unnoted_blocks(self.sections) - entry_blocks(HARNESS, self.sections) - COVERAGE_ALLOWANCE
        self.assertEqual(sorted(uncovered), [], "these command blocks have no harness entry and no `not-tested=<slug>` marker in the fence: add an entry to HARNESS in tests/test_guide_commands.py or the marker to the guide "
                                                "(do not add to COVERAGE_ALLOWANCE)")

    def test_every_allowance_line_is_still_needed(self) -> None:
        needed = unnoted_blocks(self.sections) - entry_blocks(HARNESS, self.sections)
        self.assertEqual(sorted(COVERAGE_ALLOWANCE - needed), [], "these lines no longer match an uncovered block: delete each one from COVERAGE_ALLOWANCE (it only shrinks)")

    def test_a_new_uncovered_block_and_a_stale_line_are_both_caught(self) -> None:
        sections = {FIXTURE_PATH: fixture_sections("forgecommand status")}
        uncovered = unnoted_blocks(sections) - entry_blocks((), sections) - frozenset()
        self.assertEqual(len(uncovered), 1)
        self.assertEqual(unnoted_blocks(sections) - entry_blocks((Entry(FIXTURE_PATH, "part", False, (BlockSpec(0, "forgecommand", ()),)),), sections), set())
        stale = frozenset({(FIXTURE_PATH, "part", "0" * 64)})
        self.assertEqual(stale - unnoted_blocks(sections), stale)

    def test_the_allowance_names_listed_documents(self) -> None:
        covered = covered_documents()
        for doc, _section, sha in COVERAGE_ALLOWANCE:
            self.assertIn(doc, covered)
            self.assertRegex(sha, r"^[0-9a-f]{64}$")


class ManualRunTests(unittest.TestCase):
    NOTE = "> **Note:** Not run by the tests: needs Docker.\n\n"          # the old form: no longer read as a reason

    def test_the_committed_list_is_the_generated_list(self) -> None:
        committed = (ROOT / MANUAL_RUNS_PATH).read_text(encoding="utf-8")
        self.assertEqual(committed, generate_manual_runs(), f"{MANUAL_RUNS_PATH} is out of date: regenerate it with `PYTHONPATH=src python3 -m tests.test_guide_commands --regenerate` and commit it")

    def test_the_list_has_a_row_for_each_noted_block(self) -> None:
        text = FIXTURE_HEAD + "```bash not-tested=needs-docker\ndocker ps\n```\n\n```bash\nforgecommand status\n```\n"
        rows = manual_rows({FIXTURE_PATH: bash_sections(FIXTURE_PATH, text, FIXTURE_COVERED)})
        self.assertEqual(rows, [(FIXTURE_PATH, "part", "needs Docker", digest("docker ps"))])
        self.assertEqual(parse_manual_runs(generate_manual_runs({FIXTURE_PATH: bash_sections(FIXTURE_PATH, text, FIXTURE_COVERED)})), rows)

    def test_the_old_note_is_not_a_manual_run(self) -> None:
        text = FIXTURE_HEAD + self.NOTE + "```bash\ndocker ps\n```\n"
        self.assertEqual(manual_rows({FIXTURE_PATH: bash_sections(FIXTURE_PATH, text, FIXTURE_COVERED)}), [])

    def test_a_note_with_a_reason_outside_the_list_is_not_a_manual_run(self) -> None:
        text = FIXTURE_HEAD + "> **Note:** Not run by the tests: because.\n\n```bash\ndocker ps\n```\n"
        self.assertEqual(manual_rows({FIXTURE_PATH: bash_sections(FIXTURE_PATH, text, FIXTURE_COVERED)}), [])

    def test_the_evidence_file_is_a_list_of_complete_entries(self) -> None:
        evidence = json.loads((ROOT / EVIDENCE_PATH).read_text(encoding="utf-8"))
        self.assertIsInstance(evidence, list)
        for item in evidence:
            self.assertEqual(sorted(item), ["date", "digest", "environment", "result", "who"])
            self.assertRegex(item["digest"], r"^[0-9a-f]{64}$")
            self.assertIn(item["result"], ("PASS", "FAIL"))
            self.assertRegex(item["date"], r"^\d{4}-\d{2}-\d{2}")

    def test_release_gate_failures_on_fixture_lists(self) -> None:
        a, b, c, d = (digest(x) for x in "abcd")
        listed = [("d.md", "s", "needs Docker", a), ("d.md", "s", "needs Docker", b), ("d.md", "t", "needs a release bundle", c), ("d.md", "u", "needs a remote machine", d)]
        def entry(sha: str, result: str, date: str = "2026-01-01") -> dict[str, str]:
            return {"digest": sha, "environment": "a clean virtual machine", "date": date, "who": "a person", "result": result}
        self.assertEqual(release_gate_failures(listed, [entry(a, "PASS"), entry(b, "PASS"), entry(c, "PASS"), entry(d, "PASS")]), [])
        self.assertEqual(release_gate_failures([], []), [])
        failures = release_gate_failures(listed, [entry(a, "PASS"), entry(b, "FAIL"), entry(digest("old version"), "PASS")])
        self.assertEqual(len(failures), 3)
        self.assertTrue(any(b in f and "FAIL" in f for f in failures))
        self.assertTrue(any(c in f and "no manual run" in f for f in failures), "a stale digest or a missing entry is not a PASS")
        self.assertTrue(any(d in f for f in failures))
        self.assertEqual(release_gate_failures(listed[:1], [entry(a, "FAIL", "2026-01-01"), entry(a, "PASS", "2026-02-01")]), [])
        self.assertEqual(len(release_gate_failures(listed[:1], [entry(a, "PASS", "2026-01-01"), entry(a, "FAIL", "2026-02-01")])), 1)
        self.assertEqual(len(release_gate_failures(listed[:1], [{**entry(a, "PASS"), "who": " "}])), 1, "a PASS that does not say who ran it is not evidence")

    def test_the_committed_evidence_is_checked_by_the_same_function_but_not_gated_here(self) -> None:
        self.assertIsInstance(release_gate_failures(), list)       # the release candidate asserts it is empty; no slice waits on the manual runs



if __name__ == "__main__":
    if "--regenerate" in sys.argv:
        (ROOT / MANUAL_RUNS_PATH).write_text(generate_manual_runs(), encoding="utf-8")
    else:
        unittest.main()
