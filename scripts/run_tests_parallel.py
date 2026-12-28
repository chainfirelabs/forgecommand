#!/usr/bin/env python3
"""Run each test module in its own process with a bounded worker pool.

This is a convenience for fast local feedback.  The sequential gate

    env PYTHONPATH=src python3 -m unittest discover -s tests -q

remains the authoritative release gate.  Each module is run exactly as discovery would run it
(``unittest discover -s tests -p <module>.py``), so a module behaves the same here as in the
sequential gate.  Every worker slot has its own ``PYTHONPYCACHEPREFIX`` and ``XDG_RUNTIME_DIR``, so
concurrent modules never share bytecode caches or per-user runtime directories.

Modules whose top level sets ``SLOW_END_TO_END = True`` are the slowest end-to-end modules; select
them with ``--only-slow`` or leave them out with ``--skip-slow``.  A module that sets ``MODULE_TIMEOUT_SECONDS = N`` at its top level
gets at least N seconds, whatever ``--timeout`` says for the other modules.

Each module runs under a memory cap (``--memory-max``, default 4G): a per-module cgroup scope made with
``systemd-run --user --scope``, so one module that runs away is killed alone.  A cgroup cap, unlike an address-space
limit (``prlimit --as``), does not starve a real agent tool's runtime of thread address space.  Where no user manager is
available the runner falls back to ``prlimit --as`` and says so.

``--require-joint`` (the gate passes it) sets ``FC_PX11_REQUIRE_JOINT=1`` and, unless already set, ``FC_PX11_WORKER_TREE`` and ``FC_PX11_CONTROLLER_TREE`` to this checkout (the merged commit is both
trees): a joint module (``test_px11_joint_*``) whose worker half is missing then fails, and any skip in a joint module fails it too.  The worker tree's commit is printed.

``--require-tools`` is gate mode: before running, ``scripts/gate_tools.py`` checks every tool the suite skips on
(ruff at the pinned version, helm, PyYAML, node, ...); a missing one fails the run (exit 2) with its name, and the
optional environment skips (kind, Authentik, Docker, sandbox-net, setuptools/wheel, OMP) are listed at the end.

``--module-home`` (``scripts/ci/gate.sh`` passes it) gives each module its own empty home folder under ``TMPDIR``.  A CI
account's home is often on a filesystem that ForgeCommand refuses for controller state.  Without it a module gets the
caller's ``HOME``.

A module that fails has its failure detail printed as soon as it finishes, each line starting ``  | ``, so the log of a
job that is stopped part way through shows every failure up to then.  The summary at the end repeats the detail.

Exit status is nonzero if any module fails, errors, times out, or reports no tests.
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import os
import re
import shutil
import signal
import site
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from queue import Queue

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
SLOW_TAG = "SLOW_END_TO_END"
TIMEOUT_TAG = "MODULE_TIMEOUT_SECONDS"
_RAN = re.compile(r"^Ran (\d+) tests? in ([0-9.]+)s", re.MULTILINE)
_SKIPPED = re.compile(r"skipped=(\d+)")
JOINT_PREFIX = "test_px11_joint_"
REQUIRE_JOINT = "FC_PX11_REQUIRE_JOINT"


_GIT_REDIRECTS = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
)


def clean_git_env(env: dict[str, str]) -> dict[str, str]:
    """A copy of ``env`` without the variables that make git act on a repository other than the one a command names."""
    return {
        key: value for key, value in env.items()
        if key not in _GIT_REDIRECTS and not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }


def local_git_config(root: Path) -> str | None:
    """The checkout's own git config (``--local --list``, without ``branch.*`` lines), or None when ``root`` is not a git checkout or git cannot say."""
    try:
        done = subprocess.run(
            ["git", "-C", str(root), "config", "--local", "--list"], env=clean_git_env(dict(os.environ)),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    # branch.* lines are left out: the config is shared by every worktree of the checkout, and creating or tracking a branch in
    # another worktree during a long run is normal; identity, core.* and remotes are what a leaking test changes.
    return "".join(line for line in done.stdout.splitlines(keepends=True) if not line.startswith("branch."))


def config_change_report(before: str, after: str) -> str:
    """Plain-language report of how the repository's own git config changed during the run."""
    old, new = before.splitlines(), after.splitlines()
    added = [line for line in new if line not in old]
    removed = [line for line in old if line not in new]
    lines = ["", "The repository's own git config changed while the tests ran.",
             "That means a test wrote into this repository's .git/config instead of a temporary repository."]
    if added:
        lines += ["Lines added:"] + [f"  + {line}" for line in added]
    if removed:
        lines += ["Lines removed:"] + [f"  - {line}" for line in removed]
    lines.append("Restore the config to the lines it had before (the 'git config --local --list' output before the run was:)")
    lines += [f"  {line}" for line in old]
    lines.append("then find the test that ran git without a temporary repository (look for git commands that rely on the current directory or GIT_DIR).")
    return "\n".join(lines)


@dataclass
class Outcome:
    module: str
    returncode: int | None = None
    seconds: float = 0.0
    tests: int = 0
    skipped: int = 0
    timed_out: bool = False
    output: str = ""
    problem: str = ""

    @property
    def skip_only(self) -> bool:
        """A module that ran no test but skipped some (for example a whole-module skip) and exited cleanly passes."""
        return self.returncode == 0 and not self.timed_out and self.tests == 0 and self.skipped > 0 and not self.problem

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and (self.tests > 0 or self.skip_only) and not self.problem


@dataclass
class Registry:
    """Child processes that must be stopped if the runner is interrupted."""
    lock: threading.Lock = field(default_factory=threading.Lock)
    children: set[subprocess.Popen] = field(default_factory=set)
    stopping: bool = False

    def add(self, child: subprocess.Popen) -> bool:
        with self.lock:
            if self.stopping:
                return False
            self.children.add(child)
            return True

    def remove(self, child: subprocess.Popen) -> None:
        with self.lock:
            self.children.discard(child)

    def stop_all(self) -> None:
        with self.lock:
            self.stopping = True
            children = list(self.children)
        for child in children:
            _kill_group(child)


MEMORY_DEFAULT = "4G"
_SIZE = re.compile(r"^(\d+)([KMGT]?)$", re.IGNORECASE)
_UNITS = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
FALLBACK_NOTE = (
    "systemd-run with a user manager is unavailable, so test modules run under prlimit --as instead, "
    "which can make tests that start a real agent tool fail falsely."
)
NO_CAP_NOTE = (
    "systemd-run with a user manager and prlimit are both unavailable, so no memory cap is applied to the test modules."
)


@dataclass(frozen=True)
class MemoryCap:
    """How each module child is wrapped: ``mode`` is ``scope`` (cgroup), ``prlimit`` (address space) or ``none``."""
    mode: str = "none"
    size: str = ""
    note: str = ""

    def wrap(self, argv: list[str]) -> list[str]:
        if self.mode == "scope":
            return ["systemd-run", "--user", "--scope", "--quiet", "--collect",
                    "-p", f"MemoryMax={self.size}", "-p", "MemorySwapMax=0", "--", *argv]
        if self.mode == "prlimit":
            return ["prlimit", f"--as={_size_bytes(self.size)}", *argv]
        return argv


def _size_bytes(size: str) -> int:
    match = _SIZE.match(size)
    if not match:
        raise ValueError(f"not a size: {size!r} (use a number with an optional K, M, G or T, such as 4G)")
    return int(match.group(1)) * _UNITS[match.group(2).upper()]


def _scope_works() -> bool:
    """True when a command can run in a user systemd scope (needs a user manager)."""
    if shutil.which("systemd-run") is None:
        return False
    try:
        done = subprocess.run(
            ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--", "true"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def choose_memory_cap(size: str) -> MemoryCap:
    """The cap for ``--memory-max SIZE``: ``0``/``none`` disables it; else a cgroup scope, else prlimit, else none."""
    if size.strip().lower() in {"0", "none"}:
        return MemoryCap()
    _size_bytes(size)  # refuse a bad size before anything runs
    if _scope_works():
        return MemoryCap("scope", size)
    if shutil.which("prlimit"):
        return MemoryCap("prlimit", size, FALLBACK_NOTE)
    return MemoryCap("none", "", NO_CAP_NOTE)


def _kill_group(child: subprocess.Popen) -> None:
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def discover_modules(pattern: str = "test_*.py") -> list[Path]:
    return sorted(TESTS.glob(pattern))


def is_slow(path: Path) -> bool:
    """True when the module's top level assigns ``SLOW_END_TO_END = True`` (read without importing)."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return False
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == SLOW_TAG for t in node.targets):
            return isinstance(node.value, ast.Constant) and node.value.value is True
    return False


def module_timeout(path: Path, default: float) -> float:
    """The module's own time allowance: the larger of ``--timeout`` and a top-level ``MODULE_TIMEOUT_SECONDS = <number>`` (read without importing).
    A module that runs real sandboxed work for a long time (tests/test_guide_commands.py) names its own limit, so a gate that passes a shorter
    ``--timeout`` for everything else does not kill it under load; every case still runs."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return default
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == TIMEOUT_TAG for t in node.targets):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (int, float)) and not isinstance(node.value.value, bool):
                return max(default, float(node.value.value))
    return default


def joint_tree_problem(env: dict[str, str], root: Path) -> tuple[str, str | None]:
    """R-S2: ``--require-joint`` proves the merged commit, not just that two trees exist.  Returns (the three commits printed, a problem or None): FC_PX11_CONTROLLER_TREE and FC_PX11_WORKER_TREE, each when set,
    must resolve to the same commit as this checkout's HEAD; a tree that does not resolve, or names another commit, fails the gate."""
    git_env = clean_git_env(dict(env))

    def head(tree: str) -> str:
        done = subprocess.run(["git", "-C", tree, "rev-parse", "HEAD"], env=git_env, capture_output=True, text=True)
        return done.stdout.strip() or f"no commit ({done.stderr.strip()[:120]})"

    commits = {"checkout": head(str(root))}
    for label, name in (("controller tree", "FC_PX11_CONTROLLER_TREE"), ("worker tree", "FC_PX11_WORKER_TREE")):
        if env.get(name):
            commits[label] = head(env[name])
    shown = ", ".join(f"{label} {commit}" for label, commit in commits.items())
    wrong = [label for label, commit in commits.items() if commit != commits["checkout"]]
    return shown, (f"the joint gate must test the merged commit: {', '.join(wrong)} not at the checkout's HEAD ({shown})" if wrong else None)


def joint_skip_problem(outcome: Outcome, env: dict[str, str]) -> str:
    """Under ``FC_PX11_REQUIRE_JOINT=1`` a joint module that skipped anything fails (S4: a joint run never passes the gate by skipping)."""
    if outcome.skipped and outcome.module.startswith(JOINT_PREFIX) and env.get(REQUIRE_JOINT) == "1":
        return f"a joint module skipped {outcome.skipped} test(s) under {REQUIRE_JOINT}=1; none may skip at the gate"
    return ""

# ``unittest discover -s tests`` imports each module top-level (``test_x``, not ``tests.test_x``), so the ``tests`` package and
# the suite seams in tests/__init__.py (a private runtime directory, the scratch runner base, the service manager's "yes" for the
# suite's own scope) load only when some module imports ``tests``.  The sequential gate gets them from an early module; a module run
# alone would not, so each child imports the package first, as the sequential gate and ``python3 -m unittest tests.<module>`` do.
PRELOAD = "import sys, tests, unittest; sys.argv[0] = 'python3 -m unittest'; unittest.main(module=None)"


def _short_runtime_base() -> str | None:
    """The short base directory for a slot's runtime (the same rule as ``tests._short_base``)."""
    for candidate in ("/tmp", "/var/tmp"):
        if os.path.isdir(candidate) and os.access(candidate, os.W_OK | os.X_OK):
            return candidate
    return None


def new_module_home(env: dict[str, str]) -> Path:
    """Make an empty home under ``TMPDIR`` and put it into ``env``.  tests/private_home.py keeps a ``HOME`` that is already temporary,
    so what a module writes under its home stays on the filesystem of ``TMPDIR``."""
    spec = importlib.util.spec_from_file_location("fc_private_home", TESTS / "private_home.py")  # by path: importing tests changes this process
    private_home = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(private_home)
    original = env.get("HOME") or private_home.user_home()
    home = Path(tempfile.mkdtemp(prefix="h"))
    private_home.keep_git_identity(env, original, str(home))
    # A child interpreter finds the packages installed for the account through HOME, so it is told where they are.
    if os.path.isdir(site.getusersitepackages()):
        env.setdefault("PYTHONUSERBASE", site.getuserbase())
    env["HOME"] = str(home)
    return home


def run_module(path: Path, slot_dir: Path, timeout: float, registry: Registry, cap: MemoryCap | None = None,
               *, module_home: bool = False) -> Outcome:
    outcome = Outcome(module=path.stem)
    env = clean_git_env(dict(os.environ))
    src = str(ROOT / "src")
    # ``-c`` puts '' first on sys.path; ``-m unittest`` puts the absolute working directory.  The adapter loader checks the import
    # path for the repository root as an absolute entry (test_final_validation loads ``tests.mock_assistant_adapters`` that way),
    # so the root goes on PYTHONPATH and the PRELOAD child sees the same path ``-m unittest`` gives.
    # tests/ too: some modules import a sibling helper module by its bare name (test_repo_add_init, test_repo_add_local_only).
    env["PYTHONPATH"] = os.pathsep.join([src, str(ROOT), str(TESTS)] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
    env["PYTHONPYCACHEPREFIX"] = str(slot_dir / "pycache")
    # Short, because worker socket paths live under it and must fit an AF_UNIX address (107 bytes): the same short base that
    # tests/__init__.py uses for its own private directory, not the (long) slot directory (PX-R8 B5).
    runtime = Path(tempfile.mkdtemp(prefix="x", dir=_short_runtime_base()))
    runtime.chmod(0o700)
    env["XDG_RUNTIME_DIR"] = str(runtime)
    env["FC_TEST_SLOT_RUNTIME"] = "1"  # tests/__init__.py keeps this slot directory (PX-R8 B4, B5)
    env.setdefault("FORGECOMMAND_OUTPUT", "json")  # tests parse CLI stdout; plain mode has its own tests
    home = new_module_home(env) if module_home else None
    argv = [sys.executable, "-c", PRELOAD, "discover", "-s", "tests", "-p", path.name, "-q"]
    argv = (cap or MemoryCap()).wrap(argv)
    started = time.monotonic()
    child = subprocess.Popen(
        argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace", start_new_session=True,
    )
    if not registry.add(child):
        _kill_group(child)
        child.wait()
        outcome.problem = "interrupted before start"
        return outcome
    try:
        try:
            outcome.output, _ = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            outcome.timed_out = True
            _kill_group(child)
            outcome.output, _ = child.communicate()
    finally:
        registry.remove(child)
        _kill_group(child)  # no stragglers from the module's process group
        shutil.rmtree(runtime, ignore_errors=True)
        if home is not None:
            shutil.rmtree(home, ignore_errors=True)
    outcome.returncode = child.returncode
    outcome.seconds = time.monotonic() - started
    ran = _RAN.findall(outcome.output)
    outcome.tests = sum(int(count) for count, _ in ran)
    outcome.skipped = sum(int(count) for count in _SKIPPED.findall(outcome.output))
    if outcome.returncode == 0 and outcome.tests == 0 and outcome.skipped == 0:
        outcome.problem = "no tests were run"
    outcome.problem = joint_skip_problem(outcome, env) or outcome.problem
    if outcome.returncode in (-9, 137) and not outcome.timed_out and cap is not None and cap.mode != "none":
        outcome.problem = f"killed, most likely because it hit the memory cap ({cap.size}); raise it with --memory-max"
    return outcome


def failure_lines(output: str, *, limit: int = 300) -> list[str]:
    """The FAIL and ERROR blocks of one module's output, whole (headers included), up to ``limit`` lines; the last 60 lines when the output has none (a crash, a timeout)."""
    lines = output.splitlines()
    kept: list[str] = []
    inside = False
    for line in lines:
        if line.startswith(("FAIL: ", "ERROR: ")):
            inside = True
            kept.append("=" * 70)
        elif line.startswith("=" * 20) or line.startswith("Ran "):
            inside = False
        if inside:
            kept.append(line)
    if not kept:
        return lines[-60:]
    return kept[:limit] + ([f"... ({len(kept) - limit} more lines)"] if len(kept) > limit else [])


def failure_reason(outcome: Outcome) -> str:
    return "timed out" if outcome.timed_out else outcome.problem or f"exit status {outcome.returncode}"


def early_report(outcome: Outcome) -> list[str]:
    """A failed module's detail for the moment it finishes.  Its header differs from the end summary's, and every detail line is
    prefixed, so counting the lines that start with ``FAIL: `` counts each failure once."""
    header = f"----- failed module {outcome.module}: {failure_reason(outcome)} (printed as it finished) -----"
    return [header, *(f"  | {line}" for line in failure_lines(outcome.output))]


def load_gate_tools():
    """scripts/gate_tools.py, loaded by path (scripts/ is not a package)."""
    spec = importlib.util.spec_from_file_location("gate_tools", ROOT / "scripts" / "gate_tools.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["gate_tools"] = module
    spec.loader.exec_module(module)
    return module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("modules", nargs="*", help="module names or file names (default: every tests/test_*.py)")
    parser.add_argument("--workers", type=int, default=min(os.cpu_count() or 1, 16), help="concurrent module processes (default: min(cpu_count, 16))")
    parser.add_argument("--timeout", type=float, default=3600.0, help="seconds allowed per module (default 3600)")
    parser.add_argument("--slowest", type=int, default=10, help="how many of the slowest modules to print (default 10)")
    parser.add_argument("--memory-max", default=MEMORY_DEFAULT, metavar="SIZE", help="memory cap for each module, such as 4G; 0 or none turns it off (default 4G)")
    parser.add_argument("--require-joint", action="store_true", help=f"set {REQUIRE_JOINT}=1 (and FC_PX11_WORKER_TREE and FC_PX11_CONTROLLER_TREE to this checkout unless set): a joint module must run, never skip")
    parser.add_argument("--module-home", action="store_true", help="give each module its own empty home folder under TMPDIR (the CI gate uses this)")
    parser.add_argument("--require-tools", action="store_true",
                        help="gate mode: fail before running if a tool the suite skips on is missing (scripts/gate_tools.py), "
                             "and list the optional environment skips at the end")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--only-slow", action="store_true", help=f"run only modules tagged {SLOW_TAG} = True")
    group.add_argument("--skip-slow", action="store_true", help=f"leave out modules tagged {SLOW_TAG} = True")
    args = parser.parse_args(argv)
    if args.workers < 1:
        parser.error("--workers must be at least 1")

    try:
        cap = choose_memory_cap(args.memory_max)
    except ValueError as error:
        parser.error(str(error))
    if cap.note:
        print(cap.note, file=sys.stderr)
    if args.require_joint:
        os.environ[REQUIRE_JOINT] = "1"
        os.environ.setdefault("FC_PX11_WORKER_TREE", str(ROOT))
        os.environ.setdefault("FC_PX11_CONTROLLER_TREE", str(ROOT))
        shown, problem = joint_tree_problem(dict(os.environ), ROOT)
        print(f"joint runs: controller {ROOT}; commits: {shown}", flush=True)
        if problem:
            print(f"FAIL: {problem}", file=sys.stderr)
            return 1
    optional_skips = None
    if args.require_tools:
        gate_tools = load_gate_tools()
        missing = gate_tools.absent(gate_tools.required_tools())
        if missing:
            print(gate_tools.required_report(missing), file=sys.stderr)
            return 2
        optional_skips = gate_tools.optional_report(gate_tools.absent(gate_tools.optional_tools()))

    if args.modules:
        paths = []
        for name in args.modules:
            path = TESTS / (name if name.endswith(".py") else f"{name}.py")
            if not path.is_file():
                parser.error(f"unknown test module: {name}")
            paths.append(path)
    else:
        paths = discover_modules()
    if args.only_slow:
        paths = [path for path in paths if is_slow(path)]
    elif args.skip_slow:
        paths = [path for path in paths if not is_slow(path)]
    if not paths:
        print("no test modules selected", file=sys.stderr)
        return 2
    # Longest modules first keeps the wall time close to the slowest single module.
    paths.sort(key=lambda path: (not is_slow(path), -path.stat().st_size, path.name))

    config_before = local_git_config(ROOT)
    workdir = Path(tempfile.mkdtemp(prefix="forgecommand-tests-"))
    slots: Queue[Path] = Queue()
    for index in range(min(args.workers, len(paths))):
        slot = workdir / f"worker-{index}"
        slot.mkdir()
        slots.put(slot)
    registry = Registry()
    outcomes: list[Outcome] = []
    outcomes_lock = threading.Lock()
    started = time.monotonic()

    def work(path: Path) -> None:
        slot = slots.get()
        try:
            outcome = run_module(path, slot, module_timeout(path, args.timeout), registry, cap, module_home=args.module_home)
        finally:
            slots.put(slot)
        state = "ok" if outcome.ok else "FAIL"
        with outcomes_lock:  # printed under the lock, so two modules' lines never mix
            outcomes.append(outcome)
            report = [f"[{len(outcomes)}/{len(paths)}] {state:4} {outcome.module} ({outcome.tests} tests, {outcome.seconds:.1f}s)"]
            if not outcome.ok:
                report += early_report(outcome)
            print("\n".join(report), flush=True)

    interrupted = False
    try:
        with ThreadPoolExecutor(max_workers=min(args.workers, len(paths))) as pool:
            try:
                list(pool.map(work, paths))
            except KeyboardInterrupt:
                interrupted = True
                registry.stop_all()
                pool.shutdown(wait=True, cancel_futures=True)
    finally:
        registry.stop_all()
        shutil.rmtree(workdir, ignore_errors=True)
    wall = time.monotonic() - started

    failed = [outcome for outcome in outcomes if not outcome.ok]
    for outcome in sorted(failed, key=lambda item: item.module):
        print(f"\n===== {outcome.module}: {failure_reason(outcome)} =====")
        print("\n".join(failure_lines(outcome.output)))
    print(f"\nSlowest {min(args.slowest, len(outcomes))} modules:")
    for outcome in sorted(outcomes, key=lambda item: -item.seconds)[: args.slowest]:
        print(f"  {outcome.seconds:7.1f}s  {outcome.module}  ({outcome.tests} tests)")
    total = sum(outcome.tests for outcome in outcomes)
    skipped = sum(outcome.skipped for outcome in outcomes)
    skip_only = sorted(outcome.module for outcome in outcomes if outcome.skip_only)
    if skip_only:
        print(f"\nSkip-only modules (passed, no test ran): {', '.join(skip_only)}")
    busy = sum(outcome.seconds for outcome in outcomes)
    print(
        f"\nModules: {len(outcomes)}/{len(paths)} finished, {len(failed)} failed; tests: {total}, skipped: {skipped}; "
        f"wall {wall:.1f}s, summed module time {busy:.1f}s, workers {min(args.workers, len(paths))}"
    )
    if optional_skips is not None:
        print(f"\n{optional_skips}")
    if interrupted or len(outcomes) != len(paths):
        print("INTERRUPTED", file=sys.stderr)
        return 130
    config_after = local_git_config(ROOT) if config_before is not None else None
    if config_before is not None and config_after is not None and config_after != config_before:
        print(config_change_report(config_before, config_after), file=sys.stderr)
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
