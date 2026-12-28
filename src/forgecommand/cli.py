from __future__ import annotations

import argparse
import difflib
import errno
import json
import logging
import os
import re
import shlex
import sqlite3
from contextlib import closing, contextmanager
import stat
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from collections.abc import Callable
from typing import Any, NoReturn
from urllib.parse import urlsplit

from . import operator_commands as oc, task_refusals, time_words
from . import PRODUCT_NAME, __version__
from .refusal_cut import cut_refusal

# Installed console-script wrappers cannot add ``-B``.  Set the equivalent
# process flag before importing even the pure Slice-1 module so validation and
# inspection never create source-tree bytecode caches.
sys.dont_write_bytecode = True

# The launcher runs this file as ``python -m forgecommand.cli``, so it is ``__main__``.  A helper module that does ``from . import cli`` would otherwise
# import a second copy with its own, empty output state: its results would print with no command name (the generic "Result of `forgecommand result`"
# field dump), ignore ``--json``, and never reach the invocation log (F-080).  Registering this module under its real name makes the helpers use this one.
if __name__ == "__main__":
    sys.modules.setdefault("forgecommand.cli", sys.modules["__main__"])

from .environment_contracts import EndpointManifest, FleetManifest, QualificationEvent, QualificationRecord, inspect_filesystem, read_json_file, validate_contract
from .errors import ConfigurationError, ConductorError, ConfirmationRequired
from .workstation_setup import (
    apply as setup_apply,
    ROOT_ENVIRONMENT_VARIABLE,
    default_controller_root,
    deployment_profile,
    inspect as setup_inspect,
    plan as setup_plan,
    refuse_replacing_configured_files,
    rollback as setup_rollback,
)


# Commands kept out of "Did you mean" suggestions.
_HIDDEN_COMMANDS: frozenset[str] = frozenset({
    "ingest-result", "verify-attempt", "verify-docs", "dispatch-docs", "migrate-with-backup", "integrate",
    "repos", "tasks", "workers-drain", "workers-resume", "machines",
})


class _ControllerNotLoaded:
    """Patchable compatibility sentinel; the real controller is lazy-imported."""

    @staticmethod
    def from_root(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Controller must not load before the runtime command boundary")


# Retain a patch target for existing read-only CLI tests without importing the
# controller/database/service stack.  Runtime commands use _runtime_components.
Controller = _ControllerNotLoaded


def _source_checkout_root() -> Path | None:
    """The checkout this package is running from (``<checkout>/src/forgecommand`` beside ``pyproject.toml``), else None."""
    package = Path(__file__).resolve().parent
    checkout = package.parents[1]
    if package.parent.name == "src" and (checkout / "pyproject.toml").is_file():
        return checkout
    return None


def _root(value: str | None, *, must_exist: bool = True) -> Path:
    """Resolve the controller root once for every command, in this order.

    1. an explicit ``--root``;
    2. ``$FORGECOMMAND_ROOT``;
    3. the source checkout, when the package runs from one (developer convenience);
    4. ``$XDG_STATE_HOME/forgecommand`` (an absolute value only), else ``~/.local/state/forgecommand``.

    The result must be an existing directory: a command that needs a controller never guesses or creates one.
    ``must_exist=False`` is only for restore, whose local root is merely the key source and may not exist on a new host.
    """
    if value:
        source, root = "--root", Path(value).expanduser()
    elif os.environ.get(ROOT_ENVIRONMENT_VARIABLE):
        source, root = ROOT_ENVIRONMENT_VARIABLE, Path(os.environ[ROOT_ENVIRONMENT_VARIABLE]).expanduser()
    elif (checkout := _source_checkout_root()) is not None:
        source, root = "this source checkout", checkout
    else:
        source, root = "the default state root", default_controller_root()
    if must_exist and not root.is_dir():
        raise _CliRefusal(
            "CONTROLLER_ROOT_MISSING",
            f"No controller root exists at {root} (chosen by {source}). A controller must already be installed there. "
            f"Choose another with --root PATH or the {ROOT_ENVIRONMENT_VARIABLE} environment variable, "
            "or run ./install.sh from the ForgeCommand source folder to install one (the install guide is docs/guides/install.md).",
        )
    return root


def _peek_schema_version(database_path: Path) -> int:
    """Read SQLite ``user_version`` without creating WAL/SHM sidecars when none exist.

    An immutable read ignores any WAL, so it is used only when no WAL content
    could hold a newer header; otherwise an ordinary read-only connection is
    used because the sidecars already exist.
    """
    import sqlite3

    sidecars = Path(f"{database_path}-wal").exists() or Path(f"{database_path}-shm").exists()
    uri = f"{database_path.as_uri()}?mode=ro" + ("" if sidecars else "&immutable=1")
    connection = sqlite3.connect(uri, uri=True, timeout=3.0, isolation_level=None)
    try:
        return int(connection.execute("PRAGMA user_version").fetchone()[0])
    finally:
        connection.close()


def _run_status_read_only(args: argparse.Namespace) -> int:
    """Project controller status without Controller construction, migration, probes, or any write."""
    from . import __version__
    from .config import Settings
    from .database import CURRENT_SCHEMA_VERSION, read_only_connection

    def unavailable(code: str, message: str) -> int:
        _emit_error(code, message)
        return 1

    try:
        settings = Settings.from_root(_root(args.root))
        database_path = Path(settings.database).expanduser().resolve()
        if not database_path.is_file():
            return unavailable(
                "DATABASE_MISSING",
                f"No controller database exists at {database_path}. status is read-only and never creates one; "
                "check --root, or start the controller to initialize it.",
            )
        try:
            observed = _peek_schema_version(database_path)
        except sqlite3.Error as exc:
            return unavailable("DATABASE_UNREADABLE", f"The controller database could not be read read-only ({exc}); status changed nothing.")
        if observed != CURRENT_SCHEMA_VERSION:
            return unavailable(
                "SCHEMA_MISMATCH",
                f"The controller database is at schema version {observed} but this code expects "
                f"{CURRENT_SCHEMA_VERSION}. status never upgrades a database, so it left the file untouched. "
                "Use the matching controller release, or run the explicit, backed-up migration.",
            )
        with read_only_connection(
            database_path, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False,
        ) as connection:
            integrity_rows = [str(row[0]) for row in connection.execute("PRAGMA quick_check")]
            integrity = "ok" if integrity_rows == ["ok"] else "; ".join(integrity_rows)[:500] or "no result"
            if integrity != "ok":
                return unavailable(
                    "INTEGRITY_FAILED",
                    f"The controller database failed its integrity check ({integrity}). status changed nothing; "
                    "restore from a backup or investigate before trusting any controller state.",
                )
            tasks = {row["state"]: row["count"] for row in connection.execute("SELECT state,COUNT(*) count FROM tasks GROUP BY state")}
            active = int(connection.execute("SELECT COUNT(*) FROM workers WHERE state IN ('LEASED','RUNNING','WAITING_INFERENCE')").fetchone()[0])
            repositories_paused = int(connection.execute("SELECT COUNT(*) FROM repositories WHERE paused=1").fetchone()[0])
            switches = {row["key"]: row["value"] == "true" for row in connection.execute("SELECT key,value FROM controller_metadata WHERE key IN ('paused','workers_drain','emergency_stop')")}
            from . import visibility
            from .operator_state import effective_task_counts, format_lines, healthy_summary, operator_view, positive_lines, rollup
            tasks_effective = effective_task_counts(connection, tasks)
            from .stopped_work import stranded_rework
            tasks_stranded = sum(1 for row in connection.execute("SELECT task_id FROM tasks WHERE state='REWORK'").fetchall() if stranded_rework(connection, row[0]))
            operator_items, tasks_truncated = operator_view(connection, settings=settings)
            from .runtime_failures import count_unacknowledged, list_unacknowledged
            failed = list_unacknowledged(connection, limit=20)
            failed_count = count_unacknowledged(connection)
            summary = healthy_summary(connection, settings)
            try:  # the same decision model `attention` lists; an unreadable count is simply not shown, never guessed
                from .attention import count_items
                attention_count: int | None = count_items(connection, settings, operator_items=operator_items)
            except Exception:  # noqa: BLE001
                attention_count = None
        for line in format_lines(operator_items) + positive_lines(operator_items):
            _note(line)
        if summary.get("suite_note"):
            _note("[NOTE] " + summary["suite_note"])
        emit({
            "operator": visibility.anonymise_operator({**rollup(operator_items, tasks_truncated=tasks_truncated), "items": [item for item in operator_items if item["state"] != "HEALTHY"]}, visibility.FULL),
            "summary": summary, "attention_count": attention_count,
            "controller_version": __version__, "rollout_mode": settings.rollout_mode,
            "database_integrity": integrity, "database_schema_version": observed, "read_only": True, "tasks": tasks,
            "tasks_effective": tasks_effective, "tasks_stranded_rework": tasks_stranded,
            "active_worker_count": active, "configured_worker_limit": settings.worker_limit, "repositories_paused": repositories_paused,
            "acp_failed_runtime_count": failed_count, "acp_failed_runtimes": failed,
            "inference_slot_count": settings.inference_slots,
            "inference_primary_healthy": None, "inference_utility_healthy": None,
            "inference_utility_enabled": settings.inference_utility_enabled,
            "inference_primary_harness": settings.inference_primary_harness,
            "inference_primary_model_identity": settings.inference_primary_model_identity,
            **({"herdr": {"healthy": None, "reason": "not probed by read-only status"}} if settings.legacy_pane_runtime_enabled else {}),   # the optional pane-based runtime is mentioned only when on
            "paused": switches.get("paused", False), "workers_drain": switches.get("workers_drain", False),
            "emergency_stop": switches.get("emergency_stop", False),
        })
        return 0
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return unavailable(_error_code(exc) if isinstance(exc, _CliRefusal) else "UNAVAILABLE", str(exc))


def _run_events_read_only(args: argparse.Namespace) -> int:
    """Project audit events without loading Controller or running probes."""
    from .config import Settings
    from .queries import QueryService

    try:
        settings = Settings.from_root(_root(args.root))
        filters = {name: value for name, value in (("task_id", args.task), ("machine_id", args.machine), ("dispatch_id", args.dispatch)) if value is not None}
        emit(QueryService(settings.database).project("events", limit=args.limit, after=args.after, filters=filters or None))
        return 0
    except (ConductorError, OSError, ValueError) as exc:
        _emit_error("UNAVAILABLE", str(exc))
        return 1


def _bounded_regular_utf8(path_value: str, *, limit: int, label: str) -> str:
    """Read one operator artifact without following links or accepting devices."""
    path = Path(path_value)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise OSError("not a bounded regular file")
            chunks: list[bytes] = []; total = 0
            while True:
                chunk = os.read(fd, min(65536, limit + 1 - total))
                if not chunk: break
                chunks.append(chunk); total += len(chunk)
                if total > limit: raise OSError("file exceeds bound")
            value = b"".join(chunks)
        finally:
            os.close(fd)
        return value.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConductorError(f"{label} must be a bounded UTF-8 regular file") from exc


_BENCH_RUN_ID_HELP = "id of the benchmark run, a name you chose when you planned it"
_BENCH_SUBJECT_ID_HELP = "id of a benchmark subject recorded with `benchmark subject`"
_BENCH_TASK_SET_ID_HELP = "id of a task set recorded with `benchmark task-set`"
_BENCH_TRIAL_ID_HELP = "id of a benchmark trial recorded with `benchmark trial`"
_BENCH_TARGET_FILE_HELP = "path of the benchmark target file (canonical JSON)"
_ACCOUNT_NAME_HELP ="the account's name or its id (see `forgecommand account list`)"
_OVERRIDE_EVENT_HELP = "ID you choose for this override event; it must not be used before"
_OVERRIDE_FLEET_HELP = "ID of the Fleet whose capabilities the override names (see `forgecommand fleet list`)"
_OVERRIDE_REQUESTED_HELP = "capability ID the task asked for"
_OVERRIDE_SELECTED_HELP = "capability ID to use for the task in place of the requested one"
_FLEET_EVENT_HELP = "ID you choose for this Fleet event; it must not be used before"
_FLEET_ID_HELP ="Fleet to use (default: the ACTIVE Fleet, else the only imported Fleet; see `forgecommand fleet list`)"


def _fleet_id(controller: object, args: argparse.Namespace) -> str:
    """The explicit ``--fleet-id``, else the ACTIVE Fleet, else the only imported Fleet (a first install); refuses plainly otherwise."""
    if args.fleet_id:
        return str(args.fleet_id)
    active = controller.active_fleet_id()  # type: ignore[attr-defined]
    if active is not None:
        return str(active)
    imported = [str(item["fleet_id"]) for item in controller.fleet_list()["fleets"]]  # type: ignore[attr-defined]
    if len(imported) == 1:
        return imported[0]
    raise _CliRefusal(
        "NO_ACTIVE_FLEET",
        ("No Fleet is active and none is imported. Create one with `forgecommand fleet draft` and `forgecommand fleet import`, "
         "then pass it with --fleet-id ID." if not imported else
         f"No Fleet is active and {len(imported)} are imported, so there is no default. Run `forgecommand fleet list` and pass "
         "the one you mean with --fleet-id ID."))


# The top-level help (USE-04): every command that is not hidden sits in exactly one group, sorted by name, with one line each.
# tests/test_cli_top_help.py fails when a new command has no group.  Hidden commands (_HIDDEN_COMMANDS) keep working and keep their own --help.
_PUBLISH_HELP_LINE = "publishing is manual: use `publication publish`"
_PUBLISH_ADVICE = ("This release never publishes for you. To publish an approved change yourself, run `forgecommand task show TASK_ID` and use the git commands "
                   "it prints, or run `forgecommand publication publish INTENT_ID` to be walked through them and record the result.")

_COMMAND_GROUPS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("Start and status", (
        ("attention", "list what is waiting on you and walk through it"),
        ("blockers", "show the blockers that need attention"),
        ("capabilities", "show what the runtimes can do"),
        ("completion", "print a Tab-completion script for bash, zsh or fish"),
        ("doctor", "run read-only readiness checks"),
        ("events", "read the controller's audit events"),
        ("explain", "explain the controller's state and decisions"),
        ("inspect", "read repository and configuration details"),
        ("metrics", "show recorded operational numbers"),
        ("setup", "inspect, preview and apply the workstation settings"),
        ("status", "show controller health and task state"),
        ("trace", "follow one task through every record it left"),
    )),
    ("Work and review", (
        ("changeset", "decide the changes across a repository group together"),
        ("docs", "load your own Markdown documents into the Docs page"),
        ("environment", "inspect and edit a multi-repository environment"),
        ("folder", "show or accept a personal folder whose Git history moved"),
        ("groups", "named sets of repositories for changes previewed first"),
        ("objective", "submit and inspect high-level objectives"),
        ("plan", "release the hold on a high-risk plan"),
        ("publication", "read or record manual-publication receipts"),
        ("publish", _PUBLISH_HELP_LINE),
        ("repo", "manage registered repositories"),
        ("requests", "clear finished requests from the dashboard"),
        ("result", "move a finished remote result into quarantine"),
        ("review", "read automated review decisions"),
        ("run", "plan and dispatch one bounded objective"),
        ("task", "add, inspect and control tasks"),
    )),
    ("Models and Fleet", (
        ("adapter", "register, prove, enable and remove assistant adapters"),
        ("agent-config", "agent setups: extra instructions or one model"),
        ("agent-tool", "show, qualify and activate the agent tool"),
        ("assessments", "the security-assessment services the controller calls"),
        ("assistant-adapter", "check assistant adapter profiles without a controller"),
        ("endpoint", "import endpoint intent and model catalogs"),
        ("fleet", "import and activate Fleet manifests"),
        ("jobs", "the jobs and the model connections each one uses"),
        ("mcp", "the tool servers agents may be given"),
        ("model", "follow a model-server change through to activation"),
        ("models", "the model connections jobs can use"),
        ("override", "plan and record logical overrides"),
        ("qualification", "record qualification evidence"),
        ("runtime-adapter", "check runtime adapter profiles without a controller"),
        ("skill", "the skills agents may be given"),
    )),
    ("Machines", (
        ("capacity", "show how much of each capacity pool is in use"),
        ("cluster", "Kubernetes clusters that run agents as pods"),
        ("limits", "set the capacity pools that limit how much runs at once"),
        ("machine", "describe machines and why each is or is not ready"),
        ("runners", "remove leftover worker runner directories"),
        ("runtime", "agent runs on this machine: close a run that was killed"),
        ("ssh-machine", "machines reached over SSH"),
        ("workers", "show workers and capacity; drain or resume them"),
    )),
    ("Administration", (
        ("account", "create accounts, attach devices, change roles"),
        ("acknowledge-failures", "mark failed worker runtimes as seen"),
        ("admin", "the emergency local administrator"),
        ("backup", "create, verify and schedule backups"),
        ("certificates", "list, renew and replace certificates"),
        ("clear-emergency-stop", "clear an audited emergency stop"),
        ("contract", "check a contract file locally"),
        ("diagnose", "write a redacted diagnostic bundle"),
        ("emergency-stop", "stop dispatch and keep the evidence"),
        ("gc", "retention cleanup: plan, then apply"),
        ("pause", "pause new dispatches"),
        ("plan-template", "pre-approved plan templates for automation"),
        ("policy", "show, explain and change the effective policy"),
        ("principal", "automation principals and the completion callback"),
        ("recover", "reconcile saved results and leases"),
        ("restore", "restore a verified backup into an empty root"),
        ("resume", "resume dispatch after a pause or review"),
        ("secrets", "the stored API keys of hosted connections"),
        ("serve", "run the controller loop and the dashboard"),
        ("settings", "the controller's stored settings"),
        ("share", "share a project with an account"),
        ("sign-in", "how people sign in: the identity provider"),
        ("token", "issue, revoke and list access tokens"),
        ("upgrade", "run the backed-up schema upgrade"),
        ("work-projects", "one-time backfill of group project links"),
    )),
)


# Commands that run and have their own --help but are left off the grouped list: they are for containers and evidence scripts, not daily use.
_MORE_COMMANDS: tuple[str, ...] = ("benchmark", "health")


def _top_level_help() -> str:
    lines = ["ForgeCommand's command line. Each command has its own help: forgecommand COMMAND --help.", ""]
    for heading, commands in _COMMAND_GROUPS:
        lines.append(heading)
        lines += [f"  {name:<22}{text}" for name, text in commands]
        lines.append("")
    lines.append("More commands: " + ", ".join(_MORE_COMMANDS) + ".")
    lines.append("")
    return "\n".join(lines)


_TOP_LEVEL_HELP = _top_level_help()


class _TopLevelFormatter(argparse.RawDescriptionHelpFormatter):
    """The commands are listed once, in the grouped description, so the plain sub-command list is left out."""

    def _format_action(self, action: argparse.Action) -> str:
        return "" if isinstance(action, argparse._SubParsersAction) else super()._format_action(action)  # noqa: SLF001


def _sentence(text: str) -> str:
    """A command's one-line summary as a full sentence: first letter up, a full stop at the end."""
    text = text.strip()
    if not text:
        return text
    text = text[0].upper() + text[1:]
    return text if text.endswith((".", "!", "?")) else text + "."


class _DescribedSubParsers(argparse._SubParsersAction):  # noqa: SLF001
    """USE-10: a command's own --help starts with one sentence saying what it does.  When a sub-command is added with help= and no
    description=, the help line becomes the description, so the page one level down says what the list one level up says."""

    def add_parser(self, name: str, **kwargs: Any) -> Any:
        summary = kwargs.get("help")
        derived = "description" not in kwargs and isinstance(summary, str) and summary != argparse.SUPPRESS and bool(summary.strip())
        if derived:
            kwargs["description"] = _sentence(summary)
        parser = super().add_parser(name, **kwargs)
        parser.described_from_help = derived
        return parser


class _OpenChoices(dict):
    """Any word passes argparse's choice check; _BackupActions then decides what an unknown word means."""

    open_to_any_word = False        # set once the real sub-commands are added: argparse itself checks for a duplicate name with ``in``

    def __contains__(self, key: object) -> bool:
        return True if self.open_to_any_word else dict.__contains__(self, key)


class _BackupActions(_DescribedSubParsers):
    """USE-05: ``backup`` has real sub-commands (create, verify, schedule) and still takes the old ``backup FILE`` form.
    A first word that is not a sub-command is parsed by ``legacy`` (one positional plus the same options), so old spellings keep working."""

    legacy: argparse.ArgumentParser | None = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._name_parser_map = self.choices = _OpenChoices()

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: Any = None) -> None:
        name = values[0]
        if dict.__contains__(self._name_parser_map, name):
            super().__call__(parser, namespace, values, option_string)
            return
        extras: list[str] = []
        if self.legacy is None:
            setattr(namespace, self.dest, name)        # an unknown word: the command's own check refuses it in plain words
            extras = list(values[1:])
        else:
            setattr(namespace, self.dest, "legacy-file")
            subnamespace, extras = self.legacy.parse_known_args(list(values), None)
            for key, value in vars(subnamespace).items():
                setattr(namespace, key, value)
        if extras:
            vars(namespace).setdefault(argparse._UNRECOGNIZED_ARGS_ATTR, []).extend(extras)  # noqa: SLF001


def _backup_options(parser: argparse.ArgumentParser, *names: str, shown: bool = True) -> None:
    """The backup options each action takes.  A value the person did not type is left alone (SUPPRESS), so an option typed before the
    action (the old spelling) is not overwritten by a default; the parent ``backup`` keeps them hidden for that old spelling."""
    hide = argparse.SUPPRESS
    unset = {} if not shown else {"default": argparse.SUPPRESS}
    for name in names:
        if name == "dest":
            parser.add_argument("--dest", help="directory that receives the backup (default: <runtime>/backups)" if shown else hide, **unset)
        elif name == "include_config":
            parser.add_argument("--include-config", action="store_true", help="also copy the controller configuration files (files that look like secrets are left out)" if shown else hide, **unset)
        elif name == "scheduled":
            parser.add_argument("--scheduled", action="store_true", help="mark the backup as a scheduled one (the kind --keep may later remove)" if shown else hide, **unset)
        elif name == "keep":
            parser.add_argument("--keep", type=int, metavar="N", help=("afterward remove older scheduled backups in the same folder beyond the newest N that verify (1 to 365); "
                                "backups made by hand, pre-upgrade backups and any that do not verify are never removed") if shown else hide, **unset)
        elif name == "every":
            parser.add_argument("--every", choices=("daily", "weekly"), **({"default": "daily"} if not shown else unset), help="how often the backup runs (default daily)" if shown else hide)
        elif name == "at":
            parser.add_argument("--at", metavar="HH:MM", **({"default": "03:00"} if not shown else unset), help="time of day, 24-hour (default 03:00)" if shown else hide)
        elif name == "confirm":
            parser.add_argument("--confirm", metavar="DIGEST", help="the digest of the plan you reviewed" if shown else hide, **unset)


def _backup_words(args: argparse.Namespace) -> list[str]:
    """The words the backup handler works from, rebuilt from the parsed sub-commands (or the old free positional)."""
    action = getattr(args, "backup_action", None)
    if action == "legacy-file":
        return list(args.backup_args)
    if action is None:
        return []
    words = [action]
    if action == "verify" and getattr(args, "path", None) is not None:
        words.append(args.path)
    if action == "schedule" and getattr(args, "schedule_action", None) is not None:
        words.append(args.schedule_action)
    return words


# ECO-D-294 (a): the environment commands record the account that owns the controller state (FR-20 binding); --actor is a label.
_ENV_REGISTRY_HELP = "repository registry JSON file, or a JSON export of the controller's environment authority"
_ENV_POLICY_HELP = "environment policy JSON file"
_ENV_PREVIEW_HELP = "preview JSON file written by `environment preview` or `environment edit`"
_ENV_EXECUTION_HELP = "id of the environment execution started by `environment execute`"
_ENV_NODE_HELP = "id of a node in that execution's task graph"
ENVIRONMENT_ACTOR_HELP ="a label kept in the audit trail; the action is recorded as the account that owns the controller state"


_ADAPTER_ID_HELP = "id of a registered adapter profile (see `forgecommand adapter status`)"
_CONFORMANCE_ID_HELP = "id you choose for this conformance run; the plan digest covers it"
_INTENT_ID_HELP = "id of the publication intent, recorded when a manual publication was approved (form: publication-intent-...)"
_IDEMPOTENCY_KEY_HELP = "a key you choose for this request; sending the same key again does not record it twice"


def build_parser() -> argparse.ArgumentParser:
    _RecordingParser.made.clear()
    parser = _RecordingParser(prog="forgecommand", formatter_class=_TopLevelFormatter, description=_TOP_LEVEL_HELP,
                              epilog="Every command has its own help: forgecommand COMMAND --help (for example forgecommand task --help).")
    parser.add_argument("--version", action="version", version=f"{PRODUCT_NAME} {__version__}")
    parser.add_argument("--root", help="controller root (default: $FORGECOMMAND_ROOT, else this source checkout, else ~/.local/state/forgecommand)")
    parser.add_argument("--json", action="store_true", help="print the full JSON result instead of plain English (also FORGECOMMAND_OUTPUT=json); accepted before or after the command")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND", title="all commands")
    for command, label in (("assistant-adapter", "assistant adapter"), ("runtime-adapter", "runtime adapter")):
        adapter = sub.add_parser(command, help=f"validate or read {label} profiles without controller access")
        adapter_sub = adapter.add_subparsers(dest="adapter_command", required=True)
        validate = adapter_sub.add_parser("validate", help="validate one canonical profile without database access"); validate.add_argument("file")
        listing = adapter_sub.add_parser("list", help="list persisted profiles from an existing read-only database"); listing.add_argument("--database", required=True); listing.add_argument("--after", default="")
        show_adapter = adapter_sub.add_parser("show", help="show one persisted profile from an existing read-only database"); show_adapter.add_argument("id", help="id of the persisted profile to show"); show_adapter.add_argument("--database", required=True)
        conformance = adapter_sub.add_parser("conformance", help="plan or run deterministic fake-only adapter conformance")
        conformance_sub = conformance.add_subparsers(dest="conformance_command", required=True)
        conformance_plan = conformance_sub.add_parser("plan", help="purely derive one canonical AdapterConformancePlan")
        conformance_plan.add_argument("profile"); conformance_plan.add_argument("--conformance-id", required=True, help=_CONFORMANCE_ID_HELP)
        conformance_run = conformance_sub.add_parser("run", help="record one confirmed deterministic fake-only conformance run")
        conformance_run.add_argument("plan"); conformance_run.add_argument("--confirm", required=True); conformance_run.add_argument("--database", required=True); conformance_run.add_argument("--actor", required=True); conformance_run.add_argument("--reason", required=True)
    lifecycle = sub.add_parser("adapter", help="register, prove, enable, disable, and remove allowlisted assistant adapters")
    lifecycle_sub = lifecycle.add_subparsers(dest="adapter_lifecycle_command", required=True)
    from . import adapter_allow
    adapter_allow.add_parser(lifecycle_sub)
    lc_register = lifecycle_sub.add_parser("register", help="validate a profile against the allowlisted implementations and record it")
    lc_register.add_argument("profile"); lc_register.add_argument("--type", choices=["assistant", "runtime"], default="assistant")
    lc_register.add_argument("--actor", required=True); lc_register.add_argument("--reason", required=True)
    lc_probe = lifecycle_sub.add_parser("probe", help="read-only readiness report for one registered profile")
    lc_probe.add_argument("adapter_id", help=_ADAPTER_ID_HELP); lc_probe.add_argument("--type", choices=["assistant", "runtime"], default="assistant")
    lc_conformance = lifecycle_sub.add_parser("conformance", help="plan or run the conformance suite for one registered profile")
    lc_conformance.add_argument("adapter_id", help=_ADAPTER_ID_HELP); lc_conformance.add_argument("--type", choices=["assistant", "runtime"], default="assistant")
    lc_conformance.add_argument("--conformance-id", required=True, help=_CONFORMANCE_ID_HELP); lc_conformance.add_argument("--mode", choices=["registry", "reference"], default="registry", help="registry checks the allowlisted module as registered; reference checks the reference implementation (default: registry)")
    lc_conformance.add_argument("--plan", action="store_true", help="print the canonical plan and its digest without running"); lc_conformance.add_argument("--confirm", help="exact plan digest to run")
    lc_conformance.add_argument("--actor"); lc_conformance.add_argument("--reason")
    lc_enable = lifecycle_sub.add_parser("enable", help="plan or confirm enabling one conformant, Fleet-bound adapter")
    lc_enable.add_argument("adapter_id", help=_ADAPTER_ID_HELP); lc_enable.add_argument("--plan", action="store_true", help="print the digest-bound enablement plan"); lc_enable.add_argument("--confirm", help="exact plan digest")
    lc_enable.add_argument("--benchmark-run-id", help="optional benchmark run recorded as evidence only"); lc_enable.add_argument("--actor"); lc_enable.add_argument("--reason")
    lc_restart = lifecycle_sub.add_parser("restart", help="plan or confirm restarting one turned-on adapter (off, then on), which records its current check")
    lc_restart.add_argument("adapter_id", help=_ADAPTER_ID_HELP)
    lc_restart.add_argument("--plan", action="store_true", help="print the digest-bound restart plan")
    lc_restart.add_argument("--confirm", help="exact plan digest")
    lc_restart.add_argument("--benchmark-run-id", help="benchmark run recorded as evidence only; leave it out to keep the one recorded when the adapter was last turned on")
    lc_restart.add_argument("--actor")
    lc_restart.add_argument("--reason")
    lc_rebind = lifecycle_sub.add_parser("rebind", help="plan or confirm re-binding an adapter to the active Fleet activation (new profile ID, proved and enabled)")
    lc_rebind.add_argument("adapter_id", help=_ADAPTER_ID_HELP); lc_rebind.add_argument("--plan", action="store_true", help="print the digest-bound rebind plan"); lc_rebind.add_argument("--confirm", help="exact plan digest")
    lc_rebind.add_argument("--actor"); lc_rebind.add_argument("--reason")
    for name, text in (("disable", "stop selecting one enabled adapter"), ("remove", "tombstone one adapter; nothing is deleted")):
        item = lifecycle_sub.add_parser(name, help=text); item.add_argument("adapter_id", help=_ADAPTER_ID_HELP); item.add_argument("--actor", required=True); item.add_argument("--reason", required=True)
    lc_status = lifecycle_sub.add_parser("status", help="show registered adapters, their state, and the allowlist"); lc_status.add_argument("adapter_id", nargs="?", help="show only this adapter (default: all registered adapters)")
    review = sub.add_parser("review", help="read automated review decisions")
    review_sub = review.add_subparsers(dest="review_command", required=True)
    review_show = review_sub.add_parser("show", help="show the recorded review decision for one attempt (read-only)")
    review_show.add_argument("--attempt-id", required=True, help="id of the attempt whose review decision is shown")
    attention_cmd = sub.add_parser("attention", help="list everything waiting on you and, in a terminal, walk through it one item at a time")
    attention_cmd.add_argument("--list", action="store_true", help="only list the items and their exact commands; decide nothing (the default without a terminal)")
    attention_cmd.add_argument("--details", action="store_true", help="also show, for stopped work, the recorded timeline, the failing check, attempts used and where partial work is kept")
    sub.add_parser("status", help="show controller health and task state")
    sub.add_parser("repos", description=_old_form_text(("repo", "list")))
    sub.add_parser("tasks", description=_old_form_text(("task", "list")))
    sub.add_parser("blockers", help="show blockers that need attention")
    workers_group = sub.add_parser("workers", help="show workers, leases and capacity (`list`), stop assigning new work (`drain`), allow it again (`resume`)")
    workers_sub = workers_group.add_subparsers(dest="workers_command", required=False)   # bare `workers` is the old form of `workers list`
    workers_list = workers_sub.add_parser("list", help="show the workers running now, the task each serves, when its lease ends, and how many slots are in use; --all adds finished ones")
    workers_list.add_argument("--all", action="store_true", help="also show workers that are no longer running, newest first")
    workers_sub.add_parser("drain", help="stop assigning new work",
                           description="Sets the worker drain switch so no new work is assigned to workers. Work that is already assigned keeps running, and tasks and results are untouched. "
                                       "Run `forgecommand workers resume` to undo it.")
    workers_sub.add_parser("resume", help="allow worker assignment",
                           description="Clears the worker drain switch so work can be assigned to workers again. A pause or an emergency stop that is also set stays in place. "
                                       "Run `forgecommand workers drain` to drain again.")
    sub.add_parser("metrics", help="show recorded operational metrics")
    agent_tool = sub.add_parser("agent-tool", help="show the agent tool ForgeCommand runs and the configured one waiting to be qualified (`status`, read-only); qualify a new one (`qualify`); say yes to a ready one (`activate`); plan or confirm going back to the previous activation (`rollback`)")
    agent_tool_sub = agent_tool.add_subparsers(dest="agent_tool_command", required=True)
    agent_tool_status = agent_tool_sub.add_parser("status", help="show the qualified agent tools of the active Fleet, whether each stored copy is intact, and whether the configured tool is a candidate")
    agent_tool_status.add_argument("--json", action="store_true")
    agent_tool_qualify = agent_tool_sub.add_parser("qualify", help="requalify the active Fleet with a new agent tool: by default the configured one is copied first; or name a stored copy with --sha256. It stops ready for a person's yes; nothing is switched by this command")
    agent_tool_qualify.add_argument("--machine", help="the machine the candidate is for: a worker machine id, or controller (default) for this machine")
    agent_tool_qualify.add_argument("--sha256", help="qualify the agent tool with exactly this SHA-256 (hex) instead of copying the configured one first; on this machine it must already be stored and intact")
    agent_tool_qualify.add_argument("--version", help="with --sha256: the tool's version as `agent-tool status` shows it (read from the stored copy when omitted on this machine)")
    agent_tool_qualify.add_argument("--actor", help="a label only, kept in the audit trail; the record names the operating-system account that owns the state folder")
    agent_tool_qualify.add_argument("--reason", default="qualify a new agent tool", help="why (recorded with the job)")
    agent_tool_qualify.add_argument("--json", action="store_true")
    agent_tool_activate = agent_tool_sub.add_parser("activate", help="say yes or no, at a terminal, to a requalification that `agent-tool qualify` left ready: shows what passed, then asks `Activate Fleet <id> with this agent tool now? [y/N]` (`Activate the new qualification for Fleet <id> now? [y/N]` when the job has no agent tool candidate, for example after an upgrade). No changes nothing and leaves it waiting until it expires")
    agent_tool_activate.add_argument("job_id", metavar="JOB_ID", help="the requalification `agent-tool qualify` printed (its job_id)")
    agent_tool_activate.add_argument("--actor", help="a label only, kept in the audit trail; the record names the operating-system account that owns the state folder")
    agent_tool_activate.add_argument("--json", action="store_true")
    agent_tool_rollback = agent_tool_sub.add_parser("rollback", help="go back to the active Fleet's previous activation, only if its qualification records still pass the same check as any activation; otherwise requalify (nothing is changed by --plan)")
    rollback_mode = agent_tool_rollback.add_mutually_exclusive_group(required=True)
    rollback_mode.add_argument("--plan", action="store_true", help="show what going back would activate; changes nothing")
    rollback_mode.add_argument("--confirm", metavar="DIGEST", help="activate the plan in --plan-file whose digest is exactly this; --plan prints it (needs --plan-file, --event-id, --actor and --reason)")
    agent_tool_rollback.add_argument("--confirm-id", action="append", default=[], help="with --plan: a confirmation ID the activation will need (one per required confirmation)")
    agent_tool_rollback.add_argument("--plan-file", help="with --confirm: the file holding the plan that --plan printed")
    agent_tool_rollback.add_argument("--event-id", help="with --confirm: the new activation's event ID")
    agent_tool_rollback.add_argument("--actor", help="with --confirm: who is activating")
    agent_tool_rollback.add_argument("--reason", help="with --confirm: why")
    agent_tool_rollback.add_argument("--json", action="store_true")
    events = sub.add_parser("events", help="read bounded controller audit events")
    events.add_argument("--limit", type=int, default=50)
    events.add_argument("--after", type=int, default=0)
    events.add_argument("--task", help="only events for this task ID")
    events.add_argument("--machine", help="only events for this machine ID")
    events.add_argument("--dispatch", help="only events for this dispatch ID")
    trace_cmd = sub.add_parser("trace", help="follow one task across audit, retry, review, transfer, integration, and publication records (read-only)")
    trace_cmd.add_argument("task_id")
    run = sub.add_parser("run", help="plan and conditionally dispatch one bounded objective")
    run.add_argument("prompt", help="what you want done, in plain words")
    run.add_argument("--repo", help="registered repository ID or path within its checkout")
    run.add_argument("--scope", action="append", default=[], help="a file or folder the work may change (repeat for more than one)")
    run.add_argument("--check", action="append", default=[], help="a command that must pass before the work counts as done (repeat for more than one)")
    run.add_argument("--risk", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default="MEDIUM", help="how much harm a wrong change could do: LOW, MEDIUM (the default), HIGH or CRITICAL")
    run.add_argument("--local-only", action="store_true", help="keep the work on this machine; do not send it to another one")
    run.add_argument("--watch", action="store_true", help="follow the plan until it finishes or stops for you, printing a line on each change; Ctrl-C ends only the watch and the work continues")
    run.add_argument("--watch-seconds", type=int, metavar="N", help="with --watch, stop watching after N seconds (the work continues); without it the watch has no time limit")
    # Multi-checkout input is deliberately a preparation alias.  It never
    # enters RunService in Slice 5 and therefore cannot create tasks/attempts.
    run.add_argument("--directory", action="append", default=[], help="a checkout folder to prepare a multi-folder plan from (repeat for more than one)")
    run.add_argument("--registry", help="read-only registered-checkout export for multi-directory preparation")
    run.add_argument("--policy", help="read-only environment policy export for multi-directory preparation")
    run.add_argument("--proposal", help="canonical bounded EnvironmentPreview editable proposal for multi-directory preparation")
    capabilities = sub.add_parser("capabilities", help="show runtime capabilities")
    capabilities.add_argument("--refresh", action="store_true", help="check the runtime now and update the stored capabilities, instead of showing the stored ones")
    sub.add_parser("explain", help="explain controller state and decisions")
    doctor = sub.add_parser("doctor", help="run read-only readiness checks")
    doctor.add_argument("--json", action="store_true")
    doctor.add_argument("--prerequisites", action="store_true", help="check only that this machine is ready to install ForgeCommand (Python, Git, the check sandbox, an agent program); needs no controller or state root and writes nothing")
    doctor.add_argument("--agent-program", metavar="NAME_OR_PATH", help="with --prerequisites: the agent command-line tool to look for, as a command name or a full path")
    health = sub.add_parser("health", help="read-only exec health probe for containers: one line, exit 0 healthy or 1 unhealthy")
    health.add_argument("--probe", action="store_true", help="accepted for clarity; the probe is the only mode")
    health.add_argument("--require-controller", action="store_true", help="also require a live serve process to hold the controller lock")
    integrate = sub.add_parser("integrate", help="run controller-owned integration checks"); integrate.add_argument("task_id", nargs="?")
    publish = sub.add_parser("publish", help=_PUBLISH_HELP_LINE, description=_PUBLISH_ADVICE); publish.add_argument("task_id", nargs="?")
    sub.add_parser("pause", help="pause new dispatches",
                   description="Sets the pause switch and records who set it, so no new work is dispatched. Tasks and workers that are already running are not stopped, and nothing is deleted. "
                               "Run `forgecommand resume` to undo it.")
    sub.add_parser("resume", help="resume dispatch after review",
                   description="Clears the pause switch so new work can be dispatched again. It does not clear an emergency stop or a worker drain, which have their own commands. "
                               "Run `forgecommand pause` to pause again.")
    sub.add_parser("emergency-stop", help="stop dispatch and preserve evidence",
                   description="Sets the emergency stop switch and records who set it, so no new work is dispatched and no integration starts. Running tasks, stored results and all data are left as they are. "
                               "Run `forgecommand clear-emergency-stop` with a --reason to undo it.")
    clear_emergency = sub.add_parser("clear-emergency-stop", help="clear an audited emergency stop",
                                     description="Turns the emergency stop switch off and records your reason in the audit trail. A pause or a worker drain that is also set stays in place, so dispatch can remain held. "
                                                 "Run `forgecommand emergency-stop` to stop again.")
    clear_emergency.add_argument("--reason", required=True)
    sub.add_parser("recover", help="reconcile saved results and leases",
                   description="Takes in saved results for work that was running when the controller stopped, expires stale leases, and settles dispatches and integration jobs that a restart interrupted. "
                               "It does not change the pause, drain or emergency stop switches. Nothing undoes it, because it only brings the records in line with what is already on disk.")
    acknowledge = sub.add_parser("acknowledge-failures", help="mark failed worker runtimes as seen so they stop counting as needing action (nothing is deleted)")
    acknowledge.add_argument("--runner-id", help="the failed runtime to acknowledge (default: every unacknowledged failed runtime)")
    acknowledge.add_argument("--reason", help="why these failures are handled; required unless you are in a terminal, where it is asked")
    backup = sub.add_parser("backup", help="create, verify and schedule backups of the controller's state",
                            description="Create, verify and schedule backups of the controller's state. Pass a file name instead of an action to copy only the database to that file (the old form).")
    backup_sub = backup.add_subparsers(dest="backup_action", metavar="ACTION", action=_BackupActions, title="actions")
    _backup_options(backup, "dest", "include_config", "scheduled", "keep", "every", "at", "confirm", shown=False)    # still read before the action (the old spelling), no longer listed
    backup_create = backup_sub.add_parser("create", help="write a backup of the database (and, with --include-config, the configuration files)")
    _backup_options(backup_create, "dest", "include_config", "scheduled", "keep")
    backup_verify = backup_sub.add_parser("verify", help="check a backup file or folder and print what it holds")
    backup_verify.add_argument("path", nargs="?", metavar="PATH", help="the backup to check")
    backup_schedule = backup_sub.add_parser("schedule", help="plan, apply, list or remove the timer that makes scheduled backups")
    _backup_options(backup_schedule, "every", "at", "confirm")
    backup_schedule_sub = backup_schedule.add_subparsers(dest="schedule_action", metavar="ACTION", title="actions", action=_BackupActions)
    backup_schedule_plan = backup_schedule_sub.add_parser("plan", help="show the timer that would be installed and its digest (writes nothing)")
    _backup_options(backup_schedule_plan, "every", "at", "keep", "dest", "include_config")
    backup_schedule_apply = backup_schedule_sub.add_parser("apply", help="install the timer from a plan you reviewed (--confirm DIGEST)")
    _backup_options(backup_schedule_apply, "every", "at", "keep", "dest", "include_config", "confirm")
    backup_schedule_sub.add_parser("list", help="show the installed backup timer")
    backup_schedule_remove = backup_schedule_sub.add_parser("remove", help="remove the backup timer (--confirm DIGEST)")
    _backup_options(backup_schedule_remove, "confirm")
    backup_schedule_sub.choices.open_to_any_word = True
    backup_sub.legacy = _RecordingParser(prog=f"{backup.prog} FILE", add_help=False)    # the old `backup FILE` form: not listed, still parsed
    backup_sub.legacy.add_argument("backup_args", nargs="*", help="a destination file for a copy of the database")
    _backup_options(backup_sub.legacy, "dest", "include_config", "scheduled", "keep", "every", "at", "confirm")
    backup_sub.choices.open_to_any_word = True
    gc = sub.add_parser("gc", help="gc plan / gc apply --confirm DIGEST: retention-policy cleanup; bare gc --dry-run previews old candidates")
    gc.add_argument("--dry-run", action="store_true", help="list old worktrees, branches, results and sessions that a cleanup could remove, and remove nothing")
    gc_sub = gc.add_subparsers(dest="gc_command")
    gc_sub.add_parser("plan", help="show what the retention policy would delete (read-only); prints the plan digest")
    gc_apply = gc_sub.add_parser("apply", help="delete exactly what the confirmed plan lists and record each decision",
                                 description="Deletes exactly the items in the cleanup plan whose digest you give with --confirm, and records each decision. Anything the plan does not list is kept, and a digest that no longer matches deletes nothing. "
                                             "The deletion cannot be undone, so read `forgecommand gc plan` first.")
    gc_apply.add_argument("--confirm", required=True, metavar="DIGEST")
    runners = sub.add_parser("runners", help="runners clean [--dry-run]: remove leftover worker runner directories whose worker has provably ended")
    runners_sub = runners.add_subparsers(dest="runners_command", required=True)
    runners_clean = runners_sub.add_parser("clean", help="remove only runner directories whose worker is proven gone; says what it kept and why")
    runners_clean.add_argument("--dry-run", action="store_true", help="show what would be removed without removing anything")
    work_projects = sub.add_parser("work-projects", help="work-projects backfill-group-links [--apply]: let group projects from before schema 75 follow their repository group")
    work_projects_sub = work_projects.add_subparsers(dest="work_projects_command", required=True)
    work_projects_backfill = work_projects_sub.add_parser("backfill-group-links", help="mark the links an old group project got from its group as the group's own, so the project follows the group; "
                                                          "shows what it would do unless --apply is given")
    work_projects_backfill.add_argument("--apply", action="store_true", help="make the change (without it nothing is written)")
    work_projects_pending = work_projects_sub.add_parser("pending", help="before you queue a request: say whether it will build on approved changes that are not published yet (read only)")
    work_projects_pending.add_argument("work_project_id", help="the project id (pj-...)")
    upgrade = sub.add_parser("upgrade", help="explicit, backed-up schema upgrade")
    upgrade_sub = upgrade.add_subparsers(dest="upgrade_command", required=True)
    upgrade_sub.add_parser("plan", help="read-only upgrade plan with a plan digest")
    upgrade_apply = upgrade_sub.add_parser("apply", help="back up, migrate, verify, and record the upgrade",
                                           description="When the schema is out of date, writes an application backup, migrates the database to the current schema, checks the result and records the upgrade. "
                                                       "The controller must be paused and drained first, unless you pass --force-quiesce. To go back, run `forgecommand restore apply` with the backup it wrote, because the previous release cannot read the upgraded database.")
    upgrade_apply.add_argument("--confirm", metavar="DIGEST", help="plan digest from `upgrade plan` (not needed when already up to date or for a fresh install)")
    upgrade_apply.add_argument("--force-quiesce", action="store_true", help="proceed although the controller is not paused and drained")
    # Legacy container init step (the Helm chart's migration.mode other than upgrade-apply): lock, then the migration runner with its verified pre-migration backup.
    # Not listed in --help; prefer `upgrade apply`.
    sub.add_parser("migrate-with-backup")   # no help=: not listed (SUPPRESS prints ==SUPPRESS==); see INTERNAL_COMMANDS
    restore = sub.add_parser("restore", help="restore a verified backup into a fresh, empty root")
    restore_sub = restore.add_subparsers(dest="restore_command", required=True)
    for restore_name in ("plan", "apply"):
        restore_parser = restore_sub.add_parser(restore_name, help={
            "plan": "read-only restore plan for a verified backup into an empty root; prints the plan digest",
            "apply": "restore a verified backup into an empty root with the confirmed plan digest (starts emergency-stopped)"}[restore_name],
            **({"description": "Copies a verified backup into the new or empty folder you give with --into, and records the restore there. The backup itself is not touched, and the restored controller starts with the emergency stop on. "
                               "To undo it, delete the new folder, which holds everything this command made; ForgeCommand has no command for that."} if restore_name == "apply" else {}))
        restore_parser.add_argument("--from", dest="backup_path", required=True, metavar="PATH", help="the backup folder to restore from; it is verified first")
        restore_parser.add_argument("--into", dest="into_root", required=True, metavar="ROOT", help="the folder to restore into; it must be new or empty")
        restore_parser.add_argument("--expected-sha256", dest="expected_sha256", metavar="HEX",
                                    help="the manifest SHA-256 (proves every file) or the controller.sqlite3 SHA-256 (proves the database only) that you recorded when the backup was made; required to restore a backup that cannot be authenticated")
        if restore_name == "apply":
            restore_parser.add_argument("--confirm", required=True, metavar="DIGEST")
            restore_parser.add_argument("--accept-unauthenticated", dest="accept_unauthenticated", action="store_true",
                                        help="restore a backup whose authentication code cannot be checked here, after you verified it another way")
            restore_parser.add_argument("--accept-unverified-config", dest="accept_unverified_config", action="store_true",
                                        help="with a database-only --expected-sha256: also restore the configuration and documents the plan lists as unverified, after you read them")
    restore_use = restore_sub.add_parser("use-folder", help="point the installed user service at a restored folder (stops it, carries over what a backup never holds, moves the old root aside, starts it); also the way back")
    restore_use.add_argument("folder", metavar="FOLDER", help="the folder `restore apply --into` made, or the `.before-restore-` folder to go back")
    restore_use.add_argument("--plan", action="store_true", help="show what it would do and change nothing (exit code 4)")
    restore_use.add_argument("--yes", action="store_true", help="do not ask y/N (for scripts); the plan is still printed")
    restore_use.add_argument("--no-carry", dest="no_carry", action="store_true", help="do not copy the keep-beside items; they are listed instead")
    restore_use.add_argument("--reason", metavar="TEXT", help="why, for the history of the restored controller")
    diagnose = sub.add_parser("diagnose", help="bounded, redacted diagnostic bundle")
    diagnose_sub = diagnose.add_subparsers(dest="diagnose_command", required=True)
    diagnose_bundle = diagnose_sub.add_parser("bundle", help="write a bounded, redacted diagnostic bundle (metadata only) to a new file, for example: forgecommand diagnose bundle --out ~/forgecommand-diagnose.tar",
                                           description="Write a bounded, redacted diagnostic bundle (metadata only) to a new file. For example: forgecommand diagnose bundle --out ~/forgecommand-diagnose.tar")
    diagnose_bundle.add_argument("--out", required=True, metavar="FILE", help="the new file to write the bundle to (it never overwrites a file), for example ~/forgecommand-diagnose.tar")
    service = sub.add_parser(
        "serve",
        help="run the active controller loop and expose a read-only dashboard/API",
    )
    service.add_argument("--host", default="127.0.0.1", help="the address the dashboard and API listen on (default 127.0.0.1, this machine only)")
    service.add_argument("--port", type=int, default=8765, help="the port the dashboard and API listen on (default 8765)")
    service.add_argument("--desktop-notifications", action="store_true", help="enable optional non-blocking desktop notifications")
    service.add_argument("--desktop-state-root", help="absolute state root for the desktop notification cursor (default: ~/.local/state/forgecommand-setup)")
    service.add_argument("--control-socket", help="also serve authenticated intents on this absolute 0600 Unix socket path (same-user peers only)")
    service.add_argument("--api-listen", metavar="HOST:PORT", help="opt in to a second, token-authenticated listener (reads and intents); starts only once some way to sign in exists (an active token, an account with a password or setup code, or a sign-in provider)")
    service.add_argument("--api-trusted-proxy", action="append", default=[], metavar="ADDRESS_OR_CIDR", help="address or network (for example 192.0.2.10 or 192.0.2.0/24) of a gateway or Ingress whose X-Forwarded-For is believed for the sign-in throttle and audit source (repeatable; joins the saved trusted_proxies; needs --api-listen)")
    service.add_argument("--api-allow-origin", action="append", default=[], help="browser origin (scheme://host[:port]) allowed to call the authenticated listener (repeatable); same-origin is always allowed")
    service.add_argument("--api-allow-host", action="append", default=[], metavar="HOST:PORT", help="extra Host header the authenticated listener answers to (repeatable); by default only its own bound address")
    service.add_argument("--api-published-port", metavar="PORT", help="the host port a container publishes the authenticated listener on (1 to 65535); the listener then also answers Host 127.0.0.1:PORT, localhost:PORT and [::1]:PORT")
    tls_policy = service.add_mutually_exclusive_group()     # the two choices contradict each other, so naming both is a usage error (exit 2)
    tls_policy.add_argument("--api-require-tls", action="store_true", help="the authenticated listener starts only as the https listener (controller.json web_tls own), on any address, loopback included; written into units that setup makes for a private address; cannot be combined with --api-allow-plain-http")
    tls_policy.add_argument("--api-allow-plain-http", action="store_true", help="allow a plain-http authenticated listener on an address other than 127.0.0.1 or ::1 (also FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1); use it only when a TLS-terminating proxy or Ingress is in front of the listener or the network is an isolated container network (without it, such a listener starts only as the https listener, controller.json web_tls own)")
    service.add_argument("--api-allow-unspecified-bind", action="store_true", help="allow --api-listen on 0.0.0.0 or :: (every interface); only for a container or host whose network is already isolated")
    service.add_argument("--worker-listen", metavar="HOST:PORT", help="opt in to the worker listener: enrolled machines connect out to this address over mutual TLS 1.3 (off unless given); needs --worker-name")
    service.add_argument("--worker-name", action="append", default=[], metavar="NAME", help="a host name or address the worker listener's certificate must carry, the one workers connect to (repeatable, for example worker.example.test)")
    service.add_argument("--worker-allow-unspecified-bind", action="store_true", help="allow --worker-listen on 0.0.0.0 or :: (every interface); the traffic is still TLS 1.3 with a client certificate")
    token = sub.add_parser("token", help="issue, revoke, and list access tokens for the authenticated API")
    token_sub = token.add_subparsers(dest="token_command", required=True)
    token_issue = token_sub.add_parser("issue", help="create a token and print it once; only its SHA-256 hash is stored")
    token_issue.add_argument("--principal", required=True); token_issue.add_argument("--kind", choices=["human", "automation"], required=True)
    token_issue.add_argument("--scope", action="append", default=[], help="repeat for each scope: read, control:switch, task:review, task:cancel, work:submit, machine:abandon, adapter:lifecycle, publication:approve, admin:tokens, fleet:requalify, jobs:assign, machine:approve, machine:restart-service, docs:write, job:submit, hub:read (automation principals only)")
    token_issue.add_argument("--preset", choices=["dashboard-read", "dashboard-actions", "hub-read"],
                             help="dashboard-read: read only. dashboard-actions: read plus approve/reject/retry, cancel, pause/resume/stop and plain-English work from the dashboard (human principals only). "
                                  "hub-read: only the counts-only activity summary and /health, for a service on the network (automation principals only)")
    token_issue.add_argument("--expires-in", required=True, help="for example 12h or 30d (60 seconds to 366 days)")
    token_issue.add_argument("--origin", metavar="URL", help="the dashboard's address, for example https://forge.example.test: the QR code then holds a sign-in link (<address>/#token=...) that a phone camera opens; "
                             "by default the first allowed origin of the running listener, or the token alone")
    token_issue.add_argument("--no-qr", action="store_true", help="do not print the QR code")
    token_revoke = token_sub.add_parser("revoke", help="revoke one token; the revocation is recorded and cannot be undone")
    token_revoke.add_argument("token_id", help="the token to revoke: its 16-character id (see `forgecommand token list`)"); token_revoke.add_argument("--reason", default="revoked by operator")
    token_sub.add_parser("list", help="list tokens without any secret")
    token_grant = token_sub.add_parser("grant", help="add one scope to an existing human token (workstation only; shows the token and its scopes before and after, asks y/N and so needs a terminal unless --yes is given, audited)")
    token_grant.add_argument("token_id", help="the human token to add the scope to: its 16-character id (see `forgecommand token list`)"); token_grant.add_argument("--scope", required=True, help="the scope to add, for example fleet:requalify (lets that device requalify and activate the Fleet from the dashboard)")
    token_grant.add_argument("--reason", default="scope granted by operator"); token_grant.add_argument("--yes", action="store_true", help="do not ask (for scripts); a new grant still prints the scopes before and after, a scope already held prints only that nothing changed, and --json always carries both lists")
    account = sub.add_parser("account", help="people: create accounts, attach their devices, change roles, disable and enable (workstation only; each change is shown and asked y/N)")
    account_sub = account.add_subparsers(dest="account_command", required=True)

    def _yes_flag(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--yes", action="store_true", help="do not ask (for scripts); what will change is still printed")
    account_create = account_sub.add_parser("create", help="create an account for a person (the first account turns person-based access on)")
    account_create.add_argument("name", help="the person's name, for example Alex (letters, digits, spaces, . _ -)")
    account_create.add_argument("--role", choices=["operator", "admin"], required=True, help="admin also sees and manages everyone's work and the accounts; operator submits and reviews work")
    _yes_flag(account_create)
    account_sub.add_parser("list", help="list the accounts, their devices and the devices that belong to nobody yet")
    account_attach = account_sub.add_parser("attach", help="attach a person's device (an access token's principal, or a token id) to an account; its past requests become that account's")
    account_attach.add_argument("device", help="the device: the token's principal name (for example reader-phone) or its 16-character token id (see `forgecommand token list`)")
    account_attach.add_argument("--account", required=True, help="the account's name")
    _yes_flag(account_attach)
    account_detach = account_sub.add_parser("detach", help="detach a device from its account; it then sees only what it asked for itself")
    account_detach.add_argument("device", help="the device: the token's principal name or its 16-character token id (see `forgecommand token list`)")
    _yes_flag(account_detach)
    account_role = account_sub.add_parser("set-role", help="change an account's role")
    account_role.add_argument("name", help=_ACCOUNT_NAME_HELP);account_role.add_argument("--role", choices=["operator", "admin"], required=True)
    _yes_flag(account_role)
    account_rename = account_sub.add_parser("rename", help="rename an account")
    account_rename.add_argument("name", help=_ACCOUNT_NAME_HELP);account_rename.add_argument("--to", required=True, help="the new name")
    _yes_flag(account_rename)
    for _verb, _words in (("disable", "disable an account: its devices are refused until it is enabled again (nothing is deleted)"), ("enable", "enable a disabled account again")):
        _parser = account_sub.add_parser(_verb, help=_words)
        _parser.add_argument("name", help=_ACCOUNT_NAME_HELP)
        _yes_flag(_parser)
    account_setup = account_sub.add_parser("setup-code", help="issue a one-time setup code so a person can choose their own password (shown once, as text and a QR code; valid 24 hours)")
    account_setup.add_argument("name", help=_ACCOUNT_NAME_HELP)
    account_reset = account_sub.add_parser("reset-password", help="reset a person's password: it stops working now, every sign-in of the account ends, and a new setup code is shown once")
    account_reset.add_argument("name", help=_ACCOUNT_NAME_HELP)
    account_reset.add_argument("--clear-authenticator", action="store_true", help="also clear the person's authenticator (use when they lost it)")
    for _parser in (account_setup, account_reset):
        _parser.add_argument("--origin", metavar="URL", help="the dashboard's address, for example https://forge.example.test: the QR code then holds a sign-in link (<address>/sign-in#setup=...); "
                                                           "by default the address the listener was started for is used")
        _parser.add_argument("--no-qr", action="store_true", help="do not print the QR code")
        _yes_flag(_parser)
    account_sessions = account_sub.add_parser("sessions", help="list a person's password sign-ins (device, address, when; never a credential)")
    account_sessions.add_argument("name", help=_ACCOUNT_NAME_HELP)
    account_end = account_sub.add_parser("end-sessions", help="end every password sign-in of a person (passwords and access tokens are untouched)")
    account_end.add_argument("name", help=_ACCOUNT_NAME_HELP)
    _yes_flag(account_end)
    share = sub.add_parser("share", help="share a project with an account at a level (read, edit, review or approve); workstation only, each change is shown and asked y/N")
    share_sub = share.add_subparsers(dest="share_command", required=True)
    share_grant = share_sub.add_parser("grant", help="share a project with an account, or change the level it already has")
    share_grant.add_argument("--project", required=True, help="the project: a registered repository id (see `forgecommand repo list`)")
    share_grant.add_argument("--to", required=True, help="the account's name")
    share_grant.add_argument("--level", choices=["read", "edit", "review", "approve"], required=True,
                             help="read: see requests, plans, progress and results. edit: also cancel, clear, retry with directions, change or discard plans. review: also record review findings and request changes. approve: also confirm plans and approve changed work")
    _yes_flag(share_grant)
    share_revoke = share_sub.add_parser("revoke", help="take an account's access to a project away")
    share_revoke.add_argument("--project", required=True, help="the project: a registered repository id (see `forgecommand repo list`)"); share_revoke.add_argument("--to", required=True)
    _yes_flag(share_revoke)
    share_list = share_sub.add_parser("list", help="list who a project (or every project) is shared with")
    share_list.add_argument("--project", help="only this project")
    share_owner = share_sub.add_parser("owner", help="name a project's owner (a new project's owner is the account that created it; for an existing project an administrator names the owner)")
    share_owner.add_argument("--project", required=True, help="the project: a registered repository id (see `forgecommand repo list`)"); share_owner.add_argument("--to", required=True)
    _yes_flag(share_owner)
    folder = sub.add_parser("folder", help="a person's own folder with Git whose history moved (a rewrite, or Git started after a first import): show where it stands, or accept it (workstation only; accepting is shown and asked y/N)")
    folder_sub = folder.add_subparsers(dest="folder_command", required=True)
    folder_history = folder_sub.add_parser("history", help="show how the folder's HEAD stands to the managed copy's main, the open steps that would refuse a move and the hand-overs that were delivered; changes nothing")
    folder_history.add_argument("path", help="the folder's path, as it is listed in writable_folders")
    folder_accept = folder_sub.add_parser("accept-history", help="move the managed copy's main to the commit the folder is on; the old main is kept in the managed copy, and the person's folder is not touched")
    folder_accept.add_argument("path", help="the folder's path, as it is listed in writable_folders")
    folder_accept.add_argument("--commit", required=True, help="the full commit id the folder is on now, as `folder history` shows it; the act is bound to it")
    folder_accept.add_argument("--reason", required=True, help="why, for the history of changes (one line)")
    _yes_flag(folder_accept)
    settings = sub.add_parser("settings", help="the controller's stored settings: cloud connections and the air-gapped lock (workstation only; each change is shown and asked y/N). Model connections, job lists, skills, tool servers and their assignments have their own commands: models, jobs, skill and mcp")
    settings_sub = settings.add_subparsers(dest="settings_command", required=True)
    settings_sub.add_parser("show", help="show the current settings, their version and which repositories may use cloud connections")
    settings_history = settings_sub.add_parser("history", help="list the earlier versions of the settings and what each changed")
    settings_history.add_argument("--limit", type=int, default=10, help="how many versions to show, newest first (default 10)")
    settings_set = settings_sub.add_parser("set", help="change one setting, for example: settings set cloud.connections on, or settings set workers.project_cache_cap_bytes 20GiB (settings set --help lists every key and its values)")
    from .settings_store import SETTINGS_SET_KEYS
    settings_set.add_argument("key", help=f"the setting: {', '.join(SETTINGS_SET_KEYS)} (sign-in with an identity provider has its own command: sign-in oidc; the key store has secrets store)")
    settings_set.add_argument("value", help="on or off for cloud.connections, keys.admin_entry, remote.service_restarts, jobs.callback_plain_http, qualification.unattended_renewal and agents.configurations_enabled; true or false for cloud.air_gapped_lock; local or cloud for cloud.new_projects_default; retry or offer for remote.silent_machine; whole seconds from 30 to 3600 for work.stop_unconfirmed_after_seconds; bytes, or a number with KiB, MiB or GiB, for workers.project_cache_cap_bytes (0 = off)")
    settings_set.add_argument("--reason", default="changed at the workstation command line", help="why, for the history (default: changed at the workstation command line)")
    _yes_flag(settings_set)
    settings_export = settings_sub.add_parser("export", help="write the current version and values as JSON (to FILE, or to the screen); no secret is included")
    settings_export.add_argument("file", nargs="?", help="the file to write, for example settings.json (it must not exist yet)")
    settings_import = settings_sub.add_parser("import", help="read an exported file: shows the differences, asks y/N; refused if the file is based on an outdated version")
    settings_import.add_argument("file", help="the file written by `forgecommand settings export`")
    _yes_flag(settings_import)
    from .connections import JOBS as _JOBS, kinds as _connection_kinds
    models = sub.add_parser("models", help="the model connections: the local models and agent command-line tools that jobs can use (none exist until you add one; workstation only, each change is shown and asked y/N)")
    models_sub = models.add_subparsers(dest="models_command", required=True)
    models_sub.add_parser("list", help="list the model connections, what each is and which jobs use it")
    models_add = models_sub.add_parser("add", help="add a model connection (a local model, or an agent command-line tool)")
    models_add.add_argument("id", help="a short name for it, for example reviewer-two (letters, digits, - and _)")
    models_add.add_argument("--kind", required=True, choices=list(_connection_kinds()), help="local-model (a model server in this controller's configuration), the kind of agent command-line tool, or hosted-api (a hosted API called with a stored key)")
    models_add.add_argument("--label", help="how it is named in the interface (default: built from the model)")
    models_add.add_argument("--endpoint", help="for a local model: the endpoint id in the controller's configuration (forgecommand fleet status)")
    models_add.add_argument("--model", help="for an agent tool or a hosted API: the model name it is asked to use")
    models_add.add_argument("--effort", help="for an agent tool: the reasoning effort the tool offers, if any")
    models_add.add_argument("--executable", help="for an agent tool: the program to run, as a full path (default: found on the controller's PATH). Set here only, never from the admin page")
    from .adapter_builtins import HOSTED_APIS as _HOSTED_APIS
    models_add.add_argument("--api", choices=list(_HOSTED_APIS), help="for a hosted API: which API it speaks")
    models_add.add_argument("--base-url", help="for a hosted API: its https address, up to and including the version for a chat-completions API (https://api.example.test/v1), the host only for an API whose paths carry their own version (https://api.example.test)")
    models_add.add_argument("--key", help="for a hosted API: the name of a stored key (forgecommand secrets list); the key must be bound to the address's host")
    models_add.add_argument("--reason", default="changed at the workstation command line", help="why, for the history")
    _yes_flag(models_add)
    for verb in ("edit", "change"):    # `change` is the old name of `edit`; main() rewrites it right after parsing
        if verb == "edit":
            models_change = models_sub.add_parser(verb, help="change a model connection (it stays in the job lists that use it, but must be qualified again if its model, effort or program changes)")
        else:
            models_change = models_sub.add_parser(verb, description=_old_form_text(("models", "edit")))    # no help=: not listed
        models_change.add_argument("id", help="id of the model connection to change (see `forgecommand models list`)")
        models_change.add_argument("--label", help="a new interface name"); models_change.add_argument("--endpoint", help="for a local model: a new endpoint id"); models_change.add_argument("--model", help="for an agent tool or a hosted API: a new model name"); models_change.add_argument("--effort", help="a new effort, or none")
        models_change.add_argument("--executable", help="a new full path, or none")
        models_change.add_argument("--api", help="for a hosted API: which API it speaks, as `models add --api` lists them");models_change.add_argument("--base-url", help="for a hosted API: a new https address"); models_change.add_argument("--key", help="for a hosted API: another stored key")
        models_change.add_argument("--reason", default="changed at the workstation command line", help="why, for the history")
        _yes_flag(models_change)
    models_remove = models_sub.add_parser("remove", help="remove a model connection (refused while a job list still uses it)")
    models_remove.add_argument("id", help="id of the model connection to remove (see `forgecommand models list`)")
    models_remove.add_argument("--reason", default="changed at the workstation command line", help="why, for the history")
    _yes_flag(models_remove)
    models_test = models_sub.add_parser("test", help="check that a connection can be found and identified; nothing is sent to any model")
    models_test.add_argument("id", help="id of the model connection to check (see `forgecommand models list`)")
    jobs = sub.add_parser("jobs", help="the jobs and the ordered list of model connections each uses: planner, reviewer, approval_recommender, answerer (workstation only; each change is shown and asked y/N)")
    jobs_sub = jobs.add_subparsers(dest="jobs_command", required=True)
    jobs_show = jobs_sub.add_parser("show", help="show each job's list, which entry is in use, and when each qualification ends")
    jobs_show.add_argument("job", nargs="?", help="only this job: " + ", ".join(_JOBS))
    jobs_assign = jobs_sub.add_parser("assign", help="set a job's list: connection ids in the order they should be tried (at most 5). If none can be used, Planner, Reviewer and Answerer turn to a person and Approval advice shows no advice.")
    jobs_assign.add_argument("job", help="the job: " + ", ".join(_JOBS))
    jobs_assign.add_argument("entries", nargs="*", help="connection ids in order, separated by spaces or commas")
    jobs_assign.add_argument("--clear", action="store_true", help="empty the list")
    jobs_assign.add_argument("--reason", default="changed at the workstation command line", help="why, for the history")
    _yes_flag(jobs_assign)
    jobs_qualify = jobs_sub.add_parser("qualify", help="qualify an agent command-line tool for one or more jobs, one after another (a few synthetic questions each; cloud connections must be on; a pass lasts 30 days)")
    jobs_qualify.add_argument("connection", help="the connection id")
    jobs_qualify.add_argument("job_names", nargs="*", metavar="JOB", help="one or more jobs: " + ", ".join(_JOBS) + " (or use --all-needed)")
    jobs_qualify.add_argument("--all-needed", action="store_true", help="every job whose list holds this connection and where it is not qualified, has expired or expires soon")
    _yes_flag(jobs_qualify)
    from . import key_cli
    key_cli.add_parser(sub, _yes_flag)
    from . import certificates_cli
    certificates_cli.add_parser(sub)
    from . import skill_cli
    skill_cli.add_parser(sub)
    from . import plan_template_cli
    plan_template_cli.add_parser(sub)
    from . import callback_cli
    callback_cli.add_parser(sub)
    from . import agent_config_cli
    agent_config_cli.add_parser(sub)
    from . import cluster_cli
    cluster_cli.add_parser(sub)
    from . import ssh_cli
    ssh_cli.add_parser(sub)
    signin = sub.add_parser("sign-in", help="how people sign in: the optional identity provider (OpenID Connect); workstation only, each change is tested, shown and asked y/N")
    signin_sub = signin.add_subparsers(dest="sign_in_command", required=True)
    oidc = signin_sub.add_parser("oidc", help="sign in with an identity provider (off by default; password and access-token sign-in keep working)")
    oidc_sub = oidc.add_subparsers(dest="oidc_command", required=True)
    oidc_sub.add_parser("show", help="show whether an identity provider is set up, how, and the return address to register with it (no secret is ever shown)")
    oidc_disable = oidc_sub.add_parser("disable", help="turn sign-in with the identity provider off; everyone who signed in through it is signed out")
    oidc_disable.add_argument("--reason", default="turned off at the workstation command line", help="why, for the history")
    _yes_flag(oidc_disable)
    oidc_secret = oidc_sub.add_parser("secret", help="put the provider's client secret in the controller's private directory (read from a file named with --from, or from standard input; never from a command line value)")
    oidc_secret_sub = oidc_secret.add_subparsers(dest="oidc_secret_command", required=True)
    oidc_secret_set = oidc_secret_sub.add_parser("set", help="place or replace the client secret: name the file with --from FILE, or send it on standard input (a terminal asks without showing it); then name it with `sign-in oidc configure --secret file:<path>`")
    oidc_secret_set.add_argument("--from", dest="from_file", metavar="FILE", help="read the secret from FILE (mode 600, a regular file, not a link) instead of standard input")
    oidc_ca = oidc_sub.add_parser("ca", help="put the provider's private certificate authority file (PEM) in the controller's private directory (read from a file named with --from, or from standard input)")
    oidc_ca_sub = oidc_ca.add_subparsers(dest="oidc_ca_command", required=True)
    oidc_ca_set = oidc_ca_sub.add_parser("set", help="place or replace the certificate authority file: name the PEM file with --from FILE, or send it on standard input; then name it with `sign-in oidc configure --ca-file <path>`")
    oidc_ca_set.add_argument("--from", dest="from_file", metavar="FILE", help="read the PEM file from FILE (a regular file, not a link, not writable by others) instead of standard input")
    for _verb, _words in (("configure", "set up or change the provider; the settings are tested first and saved only if the test passes"),
                          ("test", "check a provider setting without saving it: the client secret can be read, the provider answers over TLS and accepts this client")):
        _parser = oidc_sub.add_parser(_verb, help=_words)
        _parser.add_argument("--issuer", help="the provider's address, for example https://id.example.test (https only)")
        _parser.add_argument("--client-id", help="the client id the provider gave this controller")
        _parser.add_argument("--secret", metavar="SOURCE", help="where the client secret is read from: systemd:forgecommand-oidc... (a credential of the controller's service) or file:<absolute path of a private file directly inside the controller's oidc directory, see `sign-in oidc show`); the secret itself is never typed or stored")
        _parser.add_argument("--ca-file", help="the absolute path of the certificate authority file (directly inside the controller's oidc directory, or under a system certificate directory), only for a provider with a private certificate authority")
        _parser.add_argument("--scope", action="append", metavar="SCOPE", help="a scope to ask for (repeat for several; openid is always included; default: openid email profile groups)")
        _parser.add_argument("--groups-claim", help="the claim that holds the person's groups (default: groups)")
        _parser.add_argument("--admin-group", action="append", metavar="GROUP", help="a provider group whose members become Admin (repeat for several; exact, case-sensitive)")
        _parser.add_argument("--operator-group", action="append", metavar="GROUP", help="a provider group whose members become Operator (repeat for several; exact, case-sensitive)")
        _parser.add_argument("--label", help="the name on the sign-in button, for example Example ID")
        _parser.add_argument("--extra-host", action="append", metavar="HOST[:PORT]", help="another host the controller may contact for this provider (repeat for several; by default only the issuer's host; an IPv6 address is written in brackets, for example [fd00::10]:8443)")
        if _verb == "configure":
            _parser.add_argument("--reason", default="changed at the workstation command line", help="why, for the history")
            _yes_flag(_parser)
    repo = sub.add_parser("repo", help="manage registered repositories")
    admin = sub.add_parser("admin", help="the emergency local administrator: set up, replace, inspect and acknowledge (workstation only; each change is shown and asked y/N)")
    admin_sub = admin.add_subparsers(dest="admin_command", required=True)
    emergency = admin_sub.add_parser("emergency", help="the administrator of last resort, usable only in a browser on this workstation, with a long passphrase you store offline")
    emergency_sub = emergency.add_subparsers(dest="emergency_command", required=True)
    for _verb, _words in (("init", "set it up: generate its passphrase, show it once (text and QR code) and store only a hash"),
                          ("rotate", "replace its passphrase (shown once); needed after every use, because a used passphrase is spent")):
        _parser = emergency_sub.add_parser(_verb, help=_words)
        _yes_flag(_parser)
        _parser.add_argument("--no-qr", action="store_true", help="do not print the QR code")
    _link = emergency_sub.add_parser("link", help="issue a one-time emergency sign-in link, for a container or Kubernetes install (run it with docker compose exec or kubectl exec); it does not need or change the passphrase")
    _link.add_argument("--origin", metavar="ADDRESS", help="the dashboard address the link names, for example https://forge.example.test (https, or http only to 127.0.0.1); by default the address the controller was started for")
    _link.add_argument("--minutes", type=int, default=10, metavar="N", help="how long the link works if nobody uses it: 1 to 30 minutes (default 10)")
    _yes_flag(_link)
    emergency_sub.add_parser("status", help="whether it is set up, whether its passphrase is spent, when it was last used and whether that use awaits acknowledgment")
    _acknowledge = emergency_sub.add_parser("acknowledge", help="confirm you know about its last use; the red notice on Status goes away")
    _yes_flag(_acknowledge)
    repo_sub = repo.add_subparsers(dest="repo_command", required=True)
    repo_sub.add_parser("list", help="list repositories")
    show = repo_sub.add_parser("show", help="show one repository"); show.add_argument("repository_id")
    add = repo_sub.add_parser("add", help="propose a registry entry for a checkout; with --plan or --confirm, register it"); add.add_argument("path")
    from . import repo_register
    repo_register.add_arguments(add)
    imp = repo_sub.add_parser("import-bundle", help="import a repository from a git bundle read on standard input onto the controller's storage, then show the `repo add` plan")
    from . import bundle_import
    bundle_import.add_arguments(imp)
    rp = repo_sub.add_parser("pause", help="pause a repository"); rp.add_argument("repository_id")
    rr = repo_sub.add_parser("resume", help="resume a repository"); rr.add_argument("repository_id")
    cloud = repo_sub.add_parser("cloud", help="which repositories may use cloud connections (every repository is local-only until granted; workstation only)")
    cloud_sub = cloud.add_subparsers(dest="cloud_command", required=True)
    cloud_sub.add_parser("list", help="list every repository and whether it may use cloud connections")
    for _verb, _words in (("grant", "let one or several repositories use cloud connections (it has an effect only while cloud connections are on)"),
                          ("revoke", "make one or several repositories local-only again")):
        _parser = cloud_sub.add_parser(_verb, help=_words)
        _parser.add_argument("repositories", nargs="+", metavar="REPO", help="one or more repository ids, as shown by `forgecommand repo list`")
        _parser.add_argument("--reason", default=None, help="why, for the history (it is recorded with the change; without it the history says what was changed)")
        _yes_flag(_parser)
    task = sub.add_parser("task", help="add, inspect, and control tasks")
    task_sub = task.add_subparsers(dest="task_command", required=True)
    task_sub.add_parser("list", help="list tasks and their current state")
    task_show = task_sub.add_parser("show", help="show one task"); task_show.add_argument("task_id")
    task_add = task_sub.add_parser("add", help="submit a brief (task add --brief FILE); the old positional form is retired")
    task_add.add_argument("task_id", nargs="?")
    task_add.add_argument("repository_id", nargs="?")
    task_add.add_argument("objective", nargs="?", help="retired with the old positional form; giving it is refused (use --brief)")
    task_add.add_argument("--brief")
    task_add.add_argument("--risk", choices=["LOW","MEDIUM","HIGH","CRITICAL"], default="MEDIUM")
    task_add.add_argument(
        "--documentation-policy", choices=["auto", "required", "none"], default="auto"
    )
    task_add.add_argument("--scope", action="append", default=[], help="retired with the old positional form; combined with --brief it is refused")
    task_add.add_argument("--check", action="append", default=[], help="retired with the old positional form; combined with --brief it is refused")
    task_add.add_argument("--depends-on", action="append", default=[], help="retired with the old positional form; combined with --brief it is refused")
    task_add.add_argument("--priority", type=int, default=100, help="queue order as a whole number; lower runs first (default: 100)")
    task_add.add_argument("--attempt-limit", type=int, default=3, help="the most attempts the task may use, a whole number (default: 3)")
    task_cancel = task_sub.add_parser("cancel", help="cancel a task safely"); task_cancel.add_argument("task_id")
    task_cancel.add_argument("--reason", help="why you are canceling it (1 to 500 characters; shown in the Status log and kept in the audit trail). A terminal asks for it when you leave it out")
    task_hold = task_sub.add_parser("hold", help="hold a task: nothing further starts for it until you release it (a step that is running finishes first, unless --interrupt)")
    task_hold.add_argument("task_id")
    task_hold.add_argument("--interrupt", action="store_true", help="stop the running step now and keep its partial work (default: let the running step finish)")
    task_hold.add_argument("--attempt", metavar="ATTEMPT", help="hold only if this is still the task's current attempt (refused when the task has moved on)")
    task_release = task_sub.add_parser("release-hold", help="release a task's hold, so the task can start again (a person's decision)"); task_release.add_argument("task_id")
    task_dispatch = task_sub.add_parser("dispatch", help="request dispatch of a task"); task_dispatch.add_argument("task_id")
    task_finalize = task_sub.add_parser(
        "finalize-candidate", help="explicitly commit one exact approved candidate manifest",
    )
    task_finalize.add_argument("attempt_id", help="id of the attempt whose approved candidate is committed (see `forgecommand task show`)")
    task_finalize.add_argument("--manifest", required=True, help="absolute JSON array of expected changed paths")
    for decision in ("approve", "reject", "retry"):
        review = task_sub.add_parser(decision, help=f"{decision} a task after review (in a terminal, without --reason, you are shown a summary and asked)")
        review.add_argument("task_id")
        review.add_argument("--reason", help="why; required unless you are in a terminal, where it is asked after the summary")
        if decision == "approve":
            review.add_argument("--directions", help="approve with direction (up to 1000 characters): the step is approved as it is, and these words go in the same action to the rest of the request's work "
                                                     "(or are queued as the project's next instruction when nothing is left to run); if they cannot be sent the approval still stands and you are told why")
    task_directions = task_sub.add_parser("retry-with-directions", help="retry a stopped task with directions: the plan is re-made (and you confirm it) when the plan is the problem, otherwise a new attempt runs with your directions")
    task_directions.add_argument("task_id")
    task_directions.add_argument("--directions", required=True, help="plain words about what the next attempt should do differently (up to 1000 characters); checks and write scope never change")
    task_directions.add_argument("--another-round", action="store_true", help="when the step has used all its attempts: allow one more round of attempts on the same plan (the policy's cap still applies) instead of making a new plan")
    changeset_cmd = sub.add_parser("changeset", help="decide the changes of work across a repository group's repositories together: look at the set, approve every change, or reject them all")
    changeset_sub = changeset_cmd.add_subparsers(dest="changeset_command", required=True)
    changeset_show = changeset_sub.add_parser("show", help="show a set: its state in words, each repository's steps side by side, and what you may decide (read-only)")
    changeset_show.add_argument("set_id", help="the set id (set-...) or the id of the request it belongs to")
    changeset_approve = changeset_sub.add_parser("approve", help="approve every repository's change of the set together (needs approve access on every repository in the group; nothing merges in SHADOW mode)")
    changeset_approve.add_argument("set_id", help="the set id (set-...) or the id of the request it belongs to")
    changeset_approve.add_argument("--digest", help="the set digest `changeset show` printed, to approve exactly what you looked at (default: the set as it is now)")
    changeset_approve.add_argument("--reason", help="why, in your own words (optional)")
    changeset_approve.add_argument("--directions", help="approve with direction (up to 1000 characters): the whole set is approved as it is, and these words go in the same action to the rest of the request's work "
                                                        "(or are queued as the project's next instruction when nothing is left to run)")
    changeset_reject = changeset_sub.add_parser("reject", help="reject the whole set: every step that changed files goes back for another attempt with your directions")
    changeset_reject.add_argument("set_id", help="the set id (set-...) or the id of the request it belongs to")
    changeset_reject.add_argument("--directions", required=True, help="plain words about what the next attempt should do differently (up to 1000 characters); checks and write scope never change")
    changeset_reject.add_argument("--digest", help="the set digest `changeset show` printed, to reject exactly what you looked at (default: the set as it is now)")
    changeset_stop = changeset_sub.add_parser("stop", help="stop every unfinished step of a set (a person's decision; work already produced is kept). Shows the steps first: asks y/N in a terminal, or use --plan, then --confirm DIGEST")
    changeset_stop.add_argument("set_id", help="the set id (set-...) or the id of the request it belongs to")
    changeset_stop.add_argument("--reason", help="why you are stopping the set (1 to 500 characters; shown in the Status log and kept in the audit trail). A terminal asks for it when you leave it out; --plan needs none")
    stop_choice = changeset_stop.add_mutually_exclusive_group()
    stop_choice.add_argument("--plan", action="store_true", help="list the steps that would be stopped and the digest that confirms exactly that list, then stop; nothing is stopped")
    stop_choice.add_argument("--confirm", metavar="DIGEST", help="stop the steps without asking: the digest --plan printed; refused if any step moved on since")
    runtime_cmd = sub.add_parser("runtime", help="agent runs on this machine: declare a run ended when its program was killed without recording proof (an administrator's decision)")
    runtime_sub = runtime_cmd.add_subparsers(dest="runtime_command", required=True)
    runtime_declare = runtime_sub.add_parser("declare-ended", help="declare an agent run ended when its program died on this boot (killed, out of memory) and still holds its slot and Cancel refuses. "
                                                                  "Shows what will happen first: asks y/N in a terminal, or use --plan, then --confirm DIGEST. Nothing is signaled or deleted")
    runtime_declare.add_argument("runner_id", help="the run's id (it is named in the message Cancel refuses with)")
    runtime_declare.add_argument("--reason", help="why you are declaring it ended (1 to 500 characters; kept in the audit trail). A terminal asks for it when you leave it out; --plan needs none")
    declare_choice = runtime_declare.add_mutually_exclusive_group()
    declare_choice.add_argument("--plan", action="store_true", help="show what would happen and the digest that confirms exactly that, then stop; nothing is changed")
    declare_choice.add_argument("--confirm", metavar="DIGEST", help="declare the run ended without asking: the digest --plan printed; refused if the run moved on since")
    plan_cmd = sub.add_parser("plan", help="a plan the controller is holding for an administrator: release the hold on a high-risk plan that a plan template confirmed (an administrator's decision)")
    plan_sub = plan_cmd.add_subparsers(dest="plan_command", required=True)
    plan_release = plan_sub.add_parser("release-hold", help="release the hold on a HIGH or CRITICAL plan that a plan template confirmed, so its tasks can start. Without --confirm it prints the plan, "
                                                           "the tasks it releases and the exact command to run; nothing is changed. A person's own holds on other tasks are not touched")
    plan_release.add_argument("plan_id", help="the id of the plan whose tasks are held")
    plan_release.add_argument("--reason", help="why you are releasing it (1 to 500 characters; kept in the audit trail). Needed with --confirm")
    plan_release.add_argument("--confirm", metavar="DIGEST", help="release the plan: the digest the plain command printed; refused if the held tasks changed since")
    requests_cmd = sub.add_parser("requests", description="Clearing a request only hides it from Your requests. Nothing is ever deleted, and `requests restore` brings it back.", help="clear finished requests from the dashboard's Your requests, bring cleared ones back (nothing is ever deleted), or add a direction to one in progress")
    requests_sub = requests_cmd.add_subparsers(dest="requests_command", required=True)
    requests_clear = requests_sub.add_parser("clear", help="hide one finished request (answered, canceled, failed, expired, or confirmed with all its tasks ended); a request in progress must be canceled first")
    requests_clear.add_argument("request_id", help="the request id (rq-...) of the finished request to hide")
    requests_sub.add_parser("clear-finished", help="hide every finished request at once; requests in progress are left alone")
    requests_restore = requests_sub.add_parser("restore", help="bring a cleared request back into Your requests")
    requests_restore.add_argument("request_id", help="the request id (rq-...) of the cleared request to bring back")
    requests_direction = requests_sub.add_parser("direction", help="add a direction to a request that is being worked on: the planner and the next steps take it into account (a person's decision)")
    requests_direction.add_argument("request_id", help="the request id (rq-...)")
    requests_direction.add_argument("--text", required=True, metavar="WORDS", help="the direction, in plain words")
    requests_direction.add_argument("--attempt", metavar="ATTEMPT", help="only if this is still the attempt you mean (refused when the work has moved on)")
    ingest = sub.add_parser("ingest-result", help="ingest a worker result for verification"); ingest.add_argument("path")
    verify = sub.add_parser("verify-attempt", help="run deterministic checks for an attempt"); verify.add_argument("attempt_id", help="id of the attempt whose result is checked (see `forgecommand task show`)")
    verify_docs = sub.add_parser("verify-docs", help="verify documentation evidence")
    verify_docs.add_argument("documentation_job_id", help="id of the documentation job whose evidence is checked")
    verify_docs.add_argument("result_commit_sha", help="the commit the documentation job produced, as a full commit hash")
    dispatch_docs = sub.add_parser("dispatch-docs", help="request a documentation job")
    dispatch_docs.add_argument("documentation_job_id", help="id of the documentation job to request")
    sub.add_parser("workers-drain", description=_old_form_text(("workers", "drain")))
    sub.add_parser("workers-resume", description=_old_form_text(("workers", "resume")))
    objective = sub.add_parser("objective", help="submit, inspect, and prepare high-level objectives")
    objective_sub = objective.add_subparsers(dest="objective_command", required=True)
    objective_sub.add_parser("list", help="list submitted objectives")
    objective_submit = objective_sub.add_parser("submit", help="submit a validated objective plan (idempotent by content: the same brief, plan and repository state is the same objective; for separate pieces of work use the Work page or a job)")
    objective_submit.add_argument("--brief", required=True)
    objective_submit.add_argument("--plan")
    objective_submit.add_argument("--risk", choices=["LOW","MEDIUM","HIGH","CRITICAL"], default="MEDIUM")
    objective_submit.add_argument(
        "--documentation-policy", choices=["auto", "required", "none"], default="auto"
    )
    objective_submit.add_argument("--priority", type=int, default=100, help="queue order as a whole number; lower runs first (default: 100)")
    objective_submit.add_argument("--attempt-limit", type=int, default=3, help="the most attempts each task may use, a whole number (default: 3)")
    objective_show = objective_sub.add_parser("show", help="show objective state and evidence")
    objective_show.add_argument("plan_id", help="the id of the plan to show")
    objective_planning = objective_sub.add_parser(
        "planning-bundle", help="export a bounded, read-only bundle for the external planner",
    )
    objective_planning.add_argument("--brief", required=True)
    objective_validate = objective_sub.add_parser(
        "validate-plan", help="check a PlanSpec without creating controller state",
    )
    objective_validate.add_argument("--brief", required=True)
    objective_validate.add_argument("--plan", required=True)
    objective_review = objective_sub.add_parser(
        "review-bundle", help="export bounded evidence for external review",
    )
    objective_review.add_argument("plan_id", help="the id of the plan whose evidence is exported")
    contract = sub.add_parser(
        "contract",
        help="check a v1 contract file locally (no controller, database, or service access)",
        description="Check one v1 contract JSON file and print a useful JSON result. This is read-only: no controller, database, or service access.",
    )
    contract_sub = contract.add_subparsers(dest="contract_command", required=True)
    contract_validate = contract_sub.add_parser("validate", help="validate one canonical v1 contract")
    contract_validate.add_argument("kind", choices=["environment", "fleet", "qualification", "qualification-event", "manual-publication"])
    contract_validate.add_argument("--input", required=True, help="path to the contract JSON file to check")
    endpoint = sub.add_parser("endpoint", help="import explicit endpoint intent and record bounded model catalogs")
    endpoint_sub = endpoint.add_subparsers(dest="endpoint_command", required=True)
    endpoint_validate = endpoint_sub.add_parser("validate", help="validate an EndpointManifest without database or network access")
    endpoint_validate.add_argument("--manifest", required=True)
    endpoint_validate.add_argument("--private-cidr", action="append", default=[], help="administrator-approved private/WireGuard CIDR; never stored in the manifest")
    endpoint_import = endpoint_sub.add_parser("import", help="append one UNQUALIFIED endpoint manifest; no network access")
    endpoint_import.add_argument("--manifest", required=True); endpoint_import.add_argument("--actor", required=True); endpoint_import.add_argument("--reason", required=True)
    endpoint_import.add_argument("--private-cidr", action="append", default=[], help="administrator-approved private/WireGuard CIDR the manifest may target (repeatable; not stored)")
    endpoint_probe = endpoint_sub.add_parser("probe", help="GET one declared /v1/models catalog and append sanitized evidence")
    endpoint_probe.add_argument("--manifest-id", required=True, help="id of the imported manifest that declares the endpoint"); endpoint_probe.add_argument("--endpoint-id", required=True, help="id of the endpoint to probe, as declared in that manifest")
    endpoint_probe.add_argument("--actor", required=True); endpoint_probe.add_argument("--reason", required=True)
    endpoint_probe.add_argument("--private-cidr", action="append", default=[], help="administrator-approved private/WireGuard CIDR the probe may reach (repeatable; not stored)")
    endpoint_sub.add_parser("list", help="list imported endpoint manifest intent only")
    endpoint_show = endpoint_sub.add_parser("show", help="show one imported manifest and observation metadata")
    endpoint_show.add_argument("--manifest-id", required=True, help="id of the imported manifest to show")
    completion_cli = sub.add_parser("completion", help="print a Tab-completion script for bash, zsh or fish",
                                    description="Print a script that completes forgecommand command names and options when you press Tab. "
                                                "Load it with `source <(forgecommand completion bash)` in bash, the same with zsh after compinit, or `forgecommand completion fish | source` in fish.")
    completion_cli.add_argument("shell", choices=("bash", "zsh", "fish"), help="the shell to print the script for: bash, zsh or fish")
    docs_cli = sub.add_parser("docs", help="the documents folder: load your own Markdown documents into the Docs page")
    docs_sub = docs_cli.add_subparsers(dest="docs_command", required=True)
    docs_sub.add_parser("sync", help="load every Markdown file in the documents folder (<state directory>/docs) into the Docs page; a file with problems is not loaded and the rest are")
    docs_add = docs_sub.add_parser("add", help="add one Markdown file to the Docs page under the same rules as a sync (an existing document of yours is updated)")
    docs_add.add_argument("file", help="the Markdown file to add")
    docs_add.add_argument("--path", default=None, help="the document's path on the Docs page, such as notes/setup.md (default: the file's own name)")
    docs_remove = docs_sub.add_parser("remove", help="remove one document from the Docs page (its author or an administrator); its history is kept and a sync does not show it again while its file is unchanged")
    docs_remove.add_argument("document_id", help="the document's name as the Docs page shows it")
    machine = sub.add_parser("machine", aliases=["machines"], help="describe machines and see why each is or is not ready for work")
    machine_sub = machine.add_subparsers(dest="machine_command", required=True)
    machine_validate = machine_sub.add_parser("validate", help="validate a MachineManifest without database or network access")
    machine_validate.add_argument("--manifest", required=True)
    machine_import = machine_sub.add_parser("import", help="append one MachineManifest; this grants no work and contacts nothing")
    machine_import.add_argument("--manifest", required=True); machine_import.add_argument("--actor", required=True); machine_import.add_argument("--reason", required=True)
    machine_reactivate = machine_sub.add_parser("reactivate", help="make a previously imported manifest version the one in force again (audited roll-back; a newer import supersedes it)")
    machine_reactivate.add_argument("--machine-id", required=True); machine_reactivate.add_argument("--manifest-digest", required=True, help="digest of the previously imported manifest version to put back in force")
    machine_reactivate.add_argument("--actor", required=True); machine_reactivate.add_argument("--reason", required=True)
    machine_sub.add_parser("list", help="list the local machine and imported machines (read-only)")
    machine_show = machine_sub.add_parser("show", help="show one machine's manifest and readiness observations (read-only)")
    machine_show.add_argument("--machine-id", required=True)
    machine_readiness = machine_sub.add_parser("readiness", help="explain in plain language whether a machine can accept work (read-only)")
    machine_readiness.add_argument("--machine-id", required=True)
    machine_readiness.add_argument("--json", action="store_true", help="print the structured report instead of text")
    machine_abandon = machine_sub.add_parser("abandon", help="declare a remote machine permanently lost: release its held capacity and hand its work to a human")
    machine_abandon.add_argument("--machine-id", required=True); machine_abandon.add_argument("--actor", required=True); machine_abandon.add_argument("--reason", required=True)
    # Stage 18a (D-037, D-043, D-044): machines that connect out to the controller.  A code is made by an administrator (the workstation user), a quarantined machine is approved or refused by an
    # administrator or an operator, and a machine is revoked by an administrator.
    machine_code = machine_sub.add_parser("code", help="one-time enrollment codes that let a machine join (administrator)")
    machine_code_sub = machine_code.add_subparsers(dest="machine_code_command", required=True)
    code_create = machine_code_sub.add_parser("create", help="make a one-time code for a machine; it is shown once, works once and is valid for one hour unless you say otherwise")
    code_create.add_argument("--machine-id", required=True, help="the ID the machine will have (lower-case letters, digits and dashes, for example example-machine)")
    code_create.add_argument("--ttl", default="1h", help="how long the code stays valid, for example 30m, 1h or 1d (default 1h)")
    machine_code_sub.add_parser("list", help="list the enrollment codes: used, unused, revoked and expired (the secrets are never shown)")
    code_revoke = machine_code_sub.add_parser("revoke", help="make an unused enrollment code stop working")
    code_revoke.add_argument("--token", required=True, help="the six-character token shown by `machine code list`")
    code_revoke.add_argument("--reason", default="revoked at the workstation")
    machine_sub.add_parser("pending", help="list the machines that enrolled and are waiting for approval, with their self-test results and reported models")
    machine_approve = machine_sub.add_parser("approve", help="approve a quarantined machine (an administrator or an operator); it still has to pass its test job before it gets work")
    machine_approve.add_argument("--machine-id", required=True)
    machine_approve.add_argument("--trust-zone", choices=["managed", "restricted", "untrusted"], required=True,
                                 help="managed machines are also given a request's documents (an administrator may choose it); restricted ones work without them; untrusted is only for a Kubernetes "
                                      "cluster whose pods cannot have their own user namespace (a lower trust level; an administrator only; no documents)")
    machine_approve.add_argument("--repository", action="append", default=[], required=True, help="a repository ID the machine may work on (repeat for each)")
    machine_approve.add_argument("--concurrency", type=int, required=True, help="how many steps it may run at once (1 to 64)")
    machine_approve.add_argument("--network-zone", choices=["loopback", "private-lan", "vpn-overlay", "public-internet"], default="private-lan", help="where the machine is on the network (default private-lan)")
    machine_approve.add_argument("--actor", required=True); machine_approve.add_argument("--reason", required=True)
    machine_refuse = machine_sub.add_parser("refuse", help="refuse a quarantined machine; its certificate stops working at once")
    machine_refuse.add_argument("--machine-id", required=True); machine_refuse.add_argument("--actor", required=True); machine_refuse.add_argument("--reason", required=True)
    machine_revoke = machine_sub.add_parser("revoke", help="take a machine's access away at once (administrator); its running steps are asked to stop")
    machine_revoke.add_argument("--machine-id", required=True); machine_revoke.add_argument("--actor", required=True); machine_revoke.add_argument("--reason", required=True)
    machine_forget = machine_sub.add_parser("forget-projects", help="ask one machine to forget the project copies it keeps for later jobs (administrator); the controller stops using them at once",
                                            formatter_class=argparse.RawDescriptionHelpFormatter,
                                            description="Ask one machine to delete the project copies it keeps for later jobs. The controller stops using those copies at once (the next job is sent in full); the machine deletes "
                                                        "them and says what it still holds in its next report. Nothing else on the machine is touched.\n\nExamples:\n"
                                                        "  forgecommand machines forget-projects workstation-2 --all\n"
                                                        "  forgecommand machines forget-projects workstation-2 --repository repo-a --repository repo-b")
    machine_forget.add_argument("machine", help="the machine's id, as `forgecommand machine pending` or the Machines page shows it")
    machine_forget_which = machine_forget.add_mutually_exclusive_group(required=True)
    machine_forget_which.add_argument("--all", action="store_true", help="forget the copies of every project")
    machine_forget_which.add_argument("--repository", action="append", default=[], metavar="ID", help="forget the copy of this repository (repeat for each)")
    machine_clear_skills = machine_sub.add_parser("clear-skills-flag", help="let a machine receive skills again after two skill mismatches in a row set its flag (administrator)",
                                                  formatter_class=argparse.RawDescriptionHelpFormatter,
                                                  description="Clear the skills flag of one machine. Two steps in a row that stopped because the machine could not place the skills it was sent set the flag, and "
                                                              "while it is set no skills are sent to that machine. A reason is required; it is recorded with who cleared the flag.\n\nExample:\n"
                                                              "  forgecommand machines clear-skills-flag workstation-2 --reason \"skills folder repaired\"")
    machine_clear_skills.add_argument("machine", help="the machine's id, as `forgecommand machine pending` or the Machines page shows it")
    machine_clear_skills.add_argument("--reason", required=True, help="why the flag may be cleared (at most 300 characters)")
    machine_clear_folders = machine_sub.add_parser("clear-folders-flag", help="let a machine receive shared-folder copies again after two folder mismatches in a row set its flag (administrator)",
                                                   formatter_class=argparse.RawDescriptionHelpFormatter,
                                                   description="Clear the folders flag of one machine. The flag is set when two steps in a row stop because a shared-folder copy sent to the "
                                                               "machine did not match its manifest. While it is set, no copies of shared folders go to that machine. A reason is required, "
                                                               "and it is recorded with who cleared the flag.\n\nExample:\n"
                                                               "  forgecommand machines clear-folders-flag machine-2 --reason \"disk checked and replaced\"")
    machine_clear_folders.add_argument("machine", help="the machine's id, as `forgecommand machine pending` or the Machines page shows it")
    machine_clear_folders.add_argument("--reason", required=True, help="why the flag may be cleared (at most 300 characters)")
    from .enrollment import DEFAULT_TELEMETRY_GRANT_DAYS, MAX_TELEMETRY_GRANT_DAYS
    machine_tgrant =machine_sub.add_parser("telemetry-grant", help="let the controller read one machine's operating-system telemetry for one endpoint (administrator, interactive terminal); it is not an approval and the machine still gets no work")
    machine_tgrant.add_argument("--machine-id", required=True); machine_tgrant.add_argument("--endpoint", required=True, help="the endpoint on that machine whose telemetry may be read")
    machine_tgrant.add_argument("--expires-days", type=int, default=DEFAULT_TELEMETRY_GRANT_DAYS, help=f"how long the grant lasts (default {DEFAULT_TELEMETRY_GRANT_DAYS} days)")
    machine_tgrant.add_argument("--actor", required=True); machine_tgrant.add_argument("--reason", required=True)
    machine_trevoke = machine_sub.add_parser("telemetry-revoke", help="end a machine's telemetry grant at once (administrator, interactive terminal); the machine itself is untouched")
    machine_trevoke.add_argument("--machine-id", required=True); machine_trevoke.add_argument("--actor", required=True); machine_trevoke.add_argument("--reason", required=True)
    from . import service_cli
    service_cli.add_parser(machine_sub)      # Stage 18c (D-046): the model services declared restartable on a remote machine
    policy_cmd = sub.add_parser("policy", help="show or explain the effective policy; change it (set, import, export, history) at the workstation. The controller holds the policies and the retry rules; the files in config/ are for first setup and import")
    policy_sub = policy_cmd.add_subparsers(dest="policy_command", required=True)
    policy_show = policy_sub.add_parser("show", help="list policy profiles and operating profiles, or show one composed effective policy")
    policy_show.add_argument("--profile", help="policy profile ID to compose and show")
    policy_explain = policy_sub.add_parser("explain", help="explain, in plain language, which rule of a repository's effective policy came from which layer")
    policy_explain.add_argument("--repository", required=True, help="repository ID from the repository registry")
    from . import policy_cli
    policy_cli.add_policy_parsers(policy_sub, _yes_flag)
    policy_cli.add_parsers(sub, _yes_flag)
    capacity_cmd = sub.add_parser("capacity", help="capacity pools")
    capacity_sub = capacity_cmd.add_subparsers(dest="capacity_command", required=True)
    capacity_sub.add_parser("show", help="show capacity pool usage derived from active claims (read-only)")
    result_cmd = sub.add_parser("result", help="transfer a finished remote result into quarantine, or show its transfer history")
    result_sub = result_cmd.add_subparsers(dest="result_command", required=True)
    result_transfer = result_sub.add_parser("transfer", help="authorize and perform one remote result transfer through the installed adapter; accepts nothing")
    result_transfer.add_argument("--attempt-id", required=True, help="id of the attempt whose finished remote result is transferred");result_transfer.add_argument("--actor", required=True); result_transfer.add_argument("--reason", required=True)
    result_show = result_sub.add_parser("show", help="show the transfer state and history of one attempt (read-only)")
    result_show.add_argument("--attempt-id", required=True, help="id of the attempt whose transfer history is shown")
    benchmark = sub.add_parser("benchmark", help="record non-activating deterministic benchmark evidence")
    benchmark_sub = benchmark.add_subparsers(dest="benchmark_command", required=True)
    benchmark_sub.add_parser("packs", help="show packaged deterministic benchmark packs")
    target = benchmark_sub.add_parser("target", help="validate or import exact benchmark targets")
    target_sub = target.add_subparsers(dest="benchmark_target_command", required=True)
    target_validate = target_sub.add_parser("validate", help="validate one benchmark target file without database or network access"); target_validate.add_argument("--input", required=True, help=_BENCH_TARGET_FILE_HELP)
    target_import = target_sub.add_parser("import", help="record one exact benchmark target (append-only)"); target_import.add_argument("--input", required=True, help=_BENCH_TARGET_FILE_HELP); target_import.add_argument("--actor", required=True); target_import.add_argument("--reason", required=True)
    plan_benchmark = benchmark_sub.add_parser("plan", help="derive a benchmark run plan for one target; prints the plan digest"); plan_benchmark.add_argument("--target-id", required=True, help="id of a benchmark target recorded with `benchmark target import`"); plan_benchmark.add_argument("--run-id", required=True, help="id to give this run; the plan digest covers it")
    run_benchmark = benchmark_sub.add_parser("run", help="record one confirmed benchmark run from its plan"); run_benchmark.add_argument("--plan", required=True); run_benchmark.add_argument("--confirm", required=True); run_benchmark.add_argument("--actor", required=True); run_benchmark.add_argument("--reason", required=True)
    def _audit_args(item: argparse.ArgumentParser) -> None:
        item.add_argument("--actor", required=True); item.add_argument("--reason", required=True)
    h_subject = benchmark_sub.add_parser("subject", help="record one registered adapter profile as a benchmark subject")
    h_subject.add_argument("--subject-id", required=True, help="id to give this benchmark subject"); h_subject.add_argument("--type", choices=["assistant", "runtime"], default="assistant")
    h_subject.add_argument("--adapter-id", required=True, help="id of the registered adapter profile being measured"); h_subject.add_argument("--version", required=True, help="adapter profile version label recorded with the subject"); h_subject.add_argument("--machine-id", default="local")
    h_subject.add_argument("--target-id", help="optional existing benchmark target"); _audit_args(h_subject)
    h_task_set = benchmark_sub.add_parser("task-set", help="record a TaskBrief digest list with its scorer")
    h_task_set.add_argument("--task-set-id", required=True, help="id to give this task set"); h_task_set.add_argument("--task-digest", action="append", required=True, help="repeat for each TaskBrief digest")
    h_task_set.add_argument("--scorer-id", required=True, help="id of the scorer that grades trials on this task set"); h_task_set.add_argument("--scorer-version", required=True, help="version label of that scorer"); _audit_args(h_task_set)
    h_trial = benchmark_sub.add_parser("trial", help="record one trial from a completed attempt or from explicit fixture values")
    h_trial.add_argument("--trial-id", required=True, help="id to give this trial"); h_trial.add_argument("--subject-id", required=True, help=_BENCH_SUBJECT_ID_HELP); h_trial.add_argument("--task-set-id", required=True, help=_BENCH_TASK_SET_ID_HELP)
    h_trial.add_argument("--task-digest", required=True, help="64-character SHA-256 digest of one TaskBrief listed in the task set"); h_trial.add_argument("--run-id", required=True, help=_BENCH_RUN_ID_HELP)
    h_trial.add_argument("--attempt-id", help="derive outcome, acceptance, wall clock, retries, failure class and review data from this completed attempt")
    h_trial.add_argument("--outcome", choices=["SUCCESS", "FAILURE", "CANCELED", "UNKNOWN"], help="fixture trials only")
    h_trial.add_argument("--accepted", choices=["yes", "no"], help="omit when acceptance is unknown"); h_trial.add_argument("--wall-clock-ms", type=int, help="elapsed time of the trial in milliseconds (whole number, fixture trials)"); h_trial.add_argument("--retries", type=int, help="number of retries the trial needed (whole number, fixture trials)")
    h_trial.add_argument("--failure-class", help="failure class name for a failed fixture trial, up to 128 characters"); h_trial.add_argument("--review-decision-id", help="id of the review decision to record with this trial")
    h_trial.add_argument("--usage-observation-id", help="copy tokens, cost and memory from an adapter usage observation")
    h_trial.add_argument("--input-tokens", type=int, help="measured input token count (whole number)"); h_trial.add_argument("--output-tokens", type=int, help="measured output token count (whole number)")
    h_trial.add_argument("--cost-minor", type=int, help="measured cost in minor currency units, such as cents; needs --currency"); h_trial.add_argument("--currency", help="three-letter upper-case currency code for --cost-minor")
    h_trial.add_argument("--memory-bytes", type=int, help="measured memory use in bytes (whole number)"); h_trial.add_argument("--usage-source-note", help="where explicit measurements came from"); _audit_args(h_trial)
    h_annotate = benchmark_sub.add_parser("annotate", help="append human rework observed after a trial")
    h_annotate.add_argument("--annotation-id", required=True, help="id to give this annotation"); h_annotate.add_argument("--trial-id", required=True, help=_BENCH_TRIAL_ID_HELP)
    h_annotate.add_argument("--rework", choices=["yes", "no"], required=True); h_annotate.add_argument("--minutes", type=int, help="minutes of rework spent (whole number; only with --rework yes)"); h_annotate.add_argument("--note", help="free-text note about the rework, up to 2048 characters"); _audit_args(h_annotate)
    h_compare = benchmark_sub.add_parser("compare", help="compare subjects measured on the identical task set and scorer (read-only)")
    h_compare.add_argument("--subject-id", action="append", required=True, help=_BENCH_SUBJECT_ID_HELP + "; repeat for each subject to compare"); h_compare.add_argument("--task-set-id", help=_BENCH_TASK_SET_ID_HELP + "; limits the comparison to that task set")
    benchmark_status = benchmark_sub.add_parser("status", help="show the recorded status of one benchmark run (read-only)"); benchmark_status.add_argument("--run-id", required=True, help=_BENCH_RUN_ID_HELP)
    benchmark_show = benchmark_sub.add_parser("show", help="show one benchmark run's status and recommendations (read-only)"); benchmark_show.add_argument("--run-id", required=True, help=_BENCH_RUN_ID_HELP)
    benchmark_recommend = benchmark_sub.add_parser("recommend", help="show the recommendations recorded for one benchmark run (read-only; advisory, grants nothing)"); benchmark_recommend.add_argument("--run-id", required=True, help=_BENCH_RUN_ID_HELP)
    model = sub.add_parser("model", help="follow a model-server change: observe it, record it, requalify, activate, roll back (the servers themselves are never touched)")
    model_sub = model.add_subparsers(dest="model_command", required=True)
    model_observe = model_sub.add_parser("observe", help="show the identity the running server really has next to the recorded one (read-only; exit 0 only when identical)")
    model_observe.add_argument("--endpoint", required=True); model_observe.add_argument("--model", help="the model id to use when the server's catalog lists several")
    model_observe.add_argument("--build", help="the build name, for a harness that is a file (a container's build is read from its image reference)")
    model_observe.add_argument("--harness-container", help="the container that runs the model server, when the endpoint declares no harness source (read-only)")
    model_observe.add_argument("--engine", choices=["docker", "podman"], help="the container engine for --harness-container")
    model_observe.add_argument("--harness-file", help="a file whose bytes identify the model server program, when the endpoint declares no harness source")
    model_observe.add_argument("--config-file", action="append", help="a configuration file the model server reads, when the endpoint declares no configuration source (repeat; only digests are shown)")
    model_observe.add_argument("--replace-sources", action="store_true", help="use the source flags instead of the endpoint's declared sources for this check (shows each old -> new; read-only)")
    model_change = model_sub.add_parser("change", help="guided: observe, plan, back up and update the endpoint entry, import the next Fleet version, requalify, then ask before activating")
    model_change.add_argument("--endpoint", help="the endpoint whose model server changed")
    model_change.add_argument("--resume", metavar="PLAN_ID", help="continue an interrupted change from its journal")
    model_change.add_argument("--actor", required=True); model_change.add_argument("--reason", required=True)
    model_change.add_argument("--harness-container", help="the container that runs the model server"); model_change.add_argument("--engine", choices=["docker", "podman"], help="the container engine for --harness-container")
    model_change.add_argument("--harness-file", help="a file whose bytes identify the model server program (needs --build)"); model_change.add_argument("--build", help="the build name for --harness-file")
    model_change.add_argument("--config-file", action="append", help="a configuration file the model server reads (repeat for more; only digests are kept)")
    model_change.add_argument("--model", help="the model id to use when the server's catalog lists several"); model_change.add_argument("--fleet-id", help="id for the next Fleet version (default: the suggested next id)")
    model_change.add_argument("--service-unit", help="the systemd unit serving the endpoint, for the requalification's restart telemetry"); model_change.add_argument("--system-service", action="store_true", help="the unit is a system unit")
    model_change.add_argument("--telemetry-machine", help="read the restart telemetry from a service on this enrolled machine (with --machine-service; not with --service-unit)"); model_change.add_argument("--machine-service", help="the service on --telemetry-machine")
    model_change.add_argument("--replace-sources", action="store_true", help="the source flags replace the endpoint's declared identity sources (shows each old -> new; if the server is unchanged only the sources are recorded)")
    model_change.add_argument("--plan-only", action="store_true", help="write the plan and print its digest and the `model apply` command; change nothing")
    model_apply = model_sub.add_parser("apply", help="non-interactive: apply a written plan (backup, configuration update, Fleet import); never activates")
    model_apply.add_argument("--plan", required=True); model_apply.add_argument("--confirm", required=True, help="the plan digest"); model_apply.add_argument("--actor", required=True); model_apply.add_argument("--reason", required=True)
    model_rollback = model_sub.add_parser("rollback", help="restore the previous endpoint configuration and Fleet version once the server shows the previous identity again")
    model_rollback.add_argument("--endpoint", required=True); model_rollback.add_argument("--actor", required=True); model_rollback.add_argument("--reason", required=True)
    model_rollback.add_argument("--service-unit", help="only when the previous qualification must be redone"); model_rollback.add_argument("--system-service", action="store_true", help="the unit is a system unit (default: a user unit)")
    model_rollback.add_argument("--telemetry-machine", help="read the restart telemetry from a service on this enrolled machine (with --machine-service; not with --service-unit)"); model_rollback.add_argument("--machine-service", help="the service on --telemetry-machine")
    model_restore = model_sub.add_parser("restore-guide", help="after a model change that was not activated or has to be undone: show the steps to put the model server back, from what was recorded (read-only)")
    model_restore.add_argument("--endpoint", required=True)
    model_history = model_sub.add_parser("history", help="list the applied model changes and rollbacks from the audit trail (read-only)")
    model_history.add_argument("--endpoint")
    fleet = sub.add_parser("fleet", help="import and logically activate immutable fleet manifests")
    fleet_sub = fleet.add_subparsers(dest="fleet_command", required=True)
    fleet_import = fleet_sub.add_parser("import", help="append one canonical FleetManifest JSON")
    fleet_import.add_argument("--manifest", required=True); fleet_import.add_argument("--actor", required=True); fleet_import.add_argument("--reason", required=True)
    fleet_plan = fleet_sub.add_parser("plan-activate", help="derive a digest-bound logical activation plan")
    fleet_plan.add_argument("--fleet-id", help=_FLEET_ID_HELP); fleet_plan.add_argument("--manifest-digest", help="a specific manifest version of the Fleet (default: the newest)"); fleet_plan.add_argument("--qualification-snapshot", help="canonical JSON file listing the qualification records to bind to the plan (default: none)"); fleet_plan.add_argument("--confirm-id", action="append", default=[], help="ID of a confirmation the activation will need (repeat once per required confirmation)")
    fleet_activate = fleet_sub.add_parser("activate", help="append one confirmed logical activation")
    fleet_activate.add_argument("--event-id", required=True, help=_FLEET_EVENT_HELP); fleet_activate.add_argument("--plan", required=True); fleet_activate.add_argument("--confirm"); fleet_activate.add_argument("--actor", required=True); fleet_activate.add_argument("--reason", required=True)
    fleet_confirm = fleet_sub.add_parser("confirm-activation", help="record one plan-bound Fleet activation confirmation")
    fleet_confirm.add_argument("--confirmation-id", required=True, help="ID you choose for this confirmation; pass it to `fleet plan-activate` as --confirm-id")
    fleet_confirm.add_argument("--confirmation-type", choices=["FLEET_ACTIVATION", "PROFILE_CHANGE", "LAN_HTTP_DATA_BOUNDARY"], required=True)
    fleet_confirm.add_argument("--plan", required=True, help="canonical activation plan JSON")
    fleet_confirm.add_argument("--expires-at", required=True, help="when the confirmation ends, a timestamp with a time zone (2026-12-31T00:00:00Z); it must be in the future")
    fleet_confirm.add_argument("--actor", required=True)
    fleet_confirm.add_argument("--reason", required=True)
    fleet_release = fleet_sub.add_parser("release-hold", help="release the hold on a model server's endpoint, only after a fresh observation of the server matches the active Fleet")
    fleet_release.add_argument("endpoint_id", help="the id of the held inference endpoint")
    fleet_release.add_argument("--plan", action="store_true", help="show what would be released and the digest that binds it, and change nothing")
    fleet_release.add_argument("--confirm", metavar="DIGEST", help="the digest printed by --plan (needed when there is no terminal to answer yes)")
    fleet_prepare = fleet_sub.add_parser("prepare-change", help="hold a model server's endpoint so no new work is sent to it while you change its model (running work is not stopped)")
    fleet_prepare.add_argument("endpoint_id", help="the id of an inference endpoint of the active Fleet")
    fleet_prepare.add_argument("--plan", action="store_true", help="show what would be held and the digest that binds it, and change nothing")
    fleet_prepare.add_argument("--confirm", metavar="DIGEST", help="the digest printed by --plan (needed when there is no terminal to answer yes)")
    fleet_deactivate = fleet_sub.add_parser("deactivate", help="append one logical deactivation")
    fleet_deactivate.add_argument("--event-id", required=True, help=_FLEET_EVENT_HELP); fleet_deactivate.add_argument("--fleet-id", required=True, help="ID of the ACTIVE Fleet to deactivate (see `forgecommand fleet list`)"); fleet_deactivate.add_argument("--actor", required=True); fleet_deactivate.add_argument("--reason", required=True)
    fleet_status = fleet_sub.add_parser("status", help="derive fleet and per-capability-role availability")
    fleet_status.add_argument("--fleet-id", help=_FLEET_ID_HELP)
    fleet_status.add_argument("--manifest-digest", help="a specific manifest version of the Fleet (default: the activated version while the Fleet is ACTIVE, else the newest)")
    fleet_sub.add_parser("list", help="list the imported Fleets once each, with their version count, and show which one is ACTIVE (read-only)")
    fleet_check = fleet_sub.add_parser("check-id", help="say whether a Fleet id can be used (an id is taken only while that Fleet is ACTIVE) and suggest the next free one (read-only)")
    fleet_check.add_argument("fleet_id", metavar="ID", help="the Fleet id to check")
    fleet_draft = fleet_sub.add_parser("draft", help="print a canonical FleetManifest drafted from the configured endpoints (read-only; import it with `fleet import`)")
    fleet_draft.add_argument("--fleet-id", required=True, help="ID to give the drafted Fleet (`fleet check-id` says whether it is free)"); fleet_draft.add_argument("--deployment-profile-id", required=True, help="ID you choose for the deployment profile written into the manifest")
    fleet_draft.add_argument("--endpoint", action="append", required=True, help="a configured endpoint id (repeat for more than one)")
    fleet_draft.add_argument("--max-latency-ms", type=int, default=120000, help="longest completion latency, in milliseconds, the health policy allows (default %(default)s)"); fleet_draft.add_argument("--max-restarts", type=int, default=0, help="most model-server restarts the health policy allows (default %(default)s)")
    fleet_draft.add_argument("--max-swap-delta-bytes", type=int, default=268435456, help="most swap growth, in bytes, the health policy allows (default %(default)s)")
    from .qualification_suite import DRAFT_TIME_LIMITS
    for _flag, _key in (("--completion-seconds", "completion_seconds"), ("--answer-case-seconds", "answer_case_seconds"), ("--job-case-seconds", "job_case_seconds"), ("--worker-case-seconds", "worker_case_seconds")):
        fleet_draft.add_argument(_flag, type=int, default=DRAFT_TIME_LIMITS[_key], help=f"seconds the Fleet allows for the {_key[:-8].replace('_', ' ')} wait of a qualification run (whole seconds, 10 to 86400, which is 24 hours; default %(default)s); a drafted Fleet version keeps it fixed")
    qualification = sub.add_parser("qualification", help="record immutable qualification lifecycle evidence")
    qualification_sub = qualification.add_subparsers(dest="qualification_command", required=True)
    qualification_record = qualification_sub.add_parser("record", help="append one exact-bound QualificationRecord")
    qualification_record.add_argument("--record", required=True, help="the QualificationRecord JSON file to append");qualification_record.add_argument("--actor", required=True); qualification_record.add_argument("--reason", required=True)
    qualification_supersede = qualification_sub.add_parser("supersede", help="atomically append replacement record and supersession")
    qualification_supersede.add_argument("--record", required=True, help="the replacement QualificationRecord JSON file"); qualification_supersede.add_argument("--event", required=True, help="the supersession event JSON file that retires the old record");qualification_supersede.add_argument("--actor", required=True); qualification_supersede.add_argument("--reason", required=True)
    qualification_revoke = qualification_sub.add_parser("revoke", help="append a qualification revoke event")
    qualification_revoke.add_argument("--event", required=True, help="the revoke event JSON file to append");qualification_revoke.add_argument("--actor", required=True); qualification_revoke.add_argument("--reason", required=True)
    qualification_status = qualification_sub.add_parser("status", help="derive one qualification's current availability")
    qualification_status.add_argument("--record-id", required=True, help="the id of the qualification record to check");qualification_status.add_argument("--fleet-id", help=_FLEET_ID_HELP)
    qualification_list = qualification_sub.add_parser("list", help="list the qualification records bound to one Fleet manifest version, each with its current availability (read-only)")
    qualification_list.add_argument("--fleet-id", help=_FLEET_ID_HELP); qualification_list.add_argument("--manifest-digest", help="a specific manifest version of the Fleet (default: the newest)")
    qualification_run = qualification_sub.add_parser("run", help="run the built-in QUICK suite against one endpoint, record the result and plan (never confirm or activate) the Fleet activation")
    qualification_run.add_argument("--endpoint", required=True); qualification_run.add_argument("--fleet-id", help=_FLEET_ID_HELP)
    qualification_run.add_argument("--kind", default="QUICK", help="the kind of record to write; only QUICK is accepted, the kind this suite checks (default %(default)s)")
    qualification_run.add_argument("--ttl-days", type=int, default=30, help="days the result is trusted, 1 to 365 (default %(default)s)")
    run_unit = qualification_run.add_mutually_exclusive_group()
    run_unit.add_argument("--service-unit", help="the systemd unit serving the endpoint on this machine; its restarts are the restart telemetry (give this, or --telemetry-machine and --machine-service for a model server on another machine)")
    run_unit.add_argument("--telemetry-machine", help="the enrolled machine that serves the endpoint (use with --machine-service; needs a telemetry grant from `machine telemetry-grant`)")
    qualification_run.add_argument("--machine-service", help="the service on that machine (use with --telemetry-machine)")
    qualification_run.add_argument("--container", help="the container that the --service-unit unit runs in the foreground; its own memory is then what the health rule judges (only with --service-unit)")
    qualification_run.add_argument("--system-service", action="store_true", help="the unit is a system unit (default: a user unit)")
    qualification_run.add_argument("--roles", nargs="+", help="qualify only these roles, whether or not they already passed (default: every configured role the Fleet manifest requires that does not already hold a passing, still valid qualification for this Fleet version)")
    qualification_run.add_argument("--progress-lines", action="store_true", help="print one plain line per test case on the error stream as it starts and finishes, even when this is not a terminal "
                                   "(for example when another program runs this command and shows its output); the result on standard output is unchanged, and --json or FORGECOMMAND_OUTPUT=json still turns the lines off")
    qualification_run.add_argument("--all-roles", action="store_true", help="run every role again, including roles that already hold a passing, still valid qualification (without it, those roles are kept and only the others run)")
    qualification_run.add_argument("--activate", action="store_true", help="when the run passes every role the Fleet requires, summarize it and ask `Activate Fleet <id> now? [y/N]`; on yes confirm and activate in this process (interactive terminal only; activating does not pause or resume the controller)")
    qualification_run.add_argument("--actor", required=True); qualification_run.add_argument("--reason", required=True)
    qualification_requalify = qualification_sub.add_parser("requalify-fleet", help="requalify every model of the active Fleet one at a time (new work is paused, running work is never stopped), then ask `Activate Fleet <id> now? [y/N]` (interactive terminal only)")
    qualification_requalify.add_argument("--actor", required=True); qualification_requalify.add_argument("--reason", required=True)
    qualification_requalify.add_argument("--no-activate", action="store_true", help="run the same requalification but stop when every model has passed, without asking and without canceling: the job waits for a person "
                                         "(`forgecommand agent-tool activate JOB_ID` at a terminal, or Activate on the Fleet and qualification card); works without a terminal")
    qualification_sub.add_parser("requalify-status", help="show whether one requalification can renew the Fleet's qualification and the current or newest requalification job, as the dashboard shows them (read-only; changes nothing)")
    qualification_sub.add_parser("build-identity", help="print this controller's build identity (read-only); bind it as controller_build in a new QualificationRecord")
    override = sub.add_parser("override", help="plan and record capability-ID-only logical overrides")
    override_sub = override.add_subparsers(dest="override_command", required=True)
    override_plan = override_sub.add_parser("plan", help="derive a controller-owned task capability override plan")
    override_plan.add_argument("--task-id", required=True); override_plan.add_argument("--fleet-id", required=True, help=_OVERRIDE_FLEET_HELP); override_plan.add_argument("--requested-capability-id", required=True, help=_OVERRIDE_REQUESTED_HELP); override_plan.add_argument("--selected-capability-id", required=True, help=_OVERRIDE_SELECTED_HELP)
    override_set = override_sub.add_parser("set", help="append one exact task-scoped logical override")
    override_set.add_argument("--event-id", required=True, help=_OVERRIDE_EVENT_HELP); override_set.add_argument("--task-id", required=True); override_set.add_argument("--fleet-id", required=True, help=_OVERRIDE_FLEET_HELP); override_set.add_argument("--requested-capability-id", required=True, help=_OVERRIDE_REQUESTED_HELP); override_set.add_argument("--selected-capability-id", required=True, help=_OVERRIDE_SELECTED_HELP); override_set.add_argument("--plan", required=True); override_set.add_argument("--actor", required=True); override_set.add_argument("--reason", required=True)
    override_clear = override_sub.add_parser("clear", help="append an override clear event")
    override_clear.add_argument("--event-id", required=True, help=_OVERRIDE_EVENT_HELP); override_clear.add_argument("--task-id", required=True); override_clear.add_argument("--fleet-id", required=True, help=_OVERRIDE_FLEET_HELP); override_clear.add_argument("--requested-capability-id", required=True, help=_OVERRIDE_REQUESTED_HELP); override_clear.add_argument("--selected-capability-id", help="capability ID the override selected; if given, it must match the override being cleared"); override_clear.add_argument("--actor", required=True); override_clear.add_argument("--reason", required=True)
    override_resolve = override_sub.add_parser("resolve", help="derive an override; it is never dispatch-effective")
    override_resolve.add_argument("--task-id", required=True); override_resolve.add_argument("--fleet-id", required=True, help=_OVERRIDE_FLEET_HELP); override_resolve.add_argument("--requested-capability-id", required=True, help=_OVERRIDE_REQUESTED_HELP); override_resolve.add_argument("--selected-capability-id", help="capability ID the override selected (optional)")
    inspect = sub.add_parser(
        "inspect",
        help="read selected repository/config metadata without changing anything",
        description="Read selected Git and JSON metadata. No controller, database, network, service, or model calls are made.",
    )
    inspect.add_argument("--repository", required=True, help="path to the selected Git checkout")
    inspect.add_argument("--config", help="optional path to selected JSON configuration")
    environment = sub.add_parser("environment", help="inspect, preview, edit, and prepare a durable multi-repository environment")
    environment_sub = environment.add_subparsers(dest="environment_command", required=True)
    environment_sub.add_parser("authority", help="export the current controller-owned environment authority")
    environment_inspect = environment_sub.add_parser("inspect", help="read selected registered checkouts only")
    environment_inspect.add_argument("--directory", action="append", required=True, help="path of a registered checkout to read (repeat for each repository)")
    environment_inspect.add_argument("--registry", required=True, help=_ENV_REGISTRY_HELP); environment_inspect.add_argument("--policy", required=True, help=_ENV_POLICY_HELP)
    environment_preview = environment_sub.add_parser("preview", help="build a read-only editable EnvironmentSpec preview")
    environment_preview.add_argument("--inspection", required=True, help="inspection JSON file written by `environment inspect`"); environment_preview.add_argument("--policy", required=True, help=_ENV_POLICY_HELP)
    environment_preview.add_argument("--proposal", help="JSON file with editable values to start the preview from (default: the built-in starting values)")
    environment_edit = environment_sub.add_parser("edit", help="apply editable-only changes to a preview")
    environment_edit.add_argument("--preview", required=True, help=_ENV_PREVIEW_HELP); environment_edit.add_argument("--changes", required=True, help="JSON file with the editable changes to apply to the preview"); environment_edit.add_argument("--policy", required=True, help=_ENV_POLICY_HELP)
    environment_show = environment_sub.add_parser("show", help="validate and render one canonical environment preview")
    environment_show.add_argument("--preview", required=True, help=_ENV_PREVIEW_HELP)
    environment_confirm = environment_sub.add_parser("confirm", help="reinspect and atomically prepare one durable environment saga")
    environment_confirm.add_argument("--preview", required=True, help=_ENV_PREVIEW_HELP); environment_confirm.add_argument("--registry", required=True, help=_ENV_REGISTRY_HELP); environment_confirm.add_argument("--policy", required=True, help=_ENV_POLICY_HELP)
    environment_confirm.add_argument("--confirm", required=True, help="exact preview payload SHA-256")
    environment_confirm.add_argument("--actor", required=True, help=ENVIRONMENT_ACTOR_HELP); environment_confirm.add_argument("--reason", required=True)
    environment_execute = environment_sub.add_parser("execute", help="atomically materialize queued-only environment execution evidence")
    environment_execute.add_argument("saga_id", help="id of the environment prepared by `environment confirm`");environment_execute.add_argument("--actor", required=True, help=ENVIRONMENT_ACTOR_HELP); environment_execute.add_argument("--reason", required=True)
    environment_advance = environment_sub.add_parser("advance", help="result-first reconcile and release eligible EnvironmentSpec DAG nodes")
    environment_advance.add_argument("execution_id", help=_ENV_EXECUTION_HELP);environment_advance.add_argument("--actor", default="controller", help=ENVIRONMENT_ACTOR_HELP); environment_advance.add_argument("--reason", default="environment advance")
    environment_withdraw = environment_sub.add_parser("withdraw", help="take back a start request the controller has not acted on yet; nothing is started")
    environment_withdraw.add_argument("execution_id", help=_ENV_EXECUTION_HELP)
    environment_withdraw.add_argument("--actor", required=True, help=ENVIRONMENT_ACTOR_HELP)
    environment_withdraw.add_argument("--reason", required=True, help="why the request is taken back (only its digest is recorded)")
    environment_status = environment_sub.add_parser("execution-status", help="read replayed immutable EnvironmentSpec DAG execution status")
    environment_status.add_argument("execution_id", help=_ENV_EXECUTION_HELP)
    environment_eligibility = environment_sub.add_parser("eligibility", help="read controller-owned non-launching EnvironmentSpec selection evidence")
    environment_eligibility.add_argument("execution_id", help=_ENV_EXECUTION_HELP); environment_eligibility.add_argument("node_id", help=_ENV_NODE_HELP)
    environment_publication_plan = environment_sub.add_parser("publication-plan", help="render a read-only local manual-publication plan")
    environment_publication_plan.add_argument("execution_id", help=_ENV_EXECUTION_HELP); environment_publication_plan.add_argument("node_id", help=_ENV_NODE_HELP); environment_publication_plan.add_argument("--remote",required=True,help="name of the git remote to publish to; it must be the repository's registered authoritative remote"); environment_publication_plan.add_argument("--ref",required=True,help="the ref on that remote to publish to (for example refs/heads/main)"); environment_publication_plan.add_argument("--expected-ref-sha",required=True,help="the commit SHA the remote ref has now, or ABSENT if it does not exist yet"); environment_publication_plan.add_argument("--actor",required=True,help=ENVIRONMENT_ACTOR_HELP)
    environment_approve_local = environment_sub.add_parser("approve-local", help="atomically record local manual-publication readiness")
    environment_approve_local.add_argument("--plan",required=True); environment_approve_local.add_argument("--confirm",required=True); environment_approve_local.add_argument("--actor",required=True,help=ENVIRONMENT_ACTOR_HELP); environment_approve_local.add_argument("--reason",required=True)
    publication = sub.add_parser("publication", help="read or record bounded manual-publication receipts")
    publication_sub = publication.add_subparsers(dest="publication_command",required=True)
    for name, summary in (("status", "show the recorded receipt state of one publication intent (read-only)"),
                          ("commands", "print the manual publication commands for one intent; the controller runs none of them")):
        item=publication_sub.add_parser(name, help=summary); item.add_argument("intent_id", help=_INTENT_ID_HELP)
    publish_cmd=publication_sub.add_parser("publish", help="guided: show the git commands to run yourself, then confirm once to record and verify the publication (needs a terminal)"); publish_cmd.add_argument("intent_id", help=_INTENT_ID_HELP)
    attest=publication_sub.add_parser("attest", help="record your attestation that one intent was published manually (submits an attest intent)"); attest.add_argument("intent_id", help=_INTENT_ID_HELP); attest.add_argument("--idempotency-key",required=True,help=_IDEMPOTENCY_KEY_HELP); attest.add_argument("--attestation-file",required=True,help="path of the attestation file you wrote (UTF-8 text, a regular file of up to 8192 bytes)"); attest.add_argument("--actor",required=True); attest.add_argument("--reason",required=True)
    verify=publication_sub.add_parser("verify", help="ask the controller to verify one recorded publication attestation (submits a verify intent)"); verify.add_argument("intent_id", help=_INTENT_ID_HELP); verify.add_argument("--idempotency-key",required=True,help=_IDEMPOTENCY_KEY_HELP); verify.add_argument("--actor",required=True); verify.add_argument("--reason",required=True)
    setup = sub.add_parser(
        "setup", help="inspect, preview, and apply bounded Workstation configuration",
        description="Strict inspect -> plan -> apply workflow. Inspection and planning never load the controller.",
    )
    setup_sub = setup.add_subparsers(dest="setup_command", required=True)
    setup_sub.add_parser("profile", help="print the canonical Workstation deployment profile")
    setup_inspect_parser = setup_sub.add_parser("inspect", help="read explicit local roots, Git facts, and endpoint TOML only",
        description="Reads the paths you name and writes an inspection for `setup plan`. When the service unit on disk is the one the last applied setup wrote, "
                    "listener settings you leave out are kept from that setup.")
    setup_inspect_parser.add_argument("--profile", help="canonical deployment profile JSON")
    setup_inspect_parser.add_argument("--repository-root", action="append", default=[], help="folder of a repository to read (repeat for each one)")
    setup_inspect_parser.add_argument("--endpoint-file", help="path of the endpoint TOML file to read")
    setup_inspect_parser.add_argument("--config-root", help="absolute path of the folder for the configuration files (default: the workstation's standard one)")
    setup_inspect_parser.add_argument("--state-root", help="absolute path of the controller state folder (default: the $XDG_STATE_HOME folder, else ~/.local/state, with a forgecommand folder inside)")
    setup_inspect_parser.add_argument("--launcher-path", help="absolute path of the launcher script (default: ~/.local/bin/forgecommand)")
    setup_inspect_parser.add_argument("--unit-path", help="absolute path of the systemd user unit file (default: forgecommand-workstation.service in the user unit folder)")
    setup_inspect_parser.add_argument("--git-executable", help="absolute path of the git program the service uses; default: the git found on PATH")
    setup_inspect_parser.add_argument("--omp-executable", help="absolute path of the OMP program workers launch; required before a plan that writes the configuration. "
                                      "Left out together with --omp-configuration-root, the program the controller configuration names is used for the service PATH, if it passes setup's checks")
    setup_inspect_parser.add_argument("--omp-configuration-root", help="absolute path of the worker OMP configuration directory; required before `setup plan`")
    api_choice = setup_inspect_parser.add_mutually_exclusive_group()
    api_choice.add_argument("--api-listen", metavar="127.0.0.1:PORT", help="enable the token-authenticated listener in the service unit; loopback only, a proxy on the private network sits in front of it")
    api_choice.add_argument("--no-api-listen", action="store_true", help="turn the authenticated listener off, even if the last applied setup had it on")
    setup_inspect_parser.add_argument("--no-worker-listen", action="store_true", help="turn the worker listener off, even if the last applied setup had it on (turn it on with `setup worker-listener`)")
    setup_inspect_parser.add_argument("--carry-recorded-listeners", action="store_true",
                                      help="when the service unit is missing, take the listener settings you leave out from setup's last applied record of it. "
                                           "This can turn a network listener on again. A record that was rolled back is never used")
    setup_inspect_parser.add_argument("--dashboard-port", type=int, metavar="PORT", help="the loopback port of the dashboard the service serves (default 8765, or the port kept from the last applied setup); a whole number from 1024 to 65535, not the port of the other listeners")
    setup_inspect_parser.add_argument("--api-allow-origin", action="append", default=[], metavar="ORIGIN", help="exact browser origin (scheme://host[:port]) allowed to call the authenticated listener (repeatable; needs that listener on; replaces the whole kept list)")
    setup_plan_parser = setup_sub.add_parser("plan", help="produce a deterministic, digest-bound setup plan")
    setup_plan_parser.add_argument("--inspection", required=True, help="canonical inspection JSON")
    setup_plan_parser.add_argument("--mode", choices=["CLEAN", "IMPORT", "REPAIR"], required=True, help="CLEAN needs no managed files yet, IMPORT needs a complete set, REPAIR needs at least one")
    setup_plan_parser.add_argument("--only", choices=["service"], help="plan only the launcher and systemd unit (requires --mode REPAIR); configuration files are neither read for replacement nor written")
    setup_apply_parser = setup_sub.add_parser("apply", help="apply exactly one confirmed setup plan")
    setup_apply_parser.add_argument("--plan", required=True, help="canonical setup plan JSON")
    setup_apply_parser.add_argument("--confirm", required=True, help="exact plan payload digest")
    setup_apply_parser.add_argument("--confirm-id", action="append", default=[], help="required plan confirmation ID; repeat exactly")
    setup_apply_parser.add_argument("--actor", help="a label only: the apply record names the operating-system account that owns the setup state")
    setup_wizard_parser = setup_sub.add_parser("wizard", help="guided setup, one step at a time; stop and continue later with --resume",
        description="Checks each setup step against the real state, offers retry, change the answer or exit when one fails, and keeps a resume "
                    "record (a cursor only: every step is checked again on resume). Never changes anything without your yes.")
    setup_wizard_parser.add_argument("--resume", action="store_true", help="continue an earlier run (every step is checked again)")
    setup_wizard_parser.add_argument("--answers", metavar="FILE", help="JSON file of answers and explicit confirmations, for a run with no prompts (not writable by others; never holds a key)")
    setup_wizard_parser.add_argument("--plain", action="store_true", help="plain text: no color or escape codes (also used for NO_COLOR, TERM=dumb and when output is not a terminal)")
    setup_wizard_parser.add_argument("--state-root", metavar="DIR", help="where the resume record is kept (default: the setup state directory)")
    setup_wizard_parser.add_argument("--pending-host-action", action="store_true", help="read only: print the one named host action the last run stopped for in the Kubernetes install (JSON), or none; runs no step")
    setup_wizard_parser.add_argument("--delete-data", action="store_true", help="with 'Reset' (choice R, offered when an earlier install is found): also print, after its own yes, the command that deletes the controller data folder; the wizard never runs it and never deletes data itself")
    setup_wizard_parser.add_argument("--start-over", action="store_true", help="forget where the wizard stopped (removes only its resume record and removes nothing that is installed), then exit")
    setup_kubernetes_parser = setup_sub.add_parser("kubernetes", help="guided install of ForgeCommand into a Kubernetes cluster, using your own kubectl and helm",
        description="Checks the cluster context, asks where the model server runs and how checks are isolated, pins the image, writes and shows the settings, then installs the Helm "
                    "release (or repairs this setup's own failed one). Your kubeconfig is never changed; nothing is pushed or signed in to.")
    setup_kubernetes_parser.add_argument("--kubeconfig", metavar="FILE", help="the kubeconfig file to use (default: kubectl's own)")
    setup_kubernetes_parser.add_argument("--context", metavar="NAME", help="the kubectl context to use (default: the current context)")
    setup_kubernetes_parser.add_argument("--namespace", metavar="NAME", help="the namespace to install into (default: asked, suggesting forgecommand)")
    setup_kubernetes_parser.add_argument("--chart", metavar="FOLDER_OR_TGZ", help="the Helm chart: a folder that holds Chart.yaml, or a packaged .tgz (default: the chart shipped with this package)")
    setup_kubernetes_parser.add_argument("--image-archive", metavar="FILE", help="an image archive (docker save, OCI layout) to load into a local kind cluster; needs --image-digest")
    setup_kubernetes_parser.add_argument("--image-digest", metavar="sha256:HEX", help="the digest the image archive must record (re-checked before it is loaded); needs --image-archive")
    setup_kubernetes_parser.add_argument("--image-reference", metavar="REPOSITORY", help="the image's repository name, no tag and no digest (default: forgecommand); with --image-archive")
    setup_kubernetes_parser.add_argument("--answers", metavar="FILE", help="JSON file of answers and explicit confirmations, for a run with no prompts (not writable by others)")
    setup_kubernetes_parser.add_argument("--resume", action="store_true", help="continue after the pod's wizard stopped for something on this machine: the host steps are checked again, the pod's request is carried out after your yes, then your terminal joins the wizard in the pod")
    setup_kubernetes_parser.add_argument("--plain", action="store_true", help="plain text: no color or escape codes")
    setup_kubernetes_parser.add_argument("--state-root", metavar="DIR", help="where values.yaml and the setup record are kept (default: the setup state directory)")
    kubernetes_sub = setup_kubernetes_parser.add_subparsers(dest="kubernetes_command", metavar="[restore]")
    kubernetes_restore_parser = kubernetes_sub.add_parser("restore", help="guided restore of a backup onto a new volume and a new release (stops the old controller, copies, installs, checks)",
        description="Runs the steps of the guide's Restore section, each shown first and each needing your yes: stop the old controller, create the new claim, plan the restore and check the backup's "
                    "database digest, run the restore Job (the old release is never upgraded), copy what a backup never holds, install the restored release, check it, then (separately) uninstall the old release. "
                    "The old volume is never changed or deleted and your kubeconfig is never changed. --resume checks every step again and continues at the first one not done.")
    kubernetes_restore_parser.add_argument("--namespace", metavar="NAME", required=True, help="the namespace the old release is in")
    kubernetes_restore_parser.add_argument("--release", metavar="NAME", default="forgecommand", help="the old release (default: forgecommand); its pod is NAME-0 and its state claim state-NAME-0")
    kubernetes_restore_parser.add_argument("--new-release", metavar="NAME", help="the restored release (default: RELEASE-restored); its state claim is state-NAME-0")
    kubernetes_restore_parser.add_argument("--backup-path", metavar="FOLDER", required=True, help="the backup's folder inside the old volume, for example .runtime/backups/forgecommand-backup-...")
    kubernetes_restore_parser.add_argument("--expected-sha256", metavar="HEX", required=True, help="the manifest SHA-256 (proves every file) or the database SHA-256 (proves the database only) you wrote down when you made the backup; the restore is refused if neither matches")
    kubernetes_restore_parser.add_argument("--kubeconfig", dest="restore_kubeconfig", metavar="FILE", help="the kubeconfig file to use (default: kubectl's own)")
    kubernetes_restore_parser.add_argument("--context", dest="restore_context", metavar="NAME", help="the kubectl context to use (default: the current context)")
    kubernetes_restore_parser.add_argument("--chart", dest="restore_chart", metavar="FOLDER_OR_TGZ", help="the Helm chart (default: the chart shipped with this package)")
    kubernetes_restore_parser.add_argument("--answers", dest="restore_answers", metavar="FILE", help="JSON file of explicit confirmations (one true per step name), for a run with no prompts")
    kubernetes_restore_parser.add_argument("--resume", dest="restore_resume", action="store_true", help="continue: every step is checked again against the cluster and the run goes on at the first one not done")
    kubernetes_restore_parser.add_argument("--plain", dest="restore_plain", action="store_true", help="plain text: no color or escape codes")
    kubernetes_restore_parser.add_argument("--state-root", dest="restore_state_root", metavar="DIR", help="where the restore's own files are kept (default: the setup state directory)")
    kubernetes_restore_parser.add_argument("--setup-state-root", dest="restore_setup_state_root", metavar="DIR", help="the state folder `forgecommand setup kubernetes` keeps its record in (default: its own default folder); "
                                           "the restored release is handed over to that setup there when the old release is one it made")
    from . import setup_endpoint
    receive_program = setup_sub.add_parser("receive-agent-program", help="write an agent program read on standard input to the controller's storage (used by the Kubernetes setup's agent-program action)")
    from . import agent_program_receive
    agent_program_receive.add_arguments(receive_program)
    setup_endpoint.add_parser(setup_sub)
    from . import setup_setting
    setup_setting.add_parser(setup_sub)
    from . import setup_restore
    setup_restore.add_parser(setup_sub)
    from . import setup_reset
    setup_reset.add_parser(setup_sub)
    from . import setup_worker_listener
    setup_worker_listener.add_parser(setup_sub)
    from . import setup_api_listener
    setup_api_listener.add_parser(setup_sub)
    setup_rollback_parser = setup_sub.add_parser("rollback", help="restore only declared, unedited setup artifacts")
    setup_rollback_parser.add_argument("--plan", required=True, help="canonical setup plan JSON")
    setup_rollback_parser.add_argument("--record", required=True, help="canonical apply record JSON")
    setup_rollback_parser.add_argument("--confirm", required=True, help="exact apply-record payload digest")
    _hide_old_forms(sub, models_sub)
    _fill_missing_help()
    _fill_agreed_metavars()
    _describe_top_level(sub)
    return parser


# Hidden commands have no line in the grouped list; these sentences are their descriptions.
_HIDDEN_DESCRIPTIONS = {
    "migrate-with-backup": "Take a backup and then upgrade the database schema; the Helm chart's init step uses it.",
}


def _describe_top_level(sub: argparse._SubParsersAction) -> None:
    """USE-10: a top-level command takes the sentence from the grouped list when its own help= was only a long usage line, and
    every command left without any description gets one here."""
    listed = {name: text for _heading, commands in _COMMAND_GROUPS for name, text in commands}
    for name, command in sub.choices.items():
        if name in listed and getattr(command, "described_from_help", False):
            command.description = _sentence(listed[name])
        elif not command.description and name in _HIDDEN_DESCRIPTIONS:
            command.description = _HIDDEN_DESCRIPTIONS[name]


# Plain-words help for the arguments many commands share; an argument that still has none gets words made from its name.
_COMMON_HELP = {
    "reason": "why you are doing this, in a few plain words (kept in the audit record)",
    "actor": "who is doing this: your own name or label (kept in the audit record)",
    "machine_id": "the machine id (see `forgecommand machine list`)",
    "entry_id": "the id of the entry",
    "task_id": "the task id (see `forgecommand task list`)",
    "name": "the name",
    "profile": "the profile name",
    "group": "the group name",
    "adapter_id": "the adapter id",
    "id": "the id",
    "manifest": "path to the manifest file",
    "database": "path to a controller database file",
    "json": "print the full JSON result instead of plain English",
    "confirm": "the digest the plan printed, to apply exactly that plan",
    "type": "the kind",
    "repository_id": "the repository id (see `forgecommand repo list`)",
    "principal": "the person or account id",
    "label": "a short label",
    "cluster_id": "the cluster id",
    "brief": "the plain-words brief for the work",
    "to": "the destination",
    "risk": "the risk level",
    "plan": "path to the plan file, or the plan id, that an earlier step printed",
    "file": "path to the file",
    "attempt_id": "the attempt id",
    "after": "only items after this point",
    "limit": "the most items to show",
    "path": "path to the file or folder",
    "value": "the value to set",
    "mode": "the mode",
    "model": "the model name",
    "endpoint": "the model endpoint id",
}


def _words_from_name(dest: str) -> str:
    return dest.replace("_", " ").strip() or "value"


class _RecordingParser(argparse.ArgumentParser):
    """An ArgumentParser that remembers every argument added to it, directly or through a group, so help can be checked and filled
    without reaching into argparse's private state.  Sub-commands are built from the same class, so ``made`` lists every parser."""

    made: list[_RecordingParser] = []

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.recorded: list[argparse.Action] = []     # before the base class runs: it adds the -h option through add_argument
        super().__init__(*args, **kwargs)
        self.register("action", "parsers", _DescribedSubParsers)
        self.described_from_help = False
        _RecordingParser.made.append(self)

    def add_argument(self, *args: Any, **kwargs: Any) -> argparse.Action:
        action = super().add_argument(*args, **kwargs)
        self.recorded.append(action)
        return action

    def _recording(self, group: Any) -> Any:
        original = group.add_argument

        def add_argument(*args: Any, **kwargs: Any) -> argparse.Action:
            action = original(*args, **kwargs)
            self.recorded.append(action)
            return action
        group.add_argument = add_argument
        return group

    def error(self, message: str) -> NoReturn:
        """HO-RUN-08: a missing sub-command or required option names what to type and where the example is, not an internal name."""
        if message.startswith("the following arguments are required:"):
            missing = message.split(":", 1)[1].strip()
            commands = [action for action in self._actions if isinstance(action.choices, dict) and missing in {action.dest, action.metavar}]
            if commands:
                names = sorted(commands[0].choices)
                message = "say what to do: one of " + ", ".join(names) + "." if len(names) <= 8 else "say what to do (the command list is long; --help groups it)."
            else:
                message = f"this needs {missing}."
            message += f" `{self.prog} --help` shows what each one means, with an example."
        elif (any(isinstance(action.choices, dict) for action in self._actions)
              and (match := re.match(r"argument (?!-)\S+: invalid choice: '([^']*)' \(choose from", message)) is not None):    # (a plain list of choices, such as a shell name, keeps argparse's message)
            # an option (--every) keeps argparse's message with its choices
            typed = match.group(1)
            choices = [name for action in self._actions if isinstance(action.choices, dict) for name in action.choices if name not in _HIDDEN_COMMANDS]
            near = difflib.get_close_matches(typed, choices, n=3)
            said = f"{self.prog}: '{typed}' is not a command."
            if near:
                said += " Did you mean: " + ", ".join(near) + "?"
            print(f"{said}\nRun {self.prog} --help to see the commands.", file=sys.stderr)
            raise SystemExit(2)
        super().error(message)

    def add_mutually_exclusive_group(self, **kwargs: Any) -> Any:
        return self._recording(super().add_mutually_exclusive_group(**kwargs))

    def add_argument_group(self, *args: Any, **kwargs: Any) -> Any:
        return self._recording(super().add_argument_group(*args, **kwargs))


def recorded_arguments() -> list[tuple[str, argparse.Action]]:
    """(command path, argument) for every argument of every parser built by the last ``build_parser()``; the help option is left out."""
    return [(parser.prog, action) for parser in _RecordingParser.made for action in parser.recorded if "--help" not in action.option_strings]


def _fill_missing_help() -> None:
    """Give every argument without help text some: the shared words above, else its choices, else words made from its name."""
    for parser in _RecordingParser.made:
        for action in parser.recorded:
            if action.help:
                continue
            text = _COMMON_HELP.get(action.dest)
            if text is None and action.choices:
                text = f"one of: {', '.join(str(choice) for choice in action.choices)}"
            if text is None:
                text = f"the {_words_from_name(action.dest)}"
            action.help = text


# One word for each of these flags wherever it takes a value and the command names no word of its own.
_AGREED_METAVARS = {"--actor": "NAME", "--reason": "TEXT", "--cluster-id": "ID", "--machine-id": "ID", "--endpoint": "ENDPOINT_ID"}


def _fill_agreed_metavars() -> None:
    """Give the flags in ``_AGREED_METAVARS`` their agreed word when the command has not named one, so help and the guides agree."""
    for parser in _RecordingParser.made:
        for action in parser.recorded:
            if action.metavar is not None or action.choices is not None or action.nargs == 0:
                continue
            for flag in action.option_strings:
                if flag in _AGREED_METAVARS:
                    action.metavar = _AGREED_METAVARS[flag]


OUTPUT_ENVIRONMENT_VARIABLE = "FORGECOMMAND_OUTPUT"


class _Output:
    """Per-invocation output state (D-017): JSON or plain English on stdout, and the JSON kept for the CLI log."""

    def __init__(self) -> None:
        self.json = False
        self.command: tuple[str, ...] = ()
        self.records: list[dict[str, object]] = []
        self.argv: list[str] = []        # the words the person typed (without --json), so a plan can name the exact command that applies it
        self.state_frozen = False         # True: a read-only command on unqualified storage (ECO-D-128 S1): no invocation log, SQLite opened immutable
        self.root: str | None = None      # the --root the person typed, so a command printed after a refusal names the same controller
        self.shortened = False            # True: the plain text left something out that the log keeps (a long list, a cut digest)

    def reset(self, *, json_mode: bool, command: tuple[str, ...], argv: list[str] | None = None) -> None:
        self.json, self.command, self.records, self.argv = json_mode, command, [], list(argv or [])
        self.state_frozen, self.root, self.shortened = False, None, False


_OUTPUT = _Output()


ARTIFACT_COMMANDS = {("settings", "export"), ("policy", "export"), ("fleet", "draft"), ("setup", "inspect"), ("setup", "plan"), ("objective", "planning-bundle"), ("objective", "review-bundle")}


def _json_requested(argv: list[str] | None) -> tuple[list[str] | None, bool]:
    """Global ``--json`` (anywhere on the command line) or ``FORGECOMMAND_OUTPUT=json`` selects JSON; the flag is consumed here
    and handed to the commands that have their own ``--json`` after parsing."""
    tokens = list(sys.argv[1:] if argv is None else argv)
    flagged = "--json" in tokens
    if flagged:
        tokens = [token for token in tokens if token != "--json"]
    return tokens, flagged or os.environ.get(OUTPUT_ENVIRONMENT_VARIABLE, "").strip().lower() == "json"


def global_root_first(tokens: list[str]) -> list[str]:
    """ECO-D-115 S1 (R2): the global ``--root PATH`` (or ``--root=PATH``) is accepted anywhere on the command line, after the command or between its words too, with the
    same meaning as before it.  Every occurrence is taken out and the LAST one (argparse's rule for a repeated option) is put back first.  A trailing ``--root`` with no
    value is left where it is, so argparse reports it as before."""
    rest: list[str] = []
    value: str | None = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--root" and index + 1 < len(tokens):
            value, index = tokens[index + 1], index + 2
            continue
        if token.startswith("--root="):
            value = token.split("=", 1)[1]
        else:
            rest.append(token)
        index += 1
    return rest if value is None else ["--root", value, *rest]


# Old forms and the one canonical form each runs as (FC-37.8, D4).  `_canonical_forms` rewrites the parsed namespace once, straight
# after parsing, so the read-only handling, the --reason rules, identity binding, output mode, dispatch, rendering and the invocation
# log only ever see the canonical command path: an old form cannot reach a different code path or a broader permission.
OLD_FORMS: dict[tuple[str, ...], tuple[str, ...]] = {
    ("repos",): ("repo", "list"), ("tasks",): ("task", "list"), ("workers",): ("workers", "list"),
    ("workers-drain",): ("workers", "drain"), ("workers-resume",): ("workers", "resume"), ("models", "change"): ("models", "edit"),
}
_OLD_ONLY_NAMES = ("repos", "tasks", "workers-drain", "workers-resume")


def _old_form_text(new: tuple[str, ...]) -> str:
    return f'Old form of "forgecommand {" ".join(new)}"; use that instead.'


INTERNAL_COMMANDS = {"migrate-with-backup"}   # parseable, no help=, and kept out of the usage line too (the Helm chart's legacy init step)


def _hide_old_forms(sub: argparse._SubParsersAction, models_sub: argparse._SubParsersAction) -> None:
    """D6: old forms stay parseable but are not listed (no help=) and not in the `{a,b}` choices line."""
    sub.metavar = "COMMAND"        # the list of names is in the help, once; a usage error does not repeat it
    models_sub.metavar = "{" + ",".join(name for name in models_sub.choices if name != "change") + "}"


_OLD_FORM_VERB_FIELDS = {"repo": "repo_command", "task": "task_command", "workers": "workers_command", "models": "models_command"}


def _old_form_used(args: argparse.Namespace) -> tuple[str, ...] | None:
    """The old form this parsed namespace came from, or None.  Call before `_canonical_forms`."""
    command = str(getattr(args, "command", "") or "")
    verb = getattr(args, _OLD_FORM_VERB_FIELDS.get(command, ""), None) if command in _OLD_FORM_VERB_FIELDS else None
    key = (command, verb) if verb else (command,)
    return key if key in OLD_FORMS else None


def _old_form_pointer(old: tuple[str, ...]) -> str:
    return (f'Note: "forgecommand {" ".join(old)}" is an old form; use "forgecommand {" ".join(OLD_FORMS[old])}" (same result). '
            "The old form keeps working in this release.")


def _wrong_noun_hint(tokens: list[str]) -> str | None:
    """D7: the plain error when an old single-word form was given trailing words or `workers` an unknown verb."""
    words = list(tokens)
    skip = False
    for index, word in enumerate(words):
        if skip:
            skip = False
            continue
        if word == "--root":
            skip = True
            continue
        if word.startswith("-"):
            continue
        rest = words[index + 1:]
        if word in ("repos", "tasks") and rest:
            return f'"{word}" takes no further words; did you mean "forgecommand {"repo" if word == "repos" else "task"} {" ".join(rest)}"?'
        if word in ("workers-drain", "workers-resume") and rest:
            return f'"{word}" takes no further words; did you mean "forgecommand workers {word.split("-", 1)[1]} {" ".join(rest)}"?'
        if word == "workers" and rest and not rest[0].startswith("-") and rest[0] not in ("list", "drain", "resume"):
            return f'"workers" has no "{rest[0]}"; use "forgecommand workers list", "forgecommand workers drain" or "forgecommand workers resume".'
        return None
    return None


def _canonical_forms(args: argparse.Namespace) -> argparse.Namespace:
    command = str(getattr(args, "command", "") or "")
    verb = getattr(args, _OLD_FORM_VERB_FIELDS.get(command, ""), None) if command in _OLD_FORM_VERB_FIELDS else None
    new = OLD_FORMS.get((command, verb) if verb else (command,))
    if new is None:
        return args
    for field in _OLD_FORM_VERB_FIELDS.values():
        vars(args).pop(field, None)
    args.command = new[0]
    setattr(args, _OLD_FORM_VERB_FIELDS[new[0]], new[1])
    if new == ("workers", "list") and not hasattr(args, "all"):
        args.all = False      # bare `workers` has no --all; it reads as `workers list` without it
    return args


def _command_path(args: argparse.Namespace) -> tuple[str, ...]:
    values = vars(args)
    path = [str(values.get("command") or "")]
    path += [str(value) for key, value in values.items() if key.endswith("_command") and key != "command" and isinstance(value, str)]
    return tuple(part for part in path if part)


def _command_parser(parser: argparse.ArgumentParser, args: argparse.Namespace) -> argparse.ArgumentParser:
    """The parser of the command the user typed, so a late usage error prints that command's short usage and not the whole command list."""
    prog = "forgecommand " + " ".join(_command_path(args))
    return next((made for made in reversed(_RecordingParser.made) if made.prog == prog), parser)


def _say(*values: object, file: Any = None, flush: bool = False) -> None:
    """``print`` for operator-facing text: terminal control sequences in stored or self-reported values are removed (newlines and tabs kept)."""
    from .render import terminal_safe
    print(terminal_safe(" ".join(str(value) for value in values)), file=file if file is not None else sys.stdout, flush=flush)


def emit(value: object) -> None:
    _OUTPUT.records.append({"result": value})
    if _OUTPUT.json:
        print(json.dumps(value, indent=2, sort_keys=True, default=str))
    else:
        from .render import render
        text = render(_OUTPUT.command, json.loads(json.dumps(value, default=str)), str(_root(_OUTPUT.root)) if _OUTPUT.root else None)
        if "the log" in text or "..." in text or "cut short" in text:       # the words render uses where it shortens a value or bounds a list
            _OUTPUT.shortened = True
        print(text)


def rollback_confirmation_types() -> list[str]:
    """The confirmation types `agent-tool rollback --plan` found this plan needs (the plain-English plan names them); FLEET_ACTIVATION is always one."""
    return list(getattr(_OUTPUT, "confirmation_types", None) or ["FLEET_ACTIVATION"])


def json_output() -> bool:
    """True when this invocation prints JSON on standard output."""
    return _OUTPUT.json


def _note(line: str) -> None:
    """Operator guidance that plain output already carries (it is listed under "What to do next:"); JSON mode keeps it on stderr."""
    if _OUTPUT.json:
        _say(line, file=sys.stderr)


# One exit-code table for every command (FR-37).  `doctor` follows it too: HEALTHY 0, DEGRADED or BLOCKED 1
# (its JSON `status` says which), internal diagnostic error 3.
EXIT_OK = 0                     # the command did what was asked
EXIT_REFUSED = 1                # refused or unhealthy: nothing was changed (or the check failed)
EXIT_USAGE = 2                  # bad command line (argparse)
EXIT_INTERNAL = 3               # unexpected internal error; not a statement about the request
EXIT_CONFIRMATION_REQUIRED = 4  # a plan was produced and needs an explicit, digest-bound confirmation
EXIT_CODES = {"ok": EXIT_OK, "refused": EXIT_REFUSED, "usage": EXIT_USAGE, "internal": EXIT_INTERNAL, "confirmation_required": EXIT_CONFIRMATION_REQUIRED}


def _emit_error(code: str, message: object) -> None:
    """The one error envelope: ``{"schema_version": "1.0", "error": {"code": ..., "message": ...}}``.  The message is cut once, between words (``cut_refusal``)."""
    text = cut_refusal(str(message))
    envelope = {"schema_version": "1.0", "error": {"code": str(code), "message": text}}
    _OUTPUT.records.append({"result": envelope})
    if _OUTPUT.json:
        print(json.dumps(envelope, indent=2, sort_keys=True))
    else:
        from .render import render_error
        _say(render_error(str(code), text))
    if task_refusals.mark_of(message) is not None:      # ECO-D-232: on standard error, so JSON on standard output stays one value
        _say(task_refusals.show_line(message, str(_root(_OUTPUT.root)) if _OUTPUT.root else None), file=sys.stderr)


class _CliRefusal(ConductorError):
    """A plain, already-worded refusal that carries its stable error code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _error_code(exc: BaseException) -> str:
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code:
        return code
    if type(exc) is ConductorError:     # the plain base class: a neutral code, never the former product name
        return "REFUSED"
    import re
    return re.sub(r"(?<!^)(?=[A-Z])", "_", type(exc).__name__).upper()


def _run_adapter_read_only(args: argparse.Namespace) -> int:
    """Pure validation or URI read-only profile projection; never loads Controller."""
    from .adapter_contracts import AssistantAdapterProfile, RuntimeAdapterProfile, builtin_registry
    import sqlite3
    try:
        profile_type = "assistant" if args.command == "assistant-adapter" else "runtime"
        parser = AssistantAdapterProfile if profile_type == "assistant" else RuntimeAdapterProfile
        def implementation_id(value):
            """Inspection may report a valid, not-yet-enabled profile.

            Listing durable evidence must not turn an uncompiled adapter into
            a dispatchable implementation; validate remains the explicit
            conformance/availability gate.
            """
            try:
                descriptor = (builtin_registry().assistant_implementation(value)
                              if profile_type == "assistant"
                              else builtin_registry().runtime_implementation(value))
            except ConfigurationError:
                return None
            return descriptor.implementation_id
        if args.adapter_command == "validate":
            body = json.loads(_bounded_regular_utf8(args.file, limit=262144, label="adapter profile"))
            profile = parser.from_object(body)
            descriptor = builtin_registry().assistant_implementation(profile) if profile_type == "assistant" else builtin_registry().runtime_implementation(profile)
            emit({"schema_version":"1.0", "valid": True, "profile_id": profile.envelope.object_id, "digest": profile.digest, "implementation_id": descriptor.implementation_id})
            return 0
        path = Path(args.database)
        if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm")):
            raise ConductorError("adapter database has live WAL sidecars")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            opened = os.fstat(fd); named = os.lstat(path)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
                raise ConductorError("adapter database must be an unchanged regular file")
            uri = f"file:/proc/self/fd/{fd}?mode=ro&immutable=1"
            with sqlite3.connect(uri, uri=True) as connection:
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA query_only=ON")
                version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                from .database import CURRENT_SCHEMA_VERSION, Database
                if not 26 <= version <= CURRENT_SCHEMA_VERSION:
                    raise ConductorError("adapter database schema is unsupported")
                Database._verify_immutable_shapes(connection, version=version)
                from .adapter_ledger import AdapterEvidenceLedger
                ledger = object.__new__(AdapterEvidenceLedger)
                ledger.db = type("_ReadOnlyShape", (), {"_verify_adapter_evidence_shape": staticmethod(Database._verify_adapter_evidence_shape)})()
                ledger.replay(connection=connection)
                table, ident = ("assistant_adapter_profiles", "adapter_id") if profile_type == "assistant" else ("runtime_adapter_profiles", "runtime_adapter_id")
                if args.adapter_command == "list":
                    rows = connection.execute(f"SELECT {ident},payload_sha256,payload_json FROM {table} WHERE {ident}>? ORDER BY {ident} LIMIT 129", (args.after,)).fetchall()
                    items=[]
                    for row in rows[:128]:
                        value = parser.from_object({"schema_version":"1.0","object_id":row[ident],"payload":json.loads(row["payload_json"]),"payload_sha256":row["payload_sha256"]})
                        items.append({"id":value.envelope.object_id,"digest":value.digest,"adapter_kind":value.envelope.payload["adapter_kind"],"adapter_protocol":value.envelope.payload["adapter_protocol"],"implementation_id":implementation_id(value)})
                    emit({"schema_version":"1.0","items":items,"truncated":len(rows)>128,"next_cursor":items[-1]["id"] if len(rows)>128 else None}); return 0
                row = connection.execute(f"SELECT {ident},payload_sha256,payload_json FROM {table} WHERE {ident}=?", (args.id,)).fetchone()
                if row is None: raise ConductorError("adapter profile is unavailable")
                profile = parser.from_object({"schema_version":"1.0", "object_id":row[ident], "payload":json.loads(row["payload_json"]), "payload_sha256":row["payload_sha256"]})
                emit({"schema_version":"1.0","profile": profile.to_object(), "implementation_id": implementation_id(profile)}); return 0
        finally:
            os.close(fd)
    except (ConductorError, OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, sqlite3.Error) as exc:
        _emit_error("READ_ONLY_FAILURE", str(exc)); return 1


def _run_adapter_conformance(args: argparse.Namespace) -> int:
    """Keep planning pure; the run imports only schema-27 conformance code."""
    try:
        from .adapter_conformance import make_plan, run_plan
        from .adapter_contracts import AssistantAdapterProfile, RuntimeAdapterProfile
        profile_type = "ASSISTANT" if args.command == "assistant-adapter" else "RUNTIME"
        if args.conformance_command == "plan":
            source = json.loads(_bounded_regular_utf8(args.profile, limit=262144, label="adapter profile"))
            # Parsing here makes malformed input fail before any mutable import.
            (AssistantAdapterProfile if profile_type == "ASSISTANT" else RuntimeAdapterProfile).from_object(source)
            emit(make_plan(source, profile_type=profile_type, conformance_id=args.conformance_id))
            return 0
        source = json.loads(_bounded_regular_utf8(args.plan, limit=1048576, label="adapter conformance plan"))
        # ECO-D-277: the run records the principal that owns the folder of the database it writes; the typed --actor is kept as a label in the reason.
        from .intents import recorded_local_actor
        actor = recorded_local_actor(Path(args.database).parent)
        reason = args.reason
        if isinstance(reason, str) and args.actor != actor:
            labelled = f"{reason} (operator label: {str(args.actor)[:128]})"
            reason = labelled if len(labelled.encode()) <= 4096 else reason
        emit(run_plan(source, expected_type=profile_type, confirm=args.confirm, database=args.database, actor=actor, reason=reason))
        return 0
    except (ConductorError, OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, sqlite3.Error) as exc:
        _emit_error("CONFORMANCE_FAILURE", str(exc))
        return 1


def _adapter_intents(database: object, root: Path, lifecycle: object) -> object:
    from .intents import IntentService
    return IntentService(database, root=root, lifecycle_provider=lambda: lifecycle)  # type: ignore[arg-type]


def _adapter_plan_next(args: argparse.Namespace, digest: str, deed: str, *options: str, note: str | None = None) -> None:
    """After a plain ``adapter ... --plan``: the digest whole (the lines above shorten it, so it could not be copied), ``note`` when the plan needs a sentence, and the one
    command that confirms this plan, with the options the person gave that the digest depends on.  Nothing is added to the JSON result."""
    if _OUTPUT.json:
        return
    words = ["forgecommand", *(["--root", str(args.root)] if args.root else []), "adapter", args.adapter_lifecycle_command, args.adapter_id, *options, "--confirm", digest]
    said = "" if note is None else f"\n{note}"
    _say(f"Plan digest in full: {digest}{said}\n\nWhat to do next:\n  1. Nothing was changed. Read the plan above, then {deed}, putting in your name and your reason:\n"
         f"     {shlex.join(words)} --actor <your name> --reason \"<why>\"")


def _adapter_passed_over(args: argparse.Namespace, lifecycle: object) -> dict[str, str]:
    """The turned-on adapters that selection passes over, for the lines after a plain result.  Empty in JSON mode, and when it cannot be worked out: these lines never fail a command.

    Where the Adapters card's reading of the same records (``MetadataAdapterLifecycle``) names a reason, that reason is given, so the two agree: with an implementation off
    the allowlist, the loaded registry can only say that the stored profile does not validate."""
    if _OUTPUT.json:
        return {}
    from .adapter_read import MetadataAdapterLifecycle
    failures = (ConductorError, OSError, ValueError, KeyError, TypeError, sqlite3.Error)
    try:
        found = lifecycle.passed_over()  # type: ignore[attr-defined]
    except failures:
        return {}
    try:
        card = MetadataAdapterLifecycle.from_root(lifecycle.db, _root(args.root)).passed_over() if found else {}  # type: ignore[attr-defined]
    except failures:
        card = {}
    return {adapter_id: card.get(adapter_id, why) for adapter_id, why in found.items()}


def _adapter_say_with_command(args: argparse.Namespace, words: str, command: str | None) -> None:
    if command is not None:
        shown = shlex.split(command)
        words += "\n  " + shlex.join([shown[0], *(["--root", str(args.root)] if args.root else []), *shown[1:]])
    _say("\n" + words)


def _adapter_selection_lines(args: argparse.Namespace, lifecycle: object, adapter_id: str | None, *, probing: bool = False) -> None:
    """After a plain ``adapter status`` or ``adapter probe``: the Adapters card's line for each turned-on adapter that is not being selected (``adapter_id``, or all)."""
    from .adapter_web import not_selected_at_the_workstation
    for current, why in _adapter_passed_over(args, lifecycle).items():
        if adapter_id in (None, current):
            words, command = not_selected_at_the_workstation(why, current, probing=probing)
            _adapter_say_with_command(args, f"{current}: {words}", command)


def _adapter_after_run(args: argparse.Namespace, lifecycle: object, outcome: str) -> None:
    """After a plain ``adapter conformance --confirm`` on a turned-on assistant adapter that is not being selected: what is left to do.  A reference run records no result
    that selection reads, so it gets the status line."""
    why = _adapter_passed_over(args, lifecycle).get(args.adapter_id) if args.type == "assistant" else None
    if why is None:
        return
    from .adapter_web import after_conformance_run, not_selected_at_the_workstation
    if args.mode == "registry":
        words, command = after_conformance_run(why, args.adapter_id, outcome)
    else:
        words, command = not_selected_at_the_workstation(why, args.adapter_id)
    _adapter_say_with_command(args, f"{args.adapter_id}: {words}", command)


def _adapter_row(lifecycle: object, adapter_id: str) -> dict | None:
    """The adapter's state and enablement events, or ``None`` when they cannot be read (an adapter that is not registered)."""
    try:
        return lifecycle.status(adapter_id)["adapters"][0]  # type: ignore[attr-defined]
    except (ConductorError, sqlite3.Error):
        return None


def _adapter_restart(args: argparse.Namespace, lifecycle: object, database: object, root: Path, state_dir: Path) -> int:
    """``adapter restart``: ``adapter enable`` for a turned-on adapter.  A refusal that wrote no event says first that the adapter was not changed; one that left it off keeps the controller's words."""
    def failure(code: str, message: str) -> int:
        _emit_error(code, message)
        return 1

    if args.plan == (args.confirm is not None):
        return failure("ADAPTER_USAGE", "Pass exactly one of --plan (print the plan digest) or --confirm DIGEST (restart).")
    if not args.plan and (not args.actor or not args.reason):
        return failure("ADAPTER_USAGE", "Restarting needs --actor and --reason.")
    before = _adapter_row(lifecycle, args.adapter_id)
    try:
        if args.plan:
            plan = lifecycle.restart_plan(args.adapter_id, benchmark_run_id=args.benchmark_run_id)  # type: ignore[attr-defined]
        else:
            params = {"confirm": args.confirm, "reason": args.reason, "actor": args.actor}
            if args.benchmark_run_id:
                params["benchmark_run_id"] = args.benchmark_run_id
            emit(_submit_local(_adapter_intents(database, root, lifecycle), state_dir, "adapter.restart", args.adapter_id, params))
            return 0
    except ConductorError as exc:
        after = _adapter_row(lifecycle, args.adapter_id)
        if after != before:
            raise
        if after is None or after["state"] != "ENABLED":
            return failure("ADAPTER_LIFECYCLE_FAILURE", f"The adapter was not changed. {exc}")
        why = " It was not restarted, because turning it on again would be refused now:" if args.plan else ""
        return failure("ADAPTER_LIFECYCLE_FAILURE", f"The adapter was not changed and is still turned on.{why} {exc}")
    emit(plan)
    from .adapter_web import restart_benchmark_words
    _adapter_plan_next(args, plan["payload_sha256"], "restart the adapter", *(["--benchmark-run-id", args.benchmark_run_id] if args.benchmark_run_id else []),
                       note=restart_benchmark_words(plan["payload"]))
    return EXIT_CONFIRMATION_REQUIRED


def _run_adapter_lifecycle(args: argparse.Namespace) -> int:
    """Allowlist-driven adapter lifecycle; the Controller is never constructed."""
    def failure(code: str, message: str) -> int:
        _emit_error(code, message)
        return 1

    if args.adapter_lifecycle_command == "allow":
        # Before the allowlist is loaded: this command is how a missing, changed or mispinned entry is put right, so it must run when loading would refuse.
        from . import adapter_allow
        return adapter_allow.run(args)
    try:
        from .adapter_allowlist import load_from_root
        from .adapter_lifecycle import AdapterLifecycle
        from .database import Database
        from .config import Settings
        root = _root(args.root)
        settings = Settings.from_root(root)
        loaded = load_from_root(root)
        database = Database(settings.database); database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
        lifecycle = AdapterLifecycle(database, loaded)
        command = args.adapter_lifecycle_command
        if command == "register":
            emit(lifecycle.register(json.loads(_bounded_regular_utf8(args.profile, limit=262144, label="adapter profile")),
                                    profile_type=args.type, actor=args.actor, reason=args.reason))
        elif command == "probe":
            emit(lifecycle.probe(args.adapter_id, profile_type=args.type))
            if args.type == "assistant":
                _adapter_selection_lines(args, lifecycle, args.adapter_id, probing=True)
        elif command == "conformance":
            plan = lifecycle.conformance_plan(args.adapter_id, conformance_id=args.conformance_id, profile_type=args.type, mode=args.mode)
            if args.plan == (args.confirm is not None):
                return failure("ADAPTER_USAGE", "Pass exactly one of --plan (print the plan digest) or --confirm DIGEST (run it).")
            if args.plan:
                emit(plan)
                _adapter_plan_next(args, plan["payload_sha256"], "run the check", *(["--type", args.type] if args.type != "assistant" else []),
                                   "--conformance-id", args.conformance_id, *(["--mode", args.mode] if args.mode != "registry" else []))
                return EXIT_CONFIRMATION_REQUIRED
            else:
                if not args.actor or not args.reason:
                    return failure("ADAPTER_USAGE", "Running conformance needs --actor and --reason.")
                done = lifecycle.conformance_run(plan, confirm=args.confirm, profile_type=args.type, actor=args.actor, reason=args.reason)
                emit(done)
                _adapter_after_run(args, lifecycle, done["status"])
        elif command == "enable":
            if args.plan == (args.confirm is not None):
                return failure("ADAPTER_USAGE", "Pass exactly one of --plan (print the plan digest) or --confirm DIGEST (enable).")
            if args.plan:
                plan = lifecycle.enable_plan(args.adapter_id, benchmark_run_id=args.benchmark_run_id)
                emit(plan)
                _adapter_plan_next(args, plan["payload_sha256"], "turn the adapter on", *(["--benchmark-run-id", args.benchmark_run_id] if args.benchmark_run_id else []))
                return EXIT_CONFIRMATION_REQUIRED
            else:
                if not args.actor or not args.reason:
                    return failure("ADAPTER_USAGE", "Enabling needs --actor and --reason.")
                params = {"confirm": args.confirm, "reason": args.reason, "actor": args.actor}
                if args.benchmark_run_id:
                    params["benchmark_run_id"] = args.benchmark_run_id
                emit(_submit_local(_adapter_intents(database, root, lifecycle), Path(settings.database).parent, "adapter.enable", args.adapter_id, params))
        elif command == "restart":
            return _adapter_restart(args, lifecycle, database, root, Path(settings.database).parent)
        elif command == "rebind":
            if args.plan == (args.confirm is not None):
                return failure("ADAPTER_USAGE", "Pass exactly one of --plan (print the plan digest) or --confirm DIGEST (rebind).")
            if args.plan:
                plan = lifecycle.rebind_plan(args.adapter_id)
                emit(plan)
                _adapter_plan_next(args, plan["payload_sha256"], "rebind the adapter")
                return EXIT_CONFIRMATION_REQUIRED
            else:
                if not args.actor or not args.reason:
                    return failure("ADAPTER_USAGE", "Rebinding needs --actor and --reason.")
                intents = _adapter_intents(database, root, lifecycle)
                state_dir = Path(settings.database).parent
                emit(lifecycle.rebind(args.adapter_id, confirm=args.confirm, actor=args.actor, reason=args.reason,
                                      submit=lambda intent, target, params: _submit_local(intents, state_dir, intent, target, params)))
        elif command == "disable":
            emit(_submit_local(_adapter_intents(database, root, lifecycle), Path(settings.database).parent, "adapter.disable", args.adapter_id, {"reason": args.reason, "actor": args.actor}))
        elif command == "remove":
            emit(lifecycle.remove(args.adapter_id, actor=args.actor, reason=args.reason))
        else:
            emit(lifecycle.status(args.adapter_id))
            _adapter_selection_lines(args, lifecycle, args.adapter_id)
        return 0
    except (ConductorError, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, sqlite3.Error) as exc:
        return failure("ADAPTER_LIFECYCLE_FAILURE", str(exc))


def _run_review(args: argparse.Namespace) -> int:
    """``review show``: read-only projection of review_decisions and the compatible automated_reviews row."""
    def failure(code: str, message: str) -> int:
        _emit_error(code, message)
        return 1

    try:
        from .config import Settings
        from .database import CURRENT_SCHEMA_VERSION, read_only_connection
        settings = Settings.from_root(_root(args.root))
        if not Path(settings.database).exists():
            return failure("DATABASE_MISSING", "No controller database exists at this root yet, so there is no review to show.")
        with read_only_connection(settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            decision = connection.execute("SELECT * FROM review_decisions WHERE attempt_id=?", (args.attempt_id,)).fetchone()
            compat = connection.execute("SELECT review_id,status,decision,mode,reviewer_model_identity,failure_class,created_at FROM automated_reviews WHERE attempt_id=?", (args.attempt_id,)).fetchone()
        if decision is None:
            emit({"schema_version": "1.0", "attempt_id": args.attempt_id, "review_decision": None, "automated_review": None if compat is None else dict(compat),
                  "note": "No review decision has been recorded for this attempt. Reviews run only for verified run-owned LOW/MEDIUM changes."})
            return 0
        body = json.loads(decision["payload_json"])
        emit({"schema_version": "1.0", "attempt_id": args.attempt_id, "review_decision": body, "decision_digest": decision["payload_sha256"],
              "automated_review": None if compat is None else dict(compat)})
        return 0
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return failure("REVIEW_SHOW_FAILURE", str(exc))


def _run_read_only_objective(args: argparse.Namespace) -> int:
    """Run a bridge before Controller construction can mutate local state."""
    from .beta_bridges import ReadOnlyBridgeError, plan_validation, planning_bundle, review_bundle
    root = _root(args.root)
    try:
        if args.objective_command == "planning-bundle":
            emit(planning_bundle(root, args.brief))
        elif args.objective_command == "validate-plan":
            value = plan_validation(root, args.brief, args.plan)
            emit(value)
            return 0 if value["valid"] else 1
        elif args.objective_command == "review-bundle":
            emit(review_bundle(root, args.plan_id))
        else:
            raise AssertionError("not a read-only objective command")
        return 0
    except ReadOnlyBridgeError as exc:
        emit(exc.to_object())
        return 1
    except ConductorError as exc:
        _emit_error("READ_ONLY_FAILURE", str(exc))
        return 1


def _run_slice1_read_only(args: argparse.Namespace) -> int:
    """Run Slice-1 commands before any Controller construction or DB access."""
    try:
        if args.command == "inspect":
            emit(inspect_filesystem(args.repository, config=args.config))
        else:
            body = read_json_file(args.input, label="contract input")
            emit(validate_contract(args.kind, body))
        return 0
    except (ConductorError, OSError) as exc:
        _emit_error(getattr(exc, "code", None) or "READ_ONLY_FAILURE", str(exc))
        return 1


def _run_environment_read_only(args: argparse.Namespace) -> int:
    """Keep inspect/preview/edit/show entirely below the Controller boundary."""
    from .environment_preview import EnvironmentInspection, EnvironmentPreview, edit, inspect, preview
    try:
        if args.environment_command == "inspect":
            emit(inspect(args.directory, registry_path=args.registry, policy_path=args.policy).envelope)
        elif args.environment_command == "preview":
            inspection = EnvironmentInspection.from_object(_read_canonical(args.inspection, "environment inspection"))
            proposal = _read_canonical(args.proposal, "environment proposal") if args.proposal else None
            emit(preview(inspection, policy_path=args.policy, editable=proposal).envelope)
        elif args.environment_command == "edit":
            prior = EnvironmentPreview.from_object(_read_canonical(args.preview, "environment preview"))
            emit(edit(prior, _read_canonical(args.changes, "environment edit"), policy_path=args.policy).envelope)
        else:
            emit(EnvironmentPreview.from_object(_read_canonical(args.preview, "environment preview")).envelope)
        return 0
    except (ConductorError, OSError, ValueError) as exc:
        _emit_error("NEEDS_CLARIFICATION", str(exc))
        return 1


def _read_canonical(path: str, label: str) -> dict[str, object]:
    body = read_json_file(path, label=label)
    return body


def _run_fleet_preflight(args: argparse.Namespace) -> int | None:
    """Reject malformed/future canonical inputs before Controller/DB access."""
    try:
        if args.command == "fleet" and args.fleet_command == "import":
            FleetManifest.from_object(_read_canonical(args.manifest, "fleet manifest"))
        elif args.command == "qualification":
            if args.qualification_command in {"record", "supersede"}:
                QualificationRecord.from_object(_read_canonical(args.record, "qualification record"))
            if args.qualification_command in {"supersede", "revoke"}:
                QualificationEvent.from_object(_read_canonical(args.event, "qualification event"))
        return None
    except (ConductorError, OSError, ValueError) as exc:
        _emit_error("FLEET_INPUT_FAILURE", str(exc))
        return 1


def _run_fleet_draft(args: argparse.Namespace) -> int:
    """Read-only: draft a FleetManifest envelope from the configured endpoints (no controller, database or network)."""
    from .config import Settings
    from .qualification_run import draft_fleet_manifest
    from .qualification_suite import DRAFT_TIME_LIMITS
    try:
        envelope, notes = draft_fleet_manifest(
            Settings.from_root(_root(args.root)), fleet_id=args.fleet_id, deployment_profile_id=args.deployment_profile_id, endpoint_ids=args.endpoint,
            max_latency_ms=args.max_latency_ms, max_restarts=args.max_restarts, max_swap_delta_bytes=args.max_swap_delta_bytes,
            time_limits={key: getattr(args, key) for key in DRAFT_TIME_LIMITS})
    except (ConductorError, OSError) as exc:
        _emit_error(_error_code(exc), str(exc))
        return EXIT_REFUSED
    for note in notes:
        _say(f"note: {note}", file=sys.stderr)
    taken = _fleet_id_taken_note(args)
    if taken:
        _say(f"note: {taken}", file=sys.stderr)
    emit(envelope)
    return EXIT_OK


def _fleet_id_directory(args: argparse.Namespace) -> tuple[dict[str, int], str | None]:
    """Read-only ``({Fleet id: versions}, active Fleet id)`` from the controller database; a root with no database holds no Fleets."""
    from .config import Settings
    from .fleet_ids import fleet_directory
    if not Path(Settings.from_root(_root(args.root)).database).expanduser().is_file():
        return {}, None
    _settings, connection_manager = _open_read_only(args, "fleet check-id")
    with connection_manager as connection:
        return fleet_directory(connection)


def _fleet_id_taken_note(args: argparse.Namespace) -> str | None:
    """For `fleet draft`: when the target id is the ACTIVE Fleet, say so early and name the next free id (best effort; draft needs no database)."""
    from .fleet_ids import describe_fleet_id
    try:
        versions, active = _fleet_id_directory(args)
    except (ConductorError, OSError, ValueError, sqlite3.Error):
        return None
    if active != args.fleet_id:
        return None
    return str(describe_fleet_id(args.fleet_id, versions, active)["message"]) + " Importing this draft under that id would be refused."


def _run_fleet_check_id(args: argparse.Namespace) -> int:
    """Read-only: whether a Fleet id is usable (taken only while that Fleet is ACTIVE) and, when it is not, the next free id."""
    from .fleet_ids import describe_fleet_id, is_valid_fleet_id
    if not is_valid_fleet_id(args.fleet_id):
        return _refuse("FLEET_ID_INVALID", f"'{args.fleet_id}' is not a valid Fleet id. Use 1 to 63 characters: a lowercase letter first, then lowercase letters, digits, or hyphens (for example 'workstation').")
    try:
        versions, active = _fleet_id_directory(args)
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))
    emit(describe_fleet_id(args.fleet_id, versions, active))
    return EXIT_OK


def _progress_lines(*, show_endpoint: bool = False, indent: str = "", force: bool = False) -> Any:
    """The callback that prints one plain line per case to stderr (F-055), or None when nothing should be printed: JSON output was
    asked for (``--json`` or ``FORGECOMMAND_OUTPUT=json``) or this is not an interactive terminal (``force`` -- ``--progress-lines`` -- prints them without a terminal;
    JSON output still wins).  The result on stdout is never touched."""
    from .qualification_run import interactive_terminal, terminal_progress
    if _OUTPUT.json or not (force or interactive_terminal()):
        return None
    return terminal_progress(lambda text: _say(indent + text, file=sys.stderr, flush=True), show_endpoint=show_endpoint)


def _run_qualification_run(args: argparse.Namespace) -> int:
    """Run the QUICK suite against the real endpoint in throwaway roots; record and plan, never confirm or activate (D-014)."""
    from .qualification_run import (ACTIVATE_NEEDS_TERMINAL, QualificationRefusal, RunRequest, Seams, execute, interactive_terminal, offer_activation, request_run_lock,
                                    with_recorded_telemetry)
    if args.activate and not interactive_terminal():
        _emit_error("ACTIVATE_NEEDS_TERMINAL", ACTIVATE_NEEDS_TERMINAL)  # before anything runs: the suite is long and the answer cannot be given
        return EXIT_REFUSED
    if args.service_unit and args.machine_service:
        return _refuse("SERVICE_UNIT_AND_MACHINE", "--service-unit names a unit on this machine and --machine-service a service on another machine; give one or the other. Nothing was run.")
    if args.container and not args.service_unit:
        return _refuse("CONTAINER_NEEDS_SERVICE_UNIT", "--container names the container that a local service unit runs, so it needs --service-unit; without one there is nothing for it to belong to. Nothing was run. What to do next: add --service-unit UNIT, or leave --container out.")
    try:
        fleet_id = args.fleet_id
        if not fleet_id:  # default to the ACTIVE Fleet, read from the controller's own state without changing it
            _readable_database(args, "qualification run")
            _, Controller, *_ = _runtime_components()
            fleet_id = _fleet_id(Controller.from_root(_root(args.root), read_only=True), args)
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))
    request = with_recorded_telemetry(RunRequest(       # R22-ADD-ROLES: a source given on the command line wins; otherwise the recorded one is used
        root=_root(args.root), endpoint_id=args.endpoint, fleet_id=fleet_id, actor=args.actor, reason=args.reason, kind=args.kind, ttl_days=args.ttl_days,
        service_unit=args.service_unit, system_service=args.system_service, roles=args.roles, actor_label=getattr(args, "actor_label", None),
        telemetry_machine=args.telemetry_machine, machine_service=args.machine_service, container=args.container,
        keep_passed_roles=not getattr(args, "all_roles", False)))     # QF-3: roles that already hold a dispatch-grade PASS are kept unless --all-roles
    import signal

    def interrupted(*_: object) -> None:
        raise KeyboardInterrupt  # SIGTERM stops the run the way Ctrl-C does: the running case's task is canceled, never left to a detached worker

    import threading
    previous = signal.signal(signal.SIGTERM, interrupted) if threading.current_thread() is threading.main_thread() else None
    activation_status = None
    try:
        with request_run_lock(request):  # one run per endpoint, held through the activation question (execute takes it again, re-entrantly)
            progress = _progress_lines(force=getattr(args, "progress_lines", False))
            status, summary = execute(request) if progress is None else execute(request, Seams(on_progress=progress))
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
            if args.activate and status == 0:
                summary["activation"] = offer_activation(request, summary)
                activation_status = summary["activation"]["status"]
                if activation_status == "ACTIVATED":
                    summary["next"] = list(summary["activation"]["next"])  # only the commands for switches that are on
    except QualificationRefusal as exc:
        _emit_error(exc.code, str(exc))
        return EXIT_REFUSED
    except (ConductorError, OSError) as exc:
        _emit_error(_error_code(exc), str(exc))
        return EXIT_REFUSED
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
    emit(summary)
    for line in summary.get("next", []):
        _note(f"next: {line}")
    if args.activate and status == 0 and activation_status not in {"ACTIVATED", "DECLINED", "REFUSED"}:
        # F-079: a run that passed only some roles records them but offers no activation.  With --activate that is not done: the Fleet stays as it
        # was and the roles that failed are not usable, so the exit status says so (an answer of no stays a person's decision and exits 0).
        _note("The Fleet was not activated: the run did not pass every role the Fleet requires, so those roles are not usable until it does.")
        return EXIT_REFUSED
    return EXIT_OK if status == 0 and activation_status != "REFUSED" else EXIT_REFUSED


run_qualification = _run_qualification_run      # (R22-ADD-ROLES: `setup endpoint add-roles` qualifies the new Fleet version through this same path)


def _sources_only(settings: Any, ms: Any, plan: dict[str, Any], args: argparse.Namespace, seams: Any, actor: str) -> int:
    """``model change --replace-sources`` with an unchanged server: confirm, then rewrite only the entry's identity_sources."""
    base = {"endpoint_id": plan["endpoint_id"], "source_changes": plan["source_changes"], "before_sha256": plan["before_sha256"], "after_sha256": plan["after_sha256"]}
    if args.plan_only:
        emit({"status": "SOURCES_PLAN", **base, "digest": plan["digest"], "next": ["Nothing was changed. Run the same command without --plan-only, from a terminal, to confirm the change in person."]})
        return EXIT_CONFIRMATION_REQUIRED
    from .qualification_run import _yes
    for line in ms.lines(plan):
        seams.say(line)
    if not _yes(seams.ask("Record the new identity sources? [y/N]")):
        emit({"status": "DECLINED", **base, "next": ["Nothing was changed."]})
        return EXIT_OK
    done = ms.apply(settings, plan, actor=actor)
    emit({"status": "SOURCES_CHANGED", **base, **done, "next": ["The running controller reads config/controller.json again before it starts new work, once no worker is running. The Fleet is unchanged."]})
    return EXIT_OK


def _run_model(args: argparse.Namespace) -> int:
    """``forgecommand model ...`` (D-018): observe a model server, record its change, requalify, roll back.  The servers are never touched."""
    from . import model_change as mc
    from .config import Settings
    from .qualification_run import interactive_terminal
    try:
        settings = Settings.from_root(_root(args.root))
        seams = mc.default_seams()
        command = args.model_command
        if command == "observe":
            flagged = mc.sources_from_flags(harness_container=args.harness_container, engine=args.engine, harness_file=args.harness_file, config_files=args.config_file)
            status, result = mc.observe_command(settings, args.endpoint, seams, model=args.model, build=args.build, flagged=flagged, replace_sources=args.replace_sources)
            emit(result)
            return status
        if command == "history":
            emit(mc.history(settings, args.endpoint))
            return EXIT_OK
        if command == "restore-guide":
            emit(mc.restore_guide(settings, args.endpoint))
            return EXIT_OK
        if command == "apply":
            plan = mc.load_plan(settings, Path(args.plan).expanduser())
            if args.confirm != plan["plan_digest"]:
                return _refuse("MODEL_CHANGE_CONFIRMATION_MISMATCH", "The --confirm value is not this plan's digest, so nothing was changed. Use the digest `model change --plan-only` printed for this plan.")
            applied = mc.apply_plan(settings, plan, actor=args.actor, reason=args.reason, seams=seams)
            emit({"status": "APPLIED", "endpoint_id": plan["endpoint_id"], "differences": plan["differences"], **applied,
                  "next": [f"Nothing is activated. The old Fleet {plan['fleet']['previous']['fleet_id']} is still active and endpoint {plan['endpoint_id']} cannot take work until the new version is qualified.",
                           *mc.follow_up_commands(_root(args.root), plan, actor=getattr(args, "actor_label", None) or args.actor)]})
            return EXIT_OK
        if command in {"change", "rollback"} and args.service_unit and (args.machine_service or args.telemetry_machine):
            return _refuse("SERVICE_UNIT_AND_MACHINE", "--service-unit names a unit on this machine and --machine-service a service on another machine; give one or the other. Nothing was changed.")
        label = getattr(args, "actor_label", None)
        if not interactive_terminal() and not (command == "change" and args.plan_only):
            hint = "run it again from a terminal, or write a plan without one with the same command plus --plan-only and apply it with the exact `forgecommand model apply` command that --plan-only prints" if command == "change" else "run it again from a terminal"
            return _refuse("MODEL_CHANGE_NEEDS_TERMINAL", f"`model {command}` asks you to confirm in person, so it needs an interactive terminal. Nothing was observed or changed. What to do next: {hint}.")
        import signal
        import threading

        def interrupted(*_: object) -> None:
            raise KeyboardInterrupt  # SIGTERM stops a running requalification the way Ctrl-C does

        previous = signal.signal(signal.SIGTERM, interrupted) if threading.current_thread() is threading.main_thread() else None
        try:
            if command == "rollback":
                status, result = mc.rollback(settings, args.endpoint, actor=args.actor, actor_label=label, reason=args.reason, service_unit=args.service_unit, system_service=args.system_service, seams=seams, telemetry_machine=args.telemetry_machine, machine_service=args.machine_service)
                emit(result)
                return status
            if args.resume:
                plan = mc.load_plan(settings, mc.model_change_root(settings) / args.resume / "plan.json")
                if args.endpoint and args.endpoint != plan["endpoint_id"]:
                    return _refuse("MODEL_CHANGE_ENDPOINT_MISMATCH", f"Plan {args.resume} is for endpoint {plan['endpoint_id']!r}, not {args.endpoint!r}. Nothing was changed.")
            else:
                if not args.endpoint:
                    return _refuse("MODEL_CHANGE_ENDPOINT_REQUIRED", "Say which endpoint changed with --endpoint ID (or continue an interrupted change with --resume PLAN_ID). Nothing was changed.")
                needs_unit = not args.plan_only and not args.service_unit and args.telemetry_machine is None and args.machine_service is None and settings.telemetry_source(args.endpoint) is None
                if needs_unit and not args.replace_sources:
                    return _refuse("SERVICE_UNIT_REQUIRED", "No restart-telemetry source was given and none is configured for this endpoint. The requalification reads the model server's restarts from it, and a qualification with unknown telemetry is never valid, so nothing was observed or changed. Add --service-unit UNIT (and --system-service for a system unit), or --telemetry-machine MACHINE --machine-service SERVICE.")
                flagged = mc.sources_from_flags(harness_container=args.harness_container, engine=args.engine, harness_file=args.harness_file, config_files=args.config_file)
                if args.replace_sources:
                    from . import model_sources as ms
                    sources_plan = ms.build(settings, args.endpoint, flagged=flagged, model=args.model, build=args.build, reason=args.reason, seams=seams)
                    if sources_plan is not None:
                        return _sources_only(settings, ms, sources_plan, args, seams, args.actor)
                    if needs_unit:
                        return _refuse("SERVICE_UNIT_REQUIRED", "The server's identity changed as well, so the requalification needs its restart-telemetry source, and none was given or configured. Nothing was changed. Add --service-unit UNIT (and --system-service for a system unit), or --telemetry-machine MACHINE --machine-service SERVICE.")
                plan, facts = mc.build_plan(settings, args.endpoint, actor=args.actor, reason=args.reason, flagged=flagged, model=args.model, build=args.build, fleet_id=args.fleet_id,
                                            service_unit=args.service_unit, system_service=args.system_service, seams=seams, replace_sources=args.replace_sources)
                if plan is None:
                    emit({"status": "UNCHANGED", **facts, "next": []})
                    return EXIT_OK
                if args.plan_only:
                    emit({"status": "PLAN_WRITTEN", "endpoint_id": args.endpoint, "plan_id": plan["plan_id"], "plan_path": facts["plan_path"], "plan_digest": plan["plan_digest"], "differences": plan["differences"], "source_changes": plan.get("source_changes") or [],
                          "next": [f"Nothing was changed. Review the plan, then apply it: `forgecommand --root {_root(args.root)} model apply --plan {facts['plan_path']} --confirm {plan['plan_digest']} --actor {oc.os_actor()} --reason \"{oc.REASONS['model_apply']}\"`."]})
                    return EXIT_CONFIRMATION_REQUIRED
            status, result = mc.run_change(settings, plan, actor=args.actor, actor_label=label, reason=args.reason, service_unit=args.service_unit, system_service=args.system_service, seams=seams, telemetry_machine=args.telemetry_machine, machine_service=args.machine_service)
            emit(result)
            return status
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _run_endpoint(args: argparse.Namespace) -> int:
    """Endpoint catalog is intentionally outside Controller/Fleet authority."""
    from .config import Settings
    from .database import Database
    from .endpoints import EndpointCatalog, validate_import_request, validate_manifest_targets
    try:
        private_cidrs = tuple(args.private_cidr) if hasattr(args, "private_cidr") else ()
        manifest = None
        if args.endpoint_command == "validate":
            manifest = EndpointManifest.from_object(_read_canonical(args.manifest, "endpoint manifest"))
            validate_manifest_targets(manifest, private_cidrs=private_cidrs)
            emit({"manifest_id": manifest.envelope.object_id, "endpoint_count": len(manifest.envelope.payload["endpoints"]), "status": "VALID"})
            return 0
        if args.endpoint_command == "import":
            # Future/malformed input must fail before a migration can touch an
            # otherwise unused controller database.
            manifest = EndpointManifest.from_object(_read_canonical(args.manifest, "endpoint manifest"))
            validate_import_request(manifest, actor=args.actor, reason=args.reason, private_cidrs=private_cidrs)
        settings = Settings.from_root(_root(args.root))
        if args.endpoint_command in {"list", "show"}:
            catalog = EndpointCatalog.read_only(settings.database)
            if args.endpoint_command == "list": emit(catalog.list_manifests())
            else: emit(catalog.show_manifest(args.manifest_id))
            return 0
        database = Database(settings.database)
        if args.endpoint_command in {"import", "probe"}:
            database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
        catalog = EndpointCatalog(database)
        if args.endpoint_command == "import":
            assert manifest is not None
            emit(catalog.import_manifest(manifest, actor=args.actor, reason=args.reason, private_cidrs=private_cidrs))
        elif args.endpoint_command == "probe":
            emit(catalog.probe(args.manifest_id, args.endpoint_id, actor=args.actor, reason=args.reason, private_cidrs=private_cidrs))
        return 0
    except (ConductorError, OSError, ValueError) as exc:
        _emit_error("ENDPOINT_CATALOG_FAILURE", str(exc))
        return 1


def _readable_database(args: argparse.Namespace, label: str):
    """Settings plus the database path; refuses plainly (and changes nothing) when it is missing or a different schema."""
    from .config import Settings
    from .database import CURRENT_SCHEMA_VERSION
    settings = Settings.from_root(_root(args.root))
    database_path = Path(settings.database).expanduser().resolve()
    if not database_path.is_file():
        raise _CliRefusal("DATABASE_MISSING", f"No controller database exists at {database_path}. {label} is read-only and never creates one; check --root, or start the controller to initialize it.")
    try:
        observed = _peek_schema_version(database_path)
    except sqlite3.Error as exc:
        raise _CliRefusal("DATABASE_UNREADABLE", f"The controller database could not be read read-only ({exc}); {label} changed nothing.") from exc
    if observed != CURRENT_SCHEMA_VERSION:
        raise _CliRefusal("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. {label} never upgrades a database, so it left the file untouched. Use the matching release, or run the explicit, backed-up migration (`forgecommand upgrade plan`).")
    return settings, database_path


def _open_read_only(args: argparse.Namespace, label: str):
    """Settings plus a read-only connection factory; refuses plainly (and changes nothing) when the database is missing or a different schema."""
    from .database import CURRENT_SCHEMA_VERSION, read_only_connection
    settings, database_path = _readable_database(args, label)
    return settings, read_only_connection(database_path, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False)


def _run_changeset(args: argparse.Namespace) -> int:
    """``changeset show|approve|reject`` (Stage 17b.3b, D-041): one decision for the changes of work across a group's repositories.

    ``show`` only reads.  ``approve`` and ``reject`` go through the same intent pipeline as every decision (the workstation's own door), bound to the digest of the set as it was
    looked at: ``--digest`` is what ``show`` printed; without it the set as it is at this moment."""
    try:
        from .change_sets import ChangeSets
        _readable_database(args, "changeset")
        _, Controller, *_ = _runtime_components()
        if args.changeset_command == "show":
            reader = Controller.from_root(_root(args.root), read_only=True)
            emit(ChangeSets(controller_provider=lambda: reader).show(args.set_id))
            return EXIT_OK
        controller = Controller.from_root(_root(args.root))
        service, state_dir = _controller_intents(controller)
        sets = service.requests.change_sets()  # type: ignore[attr-defined]
        set_id = sets.resolve(args.set_id)
        if args.changeset_command == "stop":
            return _stop_changeset(args, service, state_dir, set_id)
        if not args.digest and not sys.stdin.isatty():
            # A decision made by a script, with no one looking, would be bound to whatever the set is at that moment: say what to do instead (the digest `show` prints).
            return _refuse("digest_required", f"Without a person at the keyboard, {args.changeset_command} needs the set digest you looked at, so the decision applies to exactly that. "
                                              f"Run `forgecommand changeset show {set_id}`, read it, then add --digest followed by the digest it printed. Nothing was decided.")
        digest = args.digest or sets.facts(set_id)["set_digest"]
        if args.changeset_command == "approve":
            emit(_submit_local(service, state_dir, "changeset.approve", set_id, {"set_digest": digest, **({"reason": args.reason} if args.reason else {}),
                                                                                          **({"directions": args.directions} if args.directions else {})}))
        else:
            emit(_submit_local(service, state_dir, "changeset.reject", set_id, {"set_digest": digest, "directions": args.directions}))
        return EXIT_OK
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), exc)


def _await_direction(service: Any, result: Any) -> Any:
    """``requests direction``: the planner decides what a direction means on a thread of THIS process, which would end with the command, so the command waits (at most the planner's own time limit
    and a little more) and reports the decision.  A decision that does not arrive in time is reported as pending: the direction is recorded either way and applies at the next step."""
    from .request_flow import STEER_TIMEOUT_SECONDS
    if not isinstance(result, dict) or result.get("decision") is not None or not result.get("direction_id"):
        return result
    _say("The planner is deciding what this direction means; waiting for it (up to a few minutes).", file=sys.stderr)
    deadline = time.monotonic() + STEER_TIMEOUT_SECONDS + 30
    while time.monotonic() < deadline:
        row = service.requests.directions.get(str(result["direction_id"]))  # type: ignore[attr-defined]
        if row.get("decision") is not None:
            return {**result, "decision": row["decision"], "decided_by": row.get("decided_by"), "reason": row.get("reason"),
                    "message": f"The direction is recorded and was decided: {str(row['decision']).replace('_', ' ')} ({row.get('reason') or 'no reason recorded'})."}
        time.sleep(0.5)
    return {**result, "message": "The direction is recorded, but no decision arrived in time. It applies at the next step, and the controller settles it if it is still undecided."}


def _stop_changeset(args: argparse.Namespace, service: Any, state_dir: Path, set_id: str) -> int:
    """``changeset stop`` (FC-22.6): the map's "Stop the whole set", with the same list of unfinished steps shown first.  Several things stop at once, so it follows the confirmation rule of D-051:
    ``--plan`` prints the list and the digest of exactly that list, ``--confirm DIGEST`` stops them for a script (refused if any step moved on), a terminal is asked y/N, and there is no ``--yes``."""
    from .qualification_run import _default_ask, _yes, interactive_terminal
    if args.confirm is not None and not re.fullmatch(r"[0-9a-f]{64}", args.confirm.strip().lower()):
        return _refuse("CHANGESET_BAD_DIGEST", f"--confirm takes the digest that `forgecommand changeset stop {set_id} --plan` printed (64 letters and digits). Nothing was stopped.")
    if not args.plan and args.confirm is None and not interactive_terminal():
        return _refuse("CHANGESET_CONFIRMATION_REQUIRED", f"Stopping a set of work needs a person to see the steps first. Run `forgecommand changeset stop {set_id} --plan` to see them and the digest, then run the same "
                                                           "command with --confirm and that digest, or run it from a terminal. Nothing was stopped.")
    reason = (args.reason or "").strip() or None
    if not args.plan and reason is None and not interactive_terminal():
        return _refuse("CHANGESET_REASON_REQUIRED", "Say why you are stopping this set: add --reason \"...\" (1 to 500 characters of plain words; it is shown in the Status log and kept in the audit record). Nothing was stopped.")
    found = service.precondition("changeset.stop", set_id, {})  # type: ignore[attr-defined]
    facts, digest = found["facts"], found["precondition_digest"]
    if facts.get("state") is None:      # (the facts give no state when the set could not be read: that is not "nothing to stop")
        return _refuse("CHANGESET_UNREADABLE", f"The set {set_id} could not be read, or it is not known to you, so nothing was stopped and nothing is known about its steps. Check it with `forgecommand changeset show {set_id}`.")
    steps = [{key: step.get(key) for key in ("task_id", "repository_id", "state")} for step in facts.get("steps") or []]
    shown = {"set_id": set_id, "state": facts.get("state"), "steps": steps}
    if not steps:
        emit({**shown, "stopped": [], "message": "Every step of this set had already ended, so there was nothing to stop."})
        return EXIT_OK
    if args.plan:
        emit({**shown, "precondition_digest": digest, "next": f"forgecommand changeset stop {set_id} --confirm {digest}"})
        return EXIT_CONFIRMATION_REQUIRED
    if args.confirm is None:
        _say(f"Stopping set {set_id} stops these {len(steps)} unfinished steps; the work they already produced is kept:", file=sys.stderr)
        for step in steps:
            _say(f"- {step['task_id']} ({step['repository_id']}, {step['state']})", file=sys.stderr)
        if not _yes(_default_ask(f"Stop these {len(steps)} steps? [y/N]")):
            emit({**shown, "stopped": [], "message": "You did not answer yes, so nothing was stopped."})
            return EXIT_OK
    elif args.confirm.strip().lower() != digest:
        return _refuse("CHANGESET_PLAN_STALE", f"The steps of set {set_id} are not what that plan listed (a step moved on or ended since), so nothing was stopped. "
                                               f"Make a new plan with `forgecommand changeset stop {set_id} --plan`.")
    if reason is None:      # (only in a terminal: off one, a missing reason was refused above; asked after the y/N, or after --confirm without --reason)
        reason = _default_ask("Why are you stopping this set? (shown in the Status log and kept in the audit record)").strip() or None
        if reason is None:
            emit({**shown, "stopped": [], "message": "You gave no reason, so nothing was stopped. A reason is shown in the Status log and kept in the audit record."})
            return EXIT_OK
    emit(_submit_local(service, state_dir, "changeset.stop", set_id, {"reason": reason}, precondition=digest))
    return EXIT_OK


def _run_runtime(args: argparse.Namespace) -> int:
    """``runtime declare-ended RUNNER_ID`` (P9-01 B): an administrator declares a local agent run ended when its program died on this boot without recording proof.

    Follows the confirmation rule of D-051 as ``changeset stop`` does: ``--plan`` prints what will happen and the digest of exactly that state, ``--confirm DIGEST`` acts for a script (refused if the run
    moved on), a terminal is asked y/N, and there is no ``--yes``.  Whether the run really ended is judged by the controller again when the declaration is made."""
    from .qualification_run import _default_ask, _yes, interactive_terminal
    runner_id = args.runner_id
    try:
        if args.confirm is not None and not re.fullmatch(r"[0-9a-f]{64}", args.confirm.strip().lower()):
            return _refuse("RUNTIME_BAD_DIGEST", f"--confirm takes the digest that `forgecommand runtime declare-ended {runner_id} --plan` printed (64 letters and digits). Nothing was changed.")
        if not args.plan and args.confirm is None and not interactive_terminal():
            return _refuse("RUNTIME_CONFIRMATION_REQUIRED", f"Declaring a run ended needs a person to see what will happen first. Run `forgecommand runtime declare-ended {runner_id} --plan` to see it and the digest, "
                                                            "then run the same command with --confirm and that digest, or run it from a terminal. Nothing was changed.")
        reason = (args.reason or "").strip() or None
        if not args.plan and reason is None and not interactive_terminal():
            return _refuse("RUNTIME_REASON_REQUIRED", "Say why you are declaring this run ended: add --reason \"...\" (1 to 500 characters of plain words; it is kept in the audit record). Nothing was changed.")
        if reason is not None and len(reason) > 500:
            return _refuse("RUNTIME_REASON_TOO_LONG", "The reason is longer than 500 characters. Shorten it. Nothing was changed.")
        _readable_database(args, "runtime")
        _, Controller, *_ = _runtime_components()
        service, state_dir = _controller_intents(Controller.from_root(_root(args.root)))
        found = service.precondition("runtime.declare_ended", runner_id, {})  # type: ignore[attr-defined]
        facts, digest = found["facts"], found["precondition_digest"]
        if not facts["eligible"]:
            return _refuse("RUNTIME_NOT_DECLARABLE", facts["refusal"])
        shown = {"runner_id": runner_id, "task_id": facts["task_id"], "run_state": facts["run_state"], "task_state": facts["task_state"], "will_happen": facts["will_happen"]}
        if args.plan:
            emit({**shown, "precondition_digest": digest, "next": f"forgecommand runtime declare-ended {runner_id} --reason \"why\" --confirm {digest}"})
            return EXIT_CONFIRMATION_REQUIRED
        if args.confirm is None:
            _say(f"Declaring run {runner_id} (task {facts['task_id']}) ended will:", file=sys.stderr)
            for line in facts["will_happen"]:
                _say(f"- {line}", file=sys.stderr)
            if not _yes(_default_ask("Declare this run ended? [y/N]")):
                emit({**shown, "declared": False, "message": "You did not answer yes, so nothing was changed."})
                return EXIT_OK
        elif args.confirm.strip().lower() != digest:
            return _refuse("RUNTIME_PLAN_STALE", f"The run {runner_id} is not as that plan showed it (it moved on, or what the controller finds about its program changed), so nothing was changed. "
                                                 f"Make a new plan with `forgecommand runtime declare-ended {runner_id} --plan`.")
        if reason is None:      # (only in a terminal: off one, a missing reason was refused above)
            reason = _default_ask("Why are you declaring this run ended? (kept in the audit record)").strip() or None
            if reason is None:
                emit({**shown, "declared": False, "message": "You gave no reason, so nothing was changed."})
                return EXIT_OK
        emit(_submit_local(service, state_dir, "runtime.declare_ended", runner_id, {"reason": reason}, precondition=digest))
        return EXIT_OK
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _run_plan_release_hold(args: argparse.Namespace) -> int:
    """``plan release-hold PLAN_ID`` (ECO-D-242): an administrator lifts the hold on a HIGH or CRITICAL plan that a plan template confirmed, through the intent ``plan.release_high_risk``.

    Without ``--confirm`` it prints the plan (the tasks it releases, the template and the risk) and the exact command that releases it, and changes nothing.  With ``--confirm DIGEST`` it runs that
    command: the digest binds the release to the tasks held when the plan was printed, so it is refused if they changed.  A reason is required to release and is kept in the audit trail."""
    from .intents import IntentError, IntentPreconditionFailed
    from . import task_holds
    plan_id = args.plan_id
    try:
        confirm = args.confirm.strip().lower() if args.confirm is not None else None
        if confirm is not None and not re.fullmatch(r"[0-9a-f]{64}", confirm):
            return _refuse("PLAN_RELEASE_BAD_DIGEST", f"--confirm takes the 64-character digest that `forgecommand plan release-hold {plan_id}` printed. Nothing was changed.")
        reason = (args.reason or "").strip() or None
        if confirm is not None and reason is None:
            return _refuse("PLAN_RELEASE_REASON_REQUIRED", "Say why you are releasing this plan: add --reason \"...\" (1 to 500 characters of plain words; it is kept in the audit record). Nothing was changed.")
        _readable_database(args, "plan release-hold")
        _, Controller, *_ = _runtime_components()
        controller = Controller.from_root(_root(args.root))
        service, state_dir = _controller_intents(controller)
        try:
            service.specs["plan.release_high_risk"].validate(plan_id, {"reason": reason or "reading the plan"})  # type: ignore[attr-defined]
            found = service.precondition("plan.release_high_risk", plan_id, {})  # type: ignore[attr-defined]
        except IntentError as exc:
            return _refuse("PLAN_RELEASE_REFUSED", str(exc))
        digest = found["precondition_digest"]
        with controller.db.transaction(immediate=False) as connection:  # type: ignore[attr-defined]
            view = task_holds.release_view(connection, plan_id)
        if not view["tasks"]:
            emit({"plan_id": plan_id, "released": False, "tasks": [], "message": task_holds.PLAN_HIGH_RISK_RELEASE_NOTHING})
            return EXIT_OK
        if confirm is None:
            words = ["forgecommand", *(["--root", str(args.root)] if args.root else []), "plan", "release-hold", plan_id, "--reason", reason or "<why>", "--confirm", digest]
            emit({**view, "tasks": [{"task_id": item["task_id"], "title": item["title"]} for item in view["tasks"]], "precondition_digest": digest,
                  "what_this_does": "A plan template confirmed this high-risk plan, so nobody has read it and its tasks are held. Releasing it lets every task listed here start on the next scheduling pass. "
                                    "Holds a person put on other tasks stay.",
                  "next": shlex.join(words)})
            return EXIT_CONFIRMATION_REQUIRED
        if confirm != digest:
            return _refuse("PLAN_RELEASE_STALE", f"The held tasks of plan {plan_id} are not what that command showed (one was released, held again or finished, or the plan changed), so nothing was changed. "
                                                 f"Read the plan again with `forgecommand plan release-hold {plan_id}`.")
        try:
            emit(_submit_local(service, state_dir, "plan.release_high_risk", plan_id, {"reason": reason}, precondition=confirm))
        except IntentPreconditionFailed:
            return _refuse("PLAN_RELEASE_STALE", f"The held tasks of plan {plan_id} changed while the release was being sent, so nothing was changed. Read the plan again with `forgecommand plan release-hold {plan_id}`.")
        return EXIT_OK
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _run_trace(args: argparse.Namespace) -> int:
    from .trace import trace_task
    try:
        settings, connection_manager = _open_read_only(args, "trace")
        with connection_manager as connection:
            emit(trace_task(connection, args.task_id, settings=settings))
        return 0
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        _emit_error("TRACE_UNAVAILABLE", str(exc))
        return 1


def _run_metrics(args: argparse.Namespace) -> int:
    """Derived from durable rows over a read-only connection: no Controller, no migration, no metrics-table writes."""
    from .metrics import derive
    try:
        _settings, connection_manager = _open_read_only(args, "metrics")
        with connection_manager as connection:
            emit(derive(connection))
        return 0
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        _emit_error("METRICS_UNAVAILABLE", str(exc))
        return 1


def _run_agent_tool_status(args: argparse.Namespace) -> int:
    """``agent-tool status`` (FC-48e1): read-only; the active Fleet's qualified agent tools, their stored copies, and the configured source as a candidate."""
    from .doctor import EXIT_CODES, agent_tool_report
    try:
        settings, connection_manager = _open_read_only(args, "agent-tool status")
        with connection_manager as connection:
            report = agent_tool_report(connection, settings)
        fleet, reason, active, diagnostic = report.fleet_present, report.fleet_note, report.active, report.diagnostic
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        _emit_error("AGENT_TOOL_STATUS_UNAVAILABLE", f"The agent tool state could not be read, so nothing is claimed about it: {exc}")
        return 1
    status = diagnostic.status
    from .qualification_run import container_client_problems
    try:   # 11m2c1: read-only; the wizard offers the fix for each (an unreadable unit adds nothing here: the run already refuses it)
        container_problems = [{"endpoint_id": f.endpoint_id, "unit": f.unit, "fix_command": f.fix_command}
                              for f in container_client_problems(settings, [endpoint.endpoint_id for endpoint in settings.inference_endpoints])]
    except Exception:  # noqa: BLE001
        container_problems = []
    emit({"schema_version": "1.0", "status": status, "exit_code": EXIT_CODES[status], "active_fleet": fleet,
          "active_fleet_note": reason if not fleet else None, "active_tools": active, "candidate": diagnostic.to_object(), "container_client_endpoints": container_problems})
    return int(EXIT_CODES[status])


def _configured_tool_candidates(controller: object) -> dict[str, Any] | None:
    """The bare ``agent-tool qualify``: the configured tool is the candidate on the controller, as the dashboard's button asks (so it works when every model is current).

    When ``agent-tool status`` calls the configured tool the qualified one, it is no candidate: any other cause (a model to renew) is still the job's own, and when there
    is none the refusal says so in status's words, before anything is paused."""
    from . import fleet_requalify as fr
    from .doctor import agent_tool_report
    settings = controller.settings  # type: ignore[attr-defined]
    with controller.db.transaction(immediate=False) as connection:  # type: ignore[attr-defined]
        if agent_tool_report(connection, settings).diagnostic.status != "HEALTHY":
            return {fr.CONTROLLER_MACHINE: fr.SOURCE_CANDIDATE}
        found = fr.assess(connection, settings)
    if found["code"] == fr.NOTHING_TO_DO:
        raise _CliRefusal("AGENT_TOOL_ALREADY_QUALIFIED", "The configured agent tool is the qualified one; there is nothing to qualify. Nothing was paused or changed. "
                          "`forgecommand agent-tool status` shows which tool is configured and which is qualified.")
    return None


def _agent_tool_candidates(args: argparse.Namespace, controller: object) -> dict[str, Any] | None:
    """The ``agent_tool_candidates`` map for ``agent-tool qualify``: None (copy the configured tool first) or one machine's exact triple."""
    from .fleet_requalify import CONTROLLER_MACHINE
    from .runtime.acp import RUNTIME_ADAPTER_ID
    if not args.sha256:
        if args.machine or args.version:
            raise _CliRefusal("USAGE", "--machine and --version name a candidate together with --sha256. Nothing was changed. Add --sha256, or leave all three out to copy the configured tool first.")
        return _configured_tool_candidates(controller)
    machine = args.machine or CONTROLLER_MACHINE
    version = args.version
    if version is None:
        if machine != CONTROLLER_MACHINE:
            raise _CliRefusal("USAGE", f"--version is needed for machine {machine!r}: this controller cannot read a tool stored on another machine. Nothing was changed. Add --version as `agent-tool status` shows it.")
        from .runtime.agent_tool_store import AgentToolStore, AgentToolStoreError
        try:
            version = AgentToolStore(controller.settings.root).lookup(args.sha256).version  # type: ignore[attr-defined]
        except AgentToolStoreError as exc:
            raise _CliRefusal(exc.code, f"{exc} Nothing was changed.") from exc
    return {machine: {"adapter_id": RUNTIME_ADAPTER_ID, "version": version, "sha256": args.sha256}}


def _run_agent_tool_qualify(args: argparse.Namespace, controller: object) -> int:
    """``agent-tool qualify`` (FC-48f3): the same requalify job as the dashboard's, with the candidate agent tool resolved before any case.  It ends ready for a person's yes."""
    from . import fleet_requalify as fr
    from .qualification_run import QualificationRefusal
    candidates = _agent_tool_candidates(args, controller)
    actor = args.actor or _controller_actor(controller)
    requalifier = fr.FleetRequalifier(lambda: controller, progress_sink=_progress_lines(show_endpoint=True, indent="  ", force=True))     # a long run shows each case even when piped; --json still turns it off
    _say(fr.FAILURE_NOTE, file=sys.stderr)   # a requalification pauses new work, so say first that a failure stops the model taking work
    try:
        started = requalifier.start(actor, reason=args.reason, background=False, agent_tool_candidates=candidates)
    except (fr.RequalifyRefused, QualificationRefusal) as exc:
        raise _CliRefusal(getattr(exc, "code", "REQUALIFY_REFUSED"), str(exc)) from exc
    final = fr.view(fr.get_job(controller.db, started["job_id"])) or started  # type: ignore[attr-defined]
    tools = [{"endpoint_id": entry["endpoint_id"], **entry["agent_tool"]} for entry in final["endpoints"] if entry.get("agent_tool")]
    emit({"job_id": final["job_id"], "state": final["state"], "message": final["message"], "agent_tools": tools})
    for tool in tools:
        _say(f"candidate for {tool['endpoint_id']} on {tool['machine']}: {tool['adapter_id']} {tool['version']} {tool['sha256']} ({tool['requested']})", file=sys.stderr)
    if final["state"] != fr.READY_TO_ACTIVATE:
        return EXIT_REFUSED
    _say(f"note: every model passed with the candidate, but nothing is switched yet. A person must say yes to activate it: run `forgecommand agent-tool activate {final['job_id']}` at a terminal, or use 'Activate' in the Fleet requalification notice on the dashboard; until then the active Fleet and its agent tool are unchanged. Not activating, or canceling, changes nothing. "
          "After activating, new work resumes only when dispatch and workers are on: run `forgecommand resume` and `forgecommand workers resume` if they were paused.", file=sys.stderr)
    return EXIT_OK


_ACTIVATE_NEEDS_TERMINAL = ("Activating a new agent tool is a person's decision, so it is never answered by a pipe or a script. Nothing was activated and the job is still waiting. "
                            "What to do next: run `forgecommand agent-tool activate JOB_ID` again from a terminal, or use 'Activate' in the Fleet requalification notice on the dashboard.")


def _agent_tool_activate_needs_terminal() -> None:
    from .qualification_run import interactive_terminal
    if not interactive_terminal():
        raise _CliRefusal("ACTIVATE_NEEDS_TERMINAL", _ACTIVATE_NEEDS_TERMINAL)


def _run_agent_tool_activate(args: argparse.Namespace, controller: object) -> int:
    """``agent-tool activate JOB_ID`` (FC-48s2): the person's yes or no for a requalify job that is ready, at a terminal.  The same decision as the dashboard's
    'Activate'; every refusal and the activation itself are the requalifier's, so this adds no authority.  No leaves the job waiting until it expires."""
    from . import fleet_requalify as fr
    from .qualification_run import QualificationRefusal, _default_ask, _yes
    _agent_tool_activate_needs_terminal()
    actor = args.actor or _controller_actor(controller)
    job_id = args.job_id
    requalifier = fr.FleetRequalifier(lambda: controller)
    try:
        requalifier.sweep()   # a job nobody decided in time has expired; it is shown as what it now is
        job = fr.get_job(controller.db, job_id)  # type: ignore[attr-defined]
        shown = fr.view(job)
        ready = shown["ready"] if shown and shown["state"] == fr.READY_TO_ACTIVATE else None
        if ready is None or ready.get("needs_workstation"):
            # Not ready, unknown, or needing the workstation: the requalifier words the refusal, and refuses before it changes anything.
            requalifier.activate(actor, job_id, "" if ready is None else ready["plan_digest"])
            raise _CliRefusal("REQUALIFY_NOT_READY", "This requalification is not waiting for a decision. Nothing was activated.")   # (unreachable: activate refused above)
        _say(f"Requalification {job_id} for Fleet {ready['fleet_id']} is ready: every role passed, and nothing is switched yet.", file=sys.stderr)
        for model in ready["models"]:
            qualification = model.get("qualification") or {}
            _say(f"  {model['endpoint_id']}: passed ({', '.join(qualification.get('roles', []))}); valid until {time_words.words(qualification.get('expires_at', 'unknown'))}", file=sys.stderr)
        with_tool = False
        for entry in shown["endpoints"]:
            tool = entry.get("agent_tool")
            if tool:
                with_tool = True
                _say(f"candidate for {entry['endpoint_id']} on {tool['machine']}: {tool['adapter_id']} {tool['version']} {tool['sha256']} ({tool['requested']})", file=sys.stderr)
        _say(f"These results can be activated until {time_words.words(ready['expires_at'])}.", file=sys.stderr)
        try:   # a requalification with no agent tool candidate renews the qualification only, so its question and its "no" do not speak of an agent tool
            yes = _yes(_default_ask(f"Activate Fleet {ready['fleet_id']} with this agent tool now? [y/N]" if with_tool else f"Activate the new qualification for Fleet {ready['fleet_id']} now? [y/N]"))
        except (KeyboardInterrupt, EOFError):
            _say("", file=sys.stderr)
            raise _CliRefusal("ACTIVATE_INTERRUPTED", f"Stopped before an answer, so nothing was activated. Requalification {job_id} is still waiting.") from None
        if not yes:
            message = (f"Not activated. The active Fleet{' and its agent tool are' if with_tool else ' is'} unchanged. Requalification {job_id} stays waiting until {time_words.words(ready['expires_at'])}; "
                       f"run `forgecommand agent-tool activate {job_id}` again or use the dashboard to decide before then.")
            emit({"status": "NOT_ACTIVATED", "job_id": job_id, "state": fr.READY_TO_ACTIVATE, "fleet_id": ready["fleet_id"], "expires_at": ready["expires_at"], "message": message})
            return EXIT_OK
        result = requalifier.activate(actor, job_id, ready["plan_digest"])
    except (fr.RequalifyRefused, QualificationRefusal) as exc:
        raise _CliRefusal(getattr(exc, "code", "REQUALIFY_REFUSED"), str(exc)) from exc
    emit({"status": "ACTIVATED", **result})
    return EXIT_OK


def _run_agent_tool_rollback(args: argparse.Namespace, controller: object) -> int:
    """``agent-tool rollback --plan|--confirm`` (FC-48f2): the previous activation's snapshot through the ordinary plan and activate path; no authority of its own."""
    if args.plan:
        stray = [flag for flag, value in (("--plan-file", args.plan_file), ("--event-id", args.event_id), ("--actor", args.actor), ("--reason", args.reason)) if value]
        if stray:
            raise _CliRefusal("USAGE", f"{', '.join(stray)} belong with --confirm; --plan only shows the plan and changes nothing. Nothing was changed.")
        plan = controller.plan_agent_tool_rollback(confirmation_ids=args.confirm_id)  # type: ignore[attr-defined]
        required = controller.fleet_required_confirmation_types(plan)  # type: ignore[attr-defined]
        _OUTPUT.confirmation_types = list(required)       # (the plain-English plan names them; the JSON plan is unchanged)
        emit(plan)
        if not _OUTPUT.json:
            return EXIT_CONFIRMATION_REQUIRED       # the plan's own lines and "What to do next" say what the notes below say, once
        _say(f"note: activating this plan needs {len(required)} confirmation(s), one `fleet confirm-activation` each: {', '.join(required)}. "
              "Name one --confirm-id per type when planning (the ids are part of the plan digest), confirm each against this plan, then run `agent-tool rollback --confirm <plan_digest> --plan-file ...` naming the plan_digest printed above.",
              file=sys.stderr)
        if len(args.confirm_id) < len(required):
            _say(f"note: this plan names {len(args.confirm_id)} confirmation id(s) but needs {len(required)}; plan again with one --confirm-id per type.", file=sys.stderr)
        return EXIT_CONFIRMATION_REQUIRED
    missing = [flag for flag, value in (("--plan-file", args.plan_file), ("--event-id", args.event_id), ("--actor", args.actor), ("--reason", args.reason)) if not value]
    if missing or args.confirm_id:
        raise _CliRefusal("USAGE", "--confirm needs " + (f"{', '.join(missing)}" if missing else "no --confirm-id (confirmation IDs are named when planning)")
                          + ". Plan first with `agent-tool rollback --plan`, save its output to a file, then confirm it. Nothing was changed.")
    plan = _read_canonical(args.plan_file, "rollback plan")
    current = controller.plan_agent_tool_rollback(confirmation_ids=plan.get("confirmation_ids", ()))  # type: ignore[attr-defined]
    if plan.get("plan_digest") != current["plan_digest"]:
        raise _CliRefusal("USAGE", "That plan is not the current rollback plan (the Fleet changed since it was made, or the file is another plan). Nothing was changed. Plan again with `agent-tool rollback --plan`.")
    if args.confirm != plan.get("plan_digest"):
        raise _CliRefusal("USAGE", "The digest given to --confirm is not the digest of the plan in --plan-file. Nothing was changed. Review the plan, then confirm with its exact plan_digest (`agent-tool rollback --plan` prints it).")
    try:
        emit(controller.activate_fleet(event_id=args.event_id, plan=plan, confirmation=args.confirm, actor=args.actor, reason=args.reason))  # type: ignore[attr-defined]
    except ConfirmationRequired:
        raise
    except ConfigurationError as exc:
        # FC-48s6: the activation re-checks the plan, the Fleet's head and its one-time confirmations inside its own write; another activation
        # or rollback that landed first (a second terminal, the dashboard) is refused here, in words.
        raise _CliRefusal("ROLLBACK_REFUSED", f"The rollback was not activated: {exc}. Nothing was changed; the active Fleet is whatever was activated last. "
                          "If another activation or rollback ran at the same time, look at `forgecommand agent-tool status`, then plan again with "
                          "`agent-tool rollback --plan` if you still want to go back.") from exc
    return 0


def _run_doctor_prerequisites(args: argparse.Namespace) -> int:
    """``doctor --prerequisites``: no root, no controller, no database, no log, no network; non-zero unless every check passes."""
    from .doctor_prerequisites import run_prerequisites
    report = run_prerequisites(args.agent_program)
    emit(report)
    _OUTPUT.records.clear()     # nothing is written anywhere, not even the invocation log
    return int(report["exit_code"])


def _run_doctor_read_only(args: argparse.Namespace) -> int:
    if args.prerequisites:
        return _run_doctor_prerequisites(args)
    if args.agent_program is not None:
        _emit_error("USAGE", "--agent-program is used with `doctor --prerequisites`; add --prerequisites, or leave --agent-program out.")
        return 2
    from .doctor import format_doctor, run_doctor_read_only
    try:
        report = run_doctor_read_only(_root(args.root))
    except (ConductorError, OSError, ValueError) as exc:
        _emit_error(_error_code(exc) if isinstance(exc, _CliRefusal) else "DOCTOR_UNAVAILABLE", str(exc))
        return 1
    emit(report)
    return int(report["exit_code"])


def _run_runners(args: argparse.Namespace) -> int:
    """``runners clean``: remove runner directories whose recorded runner identity is provably absent (F-044).

    It constructs no Controller and needs no controller lock: a directory is removed only after a fresh proof that no process,
    attempt lock, or recorded process identity is alive, so it is safe beside a running controller.
    """
    from .config import Settings
    from .runner_cleanup import sweep_runner_directories
    try:
        emit(sweep_runner_directories(Settings.from_root(_root(args.root)), dry_run=args.dry_run).to_object())
        return 0
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        _emit_error(_error_code(exc), exc)
        return _failure_status(exc)


def _run_work_projects_pending(args: argparse.Namespace) -> int:
    """``work-projects pending PROJECT_ID`` (FC-SHADOW-FOLLOWUP 11q-3a): the line the Work page shows above Queue, before anything is queued.  Reads only; nothing is written or started."""
    try:
        controller, _state_dir, _principal = _workstation_controller(args)
        from .projects import WorkProjects
        projects = WorkProjects(controller.db)  # type: ignore[attr-defined]
        if not re.fullmatch(r"pj-[0-9a-f]{16}", args.work_project_id) or projects.get(args.work_project_id) is None:
            raise _CliRefusal("PROJECT_NOT_FOUND", "That project is not known. Check the project id (pj-...) on the Work page.")
        from .intents import IntentService
        pending = IntentService._shadow_pending(_PendingReader(controller), args.work_project_id, projects.current_repositories(args.work_project_id))  # type: ignore[arg-type]
        emit({"work_project_id": args.work_project_id, "shadow_pending": pending})
        return EXIT_OK
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        _emit_error(_error_code(exc) if isinstance(exc, (ConductorError, _CliRefusal)) else "WORK_PROJECTS_PENDING_FAILED", str(exc))
        return _failure_status(exc)


class _PendingReader:
    """The two things ``IntentService._shadow_pending`` reads: the controller and its database."""
    def __init__(self, controller: Any) -> None:
        self._c = controller
        self.db = controller.db

    def _controller(self) -> Any:
        return self._c


def _run_work_projects(args: argparse.Namespace) -> int:
    """``work-projects backfill-group-links [--apply]`` (FC-32.1c): let group projects from before schema 75 follow their group.

    It constructs no Controller and takes no controller lock: it reads and writes only through SQLite transactions (one for each project, judged again inside it), so it is safe beside a running
    controller.  Without ``--apply`` the database is opened read-only.  The audit rows name the operator the way the other operator commands do (the local principal)."""
    from .projects import WorkProjects
    if args.work_projects_command == "pending":
        return _run_work_projects_pending(args)
    try:
        _readable_database(args, "work-projects backfill-group-links")
        from . import jobs_cli
        _settings, database, actor = jobs_cli._open(args, "work-projects", "backfill-group-links", reading=not args.apply)
        from .request_flow import RequestFlow, requests_root
        directory = requests_root(_settings)

        def request_record(request_id: str) -> dict[str, Any] | None:      # (the request files, read the way the projector reads them; one that cannot be read is None)
            try:
                return RequestFlow._read(directory / f"{request_id}.json")
            except ConductorError:
                return None
        result = WorkProjects(database).backfill_group_links(actor=actor or "operator", apply=args.apply, requests=request_record)
        if result["dry_run"] and result["totals"]["would_mark"]:
            result["next"] = [f"Nothing was changed. To make this change, run `forgecommand --root {_root(args.root)} work-projects backfill-group-links --apply`. It is safe beside a running controller and safe to run again."]
        emit(result)
        return EXIT_OK
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        message = str(exc) if isinstance(exc, ConductorError) else (f"The controller database could not be read or written ({exc}). Projects that were already marked stay marked; each project is changed "
                                                                      "in its own transaction, so none is half-changed. Check the database, then run the command again: it is safe to repeat.")
        _emit_error(_error_code(exc) if isinstance(exc, (ConductorError, _CliRefusal)) else "WORK_PROJECTS_BACKFILL_FAILED", message)
        return _failure_status(exc)


def _run_operations(args: argparse.Namespace) -> int:
    """Upgrade, backup, restore, diagnose, and retention commands.  None of them constructs a Controller."""
    from .config import Settings
    try:
        if args.command == "restore":
            if args.restore_command == "use-folder":
                from .restore_use_folder import use_folder
                result = use_folder(args.folder, yes=args.yes, plan_only=args.plan, no_carry=args.no_carry, reason=args.reason, say=lambda line: _say(line, file=sys.stderr) if _OUTPUT.json else _say(line))
                if _OUTPUT.json:
                    emit(result)
                else:
                    for line in result.get("next", []):
                        _say(line)
                return EXIT_CONFIRMATION_REQUIRED if args.plan else EXIT_OK
            from .backups import restore_apply, restore_plan
            if args.restore_command == "plan":
                emit(restore_plan(args.backup_path, args.into_root, local_root=_root(args.root, must_exist=False), expected_sha256=args.expected_sha256))
            else:
                # ECO-D-296: the restored state folder does not exist yet (the target must be empty) and this process creates it 0700, so the record names the effective uid.
                from .intents import LOCAL_PRINCIPAL_PREFIX, ledger_actor
                emit(restore_apply(args.backup_path, args.into_root, confirm=args.confirm, actor=ledger_actor(f"{LOCAL_PRINCIPAL_PREFIX}{os.geteuid()}"), local_root=_root(args.root, must_exist=False),
                                   expected_sha256=args.expected_sha256, accept_unauthenticated=args.accept_unauthenticated,
                                   accept_unverified_config=args.accept_unverified_config))
            return 0
        if args.command == "diagnose":
            from .diagnose import build_bundle
            emit(build_bundle(_root(args.root), args.out))
            return 0
        settings = Settings.from_root(_root(args.root))
        from .intents import recorded_local_actor
        # ECO-D-296: upgrade apply, gc apply and backup create record the principal that owns the state folder, as the other local writes do (ECO-D-277).
        if args.command == "upgrade":
            from .upgrade import apply_upgrade, plan_upgrade
            if args.upgrade_command == "plan":
                emit(plan_upgrade(settings))
            else:
                emit(apply_upgrade(settings, confirm=args.confirm, force_quiesce=args.force_quiesce, actor=recorded_local_actor(Path(settings.database).parent)))
            return 0
        if args.command == "gc":
            from .retention import apply_gc, plan_gc
            emit(plan_gc(settings) if args.gc_command == "plan" else apply_gc(settings, confirm=args.confirm, actor=recorded_local_actor(Path(settings.database).parent)))
            return 0
        from .backups import create_backup, verify_backup
        words = _backup_words(args)
        if words[:1] == ["verify"]:
            if len(words) != 2:
                raise ConductorError("usage: forgecommand backup verify PATH")
            from .backups import load_backup_key
            report = verify_backup(words[1], key=load_backup_key(Path(settings.database).parent))
            emit({key: report[key] for key in ("backup", "schema_version", "database_sha256", "manifest_sha256", "config_included", "file_count", "verified", "authentication")})
        elif words[:1] == ["schedule"]:
            return _run_backup_schedule(args, words[1:])
        elif words in ([], ["create"]):
            if args.keep is not None and not args.scheduled:
                raise ConfigurationError("--keep only applies to scheduled backups: add --scheduled (backups you make by hand are never removed).")
            if args.keep is not None and not 1 <= args.keep <= 365:
                raise ConfigurationError("--keep must be a whole number from 1 to 365.")
            created = create_backup(settings, dest_dir=args.dest, include_config=args.include_config, kind="SCHEDULED" if args.scheduled else "MANUAL",
                                    actor=recorded_local_actor(Path(settings.database).parent))
            if args.keep is not None:
                from .backups import load_backup_key, prune_scheduled
                created["retention"] = prune_scheduled(Path(created["backup"]).parent, args.keep, just_written=created["backup"], key=load_backup_key(Path(settings.database).parent))
            emit(created)
        elif len(words) == 1 and not args.dest and not args.include_config and not _bare_word(words[0]):
            # Legacy single-file form: forgecommand backup FILE.
            from .database import write_verified_database_copy
            emit({"backup": str(write_verified_database_copy(Path(settings.database), Path(words[0]).expanduser().resolve()))})
        else:
            if len(words) == 1 and _bare_word(words[0]):
                raise _CliRefusal("BACKUP_COMMAND_UNKNOWN", f"'{words[0]}' is not a backup command, and a bare word with no folder or file extension is not taken as a file name, so nothing was written. "
                                  "The backup commands are: create, verify PATH, schedule (plan, apply, list, remove). To copy only the database to a file, give a path such as ./copy.db.")
            raise ConductorError("usage: forgecommand backup [create] [--dest DIR] [--include-config] | backup verify PATH | backup FILE")
        return 0
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        _emit_error(_error_code(exc), exc)
        return _failure_status(exc)


def _run_backup_schedule(args: argparse.Namespace, words: list[str]) -> int:
    """backup schedule plan|apply|list|remove: a systemd user timer for scheduled backups (source or workstation installs)."""
    from . import backup_schedule as bs
    if len(words) != 1 or words[0] not in ("plan", "apply", "list", "remove"):
        raise ConfigurationError("usage: forgecommand backup schedule plan|apply|list|remove [--every daily|weekly] [--at HH:MM] [--keep N] [--dest DIR] [--include-config] [--confirm DIGEST]")
    action, root = words[0], _root(args.root)
    keep = 7 if args.keep is None else args.keep
    options = {"every": args.every, "at": args.at, "keep": keep, "dest": args.dest, "include_config": args.include_config}
    if action == "plan":
        result = bs.plan_schedule(root, **options)
    elif action == "apply":
        if not args.confirm:
            raise ConfirmationRequired("`backup schedule apply` needs --confirm DIGEST. Run `forgecommand backup schedule plan` first and confirm the digest it prints. Nothing was changed.")
        result = bs.apply_schedule(root, confirm=args.confirm, **options)
    elif action == "list":
        result = bs.list_schedule(root)
    else:
        result = bs.apply_remove(root, confirm=args.confirm) if args.confirm else bs.plan_remove(root)
    emit(result)
    return EXIT_CONFIRMATION_REQUIRED if result.get("status") == "PLAN" else 0


def _run_policy(args: argparse.Namespace) -> int:
    """Read-only: composes policy from the controller's current policies and retry rules (the files only before the first start imports them); it writes nothing."""
    from .config import Settings
    from .policy_store import POLICIES, RETRY, read_current
    from .profiles import CATALOG_KEY, SECURITY_FLOOR, OperatingPolicyRefusal, effective_policy_for, validate_catalog
    from .repositories import RepositoryRegistry

    def failure(code: str, message: str) -> int:
        _emit_error(code, message)
        return 1

    def describe(profile_name: str) -> dict[str, Any]:
        effective = effective_policy_for(body, profile_name)
        return {"policy_profile": profile_name, "effective_policy_digest": effective.digest, "effective_policy": effective.neutral_payload(),
                "explanation": [f"{item['rule']} = {json.dumps(item['value'], sort_keys=True)}: {item['layer']} ({item['meaning']})" for item in effective.explain()],
                "rules": effective.explain()}

    try:
        settings = Settings.from_root(_root(args.root))
        current = read_current(settings, POLICIES)
        body = current.document
        if args.policy_command == "explain":
            repository = RepositoryRegistry(settings.registry).get(args.repository)
            profile = repository.policy_profile
            database_path = Path(settings.database).expanduser().resolve()
            if database_path.is_file():            # a profile assigned in the controller replaces the registry file's; with no database yet the registry file's is all there is
                try:
                    with closing(sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True, timeout=10)) as handle:
                        row = handle.execute("SELECT policy_profile FROM repositories WHERE repository_id=?", (repository.repository_id,)).fetchone()
                        profile = profile if row is None else str(row[0])
                except sqlite3.Error as exc:
                    raise ConductorError(f"The controller database could not be read ({type(exc).__name__}), so which policy profile {repository.repository_id} uses now is not known; the registry "
                                         "file's profile is not shown in its place. Check the database (forgecommand doctor).") from None
            emit({"schema_version": "1.0", "repository_id": repository.repository_id, **describe(profile), "read_only": True})
            return 0
        if args.profile:
            emit({"schema_version": "1.0", **describe(args.profile), "read_only": True})
            return 0
        profiles = body.get("profiles") if isinstance(body.get("profiles"), dict) else {}
        listing = []
        for name in sorted(profiles):
            try:
                effective = effective_policy_for(body, name)
                listing.append({"policy_profile": name, "status": "VALID", "operating_profile": effective.operating_profile_id, "effective_policy_digest": effective.digest})
            except OperatingPolicyRefusal as exc:
                listing.append({"policy_profile": name, "status": "INVALID", "reason": str(exc)})
        retry = read_current(settings, RETRY)
        emit({"schema_version": "1.0", "policy_version": body.get("version"), "policies_version": current.version, "policies_origin": current.origin,
              "retry_policy_version": retry.document.get("version"), "retry_version": retry.version, "retry_origin": retry.origin,
              "retry_rules": {name: {"action": rule.get("action"), "max_retries": rule.get("max_retries"), "delays_seconds": list(rule.get("delays_seconds") or [])}
                              for name, rule in sorted((retry.document.get("rules") or {}).items()) if isinstance(rule, dict)},
              "policy_profiles": listing,
              CATALOG_KEY: {key: ("VALID" if reason is None else reason) for key, reason in validate_catalog(body).items()},
              "security_floor": {**SECURITY_FLOOR.invariants(), "digest": SECURITY_FLOOR.digest}, "read_only": True})
        return 0
    except OperatingPolicyRefusal as exc:
        return failure(exc.code.upper(), str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return failure("POLICY_FAILURE", str(exc))


def _run_capacity(args: argparse.Namespace) -> int:
    """Read-only capacity pool usage; opens the database like ``status`` and never writes."""
    from .capacity import usage_report
    from .config import Settings
    from .database import CURRENT_SCHEMA_VERSION, read_only_connection
    try:
        settings = Settings.from_root(_root(args.root))
        if not Path(settings.database).exists():
            _emit_error("DATABASE_MISSING", "No controller database exists at this root yet, so there is no capacity to show.")
            return 1
        observed = _peek_schema_version(Path(settings.database))
        if observed != CURRENT_SCHEMA_VERSION:
            _emit_error("SCHEMA_MISMATCH", f"The controller database is schema {observed}, this release needs {CURRENT_SCHEMA_VERSION}. `capacity show` never upgrades a database; start the controller once to upgrade it.")
            return 1
        with read_only_connection(settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            emit(usage_report(connection))
        return 0
    except (ConductorError, OSError, ValueError) as exc:
        _emit_error("CAPACITY_FAILURE", str(exc))
        return 1


def _submit_local(service: object, state_dir: Path, intent_type: str, target: str, params: dict, *, key: str | None = None, precondition: str | None = None, quiet: bool = False) -> object:
    """Send one intent as the local operator and return the controller method's own result.

    The "intent ... succeeded" line is printed only with --json (``quiet`` is kept for callers and no longer changes it); a failed intent always says its id.

    The principal is the OS user (it must own the controller state directory).  A refusal raises; a controller
    refusal is re-raised with the controller's own message, so the command's output stays what it was.
    """
    from .intents import local_principal
    supplied = precondition  # a digest captured when the state was shown to the operator (guided flows); else it is read here
    spec = service.specs.get(intent_type)  # type: ignore[attr-defined]
    if spec is not None and spec.human_only:
        # A human-only decision is bound to the state it was prepared against (FR-08).  The operator still types one
        # command: the digest is read here, immediately before the submission, through the same read-only path the
        # authenticated API exposes at GET /api/v1/intents/precondition.
        principal = local_principal(state_dir)
        # A retry with the same idempotency key must replay the recorded request, so it reuses the digest that
        # request carried rather than binding to whatever state the first attempt has since produced.
        precondition = (key and service.recorded_precondition(principal, key)) or supplied or service.precondition(intent_type, target, params)["precondition_digest"]  # type: ignore[attr-defined]
    outcome = service.submit(local_principal(state_dir), service.new_envelope(intent_type, target, params, idempotency_key=key, precondition_digest=precondition))  # type: ignore[attr-defined]
    if _OUTPUT.json or outcome["outcome"] != "SUCCEEDED":      # a success is told by the command's own sentence; the intent id is for --json and for a failure
        _say(f"intent {outcome['intent_id']} {outcome['outcome'].lower()}", file=sys.stderr)
    if outcome["outcome"] != "SUCCEEDED":
        raise task_refusals.carry(ConductorError(outcome["error"]["message"]), outcome)
    return outcome["result"]


def _run_release_hold(args: argparse.Namespace, controller: object) -> int:
    """``fleet release-hold ENDPOINT``: one digest-bound intent (``fleet.release_hold``).  The server is observed again inside the intent, under the endpoint's run lock; a hold is released only when it matches the active Fleet."""
    from .intents import IntentError, IntentPreconditionFailed
    from .qualification_run import _default_ask, _yes, interactive_terminal
    confirm = args.confirm.strip().lower() if args.confirm is not None else None
    if confirm is not None and not re.fullmatch(r"[0-9a-f]{64}", confirm):
        return _refuse("RELEASE_HOLD_BAD_DIGEST", f"--confirm takes the 64-character digest that `forgecommand fleet release-hold {args.endpoint_id} --plan` printed. Nothing was changed.")
    if not args.plan and confirm is None and not interactive_terminal():
        return _refuse("RELEASE_HOLD_NEEDS_TERMINAL", "Releasing a hold is a decision for a person at a terminal, so it needs one, or a plan digest. Nothing was changed. "
                       f"Run `forgecommand fleet release-hold {args.endpoint_id} --plan`, then run the same command with --confirm and the digest it printed.")
    service, state_dir = _controller_intents(controller)
    try:
        service.specs["fleet.release_hold"].validate(args.endpoint_id, {})  # type: ignore[attr-defined]
        digest = service.precondition("fleet.release_hold", args.endpoint_id, {})["precondition_digest"]  # type: ignore[attr-defined]
    except IntentError as exc:
        return _refuse("RELEASE_HOLD_REFUSED", str(exc))
    from .remote_identity import REPORT_VALID_SECONDS
    check = (f"The machine's newest report is read now. The hold is released only if that report arrived after the hold was set, is no more than {REPORT_VALID_SECONDS // 60} minutes old, "
             "and shows the served model and catalog the active Fleet qualified; its harness, configuration and build are compared with the machine's own tested baseline when it has one."
             if "@" in args.endpoint_id else "The server is observed again now, under the endpoint's run lock, and the hold is released only if what it shows matches the active Fleet.")
    lines = [f"Release the hold on inference endpoint {args.endpoint_id}.", check,
             "Releasing qualifies nothing, stops no running work and changes no configuration."]
    if args.plan:
        emit({"status": "PLAN", "endpoint_id": args.endpoint_id, "lines": lines, "precondition_digest": digest})
        return EXIT_CONFIRMATION_REQUIRED
    if confirm is None:
        for line in lines:
            _say(line, file=sys.stderr)
        if not _yes(_default_ask("Release this hold? [y/N]")):
            emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed.", "endpoint_id": args.endpoint_id})
            return 0
    else:
        digest = confirm
    try:
        result = _submit_local(service, state_dir, "fleet.release_hold", args.endpoint_id, {}, precondition=digest)
    except IntentPreconditionFailed:
        return _refuse("RELEASE_HOLD_PLAN_STALE", "The hold is not what that plan described (it has changed since), so nothing was changed. "
                       f"Make a new plan with `forgecommand fleet release-hold {args.endpoint_id} --plan`.")
    except ConductorError as exc:
        return _refuse("RELEASE_HOLD_REFUSED", str(exc))
    emit({"status": "DONE", "endpoint_id": args.endpoint_id, "result": result})
    return 0


def _run_prepare_change(args: argparse.Namespace, controller: object) -> int:
    """``fleet prepare-change ENDPOINT``: one digest-bound intent (``fleet.prepare_change``).  It holds the endpoint so no new work reaches it; running work is not stopped and nothing is written to ``controller.json``."""
    from .intents import IntentError, IntentPreconditionFailed
    from .qualification_run import _default_ask, _yes, interactive_terminal
    confirm = args.confirm.strip().lower() if args.confirm is not None else None
    if confirm is not None and not re.fullmatch(r"[0-9a-f]{64}", confirm):
        return _refuse("PREPARE_CHANGE_BAD_DIGEST", f"--confirm takes the 64-character digest that `forgecommand fleet prepare-change {args.endpoint_id} --plan` printed. Nothing was changed.")
    if not args.plan and confirm is None and not interactive_terminal():
        return _refuse("PREPARE_CHANGE_NEEDS_TERMINAL", "Holding a model server is a decision for a person at a terminal, so it needs one, or a plan digest. Nothing was changed. "
                       f"Run `forgecommand fleet prepare-change {args.endpoint_id} --plan`, then run the same command with --confirm and the digest it printed.")
    service, state_dir = _controller_intents(controller)
    try:
        service.specs["fleet.prepare_change"].validate(args.endpoint_id, {})  # type: ignore[attr-defined]
        digest = service.precondition("fleet.prepare_change", args.endpoint_id, {})["precondition_digest"]  # type: ignore[attr-defined]
    except IntentError as exc:
        return _refuse("PREPARE_CHANGE_REFUSED", str(exc))
    lines = [f"Hold inference endpoint {args.endpoint_id} so that no new work is sent to it while you change its model.",
             "Work already running there is not stopped, and no configuration is changed. Release the hold later with `forgecommand fleet release-hold`, once the server matches the active Fleet."]
    if args.plan:
        emit({"status": "PLAN", "endpoint_id": args.endpoint_id, "lines": lines, "precondition_digest": digest})
        return EXIT_CONFIRMATION_REQUIRED
    if confirm is None:
        for line in lines:
            _say(line, file=sys.stderr)
        if not _yes(_default_ask("Hold this endpoint? [y/N]")):
            emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was changed.", "endpoint_id": args.endpoint_id})
            return 0
    else:
        digest = confirm
    try:
        result = _submit_local(service, state_dir, "fleet.prepare_change", args.endpoint_id, {}, precondition=digest)
    except IntentPreconditionFailed:
        return _refuse("PREPARE_CHANGE_PLAN_STALE", "The endpoint is not as that plan described (its hold or its running work has changed), so nothing was changed. "
                       f"Make a new plan with `forgecommand fleet prepare-change {args.endpoint_id} --plan`.")
    except ConductorError as exc:
        return _refuse("PREPARE_CHANGE_REFUSED", str(exc))
    emit({"status": "DONE", "endpoint_id": args.endpoint_id, "result": result})
    return 0


def _controller_actor(controller: object) -> str:
    """The actor a local write through ``controller`` records: the principal that owns its state folder (ECO-D-277), never a name from the environment."""
    from .intents import recorded_local_actor
    return recorded_local_actor(Path(controller.settings.database).parent)  # type: ignore[attr-defined]


def _controller_intents(controller: object) -> tuple[object, Path]:
    from .intents import IntentService
    state_dir = Path(controller.settings.database).parent  # type: ignore[attr-defined]
    return IntentService(controller.db, root=controller.settings.root, controller_provider=lambda: controller, holds_plans=False), state_dir  # type: ignore[attr-defined]


def _decider(service: object, state_dir: Path) -> object:
    """The guided flows' one write door: the same ``_submit_local`` every direct command uses, with a digest captured when the state was shown."""
    from .attention import Decider

    def submit(intent_type: str, target: str, params: dict, *, key: str | None = None, precondition: str | None = None) -> object:
        return _submit_local(service, state_dir, intent_type, target, params, key=key, precondition=precondition)

    return Decider(service=service, submit=submit)


def _run_attention(args: argparse.Namespace) -> int:
    """List what waits on a person; in a terminal, walk through it (D-019).  Listing is read-only; only a key press decides anything."""
    from . import attention
    try:
        _readable_database(args, "attention")
        _, Controller, *_ = _runtime_components()
        reader = Controller.from_root(_root(args.root), read_only=True)
        seams = attention.default_seams()
        items = attention.list_items(reader)
        if not items or args.list or _OUTPUT.json or not seams.interactive():
            emit(attention.listing(items, reader, details=bool(args.details)))
            return attention.exit_status(items)

        def decider() -> object:
            service, state_dir = _controller_intents(Controller.from_root(_root(args.root)))
            return _decider(service, state_dir)

        result = attention.walk(lambda: attention.list_items(reader), reader, decider, seams)
        emit(result)
        return EXIT_REFUSED if result["refused"] else EXIT_OK
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _require_reason_unless_guided(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """``task approve|reject|retry`` and ``acknowledge-failures`` take ``--reason`` as before; only a terminal may omit it (it is then asked)."""
    needs = (args.command == "task" and getattr(args, "task_command", None) in {"approve", "reject", "retry"}) or args.command == "acknowledge-failures"
    if needs and getattr(args, "reason", None) is None and not getattr(args, "directions", None):      # (FC-33.2: approve with direction names its words, so the reason is the fixed one)
        from . import attention
        if _OUTPUT.json or not attention.default_seams().interactive():
            parser.error("the following arguments are required: --reason")  # exits with the usage status, as before


def _run_token_grant(args: argparse.Namespace, tokens: Any, principal: Any) -> int:
    """``token grant``: add one scope to an existing human token.  Shows the token and its scopes before and after, asks y/N, and audits it."""
    from .intents import SCOPES
    from .qualification_run import _default_ask, _yes, interactive_terminal
    if args.scope not in SCOPES:
        _emit_error("TOKEN_FAILURE", f"Unknown scope {args.scope[:64]!r}. The scopes are: {', '.join(SCOPES)}. Nothing was granted.")
        return 1
    info = next((item for item in tokens.list() if item["token_id"] == args.token_id), None)
    if info is None:
        _emit_error("TOKEN_FAILURE", f"Token {args.token_id!r} is not known; nothing was granted. Check `forgecommand token list`.")
        return 1
    if info["status"] != "ACTIVE" or info["principal_kind"] != "human":
        why = f"is {info['status'].lower()}" if info["status"] != "ACTIVE" else "belongs to an automation principal"
        _emit_error("TOKEN_FAILURE", f"Token {args.token_id} ({info['principal_id']}) {why}, so it cannot be given this scope. Nothing was granted. "
                    "Issue a new token for a person with `forgecommand token issue` instead.")
        return 1
    before = list(info["scopes"])
    after = sorted({*before, args.scope})
    if not args.yes:
        if not interactive_terminal():
            _emit_error("TOKEN_FAILURE", "Granting a scope is a decision for a person at a terminal, and none is attached, so it cannot ask you to confirm. Nothing was granted. "
                        "Run this command again from a terminal, or add --yes if you are running it from a script.")
            return 1
        for line in (f"Token {args.token_id} belongs to {info['principal_id']} (a person's device) and expires {str(info['expires_at'])[:10]}.",
                     f"  Scopes now:   {', '.join(before)}", f"  Scopes after: {', '.join(after)}"):
            _say(line, file=sys.stderr)
        if not _yes(_default_ask(f"Give {info['principal_id']} the {args.scope} scope? [y/N]")):
            emit({"status": "DECLINED", "token_id": args.token_id, "principal_id": info["principal_id"], "scope": args.scope, "scopes_before": before, "scopes_after": before,
                  "message": "You did not answer yes, so nothing was changed."})
            return 0
    result = tokens.grant_scope(args.token_id, args.scope, actor=principal.principal_id, reason=args.reason)
    emit({"status": "ALREADY_HELD" if result["already_held"] else "GRANTED", **result})
    return 0


def _run_requalify_fleet(args: argparse.Namespace) -> int:
    """``qualification requalify-fleet``: the dashboard's job at the workstation.  Same job, same record, same rules; the question is asked here."""
    import contextlib
    import signal
    import threading
    import time
    from . import fleet_requalify as fr
    from .qualification_run import ACTIVATE_NEEDS_TERMINAL, QualificationRefusal, _default_ask, _yes, interactive_terminal
    wait_only = bool(getattr(args, "no_activate", False))   # --no-activate activates nothing, so it needs no person at a terminal
    if not wait_only and not interactive_terminal():
        _emit_error("ACTIVATE_NEEDS_TERMINAL", ACTIVATE_NEEDS_TERMINAL.replace("--activate", "requalify-fleet").replace("without --activate and then run the commands it prints", "after `qualification run`"))
        return EXIT_REFUSED
    try:
        _readable_database(args, "qualification requalify-fleet")
        _, Controller, *_ = _runtime_components()
        controller = Controller.from_root(_root(args.root))
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))
    requalifier = fr.FleetRequalifier(lambda: controller, progress_sink=_progress_lines(show_endpoint=True, indent="  "))
    previous = signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt())) if threading.current_thread() is threading.main_thread() else None
    job_id = ""
    shown = ""
    _say(fr.FAILURE_NOTE, file=sys.stderr)
    try:
        with controller.db.transaction(immediate=False) as notice_connection:
            for line in fr.rebind_notice(notice_connection):   # QF-6e3b: the same plain notice as the dashboard's
                _say(line, file=sys.stderr)
    except Exception:  # noqa: BLE001 - a notice must never stop the requalification
        pass
    try:
        started = requalifier.start(args.actor, reason=args.reason)
        job_id = started["job_id"]
        while True:
            current = fr.view(fr.get_job(controller.db, job_id))
            if current is None:
                break
            line = f"{current['state_words']}: {current['message']}"
            if line != shown:
                shown = line
                _say(line, file=sys.stderr)
            if current["state"] in (fr.READY_TO_ACTIVATE, *fr.TERMINAL_STATES):
                break
            time.sleep(1.0)
        final = fr.view(fr.get_job(controller.db, job_id)) or started
        outcome: dict[str, Any] = {"job": final, "activation": None}
        if wait_only:
            if final["state"] == fr.READY_TO_ACTIVATE and final.get("ready"):
                ready = final["ready"]
                for model in ready["models"]:
                    qualification = model.get("qualification") or {}
                    _say(f"  {model['endpoint_id']}: passed ({', '.join(qualification.get('roles', []))}); valid until {time_words.words(qualification.get('expires_at', 'unknown'))}", file=sys.stderr)
                _say(f"Requalification {final['job_id']} passed and is waiting for a person; nothing is switched yet. To activate, run `forgecommand agent-tool activate {final['job_id']}` at a terminal, "
                     f"or press Activate on the Fleet and qualification card. It can be activated until {time_words.words(ready['expires_at'])}; until then the active Fleet is unchanged.", file=sys.stderr)
                if ready.get("needs_workstation"):
                    _say(f"Activating needs the workstation: {ready['needs_workstation']}", file=sys.stderr)
            emit(final)
            return EXIT_OK if final["state"] == fr.READY_TO_ACTIVATE else EXIT_REFUSED
        if final["state"] == fr.READY_TO_ACTIVATE and final.get("ready"):
            ready = final["ready"]
            for model in ready["models"]:
                qualification = model.get("qualification") or {}
                _say(f"  {model['endpoint_id']}: passed ({', '.join(qualification.get('roles', []))}); valid until {time_words.words(qualification.get('expires_at', 'unknown'))}", file=sys.stderr)
            if ready.get("needs_workstation"):
                outcome["activation"] = {"status": "NOT_OFFERED", "reason": ready["needs_workstation"]}
                requalifier.cancel(args.actor, job_id)
            elif _yes(_default_ask(f"Activate Fleet {final['fleet_id']} now? [y/N]")):
                outcome["activation"] = {"status": "ACTIVATED", **requalifier.activate(args.actor, job_id, ready["plan_digest"])}
            else:
                outcome["activation"] = {"status": "DECLINED", **requalifier.cancel(args.actor, job_id)}
            outcome["job"] = fr.view(fr.get_job(controller.db, job_id)) or final
    except KeyboardInterrupt:
        if job_id:
            with contextlib.suppress(Exception):
                requalifier.cancel(args.actor, job_id)
            requalifier.wait(job_id, 60.0)
        from .qualification_run import controller_state_report
        report = controller_state_report(controller, _root(args.root))
        _emit_error("REQUALIFY_INTERRUPTED", " ".join(["Stopped. The previous Fleet is still active and was not changed; running work was not touched.", report["controller_words"], *report["next"]]))
        return EXIT_REFUSED
    except (fr.RequalifyRefused, QualificationRefusal) as exc:
        _emit_error(getattr(exc, "code", "REQUALIFY_REFUSED"), str(exc))
        return EXIT_REFUSED
    except (ConductorError, OSError) as exc:
        _emit_error(_error_code(exc), str(exc))
        return EXIT_REFUSED
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)
    emit(outcome)
    state = outcome["job"]["state"] if outcome["job"] else "UNKNOWN"
    return EXIT_OK if state in (fr.ACTIVATED, fr.DECLINED) or (outcome["activation"] or {}).get("status") in {"DECLINED", "NOT_OFFERED"} else EXIT_REFUSED


def _run_requalify_status(args: argparse.Namespace) -> int:
    """``qualification requalify-status``: the dashboard's ``GET /api/v1/fleet-requalify`` body, read-only.  No sweep and no settle: a job nobody decided in time shows as it is stored."""
    from . import fleet_requalify as fr
    try:
        settings, connection_manager = _open_read_only(args, "qualification requalify-status")
        with connection_manager as connection:
            body = fr.read_snapshot(connection, settings, now=datetime.now(UTC))
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), f"The requalification state could not be read, so nothing is claimed about it: {exc}")
    emit(body)
    return EXIT_OK


def _run_token(args: argparse.Namespace) -> int:
    """Token administration: local operator only, never through the network."""
    def failure(message: str) -> int:
        _emit_error("TOKEN_FAILURE", message)
        return 1

    try:
        from .config import Settings
        from .database import Database
        from .intents import OperatorTokens, local_principal, parse_duration
        settings = Settings.from_root(_root(args.root))
        state_dir = Path(settings.database).parent
        principal = local_principal(state_dir)
        if "admin:tokens" not in principal.scopes:
            return failure("Token administration needs the admin:tokens scope.")
        scopes: list[str] = []
        if args.token_command == "issue":
            from .intents import TOKEN_PRESETS
            scopes = list(args.scope)
            if args.preset:
                if args.preset == "dashboard-actions" and args.kind != "human":
                    return failure("The dashboard-actions preset lets a person approve, cancel and submit work from the dashboard, so it is for a human principal only (use --kind human). "
                                   "An automation principal can be given individual scopes with --scope. Nothing was issued.")
                scopes = sorted({*scopes, *TOKEN_PRESETS[args.preset]})
            if not scopes:
                return failure("Say what the token may do: add --preset dashboard-read, --preset dashboard-actions, --preset hub-read, or at least one --scope. Nothing was issued.")
            if args.origin:   # checked before anything is issued: a bad address must not leave a token nobody saw
                from .admin import AdminInvalid, AdminService
                try:
                    AdminService._origin(args.origin)
                except AdminInvalid as exc:
                    return failure(f"{exc} Nothing was issued.")
        if args.token_command == "list":
            # Read-only: never creates, migrates, or writes the database (FR-34).
            from .database import ReadOnlyDatabase
            _readable_database(args, "token list")
            emit({"schema_version": "1.0", "tokens": OperatorTokens(ReadOnlyDatabase(settings.database)).list()})
            return 0
        database_path = Path(settings.database)
        if database_path.exists():
            # issue/revoke write audit rows, so a database from another release is refused, never upgraded here.
            from .database import CURRENT_SCHEMA_VERSION
            observed = _peek_schema_version(database_path)
            if observed != CURRENT_SCHEMA_VERSION:
                return _refuse("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. "
                               f"`token {args.token_command}` never upgrades a database, so it changed nothing. Use the matching release, or run the explicit, backed-up `forgecommand upgrade plan`.")
        database = Database(settings.database); database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
        tokens = OperatorTokens(database)
        if args.token_command == "grant":
            return _run_token_grant(args, tokens, principal)
        if args.token_command == "issue":
            issued = tokens.issue(principal_id=args.principal, kind=args.kind, scopes=scopes, expires_in_seconds=parse_duration(args.expires_in), actor=principal.principal_id)
            issued.update(_token_qr(args, issued["token"], state_dir))   # the sign-in link always; the picture unless --no-qr
            emit(issued)
        elif args.token_command == "revoke":
            emit(tokens.revoke(args.token_id, actor=principal.principal_id, reason=args.reason))
        return 0
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return failure(str(exc))


def _token_qr(args: argparse.Namespace, token: str, state_dir: Path) -> dict[str, Any]:
    """The QR code for a new token: a sign-in link when the dashboard's address is known, the token alone otherwise (Stage 17a.2).  Keys are named so the
    CLI log redacts them; a code that does not fit is simply left out (the text above it is the token)."""
    from . import qr
    from .admin import AdminInvalid, AdminService
    from .intents import api_listener_status
    origin = getattr(args, "origin", None)
    if origin:
        try:
            origin = AdminService._origin(origin)
        except AdminInvalid as exc:
            raise _CliRefusal("TOKEN_FAILURE", f"{exc} Nothing was issued.") from exc
    else:
        known = api_listener_status(state_dir).get("allowed_origins") or []
        origin = next((item for item in known if isinstance(item, str) and len(item) <= 100), None)
    link = f"{origin}/#token={token}" if origin else None
    out: dict[str, Any] = {"token_link": link}
    if getattr(args, "no_qr", False):
        return out
    try:
        picture = qr.encode(link or token).terminal()
    except qr.QrTooLong:
        return out
    return {**out, "token_qr": picture, "token_qr_shows": "the sign-in link" if link else "the token only"}


def _confirm_account_change(args: argparse.Namespace, lines: list[str], question: str, *, subject: str = "Changing who can see and do what") -> bool:
    """Show what will change and ask y/N (``--yes`` for scripts).  A terminal is needed to be asked; without one nothing changes."""
    from .qualification_run import _default_ask, _yes, interactive_terminal
    if args.yes:
        return True
    if not interactive_terminal():
        raise _CliRefusal("ACCOUNT_NEEDS_TERMINAL", f"{subject} is a decision for a person at a terminal, and this command is not running in one, so nobody could be asked. "
                          "Nothing was changed. Add --yes to confirm when not run in a terminal (a script or a pipe), or run the same command again from a terminal and answer the question.")
    for line in lines:
        _say(line, file=sys.stderr)
    return _yes(_default_ask(question + " [y/N]"))


def _run_admin(args: argparse.Namespace) -> int:
    """``admin emergency ...``: the emergency local administrator.  Workstation only, never through the network (D-028 addendum)."""
    from . import qr
    from .admin import AdminError, EmergencyAdmin
    try:
        from .config import Settings
        from .database import CURRENT_SCHEMA_VERSION, Database, ReadOnlyDatabase
        from .intents import emergency_address, local_principal
        settings = Settings.from_root(_root(args.root))
        verb = args.emergency_command
        clock = lambda: datetime.now(UTC)   # noqa: E731
        if verb == "status":
            _readable_database(args, "admin emergency status")
            emit({**EmergencyAdmin(ReadOnlyDatabase(settings.database), clock=clock, monotonic=time.monotonic).status(), "address": emergency_address(Path(settings.database).parent)})
            return 0
        principal = local_principal(Path(settings.database).parent)
        database_path = Path(settings.database)
        if verb == "link":
            origin = _emergency_link_origin(args, Path(settings.database).parent)   # a bad option is refused before anything else is looked at
        if database_path.exists():
            observed = _peek_schema_version(database_path)
            if observed != CURRENT_SCHEMA_VERSION:
                return _refuse("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. "
                               f"`admin emergency {verb}` never upgrades a database, so it changed nothing. Use the matching release, or run the explicit, backed-up `forgecommand upgrade plan`.")
        database = Database(settings.database)
        database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
        store = EmergencyAdmin(database, clock=clock, monotonic=time.monotonic)
        subject = "Setting up or changing the emergency administrator"
        declined = {"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."}
        if verb == "link":
            outstanding = store.link_state()
            lines = [f"Issue a one-time emergency sign-in link that works for {args.minutes} minute{'s' if args.minutes != 1 else ''} and once.",
                     "Whoever opens it in a browser that reaches this controller signs in as the emergency administrator: admin changes only, 15 minutes without a request or an hour in all.",
                     "It replaces the link issued earlier, which stops working." if outstanding else "No earlier link is waiting. A new link replaces an unused one.",
                     "The link is shown once and only its digest is stored. The emergency passphrase is not needed and not changed.",
                     "Every use is recorded and shown as a red notice on Status until an administrator acknowledges it."]
            if not _confirm_account_change(args, lines, "Issue the emergency link?", subject="Issuing an emergency sign-in link"):
                emit(declined)
                return 0
            made = store.issue_link(actor=principal.principal_id, minutes=args.minutes, origin_host=urlsplit(origin).hostname if origin else None)
            full = f"{origin}/sign-in#emergency={made['secret']}" if origin else made["secret"]
            emit({"status": "ISSUED", "emergency_link_secret": full, "link_form": "link" if origin else "secret_only", "origin": origin, "issued_at": made["issued_at"],
                  "expires_at": made["expires_at"], "works_once": True, "replaced_earlier_link": made["replaced"], "minutes": args.minutes})
            return 0
        if verb in {"init", "rotate"}:
            exists = store.row() is not None
            if verb == "init" and exists:
                return _refuse("EMERGENCY_REFUSED", "An emergency administrator is already set up, so nothing was changed. To replace its passphrase, run `forgecommand admin emergency rotate`.")
            if verb == "rotate" and not exists:
                return _refuse("EMERGENCY_REFUSED", "No emergency administrator is set up yet, so there is nothing to rotate. Set it up with `forgecommand admin emergency init`.")
            lines = (["Set up the emergency administrator.", "A long passphrase is generated and shown once. Only a salted hash of it is stored; it cannot be shown again.",
                      "Store it offline: on paper in a safe place, or in a password manager that is not on this machine."] if verb == "init" else
                     ["Replace the emergency administrator's passphrase.", "The old passphrase stops working at once, and an open emergency session ends at its next request. The new one is shown once and only a hash is stored.",
                      "Store it offline: on paper in a safe place, or in a password manager that is not on this machine."])
            if not _confirm_account_change(args, lines, "Set up the emergency administrator?" if verb == "init" else "Replace the emergency passphrase?", subject=subject):
                emit(declined)
                return 0
            made = store.initialize(actor=principal.principal_id) if verb == "init" else store.rotate(actor=principal.principal_id)
            result: dict[str, Any] = {"status": "CREATED" if verb == "init" else "ROTATED", **made, "address": emergency_address(Path(settings.database).parent)}
            if not args.no_qr:
                result["passphrase_qr"] = qr.encode(made["passphrase"]).terminal()
            emit(result)
            return 0
        waiting = store.status()["waiting_for_acknowledgement"]
        if not _confirm_account_change(args, ["Acknowledge the emergency administrator's last use." if waiting else "No use of the emergency administrator is waiting to be acknowledged.",
                                              "The red notice on Status goes away. The use stays in the audit trail."], "Acknowledge it?", subject="Acknowledging a use of the emergency administrator"):
            emit(declined)
            return 0
        emit({"status": "ACKNOWLEDGED" if waiting else "NOTHING_WAITING", **store.acknowledge(actor=principal.principal_id)})
        return 0
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except AdminError as exc:
        return _refuse("EMERGENCY_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _emergency_link_origin(args: argparse.Namespace, state_dir: Path) -> str | None:
    """The dashboard address an emergency link names.  A given address must be https, or http to this machine's own loopback address; refused before anything is issued.  With none given:
    the first address the controller was started for that is safe to use, else None (the secret is then shown alone, with where to paste it)."""
    minutes = getattr(args, "minutes", 10)
    if isinstance(minutes, bool) or not 1 <= minutes <= 30:
        raise _CliRefusal("EMERGENCY_REFUSED", "--minutes is 1 to 30: the link works for that many minutes if nobody uses it. Nothing was changed.")

    def usable(address: str) -> bool:
        parts = urlsplit(address)
        return parts.scheme == "https" or (parts.scheme == "http" and (parts.hostname or "") in {"127.0.0.1", "localhost", "::1"})

    if getattr(args, "origin", None):
        from .intents import api_listener_status
        origin = _setup_origin(args, state_dir)
        if origin is not None and not usable(origin):
            raise _CliRefusal("EMERGENCY_REFUSED", f"{origin} is plain http to another machine, so a sign-in link for it would cross the network unprotected. Nothing was changed. "
                              "Use an https address, or reach the controller through a port-forward to 127.0.0.1 and pass that address.")
        if origin is not None:
            parts = urlsplit(origin)
            listed = {str(item).rstrip("/") for item in api_listener_status(state_dir).get("allowed_origins") or []}
            if (parts.hostname or "") not in {"127.0.0.1", "localhost", "::1"} and origin.rstrip("/") not in listed:
                raise _CliRefusal("EMERGENCY_REFUSED", f"{origin} is not an address this controller was set up to serve, and the link carries the secret, so it would be handed to whoever runs that address. Nothing was changed. "
                                  f"To allow it, run `forgecommand setup setting api_allow_origins --add {origin}`, or reach the controller through a port-forward to 127.0.0.1 and pass that address.")
        return origin
    from .intents import api_listener_status
    known = api_listener_status(state_dir).get("allowed_origins") or []
    return next((item for item in known if isinstance(item, str) and len(item) <= 100 and usable(item)), None)


def _setup_origin(args: argparse.Namespace, state_dir: Path) -> str | None:
    """The dashboard address a setup link names: the one given, or the first address the listener was started for.  A bad address is refused before anything is issued."""
    from .admin import AdminInvalid, AdminService
    from .intents import api_listener_status
    origin = getattr(args, "origin", None)
    if origin:
        try:
            return AdminService._origin(origin)
        except AdminInvalid as exc:
            raise _CliRefusal("ACCOUNT_REFUSED", f"{exc} Nothing was changed.") from exc
    known = api_listener_status(state_dir).get("allowed_origins") or []
    return next((item for item in known if isinstance(item, str) and len(item) <= 100), None)


def _setup_code_qr(args: argparse.Namespace, code: str, origin: str | None) -> dict[str, Any]:
    """The QR code for a setup code: a sign-in link (``<dashboard>/sign-in#setup=<code>``) when the dashboard's address is known, the code alone otherwise (Stage 17a.4).  The keys are
    named so the CLI log redacts them; a code that does not fit is left out (the text above it is the code)."""
    from . import qr
    from .credentials import setup_link
    link = setup_link(origin, code)
    out: dict[str, Any] = {"setup_code_link": link}
    if not getattr(args, "no_qr", False):
        try:
            out.update({"setup_code_qr": qr.encode(link or code).terminal(), "setup_code_qr_shows": "the sign-in link" if link else "the setup code only"})
        except qr.QrTooLong:
            pass
    return out


def _run_credentials(args: argparse.Namespace, verb: str, db: Any, actor: str | None, state_dir: Path, declined: dict[str, Any]) -> int:
    """``account setup-code | reset-password | sessions | end-sessions``: how a person signs in (Stage 17a.4, D-035).  Workstation only; each change is shown and asked y/N."""
    from .credentials import CredentialError, Credentials, SETUP_CODE_HOURS
    try:
        credentials = Credentials(db)
        account = credentials.lookup(args.name)
        status = credentials.status_of(account["account_id"])
        name = account["name"]
        if verb == "sessions":
            emit({"account": name, "state": "removed" if account["removed"] else account["state"], "sessions": credentials.sessions_of(account["account_id"]), "password": status["has_password"],
                  "authenticator": status["authenticator"], "setup_code": status["setup_code"]})
            return 0
        if account["removed"] or account["state"] != "active":
            return _refuse("ACCOUNT_REFUSED", f"The account {name} is {'removed and can no longer be used' if account['removed'] else 'disabled'}, so nothing was changed. "
                           + ("" if account["removed"] else f"Enable it first: forgecommand account enable {oc._q(str(name))}"))
        if verb == "end-sessions":
            count = len(credentials.sessions_of(account["account_id"]))
            lines = [f"End every password sign-in of {name} ({count} active now).", "They sign in again with their password. Passwords, authenticators and access tokens are untouched."]
            if not _confirm_account_change(args, lines, f"End {count} sign-in{'s' if count != 1 else ''} of {name}?"):
                emit(declined)
                return 0
            done = credentials.end_sessions(args.name, actor=actor, reason="ended at the workstation")
            emit({"status": "SESSIONS_ENDED" if done["sessions_ended"] else "NO_SESSIONS", **done})
            return 0
        reset = verb == "reset-password"
        clearing = bool(getattr(args, "clear_authenticator", False)) and reset
        origin = _setup_origin(args, state_dir)
        if reset:
            lines = [f"Reset the password of {name}.", "Their password stops working now." if status["has_password"] else f"{name} has no password yet.",
                     f"Every sign-in of the account ends now ({status['sessions']} active).", f"A new one-time setup code is shown once; it works for {SETUP_CODE_HOURS} hours. {name} uses it to choose a new password."]
            if status["authenticator"] != "none":
                lines.append("Their authenticator is cleared; they set it up again afterward." if clearing else "Their authenticator is kept: they still need its code to sign in. Use --clear-authenticator if they lost it.")
        else:
            lines = [f"Issue a setup code for {name}.", f"The code works once and for {SETUP_CODE_HOURS} hours. {name} enters it on the sign-in page and chooses their own password; you never see or set it.",
                     "It replaces the earlier code." if status["setup_code"] else "It is shown once."]
            if status["has_password"]:
                lines.append(f"{name} already has a password: it keeps working until the code is used. Use reset-password to stop it working now.")
        if not _confirm_account_change(args, lines, f"{'Reset the password of' if reset else 'Issue a setup code for'} {name}?"):
            emit(declined)
            return 0
        done = credentials.issue_setup_code(args.name, actor=actor, reset=reset, clear_authenticator=clearing)
        code = str(done["once"]["setup_code"])
        result = {"status": "RESET" if reset else "ISSUED", "account": name, "expires_at": done["expires_at"], "setup_code": code, "sessions_ended": done["sessions_ended"],
                  "authenticator_cleared": done["authenticator_cleared"], "replaced_earlier_code": done["replaced_earlier_code"], **_setup_code_qr(args, code, origin)}
        emit(result)
        return 0
    except CredentialError as exc:
        return _refuse("ACCOUNT_REFUSED", str(exc))


def _run_accounts(args: argparse.Namespace) -> int:
    """``account ...`` and ``share ...``: people, their devices and per-project sharing.  Local operator only, never through the network (D-033)."""
    from . import accounts as acc
    try:
        from .config import Settings
        from .database import CURRENT_SCHEMA_VERSION, Database, ReadOnlyDatabase
        from .intents import local_principal
        settings = Settings.from_root(_root(args.root))
        group = args.command
        verb = getattr(args, f"{group}_command")
        reading = verb in {"list", "sessions"}
        if reading:
            _readable_database(args, f"{group} {verb}")
            store = acc.Accounts(ReadOnlyDatabase(settings.database))
        else:
            principal = local_principal(Path(settings.database).parent)
            database_path = Path(settings.database)
            if database_path.exists():
                observed = _peek_schema_version(database_path)
                if observed != CURRENT_SCHEMA_VERSION:
                    return _refuse("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. "
                                   f"`{group} {verb}` never upgrades a database, so it changed nothing. Use the matching release, or run the explicit, backed-up `forgecommand upgrade plan`.")
            database = Database(settings.database)
            database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
            store = acc.Accounts(database)
        actor = None if reading else principal.principal_id
        db = store.db
        declined = {"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."}
        if group == "account":
            if verb == "list":
                emit({"accounts": store.list(), "unattached_devices": store.unattached_devices(), "accounts_in_use": acc.accounts_exist(db)})
            elif verb == "create":
                first = not acc.accounts_exist(db)
                lines = [f"Create the account {args.name} with the {acc.ROLE_WORDS[args.role]} role."]
                if first:
                    lines.append("This is the first account. From now on, person-based access is in force: a device that belongs to no account sees and changes only what it asked for itself.")
                    lines.append("Attach each person's devices right after (the commands are printed afterward).")
                if not _confirm_account_change(args, lines, f"Create the account {args.name}?"):
                    emit(declined)
                    return 0
                made = store.create(args.name, args.role, actor=actor)
                loose = store.unattached_devices()
                emit({"status": "CREATED", **made, "unattached_devices": loose, "attach_commands": acc.example_attach_commands(loose, made["name"]) if made["first_account"] else []})
            elif verb == "attach":
                info = store.resolve_device(args.device)
                lines = [f"Attach the device {info['principal_id']} to the account {args.account}.",
                         "Its past requests, plans and tasks become that account's and are shown as its own on every device of the account; nothing is rewritten."]
                if info["account"] is not None and info["account"]["name"].lower() != args.account.lower():
                    lines.append(f"It belongs to {info['account']['name']} now, so this will be refused: detach it first.")
                if not _confirm_account_change(args, lines, f"Attach {info['principal_id']} to {args.account}?"):
                    emit(declined)
                    return 0
                changed = store.attach(args.device, args.account, actor=actor)
                emit({"status": "ALREADY_ATTACHED" if changed["unchanged"] else "ATTACHED", **changed})
            elif verb == "detach":
                info = store.resolve_device(args.device)
                who = "no account" if info["account"] is None else info["account"]["name"]
                lines = [f"Detach the device {info['principal_id']} from {who}.", "It will then see and change only the requests it asked for itself. Its past requests stay as they are."]
                if not _confirm_account_change(args, lines, f"Detach {info['principal_id']}?"):
                    emit(declined)
                    return 0
                changed = store.detach(args.device, actor=actor)
                emit({"status": "NOT_ATTACHED" if changed["unchanged"] else "DETACHED", **changed})
            elif verb == "set-role":
                lines = [f"Change the role of {args.name} to {acc.ROLE_WORDS[args.role]}."]
                if args.role == "admin":
                    lines.append("An admin sees and manages everyone's work and the accounts.")
                if not _confirm_account_change(args, lines, f"Make {args.name} an {args.role}?" if args.role == "admin" else f"Make {args.name} an operator?"):
                    emit(declined)
                    return 0
                changed = store.set_role(args.name, args.role, actor=actor)
                emit({"status": "UNCHANGED" if changed["unchanged"] else "ROLE_CHANGED", **changed})
            elif verb in {"setup-code", "reset-password", "sessions", "end-sessions"}:
                return _run_credentials(args, verb, db, actor, Path(settings.database).parent, declined)
            elif verb == "rename":
                if not _confirm_account_change(args, [f"Rename the account {args.name} to {args.to}. Its devices, requests and sharing stay with it."], f"Rename {args.name} to {args.to}?"):
                    emit(declined)
                    return 0
                emit({"status": "RENAMED", **store.rename(args.name, args.to, actor=actor)})
            else:
                disabling = verb == "disable"
                lines = ([f"Disable the account {args.name}. Every device of the account is refused until it is enabled again.", "Nothing is deleted: its requests and sharing stay as they are."]
                         if disabling else [f"Enable the account {args.name} again. Its devices work again."])
                if not _confirm_account_change(args, lines, f"{'Disable' if disabling else 'Enable'} {args.name}?"):
                    emit(declined)
                    return 0
                changed = store.set_state(args.name, "disabled" if disabling else "active", actor=actor)
                emit({"status": "UNCHANGED" if changed["unchanged"] else ("DISABLED" if disabling else "ENABLED"), **changed})
            return 0
        if verb == "list":
            emit({"shares": store.shares(args.project), "assigned_owners": store.assigned_owners(), "project": args.project})
        elif verb == "grant":
            lines = [f"Share the project {args.project} with {args.to} at the {args.level} level.", f"At that level they can {acc.LEVEL_WORDS[args.level]}.",
                     "Sharing covers all of the project's requests and tasks, present and future."]
            if not _confirm_account_change(args, lines, f"Share {args.project} with {args.to} ({args.level})?"):
                emit(declined)
                return 0
            changed = store.grant(args.project, args.to, args.level, actor=actor)
            emit({"status": "UNCHANGED" if changed["unchanged"] else "SHARED", **changed})
        elif verb == "revoke":
            if not _confirm_account_change(args, [f"Stop sharing {args.project} with {args.to}.", "They keep their own requests; they lose access to everyone else's work in the project."],
                                           f"Stop sharing {args.project} with {args.to}?"):
                emit(declined)
                return 0
            changed = store.revoke(args.project, args.to, actor=actor)
            emit({"status": "NOT_SHARED" if changed["unchanged"] else "REVOKED", **changed})
        else:
            if not _confirm_account_change(args, [f"Make {args.to} the owner of {args.project}.", "The owner sees all of the project's work and can share it with others."],
                                           f"Make {args.to} the owner of {args.project}?"):
                emit(declined)
                return 0
            changed = store.set_owner(args.project, args.to, actor=actor)
            emit({"status": "UNCHANGED" if changed["unchanged"] else "OWNER_ASSIGNED", **changed})
        return 0
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc) if not isinstance(exc, acc.AccountError) else "ACCOUNT_REFUSED", str(exc))


def _run_folder(args: argparse.Namespace) -> int:
    """``folder history`` and ``folder accept-history``: the administrator's way forward when a person's folder with Git is on a commit that does not descend from the managed ``main`` (FC-37.13e2, D-147).
    Local operator only, never through the network, as ``account`` is; no route or intent reaches it."""
    from . import folder_history as fh
    try:
        from .config import Settings
        from .database import CURRENT_SCHEMA_VERSION
        from .intents import local_principal
        from .request_authority import Viewer
        settings = Settings.from_root(_root(args.root))
        reading = args.folder_command == "history"
        if reading:
            _readable_database(args, "folder history")
        else:
            observed = _peek_schema_version(Path(settings.database)) if Path(settings.database).exists() else None
            if observed != CURRENT_SCHEMA_VERSION:
                return _refuse("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. `folder accept-history` never upgrades a database, so it moved nothing. "
                               "Use the matching release, or run the explicit, backed-up `forgecommand upgrade plan`.")
        _, Controller, *_ = _runtime_components()
        controller = Controller.from_root(_root(args.root), read_only=reading)  # type: ignore[attr-defined]
        principal = local_principal(Path(settings.database).parent)
        viewer = Viewer(controller.db, principal.principal_id, is_local=True, is_human=True)  # type: ignore[attr-defined]
        folders = controller.settings.writable_folders  # type: ignore[attr-defined]
        facts = fh.history(controller, args.path, folders, viewer)
        if reading:
            emit(facts)
            return 0
        commit, reason = fh.arguments(args.commit, args.reason)
        steps = fh.open_steps(controller, facts["repository_id"])
        refusal = fh.refusal_of(facts, commit, steps)
        if refusal is not None:
            raise refusal
        if not _confirm_account_change(args, fh.plan_lines(facts, commit, reason), "Accept this history and move the managed copy?", subject="Moving a folder's managed history"):
            emit({"status": "DECLINED", "message": "You did not answer yes, so nothing was moved."})
            return 0
        emit(fh.accept(controller, args.path, folders, viewer, commit=commit, reason=reason, actor=principal.principal_id))
        return 0
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


# The largest file `settings import` reads.  `settings export` writes the document indented, and one at the 262,144-character document limit (D-053) with the full 200 skills, 200 connections
# and 400 assignments measures about 361,000 bytes (FC-20.3a), so 1 MiB leaves a margin of nearly three times for the indentation of any shape of document.
SETTINGS_IMPORT_MAX_BYTES = 1024 * 1024


def _read_settings_file(path_value: str) -> Any:
    try:
        return json.loads(_bounded_regular_utf8(path_value, limit=SETTINGS_IMPORT_MAX_BYTES, label="settings file"))
    except ConductorError as exc:
        raise _CliRefusal("SETTINGS_REFUSED", f"The settings file {path_value[:120]!r} could not be read ({exc}). It must be a regular UTF-8 JSON file of at most {SETTINGS_IMPORT_MAX_BYTES // 1024} KiB "
                          "written by `forgecommand settings export`. Nothing was changed.") from exc
    except ValueError as exc:
        raise _CliRefusal("SETTINGS_REFUSED", f"The settings file {path_value[:120]!r} is not valid JSON ({str(exc)[:80]}). Nothing was changed.") from exc


def _settings_history_summary(versions: list[dict[str, Any]], current: Any) -> dict[str, Any]:
    """What `settings history` prints and logs: for each version its number, time, actor, reason, shortened digest and the one-line summary of what it changed, never the document itself.
    A document can hold 256 KiB and 50 versions are listed, so the full ones are read with `forgecommand settings export` (D-017, D-053)."""
    def short(digest: object) -> str | None:
        return str(digest)[:12] if digest else None
    keep = ("version", "changed_at", "changed_by", "reason", "readable", "problem", "state", "based_on", "changes")
    return {"versions": [{**{name: item.get(name) for name in keep}, "digest": short(item.get("digest"))} for item in versions],
            "current": {"version": current.version, "digest": short(current.digest), "changed_at": current.changed_at, "changed_by": current.changed_by, "readable": current.readable, "state": current.state},
            "full_document": "Each version's full document is not listed here. Write the current one with: forgecommand settings export settings.json"}


def _write_new_private_file(path_value: str, text: str) -> None:
    descriptor = None
    try:
        descriptor = os.open(path_value, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.write(descriptor, text.encode("utf-8"))
    except FileExistsError as exc:
        raise _CliRefusal("SETTINGS_REFUSED", f"{path_value[:120]!r} already exists, so it was not overwritten. Choose a file name that does not exist yet, for example settings-2.json.") from exc
    except OSError as exc:
        raise _CliRefusal("SETTINGS_REFUSED", f"{path_value[:120]!r} could not be written ({exc.strerror or type(exc).__name__}). Nothing was changed.") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _run_settings(args: argparse.Namespace) -> int:
    """``settings ...`` and ``repo cloud ...``: the controller's stored settings and per-repository cloud access.  Workstation only, never through the network (D-027, D-028)."""
    from .cloud_access import CloudAccess, CloudAccessError
    from .skill_store import SkillStore
    from .settings_store import (AGENTS_CONFIGURATIONS, AGENTS_SELECTION, CONNECTIONS, JOBS_ASSIGNMENTS, KEYS_OPENBAO, MCP_CONNECTIONS, MODELS_CONNECTIONS, SETTINGS_SET_KEYS, SIGN_IN_OIDC,
                                 SKILL_ASSIGNMENTS, SKILLS_REGISTRY, STOP_UNCONFIRMED, SettingsError, SettingsStore, parse_value)
    group = "settings" if args.command == "settings" else "repo cloud"
    verb = args.settings_command if args.command == "settings" else args.cloud_command
    try:
        from .config import Settings
        from .database import CURRENT_SCHEMA_VERSION, Database, ReadOnlyDatabase
        from .intents import local_principal
        settings = Settings.from_root(_root(args.root))
        reading = verb in {"show", "history", "export", "list"}
        if reading:
            _readable_database(args, f"{group} {verb}")
            database: Any = ReadOnlyDatabase(settings.database)
            actor = ""
        else:
            principal = local_principal(Path(settings.database).parent)
            database_path = Path(settings.database)
            if database_path.exists():
                observed = _peek_schema_version(database_path)
                if observed != CURRENT_SCHEMA_VERSION:
                    return _refuse("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. "
                                   f"`{group} {verb}` never upgrades a database, so it changed nothing. Use the matching release, or run the explicit, backed-up `forgecommand upgrade plan`.")
            database = Database(settings.database)
            database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
            actor = principal.principal_id
        store = SettingsStore(database, skills=SkillStore(settings.runtime_dir))      # (a skill's package is checked against the skill store when the registry changes, including by an import)
        access = CloudAccess(database, settings=store)
        declined = {"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."}
        if group == "settings":
            if verb == "show":
                emit({**store.current().public(), "cloud": access.summary(), "repositories": access.listing()})
            elif verb == "history":
                emit(_settings_history_summary(store.history(args.limit), store.current()))
            elif verb == "export":
                document = store.export()
                if args.file:
                    _write_new_private_file(args.file, json.dumps(document, indent=2, sort_keys=True) + "\n")
                    emit({"status": "EXPORTED", "file": args.file, "version": document["version"], "settings": document["settings"]})
                else:
                    _OUTPUT.records.append({"result": document})
                    print(json.dumps(document, indent=2, sort_keys=True))
            elif verb == "set":
                if args.key == SIGN_IN_OIDC:
                    return _refuse("SETTINGS_REFUSED", f"{SIGN_IN_OIDC} holds several values and is tested before it is saved, so it has its own command: forgecommand sign-in oidc configure "
                                   "(or `forgecommand sign-in oidc disable`). Nothing was changed.")
                if args.key in {MODELS_CONNECTIONS, JOBS_ASSIGNMENTS}:
                    return _refuse("SETTINGS_REFUSED", f"{args.key} holds several values that are checked against each other, so it has its own commands: "
                                   + ("forgecommand models add|change|remove (see: forgecommand models list)." if args.key == MODELS_CONNECTIONS else "forgecommand jobs assign (see: forgecommand jobs show).")
                                   + " Nothing was changed.")
                if args.key == SKILL_ASSIGNMENTS:
                    return _refuse("SETTINGS_REFUSED", f"{SKILL_ASSIGNMENTS} holds several values that are checked against the registry, the repositories, the accounts and the model connections, so this setting has "
                                   "its own commands: forgecommand skill assign|unassign and forgecommand mcp assign|unassign (see what is assigned: forgecommand skill inspect). Nothing was changed.")
                if args.key in {SKILLS_REGISTRY, MCP_CONNECTIONS}:
                    return _refuse("SETTINGS_REFUSED", f"{args.key} holds several values that are checked against each other and against the skill store, so this setting has its own command: "
                                   + ("forgecommand skill add|edit|enable|disable|remove (see: forgecommand skill list)." if args.key == SKILLS_REGISTRY else
                                      "forgecommand mcp add|edit|enable|disable|remove (see: forgecommand mcp list).") + " Nothing was changed.")
                if args.key in {AGENTS_CONFIGURATIONS, AGENTS_SELECTION}:
                    return _refuse("SETTINGS_REFUSED", f"{args.key} holds several values that are checked against the skills, the models and the repositories, so this setting has its own commands: "
                                   "forgecommand agent-config register|select|rollback (see them: forgecommand agent-config list). Nothing was changed.")
                if args.key == KEYS_OPENBAO:
                    return _refuse("SETTINGS_REFUSED", f"{KEYS_OPENBAO} holds several values and names the stored keys the controller logs in with, so it has its own command: "
                                   "forgecommand secrets store set (or `forgecommand secrets store clear`). Nothing was changed.")
                if args.key not in SETTINGS_SET_KEYS:
                    return _refuse("SETTINGS_REFUSED", f"{args.key[:60]!r} is not a setting this controller has. The settings are: {', '.join(SETTINGS_SET_KEYS)}. "
                                   f"Example: forgecommand settings set {CONNECTIONS} on")
                typed: Any = int(args.value) if args.key == STOP_UNCONFIRMED and isinstance(args.value, str) and args.value.strip().isascii() and args.value.strip().isdigit() else args.value      # (a number typed at the command line is text; the setting itself refuses text)
                updates = {args.key: parse_value(args.key, typed)}
                plan = store.plan(updates)
                if plan.blocked is not None:
                    return _refuse("SETTINGS_REFUSED", plan.blocked)
                if not plan.changed:
                    emit({"status": "UNCHANGED", "version": plan.based_on, "settings": plan.after, "notes": list(plan.notes)})
                    return 0
                if not _confirm_account_change(args, [*plan.lines, *plan.notes], "Make this change?", subject="Changing the cloud settings"):
                    emit(declined)
                    return 0
                done = store.change(updates, based_on=plan.based_on, actor=actor, reason=args.reason, may_remove_lock=True)
                emit({"status": "UNCHANGED" if done["unchanged"] else "CHANGED", **done, "lines": list(plan.lines), "notes": list(plan.notes), "cloud": access.summary(), "repositories": access.listing()})
            else:   # import
                document = _read_settings_file(args.file)
                plan, updates = store.import_plan(document)
                refusal = store.import_refusal(plan)
                if refusal is not None:
                    return _refuse("SETTINGS_REFUSED", refusal)
                if not plan.changed:
                    emit({"status": "UNCHANGED", "version": plan.based_on, "settings": plan.after, "notes": ["The file holds the settings the controller already has; nothing would change."]})
                    return 0
                if not _confirm_account_change(args, [f"The file {args.file} differs from the current settings (version {plan.based_on}):", *plan.lines, *plan.notes], "Import these settings?",
                                               subject="Importing settings"):
                    emit(declined)
                    return 0
                done = store.change(updates, based_on=plan.based_on, actor=actor, reason=f"imported from {Path(args.file).name}"[:300], may_remove_lock=True)
                emit({"status": "CHANGED", **done, "lines": list(plan.lines), "notes": list(plan.notes), "cloud": access.summary(), "repositories": access.listing()})
            return 0
        if verb == "list":
            emit({"cloud": access.summary(), "repositories": access.listing()})
            return 0
        grant = verb == "grant"
        if grant:
            access.refuse_folders(args.repositories)      # (FC-37.13c1: before the question, so nobody confirms what is then refused)
        plan = access.plan(args.repositories, grant=grant)
        if plan["unknown"]:
            known = ", ".join(item["repository_id"] for item in access.listing()[:5]) or "none registered yet"
            return _refuse("CLOUD_ACCESS_REFUSED", f"{', '.join(repr(name[:80]) for name in plan['unknown'][:5])} {'is' if len(plan['unknown']) == 1 else 'are'} not registered, so nothing was changed. "
                           f"The registered repositories are: {known}. See `forgecommand repo list`.")
        if not plan["change"]:
            emit({"status": "UNCHANGED", "changed": [], "unchanged": plan["unchanged"], "cloud": access.summary(), "grant": grant})
            return 0
        if not _confirm_account_change(args, [*plan["lines"], *plan["notes"]], f"{'Grant' if grant else 'Revoke'} cloud access for {len(plan['change'])} repositor{'y' if len(plan['change']) == 1 else 'ies'}?",
                                       subject="Changing which repositories may use cloud connections"):
            emit(declined)
            return 0
        reason = getattr(args, "reason", None)
        done = access.grant(args.repositories, actor=actor, reason=reason) if grant else access.revoke(args.repositories, actor=actor, reason=reason)
        emit({**done, "grant": grant, "notes": plan["notes"], "cloud": access.summary()})
        return 0
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except (SettingsError, CloudAccessError) as exc:
        return _refuse("SETTINGS_REFUSED" if group == "settings" else "CLOUD_ACCESS_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _oidc_test_in_controller(state_dir: Path, config: dict) -> dict | None:
    """Ask the running controller (through its control socket) to test a provider setting with its own credentials and network, and return the report; ``None`` when no controller of
    this user is running, so nothing could be asked.  Anything the controller answers other than a report is a plain refusal."""
    import http.client
    import socket as _socket
    from .service import OIDC_TEST_PATH, read_control_socket_record
    path = read_control_socket_record(state_dir)
    if path is None:
        return None

    class Connection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            self.sock.settimeout(60)
            self.sock.connect(path)
    connection = Connection("localhost", timeout=60)
    try:
        body = json.dumps({"config": config}).encode("utf-8")
        connection.request("POST", OIDC_TEST_PATH, body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
        response = connection.getresponse()
        answer = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()
    if response.status != 200 or not isinstance(answer, dict) or "ok" not in answer:
        raise _CliRefusal("SIGN_IN_REFUSED", str(answer.get("message", "The running controller refused to test the setting.") if isinstance(answer, dict) else "The running controller did not answer in words."))
    return answer


def _read_placed_file(path: str, secret: bool) -> bytes:
    """The bytes of the file named by ``--from``.  Opened without following a link; a secret file must be a regular file that group and other cannot read or write, a certificate authority
    file one that others cannot write.  One byte more than the limit is read so an oversize file is refused.  The contents are never put in a message."""
    from .oidc import MAX_CA_BYTES, SECRET_MAX_BYTES, OidcUnavailable
    name = "client secret" if secret else "certificate authority file"
    fix = f"chmod 600 {path}" if secret else f"chmod go-w {path}"

    def refuse(why: str) -> OidcUnavailable:
        return OidcUnavailable(f"The {name} file {path} {why}, so nothing was stored.", detail="from-file refused")

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise refuse("is a symbolic link, which could point anywhere; name the real file") from None
        raise refuse("could not be opened (it is missing or you may not read it); check the path and its permissions") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise refuse("is not a regular file; name a plain file")
        if secret and info.st_mode & 0o077:
            raise refuse(f"can be read or written by other users, which would expose the secret; run: {fix}")
        if not secret and info.st_mode & 0o002:
            raise refuse(f"can be written by anyone, so its content cannot be trusted; run: {fix}")
        limit = (SECRET_MAX_BYTES if secret else MAX_CA_BYTES) + 1
        chunks: list[bytes] = []
        remaining = limit
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        raise refuse("could not be read; check its permissions") from None
    finally:
        os.close(descriptor)


def _read_placed_input(secret: bool, source: str | None = None) -> bytes:
    """What ``sign-in oidc secret set`` / ``ca set`` places, read from standard input only (never from an argument or the environment).  The secret from a terminal is asked for without echo; the
    certificate authority file is refused from a terminal.  One byte more than the limit is read, so an oversize input is seen and refused, never silently cut."""
    from .oidc import MAX_CA_BYTES, SECRET_MAX_BYTES, OidcUnavailable
    if source:
        return _read_placed_file(source, secret)
    try:
        terminal = bool(sys.stdin.isatty())
    except (AttributeError, ValueError):
        terminal = False
    if terminal:
        if not secret:
            raise OidcUnavailable("The certificate authority file is sent on standard input, and this is a terminal, so nothing was stored. Name the file, for example: "
                                  "forgecommand sign-in oidc ca set --from provider-ca.pem")
        import getpass
        return getpass.getpass("Client secret (not shown): ").encode("utf-8")
    try:
        data = sys.stdin.buffer.read((SECRET_MAX_BYTES if secret else MAX_CA_BYTES) + 1)
    except (AttributeError, OSError, ValueError):
        raise OidcUnavailable("Standard input could not be read, so nothing was stored. Name the file instead, for example: "
                              f"forgecommand sign-in oidc {'secret' if secret else 'ca'} set --from {'client-secret.txt' if secret else 'provider-ca.pem'}") from None
    return data


def _run_sign_in_place(args: argparse.Namespace) -> int:
    """``sign-in oidc secret set`` and ``sign-in oidc ca set``: put the client secret or the private certificate authority file into the controller's own private ``oidc`` directory, from
    standard input.  The commands need the state directory only: they never open or change the database or the settings, and the secret is never printed, logged or put in a message."""
    from .config import Settings
    from .oidc import OIDC_DIRECTORY, OidcError, place_ca_file, place_client_secret
    secret = args.oidc_command == "secret"
    try:
        directory = Path(Settings.from_root(_root(args.root)).database).resolve().parent / OIDC_DIRECTORY
        data = _read_placed_input(secret, getattr(args, "from_file", None))
        path = (place_client_secret if secret else place_ca_file)(directory, data)
        del data
        option = f"--secret file:{path}" if secret else f"--ca-file {path}"
        notes: list[str] = []
        if secret and _current_secret_source(args).startswith("systemd:"):
            notes.append(f"The saved setting reads the secret from a systemd credential, so this file is not used until you run: forgecommand sign-in oidc configure --secret file:{path}")
        elif secret:
            notes.append("If the setting already names this file, the controller reads the new secret the next time it is used; no restart is needed.")
        emit({"status": "PLACED", "path": str(path), **({"source": f"file:{path}"} if secret else {}), "notes": notes,
              "next": [f"Name it in the setting: forgecommand sign-in oidc configure {option} (with your other options), or check it with: forgecommand sign-in oidc test {option}"]})
        return 0
    except OidcError as exc:
        return _refuse("SIGN_IN_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return _refuse(_error_code(exc), type(exc).__name__ + ": the file could not be placed; nothing was stored. Check --root and the permissions of the controller's state directory.")


def _current_secret_source(args: argparse.Namespace) -> str:
    """The saved setting's client-secret source, read without writing (an empty text when none is set or it cannot be read: this is only for a hint)."""
    from .config import Settings
    from .database import ReadOnlyDatabase
    from .settings_store import SettingsStore
    try:
        path = Path(Settings.from_root(_root(args.root)).database)
        if not path.is_file():
            return ""
        return str((SettingsStore(ReadOnlyDatabase(path)).current().oidc or {}).get("client_secret_source") or "")
    except Exception:  # noqa: BLE001 - a hint only; nothing here may stop the placing
        return ""


def _run_sign_in(args: argparse.Namespace) -> int:
    """``sign-in oidc show|configure|disable|test``: the optional identity provider (Stage 17a.5).  Workstation only, never through the network.  The client secret is read from the
    source the setting names and is never typed, stored or shown; a setting is tested before it is saved and every change is shown and asked y/N."""
    from .credentials import Credentials
    from .intents import api_listener_status, local_principal
    from .oidc import CONFIG_FIELDS, OidcError, OidcService, canonical_config
    from .settings_store import SIGN_IN_OIDC, SettingsError, SettingsStore
    verb = args.oidc_command
    if verb in {"secret", "ca"}:
        return _run_sign_in_place(args)
    try:
        from .config import Settings
        from .database import CURRENT_SCHEMA_VERSION, Database, ReadOnlyDatabase
        settings = Settings.from_root(_root(args.root))
        reading = verb in {"show", "test"}
        if reading:
            _readable_database(args, f"sign-in oidc {verb}")
            database: Any = ReadOnlyDatabase(settings.database)
            actor = ""
        else:
            principal = local_principal(Path(settings.database).parent)
            database_path = Path(settings.database)
            if database_path.exists():
                observed = _peek_schema_version(database_path)
                if observed != CURRENT_SCHEMA_VERSION:
                    return _refuse("SCHEMA_MISMATCH", f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. "
                                   f"`sign-in oidc {verb}` never upgrades a database, so it changed nothing. Use the matching release, or run the explicit, backed-up `forgecommand upgrade plan`.")
            database = Database(settings.database)
            database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
            actor = principal.principal_id
        store = SettingsStore(database)
        service = OidcService(database, settings=store, credentials=Credentials(database))
        state_dir = Path(settings.database).parent
        origins = sorted({item.rstrip("/") for item in api_listener_status(state_dir)["allowed_origins"]})
        origin = origins[0] if len(origins) == 1 else None       # (with several dashboard addresses, which one is used depends on the request; every one is to be registered)
        redirect = None if origin is None else origin + "/sign-in"
        redirects = [item + "/sign-in" for item in origins]
        declined = {"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."}
        if verb == "show":
            record = store.current()
            emit({**service.overview(), "redirect_address": redirect, "redirect_addresses": redirects, "problem": record.problem})
            return 0
        if verb == "disable":
            plan = store.plan({SIGN_IN_OIDC: None})
            if plan.blocked is not None:
                return _refuse("SETTINGS_REFUSED", plan.blocked)
            if not plan.changed:
                emit({"status": "UNCHANGED", "configured": False, "notes": ["Sign-in with an identity provider is already off; nothing was changed."]})
                return 0
            if not _confirm_account_change(args, [*plan.lines, *plan.notes], "Turn off sign-in with the identity provider?", subject="Turning off sign-in with the identity provider"):
                emit(declined)
                return 0
            done = service.disable(based_on=plan.based_on, actor=actor, reason=args.reason)
            emit({"status": "CHANGED", "configured": False, "version": done["version"], "was_version": done["was_version"], "sessions_ended": done["sessions_ended"],
                  "lines": list(plan.lines), "notes": list(plan.notes)})
            return 0
        current = store.current().oidc or {}
        given = {"issuer": args.issuer, "client_id": args.client_id, "client_secret_source": args.secret, "ca_file": args.ca_file, "scopes": args.scope, "groups_claim": args.groups_claim,
                 "admin_groups": args.admin_group, "operator_groups": args.operator_group, "label": args.label, "extra_hosts": args.extra_host}
        merged = {**{key: current.get(key) for key in CONFIG_FIELDS if current.get(key) is not None}, **{key: value for key, value in given.items() if value is not None}}
        if not merged and verb == "test":
            return _refuse("OIDC_NOT_SET_UP", "Sign-in with an identity provider is not set up, so there is nothing to test. Give the settings to test, for example: forgecommand sign-in oidc test "
                           "--issuer https://id.example.test --client-id forgecommand --secret file:/path/to/secret --admin-group forgecommand-admins")
        config = canonical_config(merged)
        if verb == "configure":
            service.prepare_directory()       # the private place for the secret file and a CA file; made once, mode 0700
        # The network test runs inside the running controller, so a systemd credential (which only its service is given) can be read; without one running, a file secret is tested here.
        report = _oidc_test_in_controller(state_dir, config)
        if report is None:
            if config["client_secret_source"].startswith("systemd:"):
                return _refuse("SIGN_IN_REFUSED", "A systemd credential can be read only by the running controller, and none is running (or it was started without --control-socket), so the setting "
                               "cannot be tested from here. Start the controller with a control socket, then run this command again. Nothing was changed.")
            report = service.test(config, origin=origin)
        if verb == "test":
            emit({"status": "PASSED" if report["ok"] else "FAILED", **report})
            return 0 if report["ok"] else EXIT_REFUSED
        if not report["ok"]:
            emit({"status": "FAILED", **report, "message": "The settings were not saved because the test did not pass. Nothing was changed."})
            return EXIT_REFUSED
        plan = store.plan({SIGN_IN_OIDC: config})
        if plan.blocked is not None:
            return _refuse("SETTINGS_REFUSED", plan.blocked)
        if not plan.changed:
            emit({"status": "UNCHANGED", "configured": True, "test": report, "notes": ["These settings are already saved; nothing was changed."]})
            return 0
        lines = [*plan.lines, *plan.notes, f"The test passed: {report['summary']}"]
        if not redirects:
            lines.append("The listener's dashboard address is not recorded (is the controller running with --api-allow-origin?), so register <your dashboard address>/sign-in with the provider.")
        else:
            lines.append(f"Register {'this return address' if len(redirects) == 1 else 'these return addresses'} with the provider: {', '.join(redirects)}")
        if not _confirm_account_change(args, lines, "Save these sign-in settings?", subject="Changing how people sign in"):
            emit(declined)
            return 0
        done = service.configure(config, based_on=plan.based_on, actor=actor, reason=args.reason, origin=origin, report=report)
        emit({"status": "CHANGED", "configured": True, "version": done["version"], "was_version": done["was_version"], "sessions_ended": done["sessions_ended"], "test": report,
              "lines": list(plan.lines), "notes": list(plan.notes), "redirect_address": redirect, "redirect_addresses": redirects})
        return 0
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except (OidcError, SettingsError) as exc:
        return _refuse("SIGN_IN_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _run_machine(args: argparse.Namespace) -> int:
    """Machine registry commands; validate never touches a database and the readers never write."""
    from .machines import MachineManifest, MachineRegistry

    def failure(message: str) -> int:
        _emit_error("MACHINE_REGISTRY_FAILURE", message)
        return 1

    try:
        if args.machine_command == "code":
            return _run_machine_code(args)
        if args.machine_command == "service":
            from . import service_cli
            return service_cli.run_service(args)
        if args.machine_command in {"approve", "refuse", "revoke"}:
            return _run_machine_decision(args)
        if args.machine_command == "forget-projects":
            return _run_machine_forget_projects(args)
        if args.machine_command == "clear-skills-flag":
            return _run_machine_clear_skills_flag(args)
        if args.machine_command == "clear-folders-flag":
            return _run_machine_clear_folders_flag(args)
        if args.machine_command in {"telemetry-grant", "telemetry-revoke"}:
            return _run_machine_telemetry(args)
        if args.machine_command == "pending":
            emit(_enrolled_pending(args))
            return 0
        if args.machine_command == "abandon":
            _, Controller, *_ = _runtime_components()
            # One BEGIN IMMEDIATE transaction in the controller: allowed beside a live serve (no lock needed).
            service, state_dir = _controller_intents(Controller.from_root(_root(args.root)))
            emit(_submit_local(service, state_dir, "machine.abandon", args.machine_id, {"reason": args.reason, "actor": args.actor}))
            return 0
        if args.machine_command == "reactivate":
            from .config import Settings
            from .database import Database
            reactivate_settings = Settings.from_root(_root(args.root))
            reactivate_database = Database(reactivate_settings.database)
            reactivate_database.migrate(explicit_upgrade=reactivate_settings.schema_upgrade == "explicit")
            emit(MachineRegistry(reactivate_database).reactivate_manifest(args.machine_id, args.manifest_digest, actor=args.actor, reason=args.reason))
            return 0
        if args.machine_command in {"validate", "import"}:
            manifest = MachineManifest.from_object(_read_canonical(args.manifest, "machine manifest"))
            if args.machine_command == "validate":
                emit({"machine_id": manifest.machine_id, "manifest_digest": manifest.digest, "status": "VALID"})
                return 0
        from .config import Settings
        settings = Settings.from_root(_root(args.root))
        if args.machine_command == "import":
            from .database import Database
            database = Database(settings.database)
            database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
            emit(MachineRegistry(database).import_manifest(manifest, actor=args.actor, reason=args.reason))
            return 0
        registry = MachineRegistry.read_only(settings.database)
        if args.machine_command == "list":
            emit(_with_enrolled(registry.list_machines(), settings))
        elif args.machine_command == "show":
            emit(_show_machine_with_enrollment(registry, args.machine_id, settings))
        else:
            # Resolved exactly as the controller resolves it (config/adapters.json allowlist, pinned module bytes); this only
            # checks that an adapter is installed and never contacts a machine.  No installed adapter means not ready.
            report = registry.readiness_report(args.machine_id, adapter_installed=_installed_machine_adapter(_root(args.root)) is not None)
            emit(report)
        return 0
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return failure(str(exc))


def _enrollment_reader(settings: object) -> object:
    """A read-only view of the enrolled machines (it never creates the authority and never writes)."""
    from .database import ReadOnlyDatabase
    from .enrollment import Enrollment
    from .machine_ca import MachineAuthority, database_has_issued
    return Enrollment(ReadOnlyDatabase(settings.database), MachineAuthority(Path(settings.database).parent, has_issued=database_has_issued(ReadOnlyDatabase(settings.database))))  # type: ignore[attr-defined]


def _with_enrolled(rows: list, settings: object) -> list:
    """``machine list``: the manifests as before, plus what enrollment knows (added to a machine that has both, and a row for one that only enrolled)."""
    if not Path(settings.database).is_file():  # type: ignore[attr-defined]
        return rows
    try:
        enrolled = {item["machine_id"]: item for item in _enrollment_reader(settings).machines()}  # type: ignore[attr-defined]
    except (ConductorError, sqlite3.Error):
        return rows
    merged = []
    for row in rows:
        known = enrolled.pop(row["machine_id"], None)
        merged.append({**row, "enrollment": known} if known is not None else row)
    for machine_id, known in sorted(enrolled.items()):
        merged.append({"machine_id": machine_id, "display_name": None, "enabled": False, "manifest_digest": None, "kind": "enrolled", "enrollment": known})
    return merged


def _show_machine_with_enrollment(registry: object, machine_id: str, settings: object) -> dict:
    try:
        detail = _enrollment_reader(settings).machine(machine_id)  # type: ignore[attr-defined]
    except (ConductorError, sqlite3.Error):
        detail = None
    try:
        shown = registry.show_machine(machine_id)  # type: ignore[attr-defined]
    except ConductorError:
        if detail is None:
            raise
        return {"machine_id": machine_id, "kind": "enrolled", "manifest": None, "observations": [], "enrollment": detail}
    return {**shown, "enrollment": detail} if detail is not None else shown


def _enrolled_pending(args: argparse.Namespace) -> dict:
    settings, _path = _readable_database(args, "machine pending")
    waiting = _enrollment_reader(settings).pending()  # type: ignore[attr-defined]
    detail = [_enrollment_reader(settings).machine(item["machine_id"]) for item in waiting]  # type: ignore[attr-defined]
    return {"machines": detail, "count": len(detail)}


def _workstation_controller(args: argparse.Namespace) -> tuple[object, Path, object]:
    """The controller, the state directory and the local operator (the user who owns the state); the workstation user is an administrator."""
    from .intents import local_principal
    _, Controller, *_ = _runtime_components()
    controller = Controller.from_root(_root(args.root))
    state_dir = Path(controller.settings.database).parent  # type: ignore[attr-defined]
    return controller, state_dir, local_principal(state_dir)


def _run_machine_code(args: argparse.Namespace) -> int:
    """``machine code create|list|revoke``: enrollment codes.  Only the workstation user (an administrator) makes or revokes one."""
    from .intents import parse_duration
    if args.machine_code_command == "list":
        settings, _path = _readable_database(args, "machine code list")
        emit({"codes": _enrollment_reader(settings).list_codes()})  # type: ignore[attr-defined]
        return 0
    controller, _state_dir, principal = _workstation_controller(args)
    if args.machine_code_command == "create":
        from .admin_machines import NO_LISTENER, worker_command
        from .service import read_worker_listener_record
        addresses = read_worker_listener_record(_state_dir)  # None: the controller is not running (or left no record), so the address is not known here
        if addresses == ():
            raise _CliRefusal("NO_WORKER_LISTENER", NO_LISTENER + " Nothing was changed.")
        issued = controller.create_enrollment_code(args.machine_id, actor=principal.principal_id, ttl_seconds=parse_duration(args.ttl))  # type: ignore[attr-defined]
        result = {"status": "CREATED", "machine_id": issued["machine_id"], "token_id": issued["token_id"], "expires_at": issued["expires_at"], "valid_for_seconds": issued["valid_for_seconds"],
                  "authority_fingerprint": issued["authority_fingerprint"], "enrollment_secret": issued["code"],
                  "secret_worker_command": worker_command(issued["code"], addresses[0] if addresses else None), "secret_shown_once": True}
        if addresses:
            result["worker_listener_addresses"] = list(addresses)
            result["worker_commands"] = [worker_command(issued["code"], address) for address in addresses]
        emit(result)
        return 0
    emit({"status": "REVOKED", **controller.enrollment.revoke_code(args.token, actor=principal.principal_id, reason=args.reason)})  # type: ignore[attr-defined]
    return 0


def _run_machine_forget_projects(args: argparse.Namespace) -> int:
    """``machine forget-projects MACHINE (--all | --repository ID ...)``: the intent the Machines page sends, as the local operator; the answer is plain words (PX-11 W3, D9 r1)."""
    controller, state_dir, _principal = _workstation_controller(args)
    service, state_dir = _controller_intents(controller)
    ids = None if args.all else sorted(set(args.repository))
    result = _submit_local(service, state_dir, "admin.machines.forget_projects", args.machine, {"repository_ids": ids})
    what = "every project copy" if ids is None else "the project copies of " + ", ".join(ids)
    if _OUTPUT.json:
        emit(result)
        return 0
    _OUTPUT.records.append({"result": result})
    _say(f"Asked {args.machine} to forget {what}.")
    _say("The controller no longer uses those copies: the next job for them is sent in full. Nothing was deleted by the controller.")
    _say(f"The machine deletes its copies and says what it still holds in its next report; the Machines page shows that list for {args.machine}.")
    return 0


def _run_machine_clear_skills_flag(args: argparse.Namespace) -> int:
    """``machine clear-skills-flag MACHINE --reason TEXT``: the intent an administrator sends, as the local operator; the answer is plain words (RC-S3b)."""
    controller, state_dir, _principal = _workstation_controller(args)
    service, state_dir = _controller_intents(controller)
    result = _submit_local(service, state_dir, "admin.machines.clear_skills_flag", args.machine, {"reason": args.reason})
    if _OUTPUT.json:
        emit(result)
        return 0
    _OUTPUT.records.append({"result": result})
    _say(f"Cleared the skills flag of {args.machine}.")
    _say("Steps that need skills may be sent to it again. If it still cannot place the skills, two more mismatches in a row set the flag again.")
    return 0


def _run_machine_clear_folders_flag(args: argparse.Namespace) -> int:
    """``machine clear-folders-flag MACHINE --reason TEXT``: the intent an administrator sends, as the local operator; the answer is plain words (RC-F3d)."""
    controller, state_dir, _principal = _workstation_controller(args)
    service, state_dir = _controller_intents(controller)
    result = _submit_local(service, state_dir, "admin.machines.clear_folders_flag", args.machine, {"reason": args.reason})
    if _OUTPUT.json:
        emit(result)
        return 0
    _OUTPUT.records.append({"result": result})
    _say(f"Cleared the folders flag of {args.machine}.")
    _say("Steps that use shared folders may be sent to it again. If its copies still do not match, two more mismatches in a row set the flag again.")
    return 0


def _run_machine_decision(args: argparse.Namespace) -> int:
    """``machine approve|refuse|revoke``: the same intents the dashboard sends, as the local operator, so the same authority checks apply."""
    controller, state_dir, _principal = _workstation_controller(args)
    service, state_dir = _controller_intents(controller)
    if args.machine_command == "approve":
        params = {"trust_zone": args.trust_zone, "repositories": list(args.repository), "concurrency": args.concurrency, "network_zone": args.network_zone,
                  "reason": args.reason, "actor": args.actor}
        result = _submit_local(service, state_dir, "machine.approve", args.machine_id, params)
    elif args.machine_command == "refuse":
        result = _submit_local(service, state_dir, "machine.refuse", args.machine_id, {"reason": args.reason, "actor": args.actor})
    else:
        result = _submit_local(service, state_dir, "admin.machines.revoke", args.machine_id, {"reason": args.reason, "actor": args.actor})
    emit(result)
    return 0


_DOCS_INFO_RULES = frozenset({"run", "loaded", "unchanged", "withdrawn", "superseded", "shipped", "mounted"})      # log lines that report what happened; every other line is a problem a person has to read


def _docs_sync_report(result: dict) -> tuple[list[str], bool]:
    """The words for one ``docs sync`` (FC-40.1 point 12): how many documents loaded, and when anything was refused one line per finding (file, line, rule, sentence), a summary, and ``True`` for a failure."""
    refused = int(result.get("refused") or 0)
    if result.get("status") == "refused":
        folder = f" The documents folder is {result['folder']}." if result.get("folder") else ""
        return [f"Nothing was loaded: {result.get('message')}{folder}", "No document was changed. Fix what the message names, then run `forgecommand docs sync` again."], True
    lines = []
    for item in result.get("log") or []:
        if item.get("rule") in _DOCS_INFO_RULES:
            continue
        where = f"{item.get('file') or '(the documents folder)'}{':' + str(item['line']) if item.get('line') else ''}"
        lines.append(f"  {where}  [{item.get('rule')}]  {item.get('message')}")
    if int(result.get("log_total") or 0) > len(result.get("log") or []):
        lines.append(f"  (The log is longer than can be shown here; the whole log is in the sync record {result.get('run_id')}.)")
    counts = ", ".join(f"{int(result.get(key) or 0)} {word}" for key, word in (("unchanged", "unchanged"), ("withdrawn", "withdrawn")) if result.get(key))
    mounted, mounted_same = int(result.get("mounted_loaded") or 0), int(result.get("mounted_unchanged") or 0)
    loaded = int(result.get("loaded") or 0) + mounted
    if mounted or mounted_same:      # FC-M2-POLISH P1: the mounted folder's documents count too, and say where they came from
        counts = ", ".join(filter(None, (counts, f"{mounted} from the mounted folder" if mounted else "", f"{mounted_same} mounted unchanged" if mounted_same else "")))
    head = f"{loaded} document{'s' if loaded != 1 else ''} loaded" + (f" ({counts})" if counts else "") + "."
    if not refused:
        return [head, *lines], False
    problem = f"{refused} documents were not loaded because of problems." if refused != 1 else "1 document was not loaded because of a problem."
    return [head, *lines, problem, "Fix the files named above and run `forgecommand docs sync` again; a document that was not loaded keeps its last good version, and the others are already loaded."], True


def _docs_one_report(result: dict, action: str) -> tuple[list[str], bool]:
    """The words for one ``docs add`` or ``docs remove``: what happened, then every problem line, and ``True`` for a refusal."""
    if result.get("status") == "refused":
        lines = [f"Nothing was {action}: {result.get('message')}"]
        lines.extend(f"  {item.get('file') or '(the document)'}{':' + str(item['line']) if item.get('line') else ''}  [{item.get('rule')}]  {item.get('message')}"
                     for item in result.get("log") or [] if item.get("rule") not in _DOCS_INFO_RULES and item.get("message") != result.get("message"))
        return [*lines, "No document was changed. Fix what is named above and try again."], True
    return [str(result.get("message"))], False


def _run_docs(args: argparse.Namespace) -> int:
    """``docs sync``, ``docs add`` and ``docs remove`` as the local operator (an administrator here), so the same authority checks and the same audit rows apply as for the page."""
    controller, state_dir, _principal = _workstation_controller(args)
    service, state_dir = _controller_intents(controller)
    if args.docs_command == "add":
        from . import user_docs
        from .intents import local_principal
        source = Path(args.file)
        try:
            if not source.is_file():
                return _refuse("DOCS_ADD_NOT_A_FILE", f"{args.file} is not a file, so nothing was added. Give the path of a Markdown file.")
            with source.open("rb") as handle:
                data = handle.read(user_docs.MAX_BYTES + 1)
        except OSError as exc:
            return _refuse("DOCS_ADD_UNREADABLE", f"{args.file} could not be read ({exc.strerror or 'error'}), so nothing was added. Check the path and permissions.")
        result = service.add_document(local_principal(state_dir), args.path if args.path is not None else source.name, data)  # type: ignore[attr-defined]
        lines, failed = _docs_one_report(result, "added")
    elif args.docs_command == "remove":
        result = _submit_local(service, state_dir, "docs.remove", args.document_id, {})  # type: ignore[assignment]
        lines, failed = _docs_one_report(result, "removed")  # type: ignore[arg-type]
    else:
        result = _submit_local(service, state_dir, "docs.sync", "documents", {})
        lines, failed = _docs_sync_report(result)  # type: ignore[arg-type]
    if _OUTPUT.json:
        emit(result)
    else:
        _OUTPUT.records.append({"result": result})
        _say("\n".join(lines))
    return EXIT_REFUSED if failed else EXIT_OK


def _run_machine_telemetry(args: argparse.Namespace) -> int:
    """``machine telemetry-grant|telemetry-revoke``: an administrator lets the controller read one machine's telemetry, or ends that grant (audited by the enrollment record)."""
    from .qualification_run import interactive_terminal
    if not interactive_terminal():
        return _refuse("TELEMETRY_GRANT_NEEDS_TERMINAL", "A telemetry grant is given or revoked only by a person at an interactive terminal, so nothing was changed. Run this command in a terminal session on the workstation.")
    controller, state_dir, principal = _workstation_controller(args)
    service, _state = _controller_intents(controller)
    admin = bool(service.viewer(principal).admin_view)  # type: ignore[attr-defined]
    from .enrollment import EnrollmentError
    try:
        if args.machine_command == "telemetry-grant":
            grant = controller.enrollment.grant_telemetry(args.machine_id, endpoint_id=args.endpoint, actor=args.actor, admin=admin, reason=args.reason, days=args.expires_days)  # type: ignore[attr-defined]
            emit({"status": "GRANTED", **grant})
        else:
            ended = controller.enrollment.revoke_telemetry(args.machine_id, actor=args.actor, admin=admin, reason=args.reason)  # type: ignore[attr-defined]
            emit({"status": "REVOKED", **ended})
    except EnrollmentError as exc:
        return _refuse(_error_code(exc), str(exc))
    return 0


def _installed_machine_adapter(root: Path | None = None) -> object | None:
    """The remote machine adapter this controller's allowlist installs; none ships by default.

    ``config/adapters.json`` may list one ``machine`` implementation (module
    bytes pinned unless it is part of the shipped package).  Without such an
    entry no adapter is installed and remote machines report not ready, exactly
    as before.  More than one entry is ambiguous and refused.
    """
    from .adapter_allowlist import load_from_root
    loaded = load_from_root(root if root is not None else _root(None))
    if not loaded.machine_adapters:
        return None
    if len(loaded.machine_adapters) > 1:
        raise ConfigurationError("config/adapters.json installs more than one machine adapter; keep exactly one")
    return loaded.machine_adapters[0].implementation


def _run_result(args: argparse.Namespace) -> int:
    """Remote result transfer commands; ``show`` never writes, ``transfer`` needs an installed adapter."""
    def failure(code: str, message: str) -> int:
        _emit_error(code, message)
        return 1

    try:
        from .config import Settings
        if args.result_command == "show":
            from .database import CURRENT_SCHEMA_VERSION, read_only_connection
            from .result_transfer import read_transfer_rows
            settings = Settings.from_root(_root(args.root))
            if not Path(settings.database).exists():
                return failure("DATABASE_MISSING", "No controller database exists at this root yet, so there is no transfer to show.")
            with read_only_connection(settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
                transfers = read_transfer_rows(connection, args.attempt_id)
            emit({"attempt_id": args.attempt_id, "transfers": transfers,
                  "note": "" if transfers else "No result transfer has been requested for this attempt."})
            return 0
        adapter = _installed_machine_adapter(_root(args.root))
        if adapter is None:
            from .result_transfer_controller import NO_ADAPTER_MESSAGE
            return failure("NO_REMOTE_ADAPTER", NO_ADAPTER_MESSAGE)
        _, Controller, *_ = _runtime_components()
        command_lock = _acquire_command_lock(args, "result transfer")
        try:
            controller = Controller.from_root(_root(args.root))
            controller.machine_adapter = adapter
            outcome = controller.transfer_result(args.attempt_id, actor=args.actor, reason=args.reason)
        finally:
            command_lock.release()
        emit(outcome)
        return 0 if outcome.get("outcome") == "VERIFIED" else 1
    except _CliRefusal as exc:
        return _refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return failure("RESULT_TRANSFER_FAILURE", str(exc))


def _run_benchmark(args: argparse.Namespace) -> int:
    from .benchmarks import BenchmarkLedger, BenchmarkTarget, pack
    from .config import Settings
    from .database import Database
    try:
        if args.benchmark_command == "packs":
            emit(pack()); return 0
        if args.benchmark_command == "target" and args.benchmark_target_command == "validate":
            item=BenchmarkTarget.from_object(_read_canonical(args.input,"benchmark target")); emit({"target_id":item.body["object_id"],"digest":item.digest,"status":"VALID"}); return 0
        if args.benchmark_command == "target":
            item=BenchmarkTarget.from_object(_read_canonical(args.input,"benchmark target"))
            BenchmarkLedger.validate_import_request(item, actor=args.actor, reason=args.reason)
            _settings=Settings.from_root(_root(args.root)); database=Database(_settings.database); database.migrate(explicit_upgrade=_settings.schema_upgrade == "explicit")
            emit(BenchmarkLedger(database).import_target(item,actor=args.actor,reason=args.reason)); return 0
        if args.benchmark_command in {"subject", "task-set", "trial", "annotate", "compare"}:
            return _run_benchmark_harness(args)
        prepared_plan = None
        if args.benchmark_command == "run":
            prepared_plan = BenchmarkLedger.validate_run_request(_read_canonical(args.plan, "benchmark plan"), confirm=args.confirm, actor=args.actor, reason=args.reason)
        settings=Settings.from_root(_root(args.root))
        if args.benchmark_command in {"plan","status","show","recommend"}:
            ledger=BenchmarkLedger.read_only(settings.database)
            if args.benchmark_command == "plan": emit(ledger.plan(args.target_id, args.run_id))
            elif args.benchmark_command == "status": emit(ledger.status(args.run_id))
            elif args.benchmark_command == "show": emit({"status":ledger.status(args.run_id),"recommendations":ledger.recommendations(args.run_id)})
            else: emit(ledger.recommendations(args.run_id))
            return 0
        database=Database(settings.database); database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit"); ledger=BenchmarkLedger(database)
        if args.benchmark_command == "run":
            assert prepared_plan is not None
            emit(ledger.run(prepared_plan,confirm=args.confirm,actor=args.actor,reason=args.reason))
        return 0
    except (ConductorError,OSError,ValueError) as exc:
        _emit_error("BENCHMARK_FAILURE", str(exc)); return 1


def _run_benchmark_harness(args: argparse.Namespace) -> int:
    """Subject, task set, trial, annotation (append-only, with actor and reason) and compare (read-only)."""
    from .benchmark_harness import BenchmarkHarness
    from .config import Settings
    from .database import Database
    settings = Settings.from_root(_root(args.root))
    command = args.benchmark_command
    if command == "compare":
        if not Path(settings.database).exists():
            raise ConductorError("No controller database exists at this root yet, so there is nothing to compare.")
        emit(BenchmarkHarness.read_only(settings.database).compare(args.subject_id, task_set_id=args.task_set_id))
        return 0
    database = Database(settings.database); database.migrate(explicit_upgrade=settings.schema_upgrade == "explicit")
    harness = BenchmarkHarness(database)
    if command == "subject":
        emit(harness.record_subject(subject_id=args.subject_id, profile_type=args.type.upper(), adapter_id=args.adapter_id, version=args.version, machine_id=args.machine_id,
                                    benchmark_target_id=args.target_id, actor=args.actor, reason=args.reason))
    elif command == "task-set":
        emit(harness.record_task_set(task_set_id=args.task_set_id, task_digests=list(args.task_digest), scorer_id=args.scorer_id, scorer_version=args.scorer_version, actor=args.actor, reason=args.reason))
    elif command == "annotate":
        emit(harness.record_annotation(annotation_id=args.annotation_id, trial_id=args.trial_id, rework_required=args.rework == "yes", rework_minutes=args.minutes, note=args.note, actor=args.actor, reason=args.reason))
    else:
        common = dict(trial_id=args.trial_id, subject_id=args.subject_id, task_set_id=args.task_set_id, task_digest=args.task_digest, run_id=args.run_id, actor=args.actor, reason=args.reason)
        if args.attempt_id:
            emit(harness.record_trial_from_attempt(attempt_id=args.attempt_id, usage_observation_id=args.usage_observation_id, **common))
        else:
            if args.outcome is None:
                raise ConductorError("Give --attempt-id to derive a trial from a completed attempt, or --outcome (and any measurements you have) for a fixture trial.")
            explicit = {"tokens_input": args.input_tokens, "tokens_output": args.output_tokens, "cost_minor": args.cost_minor, "cost_currency": args.currency, "memory_bytes": args.memory_bytes}
            explicit = {k: v for k, v in explicit.items() if v is not None} if args.usage_observation_id is None else {}
            emit(harness.record_trial(outcome=args.outcome, accepted=None if args.accepted is None else args.accepted == "yes", wall_clock_ms=args.wall_clock_ms, retries=args.retries,
                                      failure_class=args.failure_class, review_decision_id=args.review_decision_id, usage_observation_id=args.usage_observation_id,
                                      explicit_usage=explicit or None, explicit_source_note=args.usage_source_note, **common))
    return 0


def _optional_json(path: str | None, label: str) -> dict[str, object] | None:
    return None if path is None else _read_canonical(path, label)


def _setup_apply_actor(planned: object) -> str:
    """ECO-D-277: ``setup apply`` records the principal that owns the plan's state root.  A fresh install has no state root yet, so the effective uid is
    recorded.  A plan without a readable state root gets the same uid; ``setup_apply`` then refuses the plan itself."""
    from .intents import LOCAL_PRINCIPAL_PREFIX, ledger_actor, recorded_local_actor
    try:
        state_root = planned["payload"]["inspection"]["payload"]["inputs"]["state_root"]  # type: ignore[index]
    except (KeyError, TypeError):
        state_root = None
    if not isinstance(state_root, str) or not state_root:
        return ledger_actor(f"{LOCAL_PRINCIPAL_PREFIX}{os.geteuid()}")
    return recorded_local_actor(Path(state_root))


def _run_setup(args: argparse.Namespace) -> int:
    """Keep the complete setup workflow ahead of Controller imports."""
    if args.setup_command == "endpoint":
        from . import setup_endpoint
        return setup_endpoint.run(args)
    if args.setup_command == "setting":
        from . import setup_setting
        return setup_setting.run(args)
    if args.setup_command == "restore":
        from . import setup_restore
        return setup_restore.run(args)
    if args.setup_command == "reset":
        from . import setup_reset
        return setup_reset.run(args)
    if args.setup_command == "receive-agent-program":
        from . import agent_program_receive
        return agent_program_receive.run(args)
    if args.setup_command == "worker-listener":
        from . import setup_worker_listener
        return setup_worker_listener.run(args)
    if args.setup_command == "api-listener":
        from . import setup_api_listener
        return setup_api_listener.run(args)
    if args.setup_command == "kubernetes" and getattr(args, "kubernetes_command", None) == "restore":
        from . import setup_kubernetes_restore
        return setup_kubernetes_restore.run_from_arguments(kubeconfig=args.restore_kubeconfig or args.kubeconfig, context=args.restore_context or args.context, namespace=args.namespace,
                                                           release=args.release, new_release=args.new_release, backup_path=args.backup_path, expected_sha256=args.expected_sha256,
                                                           chart=args.restore_chart or args.chart, answers_path=args.restore_answers or args.answers, plain=args.restore_plain or args.plain,
                                                           state_root=args.restore_state_root or args.state_root, resume=args.restore_resume or args.resume,
                                                           setup_state_root=args.restore_setup_state_root)
    if args.setup_command == "kubernetes":
        from . import setup_kubernetes
        return setup_kubernetes.run_from_arguments(kubeconfig=args.kubeconfig, context=args.context, namespace=args.namespace, chart=args.chart,
                                                   answers_path=args.answers, plain=args.plain, state_root=args.state_root,
                                                   image_archive=args.image_archive, image_digest=args.image_digest, image_reference=args.image_reference,
                                                   resume=args.resume)
    if args.setup_command == "wizard":
        from . import setup_wizard
        if args.pending_host_action:
            return setup_wizard.pending_host_action(state_root=args.state_root)
        return setup_wizard.run_from_arguments(resume=args.resume, answers_path=args.answers, plain=args.plain, state_root=args.state_root,
                                               delete_data=args.delete_data, start_over=args.start_over)
    try:
        if args.setup_command == "profile":
            emit(deployment_profile())
        elif args.setup_command == "inspect":
            if args.profile:
                profile = _read_canonical(args.profile, "deployment profile")
            else:
                profile = deployment_profile()
            from .setup_worker_listener import inspect_listener_inputs
            listeners = inspect_listener_inputs(os.environ, unit_path=args.unit_path, state_root=args.state_root, api_listen=args.api_listen,
                api_allow_origins=args.api_allow_origin or None, dashboard_port=args.dashboard_port, no_api_listen=args.no_api_listen, no_worker_listen=args.no_worker_listen,
                carry_recorded=args.carry_recorded_listeners)
            from . import setup_agent_path
            program = setup_agent_path.program_for_inspect(os.environ, config_root=args.config_root, omp_executable=args.omp_executable,
                                                           omp_configuration_root=args.omp_configuration_root)
            inspected = setup_inspect(profile, config_root=args.config_root, state_root=args.state_root,
                repository_roots=args.repository_root, endpoint_file=args.endpoint_file,
                launcher_path=args.launcher_path, unit_path=args.unit_path,
                omp_executable=program, omp_configuration_root=args.omp_configuration_root, git_executable=args.git_executable, **listeners)
            emit(inspected)
            note = setup_agent_path.inspect_note(os.environ, inspected["payload"]["inputs"])
            if note is not None:
                for line in (note[0], *(f"  {command}" for command in note[1])):
                    _say(line, file=sys.stderr, flush=True)      # standard error, so the inspection on standard output stays as `plan` reads it
        elif args.setup_command == "plan":
            inspection_value = _read_canonical(args.inspection, "setup inspection")
            if args.mode == "REPAIR" and args.only != "service":
                refuse_replacing_configured_files(inspection_value)
            planned = setup_plan(inspection_value, mode=args.mode, scope="SERVICE" if args.only == "service" else "ALL")
            emit(planned)
            from .setup_worker_listener import turned_off_lines
            for line in turned_off_lines(planned):
                _say(line, file=sys.stderr, flush=True)      # standard error: seen when the plan is redirected to a file, and the plan itself stays as `apply` reads it
            from . import setup_agent_path
            note = setup_agent_path.plan_note(os.environ, planned["payload"])
            if note is not None:
                for line in (note[0], *(f"  {command}" for command in note[1])):
                    _say(line, file=sys.stderr, flush=True)
        elif args.setup_command == "apply":
            planned = _read_canonical(args.plan, "setup plan")
            actor = _setup_apply_actor(planned)
            if args.actor and args.actor != actor:
                _say(f"note: the operator label {args.actor[:40]!r} is not kept in the setup record; this setup is recorded as {actor}.", file=sys.stderr)
            emit(setup_apply(planned, confirmation=args.confirm, confirmation_ids=args.confirm_id, actor=actor))
        elif args.setup_command == "rollback":
            emit(setup_rollback(_read_canonical(args.plan, "setup plan"), _read_canonical(args.record, "setup apply record"), confirmation=args.confirm))
        else:
            raise AssertionError("unknown setup command")
        return 0
    except (ConductorError, OSError, ValueError) as exc:
        _emit_error("SETUP_FAILURE", str(exc))
        return 1


def _watch_clock(seconds: float) -> str:
    """Elapsed time as m:ss."""
    whole = int(seconds)
    return f"{whole // 60}:{whole % 60:02d}"


def _watch_objective(controller: object, plan_id: str, *, polls: int | None = None, seconds: float | None = None,
                     sleep: Callable[[float], object] = time.sleep, clock: Callable[[], float] = time.monotonic) -> dict[str, object]:
    """Read controller truth only; never synthesise worker progress.

    Polls once a second until the objective reaches a status in ``OBJECTIVE_TERMINAL_STATUSES`` (finished, or stopped for a person), the optional
    ``seconds`` cap passes, or Ctrl-C.  Plain output gets one line per change of state; ``--json`` prints nothing here, so stdout stays one document."""
    from .operator_state import OBJECTIVE_TERMINAL_STATUSES
    terminal = set(OBJECTIVE_TERMINAL_STATUSES)
    snapshots: list[dict[str, object]] = []
    started = clock()
    shown: tuple[object, int, int] | None = None
    stopped_after: int | None = None
    interrupted = False
    index = 0
    try:
        while True:
            summary = controller.objective_summary(plan_id)  # type: ignore[attr-defined]
            tasks = list(summary["tasks"])  # type: ignore[call-overload]
            done = sum(1 for task in tasks if str(task.get("task_state")) in {"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION"})
            key = (summary["status"], done, len(tasks))
            if key != shown:
                shown = key
                snapshots.append({"status": summary["status"], "tasks": summary["tasks"]})
                if not _OUTPUT.json:
                    _say(f"{str(summary['status']).lower().replace('_', ' ')}: {done} of {len(tasks)}, {_watch_clock(clock() - started)}", flush=True)
            if summary["status"] in terminal:
                return {"bounded": False, "snapshots": snapshots, "final": summary}
            index += 1
            if polls is not None and index >= polls:
                break
            if seconds is not None and clock() - started >= seconds:
                stopped_after = int(seconds)
                break
            sleep(1)
    except KeyboardInterrupt:
        interrupted = True
    if interrupted:
        _say(f"Stopped watching; the work continues. Follow it: forgecommand objective show {plan_id}", file=sys.stderr, flush=True)
    return {"bounded": True, "snapshots": snapshots, "final": controller.objective_summary(plan_id),  # type: ignore[attr-defined]
            "stopped_after_seconds": stopped_after}


def _qualification_listing(controller: Any, fleet_id: str, manifest_digest: str | None) -> dict[str, Any]:
    """Read-only: the qualification records bound to exactly one manifest version of a Fleet (the newest unless named), each with its availability
    judged now by the controller, and the endpoints and roles that version names.  The setup wizard reads its qualification fact from this, and compares the version's
    manifest ``payload`` field by field with the one this release drafts (R16-WIZARD-FLEET-UPGRADE)."""
    now = datetime.now(UTC)
    manifest = controller.fleet_lifecycle._fleet(fleet_id, manifest_digest)
    payload = manifest.envelope.payload
    records = []
    for record in controller.contract_ledger.list_qualifications_for_manifest(manifest.digest):
        body = record.envelope.payload
        records.append({"qualification_id": record.envelope.object_id, "manifest_digest": body["manifest_digest"], "endpoint_id": body["endpoint_id"],
                        "capability_id": body["capability_id"], "roles": list(body["roles"]), "result": body["result"], "observed_at": body["observed_at"],
                        "expires_at": body["expires_at"], "availability": controller.qualification_status(record.envelope.object_id, fleet_id, now=now)})
    return {"fleet_id": fleet_id, "manifest_digest": manifest.digest, "payload": json.loads(json.dumps(payload)),
            "endpoints": [{"endpoint_id": item["endpoint_id"], "capability_id": item["capability_id"], "roles": list(item["roles"]),
                           "dispatch_ready_roles": _dispatch_ready_roles(controller, manifest, item, now)} for item in payload["endpoints"]],
            "records": records}


def _dispatch_ready_roles(controller: Any, manifest: Any, item: dict[str, Any], now: datetime) -> list[str]:
    """QF-3b: the roles of one endpoint whose records the controller's own dispatch rule accepts (``qualification_run.dispatch_ready_roles``, the rule a QUICK run keeps by).
    Judged one role at a time; an endpoint that cannot be resolved gives none (fail closed)."""
    try:
        from .qualification_run import dispatch_ready_roles
        settings = controller.settings
        return sorted(role for role in map(str, item["roles"]) if dispatch_ready_roles(settings, manifest, item, str(item["endpoint_id"]), [role], now=now))
    except Exception:  # noqa: BLE001 - fail closed
        return []


def _inspection_name(args: argparse.Namespace) -> str | None:
    """Name of a pure inspection command, else None.  These never construct a writing Controller (FR-04a)."""
    command = args.command
    if command in {"blockers", "explain"}:
        return command
    if command == "capabilities" and not args.refresh:
        return command
    sub = {"repo": "repo_command", "task": "task_command", "workers": "workers_command", "fleet": "fleet_command", "qualification": "qualification_command",
           "objective": "objective_command", "override": "override_command", "environment": "environment_command",
           "publication": "publication_command"}.get(command)
    if sub is None:
        return None
    action = getattr(args, sub, None)
    allowed = {"repo": {"list", "show"}, "task": {"show", "list"}, "workers": {"list"}, "fleet": {"status", "list"}, "qualification": {"status", "list", "build-identity"},
               "objective": {"list", "show"}, "override": {"plan", "resolve"},
               "environment": {"authority", "execution-status", "eligibility"}, "publication": {"status", "commands"}}[command]
    return f"{command} {action}" if action in allowed else None


_LIVE_WORKER_STATES = ("LEASED", "RUNNING", "WAITING_INFERENCE")


def _workers_list_result(controller: Any, *, show_all: bool) -> Any:
    """`workers list`: live workers (or all with ``--all``), newest first, each with the task its latest lease serves and when that lease ends.
    The slot figure is the one `status` computes.  JSON keeps the list of worker rows (new keys only); the plain view also gets the slot and attention figures."""
    from .attention import count_items
    from .operator_state import operator_view
    settings = controller.settings
    marks = ",".join("?" for _ in _LIVE_WORKER_STATES)
    with controller.db.transaction(immediate=False) as connection:
        active = int(connection.execute(f"SELECT COUNT(*) FROM workers WHERE state IN ({marks})", _LIVE_WORKER_STATES).fetchone()[0])
        where = "" if show_all else f" WHERE state IN ({marks})"
        rows = [dict(row) for row in connection.execute(f"SELECT * FROM workers{where} ORDER BY created_at DESC, worker_id", () if show_all else _LIVE_WORKER_STATES)]
        for row in rows:
            lease = connection.execute("SELECT task_id,lease_expires,state FROM leases WHERE worker_id=? ORDER BY lease_started DESC LIMIT 1", (row["worker_id"],)).fetchone()
            row["task_id"] = lease["task_id"] if lease else None
            row["lease_expires"] = lease["lease_expires"] if lease else None
            row["lease_state"] = lease["state"] if lease else None
        try:  # the count `status` prints; an unreadable count is simply not shown
            attention_count: int | None = count_items(connection, settings, operator_items=operator_view(connection, settings=settings)[0])
        except Exception:  # noqa: BLE001
            attention_count = None
    if _OUTPUT.json:
        return rows
    return {"workers": rows, "active_worker_count": active, "configured_worker_limit": settings.worker_limit, "attention_count": attention_count, "showing_all": show_all}


def _with_approval_facts(controller: object, rows: list[dict]) -> list[dict]:
    """F-086: rows still in a human-decision state carry ``approval_recorded: true`` when a person already approved them (SHADOW mode records the
    approval and leaves the task there).  Additive: no other row changes."""
    from .operator_state import REVIEW_APPROVAL_STATES, approval_recorded
    from . import stopped_work
    pending = [row for row in rows if row.get("state") in REVIEW_APPROVAL_STATES]
    reworked = [row for row in rows if row.get("state") == "REWORK"]
    if not pending and not reworked:
        return rows
    with controller.db.transaction(immediate=False) as connection:  # type: ignore[attr-defined]
        for row in reworked:
            if (found := stopped_work.stranded_rework(connection, row["task_id"])) is not None:
                row["stranded_rework"] = found
        for row in pending:
            if approval_recorded(connection, row["task_id"]):
                row["approval_recorded"] = True
    return rows


def _task_show_detail(controller: object, task_id: str) -> dict:
    """The ``detail`` of ``task show`` (ECO-D-232): what an administrator's web read of the task adds, file locations included.  The command line reads the state folder itself, so it is
    given to whoever can run the command.  Read-only; if it cannot be built, the rest of the task is still shown."""
    try:
        from . import task_detail
        return task_detail.build(controller.db, task_id, settings=controller.settings)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - an addition never takes away what the command already shows
        logging.getLogger(__name__).debug("task detail unavailable", exc_info=True)
        return {"unavailable": True}


def _run_inspection(args: argparse.Namespace) -> int:
    """Read-only projections of controller state.

    The controller's own query code runs over a :class:`ReadOnlyDatabase`: nothing is created, migrated,
    synchronized, or audited, and SQLite refuses any write.  The database must already exist at this release's
    schema; otherwise the command refuses plainly.  ``repos`` and the other table reads therefore show what
    the controller last persisted (a running ``serve`` keeps it current).
    """
    try:
        name = _inspection_name(args)
        if name == "explain":
            from .config import Settings
            emit({"rollout_mode": Settings.from_root(_root(args.root)).rollout_mode,
                  "invariants": ["controller owns task truth", "workers cannot push", "remote writes are disabled in SHADOW"]})
            return EXIT_OK
        if name == "qualification build-identity":  # D-013: needs neither a database nor a root; the digest is of the installed package
            from .build_identity import build_identity
            emit(build_identity())
            return EXIT_OK
        settings, _path = _readable_database(args, name or args.command)
        _, Controller, *_ = _runtime_components()
        controller = Controller.from_root(_root(args.root), read_only=True)
        query = controller.db.query
        if name == "task list":
            emit(_with_approval_facts(controller, [dict(row) for row in query("SELECT * FROM tasks ORDER BY priority,created_at")]))
        elif args.command == "blockers":
            rows = [dict(row) for row in query("SELECT * FROM tasks WHERE state LIKE 'BLOCKED%' OR state IN ('STALLED','POLICY_BLOCKED','REMOTE_DIVERGENCE','HUMAN_APPROVAL_REQUIRED')")]
            from .operator_state import refused_ready_tasks
            with controller.db.transaction(immediate=False) as connection:      # HO-RUN-12: a ready task no model here can take is stuck too, so it is listed with what to do
                refused = refused_ready_tasks(connection)
            rows += [{**dict(row), "waiting_words": refused[row["task_id"]]} for row in query("SELECT * FROM tasks WHERE state='READY' ORDER BY updated_at DESC,task_id") if row["task_id"] in refused]
            emit(_with_approval_facts(controller, rows))
        elif name == "workers list":
            emit(_workers_list_result(controller, show_all=bool(getattr(args, "all", False))))
        elif args.command == "capabilities":
            emit(_with_work_gate(controller, controller.list_capabilities()))
        elif name == "repo list":
            emit([dict(row) for row in query("SELECT * FROM repositories ORDER BY repository_id")])
        elif name == "repo show":
            rows = query("SELECT * FROM repositories WHERE repository_id=?", (args.repository_id,))
            if not rows:
                return _refuse("NOT_FOUND", f"No repository named '{args.repository_id}' is registered. Run `forgecommand repo list` to list the registered repositories.")
            emit(dict(rows[0]))
        elif name == "task show":
            emit({**controller.task_detail(args.task_id), "detail": _task_show_detail(controller, args.task_id)})
        elif name == "fleet list":
            emit(controller.fleet_list())
        elif name == "fleet status":
            emit(controller.fleet_status(fleet_id=_fleet_id(controller, args), manifest_digest=args.manifest_digest))
        elif name == "qualification status":
            emit({"availability": controller.qualification_status(args.record_id, _fleet_id(controller, args), now=datetime.now(UTC))})
        elif name == "qualification list":
            emit(_qualification_listing(controller, _fleet_id(controller, args), args.manifest_digest))
        elif name == "objective list":
            plans = query("SELECT plan_id FROM objective_plans ORDER BY created_at DESC,plan_id LIMIT 100")
            emit([controller.objective_summary(row["plan_id"]) for row in plans])
        elif name == "objective show":
            emit(controller.objective_summary(args.plan_id))
        elif name == "override plan":
            emit(controller.plan_capability_override(task_id=args.task_id, fleet_id=args.fleet_id, requested_capability_id=args.requested_capability_id, selected_capability_id=args.selected_capability_id))
        elif name == "override resolve":
            emit(controller.resolve_capability_override(task_id=args.task_id, fleet_id=args.fleet_id, requested_capability_id=args.requested_capability_id, selected_capability_id=args.selected_capability_id))
        elif name == "environment authority":
            emit(controller.environment_authority_export())
        elif name == "environment execution-status":
            emit(controller.environment_execution_status(args.execution_id))
        elif name == "environment eligibility":
            emit(controller.environment_eligibility(args.execution_id, args.node_id))
        elif name == "publication status":
            emit(controller.environment_publication_status(args.intent_id))
        else:
            emit(controller.environment_publication_commands(args.intent_id))
        return EXIT_OK
    except (ConductorError, OSError, ValueError, sqlite3.Error) as exc:
        return _refuse(_error_code(exc), str(exc))


def _bare_word(word: str) -> bool:
    """A word with no path separator and no extension: a mistyped verb, never a file name."""
    return os.sep not in word and "/" not in word and not Path(word).suffix


def _refuse(code: str, message: object) -> int:
    _emit_error(code, message)
    return EXIT_REFUSED


def _failure_status(exc: BaseException) -> int:
    """Exit code for a ConductorError: 4 when it only needs a digest-bound confirmation, else 1."""
    return EXIT_CONFIRMATION_REQUIRED if isinstance(exc, ConfirmationRequired) else EXIT_REFUSED


def _exclusive_command_name(args: argparse.Namespace) -> str | None:
    """Name of a heavy command that runs controller execution logic (Git, claims, recovery, verification,
    integration, capability probes) and therefore must own the controller lock; else None.

    The rule (FR-04c): such a command takes the controller lock for its whole run when it is free, and refuses
    plainly while another process (normally ``serve``) holds it.  Everything an operator must be able to do
    beside a live controller is exempt, because each runs as intents/transactions that re-check task, attempt
    or intent state inside BEGIN IMMEDIATE: the operator switches, repo pause/resume, task approve/reject/retry/
    cancel, machine abandon, and environment approve-local / publication attest / verify.

    The Fleet requalification commands (``qualification requalify-fleet``, ``agent-tool qualify``/``activate``/``rollback``) are exempt too (FC-48s6): they
    are the dashboard's job at a terminal and run beside ``serve`` by design.  Their concurrency authority is in the database: one active requalify job
    (a unique index), activate moves READY_TO_ACTIVATE to ACTIVATING by compare-and-swap, and a Fleet activation re-checks its head and consumes its
    confirmations inside BEGIN IMMEDIATE.  The per-endpoint run lock and the maintenance check refuse them beside a qualification run, an upgrade or a restore.
    """
    command = args.command
    if command in {"run", "integrate", "publish", "recover", "ingest-result", "verify-attempt", "verify-docs", "dispatch-docs"}:
        return command
    if command == "capabilities" and args.refresh:
        return "capabilities --refresh"
    sub = {"task": "task_command", "objective": "objective_command", "environment": "environment_command",
           "publication": "publication_command", "machine": "machine_command", "result": "result_command"}.get(command)
    if sub is None:
        return None
    action = getattr(args, sub, None)
    exclusive = {"task": {"dispatch"}, "objective": {"submit"},
                 "environment": {"advance"}, "machine": set(), "publication": set(), "result": {"transfer"}}[command]
    return f"{command} {action}" if action in exclusive else None


def _with_work_gate(controller: object, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add ``work_gate`` to each capability row while policy requires qualified dispatch and no active Fleet holds a valid qualification (health alone is not "can take work")."""
    try:
        from .policy_store import live_policies_body
        from .qualification_gate import load_active_fleet, qualification_health
        with controller.db.connect() as connection:  # type: ignore[attr-defined]
            value, _detail = qualification_health(connection, controller.settings, live_policies_body(controller.settings, connection))  # type: ignore[attr-defined]
            fleet, _why = load_active_fleet(connection)
    except Exception:  # noqa: BLE001 - an unreadable gate leaves the rows as they were; status and doctor name the cause
        return rows
    if value != "unqualified":
        return rows
    why = "no Fleet is active and no valid qualification is recorded yet" if fleet is None else "the active Fleet has no valid qualification yet"
    return [{**row, "work_gate": why} for row in rows]


def _acquire_command_lock(args: argparse.Namespace, name: str):
    """Take the controller lock for one state-changing command, or refuse plainly (FR-04c)."""
    from .config import Settings
    from .controller_lock import ControllerLockHeld, acquire_controller_lock
    state_dir = Path(Settings.from_root(_root(args.root)).database).parent
    try:
        return acquire_controller_lock(state_dir, purpose=f"cli:{name}"[:60])
    except ControllerLockHeld as exc:
        owner = exc.owner or {}
        who = f"process {owner['pid']}" if isinstance(owner.get("pid"), int) else "another ForgeCommand process"
        if owner.get("purpose") == "serve" and name == "capabilities --refresh":
            tail = ("You do not need it while the controller runs: the running controller re-checks capability and model-server health "
                    "every minute by itself. See the result with `forgecommand capabilities` or `forgecommand status`.")
        elif owner.get("purpose") == "serve" and name in {"run", "objective submit"}:
            # M12 (HO-RUN-03): shown only when the running controller has no control socket to send the request through (with one, the command is sent there).
            tail = ("This controller was started without a control socket, so the request could not be sent to it (the service that setup writes always has one). "
                    "Submit the request from the Work page of the dashboard, or stop the service "
                    "(`systemctl --user stop forgecommand-workstation.service`), run this command, and start it again "
                    "(`systemctl --user start forgecommand-workstation.service`).")
        elif owner.get("purpose") == "serve":
            tail = ("A running controller owns this state, so this command was not run here: it could race the controller's own "
                    "dispatch, recovery, or review. Send the request through that controller's authenticated control socket "
                    "(`serve --control-socket PATH`) or its API listener, or stop `serve` and run the command again.")
        else:
            tail = "Wait for that command to finish and run this one again."
        refusal = _CliRefusal("CONTROLLER_BUSY", f"`forgecommand {name}` changes controller state and must own the controller lock, but {who} "
                              f"({owner.get('purpose', 'controller')}) holds it. Nothing was changed. {tail}")
        refusal.holder_purpose = owner.get("purpose") if isinstance(owner.get("purpose"), str) else None  # type: ignore[attr-defined]
        raise refusal from exc


def _runtime_components() -> tuple[object, ...]:
    """Import mutable-controller code only after the pure command boundary."""
    from .contracts import TaskBrief
    from .controller import Controller
    from .doctor import format_doctor, run_doctor
    from .orchestration import PlanSpec
    from .repositories import discover_repository
    from .run import RunService
    from .service import serve
    return TaskBrief, Controller, format_doctor, run_doctor, PlanSpec, discover_repository, RunService, serve


# FR-20: these commands record who acted in durable ledgers.  Their free-text --actor is only a label; the recorded
# actor is the authenticated local principal (the OS user that owns the controller state).
_DIRECT_AUTHORITY_COMMANDS = frozenset({
    "fleet", "qualification", "override", "endpoint", "machine", "result", "benchmark", "adapter", "environment", "publication", "model", "agent-tool", "certificates",
})


_LABEL_AUDIT_EXEMPT = frozenset({"benchmark"})


def _bind_operator_identity(args: argparse.Namespace) -> tuple[str, str, str] | None:
    """Replace a free-text ``--actor`` with the local principal; return ``(label, principal_id, state_dir)`` or None."""
    label = getattr(args, "actor", None)
    if args.command not in _DIRECT_AUTHORITY_COMMANDS or not isinstance(label, str):
        return None
    try:
        from .config import Settings
        from .intents import ledger_actor, recorded_local_principal_id
        settings = Settings.from_root(_root(args.root))
    except ConductorError:
        return None  # no readable configuration: the command itself reports that and writes nothing
    principal_id = recorded_local_principal_id(Path(settings.database).parent)
    # Ledger actor columns take stable IDs (no ':'), so the principal is recorded in that form; the audit row keeps both.
    args.actor_label = label
    args.actor = ledger_actor(principal_id)
    return label, principal_id, str(settings.database)


def _record_actor_label(args: argparse.Namespace, binding: tuple[str, str, str]) -> None:
    """Keep the label the operator typed as separate audit detail (never as the actor)."""
    from .intents import ledger_actor
    label, principal_id, database_path = binding
    if label in {principal_id, ledger_actor(principal_id)} or not Path(database_path).exists():
        return
    if args.command in _LABEL_AUDIT_EXEMPT:
        # These commands are guaranteed to write only their own tables, so the label is not added to the audit trail.
        _say(f"note: the operator label {label[:40]!r} was not stored; this action was recorded as {principal_id}.", file=sys.stderr)
        return
    try:
        from .database import CURRENT_SCHEMA_VERSION, Database
        if _peek_schema_version(Path(database_path)) != CURRENT_SCHEMA_VERSION:
            return
        database = Database(database_path)
        with database.transaction() as connection:
            database.audit(
                connection, actor=principal_id, event_type="OPERATOR_LABEL_RECORDED", reason=f"operator label for `{args.command}`",
                controller_version=__version__, policy_version="intent-pipeline-1",
                details={"actor_label": label[:128], "recorded_actor": ledger_actor(principal_id), "command": args.command,
                         "subcommand": str(getattr(args, f"{args.command}_command", ""))[:64]},
            )
    except (ConductorError, OSError, sqlite3.Error) as exc:
        _say(f"note: the operator label {label[:40]!r} could not be recorded ({type(exc).__name__}); the action itself was recorded as {principal_id}.", file=sys.stderr)


SEEDED_COMMANDS = {("serve",), ("upgrade", "apply"), ("migrate-with-backup",)}
# ECO-D-115 item 2 (R2 S3) / ECO-D-128: the command paths (prefixes) that never write controller state.  Fail closed: EVERY other command is state-writing, and in
# EVERY install type (packaged or native) its state volume must be qualified storage before it runs (config_seed.check_storage), seeded or not, restore apply and
# restore use-folder included.  These read-only commands still run on unqualified storage, but leave the state tree byte-identical: no invocation log (_log_invocation).
STATE_READ_ONLY_COMMANDS = {
    ("completion",), ("health",), ("status",), ("events",), ("doctor",), ("trace",), ("metrics",), ("contract",), ("inspect",), ("restore", "plan"), ("agent-tool", "status"),
    ("assistant-adapter", "validate"), ("assistant-adapter", "list"), ("assistant-adapter", "show"), ("assistant-adapter", "conformance", "plan"),
    ("runtime-adapter", "validate"), ("runtime-adapter", "list"), ("runtime-adapter", "show"), ("runtime-adapter", "conformance", "plan"),
    ("objective", "planning-bundle"), ("objective", "validate-plan"), ("objective", "review-bundle"),
    ("environment", "inspect"), ("environment", "preview"), ("environment", "edit"), ("environment", "show"), ("fleet", "draft"), ("fleet", "check-id"),
    # `setup reset` only removes (the launcher, the unit, release folders, the wizard's resume note) and never writes controller state: it is how an install made on a
    # state volume that was later found unqualified is undone, so it must run there (it records nothing in the state tree, like the other commands in this set).
    ("setup", "reset"),
}


def _state_writing(path: tuple[str, ...]) -> bool:
    return not any(path[:len(prefix)] == prefix for prefix in STATE_READ_ONLY_COMMANDS)


def _state_destinations(args: argparse.Namespace) -> list[Path]:
    """Where a state-writing command writes: restore apply its --into root (which may not exist yet), restore use-folder the folder and the root, everything else the root."""
    places: list[Path] = []
    if args.command == "setup" and getattr(args, "setup_command", None) == "wizard":
        # The wizard writes the controller's configuration under the root it resolves itself ($FORGECOMMAND_ROOT, else the installed default; it ignores --root) and that
        # folder usually does not exist yet, which _root() reports as missing: check the filesystem of its nearest existing parent, before the wizard writes anything.
        from .workstation_setup import xdg_paths
        return [xdg_paths(os.environ)[0].parent]
    if args.command == "restore" and getattr(args, "restore_command", None) == "apply":
        places.append(Path(args.into_root).expanduser())
    if args.command == "restore" and getattr(args, "restore_command", None) == "use-folder":
        places.append(Path(args.folder).expanduser())
    try:
        places.append(_root(args.root))
    except _CliRefusal:
        pass                         # the command itself reports the missing root, as it does without the check
    return places


def _check_state_storage(args: argparse.Namespace) -> int:
    """ECO-D-115 item 2 / ECO-D-128 / ECO-D-129, for every install type: a state-writing command refuses an unqualified state volume (filesystem allowlist, flock, and the
    atomic no-replace probe) with exit 78 and the one-line message before it writes.  A read-only command runs anyway, but on unqualified storage its result is not
    persisted and SQLite is opened immutable (_OUTPUT.state_frozen, _frozen_sqlite), so the state tree stays byte-identical.  Returns 0 to go on, else the exit status."""
    from . import config_seed
    writing = _state_writing(_command_path(args))
    packaged = os.environ.get("FORGECOMMAND_PACKAGED_INSTALL") == "1"
    for place in _state_destinations(args):
        try:
            config_seed.check_storage(place, write_probe=writing)
        except config_seed.UnsupportedStorage as exc:
            if not writing:
                _OUTPUT.state_frozen = True
                continue
            print(exc.describe(place, packaged=packaged), file=sys.stderr, flush=True)
            return config_seed.EXIT_CONFIG
        except OSError as exc:
            if not writing:
                _OUTPUT.state_frozen = True
                continue
            print(f"forgecommand: cannot qualify the controller state volume {place} ({type(exc).__name__}: {exc}); nothing was changed.", file=sys.stderr, flush=True)
            return config_seed.EXIT_CONFIG
    return 0


def _bootstrap_config_seed(args: argparse.Namespace) -> int:
    """ECO-D-113 point 6 / ECO-D-115 S1: in a packaged install (FORGECOMMAND_PACKAGED_INSTALL exactly "1", set by the image entrypoint, which inspects no argument), seed
    the effective root's config directory from the image's seed (FORGECOMMAND_SEED, which the entrypoint always sets) before the commands that need a configuration.
    Called only AFTER the whole command line was parsed, so --help, a usage error and an unknown command never get here; restore and every other command are never
    seeded.  Returns 0 to go on, else the exit status (78: no seed, or unsupported storage; the message is on stderr)."""
    if os.environ.get("FORGECOMMAND_PACKAGED_INSTALL") != "1" or not os.environ.get("FORGECOMMAND_SEED"):
        return 0                     # the image entrypoint sets both; FORGECOMMAND_SEED names the image's seed directory
    path = (args.command, *((args.upgrade_command,) if args.command == "upgrade" else ()))
    if path not in SEEDED_COMMANDS:
        return 0
    from . import config_seed
    try:
        root = _root(args.root)
    except _CliRefusal:
        return 0                     # the command itself reports the missing root, as it does without seeding
    return config_seed.main(["--root", str(root), "--seed", os.environ["FORGECOMMAND_SEED"]], os.environ)


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    program: list[str] | None = None
    if "--" in raw:     # `mcp add|edit ... -- program arguments`: everything after the double dash belongs to the program a tool server would run, so it is never read as an option
        from . import skill_cli
        raw, program = skill_cli.split_program(raw)
    tokens, json_mode = _json_requested(raw)
    tokens = global_root_first(tokens or [])
    parser = build_parser()
    hint = _wrong_noun_hint(tokens or []) if not any(t in ("-h", "--help") for t in tokens or []) else None
    if hint is not None:
        parser.error(hint)
    args, extra = parser.parse_known_args(tokens)
    old_form = _old_form_used(args)
    if getattr(args, "command", None) == "machines":      # (the plural is an alias of `machine`)
        args.command = "machine"
    args = _canonical_forms(args)    # before the `extra` branch and before anything else reads the namespace
    if extra:
        # `jobs qualify CONNECTION JOB [JOB ...]`: a flag between the job names ends argparse's list of them, so the names after it come back here, in order, and join it
        if getattr(args, "command", None) == "jobs" and getattr(args, "jobs_command", None) == "qualify" and not any(token.startswith("-") for token in extra):
            args.job_names = [*(args.job_names or []), *extra]
        else:
            _command_parser(parser, args).error("unrecognized arguments: " + " ".join(extra))
    if old_form is not None and sys.stderr.isatty():
        _say(_old_form_pointer(old_form), file=sys.stderr)
    if program is not None:
        args.argv = program
    if hasattr(args, "json"):
        args.json = args.json or json_mode  # commands with their own --json flag keep working
    command = _command_path(args)
    # Commands whose stdout is an artifact that later commands read back (`> fleet.json`, `--inspection`, `--plan`) stay JSON when
    # redirected; on a terminal they are described in words like everything else.
    artifact = command in ARTIFACT_COMMANDS and not sys.stdout.isatty()
    _OUTPUT.reset(json_mode=json_mode or artifact, command=command, argv=[*(tokens or []), *(["--", *program] if program is not None else [])])
    seeded = _check_state_storage(args) or _bootstrap_config_seed(args)
    if seeded:
        return seeded
    if _OUTPUT.state_frozen:
        with _frozen_sqlite():
            return _run_parsed(parser, args)
    return _run_parsed(parser, args)


@contextmanager
def _frozen_sqlite():
    """ECO-D-128 S1: while a read-only command runs on unqualified storage, every SQLite database this process opens by file name is opened
    ``mode=ro&immutable=1``: no -wal or -shm file is created or touched and no write is possible, so the state tree stays byte-identical.  The command then reads
    the database as of its last checkpoint (immutable mode ignores the write-ahead log); an in-memory database is unaffected."""
    original = sqlite3.connect

    def connect(database, *positional, uri: bool = False, **keywords):
        name = os.fsdecode(database) if isinstance(database, (str, bytes, os.PathLike)) else database
        if not isinstance(name, str) or name in ("", ":memory:"):
            return original(database, *positional, uri=uri, **keywords)
        if uri:
            from urllib.parse import unquote
            parts = urlsplit(name)
            if parts.scheme != "file" or "mode=memory" in parts.query or parts.path in ("", ":memory:"):
                return original(database, *positional, uri=uri, **keywords)
            name = unquote(parts.path)
        return original(f"{Path(name).absolute().as_uri()}?mode=ro&immutable=1", *positional, uri=True, **keywords)

    sqlite3.connect = connect
    try:
        yield
    finally:
        sqlite3.connect = original


def _run_parsed(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    _OUTPUT.root = getattr(args, "root", None)
    _require_reason_unless_guided(parser, args)
    try:
        binding = _bind_operator_identity(args)
    except ConductorError as exc:
        _emit_error(_error_code(exc), exc)
        return _log_invocation(args, 1)
    try:
        status = _main(args)
    except _CliRefusal as exc:  # e.g. the resolved controller root does not exist; any runner may raise it
        _emit_error(_error_code(exc), exc)
        return _log_invocation(args, EXIT_REFUSED)
    except ConductorError as exc:  # a refusal no runner caught: the same envelope and exit status as one it did
        _emit_error(_error_code(exc), exc)
        return _log_invocation(args, _failure_status(exc))
    except sqlite3.Error as exc:  # an unreadable or damaged database, reached by a command with no handler of its own
        _emit_error("DATABASE_ERROR", f"The controller database could not be used ({exc}). Nothing was changed by this command; `forgecommand doctor` says what to do.")
        return _log_invocation(args, EXIT_INTERNAL)
    except Exception as exc:  # noqa: BLE001 - the last line: a person never sees a traceback
        if os.environ.get("FORGECOMMAND_DEBUG"):
            raise   # developers set this to keep the traceback
        logging.getLogger(__name__).debug("unexpected error", exc_info=True)
        _emit_error("INTERNAL_ERROR", f"Something went wrong inside forgecommand ({type(exc).__name__}). Nothing was reported as done; run `forgecommand doctor`, and set FORGECOMMAND_DEBUG=1 to see the technical detail when you report this.")
        return _log_invocation(args, EXIT_INTERNAL)
    if binding is not None and status == 0:
        _record_actor_label(args, binding)
    return _log_invocation(args, status)


CLI_LOG_MAX_BYTES = 10 * 1024 * 1024
CLI_LOG_KEEP_DAYS = 14


def _redacted(value: object) -> object:
    from .security import REDACTION_MARKER, redact_text, sensitive_key
    if isinstance(value, dict):
        return {str(key): (REDACTION_MARKER if sensitive_key(key) and isinstance(item, (str, bytes)) and item else _redacted(item)) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redacted(item) for item in value]
    return redact_text(value) if isinstance(value, str) else value


class _NoRuntimeDirectory(OSError):
    """The root exists but has no runtime directory yet: the normal state before the first start, so nothing is logged and nothing is said about it (FC-37.1, U4)."""


def _write_cli_log(args: argparse.Namespace, status: int) -> Path:
    """Append this invocation's full JSON result as one private line; raises ``OSError``/``_CliRefusal`` when it cannot (``_NoRuntimeDirectory`` before the first start)."""
    root = _root(getattr(args, "root", None))  # an existing controller root only: logging never creates one
    from .config import DEFAULT_RUNTIME_DIR
    runtime = root / DEFAULT_RUNTIME_DIR
    if not runtime.is_dir():  # an installed controller has a runtime directory; a bare or missing root is never populated by a log
        if not runtime.exists() and not runtime.is_symlink():
            raise _NoRuntimeDirectory(f"{root} has no runtime directory yet")
        raise OSError(f"{runtime} is not a directory")
    directory = runtime / "logs" / "cli"
    for parent in (directory.parent, directory):
        parent.mkdir(mode=0o700, exist_ok=True)
    now = datetime.now(UTC)
    path = directory / f"cli-{now:%Y%m%d}.jsonl"
    entry = {"timestamp": now.isoformat(timespec="seconds"), "command": list(_OUTPUT.command), "exit_code": status,
             "results": _redacted(_OUTPUT.records)}
    line = json.dumps(entry, sort_keys=True, default=str) + "\n"
    if path.exists() and path.stat().st_size + len(line) > CLI_LOG_MAX_BYTES:
        path = directory / f"cli-{now:%Y%m%d}-{now:%H%M%S}.jsonl"  # never truncate or delete the current file
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        os.write(descriptor, line.encode("utf-8"))
    finally:
        os.close(descriptor)
    cutoff = time.time() - CLI_LOG_KEEP_DAYS * 86400
    for old in directory.glob("cli-*.jsonl"):
        try:
            if old != path and old.stat().st_mtime < cutoff:
                old.unlink()
        except OSError:
            pass
    return path


def _log_invocation(args: argparse.Namespace, status: int) -> int:
    """Log the result; a logging failure never changes the exit code, and plain mode says where it went (or why not)."""
    if not _OUTPUT.records:
        return status
    if _OUTPUT.state_frozen:
        if not _OUTPUT.json:
            _say("(Result not logged: the controller state volume is not qualified storage, so this read-only command leaves it unchanged)")
        return status
    try:
        path = _write_cli_log(args, status)
        root = _root(getattr(args, "root", None))
        try:
            shown = path.relative_to(root)
        except ValueError:
            shown = path
        note = f"(Full result logged to {shown})" if status != 0 or _OUTPUT.shortened else ""
    except _NoRuntimeDirectory:
        return status      # a root that has not been started yet has nowhere to log: that is expected, and the command's own refusal has already said what matters
    except (OSError, ConductorError, ValueError) as exc:
        reason = str(exc) if isinstance(exc, ConductorError) else f"{type(exc).__name__}: {exc}"
        if getattr(exc, "code", None) == "CONTROLLER_ROOT_MISSING":
            reason = "there is no controller root to log to."
        elif len(reason) > 200:
            reason = reason[:200].rsplit(" ", 1)[0].rstrip(" ,;:.") + "..."
        note = f"(Result not logged: {reason})"
    if note and not _OUTPUT.json:
        _say(note)
    return status


def _main(args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if args.command == "completion":
        from . import completion
        sys.stdout.write(completion.generate(args.shell, build_parser(), _HIDDEN_COMMANDS))
        return 0
    if args.command == "migrate-with-backup":
        from . import migrate_init
        return migrate_init.main(["--root", str(_root(args.root))])
    if args.command == "objective" and args.objective_command in {
        "planning-bundle", "validate-plan", "review-bundle",
    }:
        return _run_read_only_objective(args)
    if args.command in {"contract", "inspect"}:
        return _run_slice1_read_only(args)
    if args.command in {"assistant-adapter", "runtime-adapter"} and args.adapter_command == "conformance":
        return _run_adapter_conformance(args)
    if args.command in {"assistant-adapter", "runtime-adapter"}:
        return _run_adapter_read_only(args)
    if args.command == "environment" and args.environment_command in {"inspect", "preview", "edit", "show"}:
        return _run_environment_read_only(args)
    if args.command == "environment" and args.environment_command == "confirm":
        # Parse all untrusted future/malformed content before Controller/DB.
        from .environment_preview import EnvironmentInspection, EnvironmentPreview
        try:
            args._environment_preview = EnvironmentPreview.from_object(_read_canonical(args.preview, "environment preview"))
            if args.confirm != args._environment_preview.digest:
                raise ConductorError("environment confirmation must equal the preview payload SHA-256")
            # Registry/policy and checkout facts are untrusted input too.  A
            # malformed or future-shaped confirmation must fail before a
            # Controller can open/migrate a database; the ledger repeats this
            # exact inspection immediately before BEGIN IMMEDIATE.
            from .environment_preview import reinspect
            reinspect(EnvironmentInspection.from_object(args._environment_preview.envelope["payload"]["inspection"]), registry_path=args.registry, policy_path=args.policy)
        except (ConductorError, OSError, ValueError) as exc:
            _emit_error("NEEDS_CLARIFICATION", str(exc))
            return 1
    if args.command == "run" and args.directory:
        if len(args.directory) > 64 or not args.registry or not args.policy:
            emit({"status": "NEEDS_CLARIFICATION", "questions": ["Select one to 64 registered directories and provide registry/policy exports."]})
            return 1
        try:
            from .environment_preview import bounded_description, bounded_planner_result, inspect as environment_inspect, preview as environment_preview
            bounded_description(args.prompt)      # R23-ENV-POLISH item 1: a long or unusual description is refused in plain words before anything is inspected or planned
            inspection = environment_inspect(args.directory, registry_path=args.registry, policy_path=args.policy)
            proposal = _read_canonical(args.proposal, "environment proposal") if args.proposal else None
            planned = bounded_planner_result(inspection, prompt=args.prompt, proposal=proposal)
            if planned["status"] != "PROPOSAL":
                emit({"status": "NEEDS_CLARIFICATION", "questions": planned["questions"]})
                return 1
            prepared = environment_preview(inspection, policy_path=args.policy, prompt=args.prompt, editable=planned["proposal"])
            emit({"status": "CONFIRMATION_REQUIRED", "preview": prepared.envelope,
                  "next_command": f"forgecommand environment confirm --preview preview.json --confirm {prepared.digest} --registry {args.registry} --policy {args.policy} --actor {oc.os_actor()} --reason \"Confirmed the previewed environment change\" (example file name: save the preview above to preview.json)"})
            return EXIT_CONFIRMATION_REQUIRED
        except (ConductorError, OSError, ValueError) as exc:
            emit({"status": "NEEDS_CLARIFICATION", "message": cut_refusal(str(exc))})
            return 1
    if args.command == "publish":
        return _refuse("PUBLISH_IS_MANUAL", _PUBLISH_ADVICE)
    if args.command == "review":
        return _run_review(args)
    if args.command == "attention":
        return _run_attention(args)
    if args.command == "publication" and args.publication_command == "publish":
        from . import attention
        if not attention.default_seams().interactive():
            return _refuse("PUBLISH_NEEDS_TERMINAL", "Guided publishing asks you to confirm that you ran the git commands, and only a person at a terminal can do that, "
                           "so nothing was recorded. Show the commands with `forgecommand publication commands INTENT`, run them yourself, then record the "
                           "result with `forgecommand publication attest` and `forgecommand publication verify`, or run this command in a terminal.")
    if args.command == "adapter":
        return _run_adapter_lifecycle(args)
    if args.command == "setup":
        return _run_setup(args)
    if args.command == "repo" and args.repo_command == "import-bundle":
        from . import bundle_import
        return bundle_import.run(args)
    if args.command == "repo" and args.repo_command == "add" and (args.plan or args.confirm or args.init or args.include_secret):
        from . import repo_register
        return repo_register.run(args)
    if args.command == "endpoint":
        return _run_endpoint(args)
    if args.command == "docs":
        return _run_docs(args)
    if args.command == "machine":
        return _run_machine(args)
    if args.command == "cluster":
        from . import cluster_cli
        return cluster_cli.run_cluster(args)
    if args.command == "ssh-machine":
        from . import ssh_cli
        return ssh_cli.run_ssh_machine(args)
    if args.command == "model":
        return _run_model(args)
    if args.command == "token":
        return _run_token(args)
    if args.command in {"account", "share"}:
        return _run_accounts(args)
    if args.command == "admin":
        return _run_admin(args)
    if args.command == "folder":
        return _run_folder(args)
    if args.command == "settings" or (args.command == "repo" and getattr(args, "repo_command", None) == "cloud"):
        return _run_settings(args)
    if args.command == "sign-in":
        return _run_sign_in(args)
    if args.command == "certificates":
        from . import certificates_cli
        return certificates_cli.run(args, root=_root(args.root), refuse=_refuse)
    if args.command == "secrets":
        from . import key_cli
        return key_cli.run_secrets(args)
    if args.command in {"models", "jobs"}:
        from . import jobs_cli
        return jobs_cli.run_models(args) if args.command == "models" else jobs_cli.run_jobs(args)
    if args.command in {"skill", "mcp", "assessments"} and not (args.command == "assessments" and args.assessments_command in {"retry", "waive", "stop"}):
        from . import skill_cli
        return {"skill": skill_cli.run_skill, "mcp": skill_cli.run_mcp, "assessments": skill_cli.run_assessments}[args.command](args)
    if args.command == "plan-template":
        from . import plan_template_cli
        return plan_template_cli.run(args)
    if args.command == "principal":
        from . import callback_cli
        return callback_cli.run(args)
    if args.command == "agent-config":
        from . import agent_config_cli
        return agent_config_cli.run(args)
    if args.command == "result":
        return _run_result(args)
    if args.command == "capacity":
        return _run_capacity(args)
    if args.command == "policy":
        if args.policy_command in {"show", "explain"}:
            return _run_policy(args)
        from . import policy_cli
        return policy_cli.run_policy_write(args)
    if args.command in {"limits", "groups"}:
        from . import policy_cli
        return policy_cli.run_limits(args) if args.command == "limits" else policy_cli.run_groups(args)
    if args.command == "changeset":
        return _run_changeset(args)
    if args.command == "runtime":
        return _run_runtime(args)
    if args.command == "plan":
        return _run_plan_release_hold(args)
    if args.command == "trace":
        return _run_trace(args)
    if args.command == "metrics":
        return _run_metrics(args)
    if args.command == "agent-tool" and args.agent_tool_command == "status":
        return _run_agent_tool_status(args)
    if args.command == "doctor":
        return _run_doctor_read_only(args)
    if args.command == "runners":
        return _run_runners(args)
    if args.command == "work-projects":
        return _run_work_projects(args)
    if args.command in {"upgrade", "restore", "diagnose"} or (args.command == "backup") or (args.command == "gc" and args.gc_command):
        return _run_operations(args)
    if args.command == "health":
        from .health import probe
        healthy, message = probe(_root(args.root), require_controller=args.require_controller)
        _say(message)
        return 0 if healthy else 1
    if args.command == "benchmark":
        return _run_benchmark(args)
    if args.command == "events":
        return _run_events_read_only(args)
    if args.command == "status":
        return _run_status_read_only(args)
    if args.command == "fleet" and args.fleet_command == "draft":
        return _run_fleet_draft(args)
    if args.command == "fleet" and args.fleet_command == "check-id":
        return _run_fleet_check_id(args)
    if args.command == "qualification" and args.qualification_command == "run":
        return _run_qualification_run(args)
    if args.command == "qualification" and args.qualification_command == "requalify-fleet":
        return _run_requalify_fleet(args)
    if args.command == "qualification" and args.qualification_command == "requalify-status":
        return _run_requalify_status(args)
    if args.command == "agent-tool" and args.agent_tool_command == "activate":
        _agent_tool_activate_needs_terminal()   # before the controller is opened: a pipe or a script cannot say yes
    if args.command in {"fleet", "qualification", "override"}:
        failure = _run_fleet_preflight(args)
        if failure is not None:
            return failure
    if _inspection_name(args):
        return _run_inspection(args)
    serve_lock = None
    try:
        TaskBrief, Controller, format_doctor, run_doctor, PlanSpec, discover_repository, RunService, serve = _runtime_components()
        # The controller lock is won before the controller opens (and possibly
        # migrates) its database, so a second serve cannot touch the state.
        serve_config = None
        if args.command == "serve":
            # As a container's PID 1 the process ignores SIGTERM until a handler exists, and serve() only
            # installs its own after startup; stop cleanly (lock released by the finally below) in between.
            import signal
            from .worker.main import this_process_only     # (a forked child ends on SIGTERM instead of exiting 143 through this handler)
            signal.signal(signal.SIGTERM, this_process_only(lambda: sys.exit(143)))
            from .config import Settings
            from .controller_lock import acquire_controller_lock
            from .serve_config import ServeUsageError, resolve_serve_config
            # ECO-D-113: the ONE resolution of every serve setting (arguments, FORGECOMMAND_* variables, controller.json).  Only this line reads the environment for serve;
            # everything after it (the preflight, service.serve and the bind) receives explicit values from serve_config.
            serve_root = _root(args.root)
            try:
                serve_config = resolve_serve_config(args, dict(os.environ), root=serve_root, settings=Settings.from_root(serve_root))
            except ServeUsageError as exc:
                _emit_error("USAGE_ERROR", exc)
                return 2
            refusal = serve_config.interactive_refusal()      # a hand-run fails before the database opens; build_api_server applies the same rule again at the bind
            if refusal is not None:
                raise ConductorError(refusal)
            serve_config.prepare()
            serve_lock = acquire_controller_lock(Path(serve_config.database_path).parent, purpose="serve")
        else:
            exclusive = _exclusive_command_name(args)
            if exclusive is not None:
                # FR-04(c): controller logic runs only while this process owns the controller lock; refused while serve holds it.
                try:
                    serve_lock = _acquire_command_lock(args, exclusive)
                except _CliRefusal as busy:
                    # M12 (HO-RUN-03): run and objective submit go to the running controller through its control socket instead.  This process holds no lock here.
                    from . import objective_socket
                    path = objective_socket.socket_path(_root(args.root)) if objective_socket.routed(args, busy) else None
                    if path is None:
                        raise
                    try:
                        return objective_socket.run(args, path, root=_root(args.root), watch=_watch_objective)
                    except objective_socket.SocketRefusal as refused:
                        return _refuse(refused.code, refused)
        controller = Controller.from_root(_root(args.root))
        if args.command == "agent-tool":
            if args.agent_tool_command == "qualify":
                return _run_agent_tool_qualify(args, controller)
            if args.agent_tool_command == "activate":
                return _run_agent_tool_activate(args, controller)
            return _run_agent_tool_rollback(args, controller)
        if args.command == "fleet":
            if args.fleet_command == "import":
                item = FleetManifest.from_object(_read_canonical(args.manifest, "fleet manifest"))
                emit({"fleet_id": controller.import_fleet_manifest(item, actor=args.actor, reason=args.reason).envelope.object_id})
            elif args.fleet_command == "plan-activate":
                snapshot = _optional_json(args.qualification_snapshot, "qualification snapshot")
                if snapshot is not None and set(snapshot) != {"qualification_snapshot"}:
                    raise ConductorError("qualification snapshot file must contain qualification_snapshot")
                plan = controller.plan_fleet_activation(fleet_id=_fleet_id(controller, args), manifest_digest=args.manifest_digest, qualification_snapshot=None if snapshot is None else snapshot["qualification_snapshot"], confirmation_ids=args.confirm_id)
                emit(plan)
                required = controller.fleet_required_confirmation_types(plan)
                _say(f"note: activating this plan needs {len(required)} confirmation(s), one `fleet confirm-activation` each: {', '.join(required)}. "
                      "Name one --confirm-id per type when planning (the ids are part of the plan digest), confirm each against this plan, then activate it.",
                      file=sys.stderr)
                if len(args.confirm_id) < len(required):
                    _say(f"note: this plan names {len(args.confirm_id)} confirmation id(s) but needs {len(required)}; plan again with one --confirm-id per type.", file=sys.stderr)
            elif args.fleet_command == "activate":
                emit(controller.activate_fleet(event_id=args.event_id, plan=_read_canonical(args.plan, "activation plan"), confirmation=args.confirm, actor=args.actor, reason=args.reason))
            elif args.fleet_command == "confirm-activation":
                plan = _read_canonical(args.plan, "activation plan")
                confirmer = getattr(controller, "confirm_fleet_activation", None)
                if confirmer is None:
                    raise ConductorError("Fleet activation confirmation adapter is unavailable")
                emit(confirmer(
                    plan=plan, confirmation_id=args.confirmation_id,
                    confirmation_type=args.confirmation_type, expires_at=args.expires_at,
                    actor=args.actor, reason=args.reason,
                ))
            elif args.fleet_command == "release-hold":
                return _run_release_hold(args, controller)
            elif args.fleet_command == "prepare-change":
                return _run_prepare_change(args, controller)
            else:
                emit(controller.deactivate_fleet(event_id=args.event_id, fleet_id=args.fleet_id, actor=args.actor, reason=args.reason))
        elif args.command == "qualification":
            if args.qualification_command == "record":
                item = QualificationRecord.from_object(_read_canonical(args.record, "qualification record"))
                emit({"qualification_id": controller.record_qualification(item, actor=args.actor, reason=args.reason, declared_actor=getattr(args, "actor_label", None)).envelope.object_id})
            elif args.qualification_command == "supersede":
                item = QualificationRecord.from_object(_read_canonical(args.record, "qualification record")); event = QualificationEvent.from_object(_read_canonical(args.event, "qualification event"))
                emit({"qualification_id": controller.supersede_qualification(item, event, actor=args.actor, reason=args.reason, declared_actor=getattr(args, "actor_label", None)).envelope.object_id})
            else:
                event = QualificationEvent.from_object(_read_canonical(args.event, "qualification event"))
                emit({"event_id": controller.revoke_qualification(event, actor=args.actor, reason=args.reason, declared_actor=getattr(args, "actor_label", None)).envelope.object_id})
        elif args.command == "override":
            if args.override_command == "set":
                emit(controller.set_capability_override(event_id=args.event_id, task_id=args.task_id, fleet_id=args.fleet_id, requested_capability_id=args.requested_capability_id, selected_capability_id=args.selected_capability_id, plan=_read_canonical(args.plan, "override plan"), actor=args.actor, reason=args.reason))
            else:
                emit(controller.clear_capability_override(event_id=args.event_id, task_id=args.task_id, fleet_id=args.fleet_id, requested_capability_id=args.requested_capability_id, selected_capability_id=args.selected_capability_id, actor=args.actor, reason=args.reason))
        elif args.command == "run":
            runner = RunService(controller)
            outcome = runner.run(
                args.prompt, cwd=Path.cwd(), repository=args.repo, scopes=args.scope,
                checks=args.check, risk=args.risk, local_only=args.local_only, actor=_controller_actor(controller),
            )
            body = outcome.body
            if outcome.status == "NEEDS_CLARIFICATION" and sys.stdin.isatty():
                # The bounded answers stay solely in this invocation's next
                # planner request.  No transient question/answer state is
                # persisted and the caller is never told to start over.
                from .qualification_run import _default_ask  # discards input queued before each question, reads from the terminal
                answers = [_default_ask(str(question)).strip() for question in body["questions"]]
                outcome = runner.run(
                    args.prompt, cwd=Path.cwd(), repository=args.repo, scopes=args.scope,
                    checks=args.check, risk=args.risk, local_only=args.local_only,
                    clarification_answers=answers, actor=_controller_actor(controller),
                )
                body = outcome.body
            if args.watch and outcome.status == "PLANNED":
                body = {**body, "watch": _watch_objective(controller, str(body["plan_id"]), seconds=args.watch_seconds)}
            emit(body)
            return 0 if outcome.status in {"PLANNED", "NEEDS_CLARIFICATION"} else 1
        elif args.command == "environment":
            if args.environment_command == "execute":
                emit(controller.execute_environment_saga(args.saga_id, actor=args.actor, reason=args.reason))
            elif args.environment_command == "advance":
                emit(controller.environment_advance(args.execution_id, actor=args.actor, reason=args.reason))
            elif args.environment_command == "withdraw":
                from . import environment_requests
                environment_requests.validate_advance(args.execution_id, {"execution_id": args.execution_id, "reason": args.reason})
                emit(environment_requests.withdraw(controller, {"execution_id": args.execution_id, "reason": args.reason}, actor=args.actor))
            elif args.environment_command == "publication-plan":
                emit(controller.environment_publication_plan(args.execution_id,args.node_id,remote=args.remote,ref=args.ref,expected_ref_sha=args.expected_ref_sha,actor=args.actor))
            elif args.environment_command == "approve-local":
                try:
                    plan=json.loads(_bounded_regular_utf8(args.plan,limit=262144,label="publication plan"))
                except json.JSONDecodeError as exc: raise ConductorError("publication plan is unreadable JSON") from exc
                service, state_dir = _controller_intents(controller)
                digest = plan.get("plan_digest") if isinstance(plan, dict) and isinstance(plan.get("plan_digest"), str) else "unknown"
                emit(_submit_local(service, state_dir, "publication.approve_local", digest[:256], {"plan": plan, "confirm": args.confirm, "reason": args.reason, "actor": args.actor}))
            else:
                from .contract_ledger import EnvironmentPlanRecorded
                try:
                    prepared = controller.prepare_environment_saga(args._environment_preview, registry_path=args.registry,
                                                                   policy_path=args.policy, confirmation=args.confirm,
                                                                   actor=args.actor, reason=args.reason)
                except EnvironmentPlanRecorded as recorded:      # R23-ENV-POLISH item 3: the same plan confirmed again is named in plain words, with the command to use
                    from .environment_requests import already_recorded_words
                    raise ConfigurationError(already_recorded_words(recorded, command=True)) from None
                emit(prepared)
        if args.command == "publication":
            if args.publication_command == "publish":
                from . import attention
                service, state_dir = _controller_intents(controller)
                outcome = attention.guided_publish(controller, args.intent_id, _decider(service, state_dir), attention.default_seams())
                emit(outcome)
                return EXIT_OK if outcome["status"] in {"VERIFIED", "ALREADY_VERIFIED", "NOT_RECORDED"} else EXIT_REFUSED
            if args.publication_command == "attest":
                attestation=_bounded_regular_utf8(args.attestation_file,limit=8192,label="publication attestation")
                service, state_dir = _controller_intents(controller)
                emit(_submit_local(service, state_dir, "publication.attest", args.intent_id, {"attestation": attestation, "reason": args.reason, "actor": args.actor, "idempotency_key": args.idempotency_key}, key=f"attest:{args.idempotency_key}"[:128]))
            else:
                service, state_dir = _controller_intents(controller)
                emit(_submit_local(service, state_dir, "publication.verify", args.intent_id, {"reason": args.reason, "actor": args.actor, "idempotency_key": args.idempotency_key}, key=f"verify:{args.idempotency_key}"[:128]))
        elif args.command == "repo":
            action = args.repo_command
            if action == "add":
                from . import repo_register
                emit(repo_register.plain_proposal(args.path, str(_root(args.root))))      # PX1h-3b-iv/v: no Git gets the H5 offer; no remote is proposed as local-only
            elif action in {"pause", "resume"}:
                service, state_dir = _controller_intents(controller)
                emit(_submit_local(service, state_dir, f"repository.{action}", args.repository_id, {}, quiet=True))
        elif args.command == "task":
            if args.task_command == "add":
                if args.brief:
                    if any((args.task_id, args.repository_id, args.objective, args.depends_on, args.scope, args.check)):
                        raise ConductorError("--brief cannot be combined with legacy task fields")
                    task_brief = TaskBrief.from_path(args.brief)
                    created = controller.add_task_from_brief(
                        task_brief, risk_class=args.risk,
                        documentation_policy=args.documentation_policy,
                        priority=args.priority, attempt_limit=args.attempt_limit, actor=_controller_actor(controller),
                    )
                else:
                    raise ConductorError(
                        "Nothing was created: the form 'task add TASK_ID REPOSITORY_ID OBJECTIVE' is retired. "
                        'Ask for work with: forgecommand run "PROMPT" --repo REPOSITORY_ID --check COMMAND, '
                        "or in the app on the Work page (see the guide Ask for work). "
                        "To submit a brief you wrote, use: forgecommand task add --brief BRIEF_FILE."
                    )
                emit({"created": created})
            elif args.task_command == "cancel":
                from . import attention
                service, state_dir = _controller_intents(controller)
                seams = attention.default_seams()
                if seams.interactive() and not _OUTPUT.json:
                    emit(attention.guided_cancel(controller, args.task_id, _decider(service, state_dir), seams))
                else:
                    emit(_submit_local(service, state_dir, "task.cancel", args.task_id, {**({"reason": args.reason} if args.reason else {})}))
            elif args.task_command == "hold":
                service, state_dir = _controller_intents(controller)
                emit(_submit_local(service, state_dir, "task.hold", args.task_id, {**({"mode": "INTERRUPT"} if args.interrupt else {}), **({"attempt_id": args.attempt} if args.attempt else {})}))
            elif args.task_command == "release-hold":
                service, state_dir = _controller_intents(controller)
                emit(_submit_local(service, state_dir, "task.release_hold", args.task_id, {}))
            elif args.task_command == "dispatch":
                controller.refresh_ready()
                emit(controller.dispatch_task(args.task_id))
            elif args.task_command == "finalize-candidate":
                manifest_path = Path(args.manifest)
                if not manifest_path.is_absolute():
                    raise ConductorError("candidate-finalization manifest must be an absolute path")
                try:
                    expected_paths = json.loads(manifest_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise ConductorError("candidate-finalization manifest is unreadable JSON") from exc
                # PX-1i-3: the same intent the app submits (task.finalize_candidate), so it runs beside serve; the local person is the ledger actor (local-uid-N), as the I7 sweep needs.
                from .intents import digest_of
                if not isinstance(expected_paths, list) or not all(isinstance(item, str) for item in expected_paths):
                    raise ConductorError("The manifest must be a JSON list of file paths. Nothing was finalized.")
                rows = controller.db.query("SELECT task_id FROM attempts WHERE attempt_id=?", (args.attempt_id,))
                if not rows:
                    raise ConductorError(f"Attempt {args.attempt_id} is not known, so there is nothing to finalize. Nothing was finalized.")
                task_id = str(rows[0]["task_id"])
                service, state_dir = _controller_intents(controller)
                preview = service.precondition("task.finalize_candidate", task_id, {})  # type: ignore[attr-defined]
                facts = preview["facts"]
                if facts.get("attempt_id") != args.attempt_id:
                    raise ConductorError(f"Attempt {args.attempt_id} is not the current attempt of step {task_id}, so it cannot be finalized. Nothing was finalized.")
                if not facts.get("eligible"):
                    raise ConductorError(str(facts.get("refusal") or "This result is not waiting to be finalized.").rstrip(".") + ". Nothing was finalized.")
                if len(expected_paths) != facts.get("changed_file_count") or digest_of(sorted(expected_paths)) != facts.get("changed_files_digest"):
                    raise ConductorError("The manifest is not exactly the list of files the controller recorded as changed for this attempt (every path once, none missing or extra). Nothing was finalized.")
                emit(_submit_local(service, state_dir, "task.finalize_candidate", task_id, {}, precondition=preview["precondition_digest"]))  # (bound to the preview the manifest was checked against)
            elif args.task_command == "retry-with-directions":
                service, state_dir = _controller_intents(controller)
                emit(_submit_local(service, state_dir, "task.retry_with_directions", args.task_id,
                                   {"directions": args.directions, **({"extra_round": True} if getattr(args, "another_round", False) else {})}))
            elif args.task_command in {"approve", "reject", "retry"}:
                service, state_dir = _controller_intents(controller)
                if args.reason is None and getattr(args, "directions", None):
                    from . import attention
                    args.reason = attention.DEFAULT_REASONS["approve_with_direction"]
                if args.reason is None:  # only reachable in a terminal (see _require_reason_unless_guided): summary, then ask
                    from . import attention
                    emit(attention.guided_task_decision(controller, args.task_command, args.task_id, _decider(service, state_dir), attention.default_seams()))
                else:
                    if args.task_command == "reject":
                        from . import attention
                        if (warning := attention.last_attempt_reject_warning(controller, args.task_id)) is not None:
                            print(warning, file=sys.stderr)
                    emit(_submit_local(service, state_dir, f"task.{args.task_command}", args.task_id,
                                       {"reason": args.reason, **({"directions": args.directions} if getattr(args, "directions", None) else {})}))
        elif args.command == "assessments":      # FC-27.2 (D-077): retry or set aside an assessment step (a person's decision; the intent re-checks the step inside its own transaction, so it runs beside a live controller)
            from . import skill_cli
            return skill_cli.assessment_step_command(args, controller, sys.modules[__name__])
        elif args.command in {"workers", "pause", "resume", "emergency-stop", "clear-emergency-stop"}:
            switch = f"workers {args.workers_command}" if args.command == "workers" else args.command
            name = {"workers drain": "drain", "workers resume": "undrain", "pause": "pause", "resume": "resume", "emergency-stop": "emergency_stop", "clear-emergency-stop": "clear_emergency_stop"}[switch]
            service, state_dir = _controller_intents(controller)
            emit(_submit_local(service, state_dir, f"controller.{name}", "controller", {"reason": args.reason} if args.command == "clear-emergency-stop" else {}))
        elif args.command == "requests":
            service, state_dir = _controller_intents(controller)
            if args.requests_command == "direction":
                emit(_await_direction(service, _submit_local(service, state_dir, "request.direction", args.request_id, {"direction": args.text, **({"attempt_id": args.attempt} if args.attempt else {})})))
            elif args.requests_command == "clear-finished":
                emit(_submit_local(service, state_dir, "request.clear_finished", "all", {}))
            else:
                emit(_submit_local(service, state_dir, "request.clear" if args.requests_command == "clear" else "request.restore", args.request_id, {}))
        elif args.command == "acknowledge-failures":
            service, state_dir = _controller_intents(controller)
            if args.reason is None:  # only reachable in a terminal: show the failures, ask, accept a default reason
                from . import attention
                emit(attention.guided_acknowledge(controller, args.runner_id, _decider(service, state_dir), attention.default_seams()))
            else:
                emit(_submit_local(service, state_dir, "runtime.acknowledge_failure", args.runner_id or "all", {"reason": args.reason}))
        elif args.command == "capabilities":
            emit(controller.refresh_capabilities())
        elif args.command == "objective":
            if args.objective_command == "submit":
                emit(controller.submit_objective(
                    TaskBrief.from_path(args.brief), risk_class=args.risk,
                    documentation_policy=args.documentation_policy,
                    priority=args.priority, attempt_limit=args.attempt_limit,
                    plan_spec=PlanSpec.from_path(args.plan) if args.plan else None, actor=_controller_actor(controller),
                ))
        elif args.command == "integrate":
            if not args.task_id:
                emit(controller.integrate_ready(checks="inline"))
            else:
                emit(controller.integrate_task(args.task_id))
        elif args.command == "publish": controller.remote_action(args.command, args.task_id)
        elif args.command == "recover": emit(controller.recover())
        elif args.command == "gc":
            if not args.dry_run:
                raise ConductorError("`forgecommand gc` on its own removes nothing. See what the retention policy would delete with `forgecommand gc plan`, then delete exactly that with "
                                     "`forgecommand gc apply` with --confirm and the digest that `gc plan` prints. `forgecommand gc --dry-run` only lists old candidates.")
            emit({"dry_run": True, "candidates": controller.gc_candidates()})
        elif args.command == "ingest-result": emit({"result": controller.ingest_result(args.path)})
        elif args.command == "verify-attempt": emit(controller.verify_attempt(args.attempt_id))
        elif args.command == "verify-docs":
            emit(controller.verify_documentation(args.documentation_job_id, args.result_commit_sha))
        elif args.command == "dispatch-docs":
            emit(controller.dispatch_documentation(args.documentation_job_id))
        elif args.command == "serve":
            from .leases import prune_ended_heartbeats
            with controller.db.transaction() as connection:   # P6-05: heartbeat rows of ended leases are dead weight; once per controller start (the serve lock is held)
                prune_ended_heartbeats(connection)
            serve(controller, serve_config.host, serve_config.port, controller_lock=serve_lock, **serve_config.serve_options())
        return 0
    except ConductorError as exc:
        _emit_error(_error_code(exc), exc)
        return _failure_status(exc)
    except sqlite3.Error as exc:
        return _refuse("DATABASE_ERROR", f"The controller database refused the operation ({exc}). Nothing was reported as done; check the database, then retry.")
    except (IndexError, KeyError) as exc:
        _emit_error("INTERNAL_ERROR", f"An internal error stopped the command ({type(exc).__name__}: {exc}). This is a ForgeCommand bug or a damaged record, not a statement about your request; nothing was reported as done.")
        return EXIT_INTERNAL
    finally:
        if serve_lock is not None:
            serve_lock.release()


def output_state() -> _Output:
    """This invocation's output state (JSON or words, the command, the records kept for the invocation log), for commands that run another command inside them."""
    return _OUTPUT


# For command modules outside this file (``setup api-listener``): the one refusal shape, its error code, and the account commands.
refuse, error_code, run_accounts = _refuse, _error_code, _run_accounts


if __name__ == "__main__":
    raise SystemExit(main())
