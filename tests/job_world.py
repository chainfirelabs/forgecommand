"""Fixtures for the job lists (Stage 17b.1): fake connections and entries, routers built from them, and a way to assign jobs in a test controller's stored settings.

Nothing here names a real model or tool: connections are ``local-a``, ``local-b``, ``tool-a`` and so on, with neutral model names.
"""
from __future__ import annotations

from typing import Any, Sequence
from unittest.mock import Mock

from forgecommand.agent_routing import AdviceRouter, AnswerRouter, PlannerRouter, ReviewRouter, RouteEntry
from forgecommand.connections import LOCAL_MODEL
from forgecommand.settings_store import JOBS_ASSIGNMENTS, MODELS_CONNECTIONS, SettingsStore

CODEX_MODEL = "gpt-5.6-sol"   # the frozen model of the historical planner profile that the lifecycle tests exercise
TOOL_KIND = "claude-code-cli"   # an adapter kind used only as an option value in fixtures


def entry(position: int, adapter: Any, *, connection_id: str | None = None, cloud: bool = False, identity: str | None = None, kind: str | None = None, label: str | None = None,
          ready: Any = None, dimensions: dict[str, Any] | None = None) -> RouteEntry:
    """One fake list entry.  ``ready`` stays None, so no qualification is asked (a real list always carries one)."""
    connection_id = connection_id or f"conn-{position}"
    kind = kind or (TOOL_KIND if cloud else LOCAL_MODEL)
    identity = identity or f"example/model-{position}"
    connection = {"id": connection_id, "kind": kind, "label": label or connection_id, **({"model": identity} if cloud else {"endpoint_id": f"endpoint-{position}"})}
    return RouteEntry(position, connection_id, kind, cloud, identity, adapter, label or connection_id, dimensions or {"provider": "example", "model": identity, "runtime": None, "machine": "local"},
                      ready, connection)


def planner_router(*adapters: Any, clouds: Sequence[bool] | None = None) -> PlannerRouter:
    """A planner list of the given adapters in order; by default the first is a cloud route and the rest are local."""
    clouds = clouds if clouds is not None else [index == 0 for index in range(len(adapters))]
    return PlannerRouter([entry(index, adapter, cloud=clouds[index]) for index, adapter in enumerate(adapters)])


def review_router(*adapters: Any, clouds: Sequence[bool] | None = None, identities: Sequence[str] | None = None) -> ReviewRouter:
    clouds = clouds if clouds is not None else [index == 0 for index in range(len(adapters))]
    return ReviewRouter([entry(index, adapter, cloud=clouds[index], identity=(identities[index] if identities else None)) for index, adapter in enumerate(adapters)])


def advice_router(*adapters: Any, clouds: Sequence[bool] | None = None) -> AdviceRouter:
    clouds = clouds if clouds is not None else [False] * len(adapters)
    return AdviceRouter([entry(index, adapter, cloud=clouds[index]) for index, adapter in enumerate(adapters)])


def answer_router(*adapters: Any, clouds: Sequence[bool] | None = None) -> AnswerRouter:
    clouds = clouds if clouds is not None else [False] * len(adapters)
    return AnswerRouter([entry(index, adapter, cloud=clouds[index]) for index, adapter in enumerate(adapters)])


def assign(database: Any, connections: list[dict[str, Any]], assignments: dict[str, list[str]], *, actor: str = "test") -> int:
    """Store connections and job lists in a test controller's settings (bypassing the qualification check the command line applies), and return the new version."""
    store = SettingsStore(database)
    record = store.current()
    done = store.change({MODELS_CONNECTIONS: connections, JOBS_ASSIGNMENTS: assignments}, based_on=record.version, actor=actor, reason="test fixture", may_remove_lock=True)
    return int(done["version"])


def _identity(adapter: Any) -> str | None:
    value = getattr(adapter, "model_identity", None)
    return value if isinstance(value, str) else None


PRIMARY_DIMENSIONS = {"provider": "openai", "model": CODEX_MODEL, "runtime": "codex-cli-v1", "machine": "local"}
FALLBACK_DIMENSIONS = {"provider": "example-provider", "model": "example-provider/example-large", "runtime": None, "machine": "local"}


class PairPlannerRouter(PlannerRouter):
    """A planner list of two entries for tests written around a cloud planner and a local one: the first is a cloud route (``primary``, also ``codex``), the second a local model
    (``fallback``, also ``local_sol``).  The adapters can be replaced after construction, as those tests do."""

    def __init__(self, primary: Any, fallback: Any, *, dimensions: tuple[dict[str, Any], dict[str, Any]] | None = None) -> None:
        self.primary, self.fallback = primary, fallback
        first_dimensions, second_dimensions = dimensions or (PRIMARY_DIMENSIONS, FALLBACK_DIMENSIONS)
        super().__init__(lambda: [entry(0, self.primary, cloud=True, identity=_identity(self.primary), dimensions=dict(first_dimensions)),
                                  entry(1, self.fallback, identity=_identity(self.fallback), dimensions=dict(second_dimensions))])

    codex = property(lambda self: self.primary, lambda self, value: setattr(self, "primary", value))
    local_sol = property(lambda self: self.fallback, lambda self, value: setattr(self, "fallback", value))


class PairReviewRouter(ReviewRouter):
    """The reviewer counterpart of ``PairPlannerRouter``."""

    def __init__(self, primary: Any, fallback: Any, *, dimensions: tuple[dict[str, Any], dict[str, Any]] | None = None) -> None:
        self.primary, self.fallback = primary, fallback
        first_dimensions, second_dimensions = dimensions or (PRIMARY_DIMENSIONS, FALLBACK_DIMENSIONS)
        super().__init__(lambda: [entry(0, self.primary, cloud=True, identity=_identity(self.primary), dimensions=dict(first_dimensions)),
                                  entry(1, self.fallback, identity=_identity(self.fallback), dimensions=dict(second_dimensions))])

    codex = property(lambda self: self.primary, lambda self, value: setattr(self, "primary", value))
    local_sol = property(lambda self: self.fallback, lambda self, value: setattr(self, "fallback", value))


def fake_tool(directory: Any, name: str = "example-tool") -> str:
    """A program file that is safe to inspect (a regular file nobody else can write to); it is never started by the tests that use it."""
    import os
    from pathlib import Path
    path = Path(directory) / name
    path.write_bytes(b"bounded-tool-fixture")
    os.chmod(path, 0o755)
    return str(path)


def tool_routes(controller: Any, executable: str, *, version: str = "example-tool 1.0", qualifier: Any = None, tool_seams: dict[str, Any] | None = None) -> Any:
    """Job routes whose tool version comes from a fake runner (the program is never started); ``qualifier`` replaces the Fleet judgement for local models."""
    import subprocess
    from forgecommand import agent_tools
    from forgecommand.job_routes import JobRoutes
    runner = lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout=version + "\n", stderr="")   # noqa: E731
    seams = {"runner": runner, "which": lambda _name: executable, **(tool_seams or {})}
    return JobRoutes(lambda: controller, qualifier=qualifier, versions=agent_tools.VersionReader(runner=runner, which=lambda _name: executable), tool_seams=seams)


def qualify(routes: Any, connection: dict[str, Any], job: str, *, passed: bool = True, actor: str = "test") -> dict[str, Any]:
    """Record a qualification of a tool connection for a job without putting it through the cases."""
    from forgecommand.job_qualification import CaseResult
    return routes.qualifications().record(connection["id"], job, routes.tool_identity(connection), [CaseResult("fixture", passed, None if passed else "fixture failure")], actor=actor)


def tool_connection(connection_id: str, executable: str, *, kind: str = "codex-cli", model: str = "example-model", effort: str | None = "high", label: str | None = None) -> dict[str, Any]:
    out = {"id": connection_id, "kind": kind, "label": label or connection_id, "model": model, "executable": executable}
    if effort:
        out["effort"] = effort
    return out


def local_connection(connection_id: str, endpoint_id: str = "local-large", *, label: str | None = None) -> dict[str, Any]:
    return {"id": connection_id, "kind": LOCAL_MODEL, "label": label or connection_id, "endpoint_id": endpoint_id}


class LegacyReviewRouter(ReviewRouter):
    """A reviewer list of two entries (a cloud route first, a local one second) driven by a mock written in the old style.

    ``legacy`` is a Mock a test configures as before: it is called with ``(request, risk_class=, local_only=, allow_primary=, allow_fallback=)`` and returns ``(review, mode, identity)``.
    The gate the controller builds (cloud decision, local-only, allowlists, independence) is evaluated for the two entries first and translated into those arguments, so the tests keep
    asserting what a reviewer route was allowed to do; the answer is wrapped as the list walk's outcome."""

    def __init__(self) -> None:
        self.legacy = Mock()
        self.legacy.model_identity = None
        # (no stored connection: what a test of the old shape knows about each route is its dimensions, as the old translator held them)
        self._items = [RouteEntry(**{**item.__dict__, "connection": {}}) for item in (entry(0, Mock(), cloud=True, dimensions=dict(PRIMARY_DIMENSIONS)),
                                                                                       entry(1, Mock(), dimensions=dict(FALLBACK_DIMENSIONS)))]
        super().__init__(lambda: list(self._items))

    def review(self, request: Any, *, risk_class: str, gate: Any = None, request_for: Any = None) -> Any:
        from forgecommand import agent_routing as routing
        if risk_class not in {"LOW", "MEDIUM"}:
            raise routing.StructuredAgentUnavailable("automated review is limited to LOW/MEDIUM run plans")
        trace = routing.Trace("reviewer", routing.list_digest(self._items), len(self._items))
        refusals = [(gate(item) if gate is not None else None) for item in self._items]
        for item, refusal in zip(self._items, refusals):
            if refusal is not None:
                trace.skipped.append(routing.SkippedEntry(item.position, item.connection_id, refusal[0], refusal[1]))
        if all(refusal is not None for refusal in refusals):
            raise routing.NoRoute("reviewer", trace)
        local_only = refusals[0] is not None and refusals[0][0] in {routing.CLOUD_NOT_ALLOWED, routing.LOCAL_ONLY}
        if request_for is not None:     # (as the real walk does: each entry is given its own copy; a cloud entry's has the secrets removed)
            request = request_for(self._items[0] if refusals[0] is None else self._items[1])
        review, mode, identity = self.legacy(request, risk_class=risk_class, local_only=local_only, allow_primary=refusals[0] is None, allow_fallback=refusals[1] is None)
        used = self._items[1 if mode in {"LOCAL_FALLBACK", "LOCAL_ONLY"} else 0]
        used = routing.RouteEntry(**{**used.__dict__, "identity": identity})
        if mode == "LOCAL_FALLBACK":
            trace.unavailable.append(routing.SkippedEntry(0, self._items[0].connection_id, "StructuredAgentUnavailable", "the first reviewer was unavailable"))
        trace.used = used
        return routing.RouteOutcome(review, used, trace)


def declare_roles(controller: Any, endpoint_id: str, *roles: str) -> None:
    """Make a configured model endpoint declare roles, in the controller configuration file (the job roles are declared there and then qualified in a Fleet)."""
    import json
    from forgecommand.config import Settings
    path = controller.settings.root / "config" / "controller.json"
    body = json.loads(path.read_text(encoding="utf-8"))
    for endpoint in body["inference_endpoints"]["endpoints"]:
        if endpoint["endpoint_id"] == endpoint_id:
            endpoint["model_roles"] = list(dict.fromkeys([*endpoint["model_roles"], *roles]))
    path.write_text(json.dumps(body), encoding="utf-8")
    controller.settings = Settings.from_root(controller.settings.root)


def qualified_everywhere(connection_ids: Sequence[str]) -> Any:
    """A Fleet judgement that says every local model is qualified (replaces ``qualified_capability``)."""
    from forgecommand.qualification_gate import QualificationVerdict
    return Mock(side_effect=lambda *args, **kwargs: QualificationVerdict(True, "QUALIFIED", "q-1", "a" * 64))


class ControllerWorld:
    """A mixin for ``unittest.TestCase`` classes: a throwaway controller root (the shipped configuration, with the optional pane runtime enabled when ``PANE_RUNTIME``), a one-commit
    repository registered under ``REPO_ID``, and cloud connections off, exactly as a fresh install has them."""

    REPO_ID = "example/forgecommand"
    PANE_RUNTIME = True

    def build_world(self) -> None:
        import json
        import shutil
        import tempfile
        from pathlib import Path
        from forgecommand.controller import Controller
        from tests import fast_fixtures
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1] / "config"
        if self.PANE_RUNTIME:
            fast_fixtures.copy_config(source, self.root / "config")
        else:
            shutil.copytree(source, self.root / "config")
            fast_fixtures.overlay_example_config(self.root / "config")      # (a model and a project for the tests; the shipped files name none)
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][self.REPO_ID]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        self.db = self.controller.db
        self.tool_path = fake_tool(self.temp.name)

    def turn_cloud(self, *, on: bool = True, lock: bool = False, grant: bool = True) -> None:
        from forgecommand.cloud_access import CloudAccess
        from forgecommand.settings_store import CONNECTIONS, LOCK
        store = SettingsStore(self.db)
        record = store.current()
        changes = {CONNECTIONS: "on" if on and not lock else "off"}
        if lock:
            changes[LOCK] = True
        store.change(changes, based_on=record.version, actor="test", reason="test setup", may_remove_lock=True)
        if on and grant and not lock:
            CloudAccess(self.db, settings=store).grant([self.REPO_ID], actor="test-setup")
