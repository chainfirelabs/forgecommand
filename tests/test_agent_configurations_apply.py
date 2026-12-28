"""FC-34.1 (D-089), slice 2: applying a chosen agent configuration (the planner, the reviewer and the dispatch of a worker task), and proving that "off means absent".

Acceptance items covered here: 1 (feature off: nothing changes, no new model or network call), 2 (a valid configuration reaches the adapters and is recorded), 5 (each narrowing rule:
skills, limits, model, no privileges), 6 (an unavailable preferred runtime stops the task in plain words; the baseline only by the project's opt-in), 7 (a stored attempt keeps the configuration
it was made with), 9 (zero ordinary model calls).  Real Git and the fakes the controller tests use; nothing reaches a network or a real runtime.
"""
from __future__ import annotations

import contextlib
import json
import re
import socket
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from forgecommand import agent_configurations as agents
from forgecommand.controller import Controller
from forgecommand.qualification_gate import QualificationVerdict
from forgecommand.run import RunService
from forgecommand.settings_store import AGENTS_CONFIGURATIONS, AGENTS_ENABLED, AGENTS_SELECTION, SettingsStore
from forgecommand.structured_agents import StructuredReview
from tests import fast_fixtures, job_world, test_run
from tests.job_world import LegacyReviewRouter, PairPlannerRouter as PlannerRouter, entry
from tests.review_world import ReviewWorld
from tests.test_skill_loading import LoadingWorld
from tests.agent_tool_seam import STAND_IN_VERSION, stand_in_agent_tool

REPOSITORY = "example/forgecommand"
QUALIFIED = QualificationVerdict(True, "QUALIFIED", "qualification-1", "d" * 64, "fleet-1", "e" * 64, "event-1", "QUICK")      # (a complete verdict, so the attempt can record it)
INSTRUCTIONS = "Prefer small, reviewable steps and say what you skipped."
BASELINE_ADAPTER = agents.adapters.PLANNER_REVIEWER_ADAPTER_ID
WORKER_ADAPTER = agents.adapters.WORKER_ADAPTER_ID


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def planner_spec(**changes) -> dict:
    spec = {"id": "careful-planner", "adapter": BASELINE_ADAPTER, "configuration": {"instructions": INSTRUCTIONS}}
    spec.update(changes)
    return spec


def worker_spec(**changes) -> dict:
    spec = {"id": "tidy-worker", "adapter": WORKER_ADAPTER, "configuration": {"instructions": "Keep each change small.", "limits": {"turn_limit": 8}}}
    spec.update(changes)
    return spec


def configure(db, *specs: dict, project: bool = True, enabled: bool = True, fallback: bool = False, skip_model_check: bool = True, extra_updates: dict | None = None) -> None:
    """Register the specs, choose each for the repository and switch the feature on or off, straight through the settings store (the command line is tested elsewhere)."""
    store = SettingsStore(db)
    records = [agents.make_record(agents.canonical_content(spec), 1) for spec in specs]
    bindings = [{"level": "project", "target": REPOSITORY, "config_id": record["id"]} for record in records] if project else []
    updates = {AGENTS_CONFIGURATIONS: records, AGENTS_SELECTION: {"bindings": bindings, "fallback_to_baseline": [REPOSITORY] if fallback else []}, AGENTS_ENABLED: "on" if enabled else "off",
               **(extra_updates or {})}
    with patch("forgecommand.agent_configurations.model_ref_problem", return_value=None) if skip_model_check else contextlib.nullcontext():
        store.change(updates, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)


def blocked_network():
    def refuse(*args, **kwargs):
        raise AssertionError("a network connection was attempted")
    return patch.object(socket.socket, "connect", refuse)


# ====================================================================================================== the worker's dispatch
class DispatchApplyTests(LoadingWorld):
    """The configuration is chosen when the attempt is created and frozen into its packet (D-054); the local runtime that honours it is the sandboxed one."""

    def acp(self) -> None:
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="acp")
        self.controller.refresh_capabilities()

    def attempt(self, task_id: str) -> dict:
        return self.controller.create_attempt(task_id)

    def audits(self, event_type: str) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))]

    # ---- acceptance 1: off means absent
    def test_with_the_switch_off_or_nothing_chosen_the_packet_gets_no_key_and_nothing_else_differs(self) -> None:
        self.acp()
        _plan, baseline_task = self.plan("baseline")
        with blocked_network():
            baseline = self.attempt(baseline_task)
        self.assertNotIn("agent_configuration", baseline)
        stable = [key for key in baseline if key not in {"attempt_id", "dispatch_id", "task_id", "brief_id", "brief_digest", "task_brief", "plan_context", "result_template", "started_at", "result_path",
                                                          "repository_context"}]
        for label, kwargs in (("registered and chosen, switch off", dict(enabled=False)), ("switch on, nothing chosen", dict(project=False))):
            with self.subTest(label):
                configure(self.controller.db, worker_spec(), planner_spec(), **kwargs)
                _plan, task_id = self.plan(label.replace(", ", "-").replace(" ", "-"))
                with blocked_network():
                    packet = self.attempt(task_id)
                self.assertEqual(sorted(baseline), sorted(packet))
                self.assertEqual({key: baseline[key] for key in stable}, {key: packet[key] for key in stable})
                self.assertEqual(baseline["result_template"]["worker_configuration"], packet["result_template"]["worker_configuration"])
                self.assertNotIn("agent_configuration", json.dumps(self.controller.db.query("SELECT task_packet_json FROM attempts WHERE task_id=?", (task_id,))[0]["task_packet_json"]))
        self.assertEqual([], self.audits("AGENT_CONFIGURATION_INCOMPATIBLE") + self.audits("AGENT_CONFIGURATION_SELECTED"))
        created = self.audits("ATTEMPT_CREATED")
        self.assertTrue(all("agent_configuration" not in item for item in created))

    def test_the_switch_is_read_first_and_off_does_nothing_else(self) -> None:
        self.acp()
        configure(self.controller.db, worker_spec(), enabled=False)
        _plan, task_id = self.plan()
        with patch.object(agents, "resolve", side_effect=AssertionError("resolve must not run when the switch is off")), \
                patch.object(agents, "apply_to_worker_packet", side_effect=AssertionError("nothing is applied when the switch is off")):
            packet = self.attempt(task_id)
        self.assertNotIn("agent_configuration", packet)

    # ---- acceptance 2, 7: applied and recorded
    def test_a_chosen_configuration_is_frozen_into_the_packet_with_a_manifest_and_recorded(self) -> None:
        self.acp()
        configure(self.controller.db, worker_spec(configuration={"instructions": "Keep each change small.", "limits": {"turn_limit": 8, "runtime_limit_seconds": 600, "context_limit": 100_000},
                                                                  "mcp_refs": []}))
        _plan, task_id = self.plan()
        packet = self.attempt(task_id)
        manifest = packet["agent_configuration"]
        self.assertTrue(agents.manifest_digest_ok(manifest))
        self.assertEqual(("tidy-worker", 1, WORKER_ADAPTER), (manifest["configuration"]["id"], manifest["configuration"]["version"], manifest["configuration"]["adapter"]))
        self.assertEqual(("project", REPOSITORY, "implementation"), (manifest["selection"]["level"], manifest["selection"]["target"], manifest["role"]))
        self.assertEqual("Keep each change small.", manifest["instructions"]["text"])
        self.assertIn("rank below the repository's own instruction files", manifest["instructions"]["label"])
        self.assertIn("AGENTS.md", manifest["instructions"]["label"])
        # B1: only the runtime limit is read by a worker runtime, so only it is lowered (600 < 3600 seconds) and reported as applied; the turn and context limits are recorded as not applied and
        # are never written into the packet
        self.assertEqual((20, 600, 65536), (packet["turn_limit"], packet["runtime_limit"], packet["context_limit_or_equivalent"]))
        self.assertEqual({"runtime_limit_seconds": {"from": 3600, "to": 600}}, manifest["applied"]["limits"])
        self.assertEqual({"limits.context_limit": "the worker runtime does not read this limit yet", "limits.turn_limit": "the worker runtime does not read this limit yet"},
                         {item["field"]: item["why"] for item in manifest["not_applied"]})
        self.assertEqual((20, 600), (packet["result_template"]["worker_configuration"]["turn_limit"], packet["result_template"]["worker_configuration"]["runtime_limit"]))
        stored = json.loads(self.controller.db.query("SELECT task_packet_json,effective_policy_digest FROM attempts WHERE task_id=?", (task_id,))[0]["task_packet_json"])
        self.assertEqual(manifest, stored["agent_configuration"])                                    # the manifest is in attempts.task_packet_json
        digest = self.controller.db.query("SELECT effective_policy_digest FROM attempts WHERE task_id=?", (task_id,))[0]["effective_policy_digest"]
        self.assertNotEqual(manifest["manifest_digest"], digest)                                      # and never reuses effective_policy_digest
        audited = self.audits("ATTEMPT_CREATED")[-1]["agent_configuration"]
        self.assertEqual((manifest["manifest_digest"], "applied"), (audited["manifest_digest"], audited["status"]))
        self.assertNotIn("Keep each change small", json.dumps(audited))                                # the audit trail never holds the instruction text

    def test_the_controllers_own_supervisor_is_told_to_honour_a_configuration_only_when_the_packet_carries_one(self) -> None:
        """The local honour: the supervisor configuration file carries the flag exactly when the packet carries a configuration (the launch itself fails at once, after the file is written)."""
        from forgecommand.errors import ConductorError
        launch = SimpleNamespace(arguments=[], environment={}, inference_forward=None, workspace_view=None)
        for number, (extra, expected) in enumerate((({"agent_configuration": {"manifest_digest": "a" * 64}}, True), ({}, False))):
            runner_dir = Path(self.temp.name) / f"supervisor-{number}"
            runner_dir.mkdir()
            with self.assertRaises(ConductorError):
                self.controller._start_acp_runtime(runner_id=f"runner-none-{number}", token=b"t", launch=launch, prompt="p", control_socket_path=runner_dir / "control.sock",
                                                   task_packet={"attempt_id": "attempt-x", **extra}, worktree=Path(self.temp.name), worker_identity="w", model_identity="m", agent_tool=stand_in_agent_tool(self.controller))
            body = json.loads((runner_dir / "supervisor.json").read_text())
            self.assertEqual(expected, body.get("agent_configuration") is True)
            self.assertEqual(expected, "agent_configuration" in body)
            self.assertIs(True, body["live_questions"])                                                  # the earlier offer is untouched

    def test_turn_and_context_limits_are_not_reported_as_applied_and_a_runtime_limit_is_only_lowered(self) -> None:
        """B1 regression: (a) {turn_limit: 8} puts nothing in manifest.applied.limits and lists limits.turn_limit with the reason, and the packet keeps its turn limit; (b) a runtime limit above the profile's is kept."""
        self.acp()
        configure(self.controller.db, worker_spec(configuration={"instructions": "x", "limits": {"turn_limit": 8}}))
        _plan, task_id = self.plan()
        packet = self.attempt(task_id)
        manifest = packet["agent_configuration"]
        self.assertNotIn("limits", manifest["applied"])
        self.assertEqual([{"field": "limits.turn_limit", "why": "the worker runtime does not read this limit yet"}], manifest["not_applied"])
        self.assertEqual(20, packet["turn_limit"])
        configure(self.controller.db, worker_spec(configuration={"instructions": "x", "limits": {"runtime_limit_seconds": 80_000}}))
        _plan, other = self.plan("other")
        packet = self.attempt(other)
        self.assertEqual(3600, packet["runtime_limit"])
        self.assertNotIn("limits", packet["agent_configuration"]["applied"])
        self.assertIn("can only lower a limit", packet["agent_configuration"]["not_applied"][0]["why"])

    def test_worker_instructions_are_redacted_for_a_route_that_may_reach_the_cloud_and_kept_for_a_local_only_one(self) -> None:
        """Q1: the same local-only test and the same redaction as the planner's.  (A text with a secret cannot be registered, so the scan is bypassed to store one: the redaction is the second line.)"""
        from forgecommand.cloud_access import CloudAccess
        from forgecommand.settings_store import CONNECTIONS
        self.acp()
        secret = "ghp_" + "L5k4J3h2" * 4
        with patch("forgecommand.agent_configurations.looks_secret", return_value=False):
            configure(self.controller.db, worker_spec(configuration={"instructions": f"Use the registry token {secret} when asked."}))
            self.assertTrue(CloudAccess(self.controller.db).decision(REPOSITORY).allowed)
            _plan, cloud_task = self.plan("cloud")
            cloud_text = self.attempt(cloud_task)["agent_configuration"]["instructions"]["text"]
            store = SettingsStore(self.controller.db)
            store.change({CONNECTIONS: "off"}, based_on=store.current().version, actor="Alex", reason="local only", may_remove_lock=False)
            self.assertFalse(CloudAccess(self.controller.db).decision(REPOSITORY).allowed)
            _plan, local_task = self.plan("local")
            local_manifest = self.attempt(local_task)["agent_configuration"]
        self.assertNotIn(secret, cloud_text)
        self.assertIn("[redacted]", cloud_text)
        self.assertIn(secret, local_manifest["instructions"]["text"])                                     # a local-only route keeps the text as written
        self.assertTrue(agents.manifest_digest_ok(local_manifest))

    def test_switch_off_after_dispatch_the_accept_answer_still_carries_the_frozen_configuration(self) -> None:
        """F2: no mid-run mutation.  A job dispatched while the switch was on keeps its configuration at accept after the switch goes off; a job dispatched after gets none."""
        from forgecommand.worker_service import WorkerService
        self.acp()
        configure(self.controller.db, worker_spec())
        _plan, first = self.plan("first")
        before = self.attempt(first)
        configure(self.controller.db, worker_spec(), enabled=False)
        _plan, second = self.plan("second")
        after = self.attempt(second)
        self.assertNotIn("agent_configuration", after)
        service = object.__new__(WorkerService)
        service.db = self.controller.db
        self.assertIs(True, service._accepted({"attempt_id": before["attempt_id"]}).get("agent_configuration"))
        self.assertNotIn("agent_configuration", service._accepted({"attempt_id": after["attempt_id"]}))

    def test_a_stored_attempt_keeps_the_configuration_it_was_made_with(self) -> None:
        """Acceptance 7: no mid-run mutation.  The next attempt resolves again; the one that exists is returned as it was stored."""
        self.acp()
        configure(self.controller.db, worker_spec())
        _plan, task_id = self.plan()
        first = self.attempt(task_id)
        store = SettingsStore(self.controller.db)
        with patch("forgecommand.agent_configurations.model_ref_problem", return_value=None):
            store.change({AGENTS_ENABLED: "off"}, based_on=store.current().version, actor="Alex", reason="off again", may_remove_lock=False)
        self.assertEqual(first, self.attempt(task_id))                                                # the same stored packet, configuration included
        self.assertIn("agent_configuration", self.attempt(task_id))

    # ---- acceptance 5: skills are narrowed, never granted
    def test_skills_are_intersected_with_what_the_skill_rules_allow(self) -> None:
        self.acp()
        for skill_id in ("alpha", "beta", "gamma"):
            self.register(skill_id)
        self.assign("skill:alpha", "deployment")
        self.assign("skill:beta", "deployment")                                                       # gamma is registered but not assigned: the rules do not allow it
        _plan, plain_task = self.plan("plain")
        self.assertEqual(["alpha", "beta"], [item["id"] for item in self.attempt(plain_task)["capabilities"]["skills"]])
        configure(self.controller.db, worker_spec(configuration={"instructions": "x", "skills": ["alpha", "gamma"]}))
        _plan, task_id = self.plan("narrowed")
        packet = self.attempt(task_id)
        self.assertEqual(["alpha"], [item["id"] for item in packet["capabilities"]["skills"]])        # beta narrowed away; gamma NOT added
        manifest = packet["agent_configuration"]
        self.assertEqual(["alpha"], manifest["applied"]["skills"])
        self.assertEqual(["skills.gamma"], [item["field"] for item in manifest["not_applied"]])
        self.assertIn("a configuration cannot add a skill", manifest["not_applied"][0]["why"])

    def test_a_denied_skill_stays_denied_and_an_empty_list_loads_no_skill(self) -> None:
        self.acp()
        self.register("alpha")
        self.assign("skill:alpha", "deployment")
        self.assign("skill:alpha", f"project:{REPOSITORY}", "deny")
        configure(self.controller.db, worker_spec(configuration={"instructions": "x", "skills": ["alpha"]}))
        _plan, task_id = self.plan()
        packet = self.attempt(task_id)
        self.assertNotIn("capabilities", packet)                                                      # deny wins over the allow, and the configuration cannot override it
        self.assertEqual(["skills.alpha"], [item["field"] for item in packet["agent_configuration"]["not_applied"]])
        self.unassign("skill:alpha", f"project:{REPOSITORY}")
        configure(self.controller.db, worker_spec(configuration={"instructions": "x", "skills": []}))
        _plan, other = self.plan("other")
        self.assertNotIn("capabilities", self.attempt(other))                                         # [] narrows to none

    def test_a_configuration_with_no_skills_key_narrows_nothing(self) -> None:
        self.acp()
        self.register("alpha")
        self.assign("skill:alpha", "deployment")
        configure(self.controller.db, worker_spec())
        _plan, task_id = self.plan()
        self.assertEqual(["alpha"], [item["id"] for item in self.attempt(task_id)["capabilities"]["skills"]])

    # ---- decision D: a worker that cannot honour it
    def test_a_runtime_that_cannot_honour_the_configuration_stops_the_task_in_plain_words(self) -> None:
        """Acceptance 6 and decision D.  The default pane runtime cannot be given a configuration, so the task is stopped, not run without it."""
        configure(self.controller.db, worker_spec())
        _plan, task_id = self.plan()
        with self.assertRaises(agents.ConfigurationIncompatible) as caught:
            self.controller.dispatch_task(task_id)
        message = str(caught.exception)
        self.assertIn("agent configuration incompatible: tidy-worker", message)
        self.assertIn("would be ignored", message)
        self.assertIn("agent-config select --clear", message)
        self.assertEqual("BLOCKED", self.state_of(task_id))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM attempts WHERE task_id=? AND status NOT IN ('CANCELED')", (task_id,)))
        self.assertEqual("tidy-worker", self.audits("AGENT_CONFIGURATION_INCOMPATIBLE")[0]["configuration"]["id"])
        self.assertEqual([], self.started)                                                            # nothing was started

    def test_the_project_may_opt_in_to_the_baseline_and_the_record_says_so(self) -> None:
        configure(self.controller.db, worker_spec(), fallback=True)
        _plan, task_id = self.plan()
        packet = self.attempt(task_id)
        manifest = packet["agent_configuration"]
        self.assertEqual(("fallback_to_baseline", None), (manifest["status"], manifest.get("instructions")))
        self.assertEqual({}, manifest["applied"])
        self.assertIn("would be ignored", manifest["not_applied"][0]["why"])
        self.assertEqual((20, 3600), (packet["turn_limit"], packet["runtime_limit"]))                 # the baseline limits, untouched
        self.assertEqual("fallback_to_baseline", self.audits("ATTEMPT_CREATED")[-1]["agent_configuration"]["status"])

    def test_a_model_the_configuration_names_must_be_the_one_used_and_qualified(self) -> None:
        self.acp()
        configure(self.controller.db, worker_spec(configuration={"instructions": "x", "model_ref": "some-other-endpoint"}))
        _plan, task_id = self.plan()
        with patch.object(self.controller, "_qualification_verdict", return_value=QUALIFIED):
            with self.assertRaises(agents.ConfigurationIncompatible) as caught:
                self.controller.dispatch_task(task_id)
        self.assertRegex(str(caught.exception), r"names the model some-other-endpoint, but this task would use [A-Za-z0-9._-]+\.")
        self.assertIn("never reroutes work", str(caught.exception))
        used = re.search(r"would use ([A-Za-z0-9._-]+)\.", str(caught.exception)).group(1)
        configure(self.controller.db, worker_spec(configuration={"instructions": "x", "model_ref": used}))
        self.controller.review_task(task_id, "retry", "try again", actor="Alex")
        self.controller.refresh_ready()
        with patch.object(self.controller, "_qualification_verdict", return_value=QualificationVerdict(False, "no_fresh_exact_qualification")):
            with self.assertRaises(agents.ConfigurationIncompatible) as caught:
                self.controller.dispatch_task(task_id)
        self.assertIn("is not exactly qualified for the role implementation right now", str(caught.exception))
        self.controller.review_task(task_id, "retry", "try again", actor="Alex")
        self.controller.refresh_ready()
        with patch.object(self.controller, "_qualification_verdict", return_value=QUALIFIED):
            packet = self.attempt(task_id)
        self.assertEqual(used, packet["agent_configuration"]["applied"]["model_ref"])


class LocalDispatchDigestTests(unittest.TestCase):
    """F3: runtime_runs.configuration_digest on the local ACP dispatch fixture of test_controller.  With no configuration it is the digest computed without the key; with one it includes
    ``agent_configuration_digest``."""

    def digest_of_a_dispatch(self, manifest: dict | None) -> tuple[str, str, str]:
        from forgecommand.runtime.acp import sha256 as acp_sha256
        from forgecommand.states import TaskState
        from tests.test_controller import ControllerTests
        fixture = ControllerTests("test_configuration_sync_is_idempotent_but_persists_real_changes")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        controller = fixture.controller
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)
        health.start()
        self.addCleanup(health.stop)
        controller.settings = replace(controller.settings, omp_execution_transport="acp")
        controller._acp_version_inspector = lambda _path: "omp/18.0.6"
        stand_in_agent_tool(controller)
        original = controller.create_attempt
        seen: dict = {}

        def scoped(task_id):
            controller.settings = replace(controller.settings, omp_execution_transport="herdr-tui")
            try:
                packet = original(task_id)
            finally:
                controller.settings = replace(controller.settings, omp_execution_transport="acp")
            packet["read_scope"] = ["README.md"]
            if manifest is not None:
                packet["agent_configuration"] = manifest
            with controller.db.transaction() as connection:
                connection.execute("UPDATE attempts SET task_packet_json=? WHERE attempt_id=?", (json.dumps(packet, sort_keys=True), packet["attempt_id"]))
            return packet
        controller.create_attempt = scoped

        def fake_start(*, runner_id, token, launch, prompt, control_socket_path, task_packet, worktree, worker_identity, model_identity, agent_tool=None):
            import os
            from forgecommand.controller_seams import process_identity as identity_of
            seen["arguments"] = list(launch.arguments)
            seen["models"] = acp_sha256((control_socket_path.parent / "config" / "models.yml").read_bytes())
            seen["base"] = acp_sha256((control_socket_path.parent / "config" / "base.yml").read_bytes())
            process = identity_of(os.getpid())
            controller.acp_store.transition(runner_id, "PREPARED", "STARTING", pid=os.getpid(), process=process)
            controller.acp_store.transition(runner_id, "STARTING", "READY", session_id="session")
            controller.acp_store.transition(runner_id, "READY", "RUNNING")
            return "session", SimpleNamespace(stop=lambda token: True)
        controller._start_acp_runtime = fake_start
        receipt = fixture.dispatch(task_id="ACP-DIGEST", required_checks=["python3 -m unittest discover -s tests -q"])
        stored = controller.db.query("SELECT configuration_digest FROM runtime_runs WHERE runner_id=?", (receipt["runner_id"],))[0]["configuration_digest"]
        base = {"arguments": seen["arguments"], "models_sha256": seen["models"], "base_sha256": seen["base"], "omp_version": STAND_IN_VERSION}
        return stored, acp_sha256(base), acp_sha256({**base, "agent_configuration_digest": "m" * 64})

    def test_with_no_configuration_the_digest_is_the_one_computed_without_the_key(self) -> None:
        stored, without_key, with_key = self.digest_of_a_dispatch(None)
        self.assertEqual(without_key, stored)
        self.assertNotEqual(with_key, stored)

    def test_with_a_configuration_the_digest_includes_the_manifest_digest(self) -> None:
        stored, without_key, with_key = self.digest_of_a_dispatch({"schema": agents.MANIFEST_SCHEMA, "manifest_digest": "m" * 64})
        self.assertEqual(with_key, stored)
        self.assertNotEqual(without_key, stored)


class CompatibilityRuleTests(unittest.TestCase):
    """The remote-worker rule, as a pure function plus the way a worker's advertisement is read (the dispatch above calls exactly these)."""

    def selection(self, **configuration):
        record = agents.make_record(agents.canonical_content(worker_spec(configuration={"instructions": "x", **configuration})), 1)
        chosen, _ = agents.resolve({agents.ENABLED: "on", agents.SETTING: [record], agents.SELECTION: agents.canonical_selection(
            {"bindings": [{"level": "project", "target": REPOSITORY, "config_id": "tidy-worker"}], "fallback_to_baseline": []})},
            adapter=WORKER_ADAPTER, role="implementation", repository_id=REPOSITORY)
        return chosen

    def check(self, selection, **overrides):
        base = dict(local_transport_honours=True, machine_id="machine-a", advertised=True, endpoint_id="endpoint-a", qualified=True, role="implementation")
        return agents.worker_incompatibility(selection, **{**base, **overrides})

    def test_a_remote_worker_gets_a_configuration_only_when_it_advertised_support(self) -> None:
        selection = self.selection()
        self.assertIsNone(self.check(selection))
        why = self.check(selection, advertised=False)
        self.assertIn("did not say that it honors an agent configuration", why)
        self.assertIn("older than this feature", why)
        self.assertIn("--fallback-to-baseline on", why)                                              # what to do next is named
        self.assertIsNone(self.check(selection, advertised=False, machine_id="local"))                # the controller's own sandboxed runtime needs no advertisement
        self.assertIn("cannot be given a configuration", self.check(selection, local_transport_honours=False, machine_id="local"))

    def test_the_role_and_the_model_are_checked_too(self) -> None:
        self.assertIn("the task needs the role review", self.check(self.selection(), role="review"))
        with_model = self.selection(model_ref="endpoint-a")
        self.assertIsNone(self.check(with_model))
        self.assertIn("never reroutes work", self.check(with_model, endpoint_id="endpoint-b"))
        self.assertIn("not exactly qualified", self.check(with_model, qualified=False))

    def test_a_workers_advertisement_is_read_from_its_latest_report_and_anything_unreadable_is_no(self) -> None:
        def database(facts):
            return SimpleNamespace(query=lambda *a, **k: [{"facts_json": json.dumps(facts)}])
        advert = {"toolchains": [{"name": "python", "version": "3.12"}, {"name": agents.WORKER_TOOLCHAIN, "version": agents.WORKER_TOOLCHAIN_VERSION}]}
        self.assertTrue(agents.worker_advertises(database(advert), "m"))
        self.assertFalse(agents.worker_advertises(database({"toolchains": [{"name": "python", "version": "3.12"}]}), "m"))
        self.assertFalse(agents.worker_advertises(database({"toolchains": [{"name": agents.WORKER_TOOLCHAIN, "version": "2"}]}), "m"))      # a later version of the feature is not this one
        self.assertFalse(agents.worker_advertises(database({}), "m"))
        self.assertFalse(agents.worker_advertises(SimpleNamespace(query=lambda *a, **k: []), "m"))
        self.assertFalse(agents.worker_advertises(SimpleNamespace(query=Mock(side_effect=RuntimeError("no table"))), "m"))
        self.assertFalse(agents.worker_advertises(SimpleNamespace(query=lambda *a, **k: [{"facts_json": "{not json"}]), "m"))


# ====================================================================================================== the planner
class PlannerWorld(unittest.TestCase):
    plan_for = test_run.RunServiceTests.plan_for

    def build(self):
        health = patch("forgecommand.controller.endpoint_healthy", return_value=True)       # (no probe of any model endpoint, real or not)
        health.start()
        self.addCleanup(health.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
        repo = Path(temp.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True)
        subprocess.run(["git", "-C", repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", repo, "config", "user.email", "test@example.invalid"], check=True)
        (repo / "src").mkdir()
        (repo / "src" / "app.py").write_text("x = 1\n")
        subprocess.run(["git", "-C", repo, "add", "."], check=True)
        subprocess.run(["git", "-C", repo, "commit", "-qm", "base"], check=True, env={"GIT_AUTHOR_DATE": "2026-01-01T00:00:00", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00", "PATH": "/usr/bin:/bin"})
        registry = json.loads((root / "config" / "repositories.json").read_text())
        registry["repositories"][REPOSITORY]["local_checkout"] = str(repo)
        (root / "config" / "repositories.json").write_text(json.dumps(registry))
        controller = Controller.from_root(root)
        cloud, local = Mock(), Mock()
        cloud.complete.side_effect = self.plan_for
        local.complete.side_effect = self.plan_for
        return SimpleNamespace(controller=controller, db=controller.db, repo=repo, cloud=cloud, local=local, service=RunService(controller, router=PlannerRouter(cloud, local)))

    def run_plan(self, world, **kwargs):
        with patch.object(RunService, "_planner_timestamp", return_value="2026-01-01T00:00:00+00:00"):
            return world.service.run("fix tests", cwd=world.repo, repository=REPOSITORY, scopes=["src/**"], checks=["python3 -m unittest discover -s tests"], risk="LOW", actor="example-operator", **kwargs)

    def first_request(self, world):
        mock = world.cloud if world.cloud.complete.called else world.local
        return mock.complete.call_args.args[0]

    def identities(self, world) -> dict:
        return {"intent": [row["intent_digest"] for row in world.db.query("SELECT intent_digest FROM run_intents")],
                "invocations": [row["invocation_id"] for row in world.db.query("SELECT invocation_id FROM structured_invocations ORDER BY invocation_id")],
                "request_digests": [row["request_digest"] for row in world.db.query("SELECT request_digest FROM structured_invocations ORDER BY invocation_id")]}


class PlannerApplyTests(PlannerWorld):
    def test_with_the_switch_off_or_nothing_chosen_the_planner_input_and_every_identity_is_byte_identical(self) -> None:
        """Acceptance 1: planner input bytes, intent digests and invocation ids are the same as with no configuration at all, and no extra call or network use happens."""
        baseline = self.build()
        with blocked_network():
            self.assertEqual("PLANNED", self.run_plan(baseline).status)
        base_bytes, base_ids = self.first_request(baseline).canonical_bytes(), self.identities(baseline)
        self.assertNotIn(b"agent_configuration", base_bytes)
        for label, kwargs in (("registered and chosen, switch off", dict(enabled=False)), ("switch on, nothing chosen", dict(project=False))):
            with self.subTest(label):
                world = self.build()
                configure(world.db, planner_spec(), **kwargs)
                with blocked_network():
                    self.assertEqual("PLANNED", self.run_plan(world).status)
                self.assertEqual(base_bytes, self.first_request(world).canonical_bytes())
                self.assertEqual(base_ids, self.identities(world))
                self.assertEqual(1, world.cloud.complete.call_count + world.local.complete.call_count)      # one planner call, as without it
                self.assertEqual([], world.db.query("SELECT 1 FROM audit_events WHERE event_type LIKE 'AGENT_CONFIGURATION%'"))

    def test_a_chosen_configuration_adds_one_labelled_lower_priority_section_and_changes_no_identity(self) -> None:
        baseline = self.build()
        self.run_plan(baseline)
        world = self.build()
        configure(world.db, planner_spec())
        self.assertEqual("PLANNED", self.run_plan(world).status)
        request = self.first_request(world)
        section = request.context["agent_configuration"]
        self.assertEqual(INSTRUCTIONS, section["instructions"])
        self.assertIn("rank below the repository's own instruction files", section["label"])
        self.assertIn("never change the write scope", section["label"])
        self.assertEqual({"id": "careful-planner", "version": 1}, {key: section["configuration"][key] for key in ("id", "version")})
        self.assertEqual({key: value for key, value in request.context.items() if key != "agent_configuration"}, self.first_request(baseline).context)        # nothing else in the input changed
        self.assertEqual(self.identities(baseline)["intent"], self.identities(world)["intent"])            # the intent digests and the invocation ids are made before and without it
        self.assertNotEqual(self.identities(baseline)["request_digests"], self.identities(world)["request_digests"])      # (only a chosen configuration changes what the planner is sent)
        audited = [json.loads(row["details_json"]) for row in world.db.query("SELECT details_json FROM audit_events WHERE event_type='AGENT_CONFIGURATION_SELECTED'")]
        self.assertEqual(("careful-planner", "planner", "applied"), (audited[0]["agent_configuration"]["id"], audited[0]["agent_configuration"]["role"], audited[0]["agent_configuration"]["status"]))
        self.assertNotIn(INSTRUCTIONS, json.dumps(audited))
        self.assertEqual(1, world.cloud.complete.call_count + world.local.complete.call_count)

    def test_the_instructions_pass_the_existing_redaction_before_a_cloud_route(self) -> None:
        """A text that cannot be registered with a secret in it is still redacted on the way to a route a cloud call could use (defence in depth: a stored record is never trusted to be clean)."""
        world = self.build()
        secret = "ghp_" + "L5k4J3h2" * 4
        record = {"id": "careful-planner", "version": 1, "digest": "d" * 64, "adapter": BASELINE_ADAPTER, "compatibility": {"offline_required": False, "roles": ["planner", "reviewer"]},
                  "configuration": {"instructions": f"Use the registry token {secret} when asked."}, "scope": {"kind": "deployment"}, "description": ""}
        chosen = agents.Selection(record, "project", REPOSITORY, "chosen", ("t",), False)
        for cloud_possible in (True, False):
            context: dict = {}
            refused, gate = world.service._apply_planner_configuration(chosen, [], context, cloud_possible=cloud_possible, repository_id=REPOSITORY)
            self.assertEqual((None, None), (refused, gate))
            text = context["agent_configuration"]["instructions"]
            self.assertEqual(not cloud_possible, secret in text)
            self.assertEqual(cloud_possible, "[redacted]" in text)

    def test_a_model_the_configuration_names_narrows_the_list_and_a_missing_one_stops_the_plan(self) -> None:
        listed = [entry(0, Mock(), cloud=True), entry(1, Mock())]
        world = self.build()
        record = agents.make_record(agents.canonical_content(planner_spec(configuration={"instructions": "x", "model_ref": "conn-1"})), 1)
        chosen = agents.Selection(record, "project", REPOSITORY, "chosen", ("t",), False)
        refused, gate = world.service._apply_planner_configuration(chosen, listed, {}, cloud_possible=False, repository_id=REPOSITORY)
        self.assertIsNone(refused)
        self.assertIsNone(gate(listed[1]))                                                            # the named connection is allowed ...
        self.assertEqual("AGENT_CONFIGURATION", gate(listed[0])[0])                                   # ... every other is skipped with a reason
        self.assertIn("allows only the model connection conn-1", gate(listed[0])[1])
        missing = replace_selection(chosen, model_ref="conn-9")
        refused, gate = world.service._apply_planner_configuration(missing, listed, {}, cloud_possible=False, repository_id=REPOSITORY)
        self.assertEqual("BLOCKED", refused.status)
        self.assertIn("names the model connection conn-9, which is not on the planner list, so the planner was not called", refused.body["reason"])
        self.assertIn("--fallback-to-baseline on", refused.body["reason"])
        opted_in = replace_selection(chosen, model_ref="conn-9", fallback=True)
        context: dict = {}
        self.assertEqual((None, None), world.service._apply_planner_configuration(opted_in, listed, context, cloud_possible=False, repository_id=REPOSITORY))
        self.assertEqual({}, context)                                                                  # the baseline: nothing of the configuration is applied
        self.assertEqual("fallback_to_baseline", json.loads(world.db.query("SELECT details_json FROM audit_events WHERE event_type='AGENT_CONFIGURATION_SELECTED' ORDER BY audit_id DESC")[0]["details_json"])["agent_configuration"]["status"])

    def test_a_planner_with_a_named_model_that_is_not_listed_is_not_called_at_all(self) -> None:
        world = self.build()
        configure(world.db, planner_spec(configuration={"instructions": "x", "model_ref": "conn-9"}))
        outcome = self.run_plan(world)
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("which is not on the planner list", outcome.body["reason"])
        world.cloud.complete.assert_not_called()
        world.local.complete.assert_not_called()


def replace_selection(selection, *, model_ref: str, fallback: bool = False):
    config = json.loads(json.dumps(selection.config))
    config["configuration"]["model_ref"] = model_ref
    return agents.Selection(config, selection.level, selection.target, selection.reason, selection.trace, fallback)


# ====================================================================================================== the reviewer
class ReviewApplyTests(ReviewWorld):
    def router(self) -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "reviewed bounded patch", (), ()), "CODEX", "gpt-5.6-sol")
        self.controller.review_router = router
        return router

    def test_with_the_switch_off_the_reviewer_input_has_no_key_and_with_it_on_one_labelled_section(self) -> None:
        receipt = self.candidate_attempt()
        configure(self.db, planner_spec(id="careful-reviewer", configuration={"instructions": "Check the tests first."}), enabled=False)
        router = self.router()
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        off = router.legacy.call_args.args[0]
        self.assertNotIn("agent_configuration", off.evidence)
        self.assertNotIn(b"agent_configuration", off.canonical_bytes())
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type LIKE 'AGENT_CONFIGURATION%'"))
        second = self.candidate_attempt("review-task-two", path="docs/second.md")
        configure(self.db, planner_spec(id="careful-reviewer", configuration={"instructions": "Check the tests first."}), enabled=True)
        router = self.router()
        self.assertEqual("PASS", self.controller.run_automated_review(second["attempt_id"])["outcome"])
        on = router.legacy.call_args.args[0]
        self.assertEqual("Check the tests first.", on.evidence["agent_configuration"]["instructions"])
        self.assertIn("rank below the repository's own instruction files", on.evidence["agent_configuration"]["label"])
        self.assertEqual(set(off.evidence) | {"agent_configuration"}, set(on.evidence))                  # the controller's own evidence is all still there
        audited = json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='AGENT_CONFIGURATION_SELECTED'")[0]["details_json"])["agent_configuration"]
        self.assertEqual(("careful-reviewer", "reviewer"), (audited["id"], audited["role"]))


# ====================================================================================================== no model call, ever, to choose
class NoModelCallTests(unittest.TestCase):
    def test_choosing_validating_and_digesting_use_no_model_no_process_and_no_network(self) -> None:
        """Acceptance 9: the deterministic code makes no call at all."""
        record = agents.make_record(agents.canonical_content(worker_spec()), 1)
        values = {agents.ENABLED: "on", agents.SETTING: [record], agents.SELECTION: agents.canonical_selection(
            {"bindings": [{"level": "project", "target": REPOSITORY, "config_id": "tidy-worker"}], "fallback_to_baseline": []})}
        with blocked_network(), patch("subprocess.Popen", side_effect=AssertionError("a process was started")), patch("urllib.request.urlopen", side_effect=AssertionError("a request was made")):
            chosen, trace = agents.resolve(values, adapter=WORKER_ADAPTER, role="implementation", repository_id=REPOSITORY)
            packet = {"runtime_limit": 3600, "turn_limit": 20, "context_limit_or_equivalent": 65536}
            manifest = agents.apply_to_worker_packet(packet, chosen, capabilities=None, role="implementation")
            agents.prompt_section(chosen, redact=True)
        self.assertTrue(agents.manifest_digest_ok(manifest))
        self.assertEqual(20, packet["turn_limit"])                                                    # (B1: the turn limit is not read by a runtime, so it is never rewritten)


if __name__ == "__main__":
    unittest.main()
