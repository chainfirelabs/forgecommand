"""Plain-English operator output and the private JSON log (D-017)."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, render
from forgecommand.cli import _json_requested, build_parser, main
from tests.zone_pin import pin_zone

DIGEST = "ab" * 32


def run(*argv: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    out = io.StringIO()
    with patch.dict(os.environ, env or {"FORGECOMMAND_OUTPUT": "plain"}), contextlib.redirect_stdout(out):
        status = main(list(argv))
    return status, out.getvalue()


def leaf_commands(parser: argparse.ArgumentParser, prefix: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    sub = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)
    if sub is None:
        return [prefix]
    found: list[tuple[str, ...]] = []
    for name, child in sub.choices.items():
        found.extend(leaf_commands(child, prefix + (name,)))
    return found


class GenericRendererTests(unittest.TestCase):
    def setUp(self) -> None:
        pin_zone(self)

    def test_words_times_booleans_and_digests(self) -> None:
        text = render.render(("x",), {"database_schema_version": 43, "paused": True, "workers_drain": False, "expires_at": "2026-11-06T00:04:09+00:00",
                                       "payload_sha256": DIGEST, "active_fleet_id": None})
        self.assertIn("Database schema: 43", text)
        self.assertIn("Paused: yes", text)
        self.assertIn("Workers draining: no", text)
        self.assertIn("Expires: 2026-11-05 7:04 PM EST", text)
        self.assertIn(f"Content digest: {DIGEST[:12]}...", text)
        self.assertNotIn(DIGEST, text)
        self.assertIn("Active Fleet: none", text)
        self.assertNotIn("true", text); self.assertNotIn("{", text)

    def test_long_lists_are_bounded_and_nested_sections_are_indented(self) -> None:
        text = render.render(("x",), {"items": [f"item-{n}" for n in range(25)], "nested": {"inner_value": 1}})
        self.assertIn("- item-9", text); self.assertNotIn("item-10", text)
        self.assertIn("and 15 more; full list in the log", text)
        self.assertIn("Nested:\n  Inner value: 1", text)

    def test_actions_are_gathered_under_what_to_do_next(self) -> None:
        text = render.render(("x",), {"value": 1, "next": ["run `forgecommand a`", "run `forgecommand b`"],
                                       "operator": {"items": [{"state": "DEGRADED", "reason": "Something is off.", "next_action": "forgecommand doctor"},
                                                              {"state": "HEALTHY", "reason": "fine", "next_action": "forgecommand ignore"}]}})
        tail = text.split("What to do next:")[1]
        self.assertIn("1. run `forgecommand a`", tail); self.assertIn("Run: forgecommand doctor", tail)
        self.assertNotIn("forgecommand ignore", tail)
        self.assertNotIn("Next:", text.split("What to do next:")[0].replace("What to do next", ""))

    def test_nothing_needs_attention_only_where_meaningful(self) -> None:
        self.assertIn("Nothing needs your attention.", render.render(("fleet", "list"), {"fleets": [], "active_fleet_id": None}))
        self.assertNotIn("Nothing needs", render.render(("task", "show"), {"task_id": "t"}))

    def test_render_never_raises_on_odd_shapes(self) -> None:
        for value in (None, 3, "text", [], [1, {"a": [1, 2]}], {"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}}, {"status": {"x": 1}}):
            self.assertIsInstance(render.render(("anything",), value), str)


class DedicatedRendererTests(unittest.TestCase):
    def test_status(self) -> None:
        result = {"operator": {"state": "DEGRADED", "counts": {"HEALTHY": 3, "DEGRADED": 1}, "lead": None,
                               "items": [{"subject": "health:capabilities", "state": "DEGRADED", "reason": "Not observed.", "next_action": "forgecommand capabilities --refresh"}]},
                  "controller_version": "0.1.0", "rollout_mode": "SHADOW", "database_integrity": "ok", "database_schema_version": 43,
                  "tasks": {"QUEUED": 2}, "active_worker_count": 0, "configured_worker_limit": 2, "paused": False, "workers_drain": False, "emergency_stop": False}
        text = render.render(("status",), result)
        for expected in ("Overall: degraded", "Database schema: 43", "Paused: no", "Workers running: 0 of 2 allowed", "Tasks: 2 queued",
                         "What to do next:", "forgecommand capabilities --refresh", "- Capability health: Not observed. (degraded)"):
            self.assertIn(expected, text)

    def test_status_shows_healthy_facts_standby_and_words_for_subjects(self) -> None:
        pin_zone(self)
        paused = {"subject": "health:paused", "state": "WAITING", "reason": "The paused switch is on.", "next_action": "forgecommand resume"}
        drained = {"subject": "health:workers_drain", "state": "WAITING", "reason": "The workers drain switch is on.", "next_action": "forgecommand workers resume"}
        stale = {"subject": "health:capabilities", "state": "DEGRADED", "reason": "Capability health is stale.", "next_action": "forgecommand capabilities --refresh"}
        base = {"operator": {"state": "DEGRADED", "counts": {"HEALTHY": 6, "WAITING": 2, "DEGRADED": 1}, "lead": None, "items": [paused, drained]},
                "summary": {"fleet": {"fleet_id": "workstation", "activated_at": "2026-10-07T02:49:06+00:00"},
                            "qualifications": [{"capability_id": "omp-acp:local-primary", "kind": "QUICK", "days_left": 30,
                                                "roles": ["implementation", "verification", "refactor", "bounded_repair"], "expires_at": "2026-11-06T02:49:06+00:00"}]},
                "controller_version": "0.1.0", "rollout_mode": "SHADOW", "database_integrity": "ok", "database_schema_version": 43,
                "tasks": {}, "active_worker_count": 0, "configured_worker_limit": 1, "paused": True, "workers_drain": True, "emergency_stop": False}
        text = render.render(("status",), base)
        for expected in ("Fleet: workstation - active since 2026-10-06 10:49 PM EDT",
                         "Qualification: local-primary - quick, all four roles, valid until 2026-11-05 9:49 PM EST (30 days left)",
                         "Standby:", "Dispatch is paused and workers are drained - safe standby. To start work: forgecommand workers resume, then forgecommand resume.",
                         "Nothing needs your attention."):
            self.assertIn(expected, text)
        for absent in ("What to do next:", "health:paused", "health:workers_drain", "Run: forgecommand resume"):
            self.assertNotIn(absent, text)
        mixed = render.render(("status",), {**base, "operator": {**base["operator"], "items": [paused, drained, stale]}})
        self.assertIn("- Capability health: Capability health is stale. (degraded)", mixed)
        self.assertIn("What to do next:", mixed); self.assertIn("forgecommand capabilities --refresh", mixed)
        self.assertNotIn("Nothing needs your attention.", mixed)
        self.assertNotIn("Run: forgecommand resume", mixed)
        self.assertEqual("Qualification", render.subject_words("health:qualification"))

    def test_doctor_lists_the_pause_switches_as_standby_not_as_actions(self) -> None:
        paused = {"subject": "health:paused", "state": "WAITING", "reason": "x", "next_action": "forgecommand resume"}
        text = render.render(("doctor",), {"status": "HEALTHY", "checks": [{"check_id": "a", "status": "HEALTHY", "reason": "ok", "remediation": None}],
                                           "operator": {"items": [paused]}})
        self.assertIn("Standby:\n  Dispatch is paused - safe standby. To start work: forgecommand resume.", text)
        self.assertIn("Nothing needs your attention.", text); self.assertNotIn("What to do next:", text)

    def test_doctor(self) -> None:
        text = render.render(("doctor",), {"status": "BLOCKED", "checks": [
            {"check_id": "database.integrity", "status": "HEALTHY", "reason": "ok", "remediation": None},
            {"check_id": "runtime.omp", "status": "BLOCKED", "reason": "missing", "remediation": "Install it."}]})
        self.assertIn("readiness: blocked", text); self.assertIn("What to do next:\n  1. Agent tool program: Install it.", text)

    def test_capabilities_and_fleet_status_show_the_endpoint_not_the_adapter_prefix(self) -> None:
        from forgecommand.runtime import omp
        for adapter in (omp.RUNTIME_ADAPTER_ID, omp.LEGACY_ALIASES[0]):
            cap = f"{adapter}:ep1"
            rows = [{"capability_id": cap, "availability": "UNAVAILABLE", "dispatchable": 0, "slot_count": 1, "current_load": 0, "model_identity": "m", "observed_at": "2026-10-07T01:00:00+00:00"},
                    {"capability_id": f"{adapter}:ep2", "availability": "AVAILABLE", "dispatchable": 1, "work_gate": "needs qualification", "slot_count": 1, "current_load": 0, "model_identity": "m", "observed_at": "2026-10-07T01:00:00+00:00"}]
            before = json.loads(json.dumps(rows))
            text = render.render(("capabilities",), rows)
            self.assertNotIn(adapter, text)
            self.assertIn("- ep1: unavailable", text)
            self.assertIn("ep2 is healthy but policy requires qualified dispatch", text)
            self.assertIn("ep1 cannot take work:", text)
            self.assertEqual(before, rows)
            self.assertIn(cap, json.dumps(rows))
            fleet = {"fleet_id": "f", "manifest_digest": DIGEST, "activation": "ACTIVE", "capabilities": {cap: {"endpoint_id": "ep1", "availability": "AVAILABLE", "roles": {}}}}
            text = render.render(("fleet", "status"), fleet)
            self.assertNotIn(adapter, text)
            self.assertIn("- ep1: available", text)
            self.assertNotIn("(endpoint ep1)", text)
            self.assertIn(cap, json.dumps(fleet))
            fleet["capabilities"] = {f"{adapter}:ep1@box": {"endpoint_id": "ep1", "availability": "AVAILABLE", "roles": {}}}
            self.assertIn("- ep1@box (endpoint ep1): available", render.render(("fleet", "status"), fleet))

    def test_fleet_list(self) -> None:
        pin_zone(self)
        text = render.render(("fleet", "list"), {"active_fleet_id": "workstation", "fleets": [
            {"fleet_id": "workstation", "state": "ACTIVE", "activated_at": "2026-10-07T00:04:00+00:00", "payload_sha256": DIGEST}]})
        self.assertIn("Active Fleet: workstation", text)
        self.assertIn("active since 2026-10-06 8:04 PM EDT", text); self.assertIn(DIGEST[:12], text); self.assertIn("Nothing needs your attention.", text)

    def test_qualification_run_roles_activation_and_next(self) -> None:
        base = {"result": "PARTIAL", "roles": {"passed": ["implementation", "repair"], "failed": {"verification": "the check failed"}},
                "activation_plan": {"status": "PLANNED", "fleet_id": "workstation"}, "evidence": {"path": "/x/e.json", "digest": DIGEST},
                "next": ["forgecommand fleet confirm-activation --fleet-id workstation"]}
        text = render.render(("qualification", "run"), {**base, "activation": {"status": "DECLINED", "reason": "you answered no"}})
        for expected in ("some roles passed and some failed", "Roles that passed: implementation, bounded repair", "- verification: the check failed",
                         "Activation: you declined, nothing was activated (you answered no)", "What to do next:", "confirm-activation", DIGEST[:12]):
            self.assertIn(expected, text)
        for status in ("ACTIVATED", "REFUSED", "NOT_OFFERED"):
            self.assertIn("Activation:", render.render(("qualification", "run"), {**base, "activation": {"status": status, "reason": "r"}}))
        self.assertIn("Roles that failed: none", render.render(("qualification", "run"), {"result": "PASS", "roles": {"passed": ["implementation"], "failed": {}}}))
        health = "every role's own cases passed; the health rule failed: the model server's own swap-out was too high"
        text = render.render(("qualification", "run"), {"result": "FAIL", "health_failure": health, "roles": {"passed": [], "failed": {"implementation": health, "verification": health}}})
        self.assertEqual(1, text.count(health), text)
        self.assertIn(f"Health rule: {health}", text)
        self.assertIn("- implementation\n", text + "\n")

    def test_upgrade_plan(self) -> None:
        text = render.render(("upgrade", "plan"), {"status": "UPGRADE_REQUIRED", "current_schema": 42, "target_schema": 43, "plan_digest": DIGEST,
                                                   "pending_migrations": [{"version": 43, "script": "043_x.sql", "atomic": True}], "quiesced": False,
                                                   "next": [f"forgecommand upgrade apply --confirm {DIGEST}"]})
        self.assertIn("an upgrade is required", text); self.assertIn("043_x.sql", text); self.assertIn(f"--confirm {DIGEST}", text)

    def test_a_dedicated_renderer_falls_back_when_the_shape_is_unexpected(self) -> None:
        self.assertIn("Result of `forgecommand status`", render.render(("status",), {"unexpected": 1, "another": 2}))

    def test_error_rendering(self) -> None:
        self.assertEqual("Refused: nothing happened (SOME_CODE)", render.render_error("SOME_CODE", "nothing happened"))
        self.assertTrue(render.render_error("INTERNAL_ERROR", "bug").startswith("Failed: bug"))
        self.assertIn("What to do next:", render.render_error("CONTROLLER_ROOT_MISSING", "no root"))

    def test_every_subcommand_renders_a_representative_result(self) -> None:
        representative = {"status": "OK", "items": [{"id": "a", "state": "READY"}], "nested": {"count": 2, "when": "2026-10-07T00:00:00Z"},
                          "next": ["forgecommand status"], "digest_sha256": DIGEST, "flag": False}
        commands = leaf_commands(build_parser())
        self.assertGreater(len(commands), 100)
        for command in commands:
            text = render.render(command, representative)
            self.assertTrue(text.strip(), command); self.assertNotIn("could not be put into words", text, command)


def _task_row(task_id: str, state: str, **extra) -> dict:
    return {"task_id": task_id, "repository_id": "example/forgecommand", "state": state, "objective": f"Do the work of {task_id}", "priority": 100, "risk_class": "LOW",
            "current_attempt": 1, "attempt_limit": 3, "created_at": "2026-10-07T00:00:00+00:00", "updated_at": "2026-10-07T00:05:00+00:00", **extra}


# One realistic result per dedicated Stage 14 renderer (shapes taken from the code that emits them), and the words each must contain.
STAGE14_CASES: dict[tuple[str, ...], tuple[object, tuple[str, ...]]] = {
    ("task", "list"): ([_task_row("T1", "HUMAN_APPROVAL_REQUIRED"), _task_row("T2", "STALLED"), _task_row("T3", "ACCEPTED")],
                 ("Tasks: 3 (1 accepted, 1 human approval required, 1 stalled)", "- T1: human approval required - Do the work of T1 (risk low)",
                  "1 task is waiting for your decision - run `forgecommand attention`", "Task T2:", "Run: forgecommand task show T2")),
    ("blockers",): ([_task_row("T2", "BLOCKED")], ("Blocked or waiting tasks: 1", "- T2: blocked", "Run: forgecommand task show T2")),
    ("workers", "list"): ({"workers": [{"worker_id": "w1", "runtime_kind": "omp-acp", "model_identity": "m", "state": "RUNNING", "machine_id": "local", "last_seen": "2026-10-07T01:00:00+00:00",
                                        "task_id": "T1", "lease_expires": "2026-10-07T02:00:00+00:00", "lease_state": "ACTIVE"}],
                           "active_worker_count": 1, "configured_worker_limit": 4, "attention_count": 0, "showing_all": False},
                   ("Slots in use: 1 of 4", "Workers running now: 1", "- w1: running, omp-acp on machine local, serving task T1, lease ends 2026-10-06 10:00 PM EDT", "Nothing needs your attention.")),
    ("capabilities",): ([{"capability_id": "omp-acp:a", "availability": "UNAVAILABLE", "dispatchable": 0, "slot_count": 1, "current_load": 0, "model_identity": "m", "observed_at": "2026-10-07T01:00:00+00:00"},
                         {"capability_id": "omp-acp:b", "availability": "AVAILABLE", "dispatchable": 1, "slot_count": 2, "current_load": 1, "model_identity": "m", "observed_at": "2026-10-07T01:00:00+00:00"}],
                        ("- a: unavailable, cannot take work now", "- b: available, can take work; 2 slot(s), 1 in use", "forgecommand capabilities --refresh")),
    ("task", "show"): ({**_task_row("T1", "HUMAN_APPROVAL_REQUIRED"), "acp_failed_runtimes": [{"runner_id": "r1", "attempt_id": "a1", "reason": "it crashed", "state": "FAILED"}]},
                       ("Task T1: human approval required", "Goal: Do the work of T1", "Attempts used: 1 of 3", "Failed worker runtimes: 1", "(runtime output is evidence, not a decision)",
                        "waiting for your decision - run `forgecommand attention`")),
    ("trace",): ({"task": _task_row("T1", "HUMAN_APPROVAL_REQUIRED"), "operator_state": {"state": "NEEDS_OPERATOR_ACTION", "reason": "A person must decide.", "next_action": "x", "auto_recoverable": False},
                  "attempts": [{"attempt_number": 1, "status": "VERIFIED", "result_commit_sha": "a" * 40}], "retry_decisions": [], "review_decisions": [{"decision": "PASS", "mode": "CROSS_MODEL", "independence_basis": "LEGACY_IDENTITY", "human_gated": 0}],
                  "result_transfers": [], "integration_jobs": [], "publication_intents": [], "audit_events": [{"occurred_at": "2026-10-07T00:05:00+00:00", "event_type": "TASK_STATE_CHANGED", "actor": "controller"}], "audit_events_truncated": False},
                 ("Trace of task T1: human approval required", "Attempts: 1", "- attempt 1: verified, candidate aaaaaaaaaaaa", "- review: pass (cross model, independence legacy identity)", "Audit events shown: 1",
                  "- 2026-10-06 8:05 PM EDT: task state changed by controller", "waiting for your decision - run `forgecommand attention`")),
    ("review", "show"): ({"attempt_id": "a1", "review_decision": {"decision": "ESCALATE", "mode": "CROSS_MODEL", "independence_basis": "UNPROVEN", "human_gated": 1, "findings": ["I could not tell."], "created_at": "2026-10-07T00:00:00+00:00"},
                          "decision_digest": DIGEST},
                         ("Review of attempt a1: the reviewer could not decide and left it to a person", "Needs a person: yes", "Reviewer's reasons (the reviewer's own words, shown as evidence):", "- I could not tell.", DIGEST[:12], "forgecommand attention")),
    ("fleet", "status"): ({"fleet_id": "workstation", "manifest_digest": DIGEST, "activation": "INACTIVE", "logical_only": True, "reasons": {},
                           "capabilities": {"omp-acp:a": {"endpoint_id": "a", "availability": "UNAVAILABLE", "roles": {"implementation": {"availability": "UNAVAILABLE", "reason_codes": ["FLEET_INACTIVE", "MISSING_FRESH_PASS:quick:1"]}}}}},
                          ("Fleet workstation: not active", "- a: unavailable", "implementation: unavailable - the Fleet is not active, no fresh passing qualification for suite quick:1",
                           "forgecommand qualification run --endpoint a --fleet-id workstation")),
    ("publication", "status"): ({"intent_id": "pi-1", "receipt_state": "PENDING", "command_state": "ACTIVE", "chain_ids": ["p1"], "invalidation_reasons": [], "message": "Complete locally; not published.", "base_sha": "b" * 40,
                                 "integration_sha": "c" * 40, "expected_remote": "origin", "expected_ref": "refs/heads/x"},
                                ("Publication pi-1: complete locally, not published yet", "Approved commit: cccccccccccc", "Published by ForgeCommand: no", "Publish it: forgecommand publication publish pi-1")),
    ("publication", "commands"): ({"intent_id": "pi-1", "posix": "git push origin x\ngit status", "published": False},
                                  ("ForgeCommand will not run them", "  git push origin x", "After you have run them: forgecommand publication publish pi-1")),
    ("publication", "publish"): ({"intent_id": "pi-1", "status": "UNKNOWN", "message": "Not verified: the controller could not confirm the remote state.", "commit": "c" * 40,
                                  "next": ["Check that the remote is reachable, then run again."]}, ("Publication pi-1: unknown", "Not verified", "Commit: cccccccccccc", "Check that the remote is reachable")),
    ("setup", "apply"): ({"status": "APPLIED", "record": {"payload_sha256": DIGEST, "payload": {"artifacts": [{"path": "/home/x/launcher.sh"}], "journal_path": "/home/x/journal"}}},
                         ("Setup: the setup plan was applied", "Files written: 1", "- /home/x/launcher.sh", "To undo this: forgecommand setup rollback")),
    ("setup", "rollback"): ({"status": "ROLLED_BACK", "plan_digest": DIGEST}, ("Setup: the setup changes were rolled back", DIGEST[:12])),
    ("backup",): ({"backup": "/b/one", "schema_version": 43, "database_sha256": DIGEST, "manifest_sha256": DIGEST, "config_included": True, "file_count": 3, "verified": True,
                   "authentication": {"authenticated": True}},
                  ("Backup verified: /b/one", "Files checked: 3", "authenticated with this controller's backup key")),
    ("machine", "list"): ([{"machine_id": "local", "display_name": "This host", "enabled": True, "manifest_digest": None, "kind": "controller-host"},
                           {"machine_id": "m2", "display_name": None, "enabled": False, "kind": "imported", "problem": "manifest unreadable"}],
                          ("Machines: 2", "- local: This host (this controller host), enabled", "- m2: no name (imported), disabled", "Problem: manifest unreadable", "machine readiness --machine-id m2")),
    ("machine", "show"): ({"machine_id": "m2", "kind": "imported", "display_name": "Second", "manifest_versions": 2, "manifest": {"payload_sha256": DIGEST},
                           "observations": [{"category": "NETWORK", "outcome": "READY", "observed_at": "2026-10-07T00:00:00+00:00"}]},
                          ("Machine m2 (imported)", "Name: Second", "versions imported: 2", "- network: ready (observed 2026-10-06 8:00 PM EDT)", "machine readiness --machine-id m2")),
    ("run",): ({"status": "PLANNED", "plan_id": "plan-1", "ready": ["n1"], "dispatches": [], "watch": {"final": {"tasks": [
        {"task_id": "T1", "title": "Write it", "task_state": "READY", "dependencies": []}, {"task_id": "T2", "title": "Test it", "task_state": "QUEUED", "dependencies": ["n1"]}]}}},
               ("Planned: plan plan-1", "Tasks in the plan: 2", "- T1: Write it (ready, can start first)", "- T2: Test it (queued, after n1)", "Ready to start now: 1", "Dispatched now: 0", "forgecommand objective show plan-1")),
    ("objective", "submit"): ({"plan_id": "plan-2", "status": "APPROVAL_REQUIRED", "repository_id": "r", "tasks": [{"task_id": "T1", "title": "Write it", "task_state": "HUMAN_APPROVAL_REQUIRED", "dependencies": []}]},
                              ("Plan plan-2", "Repository: r", "- T1: Write it (human approval required, can start first)")),
    ("attention",): ({"count": 1, "items": [{"kind": "OTHER", "subject": "database", "title": "Database needs attention", "state": "BLOCKED", "facts": [{"label": "What", "value": "The schema does not match."}],
                                              "command": "forgecommand doctor", "choices": []}]},
                     ("1 item waiting on you, most urgent first:", "1. Database needs attention (blocked)", "Run: forgecommand doctor", "forgecommand attention")),
}


class RunReplayWordsTests(unittest.TestCase):
    """`run` with the same words as a plan still under way says so, and never claims a plan was made or that work will start."""

    def test_a_replay_names_the_plan_and_says_nothing_new_was_started(self) -> None:
        body = {"status": "PLANNED", "plan_id": "plan-1", "ready": [], "dispatches": [], "replayed": True, "plan_state": "ACTIVE"}
        text = render.render(("run",), body)
        self.assertIn("This is the same request as plan plan-1, which is already under way (active). Nothing new was started.", text)
        self.assertNotIn("Planned", text)
        self.assertNotIn("capacity allows", text)
        self.assertIn("forgecommand objective show plan-1", text)

    def test_a_new_plan_with_nothing_dispatched_does_not_promise_capacity(self) -> None:
        text = render.render(("run",), {"status": "PLANNED", "plan_id": "plan-2", "ready": [], "dispatches": [], "replayed": False})
        self.assertIn("Planned: plan plan-2", text)
        self.assertIn("Dispatched now: 0", text)


class TaskShowCopyTextWholeTests(unittest.TestCase):
    """`task show` prints a command and a file location whole: a person copies them, so a cut would break them."""

    def _show(self, detail: dict) -> list[str]:
        return render.render(("task", "show"), {"task_id": "t", "state": "QUEUED", "detail": detail}).splitlines()

    def test_the_next_command_is_printed_whole(self) -> None:
        command = "forgecommand task retry t --reason " + "word-" * 100 + "end"
        self.assertGreater(len(command), 450)
        self.assertIn(f"Command: {command}", self._show({"next": {"command": command}}))

    def test_a_file_location_is_printed_whole(self) -> None:
        path = "/srv/example/" + "dir/" * 120 + "file.txt"
        self.assertGreater(len(path), 450)
        self.assertIn(f"File location: log: {path}", self._show({"files": {"items": [{"label": "log", "path": path}]}}))

    def test_control_characters_are_still_replaced_in_a_whole_command(self) -> None:
        command = "forgecommand doctor\x1b[31m " + "x" * 450
        shown = [line for line in self._show({"next": {"command": command}}) if line.startswith("Command: ")][0]
        self.assertNotIn("\x1b", shown)
        self.assertTrue(shown.endswith("x" * 450))


class Stage14RendererTests(unittest.TestCase):
    def setUp(self) -> None:
        pin_zone(self)

    def test_every_dedicated_renderer_speaks_words_not_the_generic_fallback(self) -> None:
        for command, (result, expected) in STAGE14_CASES.items():
            text = render.render(command, result)
            self.assertNotIn("Result of `forgecommand", text, command)
            self.assertNotIn("could not be put into words", text, command)
            self.assertNotIn("{", text, command)
            for fragment in expected:
                self.assertIn(fragment, text, f"{command}: {fragment}")

    def test_every_dedicated_renderer_falls_back_when_the_shape_is_unexpected(self) -> None:
        for command in STAGE14_CASES:
            text = render.render(command, {"unexpected": 1})
            self.assertTrue(text.strip(), command)
            self.assertNotIn("could not be put into words", text, command)
        for command in (("task", "list"), ("workers", "list"), ("machine", "list")):
            self.assertTrue(render.render(command, [{"unexpected": 1}]).strip(), command)

    def test_empty_lists_say_so_and_ask_for_nothing(self) -> None:
        for command, words in ((("task", "list"), "There are no tasks."), (("blockers",), "No task is blocked."), (("workers", "list"), "No worker is running now.")):
            text = render.render(command, {"workers": [], "active_worker_count": 0, "configured_worker_limit": 4, "attention_count": 0, "showing_all": False} if command == ("workers", "list") else [])
            self.assertIn(words, text); self.assertIn("Nothing needs your attention.", text)
        self.assertIn("forgecommand capabilities --refresh", render.render(("capabilities",), []))

    def test_the_status_line_and_action_point_at_attention(self) -> None:
        base = {"operator": {"state": "HEALTHY", "counts": {"HEALTHY": 3}, "lead": None, "items": []}, "controller_version": "0.1.0", "rollout_mode": "SHADOW", "database_integrity": "ok",
                "database_schema_version": 43, "tasks": {}, "active_worker_count": 0, "configured_worker_limit": 2, "paused": False, "workers_drain": False, "emergency_stop": False}
        text = render.render(("status",), {**base, "attention_count": 2})
        self.assertIn("2 items need your attention - run `forgecommand attention`", text)
        self.assertIn("What to do next:\n  1. Go through what is waiting for you: forgecommand attention", text)
        self.assertNotIn("Nothing needs your attention.", text)
        one = render.render(("status",), {**base, "attention_count": 1})
        self.assertIn("1 item needs your attention - run `forgecommand attention`", one)
        for none in ({**base, "attention_count": 0}, {**base, "attention_count": None}, base):
            text = render.render(("status",), none)
            self.assertNotIn("need your attention - run", text); self.assertIn("Nothing needs your attention.", text)

    def test_the_backup_creation_result_is_still_described(self) -> None:
        text = render.render(("backup",), {"backup": "/b/two", "name": "n", "kind": "MANUAL", "schema_version": 43, "config_included": False, "excluded_secret_refs": [], "recorded": True})
        self.assertIn("Backup written to: /b/two", text); self.assertIn("Check it: forgecommand backup verify /b/two", text)
        failed = render.render(("backup",), {"backup": "/b/x", "verified": False, "schema_version": 43, "file_count": 1, "config_included": False, "authentication": {"authenticated": False, "reason": "no key"}})
        self.assertIn("Backup NOT verified", failed); self.assertIn("do not restore from it", failed); self.assertIn("NOT authenticated (no key)", failed)

    def test_the_approval_view_labels_claims_and_shows_controller_facts(self) -> None:
        summary = {"task_id": "T1", "goal": "Add the thing", "repository_id": "r", "branch": "forge/T1", "risk": "HIGH", "candidate_sha": "a" * 40, "base_sha": "b" * 40, "verified": True,
                   "files_total": 25, "lines_available": False, "files": [{"path": "a.py", "added": None, "removed": None}] * 20, "files_truncated": True, "checks": [{"command": "make test", "passed": False}],
                   "review": None, "worker_claim": "all done", "approving": "Approving does A.", "rejecting": "Rejecting does B.", "notes": ["a note"]}
        text = "\n".join(render.approval_view_lines(summary))
        for fragment in ("Risk: high", "Files changed: 25, line counts unavailable", "  - a.py", "... and 5 more", "FAILED: make test", "no review was recorded", "the worker's claim, not verified): all done",
                         "What approving does: Approving does A.", "What rejecting does: Rejecting does B.", "Note: a note"):
            self.assertIn(fragment, text)


class ModeAndLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"; self.root.mkdir()

    def test_mode_selection(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FORGECOMMAND_OUTPUT", None)
            self.assertEqual((["status"], False), _json_requested(["status"]))
            self.assertEqual((["status"], True), _json_requested(["--json", "status"]))
            self.assertEqual((["status"], True), _json_requested(["status", "--json"]))
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "JSON"}):
            self.assertTrue(_json_requested(["status"])[1])
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}):
            self.assertFalse(_json_requested(["status"])[1])

    def test_flag_before_or_after_the_subcommand_gives_json_and_default_gives_words(self) -> None:
        for argv in (["--json", "qualification", "build-identity"], ["qualification", "build-identity", "--json"]):
            status, out = run(*argv, env={"FORGECOMMAND_OUTPUT": "plain"})
            self.assertEqual(0, status); self.assertIn("controller_build", json.loads(out))
        status, out = run("qualification", "build-identity")
        self.assertEqual(0, status); self.assertIn("Controller build:", out); self.assertRaises(ValueError, json.loads, out)
        for words in ("Release ID:", "Source commit:", "Distributions:", "Python:", "Sqlite:"):
            self.assertIn(words, out)

    def test_error_is_plain_and_exit_code_is_unchanged(self) -> None:
        status, out = run("--root", str(self.root / "missing"), "status")
        self.assertEqual(1, status); self.assertTrue(out.startswith("Refused: "), out); self.assertIn("(CONTROLLER_ROOT_MISSING)", out)
        status, out = run("--root", str(self.root / "missing"), "status", env={"FORGECOMMAND_OUTPUT": "json"})
        self.assertEqual(1, status); self.assertEqual("CONTROLLER_ROOT_MISSING", json.loads(out)["error"]["code"])

    def test_the_json_is_logged_privately_and_the_plain_output_names_the_log(self) -> None:
        (self.root / ".runtime").mkdir()
        status, out = run("--root", str(self.root), "status")  # no controller config: a refusal, which is also logged
        self.assertEqual(1, status)
        logs = list((self.root / ".runtime" / "logs" / "cli").glob("cli-*.jsonl"))
        self.assertEqual(1, len(logs)); self.assertIn(str(logs[0].relative_to(self.root)), out); self.assertNotIn(str(logs[0]), out)
        self.assertEqual(0o600, stat.S_IMODE(logs[0].stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(logs[0].parent.stat().st_mode))
        entry = json.loads(logs[0].read_text().splitlines()[-1])
        self.assertEqual(["status"], entry["command"]); self.assertEqual(1, entry["exit_code"])
        self.assertIn("error", entry["results"][0]["result"])
        run("--root", str(self.root), "status", "--json")
        self.assertEqual(2, len(logs[0].read_text().splitlines()))

    def test_json_mode_prints_nothing_extra_on_stdout(self) -> None:
        (self.root / ".runtime").mkdir()
        _status, out = run("--root", str(self.root), "status", env={"FORGECOMMAND_OUTPUT": "json"})
        json.loads(out)

    def test_secrets_are_redacted_in_the_log(self) -> None:
        (self.root / ".runtime").mkdir()
        cli._OUTPUT.reset(json_mode=True, command=("token", "issue"))
        cli._OUTPUT.records.append({"result": {"api_token": "abcdef", "note": "Authorization: Bearer abc.def.ghi", "token_digest": DIGEST}})
        path = cli._write_cli_log(argparse.Namespace(root=str(self.root)), 0)
        text = path.read_text()
        self.assertNotIn("abcdef", text); self.assertNotIn("abc.def.ghi", text); self.assertIn(DIGEST, text)

    def test_logging_failure_never_changes_the_exit_code_and_is_said_once(self) -> None:
        (self.root / ".runtime").mkdir()
        with patch.object(cli, "_write_cli_log", side_effect=PermissionError("denied")):
            status, out = run("--root", str(self.root), "status")
        self.assertEqual(1, status); self.assertEqual(1, out.count("(Result not logged:"))

    def test_logging_never_creates_a_controller_root_or_runtime_directory(self) -> None:
        status, out = run("--root", str(self.root), "status")
        self.assertEqual(1, status); self.assertNotIn("(Result not logged:", out)   # FC-37.1 (U4): a root that has not been started yet is expected, so no note; the root is still never populated
        self.assertEqual([], list(self.root.iterdir()))

    def test_the_log_is_bounded_without_touching_the_current_file(self) -> None:
        (self.root / ".runtime").mkdir()
        cli._OUTPUT.reset(json_mode=True, command=("status",)); cli._OUTPUT.records.append({"result": {"a": 1}})
        first = cli._write_cli_log(argparse.Namespace(root=str(self.root)), 0)
        with patch.object(cli, "CLI_LOG_MAX_BYTES", 10):
            second = cli._write_cli_log(argparse.Namespace(root=str(self.root)), 0)
        self.assertNotEqual(first, second); self.assertEqual(1, len(first.read_text().splitlines()))
        old = first.parent / "cli-20200101.jsonl"; old.write_text("{}\n"); os.utime(old, (1, 1))
        cli._write_cli_log(argparse.Namespace(root=str(self.root)), 0)
        self.assertFalse(old.exists()); self.assertTrue(first.exists())

    def test_artifact_commands_are_declared(self) -> None:
        self.assertIn(("fleet", "draft"), cli.ARTIFACT_COMMANDS)
        self.assertIn(("setup", "plan"), cli.ARTIFACT_COMMANDS)


if __name__ == "__main__":
    unittest.main()
