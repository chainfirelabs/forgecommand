"""Second half of the qualification run tests (split from test_qualification_run so each module stays well inside the test time cap).

The same fixtures and world (``RunWorld``) are used; no assertion differs from the original classes.
"""
from __future__ import annotations

import copy
import hashlib
import json
import shlex
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, qualification_run as run
from forgecommand import qualification_suite as suite
from forgecommand.config import Settings
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.environment_contracts import QualificationRecord, payload_sha256, validate_contract
from forgecommand.errors import ConfigurationError
from forgecommand.qualification_gate import qualified_capability, dispatch_capability_id
from tests import fast_fixtures
from tests.test_qualification_run import (  # noqa: E402
    ACTOR, ALL_ROLES, BUILD, ENDPOINT, FLEET, FakeWorker, RunWorld,
    _edit,
)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class RunTests(RunWorld):
    def test_service_units_for_other_endpoints_do_not_break_the_throwaway_cases(self) -> None:
        """Deployment 2026-10-09: qualification_service_units naming every Fleet endpoint made each throwaway root (which holds
        only the endpoint under test) invalid, so every worker role failed in seconds before the model was asked."""
        def add_units(body: dict) -> None:
            names = [endpoint["endpoint_id"] for endpoint in body["inference_endpoints"]["endpoints"]]
            self.assertGreater(len(names), 1, "the fixture must configure more than one endpoint")
            body["qualification_service_units"] = {name: {"unit": f"model-{index}.service"} for index, name in enumerate(names)}
        self.write_config(add_units)
        self.import_fleet()
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)
        self.assertEqual("PASS", summary["result"])
        self.assertEqual({}, summary["roles"]["failed"])

    def test_all_roles_pass_one_record_hashed_evidence_a_plan_and_nothing_is_activated(self) -> None:
        self.import_fleet()
        policy_before = (self.root / "config" / "policies.json").read_bytes()
        status, summary = self.run_quick()
        self.assertEqual(0, status, summary)
        self.assertEqual("PASS", summary["result"])
        self.assertEqual(ALL_ROLES, summary["roles"]["passed"])
        self.assertEqual({}, summary["roles"]["failed"])
        # One PASS record covering every passed role, bound to the running build and the manifest.
        self.assertIsNone(summary["records"]["fail"])
        record = self.controller.contract_ledger.get_qualification(summary["records"]["pass"]["qualification_id"]).envelope.payload
        self.assertEqual((ALL_ROLES, "PASS", "QUICK", suite.SUITE_ID, "5", BUILD), (record["roles"], record["result"], record["kind"], record["suite_id"], record["suite_version"], record["controller_build"]))
        self.assertEqual(self.controller.contract_ledger.get_fleet(FLEET).digest, record["manifest_digest"])
        observed, expires = (datetime.fromisoformat(record[key]) for key in ("observed_at", "expires_at"))
        self.assertEqual(timedelta(days=30), expires - observed)
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": record["telemetry"]["latency_ms"], "swap_delta_bytes": 0}, record["telemetry"])
        # Evidence: canonical JSON at the stated location, hashed, 0600, with supporting files beside it.
        evidence_path = Path(summary["evidence"]["path"])
        self.assertEqual(hashlib.sha256(evidence_path.read_bytes()).hexdigest(), record["evidence_digest"])
        self.assertEqual("local:qualification/%s/evidence.json" % summary["run_folder"], record["evidence_location"])
        self.assertRegex(summary["run_folder"], r"^qualification-run_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_\d{1,2})?$")
        self.assertRegex(summary["run_id"], r"^quick-\d{8}t\d{6}z-[0-9a-f]{6}$")
        self.assertEqual(0o600, evidence_path.stat().st_mode & 0o777)
        self.assertEqual(0o700, (evidence_path.parent / "work").stat().st_mode & 0o777)
        for supporting in ("c1-models.json", "c2-response.json", "summary.json", "plan.json"):
            self.assertTrue((evidence_path.parent / supporting).is_file(), supporting)
        evidence = self.evidence(summary)
        self.assertEqual((suite.SUITE_ID, "5", ENDPOINT, "example-model", "PASS"), (evidence["suite_id"], evidence["suite_version"], evidence["endpoint_id"], evidence["served_model"], evidence["result"]))
        self.assertEqual(BUILD, evidence["controller_build"]["controller_build"])
        self.assertEqual(["C1", "C2"] + ["W-" + role for role in ALL_ROLES], [case["id"] for case in evidence["cases"]])
        self.assertTrue(all(case["result"] == "PASS" for case in evidence["cases"]))
        self.assertIn("window", evidence)
        self.assertTrue(evidence["policy_relaxation"]["profiles_relaxed"])
        self.assertIn("THROWAWAY", evidence["policy_relaxation"]["require_qualified_dispatch"])
        self.assertEqual(policy_before, (self.root / "config" / "policies.json").read_bytes(), "the live policy is never changed")
        # Each worker case reached the human gate on controller evidence, with an attempt qualification row.
        for case in evidence["cases"][2:]:
            details = case["details"]
            self.assertEqual(("HUMAN_APPROVAL_REQUIRED", "VERIFIED", "UNQUALIFIED"), (details["gate_state"], details["verification_status"], details["attempt_qualification"]["status"]), case["role"])
            self.assertEqual("VERIFIED_NO_CHANGE" if case["role"] == "verification" else "SIMULATED", details["integration_status"])
            self.assertEqual(sorted(suite.case_for_role(case["role"]).changed), details["verified_changed_files"])
        # The live root ran nothing: no tasks, no attempts, nothing activated.
        self.assertEqual(0, self.controller.db.query("SELECT COUNT(*) c FROM tasks")[0]["c"])
        self.assertEqual(0, self.activation_events())
        self.assertTrue(summary["activation_plan"]["nothing_activated"])

    def test_the_throwaway_world_is_shadow_relaxed_and_isolated(self) -> None:
        self.import_fleet()
        _status, summary = self.run_quick(request={"roles": ["implementation"]})
        evidence = self.evidence(summary)
        throwaway = Path(evidence["cases"][2]["details"]["throwaway_root"])
        self.assertTrue(str(throwaway).startswith(str(Path(summary["evidence"]["path"]).parent / "work")))
        config = json.loads((throwaway / "config" / "controller.json").read_text())
        self.assertEqual("SHADOW", config["rollout_mode"])
        self.assertEqual({"schema_version": "1.0", "enabled": False}, config["environment_review_adapter"])
        self.assertEqual([ENDPOINT], [item["endpoint_id"] for item in config["inference_endpoints"]["endpoints"]])
        policies = json.loads((throwaway / "config" / "policies.json").read_text())
        self.assertTrue(all("require_qualified_dispatch" not in profile for profile in policies["profiles"].values()))
        live = json.loads((self.root / "config" / "policies.json").read_text())
        self.assertTrue(any(profile.get("require_qualified_dispatch") is True for profile in live["profiles"].values()))
        # A fresh root was initialized through the upgrade path, then used; the evidence says the trust invariant still applied.
        self.assertTrue((throwaway / ".runtime" / "state" / "controller.sqlite3").is_file())
        self.assertIn("always human gated", evidence["policy_relaxation"]["trust_invariant"])

    def test_the_throwaway_world_has_no_capacity_pools_even_when_the_live_controller_limits_everything(self) -> None:
        """S11: a limit of the live controller (here: nothing may start) must not hold a qualification run back, and the live capacity document is not copied into the throwaway root."""
        from tests import policy_helpers
        self.import_fleet()
        policy_helpers.set_capacity(self.controller.db, {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "live-limits", "pools": [
            {"pool_id": "example-pool", "selector": {"global": ["all"]}, "group_by": [], "limit": 0, "unit": "slots", "on_unknown": "refuse"}]})
        status, summary = self.run_quick(request={"roles": ["implementation"]})
        self.assertEqual(0, status, summary)
        throwaway = Path(self.evidence(summary)["cases"][2]["details"]["throwaway_root"])
        capacity = json.loads((throwaway / "config" / "capacity-policy.json").read_text())
        self.assertEqual([], capacity["pools"])

    def test_inside_the_wizard_the_summary_says_the_next_step_activates_and_prints_no_activation_command(self) -> None:
        self.import_fleet()
        with patch.dict("os.environ", {run.WIZARD_VARIABLE: "1"}):
            _status, summary = self.run_quick()
        plan = summary["activation_plan"]
        self.assertEqual("PLANNED", plan["status"])
        self.assertEqual(1, len(summary["next"]), summary["next"])
        line = summary["next"][0]
        self.assertIn("the next step of this setup activates the Fleet", line)
        self.assertIn(plan["path"], line, "the plan path is kept")
        self.assertNotIn("confirm-activation", line)
        self.assertNotIn("fleet activate", line)
        self.assertTrue(summary["evidence"]["path"], "the evidence path is kept")

    def test_the_summary_prints_the_two_next_commands_with_real_ids_and_they_parse(self) -> None:
        self.import_fleet()
        _status, summary = self.run_quick()
        plan = summary["activation_plan"]
        confirm, activate = summary["next"]
        self.assertEqual("PLANNED", plan["status"])
        self.assertTrue(Path(plan["path"]).is_file())
        self.assertEqual(json.loads(Path(plan["path"]).read_text())["plan_digest"], plan["plan_digest"])
        self.assertIn(f"--confirmation-id {plan['confirmation_id']}", confirm)
        self.assertIn("--confirmation-type FLEET_ACTIVATION", confirm)
        self.assertIn(f"--confirm {plan['plan_digest']}", activate)
        parser = cli.build_parser()
        parsed_confirm = parser.parse_args(shlex.split(confirm)[1:])
        parsed_activate = parser.parse_args(shlex.split(activate)[1:])
        self.assertEqual(("fleet", "confirm-activation", plan["confirmation_id"], plan["path"]), (parsed_confirm.command, parsed_confirm.fleet_command, parsed_confirm.confirmation_id, parsed_confirm.plan))
        self.assertEqual((plan["plan_digest"], plan["path"], str(self.root)), (parsed_activate.confirm, parsed_activate.plan, parsed_activate.root))
        self.assertEqual(parsed_confirm.actor, parsed_activate.actor)

    def test_one_failing_role_fails_only_that_role_with_a_fail_record_and_the_rest_pass(self) -> None:
        self.import_fleet()
        # The worker claims success but never fixes the bug: worker success is not acceptance, the controller's own verification decides.
        def lazy(worktree: Path, case: suite.RoleCase) -> tuple[str, list[str]]:
            _edit(worktree, "calc.py", lambda text: text + "# looked at it\n")
            return "SUCCESS", ["calc.py"]
        status, summary = self.run_quick(FakeWorker(bounded_repair=lazy))
        self.assertEqual(0, status)
        self.assertEqual("PARTIAL", summary["result"])
        self.assertEqual([role for role in ALL_ROLES if role != "bounded_repair"], summary["roles"]["passed"])
        self.assertEqual(["bounded_repair"], list(summary["roles"]["failed"]))
        self.assertIn("REWORK", summary["roles"]["failed"]["bounded_repair"])
        self.assertEqual(["bounded_repair"], summary["records"]["fail"]["roles"])
        fail = self.controller.contract_ledger.get_qualification(summary["records"]["fail"]["qualification_id"]).envelope.payload
        passed = self.controller.contract_ledger.get_qualification(summary["records"]["pass"]["qualification_id"]).envelope.payload
        self.assertEqual(("FAIL", "PASS"), (fail["result"], passed["result"]))
        self.assertNotIn("bounded_repair", passed["roles"])
        # The Fleet requires bounded_repair too, so activating the other five would leave a model that cannot take that work: no plan (F-053).
        self.assertEqual("NOT_PLANNED", summary["activation_plan"]["status"])
        self.assertIn("bounded_repair", summary["activation_plan"]["reason"])
        self.assertIn("could not take work", summary["activation_plan"]["reason"])

    def test_the_controller_judges_the_test_and_repair_cases_by_behaviour_not_wording(self) -> None:
        """F-056: a correct test written as `from calc import add` passes, a repair written differently passes, and a test that merely
        contains the old wording but does not exercise add fails with a plain reason."""
        self.import_fleet()
        def differently_written(worktree: Path, case: suite.RoleCase) -> tuple[str, list[str]]:
            _edit(worktree, "tests/test_calc_extra.py", lambda _text: "import unittest\nfrom calc import add\n\n\nclass TestCalcExtra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertEqual(add(-1, 1), 0)\n")
            return "SUCCESS", list(case.changed)
        def commuted_repair(worktree: Path, case: suite.RoleCase) -> tuple[str, list[str]]:
            _edit(worktree, "calc.py", lambda text: text.replace("a - b", "-(-a - b)"))
            return "SUCCESS", list(case.changed)
        status, summary = self.run_quick(FakeWorker(test=differently_written, bounded_repair=commuted_repair), request={"roles": ["test", "bounded_repair"]})
        self.assertEqual((0, "PASS"), (status, summary["result"]), summary)
        def trivial(worktree: Path, case: suite.RoleCase) -> tuple[str, list[str]]:
            _edit(worktree, "tests/test_calc_extra.py", lambda _text: "import unittest\n\n\nclass Extra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertTrue(True)  # calc.add(-1, 1) == 0\n")
            return "SUCCESS", list(case.changed)
        status, summary = self.run_quick(FakeWorker(test=trivial), request={"roles": ["test"]})
        self.assertEqual("FAIL", summary["result"])
        self.assertIn("the test still passes when add is broken, so it does not test add", summary["roles"]["failed"]["test"])

    def test_every_telemetry_bound_demotes_a_pass_to_a_fail_with_a_plain_reason(self) -> None:
        for label, mutate, phrase in (("restarts", lambda t: setattr(t, "restarts_after", 1), "restarts"),
                                      ("oom", lambda t: setattr(t, "oom_after", 3), "out-of-memory"),
                                      ("swap", lambda t: setattr(t, "swap_after", 1000 + 268435457), "own swap-out")):
            with self.subTest(label):
                self.setUp()
                self.import_fleet()
                mutate(self.telemetry)
                status, summary = self.run_quick(request={"roles": ["implementation", "verification"]})
                self.assertEqual(1, status)
                self.assertEqual("FAIL", summary["result"])
                self.assertIsNone(summary["records"]["pass"])
                self.assertEqual(["implementation", "verification"], sorted(summary["records"]["fail"]["roles"]))
                self.assertIn(phrase, " ".join(summary["roles"]["failed"].values()))
                self.assertIn("no PASS record was written", " ".join(summary["notes"]))
                self.assertIsNone(summary["activation_plan"])
                self.assertEqual(0, self.activation_events())

    def test_latency_over_the_manifest_bound_is_a_fail_and_a_looser_bound_passes(self) -> None:
        self.import_fleet(self.draft(max_latency_ms=0))
        ticks = iter(range(0, 10_000_000, 5))
        # The injected monotonic clock advances 5 s per read, so completion latency is far above 0 ms.
        status, summary = self.run_quick(request={"roles": ["implementation"]}, monotonic=lambda: float(next(ticks)))
        self.assertEqual(1, status)
        self.assertIn("completion latency", " ".join(summary["roles"]["failed"].values()))

    def test_summary_and_evidence_carry_the_same_timing_from_the_monotonic_seam(self) -> None:
        ticks = iter(x * 0.25 for x in range(1, 10_000))      # every monotonic reading moves 0.25 s; the wall clock is not used for timing
        self.roles = ["implementation", "verification"]
        self.write_config(self.edit_config)
        self.import_fleet()
        status, summary = self.run_quick(monotonic=lambda: next(ticks))
        self.assertEqual(0, status)
        keys = {"preflight_seconds", "catalog_seconds", "completion_seconds", "roles", "health_window_seconds", "run_seconds"}
        for timing in (summary["timing"], self.evidence(summary)["timing"]):
            self.assertEqual(keys, set(timing))
            self.assertEqual({"implementation", "verification"}, set(timing["roles"]))
            for key, value in timing.items():
                for number in (timing["roles"].values() if key == "roles" else [value]):
                    self.assertIsInstance(number, float)
                    self.assertGreater(number, 0.0)
                    self.assertEqual(round(number, 1), number)
            self.assertGreaterEqual(timing["run_seconds"], timing["preflight_seconds"] + timing["catalog_seconds"] + timing["completion_seconds"])
        self.assertEqual(summary["timing"], self.evidence(summary)["timing"])

    def test_each_agent_case_reports_its_phase_seconds(self) -> None:
        """QF-5a: every worker case carries exactly the five phase marks, in tenths of a second, from the monotonic seam."""
        ticks = iter(x * 0.25 for x in range(1, 100_000))
        self.roles = ["implementation", "verification"]
        self.write_config(self.edit_config)
        self.import_fleet()
        status, summary = self.run_quick(monotonic=lambda: next(ticks))
        self.assertEqual(0, status)
        cases = [case for case in self.evidence(summary)["cases"] if case["id"].startswith("W-")]
        self.assertEqual(2, len(cases))
        for case in cases:
            phases = case["details"]["phases"]
            self.assertEqual({"world_preparation", "agent_start", "wait", "judge", "cleanup"}, set(phases))
            for value in phases.values():
                self.assertTrue(value is None or (isinstance(value, float) and value >= 0.0 and round(value, 1) == value))
            self.assertGreater(phases["world_preparation"], 0.0)
            self.assertGreater(phases["judge"], 0.0)

    def test_an_unknown_role_fails_closed_while_the_known_roles_pass(self) -> None:
        self.roles = ["implementation", "verification", "analysis"]
        self.write_config(self.edit_config)
        self.import_fleet()
        status, summary = self.run_quick()
        self.assertEqual(0, status)
        self.assertEqual({"analysis": "no suite case for role"}, summary["roles"]["failed"])
        self.assertEqual(["implementation", "verification"], summary["roles"]["passed"])
        self.assertEqual(["analysis"], summary["records"]["fail"]["roles"])
        self.assertEqual("PARTIAL", summary["result"])

    def test_a_wrong_catalog_or_completion_fails_every_role_without_starting_a_worker(self) -> None:
        for label, mutate in (("catalog", lambda server: setattr(server, "models", ["example-model", "another-model"])),
                              ("completion", lambda server: setattr(server, "reply", "sure, here you go"))):
            with self.subTest(label):
                self.setUp()
                self.import_fleet()
                mutate(self.server)
                worker = FakeWorker()
                status, summary = self.run_quick(worker, request={"roles": ["implementation", "verification"]})
                self.assertEqual(1, status)
                self.assertEqual("FAIL", summary["result"])
                self.assertEqual([], worker.played)
                self.assertTrue(all("skipped" in reason for reason in summary["roles"]["failed"].values()))
                self.assertEqual(["implementation", "verification"], sorted(summary["records"]["fail"]["roles"]))
                evidence = self.evidence(summary)
                self.assertEqual("FAIL", evidence["cases"][0 if label == "catalog" else 1]["result"])

    def test_a_worker_exception_or_timeout_fails_that_role_keeps_evidence_and_cleans_up(self) -> None:
        self.import_fleet()
        status, summary = self.run_quick(FakeWorker(test=RuntimeError("worker crashed")), request={"roles": ["implementation", "test"]})
        self.assertEqual(0, status)
        self.assertIn("RuntimeError", summary["roles"]["failed"]["test"])
        self.assertTrue((Path(summary["evidence"]["path"]).parent / "case-test.json").is_file(), "partial evidence is kept")
        self.assertEqual("FAIL", self.evidence(summary)["cases"][3]["result"])  # C1, C2, implementation, test
        # A worker that never answers: bounded wait, plain reason, the task is canceled so nothing keeps running.
        self.setUp()
        self.import_fleet()
        status, summary = self.run_quick(FakeWorker(), request={"roles": ["implementation"]}, worker_seam=lambda controller, context: None, worker_timeout=0.4)
        self.assertEqual(1, status)
        self.assertIn("timed out", summary["roles"]["failed"]["implementation"])
        case = self.evidence(summary)["cases"][2]
        self.assertIn("canceled", case["details"].get("cleanup", ""))
        self.assertIsNone(summary["records"]["pass"])

    def test_a_runner_stop_reason_is_named_first_in_the_case_reason(self) -> None:
        """R17-ACP-TERMINAL-ENV: when the runner stopped the agent program, the case says why in plain words before the task state it ended in."""
        def stopped_runner(controller, context) -> None:
            rows = controller.db.query("SELECT attempt_id,dispatch_id FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (context.task_id,))
            if not rows:
                return
            with controller.db.transaction() as connection:
                connection.execute(
                    """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,completed_at,evidence_json)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                    ("runner-stop", context.task_id, rows[0]["attempt_id"], rows[0]["dispatch_id"], "omp-acp", 1, "c" * 64, "FAILED", "t" * 64, "now", "now",
                     json.dumps({"reason": "ACP terminal request was refused by the fixture", "runner_shutdown_proven": True})),
                )
                connection.execute("UPDATE tasks SET state='STALLED' WHERE task_id=?", (context.task_id,))

        self.import_fleet()
        status, summary = self.run_quick(FakeWorker(), request={"roles": ["implementation"]}, worker_seam=stopped_runner)
        self.assertEqual(1, status)
        reason = summary["roles"]["failed"]["implementation"]
        self.assertTrue(reason.startswith("the agent program asked for something the runner refuses: ACP terminal request was refused by the fixture; the task then ended STALLED"), reason)

    def test_a_narrowed_run_alone_cannot_be_planned_but_after_a_full_run_the_plan_covers_every_role(self) -> None:
        self.import_fleet()
        status, summary = self.run_quick(request={"roles": ["verification", "implementation"]})
        self.assertEqual(0, status)
        self.assertEqual(["verification", "implementation"], summary["roles"]["passed"])
        # Nothing else qualifies the Fleet's other roles, so the plan is refused and names them (F-053).
        self.assertEqual("NOT_PLANNED", summary["activation_plan"]["status"])
        for role in ("documentation", "refactor", "test", "bounded_repair"):
            self.assertIn(role, summary["activation_plan"]["reason"])
        # With a full run on record, a later narrowed run is planned: its record plus the full run's record for every other role.
        _status, full = self.run_quick()
        status, narrowed = self.run_quick(request={"roles": ["verification", "implementation"]})
        self.assertEqual(0, status)
        self.assertEqual(sorted(ALL_ROLES), sorted(item["role"] for item in narrowed["activation_plan"]["selected_capability_roles"]))
        self.assertEqual({full["records"]["pass"]["qualification_id"], narrowed["records"]["pass"]["qualification_id"]},
                         {item["qualification_id"] for item in narrowed["activation_plan"]["snapshot"]})

    def test_a_record_failure_is_reported_plainly_and_the_evidence_is_kept(self) -> None:
        self.import_fleet()
        def broken(settings):
            return (_ for _ in ()).throw(ConfigurationError("ledger unavailable"))
        status, summary = self.run_quick(request={"roles": ["implementation"]}, root_controller_factory=broken)
        self.assertEqual(1, status)
        self.assertIn("ledger unavailable", summary["record_error"])
        self.assertTrue(Path(summary["evidence"]["path"]).is_file())

    # --------------------------------------------------------------- evidence verification at record time
    def record_for(self, summary: dict, *, location: str | None = None, digest: str | None = None, qualification_id: str = "qual-copy") -> QualificationRecord:
        payload = copy.deepcopy(self.controller.contract_ledger.get_qualification(summary["records"]["pass"]["qualification_id"]).envelope.payload)
        payload.update(qualification_id=qualification_id, evidence_location=location or payload["evidence_location"], evidence_digest=digest or payload["evidence_digest"])
        return QualificationRecord.from_object({"schema_version": "1.0", "object_id": qualification_id, "payload": payload, "payload_sha256": payload_sha256(payload)})

    def test_tampered_or_missing_run_evidence_refuses_the_record_while_other_local_locations_stay_attestations(self) -> None:
        self.import_fleet()
        _status, summary = self.run_quick(request={"roles": ["implementation"]})
        # An unmodified file re-hashes to the digest: a second record naming it is accepted.
        self.controller.record_qualification(self.record_for(summary, qualification_id="qual-copy-ok"), actor=ACTOR, reason="copy")
        evidence = Path(summary["evidence"]["path"])
        evidence.write_bytes(evidence.read_bytes() + b" ")
        with self.assertRaises(ConfigurationError) as caught:
            self.controller.record_qualification(self.record_for(summary, qualification_id="qual-copy-tampered"), actor=ACTOR, reason="copy")
        self.assertIn("hashes to", str(caught.exception))
        self.assertIn("qualification run", str(caught.exception))
        self.assertIsNone(self.controller.contract_ledger.get_qualification("qual-copy-tampered"))
        with self.assertRaises(ConfigurationError) as missing:
            self.controller.record_qualification(self.record_for(summary, location="local:qualification/quick-0/evidence.json", qualification_id="qual-copy-missing"), actor=ACTOR, reason="copy")
        self.assertIn("does not exist", str(missing.exception))
        with self.assertRaises(ConfigurationError):
            self.controller.record_qualification(self.record_for(summary, location="local:qualification/../../config/controller.json", qualification_id="qual-copy-escape"), actor=ACTOR, reason="copy")
        # Any other local: location is still an operator attestation, exactly as before.
        stored = self.controller.record_qualification(self.record_for(summary, location="local:operator-notes/2026-10-06.txt", digest="a" * 64, qualification_id="qual-attested"), actor=ACTOR, reason="attest")
        self.assertEqual("qual-attested", stored.envelope.object_id)

    def test_run_folder_is_person_named_private_recorded_and_the_run_id_is_unchanged(self) -> None:
        self.import_fleet()
        fixed = datetime(2026, 11, 11, 14, 5, 9, tzinfo=UTC)
        _status, first = self.run_quick(request={"roles": ["implementation"]}, clock=lambda: fixed)
        _status, second = self.run_quick(request={"roles": ["implementation"]}, clock=lambda: fixed)
        stem = "qualification-run_" + fixed.astimezone().strftime("%Y-%m-%d_%H-%M-%S")
        self.assertEqual(stem, first["run_folder"])
        self.assertEqual(stem + "_2", second["run_folder"])
        self.assertNotEqual(first["run_id"], second["run_id"])
        self.assertTrue(first["run_id"].startswith("quick-20261111t140509z-"))
        evidence_path = Path(first["evidence"]["path"])
        self.assertEqual(first["run_folder"], evidence_path.parent.name)
        self.assertEqual(0o700, evidence_path.parent.stat().st_mode & 0o777)
        self.assertEqual((first["run_id"], first["run_folder"]), (self.evidence(first)["run_id"], self.evidence(first)["run_folder"]))
        self.assertEqual(f"local:qualification/{stem}/evidence.json", first["evidence"]["location"])

    def test_verify_local_evidence_accepts_an_old_quick_folder_and_a_new_one_and_still_refuses_escape_link_and_changed_digest(self) -> None:
        self.import_fleet()
        _status, summary = self.run_quick(request={"roles": ["implementation"]})
        settings = Settings.from_root(self.root)
        base = run.run_directory_root(settings)
        old = base / "quick-20260101t000000z-abc123"
        old.mkdir(mode=0o700)
        (old / "evidence.json").write_bytes(Path(summary["evidence"]["path"]).read_bytes())
        for location in (summary["evidence"]["location"], "local:qualification/quick-20260101t000000z-abc123/evidence.json"):
            verified = run.verify_local_evidence(settings, self.record_for(summary, location=location))
            self.assertEqual(location, verified["location"])
        with self.assertRaises(ConfigurationError):
            run.verify_local_evidence(settings, self.record_for(summary, location="local:qualification/../x/evidence.json"))
        link = base / "qualification-run_2026-01-01_00-00-00"
        link.symlink_to(old)
        with self.assertRaises(ConfigurationError):
            run.verify_local_evidence(settings, self.record_for(summary, location="local:qualification/qualification-run_2026-01-01_00-00-00/evidence.json"))
        with self.assertRaises(ConfigurationError) as changed:
            run.verify_local_evidence(settings, self.record_for(summary, digest="b" * 64))
        self.assertIn("hashes to", str(changed.exception))

    # --------------------------------------------------------------------- end to end
    def confirm_and_activate(self, summary: dict, *, event: str) -> dict:
        plan_path = Path(summary["activation_plan"]["path"])
        plan = json.loads(plan_path.read_text())
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds")
        self.controller.confirm_fleet_activation(plan=plan, confirmation_id=summary["activation_plan"]["confirmation_id"], confirmation_type="FLEET_ACTIVATION", expires_at=expires, actor=ACTOR, reason="confirm")
        return self.controller.activate_fleet(event_id=event, plan=plan, confirmation=plan["plan_digest"], actor=ACTOR, reason="activate")

    def gate(self, role: str) -> object:
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return qualified_capability(connection, Settings.from_root(self.root), endpoint_id=ENDPOINT, capability_id=dispatch_capability_id(Settings.from_root(self.root), ENDPOINT), role=role, now=datetime.now(UTC),
                                        min_kind="QUICK", controller_build=BUILD)

    def test_draft_import_run_confirm_activate_then_the_gate_qualifies_every_passed_role_and_a_second_run_replaces_the_record(self) -> None:
        envelope = self.draft()
        self.assertEqual(envelope["payload_sha256"], validate_contract("fleet", envelope)["payload_sha256"])
        self.import_fleet(envelope)
        self.assertFalse(self.gate("implementation").qualified, "nothing is qualified before activation")
        status, summary = self.run_quick()
        self.assertEqual(0, status)
        self.assertFalse(self.gate("implementation").qualified, "a run never activates anything")
        self.assertEqual(set(ALL_ROLES), {item["role"] for item in summary["activation_plan"]["selected_capability_roles"]})
        self.confirm_and_activate(summary, event="activate-one")
        for role in ALL_ROLES:
            verdict = self.gate(role)
            self.assertTrue(verdict.qualified, (role, verdict))
            self.assertEqual((summary["records"]["pass"]["qualification_id"], "QUICK", FLEET), (verdict.qualification_id, verdict.kind, verdict.fleet_id))
        # A second full run: the new snapshot replaces the previous record for this capability.
        status, second = self.run_quick()
        self.assertEqual(0, status)
        snapshot = second["activation_plan"]["snapshot"]
        self.assertEqual([second["records"]["pass"]["qualification_id"]], [item["qualification_id"] for item in snapshot])
        self.assertNotIn(summary["records"]["pass"]["qualification_id"], [item["qualification_id"] for item in snapshot])
        self.confirm_and_activate(second, event="activate-two")
        for role in ALL_ROLES:
            self.assertEqual(second["records"]["pass"]["qualification_id"], self.gate(role).qualification_id)


    def test_version_one_manifests_and_records_stay_valid_while_new_drafts_require_the_current_version(self) -> None:
        """F-056: the suite moved from version 1 to 2 (the test case is judged by behaviour).  Exact (suite, version) matching keeps old
        records valid for the manifests that name them; a new draft names version 2, so the next run requalifies on the new suite."""
        self.assertEqual({suite.SUITE_VERSION}, {item["suite_version"] for item in self.draft()["payload"]["activation_policy"]["required_suites"]})
        with patch.object(suite, "SUITE_VERSION", "1"), patch.object(suite, "SUPPORTED_SUITE_VERSIONS", ("1", "3")):
            old = self.draft(fleet_id="fleet-v1")
            self.assertEqual({"1"}, {item["suite_version"] for item in old["payload"]["activation_policy"]["required_suites"]})
            self.import_fleet(old)
            # Every role: a Fleet is activated only when every role it requires is covered (F-053).
            status, summary = self.run_quick(request={"fleet_id": "fleet-v1"})
            self.assertEqual(0, status, summary)
        record = self.controller.contract_ledger.get_qualification(summary["records"]["pass"]["qualification_id"]).envelope.payload
        self.assertEqual("1", record["suite_version"])
        self.confirm_and_activate(summary, event="activate-v1")
        self.assertTrue(self.gate("implementation").qualified, "the version 1 record still qualifies under the version 1 manifest")
        with self.assertRaises(run.QualificationRefusal) as caught:  # this build no longer runs version 1, so a manifest that requires it fails closed (F-075)
            run.preflight(self.request(fleet_id="fleet-v1", roles=["implementation"]), self.seams())
        self.assertEqual("SUITE_VERSION_UNSUPPORTED", caught.exception.code)
        self.import_fleet(self.draft())
        self.assertEqual(["implementation"], run.preflight(self.request(roles=["implementation"]), self.seams()).roles)

    def test_a_fleet_under_another_deployment_profile_gets_and_prints_a_profile_change_confirmation(self) -> None:
        old, _notes = run.draft_fleet_manifest(Settings.from_root(self.root), fleet_id="fleet-old", deployment_profile_id="profile-old", endpoint_ids=[ENDPOINT])
        self.import_fleet(old)
        status, first = self.run_quick(request={"fleet_id": "fleet-old"})
        self.assertEqual(0, status)
        self.assertEqual(["FLEET_ACTIVATION"], [item["confirmation_type"] for item in first["activation_plan"]["confirmations"]])
        self.confirm_and_activate(first, event="activate-old")
        self.import_fleet(self.draft())  # profile-one: the controller's current epoch belongs to profile-old
        status, second = self.run_quick()
        self.assertEqual(0, status)
        confirmations = second["activation_plan"]["confirmations"]
        self.assertEqual(["FLEET_ACTIVATION", "PROFILE_CHANGE"], [item["confirmation_type"] for item in confirmations])
        plan = json.loads(Path(second["activation_plan"]["path"]).read_text())
        self.assertEqual(sorted(item["confirmation_id"] for item in confirmations), sorted(plan["confirmation_ids"]))
        printed = [line for line in second["next"] if "confirm-activation" in line]
        self.assertEqual(2, len(printed))
        self.assertTrue(any("--confirmation-type PROFILE_CHANGE" in line for line in printed))
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds")
        for item in confirmations:
            self.controller.confirm_fleet_activation(plan=plan, confirmation_id=item["confirmation_id"], confirmation_type=item["confirmation_type"], expires_at=expires, actor=ACTOR, reason="confirm")
        self.controller.activate_fleet(event_id="activate-new", plan=plan, confirmation=plan["plan_digest"], actor=ACTOR, reason="activate")
        self.assertEqual((True, FLEET), (self.gate("implementation").qualified, self.gate("implementation").fleet_id))

# --------------------------------------------------------------------------------------------- fleet draft


if __name__ == "__main__":
    unittest.main()
