"""FC-46d2: a qualification run whose telemetry source is a machine service reads the remote window; the local path is unchanged.

* A machine telemetry source (flags or configuration) reads the remote window before the run and after the last case; a refusal before stops everything; an unknown after, a restart, a reboot,
  an out-of-memory kill, swap growth above the bound or a changed grant is never a PASS; half-given flags are refused; the evidence names the source.
* The S8 golden: every local preflight refusal (code and full text) and the canonical bytes of one local PASS evidence are the recorded ones
  (tests/fixtures/fc46d2_local_golden.json), masking only what depends on the root, port, run id, build and clock.
"""
from __future__ import annotations

import getpass
import json
import os
import re
import shutil
from pathlib import Path
from unittest.mock import patch

from forgecommand import qualification_run as run
from forgecommand.remote_telemetry import derive_remote_telemetry
from tests.test_qualification_run import ENDPOINT, ALL_ROLES, RunWorld, setUpModule as _base_setup

GOLDEN = Path(__file__).resolve().parent / "fixtures" / "fc46d2_local_golden.json"
MASKED_KEYS = {"run_id", "run_folder", "started_at", "finished_at", "at", "latency_ms", "controller_build", "release", "seconds", "waited_seconds", "path", "location", "evidence_digest", "manifest_digest",
               "elapsed_ms", "elapsed_seconds", "duration_ms", "duration_seconds", "task_id", "attempt_id", "plan_id", "dispatch_id", "claim_id", "worktree_path", "commit_sha", "result_commit_sha", "base_sha", "phases"}   # QF-5a: per-phase timings are clock values


def setUpModule() -> None:
    _base_setup()


def _mask(value, replacements, keys=MASKED_KEYS):
    if isinstance(value, dict):
        return {key: ("<masked>" if key in keys else _mask(item, replacements, keys)) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask(item, replacements, keys) for item in value]
    if isinstance(value, str):
        for old, new in replacements:
            value = value.replace(old, new)
        return re.sub(r"quick-\d{8}t\d{6}z-[0-9a-f]+|qualification-run_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d{1,2})?", "<RUN>", value)
    return value


class GoldenWorld(RunWorld):
    def replacements(self):
        return [(str(self.root), "<ROOT>"), (self.server.url, "<URL>"), (str(Path(self.temp.name)), "<TEMP>"), (f"--actor {getpass.getuser()} ", "--actor <ACTOR> ")]

    def capture(self) -> dict:
        golden: dict = {"refusals": {}, "pass_evidence": None, "masked_keys": sorted(MASKED_KEYS)}
        replacements = self.replacements()

        def refuse(label: str, **request) -> None:
            with self.assertRaises(run.QualificationRefusal) as caught:
                run.preflight(self.request(**request), self.seams())
            golden["refusals"][label] = [caught.exception.code, _mask(str(caught.exception), replacements)]

        refuse("kind_invalid", kind="FAST")
        refuse("kind_unsupported", kind="EXTENDED")
        refuse("ttl", ttl_days=0)
        refuse("unit_missing", service_unit=None)
        refuse("unit_invalid", service_unit="-rf")
        refuse("endpoint_not_configured", endpoint_id="nope")
        bare = Path(self.temp.name) / "bare"
        shutil.copytree(self.root / "config", bare / "config")
        with patch.object(self, "root", bare):
            refuse("database_missing")
        broken = Path(self.temp.name) / "broken"
        shutil.copytree(self.root / "config", broken / "config")
        (broken / "config" / "controller.json").write_text("{not json", encoding="utf-8")
        with patch.object(self, "root", broken):
            refuse("configuration_unreadable")
        refuse("fleet_not_imported")
        self.import_fleet()
        refuse("role_not_configured", roles=["planning"])
        draft = run.draft_fleet_manifest(self.settings, fleet_id="fleet-other", deployment_profile_id="profile-one", endpoint_ids=["local-small"])[0]
        self.import_fleet(draft)
        refuse("endpoint_not_in_fleet", fleet_id="fleet-other")
        status, summary = self.run_quick(request={"roles": ["implementation"]})
        golden["pass_status"] = status
        golden["pass_result"] = summary["result"]
        golden["pass_evidence"] = _mask(self.evidence(summary), replacements)
        # QF-1: the timing values depend on the clock; the key shape (and one entry per role) is what the golden checks.
        timing = golden["pass_evidence"]["timing"]
        golden["pass_evidence"]["timing"] = {key: ({role: "<masked>" for role in value} if isinstance(value, dict) else "<masked>") for key, value in timing.items()}
        return golden


class LocalGoldenTests(GoldenWorld):
    def test_local_refusals_and_pass_evidence_are_the_recorded_golden(self) -> None:
        captured = self.capture()
        if os.environ.get("FC46D2_WRITE_GOLDEN") == "1":
            GOLDEN.write_text(json.dumps(captured, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(golden["refusals"]), 6)
        self.assertEqual(golden["refusals"], captured["refusals"])
        self.assertEqual(golden["pass_evidence"], captured["pass_evidence"])
        self.assertEqual((golden["pass_status"], golden["pass_result"]), (captured["pass_status"], captured["pass_result"]))
        self.assertEqual("PASS", captured["pass_result"])
        self.assertNotIn("telemetry_source", captured["pass_evidence"])


MACHINE, SERVICE = "example-machine", "model-a"
SOURCE = {"telemetry_machine": MACHINE, "machine_service": SERVICE}


def shot(*, received="2026-11-02T10:00:00+00:00", restarts=0, pid=100, boot="boot-a", oom=0, swap_out=500, grant="grant-1", challenge=None) -> dict:
    result = {"at": received, "received_at": received, "grant_id": grant, "boot_id": boot,
              "unit": {"ActiveState": "active", "NRestarts": restarts, "MainPID": pid, "ActiveEnterTimestamp": "Mon 2026-11-02 10:00:00 UTC"},
              "oom_kill": oom, "swap_used_bytes": 10, "swap_out_bytes": swap_out, "service": {"unit": "model-a.service", "scope": "system"},
              "memory": {"state": "numbers", "source": "unit", "generation": "0123456789abcdef", "swap_out_bytes": swap_out, "oom_kills": oom}}      # FC-49r4c: the server's own numbers mirror the machine's here
    if challenge:
        result["challenge"] = challenge
    return result


class FakeRemote:
    """The seam's reader: returns the readings a test sets (or refuses / returns None) and records every call."""

    def __init__(self, before=None, after="same", problem=None, refuse_before=None) -> None:
        self.before = before or shot()
        self.after = shot(received="2026-11-02T10:05:00+00:00", challenge={"nonce": "n-2", "issued_at": "2026-11-02T10:04:00+00:00"}) if after == "same" else after
        self.last_problem = problem
        self.refuse_before = refuse_before
        self.calls: list[tuple[str, dict]] = []

    def before_snapshot(self, **arguments):
        self.calls.append(("before", arguments))
        if self.refuse_before:
            raise self.refuse_before
        return self.before

    def after_snapshot(self, **arguments):
        self.calls.append(("after", arguments))
        return self.after


class RemoteWindowTests(RunWorld):
    roles = ALL_ROLES

    def go(self, remote: FakeRemote, request: dict | None = None, **overrides):
        self.import_fleet()
        self.http_calls: list[str] = []
        real = run.default_http

        def counting(method, url, body, timeout):
            self.http_calls.append(url)
            return real(method, url, body, timeout)
        return self.run_quick(request={"service_unit": None, "roles": ["implementation"], **SOURCE, **(request or {})}, remote_telemetry=lambda settings: remote, http=counting, **overrides)

    def test_a_steady_remote_window_passes_and_the_evidence_names_the_source(self) -> None:
        remote = FakeRemote(before=shot(challenge={"nonce": "n-1", "issued_at": "2026-11-02T09:59:00+00:00"}))
        status, summary = self.go(remote)
        self.assertEqual((0, "PASS"), (status, summary["result"]))
        evidence = self.evidence(summary)
        self.assertEqual({"kind": "machine", "machine_id": MACHINE, "service": SERVICE, "unit": "model-a.service", "scope": "system", "grant_id": "grant-1",
                          "before_received_at": "2026-11-02T10:00:00+00:00", "after_received_at": "2026-11-02T10:05:00+00:00",
                          "before_challenge": {"nonce": "n-1", "issued_at": "2026-11-02T09:59:00+00:00"}, "after_challenge": {"nonce": "n-2", "issued_at": "2026-11-02T10:04:00+00:00"}},
                         evidence["telemetry_source"])
        self.assertEqual(("model-a.service", "system"), (evidence["service_unit"], evidence["service_scope"]))
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": evidence["telemetry"]["latency_ms"], "swap_delta_bytes": 0}, evidence["telemetry"])
        self.assertIn("unit memory group", evidence["telemetry_detail"]["caveat"])
        self.assertEqual(["before", "after"], [name for name, _ in remote.calls])
        before_arguments, after_arguments = remote.calls[0][1], remote.calls[1][1]
        self.assertEqual((MACHINE, SERVICE, ENDPOINT), (before_arguments["machine_id"], before_arguments["service"], before_arguments["endpoint_id"]))
        self.assertEqual("example-provider/example-model", before_arguments["model_identity"])
        self.assertLessEqual(before_arguments["run_start"], after_arguments["last_case_end"])
        self.assertTrue(self.http_calls, "the cases did run")

    def test_each_kind_of_change_in_the_remote_window_is_never_a_pass(self) -> None:
        late = {"received": "2026-11-02T10:05:00+00:00", "challenge": {"nonce": "n-2", "issued_at": "2026-11-02T10:04:00+00:00"}}
        for label, change, phrase in (("restarts", {"restarts": 1}, "model-server restarts"), ("process", {"pid": 999}, "model-server restarts"), ("boot", {"boot": "boot-b"}, "model-server restarts"),
                                      ("oom", {"oom": 2}, "out-of-memory"), ("swap", {"swap_out": 500 + 268435457}, "swap-out")):
            with self.subTest(label):
                self.setUp()
                status, summary = self.go(FakeRemote(after=shot(**late, **change)))
                self.assertEqual((1, "FAIL"), (status, summary["result"]))
                self.assertIsNone(summary["records"]["pass"])
                self.assertIn(phrase, " ".join(summary["roles"]["failed"].values()))
                self.assertIn("no PASS record was written", " ".join(summary["notes"]))
                self.assertEqual(0, self.activation_events())

    def test_a_boot_change_leaves_oom_and_swap_unknown_never_zero(self) -> None:
        telemetry, _ = derive_remote_telemetry(shot(), shot(boot="boot-b"), 5)
        self.assertEqual((None, None, 1), (telemetry["oom"], telemetry["swap_delta_bytes"], telemetry["restart_count"]))

    def test_no_report_after_the_last_case_is_unknown_and_never_a_pass(self) -> None:
        status, summary = self.go(FakeRemote(after=None, problem="the machine has not yet sent a report that answers a challenge the controller issued after the last case ended"))
        self.assertEqual((1, "FAIL"), (status, summary["result"]))
        self.assertIsNone(summary["records"]["pass"])
        self.assertIn("has not yet sent a report that answers a challenge", " ".join(summary["notes"]))
        evidence = self.evidence(summary)
        telemetry = evidence["telemetry"]
        self.assertEqual((None, None, None), (telemetry["oom"], telemetry["restart_count"], telemetry["swap_delta_bytes"]))
        self.assertIsNotNone(telemetry["latency_ms"])
        self.assertTrue(evidence["telemetry_violations"])
        self.assertIsNone(evidence["telemetry_source"]["after_received_at"])
        self.assertIsNone(evidence["telemetry_source"]["after_challenge"])

    def test_a_changed_grant_is_never_a_pass(self) -> None:
        status, summary = self.go(FakeRemote(after=shot(received="2026-11-02T10:05:00+00:00", grant="grant-2")))
        self.assertEqual((1, "FAIL"), (status, summary["result"]))
        self.assertIsNone(summary["records"]["pass"])
        self.assertIn("the telemetry grant changed during the run", self.evidence(summary)["telemetry_violations"])
        self.assertIn("the telemetry grant changed during the run", " ".join(summary["roles"]["failed"].values()))

    def test_a_refusal_before_the_run_starts_no_case_and_no_http_call(self) -> None:
        refusal = run.refusal("RESTART_TELEMETRY_UNKNOWN", "Restart telemetry from machine 'example-machine' is unknown: the machine has no telemetry grant.", "a run is not valid without it.", "grant one.")
        remote = FakeRemote(refuse_before=refusal)
        with self.assertRaises(run.QualificationRefusal) as caught:
            self.go(remote)
        self.assertEqual("RESTART_TELEMETRY_UNKNOWN", caught.exception.code)
        self.assertEqual([], self.http_calls)
        self.assertEqual(["before"], [name for name, _ in remote.calls])
        self.assertFalse((self.root / ".runtime" / "qualification").exists())

    def test_half_given_flags_and_flags_with_a_unit_are_refused_in_plain_words(self) -> None:
        self.import_fleet()
        for label, request in (("machine only", {"service_unit": None, "telemetry_machine": MACHINE}), ("service only", {"service_unit": None, "machine_service": SERVICE}),
                               ("flags and unit", {**SOURCE, "service_unit": "model-server.service"}),
                               ("bad machine", {"service_unit": None, "telemetry_machine": "Bad Machine", "machine_service": SERVICE}),
                               ("bad service", {"service_unit": None, "telemetry_machine": MACHINE, "machine_service": "model a"})):
            with self.subTest(label):
                with self.assertRaises(run.QualificationRefusal) as caught:
                    run.preflight(self.request(**request), self.seams(remote_telemetry=lambda settings: FakeRemote()))
                self.assertEqual("RESTART_TELEMETRY_UNKNOWN", caught.exception.code)
                self.assertIn("telemetry", str(caught.exception).lower())
                self.assertIn("Next:", str(caught.exception))

    def test_a_configured_machine_source_is_picked_without_flags_and_the_unit_flag_wins_over_it(self) -> None:
        self.write_config(lambda body: body.update(qualification_service_units={ENDPOINT: {"machine": MACHINE, "service": SERVICE}}))
        self.import_fleet()
        remote = FakeRemote()
        pre = run.preflight(self.request(service_unit=None), self.seams(remote_telemetry=lambda settings: remote))
        self.assertEqual((MACHINE, SERVICE, "", remote), (pre.telemetry_machine, pre.machine_service, pre.service_unit, pre.remote))
        local = run.preflight(self.request(), self.seams(remote_telemetry=lambda settings: remote))
        self.assertEqual(("", "", "model-server.service", None), (local.telemetry_machine, local.machine_service, local.service_unit, local.remote))

    def test_nothing_given_and_nothing_configured_is_the_unchanged_missing_unit_refusal(self) -> None:
        self.import_fleet()
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.preflight(self.request(service_unit=None), self.seams(remote_telemetry=lambda settings: FakeRemote()))
        self.assertIn("Restart telemetry unknown; a qualification with unknown telemetry is never valid, so the run was not started.", str(caught.exception))
        self.assertIn("--service-unit", str(caught.exception))

    def test_the_production_reader_is_the_read_only_controller_database(self) -> None:
        self.import_fleet()
        pre = run.preflight(self.request(service_unit=None, **SOURCE), self.seams())
        self.assertIsInstance(pre.remote, run.RemoteTelemetry)
        import sqlite3
        with pre.remote._read() as connection:
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("CREATE TABLE should_not_exist(x)")

    def test_a_model_server_that_does_not_answer_names_the_machine_service_not_a_local_command(self) -> None:
        self.import_fleet()
        pre = run.preflight(self.request(service_unit=None, **SOURCE), self.seams(remote_telemetry=lambda settings: FakeRemote()))
        def refuse(method, url, body, timeout):
            raise ConnectionRefusedError("no")
        case = {"id": "C1", "details": {}}
        seams = self.seams(http=refuse, endpoint_wait_seconds=0.0)
        with self.assertRaises(run.EndpointNotAnswering) as caught:
            run._http_waiting(pre, seams, case, "GET", "http://127.0.0.1:1/v1/models", None, 1.0)
        self.assertIn(MACHINE, str(caught.exception))
        self.assertNotIn("systemctl", str(caught.exception))
