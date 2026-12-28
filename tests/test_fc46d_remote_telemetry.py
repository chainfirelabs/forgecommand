"""FC-46d: the controller's reader of a remote machine's telemetry (remote_telemetry.RemoteTelemetry, derive_remote_telemetry) and its configuration binding.

* A reading is valid only with a machine that is quarantined or approved, an open unexpired grant for the same endpoint, a readable report that lists the service with its restart count and whose
  endpoint serves the model, and a boot id with all three counters; anything else is a RESTART_TELEMETRY_UNKNOWN refusal.
* Steady counters give a clean record; a restart, a process change, a reboot, an out-of-memory kill or swap growth above the bound each violate; a counter that went down is unknown.
* The reading before a run is at most 90 s old or waited for; the reading after it must echo a challenge issued after the last case ended.
* qualification_service_units accepts the machine form exactly, and the local form keeps working.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from forgecommand.config import LocalUnitSource, MachineServiceSource, Settings
from forgecommand.errors import ConfigurationError
from forgecommand.machine_ca import fingerprint_of
from forgecommand.qualification_run import QualificationRefusal, telemetry_violations
from forgecommand.remote_telemetry import CODE, RemoteTelemetry, derive_remote_telemetry
from forgecommand.worker_service import WorkerService
from tests.worker_world import AuthorityWorld, good_report

REPO = Path(__file__).resolve().parents[1]
MACHINE, SERVICE, ENDPOINT, MODEL = "example-machine", "model-a", "local-model", "example-provider/example-model"
GRANT = {"endpoint_id": ENDPOINT, "actor": "admin", "admin": True, "reason": "read its memory pressure while qualifying a model"}
POLICY = {"max_restarts": 0, "max_latency_ms": 60000, "max_swap_delta_bytes": 1000}


def report(*, restarts=0, pid=100, since="Mon 2026-11-02 10:00:00 UTC", boot="boot-a", oom=0, swap_used=10, swap_out=500, active="active", challenge=None, service_endpoint=ENDPOINT,
           drop_service_field=None, drop_telemetry=None, services=True, extra_services=(), extra_endpoints=(), container=None, own=True) -> dict:
    entry = {"name": SERVICE, "unit": "model-a.service", "scope": "system", "endpoint": service_endpoint, "active": active, "main_pid": pid, "since": since, "restarts": restarts}
    if own:     # FC-49r4c: the worker's reading of the model server's OWN memory; here it mirrors the machine numbers so each test's counters are the ones that judge (own=False: a worker too old to send it)
        entry.update(memory_source="container" if container is not None else "unit", memory_generation="0123456789abcdef", unit_swap_out_bytes=swap_out, unit_oom_kills=oom)
    if container is not None:
        entry["container"] = container
    if drop_service_field:
        del entry[drop_service_field]
    telemetry = {"boot_id": boot, "oom_kill": oom, "swap_used_bytes": swap_used, "swap_out_bytes": swap_out, "could_not_read": []}
    if challenge:
        telemetry["challenge"] = challenge
    if drop_telemetry:
        del telemetry[drop_telemetry]
    body = good_report(services=([entry] if services else []) + list(extra_services))
    body["facts"]["telemetry"] = telemetry
    body["endpoints"] = body["endpoints"] + list(extra_endpoints)
    return body


class World(AuthorityWorld):
    def setUp(self) -> None:
        super().setUp()
        self.answer, _ = self.enroll(MACHINE)
        self.who = self.enrollment.authenticate(fingerprint_of(self.answer["certificate_pem"]))
        self.service = WorkerService(self.db, self.enrollment, self.state / "runtime", clock=lambda: self.now)
        self.enrollment.grant_telemetry(MACHINE, **GRANT)
        self.hook = None
        self.sleeps = 0
        self.reader = RemoteTelemetry(lambda: self.db.transaction(immediate=False), clock=lambda: self.now, sleep=self.sleep)

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        self.now += timedelta(seconds=seconds)
        if self.hook is not None:
            self.hook()

    def send(self, **changes) -> None:
        self.enrollment.record_report(MACHINE, report(**changes))

    def challenge(self) -> str:
        nonce = self.enrollment.issue_telemetry_challenge(MACHINE)
        self.assertIsNotNone(nonce)
        return nonce

    def read(self, **changes):
        return self.reader.snapshot(machine_id=MACHINE, service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL, **changes)

    def expect_unknown(self, words: str, **changes) -> None:
        with self.assertRaises(QualificationRefusal) as caught:
            self.read(**changes)
        self.assertEqual(CODE, caught.exception.code)
        self.assertIn(words, str(caught.exception))

    def window(self, **after) -> tuple[dict, dict]:
        self.send()
        before = self.read()
        self.advance(seconds=60)
        self.send(**after)
        return derive_remote_telemetry(before, self.read(), 1200)


class DerivedTests(World):
    def test_steady_counters_are_clean_and_valid(self) -> None:
        telemetry, detail = self.window()
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": 1200, "swap_delta_bytes": 0}, telemetry)
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        self.assertIn("unit memory group", detail["caveat"])
        self.assertIn("wider", detail["caveat"])

    def test_the_reading_maps_to_the_local_shape(self) -> None:
        self.send(restarts=3, pid=42, swap_out=77)
        shot = self.read()
        self.assertEqual({"ActiveState": "active", "NRestarts": 3, "MainPID": 42, "ActiveEnterTimestamp": "Mon 2026-11-02 10:00:00 UTC"}, shot["unit"])
        self.assertEqual((0, 10, 77, "boot-a"), (shot["oom_kill"], shot["swap_used_bytes"], shot["swap_out_bytes"], shot["boot_id"]))
        self.assertEqual({"unit": "model-a.service", "scope": "system"}, shot["service"])
        self.assertEqual(self.db.query("SELECT grant_id FROM machine_telemetry_grants")[0][0], shot["grant_id"])
        self.assertNotIn("challenge", shot)

    def test_a_matching_challenge_is_carried_and_an_unknown_one_is_not(self) -> None:
        nonce = self.challenge()
        self.send(challenge=nonce)
        shot = self.read()
        self.assertEqual(nonce, shot["challenge"]["nonce"])
        self.assertIn("issued_at", shot["challenge"])
        self.send(challenge="f" * 64)
        self.assertNotIn("challenge", self.read())

    def test_each_kind_of_change_is_a_violation(self) -> None:
        for name, changes, words in (("restarts", {"restarts": 1}, "model-server restarts was 1"), ("pid", {"pid": 101}, "model-server restarts was 1"), ("start time", {"since": "later"}, "model-server restarts was 1"),
                                     ("not active", {"active": "failed"}, "model-server restarts was 1"), ("boot", {"boot": "boot-b"}, "out-of-memory counter could not be read"),
                                     ("oom", {"oom": 1}, "out-of-memory kill"), ("swap", {"swap_out": 500 + 1001}, "own swap-out (its own memory group) was 1001 bytes")):
            with self.subTest(name):
                telemetry, _ = self.window(**changes)
                self.assertTrue(any(words in reason for reason in telemetry_violations(telemetry, POLICY)), telemetry_violations(telemetry, POLICY))
                self.advance(seconds=60)

    def test_a_reboot_is_a_restart_with_oom_and_swap_unknown(self) -> None:
        telemetry, _ = self.window(boot="boot-b")
        self.assertEqual((1, None, None), (telemetry["restart_count"], telemetry["oom"], telemetry["swap_delta_bytes"]))

    def test_swap_growth_within_the_bound_is_valid(self) -> None:
        telemetry, _ = self.window(swap_out=500 + 1000, swap_used=99999)
        self.assertEqual(1000, telemetry["swap_delta_bytes"])
        self.assertEqual([], telemetry_violations(telemetry, POLICY))

    def test_a_counter_that_went_down_is_unknown_never_zero(self) -> None:
        self.send(restarts=4, oom=5, swap_out=900)
        before = self.read()
        self.advance(seconds=60)
        self.send(restarts=1, oom=2, swap_out=100)
        telemetry, detail = derive_remote_telemetry(before, self.read(), 10)
        self.assertEqual((None, None, None), (telemetry["restart_count"], telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertEqual(5, len(detail["notes"]))       # the restart count, the server's own oom and swap-out, and (context) the machine's oom and swap-out
        self.assertEqual(3, len([r for r in telemetry_violations(telemetry, POLICY) if "could not" in r]))

    def test_a_missing_boot_id_in_either_reading_is_a_restart(self) -> None:
        self.send()
        good = self.read()
        for before, after in (({k: v for k, v in good.items() if k != "boot_id"}, good), (good, {k: v for k, v in good.items() if k != "boot_id"})):
            telemetry, _ = derive_remote_telemetry(before, after, 5)
            self.assertEqual((1, None, None), (telemetry["restart_count"], telemetry["oom"], telemetry["swap_delta_bytes"]))


class ContainerTests(World):
    def box(self, count=0, oom=False) -> dict:
        return {"name": "box-a", "restart_count": count, "oom_killed": oom}

    def test_container_restarts_are_counted_and_a_steady_container_is_clean(self) -> None:
        self.send(container=self.box(2))
        before = self.read()
        self.assertEqual((2, False), (before["unit"]["ContainerRestartCount"], before["unit"]["ContainerOOMKilled"]))
        self.advance(seconds=60)
        self.send(container=self.box(2))
        telemetry, detail = derive_remote_telemetry(before, self.read(), 5)
        self.assertEqual((0, False, []), (telemetry["restart_count"], telemetry["oom"], detail["notes"]))
        self.advance(seconds=60)
        self.send(container=self.box(4))
        telemetry, detail = derive_remote_telemetry(before, self.read(), 5)
        self.assertEqual(2, telemetry["restart_count"])
        self.assertEqual(1, len(detail["notes"]))

    def test_a_container_out_of_memory_kill_is_counted_only_when_new(self) -> None:
        self.send(container=self.box(0))
        before = self.read()
        self.advance(seconds=60)
        self.send(container=self.box(1, True))
        telemetry, _ = derive_remote_telemetry(before, self.read(), 5)
        self.assertEqual((1, True), (telemetry["restart_count"], telemetry["oom"]))
        self.advance(seconds=60)
        self.send(container=self.box(3, True))
        already = self.read()
        self.advance(seconds=60)
        self.send(container=self.box(3, True))
        telemetry, _ = derive_remote_telemetry(already, self.read(), 5)
        self.assertEqual((0, False), (telemetry["restart_count"], telemetry["oom"]))
        self.advance(seconds=60)
        self.send(container=self.box(4, True))
        telemetry, _ = derive_remote_telemetry(already, self.read(), 5)
        self.assertEqual((1, True), (telemetry["restart_count"], telemetry["oom"]))

    def test_a_lower_container_count_is_noted_and_changes_nothing(self) -> None:
        self.send(container=self.box(5))
        before = self.read()
        self.advance(seconds=60)
        self.send(container=self.box(1))
        telemetry, detail = derive_remote_telemetry(before, self.read(), 5)
        self.assertEqual(0, telemetry["restart_count"])
        self.assertTrue(any("container's restart count is lower" in note for note in detail["notes"]))

    def test_a_missing_or_invalid_container_value_fails_closed(self) -> None:
        for name, bad in (("not a dict", 3), ("no count", {"oom_killed": False}), ("no oom", {"restart_count": 1}), ("negative", {"restart_count": -1, "oom_killed": False}),
                          ("bool count", {"restart_count": True, "oom_killed": False}), ("oom not bool", {"restart_count": 1, "oom_killed": 0}), ("empty", {})):
            with self.subTest(name):
                self.send(container=self.box())      # (the report schema already refuses these; this is the stored evidence being tampered with or damaged)
                with self.db.transaction() as connection:
                    services = json.loads(connection.execute("SELECT services_json FROM machine_identities WHERE machine_id=?", (MACHINE,)).fetchone()[0])
                    services[0]["container"] = bad
                    connection.execute("UPDATE machine_identities SET services_json=? WHERE machine_id=?", (json.dumps(services), MACHINE))
                self.expect_unknown("container behind")

    def test_entries_without_a_container_are_unchanged(self) -> None:
        self.send()
        shot = self.read()
        self.assertEqual({"ActiveState", "NRestarts", "MainPID", "ActiveEnterTimestamp"}, set(shot["unit"]))
        telemetry, detail = self.window()
        self.assertEqual({"oom": False, "restart_count": 0, "latency_ms": 1200, "swap_delta_bytes": 0}, telemetry)
        self.assertEqual([], detail["notes"])

    def test_a_container_on_one_side_only_is_noted_not_compared(self) -> None:
        for first, second in ((None, self.box(9, True)), (self.box(0), None)):
            self.send(container=first)
            before = self.read()
            self.advance(seconds=60)
            self.send(container=second)
            telemetry, detail = derive_remote_telemetry(before, self.read(), 5)
            self.assertEqual((0, None), (telemetry["restart_count"], telemetry["oom"]))        # FC-49r4c: the memory source (unit, then container) differs across the window, so oom and swap are unknown
            self.assertTrue(any("appeared or disappeared" in note for note in detail["notes"]))
            self.assertTrue(any("differs between the two readings" in note for note in detail["notes"]))
            self.advance(seconds=60)


class RefusalTests(World):
    def test_no_grant(self) -> None:
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.send()
        self.expect_unknown("no telemetry grant")

    def test_an_expired_grant(self) -> None:
        self.send()
        self.advance(days=100)
        self.send()
        self.expect_unknown("has run out")

    def test_a_grant_for_another_endpoint(self) -> None:
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.enrollment.grant_telemetry(MACHINE, **{**GRANT, "endpoint_id": "another-endpoint"})
        self.send()
        self.expect_unknown("different endpoint")

    def test_a_refused_machine(self) -> None:
        self.send()
        self.enrollment.refuse(MACHINE, actor="admin", reason="not wanted")
        self.expect_unknown("refused")

    def test_an_unknown_machine(self) -> None:
        with self.assertRaises(QualificationRefusal) as caught:
            self.reader.snapshot(machine_id="nobody", service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL)
        self.assertEqual(CODE, caught.exception.code)

    def test_a_machine_that_never_reported_after_the_grant_has_no_services(self) -> None:
        self.send(services=False)
        self.expect_unknown("does not list a service")

    def test_the_service_is_not_listed(self) -> None:
        self.send(services=False, extra_services=[{"name": "other", "unit": "other.service", "scope": "system", "endpoint": ENDPOINT, "active": "active", "restarts": 0}])
        self.expect_unknown("does not list a service")

    def test_restarts_absent(self) -> None:
        self.send(drop_service_field="restarts")
        self.expect_unknown("how often")

    def test_each_counter_must_be_present_and_a_number(self) -> None:
        for name, words in (("swap_out_bytes", "swap_out_bytes"), ("swap_used_bytes", "swap_used_bytes"), ("oom_kill", "oom_kill"), ("boot_id", "boot id")):
            with self.subTest(name):
                self.send(drop_telemetry=name)
                self.expect_unknown(words)

    def test_a_boolean_is_not_a_number(self) -> None:
        self.send()      # (the report schema already refuses a boolean; this is the stored evidence being tampered with or damaged)
        with self.db.transaction() as connection:
            facts = json.loads(connection.execute("SELECT facts_json FROM machine_identities WHERE machine_id=?", (MACHINE,)).fetchone()[0])
            facts["telemetry"]["oom_kill"] = True
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps(facts), MACHINE))
        self.expect_unknown("oom_kill")

    def test_a_service_that_serves_another_model_does_not_satisfy_it(self) -> None:
        other = {"name": "second", "model_identity": "example-provider/another-model", "served_model_id": "another", "healthy": True, "context_capacity": 1024}
        self.send(service_endpoint="second", extra_endpoints=[other])
        self.expect_unknown("does not serve this model")

    def test_a_service_naming_an_endpoint_the_report_does_not_list(self) -> None:
        self.send(service_endpoint="missing-endpoint")
        self.expect_unknown("does not serve this model")

    def test_a_report_from_the_future(self) -> None:
        self.send()
        self.now -= timedelta(minutes=10)
        self.expect_unknown("in the future")


class WindowTests(World):
    def test_a_fresh_report_is_taken_at_once(self) -> None:
        self.send()
        shot = self.reader.before_snapshot(machine_id=MACHINE, service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL, run_start=self.now + timedelta(seconds=30))
        self.assertEqual(0, self.sleeps)
        self.assertEqual(0, shot["unit"]["NRestarts"])

    def test_a_stale_report_waits_and_then_refuses(self) -> None:
        self.send()
        self.advance(seconds=200)
        with self.assertRaises(QualificationRefusal) as caught:
            self.reader.before_snapshot(machine_id=MACHINE, service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL, run_start=self.now)
        self.assertEqual(CODE, caught.exception.code)
        self.assertIn("before the run started", str(caught.exception))
        self.assertEqual(30, self.sleeps)      # 150 s in 5 s polls

    def test_a_fresh_report_that_arrives_in_the_wait_is_taken(self) -> None:
        self.send()
        self.advance(seconds=200)
        start = self.now

        def arrive() -> None:
            if self.now >= start + timedelta(seconds=20):
                self.send(restarts=2)
                self.hook = None
        self.hook = arrive
        shot = self.reader.before_snapshot(machine_id=MACHINE, service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL, run_start=start)
        self.assertEqual(2, shot["unit"]["NRestarts"])
        self.assertEqual(4, self.sleeps)

    def test_a_report_ninety_seconds_old_is_still_taken(self) -> None:
        self.send()
        self.advance(seconds=90)
        self.reader.before_snapshot(machine_id=MACHINE, service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL, run_start=self.now)
        self.assertEqual(0, self.sleeps)

    def test_a_problem_with_the_report_is_not_waited_for(self) -> None:
        self.send(drop_service_field="restarts")
        with self.assertRaises(QualificationRefusal):
            self.reader.before_snapshot(machine_id=MACHINE, service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL, run_start=self.now)
        self.assertEqual(0, self.sleeps)

    def after(self, last_case_end):
        return self.reader.after_snapshot(machine_id=MACHINE, service=SERVICE, endpoint_id=ENDPOINT, model_identity=MODEL, last_case_end=last_case_end)

    def test_a_challenge_issued_before_the_last_case_ended_is_not_accepted_even_if_received_after(self) -> None:
        nonce = self.challenge()
        self.advance(seconds=10)
        end = self.now
        self.advance(seconds=5)
        self.send(challenge=nonce)      # received after the case ended, but the challenge it answers is older
        self.assertIsNone(self.after(end))
        self.assertEqual(30, self.sleeps)
        self.assertIn("challenge", self.reader.last_problem)

    def test_a_challenge_issued_in_the_same_second_as_the_end_is_not_after_it(self) -> None:
        end = self.now
        nonce = self.challenge()
        self.send(challenge=nonce)
        self.assertIsNone(self.after(end))

    def test_no_report_at_all_gives_none(self) -> None:
        self.send()
        self.assertIsNone(self.after(self.now))

    def test_a_report_answering_a_later_challenge_is_taken(self) -> None:
        end = self.now
        self.advance(seconds=30)

        def arrive() -> None:
            self.send(challenge=self.challenge(), restarts=1)
            self.hook = None
        self.hook = arrive
        shot = self.after(end)
        self.assertEqual(1, shot["unit"]["NRestarts"])
        self.assertEqual(1, self.sleeps)


class ConfigurationTests(unittest.TestCase):
    def settings(self, units) -> Settings:
        body = json.loads((REPO / "examples" / "config" / "controller.json").read_text())
        body.update(omp_executable="/opt/test/bin/omp", omp_configuration_root="/opt/test/omp-config")
        if units is not None:
            body["qualification_service_units"] = units
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "config").mkdir()
        (root / "config" / "controller.json").write_text(json.dumps(body), encoding="utf-8")
        return Settings.from_root(root)

    def test_the_machine_form_is_read_and_the_local_form_still_is(self) -> None:
        settings = self.settings({"local-primary": {"machine": "example-machine", "service": "model-a"}, "local-small": {"unit": "model-server.service", "system": True}})
        self.assertEqual(MachineServiceSource("example-machine", "model-a"), settings.telemetry_source("local-primary"))
        self.assertEqual(LocalUnitSource("model-server.service", True), settings.telemetry_source("local-small"))
        self.assertIsNone(settings.telemetry_source("local-large"))
        self.assertIsNone(settings.service_unit("local-primary"), "a machine form has no local unit")
        self.assertEqual(("model-server.service", True), settings.service_unit("local-small"))
        self.assertEqual((("local-small", "model-server.service", True),), settings.qualification_service_units)

    def test_nothing_configured_means_no_source(self) -> None:
        self.assertIsNone(self.settings(None).telemetry_source("local-primary"))

    def test_mixed_extra_or_malformed_keys_are_refused_with_an_example(self) -> None:
        for bad in ({"machine": "example-machine", "service": "model-a", "unit": "a.service"}, {"machine": "example-machine"}, {"machine": "example-machine", "service": "model-a", "system": True},
                    {"machine": "Bad Machine", "service": "model-a"}, {"machine": "example-machine", "service": "model a"}, {"machine": 3, "service": "model-a"}, {"service": "model-a"}):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigurationError) as caught:
                    self.settings({"local-primary": bad})
                self.assertIn('{"machine": "example-machine", "service": "model-a"}', str(caught.exception))

    def test_an_unknown_endpoint_is_refused_in_the_machine_form_too(self) -> None:
        with self.assertRaises(ConfigurationError):
            self.settings({"nothing": {"machine": "example-machine", "service": "model-a"}})


if __name__ == "__main__":
    unittest.main()
