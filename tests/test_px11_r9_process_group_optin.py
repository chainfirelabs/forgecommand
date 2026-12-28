"""PX-R9 S1 (ECO-D-148), S7 and ECO-D-157, controller side: the per-worker Admin opt-in to run on process-group identity, the worker's remediation words shown unchanged, and the
runtime stop guard shown as Preview, off by default.

Contract: forgecommand-temp/results/px11-r9-contract.md (v2, frozen) S1.1, S1.3, S7 and the ECO-D-157 amendment.  The opt-in lives in the audit trail only (no schema migration); the latest
valid row wins; missing, stale, expired, ambiguous or a mismatched identity is NOT opted in.  It never changes qualification evidence or the approval.
"""
from __future__ import annotations

import json
import shutil
import unittest
from unittest import mock

from forgecommand import process_group_optin
from forgecommand.machine_ca import fingerprint_of
from forgecommand.process_group_optin import GRANTED, PREVIEW_OFF_WORDS, REVOKED, UNQUALIFIED_WORDS, ProcessGroupOptIns
from forgecommand.project_cache import ProjectCache
from forgecommand.retained_release import guard_off, refusal_for
from forgecommand.service_restart import ServiceCommands
from forgecommand.timeline import _EVENTS as EVENT_DESCRIPTIONS
from forgecommand.worker_protocol import ProtocolError, validate
from forgecommand.worker_service import WorkerService
from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_machine_admin import MachineWorld
from tests.test_machine_pages import MACHINES_NODE
from tests.worker_world import good_report

MACHINE = "example-machine"
SET, REVOKE = "admin.machines.set_process_group_optin", "admin.machines.revoke_process_group_optin"
# The worker's exact S7 texts (contract v2 table; Lane B worker/job_group.py).  The controller keeps no copy: these are only test data.
NO_JOB_CGROUP = "run `forgecommand-worker setup` again on this machine, which installs the worker's unit with delegation"
NO_NAMESPACE = ("`forgecommand-worker setup` cannot fix this: the sandbox on this machine does not allow a cgroup namespace for the worker. Run the worker where it does, or have an "
                "administrator allow this worker to run on process-group identity from the Admin page (the worker then stays unqualified)")
GUARD_OFF_WORDS = "Preview: the runtime stop guard is OFF on this worker; no stop guarantee and no qualification evidence."
GUARD_OFF = {"version": 1, "state": "ok", "words": GUARD_OFF_WORDS, "signal_bound": {"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}}


def fallback(reason: str = "no_cgroup_namespace", optin: dict | None = None) -> dict:
    body: dict = {"version": 1, "state": "ok", "words": "The space guard is clear.",
                  "signal_bound": {"qualified": False, "reason": reason, "cpus": 4, "memory_bytes": 8 << 30, "remediation": NO_NAMESPACE if reason == "no_cgroup_namespace" else NO_JOB_CGROUP}}
    if optin is not None:
        body["process_group_optin"] = optin
    return body


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SchemaTests(unittest.TestCase):
    def test_the_additive_fields_are_accepted_and_strict(self) -> None:
        validate("spaceGuardReport", fallback(optin={"state": "active", "revision": 3, "qualified": False}))
        validate("spaceGuardReport", fallback(optin={"state": "none", "revision": None, "qualified": False}))
        validate("spaceGuardReport", {**GUARD_OFF, "signal_bound": {**GUARD_OFF["signal_bound"], "remediation": None}})
        validate("report", {**good_report(), "space_guard": fallback(optin={"state": "expired", "revision": 1, "qualified": False}),
                            "command_results": [{"command_id": 5, "command": "restart-service", "outcome": "restarted", "detail": "ok"},
                                                {"command_id": 5, "command": "release-retained-folder", "outcome": "refused", "detail": "no"}, {"command_id": 6, "outcome": "failed", "detail": "x"}]})
        for broken in ({"state": "active", "revision": 3, "qualified": True}, {"state": "on", "revision": 3, "qualified": False}, {"state": "active", "revision": 0, "qualified": False},
                       {"state": "active", "revision": 3}, {"state": "active", "revision": 3, "qualified": False, "extra": 1}):
            with self.subTest(broken=broken), self.assertRaises(ProtocolError):
                validate("spaceGuardReport", fallback(optin=broken))
        with self.assertRaises(ProtocolError):
            validate("spaceGuardReport", {**GUARD_OFF, "signal_bound": {**GUARD_OFF["signal_bound"], "remediation": "x" * 301}})
        with self.assertRaises(ProtocolError):
            validate("report", {**good_report(), "command_results": [{"command_id": 5, "command": "x" * 61, "outcome": "restarted", "detail": "ok"}]})

    def test_the_events_are_in_the_timeline(self) -> None:
        self.assertIn(GRANTED, EVENT_DESCRIPTIONS)
        self.assertIn(REVOKED, EVENT_DESCRIPTIONS)


class GuardOffTests(unittest.TestCase):
    """ECO-D-157 ruling 3: the one guard-off test, and a guard-off worker is never offered a retained-folder release."""

    def test_guard_off_is_the_words_or_an_unqualified_limits_unknown(self) -> None:
        self.assertTrue(guard_off(GUARD_OFF))
        self.assertTrue(guard_off({"version": 1, "state": "ok", "words": "the guard is OFF"}))
        self.assertTrue(guard_off({"version": 1, "state": "ok", "words": "", "signal_bound": GUARD_OFF["signal_bound"]}))
        for on in (None, {}, fallback(), {"version": 1, "state": "ok", "words": "clear", "signal_bound": {"qualified": True, "reason": None, "cpus": 2, "memory_bytes": 4 << 30}}):
            self.assertFalse(guard_off(on), on)

    def test_a_release_is_refused_for_a_guard_off_worker(self) -> None:
        folder = {"job_id": "job-7f3a", "retention_id": "a" * 32, "retained_at": 1, "reason": "x", "group": "none", "releasable": True}
        self.assertIn("stop guard is off", refusal_for({**GUARD_OFF, "retained": [folder], "retained_count": 1, "retained_contract": 2}, "job-7f3a", "a" * 32) or "")
        self.assertIsNone(refusal_for({"version": 1, "state": "ok", "words": "clear", "retained": [folder], "retained_count": 1, "retained_contract": 2}, "job-7f3a", "a" * 32))


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class OptInWorld(MachineWorld):
    def setUp(self) -> None:
        super().setUp()
        # P12-F1 (ECO-D-168): the controller never grants in this release; these tests exercise the grant machinery, so the test-only seam is turned on here and nowhere else.
        seam = mock.patch.object(process_group_optin, "GRANT_AVAILABLE", True)
        seam.start()
        self.addCleanup(seam.stop)
        self.identity = self.enrolled(MACHINE)
        self.cache = ProjectCache(self.db, self.controller.settings.runtime_dir)
        self.controller.project_cache = self.cache
        self.worker_service = WorkerService(self.db, self.controller.enrollment, self.controller.settings.runtime_dir, commands=ServiceCommands(self.db), project_cache=self.cache)
        self.optins = ProcessGroupOptIns(self.db)

    def session(self) -> dict:
        return self.controller.enrollment.authenticate(fingerprint_of(self.identity.certificate_path.read_text()))

    def report(self, guard: dict | None = None) -> dict:
        return self.worker_service.report(self.session(), {**good_report(), "space_guard": guard if guard is not None else fallback()})

    def rows(self, *events: str) -> list:
        return self.db.query(f"SELECT * FROM audit_events WHERE event_type IN ({','.join('?' * len(events))}) ORDER BY audit_id", events)

    def card(self) -> dict:
        return self.overview("alex-phone")[1]["machines"]["machines"][0]

    def key(self) -> str:
        return "sha256:" + self.db.query("SELECT public_key_sha256 FROM machine_certificates WHERE machine_id=? AND state='CURRENT'", (MACHINE,))[0][0]

    def forge(self, event: str, wire: dict, uuid: str | None = None) -> None:
        """An opt-in row written outside the intent (as a replayed or tampered row would be), to test the fail-closed reading."""
        enrollment = uuid or self.db.query("SELECT enrollment_uuid FROM machine_identities WHERE machine_id=?", (MACHINE,))[0][0]
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="test", event_type=event, controller_version="t", policy_version="t", reason="t",
                          details={"machine_id": MACHINE, "enrollment_uuid": enrollment, "reason": "", "wire": wire}, correlation={"machine_id": MACHINE, "outcome_class": "SUCCEEDED"})


class IntentTests(OptInWorld):
    def test_a_grant_is_previewed_audited_bound_to_the_identity_and_sent_in_every_answer(self) -> None:
        self.assertIsNone(self.report()["process_group_optin"], "no opt-in: the member is there and null")
        self.assertIsNone(self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"])
        status, shown = self.preview("alex-phone", SET, MACHINE, {})
        self.assertEqual(200, status, shown)
        self.assertIsNone(shown["preview"]["blocked"])
        self.assertIn(UNQUALIFIED_WORDS, shown["preview"]["warnings"])
        self.assertEqual([], self.rows(GRANTED, REVOKED), "a preview writes nothing")
        self.assertEqual(403, self.preview("team-phone", SET, MACHINE, {})[0], "administrators only")
        body = self.must("alex-phone", SET, MACHINE, {"reason": "sandbox cannot take a cgroup namespace"})
        self.assertEqual((1, "granted"), (body["result"]["revision"], body["result"]["state"]))
        audit = self.rows(GRANTED)
        self.assertEqual(1, len(audit))
        details = json.loads(audit[0]["details_json"])
        uuid = self.db.query("SELECT enrollment_uuid FROM machine_identities WHERE machine_id=?", (MACHINE,))[0][0]
        self.assertEqual(uuid, details["enrollment_uuid"])
        self.assertTrue(audit[0]["actor"].startswith("alex"), audit[0]["actor"])
        wire = self.report()["process_group_optin"]
        self.assertEqual({"version", "machine_id", "key_fingerprint", "revision", "state", "issued_at", "by"}, set(wire))
        self.assertEqual((1, MACHINE, self.key(), 1, "granted", audit[0]["actor"]), (wire["version"], wire["machine_id"], wire["key_fingerprint"], wire["revision"], wire["state"], wire["by"]))
        self.assertRegex(wire["key_fingerprint"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(wire, self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"], "the wait for work carries it too")
        self.assertEqual(wire, details["wire"])

    def test_a_revoke_is_always_a_revoked_revision_and_the_counter_never_repeats(self) -> None:
        self.must("alex-phone", SET, MACHINE, {})
        self.assertIsNotNone(self.preview("alex-phone", SET, MACHINE, {})[1]["preview"]["blocked"], "already granted")
        self.must("alex-phone", REVOKE, MACHINE, {"reason": "done"})
        wire = self.report()["process_group_optin"]
        self.assertEqual((2, "revoked"), (wire["revision"], wire["state"]), "a revoke is sent as a revoked revision, never as null")
        self.assertEqual(wire, self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"])
        self.assertIsNotNone(self.preview("alex-phone", REVOKE, MACHINE, {})[1]["preview"]["blocked"], "nothing to revoke")
        self.must("alex-phone", SET, MACHINE, {})
        self.assertEqual((3, "granted"), (self.report()["process_group_optin"]["revision"], self.report()["process_group_optin"]["state"]))
        self.assertEqual([1, 2, 3], [json.loads(row["details_json"])["wire"]["revision"] for row in self.rows(GRANTED, REVOKED)])

    def test_the_opt_in_never_changes_qualification_evidence_or_the_approval(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET qualification='PASSED',qualification_json=?,approval_json=? WHERE machine_id=?",
                               (json.dumps({"summary": "the test job passed"}), json.dumps({"trust_zone": "restricted", "concurrency": 1, "repositories": ["example/forgecommand"]}), MACHINE))
        before = dict(self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (MACHINE,))[0])
        detail_before = self.controller.enrollment.machine(MACHINE)
        self.must("alex-phone", SET, MACHINE, {})
        self.report(fallback(optin={"state": "active", "revision": 1, "qualified": False}))
        card = self.card()
        self.assertTrue(card["process_group_optin"]["in_effect"])
        self.must("alex-phone", REVOKE, MACHINE, {})
        after = dict(self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (MACHINE,))[0])
        for column in ("qualification", "qualification_json", "approval_json", "state"):
            self.assertEqual(before[column], after[column], column)
        detail_after = self.controller.enrollment.machine(MACHINE)
        self.assertEqual((detail_before["qualification_evidence"], detail_before["approval"]), (detail_after["qualification_evidence"], detail_after["approval"]))
        self.assertEqual({"summary": "the test job passed"}, card["qualification_evidence"])


class StateTests(OptInWorld):
    """Fail closed: each of missing, stale, expired, ambiguous and identity mismatch is NOT opted in."""

    def wire(self, revision: int, state: str, **change: object) -> dict:
        return {"version": 1, "machine_id": MACHINE, "key_fingerprint": self.key(), "revision": revision, "state": state, "issued_at": 1795610000, "by": "alex", **change}

    def test_missing(self) -> None:
        self.assertEqual("none", self.optins.state(MACHINE)["state"])
        self.assertFalse(self.optins.state(MACHINE)["opted_in"])
        self.must("alex-phone", SET, MACHINE, {})
        self.report()      # (the worker reports no opt-in object at all)
        shown = self.card()["process_group_optin"]
        self.assertEqual(("missing", False), (shown["state"], shown["in_effect"]))
        self.forge(GRANTED, {"version": 1, "machine_id": MACHINE})      # (an unreadable row is not an opt-in)
        self.assertEqual(1, self.optins.state(MACHINE)["unreadable"])

    def test_stale(self) -> None:
        self.forge(GRANTED, self.wire(1, "granted"))
        self.forge(REVOKED, self.wire(2, "revoked"))
        self.forge(GRANTED, self.wire(1, "granted", issued_at=1795620000))      # (a replayed older revision)
        view = self.optins.state(MACHINE)
        self.assertEqual(("revoked", False, 2, 1), (view["state"], view["opted_in"], view["revision"], view["stale"]))
        self.assertEqual("revoked", self.report()["process_group_optin"]["state"])
        self.forge(GRANTED, self.wire(3, "granted"))
        self.report(fallback(optin={"state": "active", "revision": 1, "qualified": False}))      # (the worker still holds an older revision)
        shown = self.card()["process_group_optin"]
        self.assertEqual(("stale", False), (shown["state"], shown["in_effect"]))
        self.assertEqual(4, self.optins.state(MACHINE)["next_revision"])

    def test_expired(self) -> None:
        self.must("alex-phone", SET, MACHINE, {})
        self.report(fallback(optin={"state": "expired", "revision": 1, "qualified": False}))
        shown = self.card()["process_group_optin"]
        self.assertEqual(("expired", False), (shown["state"], shown["in_effect"]))
        self.assertIn("expired on the worker", shown["words"])
        self.report(fallback(optin={"state": "active", "revision": 1, "qualified": False}))
        self.assertTrue(self.card()["process_group_optin"]["in_effect"], "active with the same revision is the only in-effect state")

    def test_ambiguous(self) -> None:
        self.forge(GRANTED, self.wire(1, "granted"))
        self.forge(GRANTED, self.wire(1, "granted", by="someone-else"))
        view = self.optins.state(MACHINE)
        self.assertEqual(("ambiguous", False), (view["state"], view["opted_in"]))
        self.assertIsNone(self.report()["process_group_optin"], "an uncertain state sends null: it never refreshes the worker's opt-in")
        self.must("alex-phone", REVOKE, MACHINE, {})      # (a revoke clears it with a higher revision)
        self.assertEqual(("revoked", 2), (self.optins.state(MACHINE)["state"], self.report()["process_group_optin"]["revision"]))

    def test_identity_mismatch(self) -> None:
        """A grant whose machine id, enrollment uuid or key fingerprint is not the machine's identity now (it enrolled again, its key changed, or the row names another machine)."""
        self.must("alex-phone", SET, MACHINE, {})
        self.assertEqual("granted", self.optins.state(MACHINE)["state"])
        for revision, change, uuid in ((2, {"key_fingerprint": "sha256:" + "0" * 64}, None), (3, {}, "another-enrollment"), (4, {"machine_id": "another-machine"}, None)):
            with self.subTest(change=change, uuid=uuid):
                self.forge(GRANTED, self.wire(revision, "granted", **change), uuid=uuid)
                view = self.optins.state(MACHINE)
                self.assertEqual(("mismatch", False), (view["state"], view["opted_in"]))
                self.assertIsNone(self.report()["process_group_optin"], "a grant for another identity is never sent")
                self.assertEqual("mismatch", self.card()["process_group_optin"]["state"])
        self.must("alex-phone", SET, MACHINE, {})      # (allowing it again binds it to the identity now)
        self.assertEqual(("granted", 5), (self.optins.state(MACHINE)["state"], self.report()["process_group_optin"]["revision"]))
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id=?", (MACHINE,))
        self.assertEqual("mismatch", self.optins.state(MACHINE)["state"], "a revoked machine has no identity to bind to")


class CardTests(OptInWorld):
    def test_the_card_shows_unqualified_while_on_and_the_control_disabled_with_the_guard_off(self) -> None:
        self.report(GUARD_OFF)
        shown = self.card()["process_group_optin"]
        self.assertFalse(shown["control"])
        self.assertEqual(PREVIEW_OFF_WORDS + ".", shown["control_words"])
        self.assertIsNone(shown["unqualified"])
        self.report(fallback("no_job_cgroup"))      # (S4: a grant is not taken while the guard is off; see test_px11_p12_guard_off_grant)
        self.must("alex-phone", SET, MACHINE, {})
        shown = self.card()["process_group_optin"]
        self.assertEqual(UNQUALIFIED_WORDS, shown["unqualified"], "the worker card shows UNQUALIFIED while the opt-in is on")
        shown = self.card()["process_group_optin"]
        self.assertTrue(shown["control"], "only a guard-on worker that reports a fallback reason is offered the switch as working")
        self.assertEqual(UNQUALIFIED_WORDS, shown["unqualified"])

    def test_the_set_preview_says_preview_with_the_guard_off(self) -> None:
        self.report(GUARD_OFF)
        warnings = self.preview("alex-phone", SET, MACHINE, {})[1]["preview"]["warnings"]
        self.assertTrue(warnings[0].startswith(PREVIEW_OFF_WORDS), warnings)


class PageTests(unittest.TestCase):
    """The Machines card (ui-reference/admin.png): S7 remediation byte for byte, ECO-D-157 Preview wording, the opt-in control."""

    def scenario(self, guard: str, optin: str) -> dict:
        body = """
          const SG=JSON.parse(JSON.stringify(WITH_MACHINES));
          SG.machines.machines[1].space_guard=%s;
          SG.machines.machines[1].process_group_optin=%s;
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':SG});
          await sleep(150);
          const item=cardOf('machines','example-machine-2 · approved');
          out.card=item.textContent;
          out.lines=all(item,n=>n.tag==='p').map(n=>n.textContent);
          out.buttons=buttons(item).map(b=>[b.textContent,!!b.disabled]);
        """ % (guard, optin)
        return run_node(self, MACHINES_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_reported_remediation_is_shown_byte_for_byte_and_the_page_keeps_no_copy(self) -> None:
        js = (__import__("pathlib").Path(__import__("forgecommand").__file__).parent / "templates" / "admin.js").read_text(encoding="utf-8")
        for reason, text in (("no_job_cgroup", NO_JOB_CGROUP), ("no_cgroup_namespace", NO_NAMESPACE)):
            with self.subTest(reason):
                seen = self.scenario(json.dumps(fallback(reason)), "null")
                self.assertIn(text, seen["lines"], "the remediation is one line, exactly the reported string")
                self.assertNotIn("10.5", seen["card"])
        for old in ("run forgecommand-worker setup again (the guided worker setup)", "its sandbox cannot take a cgroup namespace", "cannot fix this", "installs the worker's unit"):
            self.assertNotIn(old, js, "the controller keeps no words of its own for a fallback reason")

    def test_a_guard_off_worker_shows_its_words_never_the_limits_text_and_no_release(self) -> None:
        folder = {"job_id": "job-7f3a", "retained_at": 1795600000, "reason": "x", "group": "none", "releasable": True}
        optin = {"state": "none", "controller_state": "none", "revision": None, "in_effect": False, "worker": None, "words": "Process-group opt-in: not allowed.", "unqualified": None,
                 "control": False, "control_words": PREVIEW_OFF_WORDS + "."}
        seen = self.scenario(json.dumps({**GUARD_OFF, "retained": [folder], "retained_count": 1}), json.dumps(optin))
        self.assertIn(GUARD_OFF_WORDS, seen["lines"])
        self.assertNotIn("could not be read", seen["card"])
        self.assertNotIn("10.5", seen["card"])
        self.assertNotIn("qualified on this machine", seen["card"])
        self.assertNotIn("Release", [label for label, _ in seen["buttons"]], "a guard-off worker is never offered a release")
        self.assertIn(["Allow process-group identity", True], seen["buttons"], "the opt-in is shown disabled while the stop guard is off")
        self.assertIn(PREVIEW_OFF_WORDS + ".", seen["lines"])
        seen = self.scenario(json.dumps({"version": 1, "state": "ok", "words": ""}), json.dumps({**optin, "control": False}))
        self.assertNotIn("Release", [label for label, _ in seen["buttons"]])

    def test_an_opted_in_worker_shows_unqualified_and_a_revoke(self) -> None:
        optin = {"state": "active", "controller_state": "granted", "revision": 4, "in_effect": True, "worker": {"state": "active", "revision": 4, "qualified": False},
                 "words": "Process-group opt-in: in effect (revision 4).", "unqualified": UNQUALIFIED_WORDS, "control": True, "control_words": None}
        seen = self.scenario(json.dumps(fallback(optin={"state": "active", "revision": 4, "qualified": False})), json.dumps(optin))
        self.assertIn(UNQUALIFIED_WORDS, seen["lines"])
        self.assertIn(["Revoke the opt-in", False], seen["buttons"])
        self.assertNotIn("Allow process-group identity", [label for label, _ in seen["buttons"]])
        self.assertNotIn("qualified on this machine", seen["card"].replace("Unqualified", ""))


if __name__ == "__main__":
    unittest.main()
