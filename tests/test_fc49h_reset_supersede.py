"""FC-49h (contract D10): after ``setup reset`` the same setup plan can be applied again; other apply-record conflicts name the path and say missing or changed."""
from __future__ import annotations

import hashlib
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_reset
from forgecommand import workstation_setup as ws
from forgecommand.errors import ConfigurationError
from tests import test_setup_reset as base      # the module, not its test class: the class would be collected and run here as well

_OMP, FakeRunner = base._OMP, base.FakeRunner


class ResetSupersedeTests(unittest.TestCase):
    # The scratch HOME, the real first setup and the reset helpers are the ones test_setup_reset uses.
    setUp = base.SetupResetTests.setUp
    _setup = base.SetupResetTests._setup
    _record_files = base.SetupResetTests._record_files

    def _repair(self) -> dict:
        """A service-only REPAIR plan made now (the configuration exists, the launcher and the unit do not) and applied once."""
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        planned = ws.plan(inspection, mode="REPAIR", scope="SERVICE")
        self.assertEqual("APPLIED", self._apply(planned)["status"])
        return planned

    @staticmethod
    def _apply(planned: dict) -> dict:
        return ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])

    def _reset(self) -> dict:
        return setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner())

    def _first_reset_then_plan(self) -> dict:
        self._setup()
        self.assertEqual([], self._reset()["problems"])
        return self._repair()

    def _events(self, plan_digest: str) -> list[Path]:
        folders = sorted((self.state / "setup" / "journal").glob("*_" + plan_digest[:12]))
        return sorted(folders[0].glob("*.json")) if folders else []

    def _evidence(self) -> dict[Path, bytes]:
        return {p: p.read_bytes() for p in (self.state / "setup").rglob("*") if p.is_file()}

    # --- the same plan applies again after a reset
    def test_the_same_plan_applies_again_after_a_reset_and_the_old_record_is_byte_identical(self) -> None:
        planned = self._first_reset_then_plan()
        digest = planned["payload_sha256"]
        record_file = self.state / "setup" / "applies" / next(p.name for p in self._record_files() if digest in p.read_text())
        before = self._evidence()
        result = self._reset()
        self.assertEqual([], result["problems"])
        self.assertFalse(self.roots["launcher"].exists() or self.roots["unit"].exists())
        after = self._evidence()
        for path, data in before.items():                      # reset edits and deletes no evidence file; it only adds the one event
            self.assertEqual(data, after[path], path)
        added = sorted(set(after) - set(before))
        self.assertEqual(1, len(added), added)
        self.assertTrue(added[0].name.endswith("-SUPERSEDED_BY_RESET.json"), added)
        old_record = record_file.read_bytes()
        again = self._apply(planned)
        self.assertEqual("APPLIED", again["status"])
        self.assertTrue(self.roots["launcher"].is_file() and self.roots["unit"].is_file())
        self.assertEqual(old_record, record_file.read_bytes())
        self.assertEqual(old_record, ws.canonical_json_bytes(again["record"]))
        names = [p.name.split("-", 1)[1] for p in self._events(digest)]
        self.assertEqual(["APPLY_STARTED", "MUTATION_INTENT", "MUTATION_APPLIED", "MUTATION_INTENT", "MUTATION_APPLIED", "APPLY_COMPLETE", "SUPERSEDED_BY_RESET",
                          "APPLY_STARTED", "MUTATION_INTENT", "MUTATION_APPLIED", "MUTATION_INTENT", "MUTATION_APPLIED", "APPLY_COMPLETE"],
                         [n.removesuffix(".json") for n in names])
        self.assertEqual("ALREADY_APPLIED", self._apply(planned)["status"])     # the new apply is itself recognised, with its own chain

    def test_the_reset_event_is_chained_to_the_last_event_and_names_what_reset_removed(self) -> None:
        planned = self._first_reset_then_plan()
        digest = planned["payload_sha256"]
        last = self._events(digest)[-1]
        last_sha = hashlib.sha256(last.read_bytes()).hexdigest()
        plan = setup_reset.build_plan(self.env)
        self._reset()
        event_file = self._events(digest)[-1]
        event = json.loads(event_file.read_text())
        self.assertEqual(("SUPERSEDED_BY_RESET", last_sha), (event["event"], event["previous_sha256"]))
        self.assertEqual(int(last.name[:8]) + 1, event["sequence"])
        self.assertEqual(plan["digest"], event["payload"]["reset_plan_digest"])
        self.assertEqual(sorted([str(self.roots["launcher"]), str(self.roots["unit"])]), event["payload"]["removed"])
        roots = ws._retained_roots(self._inputs(planned))
        try:
            chain = ws._journal_chain(roots, self._inputs(planned), digest)
        finally:
            roots.close()
        self.assertEqual("SUPERSEDED_BY_RESET", chain[-1][0]["event"])

    def _inputs(self, planned: dict) -> dict:
        return planned["payload"]["inspection"]["payload"]["inputs"]

    def test_a_tampered_reset_event_is_refused(self) -> None:
        planned = self._first_reset_then_plan()
        digest = planned["payload_sha256"]
        self._reset()
        event_file = self._events(digest)[-1]
        good = event_file.read_bytes()
        # not the canonical bytes
        event_file.write_bytes(good + b"\n")
        with self.assertRaisesRegex(ConfigurationError, "journal event is not canonical"):
            self._apply(planned)
        # a payload of the wrong shape, canonically written
        body = json.loads(good)
        body["payload"] = {"reset_plan_digest": "not-a-digest", "removed": []}
        event_file.write_bytes(ws.canonical_json_bytes(body))
        with self.assertRaisesRegex(ConfigurationError, "journal event is not canonical"):
            self._apply(planned)
        # a well-formed edit is caught by the next event's link once the plan has been applied again
        event_file.write_bytes(good)
        self.assertEqual("APPLIED", self._apply(planned)["status"])
        body = json.loads(good)
        body["payload"]["removed"] = ["/elsewhere"]
        event_file.write_bytes(ws.canonical_json_bytes(body))
        with self.assertRaisesRegex(ConfigurationError, "journal event chain is broken"):
            self._apply(planned)

    def test_a_reset_run_twice_appends_one_event(self) -> None:
        planned = self._first_reset_then_plan()
        digest = planned["payload_sha256"]
        reset_plan = setup_reset.build_plan(self.env)
        setup_reset.apply(self.env, reset_plan, FakeRunner())
        count = len(self._events(digest))
        setup_reset.apply(self.env, reset_plan, FakeRunner(active="inactive"))       # nothing is left to remove, so nothing is appended
        self.assertEqual(count, len(self._events(digest)))
        # the same reset digest through the public function is idempotent as well
        paths = [str(self.roots["launcher"]), str(self.roots["unit"])]
        self.assertEqual("ALREADY_SUPERSEDED", ws.supersede_by_reset(self.state, digest, paths, reset_plan["digest"]))
        self.assertEqual("ALREADY_SUPERSEDED", ws.supersede_by_reset(self.state, digest, paths, "0" * 64))
        self.assertEqual(count, len(self._events(digest)))

    def test_a_reset_that_removed_nothing_the_record_lists_appends_nothing(self) -> None:
        planned = self._first_reset_then_plan()
        digest = planned["payload_sha256"]
        before = len(self._events(digest))
        problems: list[str] = []
        setup_reset._supersede(self.state, {"digest": "1" * 64}, [str(self.state / "wizard.json")], problems)
        setup_reset._supersede(self.state, {"digest": "1" * 64}, [], problems)
        self.assertEqual((before, []), (len(self._events(digest)), problems))
        with self.assertRaisesRegex(ConfigurationError, "supersede needs the absolute paths"):
            ws.supersede_by_reset(self.state, digest, [], "1" * 64)

    def test_a_failed_append_is_a_problem_and_the_record_keeps_refusing(self) -> None:
        planned = self._first_reset_then_plan()
        with mock.patch.object(setup_reset, "supersede_by_reset", side_effect=ConfigurationError("setup: journal event is invalid")):
            result = self._reset()
        self.assertEqual(2, len(result["problems"]), result)          # the first setup's record and the repair's both list the removed files
        for problem in result["problems"]:
            self.assertIn("will still be refused", problem)
            self.assertIn("journal event is invalid", problem)
        with self.assertRaisesRegex(ConfigurationError, "is missing"):
            self._apply(planned)

    def test_a_record_whose_plan_is_not_saved_is_not_superseded(self) -> None:
        planned = self._first_reset_then_plan()
        digest = planned["payload_sha256"]
        next((self.state / "setup" / "plans").glob("*_" + digest[:12] + ".json")).unlink()
        before = len(self._events(digest))
        self._reset()
        self.assertEqual(before, len(self._events(digest)))

    # --- other conflicts name the path and what is wrong with it
    def test_a_hand_deleted_artifact_refuses_naming_the_path_and_missing(self) -> None:
        planned = self._first_reset_then_plan()
        self.roots["unit"].unlink()
        evidence = self._evidence()
        with self.assertRaises(ConfigurationError) as caught:
            self._apply(planned)
        text = str(caught.exception)
        self.assertIn(str(self.roots["unit"]), text)
        self.assertIn("is missing", text)
        self.assertNotIn("changed", text.split("Use Remove")[0])
        self.assertIn("Use Remove the program (`forgecommand setup reset`, or the wizard's Remove choices)", text)
        self.assertEqual(evidence, self._evidence())                 # a refusal appends nothing

    def test_an_edited_artifact_refuses_naming_the_path_and_changed(self) -> None:
        planned = self._first_reset_then_plan()
        self.roots["launcher"].write_text("#!/bin/sh\necho edited\n")
        with self.assertRaises(ConfigurationError) as caught:
            self._apply(planned)
        text = str(caught.exception)
        self.assertIn(str(self.roots["launcher"]), text)
        self.assertIn("is changed", text)
        self.assertNotIn("is missing", text)
        self.assertIn("Use Remove the program (`forgecommand setup reset`, or the wizard's Remove choices)", text)

    def test_an_edited_artifact_that_reset_keeps_does_not_supersede_the_record(self) -> None:
        planned = self._first_reset_then_plan()
        digest = planned["payload_sha256"]
        self.roots["launcher"].write_text("#!/bin/sh\necho edited\n")      # reset keeps a file that changed since setup wrote it
        unit_only = len(self._events(digest)) + 1
        result = self._reset()
        self.assertTrue(os.path.lexists(self.roots["launcher"]), result)
        event = json.loads(self._events(digest)[-1].read_text())
        self.assertEqual([str(self.roots["unit"])], event["payload"]["removed"])
        self.assertEqual(unit_only, len(self._events(digest)))


if __name__ == "__main__":
    unittest.main()
