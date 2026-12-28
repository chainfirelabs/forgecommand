"""FC-48f6: on a Fleet whose models are all current, a new agent tool copy is its own eligible requalify cause (AGENT_TOOL_CANDIDATE), for the command line and the Admin button alike."""
from __future__ import annotations

import json
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import fleet_requalify as fr
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.intents import IntentPreconditionFailed, IntentService, local_principal

from tests.test_fc48f3_candidate import CandidateWorld, NEW_VERSION, SOURCE_VERSION, RecordingRun, triple_of, setUpModule  # noqa: F401
from tests.test_fleet_requalify import FLEET

CANDIDATES = {"controller": "source"}
CANDIDATES_PARAMS = {"agent_tool_candidates": CANDIDATES}


class CurrentFleetWorld(CandidateWorld):
    """The active Fleet is on this controller's own build with a long-lived record, so nothing needs renewing."""

    def activate_fleet(self, options) -> None:
        self.activate({**options, "expires": self.now + timedelta(days=30)})

    def setUp(self) -> None:
        super().setUp()
        # (this world's stand-in capability names no runtime adapter; the transport is ACP, so judge records as the ACP runtime's)
        patcher = patch.object(fr, "runtime_adapter_of", lambda _capability: RUNTIME_ADAPTER_ID)
        patcher.start()
        self.addCleanup(patcher.stop)


class CandidateCauseTests(CurrentFleetWorld):
    def test_without_candidates_nothing_is_to_do_and_start_refuses(self) -> None:
        found = self.assessment()
        self.assertEqual((fr.NOTHING_TO_DO, False), (found["code"], found["eligible"]))
        head = self.head_event()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000")
        self.assertEqual("REQUALIFY_NOT_AVAILABLE", caught.exception.code)
        self.assertEqual(0, self.jobs())
        self.unchanged(head)

    def test_a_candidate_is_its_own_eligible_cause_and_start_creates_the_job(self) -> None:
        found = self.assessment_with(CANDIDATES)
        self.assertEqual((fr.AGENT_TOOL_CANDIDATE, True), (found["code"], found["eligible"]))
        self.assertIn("Every model is qualified", found["reason"])
        self.assertEqual({fr.AGENT_TOOL_CANDIDATE}, {entry["cause"] for entry in found["endpoints"]})
        started = self.requalifier().start("local:uid:1000", agent_tool_candidates=CANDIDATES)
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"])
        self.assertEqual(fr.AGENT_TOOL_CANDIDATE, started["cause"])
        self.assertEqual("source", started["endpoints"][0]["agent_tool"]["requested"])

    def test_a_blocking_cause_still_refuses_with_a_candidate(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        for endpoint in body["inference_endpoints"]["endpoints"]:
            endpoint["build"] = "a-different-build"
        path.write_text(json.dumps(body))
        head = self.head_event()
        found = self.assessment_with(CANDIDATES)
        self.assertEqual((fr.IDENTITY_CHANGED, False), (found["code"], found["eligible"]))
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier().start("local:uid:1000", agent_tool_candidates=CANDIDATES)
        self.assertEqual("REQUALIFY_NOT_AVAILABLE", caught.exception.code)
        self.assertEqual(0, self.jobs())
        self.unchanged(head)

    def test_a_machine_that_is_not_in_the_fleet_is_not_a_cause(self) -> None:
        self.assertFalse(self.assessment_with({"no-such-machine": "source"})["eligible"])

    def test_a_failed_candidate_run_leaves_the_active_fleet_and_tool_unchanged(self) -> None:
        head = self.head_event()
        failing = RecordingRun(self, fail={"implementation": "the check did not pass"})
        started = self.requalifier(failing).start("local:uid:1000", agent_tool_candidates=CANDIDATES)
        self.assertEqual(fr.FAILED, started["state"])
        self.unchanged(head)
        self.assertEqual(self.active_tool.sha256, self.store.lookup(self.active_tool.sha256).sha256)

    def test_the_admin_gate_reads_the_candidate_eligibility_and_changes_nothing(self) -> None:
        head = self.head_event()
        found = self.requalifier().candidate_eligibility()
        self.assertEqual({"eligible", "code", "reason", "fleet_id", "steps"}, set(found))
        self.assertEqual((True, fr.AGENT_TOOL_CANDIDATE), (found["eligible"], found["code"]))
        self.assertEqual(0, self.jobs())
        self.unchanged(head)

    def assessment_with(self, candidates) -> dict:
        from forgecommand.config import Settings
        with self.controller.db.transaction(immediate=False) as connection:
            return fr.assess(connection, Settings.from_root(self.root), now=self.now, agent_tool_candidates=candidates)


class CandidateDigestTests(CurrentFleetWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, clock=lambda: self.now, transport_provider=lambda: "acp")
        self.local = local_principal(Path(self.controller.settings.database).parent)
        self.service._requalifier_cache = self.requalifier()

    def bound(self, params, digest=None):
        return self.service.new_envelope("fleet.requalify", FLEET, params, precondition_digest=digest or self.service.precondition_digest("fleet.requalify", FLEET, params))

    def test_the_digest_covers_the_candidate_request(self) -> None:
        plain = self.service.precondition_digest("fleet.requalify", FLEET, {})
        with_candidate = self.service.precondition_digest("fleet.requalify", FLEET, {"agent_tool_candidates": CANDIDATES})
        self.assertNotEqual(plain, with_candidate)
        other = self.service.precondition_digest("fleet.requalify", FLEET, {"agent_tool_candidates": {"controller": triple_of(NEW_VERSION, "a" * 64)}})
        self.assertNotEqual(with_candidate, other)

    def test_the_intent_starts_the_candidate_job_and_a_stale_digest_is_refused(self) -> None:
        params = {"agent_tool_candidates": CANDIDATES}
        stale = self.service.precondition_digest("fleet.requalify", FLEET, {})   # what a person saw without the candidate
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.bound(params, digest=stale))
        self.assertEqual(0, self.jobs())
        done = self.service.submit(self.local, self.bound(params))
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(fr.AGENT_TOOL_CANDIDATE, self.controller.db.query("SELECT cause FROM fleet_requalify_jobs")[0]["cause"])

    def read_params(self, query: dict) -> dict:
        from forgecommand.service import precondition_params
        return precondition_params(query)

    def test_the_digest_the_copy_sheet_reads_is_accepted_and_the_plain_one_is_refused(self) -> None:
        """FC-48f6 R1: the precondition read the sheet makes (agent_tool_machine=controller) binds the candidate; the read without it does not."""
        params = self.read_params({"type": ["fleet.requalify"], "target": [FLEET], "agent_tool_machine": ["controller"]})
        self.assertEqual({"agent_tool_candidates": CANDIDATES}, params)
        read = self.service.precondition("fleet.requalify", FLEET, params, principal=self.local)
        plain = self.service.precondition("fleet.requalify", FLEET, self.read_params({"type": ["fleet.requalify"], "target": [FLEET]}), principal=self.local)
        self.assertNotEqual(read["precondition_digest"], plain["precondition_digest"])
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.bound(CANDIDATES_PARAMS, digest=plain["precondition_digest"]))
        self.assertEqual(0, self.jobs())
        done = self.service.submit(self.local, self.bound(CANDIDATES_PARAMS, digest=read["precondition_digest"]))
        self.assertEqual("SUCCEEDED", done["outcome"], done)

    def test_a_bad_machine_or_the_wrong_intent_type_is_refused_in_words(self) -> None:
        from forgecommand.intents import IntentInvalid
        for bad in ({"type": ["fleet.requalify"], "agent_tool_machine": ["bad machine!"]}, {"type": ["fleet.requalify"], "agent_tool_machine": [""]},
                    {"type": ["fleet.requalify_cancel"], "agent_tool_machine": ["controller"]}, {"type": ["task.cancel"], "agent_tool_machine": ["controller"]}):
            with self.assertRaises(IntentInvalid):
                self.read_params(bad)


if __name__ == "__main__":
    unittest.main()
