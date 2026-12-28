"""FC-24 verification pass (tester): adversarial checks of variant adoption that the existing tests do not make.

The ``gap`` tests were expected failures; the repair cycle fixed them and removed the markers (the adapter change, the dot segments), or changed the expected outcome by planner decision
(any person-approved confined task qualifies).
"""
from __future__ import annotations

import dataclasses
import json
import unittest
from unittest.mock import patch

from forgecommand import skill_adapters
from forgecommand import skill_variants as V
from forgecommand.skill_adapters import IDENTITY
from tests import fast_fixtures
from tests import test_skill_variants_adopt as A
from tests.intent_world import REPOSITORY


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class VerifyWorld(A.Candidates, A.SkillWorld):
    def setUp(self) -> None:
        super().setUp()
        self.source = self.register()
        self.objects = self.store_objects()

    def give_adapter(self, task_id: str = "V1") -> None:
        """Record in the newest attempt's packet the format adapter the step was given (what ``freeze`` writes), so a later change of adapter can be judged against it."""
        with self.db.transaction() as connection:
            packet = json.loads(connection.execute("SELECT task_packet_json FROM attempts WHERE task_id=?", (task_id,)).fetchone()[0])
            packet["capabilities"]["skills"][0]["adapter"] = {"id": IDENTITY.id, "version": IDENTITY.version, "kind": A.KIND, "output_digest": "0" * 64}
            connection.execute("UPDATE attempts SET task_packet_json=? WHERE task_id=?", (json.dumps(packet), task_id))

    # ---- contract clauses the implementation does not enforce (expected failures) --------------------------------------------------------------
    def test_gap_adapter_version_changed_after_the_task_was_given_is_refused(self) -> None:
        """Contract R3: 'the current adapter for the kind is the same id and version' as the task was given.  Only the source digest is compared with the task (``_given``)."""
        self.candidate()
        self.give_adapter()
        self.approve()
        bumped = dataclasses.replace(IDENTITY, version=2)
        with patch.object(skill_adapters, "ADAPTERS", (bumped,)):
            message = self.refused()
        self.assertIn("format adapter changed since the task", message)
        self.assertIn("Adapt it again", message)

    def test_a_confined_task_approved_by_a_person_qualifies_whoever_made_it(self) -> None:
        """Planner decision (repair cycle 1): the link is structural.  A task made by ``run --scope``, ``task add --scope`` or a plan template has the same rows as one made by ``skill adapt``
        and is adopted: the guard is the person's approval, the separate adoption with its preview, and the Markdown-only rule.  (This test replaces the tester's gap test, which expected a refusal.)"""
        self.candidate("V2")
        self.approve("V2")
        outcome = self.adopt(task_id="V2")
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual("V2", self.variants()[0]["task_id"])

    def test_scope_confinement_alone_rejects_dot_segments(self) -> None:
        """Defence in depth: ``scope_is_confined`` refuses ``.`` and ``..`` segments by itself, without relying on ``validate_scope_pattern`` upstream."""
        base = V.folder(A.SKILL, A.KIND)
        for bad in (f"{base}/../../**", f"{base}/./x/**", f"{base}//x", f"{base}/..", f"{base}\\x"):
            self.assertFalse(V.scope_is_confined([bad], A.SKILL, A.KIND), bad)
        self.assertTrue(V.scope_is_confined([f"{base}/**"], A.SKILL, A.KIND))

    # ---- positive controls that pin current behaviour ----------------------------------------------------------------------------------------
    def test_control_the_controller_refuses_a_parent_segment_scope_before_any_task_exists(self) -> None:
        with self.assertRaises(Exception):
            self.controller.add_task(task_id="V3", repository_id=REPOSITORY, objective="Adapt adapt-me", risk_class="LOW",
                                     allowed_write_scope=[f"{V.folder(A.SKILL, A.KIND)}/../../**"])

    def test_control_a_task_limited_to_the_folder_and_given_the_skill_at_its_digest_is_adopted(self) -> None:
        """The structural link as implemented: scope confined, newest packet lists the skill at its digest, approved by a person at the verified commit.  This is the state the
        gap tests above rely on, so it is pinned here."""
        self.candidate()
        self.approve()
        outcome = self.adopt()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(1, len(self.variants()))


if __name__ == "__main__":
    unittest.main()
