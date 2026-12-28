"""R22-ENVIRONMENTS, then R23-ENV-DESCRIPTION item 2 (ECO-D-241 alternative): the description typed on the Environments page goes with the plan to every part.

The description is bounded and redacted when it is drafted, kept through edits and confirmation, stored with the confirmed plan, and put in each part's task packet,
so it reaches the agent prompt.  A plan confirmed before this change (no description field) still verifies and runs exactly as before.

Real controller, database and Git; the agent launch is faked.  No port, no network, no model.
"""
from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.environment_contracts import canonical_json_bytes, payload_sha256
from forgecommand.environment_preview import EnvironmentPreview, authority_export, normalized_prompt_digest
from forgecommand.errors import ConfigurationError
from forgecommand.intents import IntentInvalid
from forgecommand.runtime import acp_supervisor
from tests import fast_fixtures
from tests.test_px9_environment_draft import ID, DraftWorld

ROOT = Path(__file__).resolve().parents[1]
DESCRIPTION = "Make both sample services write the same zebracrossing log line format"
CRITERION = "The pelicanbrief helper is renamed"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def agent_prompt(packet: dict) -> str:
    """The prompt the agent sees, built from the packet by the runtime's own builder."""
    return vars(acp_supervisor)["_agent_prompt"](packet)


def fake_token() -> str:
    return "ghp_" + "A" * 36


def resealed(envelope: dict, payload: dict) -> dict:
    """The envelope the controller would build for ``payload`` (its stable id and payload digest), so a test can hand in a body it changed."""
    planner, inspection, spec = payload["planner"], payload["inspection"], payload["environment_spec"]
    identity = {"inspection": inspection["payload_sha256"], "spec": spec["payload_sha256"], "editable": payload["editable"], "planner": planner,
                "last_edit_digest": payload["last_edit_digest"]}
    if "description" in payload:
        identity["description"] = payload["description"]
    object_id = "preview-" + hashlib.sha256(canonical_json_bytes(identity)).hexdigest()[:48]
    return {"schema_version": envelope["schema_version"], "object_id": object_id, "payload": payload, "payload_sha256": payload_sha256(payload)}


def old_shape(envelope: dict) -> dict:
    """A preview as the controller built it before item 2: the planner fingerprint of the description, and no description text."""
    payload = {key: value for key, value in envelope["payload"].items() if key != "description"}
    return resealed(envelope, payload)


class DescriptionWorld(DraftWorld):
    def everything_stored(self) -> str:
        db = self.controller.db
        tables = [row[0] for row in db.query("SELECT name FROM sqlite_master WHERE type='table'")]
        rows = [json.dumps([dict(row) for row in db.query(f'SELECT * FROM "{table}"')], default=str) for table in tables]
        files = [path.read_bytes().decode("utf-8", "ignore") for path in self.controller_root.rglob("*") if path.is_file()]
        return "\n".join(rows + files)

    def paths(self) -> tuple[Path, Path]:
        authority = self.controller.environment_authority_export()
        authority_path, policy_path = Path(self.temp.name) / "authority.json", Path(self.temp.name) / "policy.json"
        authority_path.write_text(json.dumps(authority))
        policy_path.write_text(json.dumps(authority_export(authority)[1]))
        return authority_path, policy_path

    def confirm(self, envelope: dict) -> str:
        authority_path, policy_path = self.paths()
        prepared = EnvironmentPreview.from_object(envelope)
        return self.controller.prepare_environment_saga(prepared, registry_path=str(authority_path), policy_path=str(policy_path),
                                                        confirmation=prepared.digest, actor="operator", reason="confirm")["saga_id"]

    def queue_and_start(self, envelope: dict) -> dict:
        saga = self.confirm(envelope)
        execution = self.controller.execute_environment_saga(saga, actor="operator", reason="queue")["execution_id"]
        self._activate_eligible_fleet()
        packets: list[dict] = []

        def fake_start(**kwargs):
            packets.append(kwargs["task_packet"])
            with self.controller.db.transaction() as connection:
                connection.execute("UPDATE runtime_runs SET state='RUNNING' WHERE runner_id=?", (kwargs["runner_id"],))
            return "fake", None

        with patch.object(self.controller, "_start_acp_runtime", side_effect=fake_start):
            self.controller.environment_advance(execution)
        self.assertEqual(1, len(packets))
        return packets[0]


class CarriedTests(DescriptionWorld):
    def test_draft_edit_and_confirm_keep_the_description_and_the_part_receives_it(self) -> None:
        drafted = self.draft([ID], prompt="  " + DESCRIPTION + "\n")["once"]["preview"]
        self.assertEqual(DESCRIPTION, drafted["payload"]["description"], "the draft keeps the text, trimmed")
        self.assertEqual(normalized_prompt_digest(DESCRIPTION), drafted["payload"]["planner"]["prompt_digest"])
        criteria = [*drafted["payload"]["editable"].get("acceptance_criteria", drafted["payload"]["environment_spec"]["payload"]["acceptance_criteria"]), CRITERION]
        edited = self.edit(drafted, {"acceptance_criteria": criteria})["once"]["preview"]
        self.assertEqual(DESCRIPTION, edited["payload"]["description"], "an edit that does not touch the description keeps it")
        self.assertEqual(normalized_prompt_digest(DESCRIPTION), edited["payload"]["planner"]["prompt_digest"])
        packet = self.queue_and_start(edited)
        self.assertEqual(DESCRIPTION, packet["environment_description"])
        self.assertIn(CRITERION, packet["acceptance_criteria"])
        prompt = agent_prompt(packet)
        self.assertIn(DESCRIPTION, prompt)
        self.assertIn("If environment_description is present", prompt)
        stored = self.everything_stored()
        self.assertIn(DESCRIPTION, stored, "the confirmed plan keeps the text")

    def test_a_plan_confirmed_as_drafted_gives_the_part_the_description(self) -> None:
        packet = self.queue_and_start(self.draft([ID], prompt=DESCRIPTION)["once"]["preview"])
        self.assertEqual(DESCRIPTION, packet["environment_description"])

    def test_no_description_leaves_the_plan_and_the_packet_as_before(self) -> None:
        plain = self.draft([ID])["once"]["preview"]
        blank = self.draft([ID], prompt="   \n ")["once"]["preview"]
        self.assertNotIn("description", plain["payload"])
        self.assertEqual(plain["payload_sha256"], blank["payload_sha256"], "an empty description hashes as no description")
        described = self.draft([ID], prompt=DESCRIPTION)["once"]["preview"]
        self.assertNotEqual(plain["payload_sha256"], described["payload_sha256"])
        self.assertNotEqual(old_shape(described)["payload_sha256"], described["payload_sha256"], "only a present description changes the digest")
        packet = self.queue_and_start(plain)
        self.assertNotIn("environment_description", packet)
        self.assertNotIn("environment_description", agent_prompt(packet))


class OldPlanTests(DescriptionWorld):
    def test_a_plan_confirmed_before_the_change_still_verifies_and_runs(self) -> None:
        old = old_shape(self.draft([ID], prompt=DESCRIPTION)["once"]["preview"])
        self.assertNotIn("description", old["payload"])
        self.assertEqual(normalized_prompt_digest(DESCRIPTION), old["payload"]["planner"]["prompt_digest"])
        EnvironmentPreview.from_object(old)
        packet = self.queue_and_start(old)
        self.assertNotIn("environment_description", packet)
        self.controller.contract_ledger.replay_contract_ledger()
        saga = self.controller.db.query("SELECT payload_json FROM environment_sagas")[0]["payload_json"]
        self.assertNotIn("description", json.loads(saga)["preview"]["payload"])


class BoundTests(DescriptionWorld):
    def test_a_secret_is_redacted_before_the_text_is_kept(self) -> None:
        drafted = self.draft([ID], prompt="Rotate the logs, token=" + fake_token())["once"]["preview"]
        self.assertNotIn(fake_token(), json.dumps(drafted))
        self.assertIn("Rotate the logs, token=[redacted]", drafted["payload"]["description"])
        packet = self.queue_and_start(drafted)
        self.assertNotIn(fake_token(), json.dumps(packet))
        self.assertNotIn(fake_token(), self.everything_stored())

    def test_over_length_and_control_characters_are_refused(self) -> None:
        # R23-ENV-POLISH item 1 (ECO-D-302 D3): the refusal gives the limit, the length and what to do, and never repeats the text.
        with self.assertRaises(IntentInvalid) as long:
            self.draft(prompt="zebra" * 401)
        self.assertEqual("The description is too long: it has 2005 characters, and the limit is 2000 characters. "
                         "Shorten it and put the detail under Acceptance criteria.", str(long.exception))
        with self.assertRaises(IntentInvalid) as control:
            self.draft(prompt="zebra\x07crossing")
        self.assertEqual("The description has a control character, and the only ones allowed are line breaks and tabs. "
                         "Delete that character and try again. Pasted text often carries one.", str(control.exception))
        for refusal in (long.exception, control.exception):
            self.assertNotIn("zebra", str(refusal))

    def test_a_description_that_grows_past_the_bound_when_a_secret_is_replaced_is_refused_in_plain_words(self) -> None:
        text = "zebra" * 397 + " password=ab"      # 1997 characters as typed; the replacement makes it 2005
        answer = self.draft(prompt=text)
        said = self.failed(answer)
        self.assertIn("The description is too long after secrets are replaced. Replacing what looks like a password, key or token made it longer, "
                      "2005 characters, and the limit is 2000 characters. Shorten it and put the detail under Acceptance criteria.", said)
        self.assertNotIn("zebra", said)
        self.assertNotIn("could not read a repository checkout", said)

    def test_a_handed_in_preview_with_unredacted_or_long_text_is_refused_at_edit_and_confirm(self) -> None:
        drafted = self.draft([ID], prompt=DESCRIPTION)["once"]["preview"]
        for text in ("Rotate the logs, token=" + fake_token(), "a" * 2001, "a\x07b"):
            payload = {**drafted["payload"], "description": text,
                       "planner": {**drafted["payload"]["planner"], "prompt_digest": normalized_prompt_digest(text)}}
            payload["planner"]["request_digest"] = payload_sha256({"schema_version": "1.0", "planner_identity": payload["planner"]["planner_identity"],
                                                                   "inspection_digest": payload["inspection"]["payload_sha256"],
                                                                   "prompt_digest": payload["planner"]["prompt_digest"], "editable_fields": sorted(
                                                                       ["scopes", "checks", "risk", "acceptance_criteria", "nodes", "edges", "artifacts",
                                                                        "service_nodes", "resource_nodes", "qualification_requirements"])})
            forged = resealed(drafted, payload)
            answer = self.edit(forged, {"risk": "LOW"})
            self.failed(answer)
            self.assertNotIn(fake_token(), json.dumps(answer))
            with self.assertRaises(ConfigurationError):
                self.confirm(forged)

    def test_a_description_that_does_not_match_its_fingerprint_is_refused(self) -> None:
        drafted = self.draft([ID], prompt=DESCRIPTION)["once"]["preview"]
        forged = resealed(drafted, {**drafted["payload"], "description": "Something else entirely"})
        self.failed(self.edit(forged, {"risk": "LOW"}))
        with self.assertRaises(ConfigurationError):
            self.confirm(forged)


class WordingTests(unittest.TestCase):
    def test_the_page_says_before_the_box_that_the_parts_receive_the_description(self) -> None:
        page = (ROOT / "src/forgecommand/templates/environments.html").read_text()
        note = re.search(r'<p id="draft-prompt-note" class="quiet">(.*?)</p>\s*<textarea id="draft-prompt"[^>]*aria-describedby="draft-prompt-note"', page, re.S)
        self.assertIsNotNone(note, "the note stands before the box and describes it")
        self.assertIn("Each part receives this description with its task", note.group(1))
        for old in ("do not receive", "keeps no copy", "drops that fingerprint", "does not change the plan"):
            self.assertNotIn(old, page)
        self.assertNotIn("kept as evidence of what you asked for (planner prompt evidence)", page)

    def test_the_refusal_says_the_parts_receive_it(self) -> None:
        source = (ROOT / "src/forgecommand/environment_app.py").read_text()
        self.assertFalse("The parts do not receive it" in source, "the old refusal sentence is gone")
        self.assertIn("Each part receives it with its task.", source)

    def test_the_guide_still_says_each_part_receives_the_criteria(self) -> None:
        # Item 5 of R23-ENV-DESCRIPTION rewrites the description sentences in the guide; this test checks only what stays true.
        guide = (ROOT / "docs/guides/environments.md").read_text()
        self.assertIn("Each part receives the whole list", guide)


if __name__ == "__main__":
    unittest.main()
