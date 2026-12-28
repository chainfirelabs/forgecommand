"""FC-UPLOAD-INTENT W2: the ``settings.import`` intent, the first consumer of the shared upload path (stage, preview, confirm with a step-up proof)."""
from __future__ import annotations

import json
import os
import types
import unittest

from forgecommand import settings_import_intent as sii, step_up as step_up_module, uploads
from forgecommand.intents import IntentForbidden, IntentInvalid, Principal
from forgecommand.settings_store import DEFAULTS, MODELS_CONNECTIONS, NEW_PROJECTS_DEFAULT, STOP_UNCONFIRMED, SettingsStore
from tests import test_uploads as tu

PURPOSE = "settings.import"
MARKER = "SETTINGS-FILE-CONTENT-MARKER-91c2"


class ImportWorld(tu.UploadWorld):
    def store(self) -> SettingsStore:
        return SettingsStore(self.controller.db)

    def document(self, **settings: object) -> dict:
        record = self.store().export()
        return {**record, "settings": {**record["settings"], **settings}}

    def stage(self, document: object, *, session: str | None = None, name: str = "settings.json") -> dict:
        return self.staged(json.dumps(document).encode(), purpose=PURPOSE, name=name, session=session)

    def params(self, staged: dict, **extra: object) -> dict:
        return {"upload_id": staged["upload_id"], "upload_sha256": staged["sha256"], **extra}

    def preview(self, staged: dict, principal: Principal | None = None, **extra: object) -> dict:
        return self.service.preview(principal or self.person, PURPOSE, "settings", self.params(staged, **extra))

    def proof(self, digest: str, principal: Principal | None = None) -> str:
        principal = principal or self.person
        account = self.service.viewer(principal).account["account_id"]
        proof, _record = self.service.step_ups.issue(session=principal.token_id, account_id=account, purpose=step_up_module.SETTINGS_IMPORT, target=digest, method="password")
        return proof

    def confirm(self, staged: dict, *, digest: str | None, proof: str | None = None, principal: Principal | None = None, **extra: object) -> dict:
        principal = principal or self.person
        params = self.params(staged, **extra)
        if digest is not None:
            params["plan_digest"] = digest
        if proof is not None:
            params["step_up"] = proof
        reading = self.service.precondition(PURPOSE, "settings", self.params(staged), principal=principal)
        envelope = self.service.new_envelope(PURPOSE, "settings", params, idempotency_key="si-" + os.urandom(6).hex(), precondition_digest=reading["precondition_digest"])
        return self.service.submit(principal, envelope)

    def value(self) -> object:
        return self.store().current().values.get(NEW_PROJECTS_DEFAULT)


class ImportIntentTests(ImportWorld):
    def test_stage_preview_confirm_applies_and_spends(self) -> None:
        was = self.value()
        wanted = "cloud" if was != "cloud" else "local"
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: wanted}), name="my export.json")
        shown = self.preview(staged, reason="from the admin page")
        view = shown["preview"]
        self.assertIsNone(view["blocked"], view)
        self.assertEqual({"name": "my export.json", "size": staged["size"], "sha256": staged["sha256"]}, view["upload"])
        self.assertTrue(any(NEW_PROJECTS_DEFAULT in line or wanted in line for line in view["changes"]), view["changes"])
        self.assertEqual(was, self.value(), "a preview writes nothing")
        digest = view["plan_digest"]
        outcome = self.confirm(staged, digest=digest, proof=self.proof(digest), reason="from the admin page")
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(wanted, self.value())
        self.assertEqual({"upload_id": staged["upload_id"], "purpose": PURPOSE, "size": staged["size"], "sha256": staged["sha256"], "name": "my export.json"}, outcome["result"]["upload"])
        self.assertEqual([], os.listdir(self.runtime()), "the applied import spent the upload")
        with self.assertRaises(IntentInvalid):
            self.confirm(staged, digest=digest, proof=self.proof(digest))
        rows = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY audit_id DESC LIMIT 1")
        details = json.loads(rows[0][0])
        self.assertEqual("password", details["reauthenticated_by"])
        self.assertEqual(staged["sha256"], details["upload"]["sha256"])

    def test_a_wrong_or_missing_plan_digest_is_refused_and_the_upload_is_kept(self) -> None:
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: "cloud" if self.value() != "cloud" else "local"}))
        digest = self.preview(staged)["preview"]["plan_digest"]
        was = self.value()
        wrong = self.confirm(staged, digest="0" * 64, proof=self.proof("0" * 64))
        self.assertEqual("FAILED", wrong["outcome"], wrong)
        self.assertIn("not what the preview showed", json.dumps(wrong))
        missing = self.confirm(staged, digest=None, proof=self.proof(digest))
        self.assertEqual("FAILED", missing["outcome"])
        self.assertEqual(was, self.value())
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file())
        self.assertEqual("SUCCEEDED", self.confirm(staged, digest=digest, proof=self.proof(digest))["outcome"], "the retry works")

    def test_settings_changed_since_the_export_are_refused_in_the_command_lines_words(self) -> None:
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: "cloud" if self.value() != "cloud" else "local"}))
        digest = self.preview(staged)["preview"]["plan_digest"]
        self.store().change({NEW_PROJECTS_DEFAULT: "local" if self.value() == "cloud" else "cloud"}, based_on=self.store().current().version, actor="test", reason="moved", may_remove_lock=False)
        moved = self.value()
        outcome = self.confirm(staged, digest=digest, proof=self.proof(digest))
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertIn("These settings changed since you looked; review them again.", json.dumps(outcome))
        self.assertEqual(moved, self.value())
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file(), "a refused confirm does not spend the upload")
        self.assertIsNotNone(self.preview(staged)["preview"]["blocked"])

    def test_an_outdated_export_is_refused_in_the_preview(self) -> None:
        self.store().change({NEW_PROJECTS_DEFAULT: "cloud" if self.value() != "cloud" else "local"}, based_on=self.store().current().version, actor="test", reason="bump", may_remove_lock=False)
        old = self.document()
        old["version"] = self.store().current().version - 1
        staged = self.stage(old)
        view = self.preview(staged)["preview"]
        self.assertIn("based on settings version", view["blocked"])
        self.assertNotIn("plan_digest", view)

    def test_a_confirm_without_a_step_up_proof_is_refused(self) -> None:
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: "cloud" if self.value() != "cloud" else "local"}))
        digest = self.preview(staged)["preview"]["plan_digest"]
        was = self.value()
        none = self.confirm(staged, digest=digest)
        self.assertEqual("FAILED", none["outcome"], none)
        other = self.confirm(staged, digest=digest, proof=self.proof("f" * 64))       # a proof earned for a different plan
        self.assertEqual("FAILED", other["outcome"], other)
        self.assertEqual(was, self.value())
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file())

    def test_another_session_another_account_and_another_purpose_cannot_use_the_upload(self) -> None:
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: "cloud" if self.value() != "cloud" else "local"}))
        _answer, other = self.second_person()
        with self.assertRaises(IntentInvalid) as caught:
            self.preview(staged, other)
        self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))
        bob = self.service.authenticate_session("Bearer " + self.sign_up("team-reviewer")["session"])
        with self.assertRaises((IntentInvalid, IntentForbidden)):
            self.preview(staged, bob)
        test_only = self.staged(b'{"marker": "x"}')      # staged for the test-only purpose
        with self.assertRaises(IntentInvalid) as wrong:
            self.preview(test_only)
        self.assertEqual(uploads.UNAVAILABLE, str(wrong.exception))

    def test_a_person_who_is_not_an_administrator_cannot_stage_or_preview(self) -> None:
        bob = self.sign_up("team-reviewer")
        status, _headers, _answer = self.upload(json.dumps(self.document()).encode(), purpose=PURPOSE, session=bob["session"])
        self.assertEqual(403, status)
        person = self.service.authenticate_session("Bearer " + bob["session"])
        staged = self.stage(self.document())
        with self.assertRaises(IntentForbidden):
            self.service.preview(person, PURPOSE, "settings", self.params(staged))

    def test_the_file_content_is_never_recorded(self) -> None:
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: MARKER}))
        view = self.preview(staged)["preview"]
        digest = view.get("plan_digest") or "a" * 64
        outcome = self.confirm(staged, digest=digest, proof=self.proof(digest))
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertIn(MARKER, view["blocked"], "the preview tells the person who sent the file what is wrong with it")
        self.assertNotIn(MARKER, json.dumps(outcome) + self.everything_recorded() + self.audit_text())

    def test_a_lock_removal_is_refused_for_a_signed_in_session(self) -> None:
        self.store().change({"cloud.air_gapped_lock": True}, based_on=self.store().current().version, actor="test", reason="lock", may_remove_lock=False)
        staged = self.stage(self.document(**{"cloud.air_gapped_lock": False}))
        view = self.preview(staged)["preview"]
        self.assertIn("air-gapped lock can be removed only at the workstation", view["blocked"])
        self.assertIn(sii.TARGET, "settings")

    def other(self) -> str:
        return "cloud" if self.value() != "cloud" else "local"

    def test_a_mixed_file_applies_the_app_keys_and_lists_the_rest(self) -> None:
        stop_was = self.store().current().values[STOP_UNCONFIRMED]
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: self.other(), STOP_UNCONFIRMED: stop_was + 60}))
        view = self.preview(staged)["preview"]
        self.assertIsNone(view["blocked"], view)
        self.assertFalse(any("Not changed here" in line for line in view["changes"]), view["changes"])      # (W5: the list is its own field, not lines in changes)
        self.assertEqual([{"key": STOP_UNCONFIRMED, "command": sii.IMPORT_COMMAND}], view["skipped"])
        digest = view["plan_digest"]
        outcome = self.confirm(staged, digest=digest, proof=self.proof(digest))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual([{"key": STOP_UNCONFIRMED, "command": sii.IMPORT_COMMAND}], outcome["result"]["skipped"])
        self.assertIn("1 setting in the file was not changed", outcome["result"]["words"])
        self.assertEqual(stop_was, self.store().current().values[STOP_UNCONFIRMED], "the skipped value is unchanged in the store")
        self.assertEqual([NEW_PROJECTS_DEFAULT], outcome["result"]["changed"])

    def test_a_file_with_only_skipped_differences_gets_a_plain_answer_and_nothing_is_written(self) -> None:
        stop_was = self.store().current().values[STOP_UNCONFIRMED]
        version = self.store().current().version
        staged = self.stage(self.document(**{STOP_UNCONFIRMED: stop_was + 60}))
        view = self.preview(staged)["preview"]
        self.assertIn("Nothing in this file can be imported here", view["blocked"])
        self.assertIn(STOP_UNCONFIRMED, view["blocked"])
        digest = view["plan_digest"]
        outcome = self.confirm(staged, digest=digest, proof=self.proof(digest))
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertIn("Nothing in this file can be imported here", json.dumps(outcome))
        self.assertEqual(version, self.store().current().version)
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file(), "the upload is kept")

    def test_a_refusal_on_a_skipped_key_does_not_block_the_applied_ones(self) -> None:
        entry = {"id": "local-one", "kind": "local-model", "label": "Local one", "endpoint_id": "local-primary"}
        document = self.document(**{NEW_PROJECTS_DEFAULT: self.other(), MODELS_CONNECTIONS: [entry]})
        plan, _updates = self.store().import_plan(document)
        self.assertIsNotNone(self.store().import_refusal(plan), "the command line's judgement refuses a model connection in a file")
        staged = self.stage(document)
        view = self.preview(staged)["preview"]
        self.assertIsNone(view["blocked"], view)
        self.assertEqual([MODELS_CONNECTIONS], [item["key"] for item in view["skipped"]])
        self.assertEqual("forgecommand models add", view["skipped"][0]["command"])
        digest = view["plan_digest"]
        self.assertEqual("SUCCEEDED", self.confirm(staged, digest=digest, proof=self.proof(digest))["outcome"])
        self.assertEqual([], self.store().current().values[MODELS_CONNECTIONS])

    def test_the_plan_digest_covers_the_skipped_list(self) -> None:
        stop_was = self.store().current().values[STOP_UNCONFIRMED]
        staged = self.stage(self.document(**{NEW_PROJECTS_DEFAULT: self.other(), STOP_UNCONFIRMED: stop_was + 60}))
        resolved = types.SimpleNamespace(sha256=staged["sha256"], upload_id=staged["upload_id"], size=staged["size"], name="settings.json")
        plan, _updates, skipped = self.store().import_plan_filtered(self.document(**{NEW_PROJECTS_DEFAULT: self.other(), STOP_UNCONFIRMED: stop_was + 60}), frozenset(sii.APPLIED_KEYS))
        self.assertEqual([STOP_UNCONFIRMED], skipped)
        self.assertNotEqual(sii.plan_digest(resolved, plan, skipped, {}, self.person), sii.plan_digest(resolved, plan, [*skipped, "remote.service_restarts"], {}, self.person))

    def test_every_settings_key_is_either_applied_or_workstation_only(self) -> None:
        self.assertEqual(set(), set(sii.APPLIED_KEYS) & set(sii.WORKSTATION_ONLY))
        self.assertEqual(set(DEFAULTS), set(sii.APPLIED_KEYS) | set(sii.WORKSTATION_ONLY), "a new settings key must be placed in one of the two tables")
        self.assertTrue(all(sii.WORKSTATION_ONLY.values()), "each workstation-only key says why")


if __name__ == "__main__":
    unittest.main()


class PlanDigestEnvelopeTests(ImportWorld):
    """S4: the plan digest binds the intent type, target, upload id and digest, every applied parameter and the base state; each is changed between preview and confirm."""

    def wanted(self) -> dict:
        return self.document(**{NEW_PROJECTS_DEFAULT: "cloud" if self.value() != "cloud" else "local"})

    def test_a_changed_reason_upload_or_base_between_preview_and_confirm_is_refused(self) -> None:
        document = self.wanted()
        staged = self.stage(document)
        digest = self.preview(staged, reason="one")["preview"]["plan_digest"]
        was = self.value()
        outcome = self.confirm(staged, digest=digest, proof=self.proof(digest), reason="two")
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertIn("not what the preview showed", json.dumps(outcome))
        other = self.stage(document, name="other.json")      # (the same bytes under another upload id)
        outcome = self.confirm(other, digest=digest, proof=self.proof(digest), reason="one")
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual(was, self.value())
        self.store().change({NEW_PROJECTS_DEFAULT: "local" if self.value() == "cloud" else "cloud"}, based_on=self.store().current().version, actor="test", reason="moved", may_remove_lock=False)
        outcome = self.confirm(staged, digest=digest, proof=self.proof(digest), reason="one")
        self.assertEqual("FAILED", outcome["outcome"], outcome)

    def test_the_same_request_gives_the_same_digest_and_the_unchanged_confirm_applies(self) -> None:
        staged = self.stage(self.wanted())
        first = self.preview(staged, reason="same")["preview"]["plan_digest"]
        self.assertEqual(first, self.preview(staged, reason="same")["preview"]["plan_digest"])
        self.assertNotEqual(first, self.preview(staged, reason="other")["preview"]["plan_digest"])
        self.assertNotEqual(first, self.preview(staged)["preview"]["plan_digest"])
        self.assertEqual("SUCCEEDED", self.confirm(staged, digest=first, proof=self.proof(first), reason="same")["outcome"])

    def test_mutating_only_the_recorded_size_changes_the_digest(self) -> None:
        """S5: the upload's size is part of the canonical envelope, so a changed size alone gives another digest."""
        staged = self.stage(self.wanted())
        resolved = types.SimpleNamespace(sha256=staged["sha256"], upload_id=staged["upload_id"], size=staged["size"], name="settings.json")
        plan, _updates, skipped = self.store().import_plan_filtered(self.wanted(), frozenset(sii.APPLIED_KEYS))
        bigger = types.SimpleNamespace(sha256=staged["sha256"], upload_id=staged["upload_id"], size=staged["size"] + 1, name="settings.json")
        self.assertNotEqual(sii.plan_digest(resolved, plan, skipped, {}, self.person), sii.plan_digest(bigger, plan, skipped, {}, self.person))
