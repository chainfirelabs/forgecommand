"""PX-1e: ``skills.add`` takes ONE uploaded SKILL.md (the upload form) as well as a package digest (the command line's form).

The page stages the file (``POST /api/v1/uploads``, purpose ``skills.add``), asks for a preview (name, scope, size, the start of SKILL.md and the digest the package would have, plus a plan digest) and
confirms with that plan digest.  Nothing is written to the skill store before the confirm; the upload is spent only after the registry write commits.
"""
from __future__ import annotations

import hashlib
import json
import os
import unittest

from forgecommand import skill_store, uploads
from forgecommand.intents import IntentForbidden, IntentInvalid, Principal
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests import test_uploads as tu

PURPOSE = "skills.add"
TARGET = "my-skill"
SKILL_MD = b"# My skill\n\nWhen asked to tidy a file, keep the meaning and shorten the words.\n"
PROVENANCE = {"kind": "imported-file", "ref": "SKILL.md"}
MARKER = b"UPLOADED-SKILL-MARKER-77c1"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SkillUploadWorld(tu.UploadWorld):
    def store(self) -> skill_store.SkillStore:
        return skill_store.SkillStore(self.controller.settings.runtime_dir)

    def stored_objects(self) -> list[str]:
        directory = self.store().directory(create=False)
        return sorted(os.listdir(directory)) if directory.is_dir() else []

    def stage(self, body: bytes = SKILL_MD, *, session: str | None = None, name: str = "SKILL.md") -> dict:
        return self.staged(body, purpose=PURPOSE, name=name, session=session)

    def version(self) -> int:
        return SettingsStore(self.controller.db).current().version

    def skills(self) -> list[dict]:
        return SettingsStore(self.controller.db).current().skills

    def params(self, staged: dict, **extra: object) -> dict:
        return {"based_on": self.version(), "name": "My skill", "provenance": PROVENANCE, "scope": "deployment", "upload_id": staged["upload_id"], "upload_sha256": staged["sha256"], **extra}

    def preview(self, params: dict, principal: Principal | None = None) -> dict:
        return self.service.preview(principal or self.person, PURPOSE, TARGET, params)

    def confirm(self, params: dict, *, digest: str | None, principal: Principal | None = None, precondition: str | None = None) -> dict:
        principal = principal or self.person
        sent = dict(params)
        if digest is not None:
            sent["plan_digest"] = digest
        precondition = precondition or self.service.precondition(PURPOSE, TARGET, params, principal=principal)["precondition_digest"]
        envelope = self.service.new_envelope(PURPOSE, TARGET, sent, idempotency_key="sk-" + os.urandom(6).hex(), precondition_digest=precondition)
        return self.service.submit(principal, envelope)

    def would_be(self, body: bytes = SKILL_MD) -> str:
        return skill_store.manifest_digest({"SKILL.md": body})


class StageTests(SkillUploadWorld):
    def test_the_purpose_is_the_contract_row(self) -> None:
        purpose = uploads.PURPOSES[PURPOSE]
        self.assertEqual(256 * 1024, purpose.limit)
        self.assertEqual(PURPOSE, purpose.name)

    def test_a_skill_file_is_staged_and_the_answer_names_the_purpose(self) -> None:
        staged = self.stage()
        self.assertEqual((PURPOSE, len(SKILL_MD), hashlib.sha256(SKILL_MD).hexdigest()), (staged["purpose"], staged["size"], staged["sha256"]))

    def test_text_that_is_not_utf8_empty_or_holds_a_nul_is_refused_at_stage(self) -> None:
        for body, words in ((b"\xff\xfe not utf-8 \x80", "not UTF-8"), (b"", "empty"), (b"   \n\n", "empty"), (b"# skill\n\x00 binary", "binary data")):
            status, _h, answer = self.upload(body, purpose=PURPOSE, name="SKILL.md")
            self.assertEqual(400, status, (body, answer))
            self.assertIn(words, json.dumps(answer))
        self.assertEqual([], os.listdir(self.runtime()) if self.runtime().exists() else [])

    def test_a_file_over_256_kib_is_refused_at_stage(self) -> None:
        status, _h, answer = self.upload(b"a" * (256 * 1024 + 1), purpose=PURPOSE, name="SKILL.md")
        self.assertEqual(413, status, answer)
        status, _h, answer = self.upload(b"a" * (256 * 1024), purpose=PURPOSE, name="SKILL.md")
        self.assertEqual(200, status, answer)

    def test_a_read_only_sign_in_and_the_emergency_administrator_cannot_stage(self) -> None:
        base = dict(kind="human", auth_method="token", via="session", token_id="ps-zzzz")
        for principal, words in ((Principal("session:x", scopes=frozenset({"read"}), **base), "read-only"),
                                 (Principal("emerg", "human", frozenset({"work:submit"}), "emergency", "tok"), "emergency")):
            with self.assertRaises(IntentForbidden, msg=words) as caught:
                self.service.require_stage(principal, PURPOSE, 10)
            self.assertIn(words, str(caught.exception))

    def test_an_access_token_cannot_stage(self) -> None:
        token = self.bearer(self.people["alex-phone"])["Authorization"].split(" ", 1)[1]
        status, _h, answer = self.upload(SKILL_MD, purpose=PURPOSE, session=token)
        self.assertEqual(403, status, answer)


class OneFileTests(SkillUploadWorld):
    def test_a_one_file_skill_is_added_end_to_end_and_the_upload_is_spent_once(self) -> None:
        staged = self.stage(name="SKILL.md")
        params = self.params(staged, version="1")
        was = self.version()
        view = self.preview(params)["preview"]
        self.assertIsNone(view["blocked"], view)
        self.assertEqual({"name": "SKILL.md", "size": len(SKILL_MD), "sha256": staged["sha256"]}, view["upload"])
        package = view["package"]
        self.assertEqual(self.would_be(), package["digest"])
        self.assertEqual([{"path": "SKILL.md", "bytes": len(SKILL_MD)}], package["files"])
        self.assertEqual(["# My skill", "", "When asked to tidy a file, keep the meaning and shorten the words."], package["excerpt"])
        self.assertTrue(any(self.would_be()[:12] in line for line in view["changes"]), view["changes"])
        self.assertEqual("Register the skill", view["confirm_label"])
        self.assertEqual((was, []), (self.version(), self.stored_objects()), "a preview writes nothing: no setting and nothing in the skill store")
        outcome = self.confirm(params, digest=view["plan_digest"])
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(was + 1, self.version())
        entry = next(item for item in self.skills() if item["id"] == TARGET)
        self.assertEqual((self.would_be(), "registered", "deployment", "My skill", PROVENANCE), (entry["digest"], entry["status"], entry["scope"], entry["name"], entry["provenance"]))
        self.assertEqual({"SKILL.md": SKILL_MD}, self.store().read_package(entry["digest"]))
        self.assertEqual({"upload_id": staged["upload_id"], "purpose": PURPOSE, "size": len(SKILL_MD), "sha256": staged["sha256"], "package": self.would_be()}, outcome["result"]["upload"])
        self.assertEqual([], os.listdir(self.runtime()), "the committed add spent the upload")
        with self.assertRaises(IntentInvalid):
            self.confirm(params, digest=view["plan_digest"])
        self.assertEqual(was + 1, self.version(), "the upload is spent once")

    def test_the_cli_digest_form_is_unchanged(self) -> None:
        digest = self.store().add_package({"SKILL.md": SKILL_MD})
        params = {"based_on": self.version(), "name": "By digest", "digest": digest, "provenance": PROVENANCE}
        view = self.preview(params)["preview"]
        self.assertIsNone(view["blocked"], view)
        self.assertNotIn("plan_digest", view)
        self.assertNotIn("upload", view)
        reading = self.service.precondition(PURPOSE, TARGET, params, principal=self.person)
        envelope = self.service.new_envelope(PURPOSE, TARGET, params, idempotency_key="cli-d", precondition_digest=reading["precondition_digest"])
        self.assertEqual("SUCCEEDED", self.service.submit(self.person, envelope)["outcome"])

    def test_both_a_digest_and_an_upload_are_refused(self) -> None:
        staged = self.stage()
        params = self.params(staged, digest=self.would_be())
        with self.assertRaises(IntentInvalid) as caught:
            self.preview(params)
        self.assertIn("not both and not neither", str(caught.exception))
        self.assertIn("(example: forgecommand skill add /path/to/skill-folder)", str(caught.exception))
        self.assertEqual([], self.stored_objects())

    def test_neither_a_digest_nor_an_upload_is_refused(self) -> None:
        params = {"based_on": self.version(), "name": "No package", "provenance": PROVENANCE}
        with self.assertRaises(IntentInvalid) as caught:
            self.preview(params)
        self.assertIn("digest", str(caught.exception))
        self.assertIn("Nothing was changed", str(caught.exception))

    def test_half_an_upload_named_is_refused(self) -> None:
        staged = self.stage()
        params = self.params(staged)
        del params["upload_sha256"]
        with self.assertRaises(IntentInvalid) as caught:
            self.preview(params)
        self.assertIn("both upload_id and upload_sha256", str(caught.exception))

    def test_another_sessions_account_and_purposes_upload_is_refused(self) -> None:
        staged = self.stage()
        params = self.params(staged)
        _answer, other_session = self.second_person()
        with self.assertRaises(IntentInvalid) as caught:
            self.preview(params, other_session)
        self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))
        bob = self.service.authenticate_session("Bearer " + self.sign_up("team-reviewer")["session"])
        with self.assertRaises((IntentInvalid, IntentForbidden)):
            self.preview(params, bob)
        other = self.staged(json.dumps({"marker": "x"}).encode(), purpose=tu.PURPOSE, name="export.json")      # (an upload staged for another purpose)
        with self.assertRaises(IntentInvalid) as caught:
            self.preview(self.params(other))
        self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file(), "a refusal never spends the upload")
        self.assertEqual([], self.stored_objects())

    def test_a_changed_file_is_refused_at_confirm_and_nothing_is_stored(self) -> None:
        staged = self.stage()
        params = self.params(staged)
        view = self.preview(params)["preview"]
        reading = self.service.precondition(PURPOSE, TARGET, params, principal=self.person)["precondition_digest"]
        (self.runtime() / staged["upload_id"]).write_bytes(SKILL_MD + b"\nExtra line added after the preview.\n")
        with self.assertRaises(IntentInvalid):      # (the precondition read refuses a changed file too)
            self.service.precondition(PURPOSE, TARGET, params, principal=self.person)
        with self.assertRaises(IntentInvalid) as caught:      # (the confirm's own validation re-hashes the file: refused before anything is judged)
            self.confirm(params, digest=view["plan_digest"], precondition=reading)
        self.assertEqual(uploads.UNAVAILABLE, str(caught.exception))
        self.assertEqual([], self.stored_objects())
        self.assertFalse(any(item["id"] == TARGET for item in self.skills()))

    def test_a_forged_or_missing_plan_digest_is_refused_with_nothing_stored(self) -> None:
        staged = self.stage()
        params = self.params(staged)
        view = self.preview(params)["preview"]
        for digest in ("0" * 64, None, uploads.envelope_digest("skills.add", TARGET, staged["upload_id"], staged["sha256"], staged["size"], {"name": "Other"}, {})):
            outcome = self.confirm(params, digest=digest)
            self.assertEqual("FAILED", outcome["outcome"], outcome)
            self.assertEqual([], self.stored_objects())
        self.assertFalse(any(item["id"] == TARGET for item in self.skills()))
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file(), "a refused confirm keeps the upload until it expires")
        self.assertEqual("SUCCEEDED", self.confirm(params, digest=view["plan_digest"])["outcome"])

    def test_a_plan_digest_binds_the_name_the_scope_and_the_settings_version(self) -> None:
        staged = self.stage()
        params = self.params(staged)
        first = self.preview(params)["preview"]["plan_digest"]
        self.assertEqual(first, self.preview(params)["preview"]["plan_digest"])
        self.assertNotEqual(first, self.preview({**params, "name": "Another name"})["preview"]["plan_digest"])
        self.assertNotEqual(first, self.preview({**params, "version": "2"})["preview"]["plan_digest"])
        outcome = self.confirm({**params, "name": "Another name"}, digest=first)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual([], self.stored_objects())

    def test_a_package_that_fails_the_stores_checks_is_blocked_at_preview_and_never_stored(self) -> None:
        for body, words in ((b"password = hunter2-" + b"AKIA" + b"IOSFODNN7EXAMPLE\n-----BEGIN RSA PRIVATE KEY-----\nabc\n", "secret"),):
            staged = self.stage(body)
            with self.assertRaises(IntentInvalid) as caught:
                self.preview(self.params(staged))
            self.assertIn(words, str(caught.exception))
        self.assertEqual([], self.stored_objects())

    def test_an_add_that_the_registry_refuses_leaves_the_upload_and_the_store_untouched(self) -> None:
        staged = self.stage()
        params = self.params(staged)
        view = self.preview(params)["preview"]
        before = self.stored_objects()
        outcome = self.confirm({**params, "based_on": params["based_on"] + 5}, digest=view["plan_digest"])
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual(before, self.stored_objects())
        self.assertTrue((self.runtime() / staged["upload_id"]).is_file())

    def test_no_file_content_reaches_a_record(self) -> None:
        staged = self.stage(SKILL_MD + MARKER + b"\n")
        params = self.params(staged)
        view = self.preview(params)["preview"]
        outcome = self.confirm(params, digest=view["plan_digest"])
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        rows = json.dumps([dict(row) for table in ("audit_events", "controller_intents") for row in self.controller.db.query(f"SELECT * FROM {table}")], default=str)
        self.assertNotIn(MARKER.decode(), rows)
        self.assertIn(staged["sha256"], rows)


class AuthorityTests(SkillUploadWorld):
    def test_the_same_principals_may_add_by_upload_as_by_digest(self) -> None:
        """No widening: a request the registry refuses for a digest is refused for an upload, before the file is looked at."""
        staged = self.stage()
        base = dict(kind="human", auth_method="token", via="session", token_id=self.person.token_id)
        read_only = Principal("session:ro", scopes=frozenset({"read"}), **base)
        with self.assertRaises(IntentForbidden):
            self.service.preview(read_only, PURPOSE, TARGET, self.params(staged))
        self.assertEqual([], self.stored_objects())

    def test_an_unknown_scope_is_refused_like_the_digest_form(self) -> None:
        staged = self.stage()
        with self.assertRaises((IntentInvalid, IntentForbidden)):
            self.preview(self.params(staged, scope="project:not-registered"))
        self.assertEqual([], self.stored_objects())


if __name__ == "__main__":
    unittest.main()
