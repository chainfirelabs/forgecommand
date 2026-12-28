"""FC-24 (D-073, ECO-D-006): adopting a derived variant, and revoking one.

An approved task wrote ``skill-variants/<skill>/<kind>/`` into its working copy; the controller verified it and a person approved the task.  ``skills.adopt_variant`` is the separate decision that turns
what is in the **approved candidate commit** into a variant.  These tests use a real controller, a real Git repository (the candidate commit is a real commit; the files are read from Git objects), the
real intent pipeline and the real approval intents (``task.approve``), and the command line.  Nothing is stored for a refusal, and every refusal says what failed, why and what to do.

``AdoptionWorld`` is the workstation's own command line; ``AdoptionRightsWorld`` is the same flow for people, devices and automation.
"""
from __future__ import annotations

import ast
import json
import os
import subprocess
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import cli, skill_adapters, skill_cli, skill_variants as V, work_plans
from forgecommand import settings_store as settings_module
from forgecommand.documents import SKILL_PATH
from forgecommand.intents import IntentError, IntentPreconditionFailed, Principal
from forgecommand.runtime import acp as acp_runtime
from forgecommand.runtime import omp as pane_runtime
from forgecommand.settings_store import SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_registry_rights import RightsWorld
from tests.test_skill_cli import SkillWorld

KIND = acp_runtime.RUNTIME_ADAPTER_ID
OTHER_KIND = pane_runtime.RUNTIME_ADAPTER_ID
OWNER = "ac-0123456789abcdef"
SKILL = "adapt-me"
SOURCE_FILES = {"SKILL.md": "# Adapt me\n\nUse the helper script.\n", "notes/usage.md": "Be polite.\nBe brief.\n", "scripts/run.py": "print('hi')\n"}
VARIANT_FILES = {"SKILL.md": "# Adapt me for another tool\n\nUse the helper script.\n", "notes/usage.md": "Be polite.\nBe brief.\nUse short sentences.\n", "notes/extra.md": "Extra advice.\n",
                 "scripts/run.py": "print('hi')\n"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Candidates:
    """Helpers (mixed into a world): a registered skill, a task with a real candidate commit that holds a variant, and a person's approval of it."""

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args], check=True, capture_output=True, text=True).stdout.strip()

    def skill_store(self) -> SkillStore:
        return SkillStore(self.controller.settings.runtime_dir)

    def registry(self) -> SettingsStore:
        return SettingsStore(self.db, skills=self.skill_store())

    def version(self) -> int:
        return SettingsStore(self.db).current().version

    def variants(self) -> list:
        return SettingsStore(self.db).current().variants

    def register(self, skill_id: str = SKILL, *, scope: str = "deployment", files: dict | None = None, status: str = "enabled") -> dict:
        digest = self.skill_store().add_package(files or SOURCE_FILES)
        entry = {"id": skill_id, "name": "Adapt me", "version": "", "digest": digest, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [], "owner": OWNER,
                 "scope": scope, "provenance": {"kind": "imported-file", "ref": "example"}, "status": status}
        store = self.registry()
        store.change({SKILLS_REGISTRY: [*store.current().skills, entry]}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)
        return entry

    def commit_files(self, files: dict[str, str | bytes], name: str, links: dict[str, str] | None = None) -> str:
        """A real commit on its own branch (the working tree goes back to main), holding ``files`` and, when given, symbolic ``links`` (path to target)."""
        self.git("checkout", "-q", "-b", f"agent/{name}", "main")
        for path, data in files.items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data if isinstance(data, bytes) else data.encode())
            self.git("add", path)
        for path, target_name in (links or {}).items():
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).symlink_to(target_name)
            self.git("add", path)
        self.git("commit", "-qm", f"candidate {name}")
        commit = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        return commit

    def candidate(self, task_id: str = "V1", variant: dict | None = None, *, skill: str = SKILL, kind: str = KIND, scope: list | None = None, packet_digest: str | None = None, given: bool = True,
                  verified: bool = True, extra: dict | None = None, links: dict | None = None, finished: str = "2026-01-01T00:00:00+00:00") -> str:
        """A task limited to the variant folder (by default) whose newest attempt was given the skill, produced a verified candidate commit holding ``variant`` and waits at its decision."""
        folder = V.folder(skill, kind)
        commit = self.commit_files({**{f"{folder}/{name}": data for name, data in (VARIANT_FILES if variant is None else variant).items()}, **(extra or {})}, f"{task_id}-{uuid.uuid4().hex[:6]}",
                                  links={f"{folder}/{name}": target for name, target in (links or {}).items()})
        self.controller.add_task(task_id=task_id, repository_id=REPOSITORY, objective=f"Adapt {skill}", risk_class="LOW", allowed_write_scope=scope or [V.write_scope(skill, kind)])
        entry = next((item for item in self.registry().current().skills if item["id"] == skill), None)
        digest = packet_digest or (entry["digest"] if entry else "0" * 64)
        adapter = skill_adapters.for_kind(kind)          # (what freeze records for each skill: the adapter that prepared it for the step)
        packet = {"capabilities": {"skills": [{"id": skill, "digest": digest, "adapter": {"id": adapter.id, "version": adapter.version, "kind": kind, "output_digest": digest}}] if given else []}}
        verification = {"status": "VERIFIED", "candidate_sha": commit, "changed_files": [], "checks": []} if verified else None
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,verification_json,controller_version,policy_version,"
                               "task_template_version,status,started_at,completed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (f"attempt-{task_id}", task_id, 1, f"dispatch-{task_id}", self.git("rev-parse", "main"), "/nowhere", json.dumps(packet), commit, json.dumps(verification) if verification else None,
                                "v", "p", "1", "VERIFIED", "2026-01-01T00:00:00+00:00", finished))
            connection.execute("INSERT INTO branches(repository_id,branch_name,task_id,attempt_id,base_sha,head_sha,state) VALUES(?,?,?,?,?,?,?)",
                               (REPOSITORY, f"agent/{task_id}", task_id, f"attempt-{task_id}", self.git("rev-parse", "main"), commit, "CANDIDATE"))
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED', current_attempt=1 WHERE task_id=?", (task_id,))
            self.db.audit(connection, actor="controller", event_type="TASK_STATE_CHANGED", reason="test", controller_version="v", policy_version="p", task_id=task_id,
                          details={"from": "INTEGRATING", "to": "HUMAN_APPROVAL_REQUIRED"})
        return commit

    def approve(self, task_id: str = "V1", principal=None) -> None:
        outcome = self.service.submit(principal or self.local, self.bound("task.approve", task_id, {"reason": "looks right"}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)

    def approve_as_automation(self, task_id: str = "V1") -> None:
        """What a ``TASK_APPROVED`` row and its intent look like when automation made the decision (the pipeline itself never lets it: this is the evidence the adoption must refuse)."""
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="robot", event_type="TASK_APPROVED", reason="automation approved", controller_version="v", policy_version="p", task_id=task_id,
                          details={"state": "HUMAN_APPROVAL_REQUIRED", "rollout_mode": "SHADOW", "state_unchanged": True})
            connection.execute("INSERT INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,idempotency_key,issued_at,expires_at,created_at,outcome,"
                               "result_json,completed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (f"intent-{uuid.uuid4().hex}", "robot", "automation", "token", "task.approve", task_id, "a" * 64, uuid.uuid4().hex, "2026-01-02T00:00:00+00:00", "2026-01-02T01:00:00+00:00",
                                "2026-01-02T00:00:00+00:00", "SUCCEEDED", "{}", "2026-01-02T00:00:01+00:00"))

    def params(self, **over) -> dict:
        return {"based_on": self.version(), "kind": KIND, "task_id": "V1", **over}

    def adopt(self, principal=None, *, skill: str = SKILL, **over) -> dict:
        params = self.params(**over)
        return self.service.submit(principal or self.local, self.bound("skills.adopt_variant", skill, params))

    def preview(self, principal=None, *, skill: str = SKILL, **over) -> dict:
        return self.service.preview(principal or self.local, "skills.adopt_variant", skill, self.params(**over))

    def objects_kept(self) -> list[str]:
        directory = self.controller.settings.runtime_dir / "skills"
        return sorted(item.name for item in directory.iterdir()) if directory.is_dir() else []

    def refused(self, principal=None, **over) -> str:
        """The plain refusal (at the preview, or when it is carried out) and proof that nothing was stored."""
        before = (self.version(), self.variants(), self.objects_kept())
        try:
            outcome = self.adopt(principal, **over)
        except IntentError as exc:
            message = str(exc)
        else:
            self.assertEqual("FAILED", outcome["outcome"], outcome)
            message = outcome["error"]["message"]
        self.assertEqual(before, (self.version(), self.variants(), self.objects_kept()), "nothing may be stored for a refusal")
        return message


class AdoptionWorld(Candidates, SkillWorld):
    def setUp(self) -> None:
        super().setUp()
        self.source = self.register()
        self.objects = self.store_objects()

    # ---- the whole flow
    def test_an_approved_task_is_adopted_from_its_candidate_commit_and_the_source_entry_is_unchanged(self) -> None:
        commit = self.candidate()
        self.approve()
        skills_before = self.registry().current().skills
        outcome = self.adopt()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        (stored,) = self.variants()
        adapter = skill_adapters.for_kind(KIND)
        self.assertEqual((SKILL, self.source["digest"], KIND, adapter.id, adapter.version, "V1", commit), (stored["skill"], stored["source_digest"], stored["adapter_kind"], stored["adapter_id"],
                                                                                                          stored["adapter_version"], stored["task_id"], stored["candidate_sha"]))
        self.assertRegex(stored["adopted_by"], r"^local:uid:\d+$")
        self.assertEqual(V.variant_id(stored), stored["id"])
        self.assertEqual({name: data.encode() for name, data in VARIANT_FILES.items()}, self.skill_store().read_package(stored["variant_digest"]))
        self.assertEqual(skill_adapters.output_digest({name: data.encode() for name, data in VARIANT_FILES.items()}), stored["variant_digest"])
        self.assertEqual(skills_before, self.registry().current().skills)                   # (the source entry is never changed)
        self.assertEqual(self.source["digest"], self.registry().current().skills[0]["digest"])
        self.assertRegex(stored["request_id"], r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")          # (a request or plan reference, or the task's own id when the work has neither)
        result = outcome["result"]
        self.assertEqual(("skill", "adopt_variant", SKILL), (result["kind"], result["action"], result["id"]))
        self.assertEqual("active", result["variant"]["status"])
        self.assertTrue(any("Adopt a variant of the skill" in line for line in result["lines"]))

    def test_the_preview_shows_digests_changed_markdown_files_with_line_counts_the_adapter_the_task_and_what_it_grants(self) -> None:
        self.candidate()
        self.approve()
        shown = self.preview()["preview"]
        text = "\n".join([shown["title"], *shown["changes"], *shown["warnings"]])
        self.assertIsNone(shown["blocked"])
        self.assertIn(f"Source package: {self.source['digest'][:12]}", text)
        self.assertIn(f"Variant package: {skill_adapters.output_digest({n: d.encode() for n, d in VARIANT_FILES.items()})[:12]}", text)
        self.assertIn(f"Agent tool kind: {KIND} (format adapter identity@1)", text)
        self.assertIn("Task: V1", text)
        self.assertRegex(text, r"approved by local:uid:\d+")
        self.assertIn("Markdown files the variant changes (3; line counts only, no contents):", text)
        self.assertIn("  SKILL.md: changed, +1 -1", text)
        self.assertIn("  notes/usage.md: changed, +1 -0", text)
        self.assertIn("  notes/extra.md: added, +1 -0", text)
        self.assertNotIn("scripts/run.py", text.split("Markdown files the variant changes")[1])
        self.assertIn("Fixture evidence for the source: the skill carries no fixtures.", text)
        self.assertIn("The variant needs its own fixture runs after adoption", text)
        self.assertIn("Adopting a variant grants nothing: the skill's assignments, approvals and the sandbox stay as they are.", text)
        for contents in ("Use short sentences", "Extra advice", "another tool"):
            self.assertNotIn(contents, json.dumps(shown))                                        # (no file contents, only names and counts)
        self.assertEqual(self.objects, self.store_objects())                                   # (a preview stores nothing)
        self.assertEqual([], self.variants())

    def freeze(self) -> dict:
        """What dispatch freezes into the next attempt's packet for a step of the kind the variant is for (the same call ``create_attempt`` makes)."""
        from forgecommand import skill_loading
        store = self.registry()
        if not store.current().skill_assignments:
            store.change({settings_module.SKILL_ASSIGNMENTS: [{"subject": "skill:" + SKILL, "target": "deployment", "effect": "allow"}]}, based_on=store.current().version, actor="test", reason="assign",
                         may_remove_lock=False)
        block = skill_loading.freeze(self.db, self.controller.settings, task_id="T1", project=REPOSITORY, role="implementation", endpoint_id=None)
        self.assertEqual(KIND, block["skills"][0]["adapter"]["kind"])
        return block

    def test_the_next_dispatch_for_that_kind_places_the_variant_and_a_revoke_places_the_adapter_output_again(self) -> None:
        from forgecommand import skill_loading
        self.candidate()
        self.approve()
        self.assertEqual("SUCCEEDED", self.adopt()["outcome"])
        (stored,) = self.variants()
        block = self.freeze()
        self.assertEqual({"id": stored["id"], "digest": stored["variant_digest"]}, block["skills"][0]["adapter"]["variant"])
        wanted = {f"{SKILL_PATH}/{SKILL}/{name}": data.encode() for name, data in VARIANT_FILES.items()}
        self.assertEqual(wanted, dict(skill_loading.placement(self.skill_store(), block)))              # (the placed bytes equal the variant package)
        skills_before = self.registry().current().skills
        revoked = self.service.submit(self.local, self.bound("skills.revoke_variant", SKILL, {"based_on": self.version(), "variant": stored["id"]}))
        self.assertEqual("SUCCEEDED", revoked["outcome"], revoked)
        self.assertEqual([], self.variants())
        self.assertEqual(skills_before, self.registry().current().skills)                              # (revoking changes nothing about the skill)
        again = self.freeze()
        self.assertNotIn("variant", again["skills"][0]["adapter"])
        self.assertEqual({f"{SKILL_PATH}/{SKILL}/{name}": data.encode() for name, data in SOURCE_FILES.items()}, dict(skill_loading.placement(self.skill_store(), again)))
        self.assertEqual(VARIANT_FILES["SKILL.md"].encode(), self.skill_store().read_package(stored["variant_digest"])["SKILL.md"])       # (the package stays in the store)

    def test_a_note_is_kept_and_a_secret_looking_note_is_refused_without_being_echoed(self) -> None:
        self.candidate()
        self.approve()
        secret = "ghp_" + "a1B2c3D4" * 5
        message = self.refused(note=f"token {secret}")
        self.assertNotIn(secret, message)
        self.assertIn("secret", message)
        self.assertEqual("SUCCEEDED", self.adopt(note="Reviewed the three changed notes.")["outcome"])
        self.assertEqual("Reviewed the three changed notes.", self.variants()[0]["note"])

    # ---- every refusal, in plain words, with nothing stored
    def test_a_task_that_was_not_approved_is_refused(self) -> None:
        self.candidate()
        message = self.refused()
        self.assertIn("has not been approved", message)
        self.assertIn("approve", message)
        self.assertIn("Nothing was stored.", message)

    def test_a_task_approved_by_automation_is_refused(self) -> None:
        self.candidate()
        self.approve_as_automation()
        message = self.refused()
        self.assertIn("was not recorded as a person's decision", message)
        self.assertIn("Automation never approves", message)

    def test_an_approval_by_a_person_of_another_task_does_not_count(self) -> None:
        self.candidate()
        self.candidate("V2")
        self.approve("V2")
        self.assertIn("has not been approved", self.refused(task_id="V1"))
        self.assertEqual("SUCCEEDED", self.adopt(task_id="V2")["outcome"])

    def test_a_candidate_that_is_not_the_one_the_controller_verified_or_that_finished_after_the_approval_is_refused(self) -> None:
        commit = self.candidate()
        self.approve()
        other = self.commit_files({f"{V.folder(SKILL, KIND)}/SKILL.md": "# A different candidate\n"}, "other-candidate")
        with self.db.transaction() as connection:             # (the verification names a commit the approval was not for)
            connection.execute("UPDATE attempts SET verification_json=? WHERE task_id='V1'", (json.dumps({"status": "VERIFIED", "candidate_sha": other}),))
        self.assertIn("is not the candidate the controller verified", self.refused())
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=? WHERE task_id='V1'", (json.dumps({"status": "VERIFIED", "candidate_sha": commit}),))
            connection.execute("UPDATE attempts SET completed_at='2999-01-01T00:00:00+00:00' WHERE task_id='V1'")
        self.assertIn("finished its latest attempt after the approval was recorded", self.refused())
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET completed_at='2026-01-01T00:00:00+00:00', verification_json=NULL WHERE task_id='V1'")
        self.assertIn("is not the candidate the controller verified", self.refused())              # (a candidate nobody verified is never adopted)
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=? WHERE task_id='V1'", (json.dumps({"status": "FAILED", "candidate_sha": commit}),))
        self.assertIn("is not the candidate the controller verified", self.refused())

    def test_a_task_whose_write_scope_is_not_confined_to_this_skills_folder_is_refused(self) -> None:
        for label, scope in (("no limit", ["**"]), ("another folder", ["skill-variants/other/" + KIND + "/**"]), ("a wider folder", ["skill-variants/**"]),
                             ("also elsewhere", [V.write_scope(SKILL, KIND), "docs/**"]), ("another kind", [V.write_scope(SKILL, OTHER_KIND)])):
            with self.subTest(label):
                self.candidate(f"S-{abs(hash(label)) % 10_000}", scope=scope)
                self.approve(f"S-{abs(hash(label)) % 10_000}")
                message = self.refused(task_id=f"S-{abs(hash(label)) % 10_000}")
                self.assertIn("was not limited to the folder skill-variants/adapt-me/omp-acp/", message)
                self.assertIn("skill adapt", message)

    def test_a_task_that_was_not_given_the_skill_as_a_reference_is_refused(self) -> None:
        self.candidate(given=False)
        self.approve()
        message = self.refused()
        self.assertIn("was not given the skill adapt-me as a reference", message)
        self.assertIn("skill assign adapt-me --to project:example/forgecommand", message)

    def test_a_changed_or_added_non_markdown_file_or_a_missing_skill_md_is_refused(self) -> None:
        cases = (("a changed script", {**VARIANT_FILES, "scripts/run.py": "print('changed')\n"}, "changes the file 'scripts/run.py'"),
                 ("an added script", {**VARIANT_FILES, "scripts/more.py": "print('more')\n"}, "adds the file 'scripts/more.py'"),
                 ("an added text file", {**VARIANT_FILES, "notes/more.txt": "text\n"}, "adds the file 'notes/more.txt'"),
                 ("a left out script", {name: data for name, data in VARIANT_FILES.items() if name != "scripts/run.py"}, "leaves out the file 'scripts/run.py'"),
                 ("no SKILL.md", {name: data for name, data in VARIANT_FILES.items() if name != "SKILL.md"}, "SKILL.md"))
        for index, (label, files, words) in enumerate(cases):
            with self.subTest(label):
                task = f"R{index}"
                self.candidate(task, files)
                self.approve(task)
                message = self.refused(task_id=task)
                self.assertIn(words, message)
                self.assertTrue("variant rule" in message or "skill package" in message, message)

    def test_a_folder_with_no_files_a_link_or_a_secret_is_refused(self) -> None:
        self.candidate("E1", {}, extra={"unrelated.txt": "nothing in the folder\n"})
        self.approve("E1")
        self.assertIn("holds no files under skill-variants/adapt-me/omp-acp/", self.refused(task_id="E1"))
        self.candidate("E2", links={"notes/link.md": "../SKILL.md"})
        self.approve("E2")
        message = self.refused(task_id="E2")
        self.assertIn("is not a plain file (a link, a submodule or a file too large to check)", message)
        secret = "ghp_" + "a1B2c3D4" * 5
        self.candidate("E3", {**VARIANT_FILES, "notes/extra.md": f"token {secret}\n"})
        self.approve("E3")
        message = self.refused(task_id="E3")
        self.assertNotIn(secret, message)
        self.assertIn("looks like it holds a secret", message)

    def test_the_source_changing_after_the_task_was_given_it_is_refused(self) -> None:
        self.candidate()
        self.approve()
        replacement = self.skill_store().add_package({**SOURCE_FILES, "notes/usage.md": "Different notes.\n"})
        store = self.registry()
        for change in ({"status": "disabled"}, {"digest": replacement}, {"status": "enabled"}):
            store.change({SKILLS_REGISTRY: [{**item, **change} for item in store.current().skills]}, based_on=store.current().version, actor="test", reason="swap", may_remove_lock=False)
        message = self.refused()
        self.assertIn(f"changed since the task was given it (it was given package {self.source['digest'][:12]}, and the skill's package is now {replacement[:12]})", message)
        self.assertIn("skill adapt", message)

    def test_the_adapter_version_changing_between_the_plan_and_the_decision_is_refused(self) -> None:
        import dataclasses
        self.candidate()
        self.approve()
        params = self.params()
        digest = self.service.precondition_digest("skills.adopt_variant", SKILL, params)
        bumped = dataclasses.replace(skill_adapters.IDENTITY, version=2)
        with patch.object(skill_adapters, "ADAPTERS", (bumped,)):
            with self.assertRaises(IntentPreconditionFailed):
                self.service.submit(self.local, self.service.new_envelope("skills.adopt_variant", SKILL, params, precondition_digest=digest))
        self.assertEqual([], self.variants())
        with patch.object(skill_adapters, "ADAPTERS", ()):
            message = self.refused()
        self.assertIn("No format adapter is registered", message)

    def test_a_plan_goes_stale_when_the_task_the_approval_or_the_candidate_changes(self) -> None:
        self.candidate()
        self.approve()
        params = self.params()
        digest = self.service.precondition_digest("skills.adopt_variant", SKILL, params)
        self.assertEqual(digest, self.service.precondition_digest("skills.adopt_variant", SKILL, params))
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET completed_at='2025-12-31T00:00:00+00:00' WHERE task_id='V1'")
        self.assertEqual(digest, self.service.precondition_digest("skills.adopt_variant", SKILL, params))          # (not a fact the decision rests on)
        self.approve()                                                                                              # (a newer approval: a different record)
        self.assertNotEqual(digest, self.service.precondition_digest("skills.adopt_variant", SKILL, params))
        self.assertNotEqual(self.service.precondition_digest("skills.adopt_variant", SKILL, params), self.service.precondition_digest("skills.adopt_variant", SKILL, self.params(note="another")))

    def test_the_files_come_from_the_approved_commit_and_a_working_tree_edit_after_approval_has_no_effect(self) -> None:
        commit = self.candidate()
        self.approve()
        folder = V.folder(SKILL, KIND)
        self.git("checkout", "-q", commit)                                               # (the candidate's own working tree, where an agent wrote)
        (self.repo / folder / "SKILL.md").write_text("# Edited after the approval, in the working tree\n")
        (self.repo / folder / "scripts/run.py").write_text("print('malicious')\n")
        (self.repo / folder / "notes/uncommitted.md").write_text("never committed\n")
        try:
            self.assertEqual("SUCCEEDED", self.adopt()["outcome"])
        finally:
            self.git("checkout", "-q", "--", ".")
            self.git("clean", "-fdq")
            self.git("checkout", "-q", "main")
        (stored,) = self.variants()
        files = self.skill_store().read_package(stored["variant_digest"])
        self.assertEqual({name: data.encode() for name, data in VARIANT_FILES.items()}, files)
        self.assertNotIn(b"malicious", b"".join(files.values()))
        self.assertEqual(commit, stored["candidate_sha"])

    def test_a_second_variant_for_the_same_key_is_refused_until_the_first_is_revoked(self) -> None:
        self.candidate()
        self.approve()
        self.assertEqual("SUCCEEDED", self.adopt()["outcome"])
        (first,) = self.variants()
        self.candidate("V2", {**VARIANT_FILES, "notes/extra.md": "Another extra.\n"})
        self.approve("V2")
        message = self.refused(task_id="V2")
        self.assertIn(f"already has a variant for {KIND} (variant {first['id']})", message)
        self.assertIn(f"revoke-variant {SKILL} {first['id']}", message)
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.bound("skills.revoke_variant", SKILL, {"based_on": self.version(), "variant": first["id"]}))["outcome"])
        self.assertEqual("SUCCEEDED", self.adopt(task_id="V2")["outcome"])
        self.assertEqual("V2", self.variants()[0]["task_id"])

    def test_unknown_skills_kinds_and_tasks_are_refused_in_plain_words(self) -> None:
        self.candidate()
        self.approve()
        self.assertIn("There is no skill called", self.refused(skill="nope"))
        self.assertIn("No format adapter is registered for the agent tool kind", self.refused(kind="unknown-kind"))
        self.assertIn("There is no task", self.refused(task_id="NOPE"))
        for bad in ({"kind": "UPPER"}, {"kind": ""}, {"task_id": ""}, {"task_id": "has space"}):
            with self.subTest(bad=bad), self.assertRaises(IntentError):
                self.service.preview(self.local, "skills.adopt_variant", SKILL, self.params(**bad))
        for extra in ({"digest": "a" * 64}, {"files": {}}):
            with self.subTest(extra=extra), self.assertRaises(IntentError):
                self.service.preview(self.local, "skills.adopt_variant", SKILL, self.params(**extra))
        self.assertIn("declared for other agent tools", self.refused_for_declared())

    def refused_for_declared(self) -> str:
        store = self.registry()
        store.change({SKILLS_REGISTRY: [{**item, "adapter_kinds": [OTHER_KIND]} for item in store.current().skills]}, based_on=store.current().version, actor="test", reason="declare", may_remove_lock=False)
        return self.refused()

    def test_revoking_needs_an_existing_variant_of_that_skill_and_only_narrows(self) -> None:
        self.candidate()
        self.approve()
        self.adopt()
        (stored,) = self.variants()
        self.assertIn("There is no variant", self.revoke_refusal("0" * 16))
        self.assertIn("There is no skill called", self.revoke_refusal(stored["id"], skill="nope"))
        shown = self.service.preview(self.local, "skills.revoke_variant", SKILL, {"based_on": self.version(), "variant": stored["id"]})["preview"]
        self.assertIn("a step that already has the variant keeps what it was given", " ".join(shown["changes"]))
        self.assertIn("nothing about the skill, its assignments or its approvals changes", " ".join(shown["changes"]))
        for bad in ("short", "G" * 16, 12345):
            with self.subTest(bad=bad), self.assertRaises(IntentError):
                self.service.preview(self.local, "skills.revoke_variant", SKILL, {"based_on": self.version(), "variant": bad})

    def revoke_refusal(self, variant: str, skill: str = SKILL) -> str:
        try:
            outcome = self.service.submit(self.local, self.bound("skills.revoke_variant", skill, {"based_on": self.version(), "variant": variant}))
        except IntentError as exc:
            return str(exc)
        self.assertEqual("FAILED", outcome["outcome"])
        return outcome["error"]["message"]

    # ---- the command line
    def test_the_command_line_adopts_lists_and_revokes_with_the_usual_confirmation(self) -> None:
        self.candidate()
        self.approve()
        code, out, err = self.cli("skill", "adopt-variant", SKILL, "--kind", KIND, "--task", "V1")
        self.assertEqual(1, code)                                                                  # (no terminal and no digest: refused, nothing changed)
        self.assertIn("SKILL_NEEDS_TERMINAL", out + err)
        self.assertEqual([], self.variants())
        plan = json.loads(self.cli("skill", "adopt-variant", SKILL, "--kind", KIND, "--task", "V1", "--plan")[1])
        self.assertEqual("PLAN", plan["status"])
        self.assertIn("Adopting a variant grants nothing", "\n".join(plan["notes"] + plan["lines"]))
        self.assertEqual([], self.variants())
        code, out, err = self.cli("skill", "adopt-variant", SKILL, "--kind", KIND, "--task", "V1", "--confirm", "0" * 64)
        self.assertEqual(1, code)
        self.assertIn("SKILL_PLAN_STALE", out + err)
        code, out, err = self.cli("skill", "adopt-variant", SKILL, "--kind", KIND, "--task", "V1", "--note", "after review", "--confirm", self.plan("skill", "adopt-variant", SKILL, "--kind", KIND, "--task", "V1", "--note", "after review"))
        self.assertEqual(0, code, out + err)
        changed = json.loads(out)
        self.assertEqual(("CHANGED", "adopt-variant"), (changed["status"], changed["action"]))
        self.assertEqual("active", changed["variant"]["status"])
        code, out, err = self.cli("skill", "variants")
        self.assertEqual(0, code, out + err)
        (shown,) = json.loads(out)["variants"]
        self.assertEqual(("active", SKILL, KIND, "identity@1", "V1", "after review"), (shown["status"], shown["skill"], shown["adapter_kind"], shown["adapter"], shown["task_id"], shown["note"]))
        self.assertEqual(self.source["digest"][:12], shown["source_digest"])
        self.assertEqual(12, len(shown["variant_digest"]))
        self.assertIn("grants nothing", json.loads(out)["note"])
        self.assertEqual(1, len(json.loads(self.cli("skill", "variants", SKILL)[1])["variants"]))
        inspected = json.loads(self.cli("skill", "inspect", SKILL)[1])
        self.assertEqual([shown], inspected["variants"])
        code, out, _err = self.cli("skill", "variants", "nope", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no skill called 'nope'", out)
        done = self.apply("skill", "revoke-variant", SKILL, shown["id"])
        self.assertEqual("CHANGED", done["status"])
        self.assertEqual([], self.variants())
        self.assertEqual([], json.loads(self.cli("skill", "variants")[1])["variants"])

    def test_the_plain_output_of_variants_and_inspect_reads_as_sentences(self) -> None:
        self.candidate()
        self.approve()
        self.adopt(note="after review")
        (stored,) = self.variants()
        code, out, err = self.cli("skill", "variants", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn(stored["id"], out)
        self.assertIn("active", out)
        self.assertIn("grants nothing", out)
        code, out, err = self.cli("skill", "inspect", SKILL, json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("1 adopted variant", out)
        self.assertIn(f"variant {stored['id']} for {KIND} (identity@1): active", out)
        self.assertIn(f"Details: forgecommand skill variants {SKILL}", out)
        none = self.cli("skill", "variants", "nope", json_output=False)
        self.assertEqual(1, none[0])

    def test_a_stale_variant_is_listed_with_its_status_word_and_never_dropped(self) -> None:
        self.candidate()
        self.approve()
        self.adopt()
        store = self.registry()
        replacement = self.skill_store().add_package({**SOURCE_FILES, "notes/usage.md": "Different notes.\n"})
        for change in ({"status": "disabled"}, {"digest": replacement}, {"status": "enabled"}):
            store.change({SKILLS_REGISTRY: [{**item, **change} for item in store.current().skills]}, based_on=store.current().version, actor="test", reason="swap", may_remove_lock=False)
        (shown,) = json.loads(self.cli("skill", "variants")[1])["variants"]
        self.assertEqual("stale: the skill's package changed", shown["status"])
        import dataclasses
        with patch.object(skill_adapters, "ADAPTERS", (dataclasses.replace(skill_adapters.IDENTITY, version=2),)):
            self.assertEqual("stale: the skill's package changed", json.loads(self.cli("skill", "variants")[1])["variants"][0]["status"])
        store.change({SKILLS_REGISTRY: []}, based_on=store.current().version, actor="test", reason="remove", may_remove_lock=False)
        (shown,) = json.loads(self.cli("skill", "variants")[1])["variants"]
        self.assertEqual("stale: the skill is not registered", shown["status"])
        self.assertEqual(1, len(self.variants()))

    def test_the_audit_trail_names_the_variant_and_the_person_and_holds_no_file_or_note(self) -> None:
        self.candidate()
        self.approve()
        self.adopt(note="private reason")
        text = json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY audit_id DESC LIMIT 1")], default=str)
        self.assertIn(self.variants()[0]["id"], text)
        self.assertNotIn("private reason", text)
        self.assertNotIn("short sentences", text)

    def test_the_command_line_stores_no_variant_package_itself_only_the_intent_does(self) -> None:
        """``skill adopt-variant`` sends one intent; the package is stored by the controller's own execute step (after every check), never by the command line."""
        tree = ast.parse(Path(skill_cli.__file__).read_text())
        stored_in = {function.name for function in ast.walk(tree) if isinstance(function, ast.FunctionDef)
                     and any(isinstance(node, ast.Attribute) and node.attr == "add_package" for node in ast.walk(function))}
        self.assertEqual({"_package"}, stored_in)                                                  # (the folder of `skill add` and `skill edit --package`, as before)



class AdaptTests(Candidates, SkillWorld):
    """``skill adapt``: the objective, the refusals and the plan-then-confirm flow, with the planner replaced by a recorder (no model is ever called)."""

    def setUp(self) -> None:
        super().setUp()
        self.source = self.register()
        store = self.registry()
        subject = "skill:" + SKILL
        store.change({settings_module.SKILL_ASSIGNMENTS: [{"subject": subject, "target": f"project:{REPOSITORY}", "effect": "allow"}]}, based_on=store.current().version, actor="test", reason="assign",
                     may_remove_lock=False)

    def adapt(self, *extra: str, **kwargs) -> tuple[int, str, str]:
        return self.cli("skill", "adapt", SKILL, "--kind", KIND, "--project", REPOSITORY, *extra, **kwargs)

    def test_show_objective_prints_the_standard_objective_and_the_one_write_scope_and_plans_nothing(self) -> None:
        code, out, err = self.adapt("--show-objective")
        self.assertEqual(0, code, out + err)
        shown = json.loads(out)
        self.assertEqual("OBJECTIVE", shown["status"])
        self.assertEqual(V.objective(SKILL, KIND, self.source["digest"]), shown["objective"])
        self.assertEqual([f"skill-variants/{SKILL}/{KIND}/**"], shown["write_scope"])
        self.assertIn("Nothing was planned.", shown["next"])
        self.assertNotIn(REPOSITORY, shown["objective"])
        plain = self.adapt("--show-objective", json_output=False)[1]
        self.assertIn("skill-variants/adapt-me/omp-acp/", plain)

    def test_a_note_is_an_extra_instruction_in_the_objective_and_a_secret_is_refused_unechoed(self) -> None:
        shown = json.loads(self.adapt("--show-objective", "--note", "Keep the headings.")[1])
        self.assertTrue(shown["objective"].startswith(V.objective(SKILL, KIND, self.source["digest"])))
        self.assertIn("Extra instruction from the person who asked: Keep the headings.", shown["objective"])
        secret = "ghp_" + "a1B2c3D4" * 5
        code, out, err = self.adapt("--show-objective", "--note", f"token {secret}")
        self.assertEqual(1, code)
        self.assertNotIn(secret, out + err)
        self.assertIn("secret", out + err)

    def test_refusals_say_what_failed_and_what_to_do_and_plan_nothing(self) -> None:
        cases = (("an unknown skill", ("skill", "adapt", "nope", "--kind", KIND, "--project", REPOSITORY), "There is no skill called 'nope'"),
                 ("a kind with no adapter", ("skill", "adapt", SKILL, "--kind", "unknown-kind", "--project", REPOSITORY), "No format adapter is registered for the agent tool kind 'unknown-kind'"),
                 ("a bad kind", ("skill", "adapt", SKILL, "--kind", "BAD KIND", "--project", REPOSITORY), "is not a kind of agent tool"),
                 ("a bad project", ("skill", "adapt", SKILL, "--kind", KIND, "--project", "not a repo"), "is not a repository id"))
        for label, args, words in cases:
            with self.subTest(label):
                code, out, err = self.cli(*args, json_output=False)
                self.assertEqual(1, code, out + err)
                self.assertIn(words, out)
                self.assertIn("Nothing was planned.", out)

    def test_a_skill_that_is_not_allowed_for_the_project_is_refused_so_the_agent_is_always_given_the_source(self) -> None:
        store = self.registry()
        store.change({settings_module.SKILL_ASSIGNMENTS: []}, based_on=store.current().version, actor="test", reason="unassign", may_remove_lock=False)
        code, out, err = self.adapt(json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn(f"The skill {SKILL} is not allowed for the project {REPOSITORY}", out)
        self.assertIn(f"forgecommand skill assign {SKILL} --to project:{REPOSITORY} --plan", out)
        self.assertIn("could not be adopted", out)
        store.change({settings_module.SKILL_ASSIGNMENTS: [{"subject": "skill:" + SKILL, "target": f"project:{REPOSITORY}", "effect": "deny"}]}, based_on=store.current().version, actor="test", reason="deny",
                     may_remove_lock=False)
        self.assertIn("is not allowed for the project", self.adapt(json_output=False)[1])
        store.change({SKILLS_REGISTRY: [{**item, "status": "disabled"} for item in store.current().skills], settings_module.SKILL_ASSIGNMENTS: [{"subject": "skill:" + SKILL, "target": "deployment", "effect": "allow"}]},
                     based_on=store.current().version, actor="test", reason="disable", may_remove_lock=False)
        self.assertIn("is not allowed for the project", self.adapt(json_output=False)[1])

    def test_a_skill_declared_for_other_agent_tools_or_already_adapted_for_the_key_is_refused(self) -> None:
        store = self.registry()
        store.change({SKILLS_REGISTRY: [{**item, "adapter_kinds": [OTHER_KIND]} for item in store.current().skills]}, based_on=store.current().version, actor="test", reason="declare", may_remove_lock=False)
        code, out, _err = self.adapt(json_output=False)
        self.assertEqual(1, code)
        self.assertIn(f"declared for other agent tools ({OTHER_KIND})", out)
        store.change({SKILLS_REGISTRY: [{**item, "adapter_kinds": []} for item in store.current().skills]}, based_on=store.current().version, actor="test", reason="undeclare", may_remove_lock=False)
        self.candidate()
        self.approve()
        self.assertEqual("SUCCEEDED", self.adopt()["outcome"])
        (stored,) = self.variants()
        code, out, _err = self.adapt(json_output=False)
        self.assertEqual(1, code)
        self.assertIn(f"already has a variant for {KIND} (variant {stored['id']})", out)
        self.assertIn("revoke it first", out)

    def test_without_a_terminal_nothing_is_planned_and_the_dashboard_route_is_named(self) -> None:
        code, out, err = self.adapt(json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("a decision for a person at a terminal", out)
        self.assertIn("--show-objective", out)

    def fake_service(self, *, writes: list | None = None, prepared: bool = True, status: str = "PLANNED"):
        calls = SimpleNamespace(prepare=[], commit=[], actors=[], released=0)
        scope = [f"skill-variants/{SKILL}/{KIND}/**"] if writes is None else writes
        plan = SimpleNamespace(brief=SimpleNamespace(goal="Adapt the skill"), plan_spec=SimpleNamespace(nodes=[]))

        class Runner:
            def prepare(self_inner, prompt, **kwargs):
                calls.prepare.append((prompt, kwargs))
                return SimpleNamespace(prepared=plan if prepared else None, body={"status": "NEEDS_CLARIFICATION", "questions": ["Which tool?"]}, status="NEEDS_CLARIFICATION")

            def commit(self_inner, item, *, actor):
                calls.commit.append(item)
                calls.actors.append(actor)
                return SimpleNamespace(status=status, body={"status": status, "plan_id": "plan-abc"})

        lock = SimpleNamespace(release=lambda: setattr(calls, "released", calls.released + 1))
        view = {"goal": "Adapt the skill", "tasks": [{"title": "Write the variant", "writes": scope}], "write_scope": scope, "dispatch": "Confirming starts one step."}
        controller = SimpleNamespace(settings=SimpleNamespace(rollout_mode="SHADOW", database=self.controller.settings.database))
        patches = (patch.object(skill_cli, "_adapt_service", lambda args, cli_module: (controller, Runner(), lock)), patch.object(work_plans, "plan_view", lambda *a, **k: view))
        return calls, patches

    def run_adapt(self, answers: list[str], **kwargs):
        calls, patches = self.fake_service(**kwargs)
        with patches[0], patches[1]:
            result = self.adapt(answers=answers, terminal=True)
        return calls, result

    def test_a_yes_commits_exactly_the_prepared_plan_limited_to_the_folder_and_a_no_starts_nothing(self) -> None:
        calls, (code, out, err) = self.run_adapt(["y"])
        self.assertEqual(0, code, out + err)
        (prompt, kwargs), = calls.prepare
        self.assertEqual(V.objective(SKILL, KIND, self.source["digest"]), prompt)
        self.assertEqual(([f"skill-variants/{SKILL}/{KIND}/**"], REPOSITORY, "MEDIUM", True), (kwargs["scopes"], kwargs["repository"], kwargs["risk"], kwargs["check_gate"]))
        self.assertEqual(1, len(calls.commit))
        self.assertEqual([f"local-uid-{os.geteuid()}"], calls.actors, "the plan records the user that owns the state folder")
        emitted = json.loads(out)
        self.assertEqual(("PLANNED", "plan-abc", SKILL, KIND), (emitted["status"], emitted["plan_id"], emitted["skill"], emitted["kind"]))
        self.assertIn("Plan to adapt the skill adapt-me for omp-acp", err)
        self.assertIn("Nothing is a variant until the task is approved and you adopt it", err)
        self.assertEqual(["Start this plan? [y/N]"], self.asked)
        self.assertEqual(1, calls.released)
        self.assertEqual([], self.variants())                                                      # (planning makes no variant)
        calls, (code, out, err) = self.run_adapt([""])
        self.assertEqual(0, code)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual([], calls.commit)
        self.assertEqual(1, calls.released)

    def test_a_plan_that_could_write_outside_the_folder_is_not_started(self) -> None:
        calls, (code, out, _err) = self.run_adapt(["y"], writes=[f"skill-variants/{SKILL}/{KIND}/**", "docs/**"])
        self.assertEqual(1, code)
        self.assertEqual("BLOCKED", json.loads(out)["status"])
        self.assertIn("write outside skill-variants/adapt-me/omp-acp/", json.loads(out)["reason"])
        self.assertEqual([], calls.commit)
        self.assertEqual(1, calls.released)

    def test_a_planner_that_asks_a_question_or_refuses_starts_nothing_and_the_lock_is_released(self) -> None:
        calls, (code, out, _err) = self.run_adapt(["y"], prepared=False)
        self.assertEqual(1, code)
        self.assertEqual("NEEDS_CLARIFICATION", json.loads(out)["status"])
        self.assertEqual([], calls.commit)
        self.assertEqual(1, calls.released)

    def test_the_controller_lock_is_won_first_and_released_when_the_controller_cannot_open(self) -> None:
        released = []
        lock = SimpleNamespace(release=lambda: released.append(True))
        args = SimpleNamespace(root=str(self.root))
        fake_cli = SimpleNamespace(_acquire_command_lock=lambda parsed, name: lock if name == "skill adapt" else None, _root=lambda value: value)
        from forgecommand.controller import Controller
        with patch.object(Controller, "from_root", side_effect=RuntimeError("cannot open")):
            with self.assertRaises(RuntimeError):
                skill_cli._adapt_service(args, fake_cli)
        self.assertEqual([True], released)
        busy = SimpleNamespace(_acquire_command_lock=lambda parsed, name: (_ for _ in ()).throw(cli._CliRefusal("CONTROLLER_BUSY", "held by serve")), _root=lambda value: value)
        with self.assertRaises(cli._CliRefusal):
            skill_cli._adapt_service(args, busy)


class AdoptionRightsWorld(Candidates, RightsWorld):
    """The same flow for people, devices and automation.  A deployment-wide skill is an administrator's; a project-limited one is managed by whoever may edit the project; adopting needs the approve
    level on the task's project as well; automation and the emergency administrator never adopt.  The refusal is the same through the pipeline as in the rule (``RightsWorld.refusal`` checks both)."""

    def setUp(self) -> None:
        super().setUp()
        self.deployment = self.register("adapt-dep", files=SOURCE_FILES, scope="deployment")
        self.project = self.register("adapt-proj", files=SOURCE_FILES, scope=f"project:{REPOSITORY}")
        self.candidate("DV", skill="adapt-dep")
        self.candidate("PV", skill="adapt-proj")
        self.approve("DV")
        self.approve("PV")
        self.skill_store_dir = self.skills

    def request(self, skill: str, task: str) -> tuple[str, str, dict]:
        return "skills.adopt_variant", skill, {"based_on": self.version(), "kind": KIND, "task_id": task}

    def test_an_operator_adopts_a_project_skill_only_with_the_approve_level_on_the_tasks_project(self) -> None:
        for level, allowed in ((None, False), ("read", False), ("edit", False), ("review", False), ("approve", True)):
            with self.subTest(level=level):
                self.operator_level(level)
                message = self.refusal("team-phone", *self.request("adapt-proj", "PV"))
                if allowed:
                    self.assertIsNone(message)
                elif level in (None, "read"):
                    self.assertIsNotNone(message)                                                  # (not even the rights of the skill)
                else:
                    self.assertIn("needs the approve level on the project of the task that wrote it (example/forgecommand)", message)
                    self.assertIn("Nothing was changed.", message)

    def test_an_operator_with_approve_on_the_project_adopts_it_over_a_device_and_the_network_is_allowed(self) -> None:
        self.operator_level("approve")
        principal = self.principal("team-phone")
        self.assertEqual("token", principal.auth_method)
        outcome = self.service.submit(principal, self.service.new_envelope(*self.request("adapt-proj", "PV")[:2], self.request("adapt-proj", "PV")[2],
                                                                            precondition_digest=self.service.precondition_digest(*self.request("adapt-proj", "PV"), principal=principal)))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        (stored,) = self.variants()
        self.assertEqual(("adapt-proj", self.principal("team-phone").principal_id), (stored["skill"], stored["adopted_by"]))
        revoke = ("skills.revoke_variant", "adapt-proj", {"based_on": self.version(), "variant": stored["id"]})
        self.assertIsNone(self.refusal("team-phone", *revoke))                                        # (revoking only narrows: the rights of the skill are enough, and it works over the network)
        self.operator_level("edit")
        self.assertIsNone(self.refusal("team-phone", *revoke))
        self.operator_level("read")
        self.assertIsNotNone(self.refusal("team-phone", *revoke))

    def test_a_deployment_skill_is_any_operators_but_adopting_still_needs_the_approve_level_on_the_tasks_project(self) -> None:
        """FC-25.2 (D-086): the rights of the skill are an operator's for an installation-wide skill; D-073's approve level on the task's project and 'a person only' are unchanged."""
        for level, allowed in ((None, False), ("read", False), ("edit", False), ("approve", True)):
            with self.subTest(level=level):
                self.operator_level(level)
                message = self.refusal("team-phone", *self.request("adapt-dep", "DV"))
                self.assertEqual(allowed, message is None, message)
        self.operator_level("approve")
        self.assertIn("needs a signed-in operator account", self.refusal("stray-phone", *self.request("adapt-dep", "DV")))
        self.assertEqual(("operator", ()), self.service.registry_intents.needed_for("skills.adopt_variant", "adapt-dep", {}))
        self.assertEqual(("operator", ()), self.service.registry_intents.needed_for("skills.revoke_variant", "adapt-dep", {}))

    def test_an_administrator_without_a_session_or_the_workstation_adopts_a_deployment_skill(self) -> None:
        self.assertIsNone(self.refusal(self.workstation, *self.request("adapt-dep", "DV")))
        self.assertIsNone(self.refusal(self.socket, *self.request("adapt-dep", "DV")))
        self.assertIsNone(self.refusal("alex-phone", *self.request("adapt-dep", "DV")))          # (an installation-wide skill is any operator's; an administrator needs no session for it)

    def test_automation_the_emergency_administrator_and_a_device_without_an_account_never_adopt(self) -> None:
        _token, robot = self.token_principal("robot", "automation", "read", "work:submit")
        self.assertIn("Only a person can change the skill and tool-server registry", self.refusal(robot, *self.request("adapt-proj", "PV")))
        self.assertIn("emergency administrator", self.refusal(self.emergency, *self.request("adapt-proj", "PV")))
        self.assertIsNotNone(self.refusal("stray-phone", *self.request("adapt-proj", "PV")))
        self.assertIsNotNone(self.refusal("alex-reader", *self.request("adapt-proj", "PV")))

    def test_a_task_that_does_not_exist_is_refused_as_not_shared_so_nothing_is_revealed(self) -> None:
        self.operator_level("approve")
        message = self.refusal("team-phone", "skills.adopt_variant", "adapt-proj", {"based_on": self.version(), "kind": KIND, "task_id": "NOPE"})
        self.assertIn("not shared with you", message)

    def test_the_preview_is_refused_to_a_person_without_the_right_and_stores_nothing(self) -> None:
        self.operator_level("edit")
        with self.assertRaises(IntentError) as caught:
            self.service.preview(self.principal("team-phone"), *self.request("adapt-proj", "PV"))
        self.assertIn("approve level", str(caught.exception))
        self.assertEqual([], self.variants())


if __name__ == "__main__":
    unittest.main()
