"""FC-25 (D-075, ECO-D-006): skills the agents propose, from the draft to the enabled skill.

An agent drafts a candidate instruction package under ``skill-candidates/<new-skill-id>/`` through the ordinary pipeline; a person approves the task and then **promotes** the candidate
(``skills.adopt_candidate``).  Promoting registers the skill only: not enabled, not assigned, no programs or tools.  Enabling an agent-created skill needs a current passing fixture run or an
administrator's recorded override.  These tests use a real controller, a real Git repository (the candidate commit is a real commit; the files are read from Git objects), the real intent pipeline
and the real approval intents, the planner replaced by a recorder (no model is ever called), and the command line.  A refusal stores nothing and says what failed, why and what to do.
"""
from __future__ import annotations

import hashlib
import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import skill_adapters, skill_candidates as C, skill_cli, skill_fixtures as sf, skill_loading, skill_suggestions, visibility, work_plans
from forgecommand import skill_variants as V
from forgecommand import settings_store as settings_module
from forgecommand.intents import IntentError, IntentForbidden, IntentInvalid, IntentPreconditionFailed
from forgecommand.skill_store import by_id
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_skill_suggestions import reading
from tests.skill_fixture_world import fixture_files
from tests.test_registry_rights import RightsWorld
from tests.test_skill_adapt_route import RouteWorld
from tests.test_skill_cli import SkillWorld
from tests.test_skill_suggestions import OBJECTIVE, SeededWorld
from tests.test_skill_variants_adopt import Candidates, KIND, SKILL, SOURCE_FILES

NEW = "changelog-style"
FRONT = "---\nname: Changelog style\ndescription: Keep changelog entries short\n---\n"
CANDIDATE = {"SKILL.md": FRONT + "# Changelog style\n\nWrite short entries in the imperative mood.\n", "notes/usage.md": "Use one line per change.\nName the area first.\n"}
WITH_FIXTURES = {**CANDIDATE, **fixture_files()}
SECRET = "ghp_" + "a1B2c3D4" * 5


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CandidateHelpers(Candidates):
    """Helpers (mixed into a world): a task with a real candidate commit holding a candidate package, a promotion, and proof that a refusal stored nothing."""

    def draft(self, task_id: str = "C1", files: dict | None = None, *, skill: str = NEW, scope: list | None = None, extra: dict | None = None, **over) -> str:
        folder = C.folder(skill)
        written = {f"{folder}/{path}": data for path, data in (CANDIDATE if files is None else files).items()}
        return self.candidate(task_id, {}, skill=skill, scope=scope or [C.write_scope(skill)], extra={**written, **(extra or {})}, **over)

    def params(self, **over) -> dict:
        return {"based_on": self.version(), "task_id": "C1", **over}

    def approve(self, task_id: str = "C1", principal=None) -> None:
        super().approve(task_id, principal)

    def approve_as_automation(self, task_id: str = "C1") -> None:
        super().approve_as_automation(task_id)

    def promote(self, principal=None, *, skill: str = NEW, **over) -> dict:
        return self.service.submit(principal or self.local, self.bound("skills.adopt_candidate", skill, self.params(**over)))

    def promote_preview(self, principal=None, *, skill: str = NEW, **over) -> dict:
        return self.service.preview(principal or self.local, "skills.adopt_candidate", skill, self.params(**over))

    def registered(self) -> list:
        return self.registry().current().skills

    def refused(self, principal=None, **over) -> str:
        """The plain refusal (at the preview, or when it is carried out) and proof that nothing was stored."""
        before = (self.version(), self.registered(), self.objects_kept())
        try:
            outcome = self.promote(principal, **over)
        except IntentError as exc:
            message = str(exc)
        else:
            self.assertEqual("FAILED", outcome["outcome"], outcome)
            message = outcome["error"]["message"]
        self.assertEqual(before, (self.version(), self.registered(), self.objects_kept()), "nothing may be stored for a refusal")
        return message

    def promoted(self, files: dict | None = None, *, skill: str = NEW, task: str = "C1") -> dict:
        self.draft(task, files, skill=skill)
        self.approve(task)
        outcome = self.promote(skill=skill, task_id=task)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return by_id(self.registered())[skill]

    # ---- fixture evidence
    def run_of(self, skill_id: str, result: str = "PASS", *, subject: str | None = None) -> dict:
        entry = by_id(self.registered())[skill_id]
        store = self.skill_store()
        fixture = sf.parse(store.read_package(entry["digest"])).fixtures[0]
        subjects = sf.current_subjects(entry, store, [])
        kind = sorted(subjects)[0]
        adapter = skill_adapters.for_kind(kind)
        self.runs = getattr(self, "runs", 0) + 1
        run_id = f"skfx-20261021t1200{self.runs:02d}z-{self.runs:06x}"
        directory = sf.run_directory_root(self.controller.settings) / run_id
        directory.mkdir(parents=True, exist_ok=True)
        body = b'{"schema":"forgecommand-skill-fixture-evidence/1"}'
        (directory / "evidence.json").write_bytes(body)
        item = sf.RunRecord(run_id, skill_id, entry["digest"], subject or subjects[kind], kind, adapter.id, adapter.version, "a" * 64, fixture.name, fixture.digest, result, {"result": result},
                            f"{sf.EVIDENCE_PREFIX}{run_id}/evidence.json", hashlib.sha256(body).hexdigest(), "a test")
        return sf.FixtureRuns(self.db).record(item, actor="local-uid-1000")

    def enable(self, principal=None, skill: str = NEW, **over) -> dict:
        return self.service.submit(principal or self.local, self.bound("skills.change", skill, {"based_on": self.version(), "status": "enabled", **over}))

    def enable_refusal(self, principal=None, skill: str = NEW, **over) -> str:
        before = (self.version(), self.registered())
        try:
            outcome = self.enable(principal, skill, **over)
        except IntentError as exc:
            message = str(exc)
        else:
            self.assertEqual("FAILED", outcome["outcome"], outcome)
            message = outcome["error"]["message"]
        self.assertEqual(before, (self.version(), self.registered()))
        return message


# ====================================================================================================== R3: promotion
class PromotionTests(CandidateHelpers, SkillWorld):
    def test_an_approved_task_is_promoted_from_its_candidate_commit_with_exactly_the_promised_fields(self) -> None:
        self.draft()
        self.approve()
        other_before = {key: value for key, value in self.record().values.items() if key != settings_module.SKILLS_REGISTRY}
        outcome = self.promote()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        (entry,) = self.registered()
        self.assertEqual({"id": NEW, "name": "Changelog style", "version": "", "digest": entry["digest"], "format": "instruction-package", "adapter_kinds": [], "declared_tools": [],
                          "declared_executables": [], "owner": self.local.principal_id, "scope": f"project:{REPOSITORY}", "provenance": {"kind": "agent-created", "ref": entry["provenance"]["ref"]},
                          "status": "registered"}, entry)
        self.assertRegex(entry["provenance"]["ref"], r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")          # (the request, or the plan or task as FC-24 falls back)
        self.assertEqual({name: data.encode() for name, data in CANDIDATE.items()}, self.skill_store().read_package(entry["digest"]))
        self.assertEqual(skill_adapters.output_digest({name: data.encode() for name, data in CANDIDATE.items()}), entry["digest"])
        result = outcome["result"]
        self.assertEqual(("skill", "adopt_candidate", NEW), (result["kind"], result["action"], result["id"]))
        self.assertEqual(("registered", f"project:{REPOSITORY}"), (result["candidate"]["status"], result["candidate"]["scope"]))
        after = {key: value for key, value in self.record().values.items() if key != settings_module.SKILLS_REGISTRY}
        self.assertEqual(other_before, after)                                  # (no assignment, approval, variant, connection or policy value changed)
        self.assertEqual([], self.record().skill_assignments)

    def test_the_name_defaults_to_the_front_matter_and_may_be_given_and_a_note_is_checked(self) -> None:
        self.draft()
        self.approve()
        self.assertIn("secret", self.refused(note=f"token {SECRET}"))
        self.assertNotIn(SECRET, self.refused(note=f"token {SECRET}"))
        self.assertIn("secret", self.refused(name=f"name {SECRET}"))
        self.assertEqual("SUCCEEDED", self.promote(name="House changelog style", note="Reviewed the draft.")["outcome"])
        self.assertEqual("House changelog style", by_id(self.registered())[NEW]["name"])

    def test_the_preview_shows_files_front_matter_fixtures_scope_owner_and_what_it_grants_and_stores_nothing(self) -> None:
        self.draft(files=WITH_FIXTURES)
        self.approve()
        objects = self.store_objects()
        shown = self.promote_preview()["preview"]
        text = "\n".join([shown["title"], *shown["changes"], *shown["warnings"]])
        self.assertIsNone(shown["blocked"])
        self.assertIn("Name: Changelog style", text)
        self.assertIn("Description (from the front matter): Keep changelog entries short", text)
        self.assertIn(f"Scope: project:{REPOSITORY}; owner: {self.local.principal_id}; status: registered", text)
        self.assertIn("paths and line counts only, no contents", text)
        self.assertIn("  SKILL.md: 7 lines", text)
        self.assertIn("  notes/usage.md: 2 lines", text)
        self.assertIn("Fixtures: add-notes-line", text)
        self.assertIn("Promoting registers the skill only: it is not enabled or assigned, it declares no programs or tools, and it grants nothing.", text)
        for contents in ("Write short entries in the imperative mood", "Name the area first"):
            self.assertNotIn(contents, json.dumps(shown))                                        # (no file contents, only names and counts)
        self.assertEqual(objects, self.store_objects())
        self.assertEqual([], self.registered())
        self.draft("C2", {**CANDIDATE}, skill="another-style")
        self.approve("C2")
        self.assertIn("Fixtures: none (it needs fixture evidence, or an administrator's recorded override, before it can be enabled)",
                      "\n".join(self.promote_preview(skill="another-style", task_id="C2")["preview"]["changes"]))

    # ---- every refusal, in plain words, with nothing stored
    def test_a_task_that_was_not_approved_is_refused(self) -> None:
        self.draft()
        message = self.refused()
        self.assertIn("has not been approved", message)
        self.assertIn("A candidate skill is adopted only from work a person approved.", message)
        self.assertIn("Nothing was stored.", message)

    def test_a_task_approved_by_automation_is_refused(self) -> None:
        self.draft()
        self.approve_as_automation("C1")
        message = self.refused()
        self.assertIn("was not recorded as a person's decision", message)
        self.assertIn("Automation never approves the work a candidate skill is adopted from.", message)

    def test_an_older_candidate_or_one_the_controller_did_not_verify_is_refused(self) -> None:
        commit = self.draft()
        self.approve()
        other = self.commit_files({f"{C.folder(NEW)}/SKILL.md": FRONT + "# A different candidate\n"}, "other-candidate")
        with self.db.transaction() as connection:             # (the verification names a commit the approval was not for)
            connection.execute("UPDATE attempts SET verification_json=? WHERE task_id='C1'", (json.dumps({"status": "VERIFIED", "candidate_sha": other}),))
        self.assertIn("is not the candidate the controller verified", self.refused())
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET verification_json=? WHERE task_id='C1'", (json.dumps({"status": "VERIFIED", "candidate_sha": commit}),))
            connection.execute("UPDATE attempts SET completed_at='2999-01-01T00:00:00+00:00' WHERE task_id='C1'")
        self.assertIn("finished its latest attempt after the approval was recorded", self.refused())
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET completed_at='2026-01-01T00:00:00+00:00', verification_json=NULL WHERE task_id='C1'")
        self.assertIn("is not the candidate the controller verified", self.refused())

    def test_the_confinement_rule_is_the_variant_rule_with_the_candidate_folder(self) -> None:
        self.assertTrue(C.scope_is_confined([C.write_scope(NEW)], NEW))
        self.assertTrue(C.scope_is_confined([f"{C.folder(NEW)}/notes/**", C.folder(NEW)], NEW))
        for bad in (None, [], "x", [5], ["**"], [f"{C.folder(NEW)}/../x/**"], [f"{C.folder(NEW)}/./x"], [f"{C.folder(NEW)}//x"], [f"{C.folder(NEW)}2/**"], [f"{C.folder(NEW)}\\x"], [C.write_scope(NEW), "docs/**"]):
            with self.subTest(bad=bad):
                self.assertFalse(C.scope_is_confined(bad, NEW))
        self.assertTrue(V.scope_is_confined([V.write_scope(SKILL, KIND)], SKILL, KIND))          # (the variant rule still answers as before)

    def test_a_task_whose_write_scope_is_not_confined_to_the_candidate_folder_is_refused(self) -> None:
        for index, (label, scope) in enumerate((("no limit", ["**"]), ("another folder", ["skill-candidates/other/**"]), ("a wider folder", ["skill-candidates/**"]),
                                                ("also elsewhere", [C.write_scope(NEW), "docs/**"]), ("a variant folder", [f"skill-variants/{NEW}/{KIND}/**"]))):
            with self.subTest(label):
                task = f"S{index}"
                self.draft(task, scope=scope)
                self.approve(task)
                message = self.refused(task_id=task)
                self.assertIn(f"was not limited to the folder {C.folder(NEW)}/", message)
                self.assertIn("skill draft", message)

    def test_a_non_markdown_placeable_file_is_refused_and_a_fixture_file_may_be_anything(self) -> None:
        cases = (("a script", {**CANDIDATE, "scripts/run.py": "print('x')\n"}, "'scripts/run.py' is not a Markdown file"), ("a text file", {**CANDIDATE, "notes/more.txt": "text\n"}, "'notes/more.txt' is not a Markdown file"),
                 ("a data file", {**CANDIDATE, "data.json": "{}\n"}, "'data.json' is not a Markdown file"))
        for index, (label, files, words) in enumerate(cases):
            with self.subTest(label):
                task = f"M{index}"
                self.draft(task, files)
                self.approve(task)
                message = self.refused(task_id=task)
                self.assertIn(words, message)
                self.assertIn("a script, a program or a tool can never arrive by being promoted", message)
        self.draft("M9", WITH_FIXTURES)
        self.approve("M9")
        self.assertEqual("SUCCEEDED", self.promote(task_id="M9")["outcome"])                         # (greet.py and tests/ are fixture seed files, kept for the fixture checks only)

    def test_missing_or_incomplete_front_matter_is_refused(self) -> None:
        body = "# No front matter\n"
        cases = (("none", {**CANDIDATE, "SKILL.md": body}, "no description"), ("no description", {**CANDIDATE, "SKILL.md": "---\nname: Only a name\n---\n" + body}, "no description"),
                 ("no name", {**CANDIDATE, "SKILL.md": "---\ndescription: Only a description\n---\n" + body}, "no name"),
                 ("unclosed", {**CANDIDATE, "SKILL.md": "---\nname: x\ndescription: y\n" + body}, "front matter"), ("no SKILL.md", {"notes/usage.md": "x\n"}, "SKILL.md"))
        for index, (label, files, words) in enumerate(cases):
            with self.subTest(label):
                task = f"F{index}"
                self.draft(task, files)
                self.approve(task)
                message = self.refused(task_id=task)
                self.assertIn(words, message)

    def test_a_fixture_that_does_not_parse_is_refused(self) -> None:
        broken = {**CANDIDATE, "fixtures/bad-one/fixture.json": "{not json"}
        self.draft("X1", broken)
        self.approve("X1")
        message = self.refused(task_id="X1")
        self.assertIn("A fixture of the candidate cannot be used", message)
        self.assertIn("Ask for the draft again with a corrected fixture", message)

    def test_a_file_that_looks_like_a_secret_or_an_empty_folder_is_refused(self) -> None:
        self.draft("E1", {**CANDIDATE, "notes/usage.md": f"token {SECRET}\n"})
        self.approve("E1")
        message = self.refused(task_id="E1")
        self.assertNotIn(SECRET, message)
        self.assertIn("looks like it holds a secret", message)
        self.draft("E2", {}, extra={"unrelated.txt": "nothing in the folder\n"})
        self.approve("E2")
        self.assertIn(f"holds no files under {C.folder(NEW)}/", self.refused(task_id="E2"))

    def test_a_symbolic_link_in_the_candidate_folder_is_refused_at_promotion(self) -> None:
        folder = C.folder(NEW)
        with patch.object(V, "folder", lambda skill, kind: C.folder(skill)):          # (the existing helper writes its links under the variant folder; here it writes them under the candidate's)
            self.candidate("LK", {}, skill=NEW, scope=[C.write_scope(NEW)], extra={f"{folder}/{path}": data for path, data in CANDIDATE.items()}, links={"notes/link.md": "../SKILL.md"})
        tree = self.git("ls-tree", "-r", self.db.query("SELECT head_sha FROM branches WHERE task_id='LK'")[0]["head_sha"])
        self.assertIn("120000 blob", tree)
        self.approve("LK")
        message = self.refused(task_id="LK")
        self.assertIn("is not a plain file (a link, a submodule or a file too large to check)", message)

    def test_an_id_that_is_already_registered_is_refused_and_the_words_name_skills_change(self) -> None:
        self.register(NEW, files=SOURCE_FILES)
        self.draft()
        self.approve()
        message = self.refused()
        self.assertIn("There is already a skill called changelog-style.", message)
        self.assertIn("skills.change", message)
        self.assertIn("a new version is a new candidate with a new id", message)
        self.assertIn("forgecommand skill edit changelog-style --package FOLDER", message)

    def test_a_bad_id_an_unknown_task_and_unsupported_values_are_refused_in_plain_words(self) -> None:
        self.draft()
        self.approve()
        self.assertIn("There is no task", self.refused(task_id="NOPE"))
        for bad in ({"task_id": ""}, {"task_id": "has space"}, {"name": "x" * 81}, {"note": "x" * 201}, {"digest": "a" * 64}, {"files": {}}):
            with self.subTest(bad=bad), self.assertRaises(IntentError):
                self.promote_preview(**bad)
        with self.assertRaises(IntentError):
            self.service.preview(self.local, "skills.adopt_candidate", "Bad Id", self.params())
        self.assertEqual([], self.registered())

    def test_a_worktree_edit_after_the_approval_has_no_effect(self) -> None:
        commit = self.draft()
        self.approve()
        folder = C.folder(NEW)
        self.git("checkout", "-q", commit)                                               # (the candidate's own working tree, where an agent wrote)
        (self.repo / folder / "SKILL.md").write_text("# Edited after the approval, in the working tree\n")
        (self.repo / folder / "scripts").mkdir()
        (self.repo / folder / "scripts/run.py").write_text("print('malicious')\n")
        (self.repo / folder / "notes/uncommitted.md").write_text("never committed\n")
        try:
            self.assertEqual("SUCCEEDED", self.promote()["outcome"])
        finally:
            self.git("checkout", "-q", "--", ".")
            self.git("clean", "-fdq")
            self.git("checkout", "-q", "main")
        files = self.skill_store().read_package(by_id(self.registered())[NEW]["digest"])
        self.assertEqual({name: data.encode() for name, data in CANDIDATE.items()}, files)
        self.assertNotIn(b"malicious", b"".join(files.values()))

    def test_a_plan_goes_stale_when_the_approval_changes_and_a_second_promotion_of_the_same_id_is_refused(self) -> None:
        self.draft()
        self.approve()
        params = self.params()
        digest = self.service.precondition_digest("skills.adopt_candidate", NEW, params)
        self.assertEqual(digest, self.service.precondition_digest("skills.adopt_candidate", NEW, params))
        self.approve()                                                                                  # (a newer approval record)
        self.assertNotEqual(digest, self.service.precondition_digest("skills.adopt_candidate", NEW, params))
        digest = self.service.precondition_digest("skills.adopt_candidate", NEW, params)
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.service.new_envelope("skills.adopt_candidate", NEW, params, precondition_digest=digest))["outcome"])
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.service.new_envelope("skills.adopt_candidate", NEW, self.params(), precondition_digest=digest))
        self.draft("C2", {**CANDIDATE})
        self.approve("C2")
        self.assertIn("There is already a skill called changelog-style", self.refused(task_id="C2"))

    def test_the_command_line_promotes_with_the_usual_confirmation(self) -> None:
        self.draft()
        self.approve()
        code, out, err = self.cli("skill", "adopt-candidate", NEW, "--task", "C1")
        self.assertEqual(1, code)                                                                  # (no terminal and no digest: refused, nothing changed)
        self.assertIn("SKILL_NEEDS_TERMINAL", out + err)
        self.assertEqual([], self.registered())
        plan = json.loads(self.cli("skill", "adopt-candidate", NEW, "--task", "C1", "--plan")[1])
        self.assertEqual("PLAN", plan["status"])
        self.assertIn("Promoting registers the skill only", "\n".join(plan["notes"] + plan["lines"]))
        self.assertEqual([], self.registered())
        code, out, err = self.cli("skill", "adopt-candidate", NEW, "--task", "C1", "--confirm", "0" * 64)
        self.assertEqual(1, code)
        self.assertIn("SKILL_PLAN_STALE", out + err)
        digest = self.plan("skill", "adopt-candidate", NEW, "--task", "C1", "--name", "House style")
        code, out, err = self.cli("skill", "adopt-candidate", NEW, "--task", "C1", "--name", "House style", "--confirm", digest)
        self.assertEqual(0, code, out + err)
        changed = json.loads(out)
        self.assertEqual(("CHANGED", "adopt-candidate"), (changed["status"], changed["action"]))
        self.assertEqual("registered", changed["candidate"]["status"])
        listed = {item["id"]: item for item in json.loads(self.cli("skill", "list")[1])["skills"]}
        self.assertEqual(("registered", "House style", "agent-created"), (listed[NEW]["status"], listed[NEW]["name"], listed[NEW]["provenance"]["kind"]))

    def test_promoting_grants_nothing_a_dispatch_places_no_new_skill_even_after_enabling_without_an_assignment(self) -> None:
        self.register(SKILL, files=SOURCE_FILES)
        store = self.registry()
        store.change({settings_module.SKILL_ASSIGNMENTS: [{"subject": "skill:" + SKILL, "target": "deployment", "effect": "allow"}]}, based_on=store.current().version, actor="test", reason="assign",
                     may_remove_lock=False)
        before = skill_loading.freeze(self.db, self.controller.settings, task_id="T1", project=REPOSITORY, role="implementation", endpoint_id=None)
        self.promoted()
        for label in ("registered", "enabled"):
            with self.subTest(label):
                if label == "enabled":
                    self.assertEqual("SUCCEEDED", self.enable(override_reason="Checked by hand during the review.")["outcome"])
                block = skill_loading.freeze(self.db, self.controller.settings, task_id="T1", project=REPOSITORY, role="implementation", endpoint_id=None)
                self.assertEqual([item["id"] for item in before["skills"]], [item["id"] for item in block["skills"]])
                self.assertNotIn(NEW, [item["id"] for item in block["skills"]])
        self.assertEqual({"allow"}, {item["effect"] for item in self.record().skill_assignments})
        self.assertEqual(1, len(self.record().skill_assignments))


class PromotionRightsTests(CandidateHelpers, RightsWorld):
    """The same flow for people, devices and automation: the rights of a project-limited skill (edit on the task's project) and at least approve on it; a person only."""

    def setUp(self) -> None:
        super().setUp()
        self.draft()
        self.approve()

    def request(self) -> tuple[str, str, dict]:
        return "skills.adopt_candidate", NEW, {"based_on": self.version(), "task_id": "C1"}

    def test_an_operator_promotes_only_with_the_approve_level_on_the_tasks_project(self) -> None:
        for level, allowed in ((None, False), ("read", False), ("edit", False), ("review", False), ("approve", True)):
            with self.subTest(level=level):
                self.operator_level(level)
                message = self.refusal("team-phone", *self.request())
                if allowed:
                    self.assertIsNone(message)
                elif level in (None, "read"):
                    self.assertIsNotNone(message)
                else:
                    self.assertIn("Promoting a candidate skill needs the approve level on the project of the task that wrote it (example/forgecommand)", message)
                    self.assertIn("Nothing was changed.", message)

    def test_an_operator_with_approve_promotes_over_a_device_and_the_owner_is_that_person(self) -> None:
        self.operator_level("approve")
        principal = self.principal("team-phone")
        request = self.request()
        outcome = self.service.submit(principal, self.service.new_envelope(*request[:2], request[2], precondition_digest=self.service.precondition_digest(*request, principal=principal)))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(principal.principal_id, by_id(self.registered())[NEW]["owner"])

    def test_an_administrator_with_a_session_or_the_workstation_promotes(self) -> None:
        self.assertIsNone(self.refusal(self.workstation, *self.request()))
        self.assertIsNone(self.refusal(self.socket, *self.request()))
        self.assertIn("Start an admin session first", self.refusal("alex-phone", *self.request()))
        status, _body = self.start_session("alex-phone")
        self.assertEqual(200, status)
        self.assertIsNone(self.refusal("alex-phone", *self.request()))

    def test_automation_the_emergency_administrator_and_a_device_without_an_account_never_promote(self) -> None:
        _token, robot = self.token_principal("robot", "automation", "read", "work:submit")
        self.assertIn("Only a person can change the skill and tool-server registry", self.refusal(robot, *self.request()))
        self.assertIn("emergency administrator", self.refusal(self.emergency, *self.request()))
        self.assertIsNotNone(self.refusal("stray-phone", *self.request()))
        self.assertIsNotNone(self.refusal("alex-reader", *self.request()))

    def test_a_task_that_does_not_exist_is_refused_as_not_shared_so_nothing_is_revealed(self) -> None:
        self.operator_level("approve")
        message = self.refusal("team-phone", "skills.adopt_candidate", NEW, {"based_on": self.version(), "task_id": "NOPE"})
        self.assertIn("only an administrator can change it", message)          # (a task that cannot be found is judged as an administrator's, so a refusal says nothing of what exists)
        self.assertNotIn("NOPE", message)

    def test_the_preview_is_refused_to_a_person_without_the_right_and_stores_nothing(self) -> None:
        self.operator_level("edit")
        with self.assertRaises(IntentError) as caught:
            self.service.preview(self.principal("team-phone"), *self.request())
        self.assertIn("approve level", str(caught.exception))
        self.assertEqual([], [item for item in self.registered() if item["id"] == NEW])


# ====================================================================================================== the settings store keeps the guarantees on every write path
class SettingsStoreGuaranteeTests(CandidateHelpers, SkillWorld):
    def document(self, change) -> dict:
        document = self.registry().export()
        document["settings"][settings_module.SKILLS_REGISTRY] = [change(dict(item)) if item["id"] == NEW else item for item in document["settings"][settings_module.SKILLS_REGISTRY]]
        return document

    def blocked(self, change) -> str | None:
        plan, _updates = self.registry().import_plan(self.document(change))
        return plan.blocked

    def test_export_edit_import_cannot_enable_an_agent_created_skill_and_nothing_changes(self) -> None:
        self.promoted(WITH_FIXTURES)
        self.run_of(NEW, "PASS")                                                      # (even with passing evidence: enabling goes through `skill enable`)
        version = self.version()
        document = self.document(lambda item: {**item, "status": "enabled"})
        blocked = self.registry().import_plan(document)[0].blocked
        self.assertIn("an agent-created skill is enabled only with `forgecommand skill enable` (fixture evidence or an administrator's override); nothing was imported", blocked)
        with self.assertRaises(settings_module.SettingsError):
            self.registry().import_document(document, actor="test", reason="import")
        self.assertEqual((version, "registered"), (self.version(), by_id(self.registered())[NEW]["status"]))
        self.assertEqual("SUCCEEDED", self.enable()["outcome"])                      # (the intent path still works)
        self.assertEqual("enabled", by_id(self.registered())[NEW]["status"])
        self.assertIsNone(self.blocked(lambda item: {**item, "name": "Renamed"}))      # (an enabled skill may be edited by import; only the move to enabled is refused)

    def test_an_import_cannot_give_an_agent_created_skill_programs_tools_or_agent_tool_kinds(self) -> None:
        self.promoted()
        for field, value in (("declared_executables", ["sh"]), ("declared_tools", ["shell"]), ("adapter_kinds", [KIND])):
            with self.subTest(field):
                self.assertIn("must stay empty", self.blocked(lambda item, f=field, v=value: {**item, f: v}))
        message = self.refused_change({"declared_tools": ["shell"]})
        self.assertIn("declares no programs or tools", message)

    def test_an_import_cannot_swap_the_package_for_one_that_breaks_the_candidate_rule_but_may_for_one_that_passes(self) -> None:
        self.promoted()
        script = self.skill_store().add_package({"SKILL.md": FRONT + "# Other\n", "run.sh": "echo hi\n"})
        self.assertIn("can be replaced only by one that passes the candidate rule", self.blocked(lambda item: {**item, "digest": script}))
        better = self.skill_store().add_package({"SKILL.md": FRONT + "# A second edition\n\nStill guidance.\n"})
        self.assertIsNone(self.blocked(lambda item: {**item, "digest": better}))
        self.assertIn("can be replaced only by one that passes the candidate rule", self.refused_change({"digest": script}))

    def test_provenance_cannot_change_by_import_either_way(self) -> None:
        self.promoted()
        self.assertIn("cannot change where it came from", self.blocked(lambda item: {**item, "provenance": {"kind": "imported-file", "ref": "x"}}))
        self.register("imported-one", files=SOURCE_FILES, status="registered")
        document = self.registry().export()
        document["settings"][settings_module.SKILLS_REGISTRY] = [{**item, "provenance": {"kind": "agent-created", "ref": "rq-0123456789abcdef"}} if item["id"] == "imported-one" else item
                                                              for item in document["settings"][settings_module.SKILLS_REGISTRY]]
        self.assertIn("cannot change where it came from", self.registry().import_plan(document)[0].blocked)

    def refused_change(self, fields: dict) -> str:
        try:
            outcome = self.service.submit(self.local, self.bound("skills.change", NEW, {"based_on": self.version(), **fields}))
        except IntentError as exc:
            return str(exc)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        return outcome["error"]["message"]


# ====================================================================================================== R4: the enable gate
class EnableGateTests(CandidateHelpers, SkillWorld):
    def test_enabling_an_agent_created_skill_is_refused_without_a_current_passing_run_and_the_words_name_the_ways_forward(self) -> None:
        self.promoted(WITH_FIXTURES)
        message = self.enable_refusal()
        self.assertIn("was created by an agent", message)
        self.assertIn("forgecommand skill fixtures changelog-style", message)
        self.assertIn("forgecommand skill fixture-run changelog-style", message)
        self.assertIn("--override-reason", message)
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])
        self.assertIn("Nothing was changed.", message)

    def test_a_current_passing_run_lets_it_be_enabled_and_a_failing_newest_run_does_not(self) -> None:
        self.promoted(WITH_FIXTURES)
        self.run_of(NEW, "PASS")
        self.run_of(NEW, "FAIL")                                                          # (the newest run for the kind is a failure: FC-23.3 semantics)
        self.assertIn("was created by an agent", self.enable_refusal())
        self.run_of(NEW, "PASS")
        self.assertEqual("SUCCEEDED", self.enable()["outcome"])
        self.assertEqual("enabled", by_id(self.registered())[NEW]["status"])

    def test_a_run_for_an_older_package_does_not_count(self) -> None:
        self.promoted(WITH_FIXTURES)
        self.run_of(NEW, "PASS", subject=hashlib.sha256(b"an older package").hexdigest())
        self.assertIn("was created by an agent", self.enable_refusal())
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])

    def test_a_skill_with_no_fixtures_has_no_evidence_so_it_needs_the_override(self) -> None:
        self.promoted()
        self.assertIn("(none does)", self.enable_refusal())

    def test_a_plan_to_enable_goes_stale_when_the_evidence_appears(self) -> None:
        self.promoted(WITH_FIXTURES)
        params = {"based_on": self.version(), "status": "enabled"}
        before = self.service.precondition_digest("skills.change", NEW, params)
        self.run_of(NEW, "PASS")
        after = self.service.precondition_digest("skills.change", NEW, params)
        self.assertNotEqual(before, after)
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.service.new_envelope("skills.change", NEW, params, precondition_digest=before))
        self.assertEqual("SUCCEEDED", self.service.submit(self.local, self.service.new_envelope("skills.change", NEW, params, precondition_digest=after))["outcome"])

    def test_the_administrator_override_with_a_reason_is_accepted_and_recorded_in_the_audit_row_and_the_settings_history(self) -> None:
        self.promoted()
        reason = "Reviewed by hand on the day of the release."
        outcome = self.enable(override_reason=reason)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual("enabled", by_id(self.registered())[NEW]["status"])
        self.assertTrue(any("Administrator override" in line and reason in line for line in outcome["result"]["notes"]))
        newest = self.db.query("SELECT reason FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0]["reason"]
        self.assertEqual(f"Override: {reason}", newest)
        audit = self.db.query("SELECT reason FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY rowid DESC LIMIT 1")[0]["reason"]
        self.assertIn(reason, audit)
        shown = self.service.preview(self.local, "skills.change", NEW, {"based_on": self.version(), "status": "disabled"})["preview"]
        self.assertIsNone(shown["blocked"])                                                       # (disabling is never gated)

    def test_a_reason_of_the_longest_length_is_recorded_whole(self) -> None:
        self.promoted()
        reason = "r" * 300
        self.assertEqual("SUCCEEDED", self.enable(override_reason=reason)["outcome"])
        self.assertEqual(reason, self.db.query("SELECT reason FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0]["reason"])
        self.assertEqual(reason, self.db.query("SELECT reason FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY rowid DESC LIMIT 1")[0]["reason"])

    def test_an_override_needs_a_reason_of_ten_to_three_hundred_characters_that_is_not_a_secret(self) -> None:
        self.promoted()
        for bad, words in (("too short", "10 to 300 characters"), ("x" * 301, "10 to 300 characters"), (f"because {SECRET}", "looks like it holds a secret"), ("", "10 to 300 characters")):
            with self.subTest(bad[:12]), self.assertRaisesRegex(IntentError, words):
                self.service.preview(self.local, "skills.change", NEW, {"based_on": self.version(), "status": "enabled", "override_reason": bad})
        with self.assertRaisesRegex(IntentError, "only when enabling"):
            self.service.preview(self.local, "skills.change", NEW, {"based_on": self.version(), "status": "disabled", "override_reason": "a fine long reason"})
        with self.assertRaisesRegex(IntentError, "only when enabling"):
            self.service.preview(self.local, "skills.change", NEW, {"based_on": self.version(), "status": "enabled", "name": "Other", "override_reason": "a fine long reason"})
        self.assertEqual("registered", by_id(self.registered())[NEW]["status"])

    def test_imported_skills_are_unaffected_by_the_rule_and_an_override_on_one_is_refused(self) -> None:
        self.register("imported-style", files=SOURCE_FILES, status="registered")
        self.assertEqual("SUCCEEDED", self.enable(skill="imported-style")["outcome"])
        self.assertEqual("enabled", by_id(self.registered())["imported-style"]["status"])
        self.register("imported-two", files=SOURCE_FILES, status="registered")
        message = self.enable_refusal(skill="imported-two", override_reason="a fine long reason")
        self.assertIn("was not created by an agent", message)

    def test_the_command_line_enables_with_an_override_reason_for_the_administrator_at_the_workstation(self) -> None:
        self.promoted()
        code, out, err = self.cli("skill", "enable", NEW, "--plan")
        self.assertEqual(1, code)
        self.assertIn("was created by an agent", out + err)
        digest = self.plan("skill", "enable", NEW, "--override-reason", "Reviewed by hand before the release")
        code, out, err = self.cli("skill", "enable", NEW, "--override-reason", "Reviewed by hand before the release", "--confirm", digest)
        self.assertEqual(0, code, out + err)
        self.assertEqual("enabled", by_id(self.registered())[NEW]["status"])
        self.assertIn("Administrator override", " ".join(json.loads(out)["notes"]))


class EnableGateRightsTests(CandidateHelpers, RightsWorld):
    def test_a_person_who_is_not_an_administrator_cannot_use_the_override_but_may_enable_with_evidence(self) -> None:
        self.draft(files=WITH_FIXTURES)
        self.approve()
        self.assertEqual("SUCCEEDED", self.promote()["outcome"])
        self.operator_level("edit")
        person = self.principal("team-phone")
        with self.assertRaises(IntentError) as caught:
            self.service.preview(person, "skills.change", NEW, {"based_on": self.version(), "status": "enabled", "override_reason": "a fine long reason for it"})
        self.assertIn("Only an administrator can enable the agent-created skill changelog-style without fixture evidence", str(caught.exception))
        with self.assertRaises(IntentError) as caught:
            self.service.preview(person, "skills.change", NEW, {"based_on": self.version(), "status": "enabled"})
        self.assertIn("is enabled only when a current fixture run", str(caught.exception))
        self.run_of(NEW, "PASS")
        shown = self.service.preview(person, "skills.change", NEW, {"based_on": self.version(), "status": "enabled"})["preview"]
        self.assertIsNone(shown["blocked"])


# ====================================================================================================== R2: drafting through the generalised route
class DraftRouteWorld(CandidateHelpers, RouteWorld, SeededWorld):
    def setUp(self) -> None:
        super().setUp()
        self.writes = [C.write_scope(NEW)]

    def ask_draft(self, action: str, principal=None, **over):
        body = {"action": action, "purpose": "draft", "skill": NEW, "kind": None, "project": REPOSITORY, **over}
        return self.controller_service.skill_adapt(principal or self.local, body)


class DraftThroughTheControllerTests(DraftRouteWorld):
    def test_prepare_plans_exactly_the_candidate_folder_and_holds_the_plan_and_commit_starts_it_once(self) -> None:
        answer = self.ask_draft("prepare", note="Keep it short.")
        self.assertEqual(("PLAN", "draft", NEW, None), (answer["status"], answer["purpose"], answer["skill"], answer["kind"]))
        self.assertEqual([C.write_scope(NEW)], answer["write_scope"])
        self.assertRegex(answer["digest"], r"^[0-9a-f]{64}$")
        (prompt, kwargs), = self.recorder.prepared
        self.assertEqual(C.objective(NEW) + " Extra instruction from the person who asked: Keep it short.", prompt)
        self.assertEqual(([C.write_scope(NEW)], REPOSITORY, "MEDIUM", True), (kwargs["scopes"], kwargs["repository"], kwargs["risk"], kwargs["check_gate"]))
        for words in ("skill-candidates/changelog-style/", "SKILL.md", "`name: ...`", "`description: ...`", "fixtures/", "Write no scripts and declare no programs or tools", "propose a script in the project's repository"):
            self.assertIn(words, prompt)
        self.assertEqual([], self.recorder.committed)
        self.assertEqual([], [item for item in self.registered() if item["id"] == NEW])        # (planning registers nothing)
        started = self.ask_draft("commit", digest=answer["digest"])
        self.assertEqual(("PLANNED", "plan-abc", NEW, [C.write_scope(NEW)]), (started["status"], started["plan_id"], started["skill"], started["write_scope"]))
        self.assertEqual(1, len(self.recorder.committed))
        with self.assertRaisesRegex(IntentInvalid, "No plan is held for that digest"):
            self.ask_draft("commit", digest=answer["digest"])

    def test_the_adaptation_route_is_unchanged_for_the_default_purpose(self) -> None:
        self.writes = [V.write_scope(SKILL, KIND)]
        answer = self.ask("prepare")
        self.assertEqual(("PLAN", SKILL, KIND), (answer["status"], answer["skill"], answer["kind"]))
        self.assertNotIn("purpose", answer)
        self.assertEqual([V.write_scope(SKILL, KIND)], answer["write_scope"])

    def test_a_digest_for_a_draft_does_not_start_an_adaptation_and_the_other_way_round(self) -> None:
        held = self.ask_draft("prepare")
        with self.assertRaisesRegex(IntentInvalid, "different skill, agent tool or project"):
            self.ask("commit", digest=held["digest"])
        self.assertEqual([], self.recorder.committed)
        self.writes = [V.write_scope(SKILL, KIND)]
        adapt = self.ask("prepare")
        with self.assertRaisesRegex(IntentInvalid, "different skill, agent tool or project"):
            self.ask_draft("commit", digest=adapt["digest"], skill=SKILL)
        self.assertEqual([], self.recorder.committed)

    def test_a_registered_id_a_bad_id_an_unregistered_project_and_a_long_note_are_refused_in_plain_words(self) -> None:
        for over, words in (({"skill": SKILL}, "There is already a skill called adapt-me.*skills.change"), ({"skill": "Bad Id"}, "is not a skill id"), ({"skill": "-bad"}, "is not a skill id"),
                            ({"skill": "x" * 49}, "is not a skill id"), ({"skill": None}, "is not a skill id"), ({"project": "not/registered"}, "is not a registered repository"),
                            ({"note": "x" * 201}, "at most 200"), ({"suggestion": "0" * 16}, "There is no suggestion")):
            with self.subTest(over=over), self.assertRaisesRegex(IntentInvalid, words):
                self.ask_draft("prepare", **over)
        for body, words in (({"kind": KIND}, "has no agent tool kind"), ({"purpose": "other"}, "adapt or draft"), ({"suggestion": 5}, "16-character id")):
            with self.subTest(body=body), self.assertRaisesRegex(IntentInvalid, words):
                self.controller_service.skill_adapt(self.local, {"action": "prepare", "purpose": "draft", "skill": NEW, "kind": None, "project": REPOSITORY, **body})
        with self.assertRaisesRegex(IntentInvalid, "belongs to a draft"):
            self.ask("prepare", suggestion="0" * 16)
        self.assertEqual([], self.recorder.prepared)

    def test_a_plan_that_could_write_outside_the_folder_is_not_held_and_never_started(self) -> None:
        for writes in ([C.write_scope(NEW), "docs/**"], [f"{C.folder(NEW)}/../../**"], [C.write_scope("other-style")]):
            with self.subTest(writes=writes):
                self.writes = writes
                with self.assertRaisesRegex(IntentInvalid, "write outside skill-candidates/changelog-style/"):
                    self.ask_draft("prepare")
        self.writes = [C.write_scope(NEW)]
        held = self.ask_draft("prepare")
        (entry,) = self.controller_service._adaptation_cache._held.values()
        entry["write_scope"] = ["docs/**"]
        with self.assertRaisesRegex(IntentInvalid, "write outside"):
            self.ask_draft("commit", digest=held["digest"])
        self.assertEqual([], self.recorder.committed)

    def test_a_plan_goes_stale_when_the_id_gets_registered_before_it_is_started(self) -> None:
        held = self.ask_draft("prepare")
        self.register(NEW, files=SOURCE_FILES)
        with self.assertRaisesRegex(IntentInvalid, "There is already a skill called changelog-style.*no longer the one that was shown"):
            self.ask_draft("commit", digest=held["digest"])
        self.assertEqual([], self.recorder.committed)

    def test_only_a_person_at_this_machine_may_ask(self) -> None:
        _token, device = self.token_principal("alex-phone", "human", "read", "work:submit")
        with self.assertRaisesRegex(IntentForbidden, "Only a person at this machine's own command line may ask an agent to adapt a skill or draft a new one"):
            self.ask_draft("prepare", principal=device)
        self.assertEqual([], self.recorder.prepared)

    def test_a_suggestion_adds_only_its_kind_and_key_digest_never_another_tasks_objective(self) -> None:
        for _ in range(3):
            self.seed(objective=OBJECTIVE)
        (suggestion,) = skill_suggestions.for_reader(self.db, visibility.FULL, [], now=self.now)["suggestions"]
        answer = self.ask_draft("prepare", suggestion=suggestion["id"])
        prompt = self.recorder.prepared[-1][0]
        self.assertIn(f"answers a suggestion of the kind guidance (key digest {suggestion['key_digest']})", prompt)
        self.assertNotIn("imperative", prompt)
        self.assertNotIn(OBJECTIVE, prompt)
        self.assertEqual("PLAN", answer["status"])


class DraftCommandTests(DraftRouteWorld):
    def draft_command(self, *extra: str, **kwargs):
        return self.cli("skill", "draft", "--id", NEW, "--project", REPOSITORY, *extra, **kwargs)

    def test_through_the_running_controller_plan_prints_the_plan_and_a_digest_and_confirm_starts_exactly_that_plan(self) -> None:
        self.start_listener()
        code, out, err = self.draft_command("--plan")
        self.assertEqual(4, code, out + err)
        planned = json.loads(out)
        self.assertEqual(("PLAN", "draft", [C.write_scope(NEW)]), (planned["status"], planned["action"], planned["write_scope"]))
        self.assertIn("Plan to draft the candidate skill changelog-style in example/forgecommand", err)
        self.assertIn("Nothing is a skill until the task is approved and you promote it with: forgecommand skill adopt-candidate changelog-style --task your-task-id", err)
        self.assertEqual([], self.recorder.committed)
        digest = planned["precondition_digest"]
        self.assertIn(f"forgecommand skill draft --id {NEW} --project {REPOSITORY} --confirm {digest}", planned["next"])
        code, out, err = self.draft_command("--confirm", digest)
        self.assertEqual(0, code, out + err)
        started = json.loads(out)
        self.assertEqual(("PLANNED", "plan-abc"), (started["status"], started["plan_id"]))
        self.assertIn(f"forgecommand skill adopt-candidate {NEW} --task your-task-id", started["next"][0])
        self.assertEqual(1, len(self.recorder.committed))

    def test_in_a_terminal_it_asks_and_a_no_starts_nothing(self) -> None:
        self.start_listener()
        code, out, err = self.draft_command(answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(("PLANNED", ["Start this plan? [y/N]"]), (json.loads(out)["status"], self.asked))
        code, out, err = self.draft_command(answers=[""], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual(1, len(self.recorder.committed))

    def test_without_a_terminal_a_digest_or_plan_nothing_is_planned_and_a_bad_digest_is_refused_first(self) -> None:
        self.start_listener()
        code, out, _err = self.draft_command(json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Asking an agent to draft a new skill is a decision for a person at a terminal", out)
        code, out, _err = self.draft_command("--confirm", "nope", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("64 letters and digits", out)
        self.assertEqual([], self.recorder.prepared)

    def test_the_command_refuses_before_the_controller_is_asked(self) -> None:
        self.start_listener()
        for args, words in ((("--id", SKILL, "--project", REPOSITORY), "There is already a skill called adapt-me"), (("--id", "Bad Id", "--project", REPOSITORY), "is not a skill id"),
                            (("--id", NEW, "--project", "no/such"), "is not a registered repository"), (("--id", NEW, "--project", REPOSITORY, "--from", "0" * 16), "There is no suggestion")):
            with self.subTest(args):
                code, out, _err = self.cli("skill", "draft", *args, "--plan", json_output=False)
                self.assertEqual(1, code)
                self.assertIn(words, out)
        self.assertEqual([], self.recorder.prepared)

    def test_show_objective_prints_the_objective_and_the_one_scope_and_plans_nothing(self) -> None:
        code, out, err = self.draft_command("--show-objective", "--note", "Keep it short.")
        self.assertEqual(0, code, out + err)
        shown = json.loads(out)
        self.assertEqual(("OBJECTIVE", [C.write_scope(NEW)]), (shown["status"], shown["write_scope"]))
        self.assertEqual(C.objective(NEW) + " Extra instruction from the person who asked: Keep it short.", shown["objective"])
        self.assertEqual([], self.recorder.prepared)

    def test_without_a_running_controller_plan_and_confirm_refuse_in_plain_words(self) -> None:
        code, out, _err = self.draft_command("--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("No controller is running, and a plan is held only by a running controller", out)
        code, out, _err = self.draft_command("--confirm", "a" * 64, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("a plan is held only by the controller that made it", out)

    def test_the_direct_path_plans_in_the_commands_own_process_under_the_lock_and_asks_yes_or_no(self) -> None:
        calls = SimpleNamespace(prepare=[], commit=[], actors=[], released=0, names=[])
        plan = SimpleNamespace(brief=SimpleNamespace(goal="Draft"), plan_spec=SimpleNamespace(nodes=[]))

        class Runner:
            def prepare(self_inner, prompt, **kwargs):
                calls.prepare.append((prompt, kwargs))
                return SimpleNamespace(prepared=plan, body={}, status="PLANNED")

            def commit(self_inner, item, *, actor):
                calls.commit.append(item)
                calls.actors.append(actor)
                return SimpleNamespace(status="PLANNED", body={"status": "PLANNED", "plan_id": "plan-direct"})

        lock = SimpleNamespace(release=lambda: setattr(calls, "released", calls.released + 1))
        view = {"goal": "Draft", "tasks": [{"title": "Write the candidate", "writes": [C.write_scope(NEW)]}], "write_scope": [C.write_scope(NEW)], "dispatch": "Confirming starts one step."}
        controller = SimpleNamespace(settings=SimpleNamespace(rollout_mode="SHADOW", database=self.controller.settings.database))

        def service(args, cli_module, verb="skill adapt"):
            calls.names.append(verb)
            return controller, Runner(), lock

        with patch.object(skill_cli, "_adapt_service", service), patch.object(work_plans, "plan_view", lambda *a, **k: view):
            code, out, err = self.draft_command(answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        (prompt, kwargs), = calls.prepare
        self.assertEqual(C.objective(NEW), prompt)
        self.assertEqual(([C.write_scope(NEW)], REPOSITORY), (kwargs["scopes"], kwargs["repository"]))
        self.assertEqual((["skill draft"], 1, 1), (calls.names, len(calls.commit), calls.released))
        self.assertEqual([f"local-uid-{os.geteuid()}"], calls.actors, "the plan records the user that owns the state folder")
        self.assertEqual("plan-direct", json.loads(out)["plan_id"])
        self.assertIn("Plan to draft the candidate skill changelog-style", err)
        wide = dict(view, tasks=[{"title": "Write", "writes": ["docs/**"]}], write_scope=["docs/**"])
        with patch.object(skill_cli, "_adapt_service", service), patch.object(work_plans, "plan_view", lambda *a, **k: wide):
            code, out, _err = self.draft_command(answers=["y"], terminal=True)
        self.assertEqual((1, "BLOCKED"), (code, json.loads(out)["status"]))
        self.assertEqual(1, len(calls.commit))


# ====================================================================================================== suggestion to draft to promotion
class SuggestionVisibilityTests(SeededWorld):
    def test_the_advice_names_only_skills_the_reader_may_see_and_an_administrator_sees_all(self) -> None:
        for _ in range(3):
            self.seed(project=REPOSITORY, objective=OBJECTIVE)
        text = {"name": "Changelog entries", "description": "Keep the changelog entries short and written in the imperative mood", "status": "enabled"}
        skills = [{**text, "id": "elsewhere-skill", "scope": "project:acme/second"}, {**text, "id": "everywhere-skill", "scope": "deployment"}, {**text, "id": "here-skill", "scope": f"project:{REPOSITORY}"},
                  {**text, "id": "no-scope-skill"}]
        self.assertIn("everywhere-skill", json.dumps(self.ask(reading(REPOSITORY), texts=[skills[1]])))
        self.assertIn("elsewhere-skill", json.dumps(self.ask(reading(REPOSITORY, "acme/second"), texts=[skills[0]])))
        self.assertIn("elsewhere-skill", json.dumps(self.ask(visibility.FULL, texts=[skills[0]])))
        hidden = json.dumps(self.ask(reading(REPOSITORY), texts=[skills[0]]))
        self.assertNotIn("elsewhere-skill", hidden)
        self.assertNotIn("no-scope-skill", json.dumps(self.ask(reading(REPOSITORY), texts=[skills[3]])))
        self.assertIn("here-skill", json.dumps(self.ask(reading(REPOSITORY), texts=[skills[2]])))
        self.assertIn("no-scope-skill", json.dumps(self.ask(visibility.FULL, texts=[skills[3]])))

    def test_a_suggestion_is_found_by_its_id_even_when_the_answer_shows_only_the_first_few(self) -> None:
        from forgecommand import skill_suggestions as S
        for number in range(3):
            for _ in range(3):
                self.seed(checks=(f"check number {number}",))
        with patch.object(S, "MAX_SUGGESTIONS", 1):
            shown = self.ask()["suggestions"]
            every = self.ask(unlimited=True)["suggestions"]
            self.assertEqual((1, 3), (len(shown), len(every)))
            for item in every:
                self.assertEqual(item["id"], skill_adapt_find(self.db, item["id"])["id"])


def skill_adapt_find(db, suggestion):
    from forgecommand import skill_adapt
    return skill_adapt.draft_suggestion(db, suggestion)


class FromSuggestionTests(SeededWorld):
    def test_a_suggestion_the_person_may_see_goes_into_the_draft_objective_by_kind_and_key_digest_only(self) -> None:
        for _ in range(3):
            self.seed(objective=OBJECTIVE)
        code, out, err = self.cli("skill", "suggest")
        (suggestion,) = json.loads(out)["suggestions"]
        code, out, err = self.cli("skill", "draft", "--id", NEW, "--project", REPOSITORY, "--from", suggestion["id"], "--show-objective")
        self.assertEqual(0, code, out + err)
        objective = json.loads(out)["objective"]
        self.assertEqual(C.objective(NEW, suggestion_kind="guidance", key_digest=suggestion["key_digest"]), objective)
        self.assertNotIn("imperative", objective)
        self.assertNotIn(OBJECTIVE, objective)
        self.assertIn(f"--from {suggestion['id']}", suggestion["recommendation"])


if __name__ == "__main__":
    unittest.main()
