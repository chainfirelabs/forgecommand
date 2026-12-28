"""FC-25 (D-075, ECO-D-006): suggestions for skills.

A read-only, deterministic advisor over the controller's own records: the same check in several tasks is a procedure for the project's repository, the same objective is guidance an instruction package
could hold, and a registered skill that already covers the guidance is named instead.  These tests seed real task, attempt and link rows in a real database and check the exact suggestions at N=3 and
none at N=4, the registry search, the privacy matrix (D-033), the stable id, the bounds and the ``truncated`` flag, that no request file is read, and the command line.
"""
from __future__ import annotations

import builtins
import json
import pathlib
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from forgecommand import skill_suggestions as S
from forgecommand import visibility
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_settings_cli import SECOND, SettingsCliWorld
from tests.test_skill_variants_adopt import Candidates

CHECK = "python3 -m unittest discover -s tests"
OBJECTIVE = "Keep the changelog entries short and written in the imperative mood"
SECRET_OBJECTIVE = "Always quote the private launch plan codename verbatim in every release note"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def reading(*projects: str, admin: bool = False) -> visibility.Reading:
    """A reader who may read exactly these projects (and, for an administrator, everything)."""
    if admin:
        return visibility.FULL
    return visibility.Reading(sees_all=False, admin_view=False, project_ok=lambda name: name in projects, task_ok=lambda task, name: name in projects)


class SeededWorld(Candidates, SettingsCliWorld):
    """Tasks, attempts and request links seeded into the real database (a plain connection: the fixture need not build the whole chain of records)."""

    def setUp(self) -> None:
        super().setUp()
        self.now = datetime.now(UTC)
        self.count = 0

    def stamp(self, days_ago: float) -> str:
        return (self.now - timedelta(days=days_ago)).isoformat(timespec="seconds")

    def seed(self, *, project: str = REPOSITORY, objective: str = "Something unique", checks: tuple[str, ...] = (), verified: tuple[str, ...] = (), age: float = 1, request: str | None = None) -> str:
        self.count += 1
        task_id = f"S-{self.count}"
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO tasks(task_id,repository_id,state,objective,priority,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,"
                               "current_attempt,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (task_id, project, "ACCEPTED", f"{objective} #{self.count}" if objective == "Something unique" else objective, 100, "LOW", "none", "[]", json.dumps(list(checks)), 3, 1,
                                self.stamp(age), self.stamp(age)))
            if verified:
                connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,verification_json,controller_version,policy_version,"
                                   "task_template_version,status,started_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                   (f"A-{task_id}", task_id, 1, f"D-{task_id}", "0" * 40, "/x", "{}", json.dumps({"status": "VERIFIED", "checks": [{"command": item, "passed": True, "returncode": 0} for item in verified]}),
                                    "v", "p", "1", "VERIFIED", self.stamp(age)))
            if request:
                plan = f"plan-{task_id}"
                connection.execute("INSERT INTO objective_plans(plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,context_digest,planner_identity,status,created_at) "
                                   "VALUES(?,'1.0','b','d',?,'c','d','conn-plan','ACTIVE',?)", (plan, project, self.stamp(age)))
                connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status) VALUES(?,'n0',?,0,'[]','{}','READY')", (plan, task_id))
                connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES(?,?,?)", (plan, request, self.stamp(age)))
            connection.commit()
        return task_id

    def ask(self, who: visibility.Reading | None = None, *, texts: list | None = None, **over) -> dict:
        return S.for_reader(self.db, who or visibility.FULL, texts or [], now=self.now, **over)

    def kinds(self, answer: dict) -> list[tuple[str, int]]:
        return sorted((item["kind"], item["tasks"]) for item in answer["suggestions"])


class SuggestionTests(SeededWorld):
    def test_seeded_tasks_give_exactly_the_expected_procedure_and_guidance_suggestions_at_three_and_none_at_four(self) -> None:
        for _ in range(3):
            self.seed(checks=(CHECK,))
        for _ in range(3):
            self.seed(objective=OBJECTIVE)
        self.seed(objective="A one-off objective")
        self.seed(checks=("a check that ran once",))
        answer = self.ask()
        self.assertEqual([("guidance", 3), ("procedure", 3)], self.kinds(answer))
        self.assertFalse(answer["truncated"])
        self.assertEqual([], self.ask(minimum=4)["suggestions"])
        self.assertEqual(2, len(self.ask(minimum=2)["suggestions"]))

    def test_a_check_recorded_by_verification_counts_like_a_required_check_and_is_found_by_its_normalised_form(self) -> None:
        self.seed(checks=(CHECK,))
        self.seed(verified=("  PYTHON3   -m unittest   discover -s tests",))
        self.seed(checks=(CHECK,), verified=(CHECK,))
        (item,) = self.ask()["suggestions"]
        self.assertEqual(("procedure", 3), (item["kind"], item["tasks"]))
        self.assertIn("put it in the project's repository as a script or a check, not in the skill store", item["recommendation"])
        self.assertIn(REPOSITORY, item["recommendation"])
        self.assertEqual(CHECK.casefold(), item["key"])

    def test_a_check_needs_distinct_requests_where_the_request_is_known(self) -> None:
        for _ in range(3):
            self.seed(checks=(CHECK,), request="rq-" + "a" * 16)
        self.assertEqual([], self.ask()["suggestions"])                                   # (three steps of one request are one piece of work)
        for letter in "bc":
            self.seed(checks=(CHECK,), request="rq-" + letter * 16)
        (item,) = self.ask()["suggestions"]
        self.assertEqual((5, 3), (item["tasks"], item["requests"]))

    def test_the_window_defaults_to_thirty_days_and_is_at_most_ninety(self) -> None:
        for _ in range(3):
            self.seed(objective=OBJECTIVE, age=45)
        self.assertEqual([], self.ask()["suggestions"])
        self.assertEqual(1, len(self.ask(since="60d")["suggestions"]))
        for bad in ("91d", "0d", "weeks", "-3d"):
            with self.subTest(bad), self.assertRaisesRegex(S.SuggestionsInvalid, "number of days from 1 to 90"):
                self.ask(since=bad)
        for bad in (1, 21, True):
            with self.subTest(minimum=bad), self.assertRaisesRegex(S.SuggestionsInvalid, "from 2 to 20"):
                self.ask(minimum=bad)

    def test_guidance_is_matched_to_a_registered_skill_by_its_description_and_the_advice_names_it(self) -> None:
        for _ in range(3):
            self.seed(objective=OBJECTIVE)
        files = {"SKILL.md": "---\nname: Changelog style\ndescription: Keep changelog entries short and written in the imperative mood\n---\n# Changelog style\n\nWrite short entries.\n"}
        digest = SkillStore(self.controller.settings.runtime_dir).add_package(files)
        entry = {"id": "changelog-style", "name": "Changelog style", "version": "", "digest": digest, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
                 "owner": "ac-0123456789abcdef", "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}
        other = {**entry, "id": "database-tuning", "name": "Database tuning", "digest": SkillStore(self.controller.settings.runtime_dir).add_package({"SKILL.md": "---\nname: Database tuning\ndescription: Tune indexes\n---\n# T\n"})}
        store = self.registry()
        store.change({"skills.registry": [entry, other]}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)
        texts = S.registry_texts(self.registry().current().skills, SkillStore(self.controller.settings.runtime_dir))
        self.assertEqual("Keep changelog entries short and written in the imperative mood", texts[0]["description"])
        (item,) = self.ask(texts=texts)["suggestions"]
        self.assertEqual("changelog-style", item["existing_skill"]["id"])
        self.assertGreaterEqual(item["existing_skill"]["overlap"], S.MATCH_THRESHOLD)
        self.assertIn("The skill `changelog-style` may already cover this; assign it instead", item["recommendation"])
        self.assertIn(f"forgecommand skill assign changelog-style --to project:{REPOSITORY}", item["recommendation"])
        (unmatched,) = self.ask(texts=[texts[1]])["suggestions"]                       # (a skill about something else is not suggested)
        self.assertNotIn("existing_skill", unmatched)
        self.assertIn("An instruction package could hold this guidance", unmatched["recommendation"])
        self.assertIn(f"forgecommand skill draft --id your-skill-id --project {REPOSITORY} --from {unmatched['id']}", unmatched["recommendation"])

    def test_the_overlap_score_is_the_jaccard_index_of_the_words_and_the_threshold_is_documented(self) -> None:
        self.assertAlmostEqual(2 / 5, S.overlap(S.words_of("alpha beta gamma"), S.words_of("alpha beta delta epsilon")))
        self.assertAlmostEqual(2 / 4, S.overlap(frozenset({"alpha", "beta", "gamma"}), frozenset({"alpha", "beta", "delta"})))
        self.assertEqual(0.0, S.overlap(frozenset(), frozenset()))
        self.assertEqual(frozenset({"changelog", "entries", "short"}), S.words_of("The changelog   ENTRIES, are short!"))
        self.assertEqual(0.25, S.MATCH_THRESHOLD)
        self.assertIn("Jaccard", S.__doc__)

    def test_the_stable_id_survives_insertion_order_and_depends_only_on_the_kind_and_key(self) -> None:
        ids = []
        for order in ("forward", "backward"):
            with self.subTest(order):
                self.setUp()
                tasks = [dict(objective=OBJECTIVE), dict(checks=(CHECK,)), dict(objective=OBJECTIVE), dict(checks=(CHECK,)), dict(objective=OBJECTIVE), dict(checks=(CHECK,))]
                for spec in (tasks if order == "forward" else reversed(tasks)):
                    self.seed(**spec)
                ids.append(sorted(item["id"] for item in self.ask()["suggestions"]))
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(S.suggestion_id("procedure", CHECK.casefold()), next(item for item in ids[0] if item == S.suggestion_id("procedure", CHECK.casefold())))
        self.assertRegex(ids[0][0], r"^[0-9a-f]{16}$")
        self.assertNotEqual(S.suggestion_id("procedure", "x"), S.suggestion_id("guidance", "x"))


class PrivacyTests(SeededWorld):
    def seed_mixed(self) -> None:
        for project in (REPOSITORY, REPOSITORY, SECOND):
            self.seed(project=project, checks=(CHECK,))
            self.seed(project=project, objective=OBJECTIVE)

    def test_a_reader_of_one_of_two_projects_sees_nothing_for_a_mixed_suggestion(self) -> None:
        self.seed_mixed()
        self.assertEqual(2, len(self.ask(reading(REPOSITORY, SECOND))["suggestions"]))
        for who in (reading(REPOSITORY), reading(SECOND), reading()):
            with self.subTest(projects=who.project_ok(REPOSITORY)):
                answer = self.ask(who)
                self.assertEqual([], answer["suggestions"])
                self.assertNotIn(CHECK.casefold(), json.dumps(answer))
                self.assertNotIn("S-1", json.dumps(answer))                          # (not even a task id)

    def test_a_suggestion_inside_one_readable_project_is_shown_and_the_project_filter_applies_after_the_privacy_rule(self) -> None:
        for _ in range(3):
            self.seed(project=SECOND, checks=(CHECK,))
        self.assertEqual(1, len(self.ask(reading(SECOND))["suggestions"]))
        self.assertEqual([], self.ask(reading(REPOSITORY))["suggestions"])
        self.assertEqual(1, len(self.ask(reading(SECOND), project=SECOND)["suggestions"]))
        self.assertEqual([], self.ask(reading(SECOND), project=REPOSITORY)["suggestions"])

    def test_only_an_administrator_sees_the_key_and_nobody_sees_objective_text_or_a_secret_looking_key(self) -> None:
        for _ in range(3):
            self.seed(checks=(CHECK,))
            self.seed(objective=SECRET_OBJECTIVE)
            self.seed(checks=("deploy --token ghp_" + "a1B2c3D4" * 5,))
        admin, person = self.ask(visibility.FULL), self.ask(reading(REPOSITORY))
        by_kind = {item["kind"]: item for item in admin["suggestions"] if item["kind"] == "guidance" or item.get("key", "").startswith("python3")}
        self.assertEqual(CHECK.casefold(), by_kind["procedure"]["key"])
        self.assertRegex(by_kind["guidance"]["key"], r"^[0-9a-f]{64}$")                 # (for guidance the key is the digest of the normalised objective, never its words)
        for answer in (admin, person):
            text = json.dumps(answer)
            self.assertNotIn("codename", text)
            self.assertNotIn("launch plan", text)
            self.assertNotIn("ghp_", text)
        self.assertTrue(all("key" not in item for item in person["suggestions"]))
        self.assertTrue(all(len(item["key_digest"]) == 12 for item in person["suggestions"]))
        self.assertEqual(sorted(item["key_digest"] for item in admin["suggestions"]), sorted(item["key_digest"] for item in person["suggestions"]))
        self.assertEqual((3, 2), (len(admin["suggestions"]), len([item for item in admin["suggestions"] if "key" in item])))      # (the secret-looking check has no key even for an administrator)

    def test_task_ids_appear_only_for_tasks_the_reader_may_read(self) -> None:
        ids = [self.seed(checks=(CHECK,)) for _ in range(3)]
        partial = visibility.Reading(sees_all=False, admin_view=False, project_ok=lambda name: True, task_ok=lambda task, name: task != ids[0])
        self.assertEqual(sorted(ids[1:]), self.ask(partial)["suggestions"][0]["task_ids"])
        self.assertEqual(sorted(ids), self.ask()["suggestions"][0]["task_ids"])


class BoundsAndSourcesTests(SeededWorld):
    def test_a_table_that_reaches_its_limit_sets_truncated_and_names_the_table(self) -> None:
        for _ in range(5):
            self.seed(checks=(CHECK,))
        with patch.dict(S.LIMITS, {"tasks": 3}):
            answer = self.ask()
        self.assertTrue(answer["truncated"])
        self.assertEqual(["tasks"], answer["truncated_tables"])
        with patch.dict(S.LIMITS, {"attempts": 1}):
            for _ in range(2):
                self.seed(verified=(CHECK,))
            self.assertTrue(self.ask()["truncated"])
        self.assertFalse(self.ask()["truncated"])

    def test_the_answer_is_capped_and_says_so(self) -> None:
        for index in range(3):
            for number in range(3):
                self.seed(checks=(f"check number {index}",))
        with patch.object(S, "MAX_SUGGESTIONS", 2):
            answer = self.ask()
        self.assertEqual((2, True), (len(answer["suggestions"]), answer["truncated"]))
        self.assertEqual(3, len(self.ask()["suggestions"]))

    def test_nothing_is_read_from_the_request_files(self) -> None:
        for index in range(3):
            self.seed(checks=(CHECK,), request=f"rq-{index:016x}")
            self.seed(objective=OBJECTIVE, request=f"rq-{index + 10:016x}")
        directory = self.controller.settings.runtime_dir / "requests"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "rq-0000000000000000.json").write_text('{"text": "PRIVATE REQUEST TEXT"}')
        opened: list[str] = []
        real_open, real_read_text, real_read_bytes, real_pathlib_open = builtins.open, pathlib.Path.read_text, pathlib.Path.read_bytes, pathlib.Path.open

        def guard(path: object) -> None:
            if str(directory) in str(path):
                opened.append(str(path))
                raise PermissionError("the request directory is unreadable in this test")

        with patch.object(builtins, "open", lambda file, *a, **k: (guard(file), real_open(file, *a, **k))[1]), \
                patch.object(pathlib.Path, "read_text", lambda self, *a, **k: (guard(self), real_read_text(self, *a, **k))[1]), \
                patch.object(pathlib.Path, "read_bytes", lambda self, *a, **k: (guard(self), real_read_bytes(self, *a, **k))[1]), \
                patch.object(pathlib.Path, "open", lambda self, *a, **k: (guard(self), real_pathlib_open(self, *a, **k))[1]):
            answer = self.ask()
        self.assertEqual([], opened)
        self.assertEqual(2, len(answer["suggestions"]))
        self.assertNotIn("PRIVATE REQUEST TEXT", json.dumps(answer))

    def test_reading_writes_nothing(self) -> None:
        for _ in range(3):
            self.seed(checks=(CHECK,))
        before = (self.version(), self.db.query("SELECT COUNT(*) FROM audit_events")[0][0], self.db.query("SELECT COUNT(*) FROM controller_intents")[0][0])
        self.ask()
        self.assertEqual(before, (self.version(), self.db.query("SELECT COUNT(*) FROM audit_events")[0][0], self.db.query("SELECT COUNT(*) FROM controller_intents")[0][0]))


class CommandLineTests(SeededWorld):
    def test_skill_suggest_lists_the_suggestions_with_json_output_and_the_filters(self) -> None:
        for _ in range(3):
            self.seed(checks=(CHECK,))
        code, out, err = self.cli("skill", "suggest")
        self.assertEqual(0, code, out + err)
        answer = json.loads(out)
        self.assertEqual((1, 30, 3), (answer["count"], answer["since_days"], answer["min"]))
        self.assertEqual("procedure", answer["suggestions"][0]["kind"])
        self.assertEqual(CHECK.casefold(), answer["suggestions"][0]["key"])                 # (the person at this machine is an administrator)
        code, out, err = self.cli("skill", "suggest", "--min", "4", "--since", "7d")
        self.assertEqual(0, code, out + err)
        self.assertEqual(0, json.loads(out)["count"])
        self.assertIn("No work repeated often enough", json.loads(out)["message"])
        code, out, err = self.cli("skill", "suggest", "--project", REPOSITORY)
        self.assertEqual(1, json.loads(out)["count"])
        code, out, err = self.cli("skill", "suggest", "--project", SECOND)
        self.assertEqual(0, json.loads(out)["count"])

    def test_skill_suggest_refuses_a_bad_window_or_an_unknown_project_in_plain_words(self) -> None:
        for args, words in ((("--since", "120d"), "number of days from 1 to 90"), (("--min", "1"), "from 2 to 20"), (("--project", "nope/none"), "is not a registered repository")):
            with self.subTest(args):
                code, out, err = self.cli("skill", "suggest", *args)
                self.assertEqual(1, code)
                self.assertIn(words, out + err)


if __name__ == "__main__":
    unittest.main()
