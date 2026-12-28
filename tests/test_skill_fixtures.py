"""FC-23.3 (D-072): the fixture format, the normalized outcome, the evidence ledger, the evidence file and the equivalence read.

Pure parts first: ``skill_fixtures.parse`` builds the qualification runner's own case type from a package's files and refuses, in plain words, anything it does not know.  Then the ledger on a real
(scratch) database: rows are appended and never changed, the evidence file is checked again whenever it is read, and equivalence is a read over seeded rows that is never stored.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import skill_adapters, skill_fixtures as sf, skill_lint
from forgecommand import qualification_suite as suite
from forgecommand.contracts import TaskBrief
from forgecommand.database import Database
from forgecommand.orchestration import PlanSpec
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.skill_fixture_world import DOCUMENT, FIXTURE_NAME, LINE, SEED, SKILL_MD, fixture_files, package_files

HEX = "cd" * 32


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def files_of(document: dict | None = None, *, seed: dict | None = None, name: str = FIXTURE_NAME) -> dict[str, bytes]:
    return {path: text.encode("utf-8") for path, text in {"SKILL.md": SKILL_MD, **fixture_files(name, document, seed)}.items()}


def mutated(change) -> dict:
    document = copy.deepcopy(DOCUMENT)
    change(document)
    return document


# ============================================================================================================ the parser
class ParserTests(unittest.TestCase):
    def test_the_worked_example_parses_into_the_qualification_case_type(self) -> None:
        parsed = sf.parse(files_of())
        self.assertEqual((), parsed.problems)
        (fixture,) = parsed.fixtures
        case = fixture.case
        self.assertIsInstance(case, suite.RoleCase)
        self.assertEqual(FIXTURE_NAME, fixture.name)
        self.assertEqual((sf.ROLE, "implementation", "implementation"), (case.role, case.task_type, case.model_role))
        self.assertEqual(DOCUMENT["objective"], case.goal)
        self.assertEqual(tuple(DOCUMENT["acceptance"]), case.acceptance)
        self.assertEqual((("NOTES.md", "greet.py", "tests/**"), ("NOTES.md",), ("NOTES.md",)), (case.read_scope, case.write_scope, case.changed))
        self.assertEqual((suite.Assertion("last_line", "NOTES.md", LINE),), case.assertions)
        self.assertEqual((), case.behaviour)
        self.assertEqual(SEED, case.seed)
        self.assertTrue(fixture.expects_change)
        self.assertEqual(fixture, parsed.get(FIXTURE_NAME))
        self.assertIsNone(parsed.get("another"))

    def test_the_case_makes_valid_brief_and_plan_documents_even_with_the_longest_objective(self) -> None:
        for objective in ("Do it.", "x" * sf.MAX_OBJECTIVE_CHARS):
            with self.subTest(len(objective)):
                (fixture,) = sf.parse(files_of(mutated(lambda d: d.update(objective=objective)))).fixtures
                brief = TaskBrief.from_object(suite.brief_object(fixture.case, repository_id="qualification/skill-fixture", created_at="2026-10-21T12:00:00+00:00"))
                PlanSpec.from_object(suite.plan_object(fixture.case, brief_digest=brief.digest, repository_id="qualification/skill-fixture"))

    def test_a_package_without_fixtures_parses_to_nothing_and_no_problem(self) -> None:
        parsed = sf.parse({"SKILL.md": b"# Skill\n", "notes/usage.md": b"Use it.\n"})
        self.assertEqual(((), ()), (parsed.fixtures, parsed.problems))

    def test_each_refusal_is_in_plain_words(self) -> None:
        cases = {
            "an unknown key": (mutated(lambda d: d.update(extra=1)), "has the key 'extra', which is not known"),
            "a missing key": (mutated(lambda d: d.pop("changed")), "is missing changed"),
            "another schema": (mutated(lambda d: d.update(schema=2)), "`schema` must be 1"),
            "a boolean schema": (mutated(lambda d: d.update(schema=True)), "`schema` must be 1"),
            "an empty objective": (mutated(lambda d: d.update(objective="  ")), "`objective` must be text that is not empty"),
            "an oversized objective": (mutated(lambda d: d.update(objective="x" * (sf.MAX_OBJECTIVE_CHARS + 1))), "`objective` is 2001 characters; at most 2000"),
            "too many acceptance lines": (mutated(lambda d: d.update(acceptance=["a"] * 11)), "`acceptance` lists 11 items; at most 10"),
            "no acceptance line": (mutated(lambda d: d.update(acceptance=[])), "`acceptance` must list at least 1"),
            "an absolute scope": (mutated(lambda d: d.update(write_scope=["/etc/passwd"])), "`write_scope` has a pattern, '/etc/passwd', that is not a clean repository-relative pattern"),
            "a climbing scope": (mutated(lambda d: d.update(read_scope=["../outside/**"])), "`read_scope` has a pattern, '../outside/**'"),
            "an empty scope list": (mutated(lambda d: d.update(write_scope=[])), "`write_scope` must list at least 1"),
            "a changed path outside the write scope": (mutated(lambda d: d.update(changed=["NOTES.md", "greet.py"])), "`changed` lists 'greet.py', which is outside `write_scope`"),
            "a changed path that is not plain": (mutated(lambda d: d.update(changed=["../x"])), "a `changed` path, '../x' is not a plain relative path"),
            "a file listed twice": (mutated(lambda d: d.update(changed=["NOTES.md", "NOTES.md"])), "`changed` lists a file twice"),
            "an unknown assertion kind": (mutated(lambda d: d.update(assertions=[{"kind": "matches", "path": "NOTES.md", "text": "x"}])), "assertion 1 has the kind 'matches', which is not known"),
            "an assertion with another key": (mutated(lambda d: d.update(assertions=[{"kind": "contains", "path": "NOTES.md", "text": "x", "regex": "y"}])), "assertion 1 must have exactly the keys kind, path, text"),
            "an assertion with a climbing path": (mutated(lambda d: d.update(assertions=[{"kind": "contains", "path": "../NOTES.md", "text": "x"}])), "the path of assertion 1, '../NOTES.md'"),
            "too many assertions": (mutated(lambda d: d.update(assertions=[{"kind": "contains", "path": "NOTES.md", "text": "x"}] * 21)), "`assertions` lists 21 items; at most 20"),
            "a test assertion that is not a name": (mutated(lambda d: d.update(assertions=[{"kind": "defines_test", "path": "tests/t.py", "text": "not a name"}])), "must be the name of a test method"),
            "a command instead of a named test": (mutated(lambda d: d.update(behaviour=[{"command": "python3 -c 'pass'", "failure": "x"}])), "has 'command', which is not allowed"),
            "an incomplete behavior check": (mutated(lambda d: d.update(behaviour=[{"test_path": "tests/test_greet.py"}])), "behavior check 1 must have exactly the keys"),
            "assertions for no change": (mutated(lambda d: d.update(changed=[])), "`changed` is empty, which means the agent is expected to change nothing"),
            "an assertion on a file that can never exist": (mutated(lambda d: d.update(assertions=[{"kind": "contains", "path": "OTHER.md", "text": "x"}])), "'OTHER.md' is named in an assertion or behavior check, but it is neither a seed file nor listed under `changed`"),
        }
        for label, (document, words) in cases.items():
            with self.subTest(label):
                parsed = sf.parse(files_of(document))
                self.assertEqual((), parsed.fixtures)
                self.assertEqual(1, len(parsed.problems), parsed.problems)
                self.assertIn(words, parsed.problems[0])
                self.assertTrue(parsed.problems[0].startswith(f"Fixture '{FIXTURE_NAME}': "))

    def test_the_named_test_form_of_a_behaviour_check_is_accepted(self) -> None:
        check = {"test_path": "tests/test_greet.py", "test_name": "test_greet", "module_path": "greet.py", "function": "greet", "broken_source": "def greet(name):\n    return 'broken'\n"}
        parsed = sf.parse(files_of(mutated(lambda d: d.update(behaviour=[check]))))
        self.assertEqual((), parsed.problems)
        self.assertEqual((suite.NamedTestCheck("tests/test_greet.py", "test_greet", "greet.py", "greet", check["broken_source"]),), parsed.fixtures[0].case.behaviour)

    def test_a_fixture_that_expects_no_change_is_accepted(self) -> None:
        document = mutated(lambda d: d.update(changed=[], assertions=[]))
        (fixture,) = sf.parse(files_of(document)).fixtures
        self.assertFalse(fixture.expects_change)

    def test_bad_json_and_repeated_keys_are_refused(self) -> None:
        for label, raw, words in (("broken JSON", b"{", "is not valid JSON"), ("not an object", b"[]", "must be a JSON object"), ("a repeated key", b'{"schema": 1, "schema": 1}', "the key 'schema' is given twice")):
            with self.subTest(label):
                files = files_of()
                files[f"fixtures/{FIXTURE_NAME}/fixture.json"] = raw
                parsed = sf.parse(files)
                self.assertEqual((), parsed.fixtures)
                self.assertIn(words, parsed.problems[0])

    def test_seed_rules(self) -> None:
        cases = {
            "no seed at all": ({}, "has no seed files"),
            "no tests folder": ({"NOTES.md": "# Notes\n"}, "the seed has no file under tests/"),
            "a reserved folder": ({**SEED, ".forgecommand/skills/x/SKILL.md": "x"}, "is in a folder the controller keeps for itself"),
            "a git folder": ({**SEED, ".git/config": "x"}, "is in a folder the controller keeps for itself"),
        }
        for label, (seed, words) in cases.items():
            with self.subTest(label):
                files = {path: text.encode() for path, text in {"SKILL.md": SKILL_MD, f"fixtures/{FIXTURE_NAME}/fixture.json": json.dumps(DOCUMENT)}.items()}
                files.update({f"fixtures/{FIXTURE_NAME}/seed/{path}": text.encode() for path, text in seed.items()})
                parsed = sf.parse(files)
                self.assertEqual((), parsed.fixtures)
                self.assertIn(words, parsed.problems[0])

    def test_a_seed_file_that_is_not_text_is_a_plain_problem(self) -> None:
        files = files_of()
        files[f"fixtures/{FIXTURE_NAME}/seed/data.bin"] = b"\xff\xfe\x00"
        parsed = sf.parse(files)
        self.assertEqual((), parsed.fixtures)
        self.assertIn("the seed file 'data.bin' is not UTF-8 text", parsed.problems[0])

    def test_more_than_eight_fixtures_refuses_them_all(self) -> None:
        files = {"SKILL.md": SKILL_MD.encode()}
        for number in range(9):
            files.update({path: text.encode() for path, text in fixture_files(f"fixture-{number}").items()})
        parsed = sf.parse(files)
        self.assertEqual((), parsed.fixtures)
        self.assertEqual(1, len(parsed.problems))
        self.assertIn("holds 9 fixtures; at most 8 are allowed, so none of them can be run", parsed.problems[0])
        files = {path: data for path, data in files.items() if not path.startswith("fixtures/fixture-8/")}
        self.assertEqual(8, len(sf.parse(files).fixtures))

    def test_layout_problems_name_the_file_and_the_fix(self) -> None:
        base = files_of()
        cases = {
            "a file in the fixtures folder": ({**base, "fixtures/README.md": b"x"}, "sits directly in fixtures/"),
            "a file of no part of the format": ({**base, f"fixtures/{FIXTURE_NAME}/notes.md": b"x"}, "is not part of the format"),
            "a bad name": ({**base, "fixtures/Bad Name/fixture.json": b"{}"}, "the name is not allowed"),
            "a fixture without its description": ({**{path: data for path, data in base.items() if not path.endswith("fixture.json")}}, "has no fixture.json"),
        }
        for label, (files, words) in cases.items():
            with self.subTest(label):
                parsed = sf.parse(files)
                self.assertTrue(any(words in item for item in parsed.problems), parsed.problems)

    def test_one_bad_fixture_does_not_hide_a_good_one(self) -> None:
        files = {**files_of(), **{path: data for path, data in files_of(mutated(lambda d: d.update(extra=1)), name="broken").items() if path.startswith("fixtures/")}}
        parsed = sf.parse(files)
        self.assertEqual([FIXTURE_NAME], [item.name for item in parsed.fixtures])
        self.assertEqual(1, len(parsed.problems))
        self.assertTrue(parsed.problems[0].startswith("Fixture 'broken': "))

    def test_the_digest_is_stable_across_insertion_order_and_spacing_and_follows_the_content(self) -> None:
        ordered = files_of()
        reversed_order = dict(reversed(list(ordered.items())))
        shuffled = copy.deepcopy(DOCUMENT)
        shuffled = dict(reversed(list(shuffled.items())))
        respaced = files_of(shuffled)
        respaced[f"fixtures/{FIXTURE_NAME}/fixture.json"] = json.dumps(shuffled, indent=7, sort_keys=False).encode()
        digests = {sf.parse(files).fixtures[0].digest for files in (ordered, reversed_order, respaced)}
        self.assertEqual(1, len(digests))
        digest = digests.pop()
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        edited_seed = files_of(seed={**SEED, "NOTES.md": "# Notes changed\n"})
        edited_document = files_of(mutated(lambda d: d.update(objective="Another objective.")))
        self.assertEqual(3, len({digest, sf.parse(edited_seed).fixtures[0].digest, sf.parse(edited_document).fixtures[0].digest}))
        self.assertEqual(digest, sf.fixture_digest(DOCUMENT, {path: text.encode() for path, text in SEED.items()}))

    def test_parsing_is_pure(self) -> None:
        files = files_of()
        before = dict(files)
        sf.parse(files)
        self.assertEqual(before, files)
        self.assertEqual(sf.parse(files), sf.parse(dict(sorted(files.items(), reverse=True))))


# ============================================================================================================ the outcome
class OutcomeTests(unittest.TestCase):
    def setUp(self) -> None:
        (self.fixture,) = sf.parse(files_of()).fixtures

    def details(self, **extra) -> dict:
        return {"verified_changed_files": ["NOTES.md"], "assertion_results": [True], "behaviour_result": "NONE", "terminal_state": "HUMAN_APPROVAL_REQUIRED",
                "worker_summary": "I did what you asked", "content_failures": ["the model said so"], **extra}

    def test_the_outcome_names_only_controller_facts(self) -> None:
        outcome = sf.normalize_outcome("PASS", self.fixture.case, self.details())
        self.assertEqual({"result": "PASS", "changed_files": ["NOTES.md"], "assertions": [{"kind": "last_line", "path": "NOTES.md", "passed": True}], "behaviour": "NONE",
                          "terminal_state": "HUMAN_APPROVAL_REQUIRED", "error_code": None}, outcome)
        self.assertEqual(set(sf.OUTCOME_FIELDS), set(outcome))
        text = json.dumps(outcome)
        for never in ("I did what you asked", "the model said so", LINE):
            self.assertNotIn(never, text)

    def test_the_digest_is_of_the_canonical_form_and_stable(self) -> None:
        one = sf.normalize_outcome("PASS", self.fixture.case, self.details())
        two = sf.normalize_outcome("PASS", self.fixture.case, self.details(verified_changed_files=["NOTES.md"]))
        shuffled = dict(reversed(list(one.items())))
        self.assertEqual(sf.outcome_digest(one), sf.outcome_digest(two))
        self.assertEqual(sf.outcome_digest(one), sf.outcome_digest(shuffled))
        self.assertEqual(hashlib.sha256(b'{"assertions":[{"kind":"last_line","passed":true,"path":"NOTES.md"}],"behaviour":"NONE","changed_files":["NOTES.md"],"error_code":null,'
                                        b'"result":"PASS","terminal_state":"HUMAN_APPROVAL_REQUIRED"}').hexdigest(), sf.outcome_digest(one))
        self.assertNotEqual(sf.outcome_digest(one), sf.outcome_digest(sf.normalize_outcome("FAIL", self.fixture.case, self.details(assertion_results=[False]))))

    def test_changed_files_are_sorted_and_missing_facts_are_unknown_not_invented(self) -> None:
        outcome = sf.normalize_outcome("ERROR", self.fixture.case, {"verified_changed_files": ["b.py", "a.py"]}, error_code="TIMEOUT")
        self.assertEqual(["a.py", "b.py"], outcome["changed_files"])
        self.assertEqual([None], [item["passed"] for item in outcome["assertions"]])
        self.assertEqual(("NONE", "UNKNOWN", "TIMEOUT"), (outcome["behaviour"], outcome["terminal_state"], outcome["error_code"]))
        self.assertEqual([], sf.normalize_outcome("ERROR", self.fixture.case, {})["changed_files"])


# ============================================================================================================ the ledger
class LedgerWorld(unittest.TestCase):
    kinds = ("kind-one", "kind-two")

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "controller.sqlite3")
        self.db.migrate()
        self.settings = SimpleNamespace(runtime_dir=self.root / "runtime")
        self.ledger = sf.FixtureRuns(self.db)
        self.count = 0

    def outcome(self, result: str = "PASS", **fields) -> dict:
        return {"result": result, "changed_files": ["NOTES.md"], "assertions": [{"kind": "last_line", "path": "NOTES.md", "passed": result == "PASS"}], "behaviour": "NONE",
                "terminal_state": "HUMAN_APPROVAL_REQUIRED", "error_code": None, **fields}

    def write_evidence(self, run_id: str, body: bytes = b'{"schema":"forgecommand-skill-fixture-evidence/1"}') -> tuple[str, str]:
        directory = sf.run_directory_root(self.settings) / run_id
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "evidence.json").write_bytes(body)
        return f"{sf.EVIDENCE_PREFIX}{run_id}/evidence.json", hashlib.sha256(body).hexdigest()

    def record(self, kind: str, result: str = "PASS", *, subject: str | None = None, outcome: dict | None = None, name: str = "fixture-one", skill: str = "example-skill", fixture: str = HEX,
               evidence: bool = True) -> dict:
        self.count += 1
        run_id = f"skfx-20261021t1200{self.count:02d}z-{self.count:06x}"
        ref, digest = self.write_evidence(run_id) if evidence else (f"{sf.EVIDENCE_PREFIX}{run_id}/evidence.json", HEX)
        item = sf.RunRecord(run_id, skill, HEX, subject or hashlib.sha256(kind.encode()).hexdigest(), kind, "identity", 1, HEX, name, fixture, result, outcome or self.outcome(result), ref, digest, "a test")
        return self.ledger.record(item, actor="local-uid-1000")


class LedgerTests(LedgerWorld):
    def test_a_run_is_kept_with_everything_that_keys_it(self) -> None:
        kept = self.record("kind-one")
        self.assertEqual(("skfx-20261021t120001z-000001", "example-skill", "kind-one", "identity", 1, HEX, "fixture-one", HEX, 1, "PASS", "local-uid-1000"),
                         tuple(kept[key] for key in ("run_id", "skill_id", "adapter_kind", "adapter_id", "adapter_version", "adapter_identity", "fixture_name", "fixture_digest", "suite_version", "result", "created_by")))
        self.assertEqual(sf.outcome_digest(self.outcome()), kept["outcome_digest"])
        self.assertEqual(self.outcome(), kept["outcome"])
        audit = self.db.query("SELECT actor,event_type,reason FROM audit_events WHERE event_type='SKILL_FIXTURE_RUN'")
        self.assertEqual([("local-uid-1000", "SKILL_FIXTURE_RUN", "a test")], [tuple(row) for row in audit])

    def test_rows_are_immutable(self) -> None:
        self.record("kind-one")
        for sql in ("UPDATE skill_fixture_runs SET result='FAIL'", "DELETE FROM skill_fixture_runs"):
            with self.subTest(sql), self.assertRaisesRegex(Exception, "immutable ledger row"), self.db.transaction() as connection:
                connection.execute(sql)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM skill_fixture_runs")[0][0])

    def test_an_outcome_larger_than_the_ledger_keeps_is_refused_and_nothing_is_recorded(self) -> None:
        with self.assertRaisesRegex(Exception, "larger than the ledger keeps"):
            self.record("kind-one", outcome=self.outcome(changed_files=["f" * 100] * 200))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM skill_fixture_runs")[0][0])

    def test_the_newest_row_per_kind_is_served_newest_first(self) -> None:
        self.record("kind-one", "FAIL")
        newest_one = self.record("kind-one", "PASS")
        newest_two = self.record("kind-two", "ERROR")
        self.record("kind-one", "PASS", name="another-fixture")
        rows = self.ledger.newest("example-skill", "fixture-one")
        self.assertEqual([newest_two["run_id"], newest_one["run_id"]], [row["run_id"] for row in rows])
        self.assertEqual([newest_one["run_id"]], [row["run_id"] for row in self.ledger.newest("example-skill", "fixture-one", passing_only=True)])
        self.assertEqual([], self.ledger.newest("another-skill", "fixture-one"))


class EvidenceFileTests(LedgerWorld):
    def test_the_evidence_file_verifies_and_a_changed_one_does_not(self) -> None:
        kept = self.record("kind-one")
        self.assertEqual((True, ""), sf.verify_evidence(self.settings, kept))
        path = sf.run_directory_root(self.settings) / kept["run_id"] / "evidence.json"
        path.write_bytes(path.read_bytes() + b" ")
        verifies, why = sf.verify_evidence(self.settings, kept)
        self.assertFalse(verifies)
        self.assertIn("does not match the digest that was recorded", why)

    def test_a_missing_or_linked_or_misplaced_file_does_not_verify(self) -> None:
        kept = self.record("kind-one")
        path = sf.run_directory_root(self.settings) / kept["run_id"] / "evidence.json"
        data = path.read_bytes()
        path.unlink()
        self.assertEqual((False, "the evidence file is missing"), sf.verify_evidence(self.settings, kept))
        target = self.root / "elsewhere.json"
        target.write_bytes(data)
        os.symlink(target, path)
        self.assertEqual((False, "the evidence is reached through a symbolic link, which is never followed"), sf.verify_evidence(self.settings, kept))
        for ref in ("local:qualification/x/evidence.json", f"{sf.EVIDENCE_PREFIX}../escape/evidence.json", "elsewhere"):
            with self.subTest(ref):
                self.assertFalse(sf.verify_evidence(self.settings, {**kept, "evidence_ref": ref})[0])


# ============================================================================================================ equivalence
class EquivalenceTests(LedgerWorld):
    subjects = {"kind-one": "e" * 64, "kind-two": "a" * 64}

    def seeded(self, one: dict | None = None, two: dict | None = None) -> None:
        self.record("kind-one", (one or {}).get("result", "PASS"), subject=self.subjects["kind-one"], outcome=one)
        self.record("kind-two", (two or {}).get("result", "PASS"), subject=self.subjects["kind-two"], outcome=two)

    def read(self, **kwargs) -> dict:
        return sf.equivalence(self.db, "example-skill", "fixture-one", self.subjects, **kwargs)

    def test_equal_outcome_digests_for_two_kinds_are_equivalent(self) -> None:
        self.seeded()
        answer = self.read()
        self.assertEqual(sf.EQUIVALENT, answer["verdict"])
        self.assertEqual(["kind-one", "kind-two"], answer["kinds"])
        self.assertEqual(sf.outcome_digest(self.outcome()), answer["outcome_digest"])
        self.assertIn("it changes nothing", answer["words"])

    def test_different_outcomes_are_different_and_name_the_fields(self) -> None:
        self.seeded(two=self.outcome(changed_files=["NOTES.md", "EXTRA.md"], behaviour="PASS"))
        answer = self.read()
        self.assertEqual((sf.DIFFERENT, ["behaviour", "changed_files"]), (answer["verdict"], answer["differences"]))
        self.assertIn("they differ in behaviour, changed_files", answer["words"])

    def test_fewer_than_two_kinds_is_not_enough_evidence(self) -> None:
        self.assertEqual(sf.NOT_ENOUGH, self.read()["verdict"])
        self.record("kind-one", subject=self.subjects["kind-one"])
        self.assertEqual((sf.NOT_ENOUGH, ["kind-one"]), (self.read()["verdict"], self.read()["kinds"]))
        self.record("kind-one", subject=self.subjects["kind-one"])           # (a second run for the same kind is still one kind)
        self.assertEqual(sf.NOT_ENOUGH, self.read()["verdict"])

    def test_the_newest_run_of_each_kind_for_the_skill_as_it_is_now_is_compared_whatever_its_result(self) -> None:
        self.record("kind-one", subject=self.subjects["kind-one"])
        self.record("kind-two", "FAIL", subject=self.subjects["kind-two"])
        self.assertEqual(sf.DIFFERENT, self.read()["verdict"])                                     # (a pass against a failure)
        self.record("kind-two", "PASS", subject="1" * 64)
        self.assertEqual(sf.DIFFERENT, self.read()["verdict"])                                     # (a run for an older package or adapter is not for the skill as it is now)
        self.record("kind-two", "PASS", subject=self.subjects["kind-two"], fixture="ee" * 32)
        self.assertEqual(sf.EQUIVALENT, self.read()["verdict"])
        self.assertEqual(sf.DIFFERENT, self.read(fixture=HEX)["verdict"])                          # (one for another version of the fixture is not counted, when the caller says which)

    def test_equal_outcomes_that_are_not_passes_are_the_same_but_not_passing(self) -> None:
        self.seeded(one=self.outcome("FAIL"), two=self.outcome("FAIL"))
        self.record("kind-one", "FAIL", subject=self.subjects["kind-one"], outcome=self.outcome("FAIL"))
        answer = self.read()
        self.assertEqual((sf.SAME_NOT_PASSING, []), (answer["verdict"], answer["differences"]))
        self.assertIn("not a pass", answer["words"])

    def test_the_verdicts_are_the_names_the_guide_uses(self) -> None:
        self.assertEqual(("EQUIVALENT", "DIFFERENT", "SAME_NOT_PASSING", "NOT_ENOUGH_EVIDENCE"), (sf.EQUIVALENT, sf.DIFFERENT, sf.SAME_NOT_PASSING, sf.NOT_ENOUGH))

    def test_the_newest_run_of_each_kind_decides(self) -> None:
        self.seeded(two=self.outcome(behaviour="PASS"))
        self.assertEqual(sf.DIFFERENT, self.read()["verdict"])
        self.record("kind-two", subject=self.subjects["kind-two"])                                 # (kind two now passes the way kind one does)
        self.assertEqual(sf.EQUIVALENT, self.read()["verdict"])

    def test_it_is_a_pure_read_and_stores_nothing(self) -> None:
        self.seeded()
        tables = lambda: {name: self.db.query(f"SELECT * FROM {name}") for name in ("skill_fixture_runs", "audit_events", "controller_settings_versions")}   # noqa: E731
        before = [[tuple(row) for row in rows] for rows in tables().values()]
        self.read()
        self.assertEqual(before, [[tuple(row) for row in rows] for rows in tables().values()])

    def test_the_comparison_names_differing_fields(self) -> None:
        self.assertEqual([], sf.compare_outcomes(self.outcome(), self.outcome()))
        self.assertEqual(["assertions", "result", "terminal_state"], sf.compare_outcomes(self.outcome(), self.outcome("FAIL", terminal_state="REWORK")))


# ============================================================================================================ the read views
class ViewTests(LedgerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.store = SkillStore(self.settings.runtime_dir)
        digest = self.store.add_package(package_files())
        self.entry = {"id": "example-skill", "name": "Example", "digest": digest, "adapter_kinds": [], "declared_tools": [], "declared_executables": []}
        self.subjects = sf.current_subjects(self.entry, self.store)

    def test_every_reachable_kind_has_a_current_subject_that_matches_the_lint_subject(self) -> None:
        self.assertEqual(sorted(skill_lint.ADAPTER_TOOLS), sorted(self.subjects))
        for kind, subject in self.subjects.items():
            self.assertEqual(skill_lint.entry_subject(self.entry, kind, self.store), subject)
        self.assertEqual(set(), {kind for kind in self.subjects if skill_adapters.for_kind(kind) is None})

    def test_the_view_lists_each_fixture_with_its_latest_results_and_the_equivalence_line(self) -> None:
        (fixture,) = sf.parse(self.store.read_package(self.entry["digest"])).fixtures
        for kind in sorted(self.subjects):
            self.record(kind, subject=self.subjects[kind], name=FIXTURE_NAME, fixture=fixture.digest)
        shown = sf.view(self.db, self.settings, self.entry, self.store)
        self.assertTrue(shown["ok"])
        self.assertEqual([], shown["problems"])
        (item,) = shown["fixtures"]
        self.assertEqual((FIXTURE_NAME, fixture.digest, ["NOTES.md"], 1, 0), (item["name"], item["digest"], item["expects"], item["assertions"], item["behaviour_checks"]))
        self.assertEqual(sorted(self.subjects), sorted(row["adapter_kind"] for row in item["latest"]))
        for row in item["latest"]:
            self.assertEqual(("PASS", "local-uid-1000", True, True, 12), (row["result"], row["created_by"], row["evidence_verifies"], row["current"], len(row["outcome_digest"])))
        self.assertEqual(sf.EQUIVALENT, item["equivalence"]["verdict"])
        self.assertIn("no status, setting or permission", shown["note"])

    def test_a_tampered_evidence_file_is_shown_as_not_verifying(self) -> None:
        kept = self.record("pane-omp", subject=self.subjects["pane-omp"], name=FIXTURE_NAME)
        path = sf.run_directory_root(self.settings) / kept["run_id"] / "evidence.json"
        path.write_bytes(b"tampered")
        (row,) = sf.view(self.db, self.settings, self.entry, self.store)["fixtures"][0]["latest"]
        self.assertFalse(row["evidence_verifies"])
        self.assertIn("does not match", row["evidence_problem"])

    def test_a_run_for_an_older_package_is_shown_but_not_as_current(self) -> None:
        self.record("pane-omp", subject="f" * 64, name=FIXTURE_NAME)
        (row,) = sf.view(self.db, self.settings, self.entry, self.store)["fixtures"][0]["latest"]
        self.assertFalse(row["current"])

    def test_problems_are_reported_and_a_damaged_package_is_not_shown(self) -> None:
        bad = {**package_files(), "fixtures/broken/fixture.json": "{}"}
        entry = {**self.entry, "digest": self.store.add_package(bad)}
        shown = sf.view(self.db, self.settings, entry, self.store)
        self.assertEqual(1, len(shown["fixtures"]))
        self.assertTrue(any(item.startswith("Fixture 'broken': ") for item in shown["problems"]))
        short = sf.summary(self.db, self.settings, entry, self.store)
        self.assertEqual((True, 1, 1, f"forgecommand skill fixtures {entry['id']}"), (short["ok"], short["fixtures"], short["problems"], short["more"]))
        missing = sf.view(self.db, self.settings, {**self.entry, "digest": "0" * 64}, self.store)
        self.assertFalse(missing["ok"])


# ============================================================================================================ the guide
GUIDE = Path(__file__).resolve().parents[1] / "docs" / "guides" / "skills.md"
SOURCES = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
HEADING = "## Check a skill with fixtures"


def guide_section() -> str:
    text = GUIDE.read_text(encoding="utf-8")
    start = text.index(HEADING)
    end = text.index("\n## ", start + 1)
    return text[start:end]


def guide_files() -> dict[str, bytes]:
    """The files of the guide's worked example: each is the words "In `path`:" followed by one fenced block."""
    import re
    found = re.findall(r"In `([^`]+)`:\n\n```[a-z]*\n(.*?)\n```", guide_section(), re.S)
    return {path: (body + "\n").encode("utf-8") for path, body in found}


class GuideTests(unittest.TestCase):
    def test_the_worked_example_of_the_guide_parses_and_is_the_example_the_tests_use(self) -> None:
        files = guide_files()
        self.assertEqual({"SKILL.md", f"fixtures/{FIXTURE_NAME}/fixture.json", *(f"fixtures/{FIXTURE_NAME}/seed/{path}" for path in SEED)}, set(files))
        self.assertEqual(SKILL_MD, files["SKILL.md"].decode())
        parsed = sf.parse(files)
        self.assertEqual((), parsed.problems)
        (fixture,) = parsed.fixtures
        self.assertEqual(sf.parse(files_of()).fixtures[0].digest, fixture.digest)
        self.assertEqual(SEED, dict(fixture.seed))
        from forgecommand.skill_store import checked_files
        checked_files(files)                                   # (the whole example is a package the store accepts)

    def test_the_limits_the_guide_states_are_the_limits_of_the_code(self) -> None:
        text = guide_section()
        for words in (f"at most {sf.MAX_FIXTURES} fixtures", f"At most {sf.MAX_OBJECTIVE_CHARS:,} characters", f"1 to {sf.MAX_ACCEPTANCE} lines, each at most {sf.MAX_ACCEPTANCE_CHARS} characters",
                      f"1 to {sf.MAX_SCOPES} patterns", f"At most {sf.MAX_CHANGED} paths", f"At most {sf.MAX_ASSERTIONS}, from the kinds below", f"At most {sf.MAX_BEHAVIOUR}, in the form below",
                      f"from {sf.MIN_TIMEOUT_SECONDS} to {sf.MAX_TIMEOUT_SECONDS} seconds", f"the default is {int(suite.WORKER_CASE_TIMEOUT_SECONDS)}", suite.CHECK, "`skill_fixture_runs`"):      # (the guide no longer names the schema number)
            self.assertIn(words, text)
        for kind in sf.ASSERTION_KINDS:
            self.assertIn(f"| `{kind}` |", text)
        for key in (*sf.FIXTURE_KEYS, *sf.OPTIONAL_KEYS):
            self.assertIn(f"| `{key}` |", text)
        for key in sf.BEHAVIOUR_KEYS:
            self.assertIn(f"`{key}`", text)

    def test_every_message_the_troubleshooting_table_quotes_is_in_the_code(self) -> None:
        text = guide_section()
        code = "".join(path.read_text(encoding="utf-8") for path in (SOURCES / "skill_fixtures.py", SOURCES / "qualification_run.py"))
        for message in ("the skill was not placed", "The controller could not tell which build of the agent program will run the work.", "timed out after", "the controller-verified candidate does not do what the task asked",
                        "Only an administrator at the controller's own command line may run a skill fixture check.", "A run of all fixtures starts only when every fixture can be read",
                        "is declared for other agent tools", "active worker claim(s) in this root", "A qualification run for endpoint"):
            self.assertIn(message, text)
            self.assertIn(message, code)

    def test_the_problem_the_guide_shows_is_what_the_parser_says(self) -> None:
        parsed = sf.parse(files_of(mutated(lambda d: d.update(changed=["NOTES.md", "greet.py"]))))
        self.assertIn(parsed.problems[0], guide_section())

    def test_the_guide_says_what_a_result_grants(self) -> None:
        text = guide_section()
        for words in ("changes no skill status, no setting, no check result and no approved script command", "never stored", "It is not a permission and not an approval", "live use of the agent runtime and its model endpoint",
                      "Worker output and process exit are never evidence", "an `ERROR`, never a pass"):
            self.assertIn(words, text)


if __name__ == "__main__":
    unittest.main()
