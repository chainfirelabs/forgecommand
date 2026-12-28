"""FC-21.1 (D-059, ECO-D-003): the automation principal's scope ``job:submit`` and the pre-approved plan templates it is bound to.

* The scope is issuable to an automation principal only (``issue``, ``replace`` and ``grant_scope`` refuse a person's token in plain words), is in no preset, and is not held by the workstation's own door.
* ``plan_template.set`` is a human decision bound to a precondition digest; the level it needs is approve on the target (on every member of a group, and on the old target when it moves).  The
  matrix below is written out in full: account role by level by target kind.  Automation is refused both intents even holding ``work:submit``, and ``work.submit`` stays human-only.
* ``admission`` and ``plan_admission`` are pure: one test for each row of the contract, and the exact matching case is admitted.
* ``judge`` reads the current state inside the caller's transaction and refuses on the very next call after a revocation, an expiry, a lost approve level, a disabled account, a changed group or
  the loss of the principal's last ``job:submit`` token.
"""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta

from forgecommand import accounts as acc
from forgecommand import plan_templates as pt
from forgecommand import request_authority
from forgecommand.intents import DASHBOARD_ACTIONS, SCOPES, TOKEN_PRESETS, IntentForbidden, IntentInvalid, IntentPreconditionFailed
from forgecommand.plan_templates import PlanTemplateInvalid, admission, plan_admission, validate_spec
from forgecommand.settings_store import SettingsStore
from tests import fast_fixtures
from tests.group_world import FOURTH, GROUP, MEMBERS, THIRD, GroupWorld
from tests.account_world import SECOND
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.zone_pin import exact_words

NOW = datetime(2026, 10, 19, 12, 0, tzinfo=UTC)
ID = "pt-0123456789abcdef"
PROJECT = "example-project"
CHECK = "python3 -m unittest discover -s tests"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def good_spec(**over: object) -> dict:
    spec = {"principal_id": "example-automation", "target": {"repository_id": PROJECT}, "risk_ceiling": "MEDIUM", "write_scope": ["docs/**", "src/pkg/*.py"], "required_checks": [CHECK],
            "max_tier": "standard", "max_tasks": 4, "expires_at": "2026-12-01T00:00:00Z", "description": "Keep the documentation and the package in step."}
    spec.update(over)
    return spec


def stored(**over: object) -> dict:
    """A stored row as ``PlanTemplates.latest`` returns it, for the pure functions."""
    spec = validate_spec(good_spec(), NOW)
    row = {"template_id": ID, "version": 1, "latest_version": 1, "principal_id": "example-automation", "target_kind": "repository", "target_id": PROJECT, "member_ids_json": json.dumps([PROJECT]),
           "spec_json": pt.canonical_json(spec), "spec_sha256": pt.spec_digest(spec), "expires_at": spec["expires_at"], "confirmed_at": "2026-10-19T09:00:00+00:00", "confirmed_by": "alex-phone",
           "confirmed_by_account": "ac-0123456789abcdef", "intent_id": "intent-1"}
    row.update(over)
    return row


def admit(row: dict | None = None, **over: object) -> list[str]:
    arguments = {"principal_id": "example-automation", "target": {"repository_id": PROJECT}, "risk": "LOW", "confirmer_ok": True, "current_members": [PROJECT], "active_job_token": True}
    revocations = over.pop("revocations", [])
    arguments.update(over)
    return admission(stored() if row is None else row, revocations, NOW, **arguments)


def node(**over: object) -> dict:
    base = {"node_id": "step-one", "write_scope": ["docs/guide.md"], "checks": [CHECK], "minimum_tier": "basic"}
    base.update(over)
    return base


# ============================================================================================================== the specification
class SpecificationTests(unittest.TestCase):
    def refused(self, spec: object, words: str) -> str:
        with self.assertRaises(PlanTemplateInvalid) as context:
            validate_spec(spec, NOW)
        message = str(context.exception)
        self.assertIn(words, message)
        self.assertRegex(message, r"(?i)nothing was (saved|changed)")           # what failed, why or how to fix it, and that nothing happened
        return message

    def test_a_good_specification_is_kept_as_written_with_the_tier_and_the_expiry_spelled_canonically(self) -> None:
        spec = validate_spec(good_spec(max_tier="sol", expires_at="2026-12-01T02:00:00+02:00"), NOW)
        self.assertEqual("standard", spec["max_tier"])                    # a legacy alias is normalised on input
        self.assertEqual("2026-12-01T00:00:00+00:00", spec["expires_at"])
        self.assertEqual(good_spec()["write_scope"], spec["write_scope"])
        self.assertEqual(good_spec()["description"], spec["description"])
        self.assertEqual(64, len(pt.spec_digest(spec)))
        self.assertEqual(pt.spec_digest(spec), pt.spec_digest(json.loads(pt.canonical_json(spec))))

    def test_a_group_target_is_accepted(self) -> None:
        self.assertEqual({"group_id": "example-group"}, validate_spec(good_spec(target={"group_id": "example-group"}), NOW)["target"])

    def test_unknown_missing_and_wrongly_shaped_fields_are_refused(self) -> None:
        self.refused(good_spec(extra="x"), "unsupported field(s): extra")
        spec = good_spec()
        del spec["max_tasks"]
        self.refused(spec, "is missing: max_tasks")
        self.refused([], "must be a JSON object")
        for target in ({}, {"repository_id": PROJECT, "group_id": "example-group"}, {"other": "x"}, "example", None):
            with self.subTest(target=target):
                self.refused(good_spec(target=target), "exactly one registered repository")
        self.refused(good_spec(target={"repository_id": "../escape"}), "is not a repository id")
        self.refused(good_spec(target={"group_id": "Bad Group"}), "not a group id")
        for principal in ("", "local:uid:1000", "has space", "x" * 200, 5):
            with self.subTest(principal=principal):
                self.refused(good_spec(principal_id=principal), "principal_id must name an automation principal")

    def test_risk_tier_and_task_count(self) -> None:
        self.refused(good_spec(risk_ceiling="SEVERE"), "risk_ceiling must be one of: LOW, MEDIUM, HIGH, CRITICAL")
        self.refused(good_spec(risk_ceiling="low"), "risk_ceiling must be one of")
        self.refused(good_spec(max_tier="godlike"), "max_tier must be one of: basic, standard, advanced")
        self.refused(good_spec(max_tier=3), "max_tier must be one of")
        for tasks in (0, 33, True, "4", 2.5):
            with self.subTest(tasks=tasks):
                self.refused(good_spec(max_tasks=tasks), "max_tasks must be a whole number from 1 to 32")

    def test_bad_paths_are_refused(self) -> None:
        for pattern, words in (("", "must be non-empty text"), ("/etc/passwd", "is not allowed"), ("../up/**", "is not allowed"), ("a/../b", "is not allowed"), ("a\\b", "is not allowed"),
                               ("x" * 201, "longer than 200 characters"), (7, "must be non-empty text"), ("a//b", "is not allowed")):
            with self.subTest(pattern=pattern):
                self.refused(good_spec(write_scope=[pattern]), words)
        self.refused(good_spec(write_scope=[]), "1 to 50 paths")
        self.refused(good_spec(write_scope=[f"dir{n}/**" for n in range(51)]), "1 to 50 paths")
        self.assertEqual(50, len(validate_spec(good_spec(write_scope=[f"dir{n}/**" for n in range(50)]), NOW)["write_scope"]))
        self.refused(good_spec(write_scope="docs/**"), "1 to 50 paths")

    def test_checks_are_validated_with_the_rule_planning_uses(self) -> None:
        self.assertEqual([], validate_spec(good_spec(required_checks=[]), NOW)["required_checks"])      # none is allowed
        message = self.refused(good_spec(required_checks=["make test"]), "cannot run in the sandbox")
        self.assertIn("The sandbox can run:", message)
        message = self.refused(good_spec(required_checks=["python -m py_compile src/a.py"]), "cannot run in the sandbox")
        self.assertIn("Write it as `python3 -m py_compile src/a.py`", message)                           # the mechanical fix is offered, never applied silently
        self.refused(good_spec(required_checks=[CHECK] * 21), "at most 20 checks")
        self.refused(good_spec(required_checks=[CHECK, ""]), "must be non-empty text")
        self.refused(good_spec(required_checks="python3 -m unittest"), "at most 20 checks")

    def test_expiry_must_be_in_the_future_and_at_most_366_days_away(self) -> None:
        self.refused(good_spec(expires_at="2026-10-19T12:00:00Z"), "is not in the future")
        self.refused(good_spec(expires_at="2026-01-01T00:00:00Z"), "is not in the future")
        self.refused(good_spec(expires_at="2028-01-01T00:00:00Z"), "more than 366 days")
        self.refused(good_spec(expires_at="tomorrow"), "ISO 8601 timestamp with a time zone")
        self.refused(good_spec(expires_at="2026-12-01T00:00:00"), "ISO 8601 timestamp with a time zone")      # no zone
        self.refused(good_spec(expires_at=20261201), "ISO 8601 timestamp")
        validate_spec(good_spec(expires_at=(NOW + timedelta(days=366)).isoformat()), NOW)                  # the longest allowed
        self.refused(good_spec(expires_at=(NOW + timedelta(days=366, seconds=1)).isoformat()), "more than 366 days")

    def test_description_is_bounded_plain_text_with_no_secret(self) -> None:
        self.refused(good_spec(description=""), "must be non-empty text")
        self.refused(good_spec(description="x" * 501), "longer than 500 characters")
        self.refused(good_spec(description="bad\x00text"), "control character")
        validate_spec(good_spec(description="x" * 500), NOW)
        message = self.refused(good_spec(description="-----BEGIN PRIVATE KEY-----\nabc"), "looks like it holds a secret")
        self.assertNotIn("PRIVATE KEY", message)                                                          # the value is never repeated
        self.refused(good_spec(write_scope=["-----BEGIN PRIVATE KEY-----"]), "looks like it holds a secret")
        self.refused(good_spec(required_checks=["-----BEGIN PRIVATE KEY-----"]), "looks like it holds a secret")

    def test_the_whole_specification_is_bounded(self) -> None:
        big = good_spec(write_scope=["a" * 200] * 50, required_checks=[("python3 -m py_compile " + "b" * 270 + ".py")] * 20, description="d" * 500)
        self.refused(big, "larger than 16384 bytes")


# ============================================================================================================== admission, one test for each row
class AdmissionTests(unittest.TestCase):
    def only(self, refusals: list[str], words: str) -> str:
        self.assertEqual(1, len(refusals), refusals)
        sentence = refusals[0]
        self.assertIn(words, sentence)
        self.assertIn("Nothing was started.", sentence)                                                   # what failed, and that nothing happened
        self.assertRegex(sentence, r"(Ask|Use|Give|Check|Try)\b")                                          # and what to do next
        return sentence

    def test_the_exact_matching_case_is_admitted(self) -> None:
        self.assertEqual([], admit())
        for risk in ("LOW", "MEDIUM"):
            self.assertEqual([], admit(risk=risk))                                                       # up to and including the ceiling

    def test_revoked(self) -> None:
        self.only(admit(revocations=[{"version": 1, "event_type": "REVOKED"}]), f"Template {ID} (version 1) was revoked")

    def test_a_revocation_of_another_version_does_not_revoke_this_one(self) -> None:
        self.assertEqual([], admit(stored(version=2, latest_version=2), revocations=[{"version": 1, "event_type": "REVOKED"}]))

    def test_superseded(self) -> None:
        sentence = self.only(admit(stored(latest_version=3)), "was replaced by version 3")
        self.assertIn("only the newest version can be used", sentence)

    def test_expired(self) -> None:
        self.only(admit(stored(expires_at="2026-10-19T12:00:00+00:00")), f"expired on {exact_words('2026-10-19T12:00:00+00:00')}")      # at the instant, not after it (row 79: shown in the system's zone)
        self.only(admit(stored(expires_at="2026-01-01T00:00:00+00:00")), "expired on")

    def test_wrong_principal(self) -> None:
        self.only(admit(principal_id="another-automation"), "is for the automation principal example-automation, not another-automation")

    def test_wrong_target(self) -> None:
        self.only(admit(target={"repository_id": "other-project"}), "covers example-project, but this job is for repository_id other-project")
        self.only(admit(target={"group_id": "example-group"}), "but this job is for group_id example-group")
        self.only(admit(target={"repository_id": PROJECT, "group_id": "example-group"}), "but this job is for")
        self.only(admit(target={}), "but this job is for no target")

    def test_risk_over_the_ceiling(self) -> None:
        sentence = self.only(admit(risk="HIGH"), "This job asks for HIGH risk, but template")
        self.assertIn("allows at most MEDIUM", sentence)
        self.assertIn("Ask a person with approve on example-project to confirm a template with a higher ceiling, or lower the job's risk.", sentence)
        self.only(admit(risk="CRITICAL"), "asks for CRITICAL risk")
        self.only(admit(risk="UNKNOWN"), "does not give a risk level")

    def test_the_confirmer_lost_approve_or_the_account_is_disabled(self) -> None:
        sentence = self.only(admit(confirmer_ok=False), "no longer holds approve on example-project, or their account is disabled or removed")
        self.assertIn("no longer in force", sentence)
        self.only(admit(confirmer_ok=None), "no longer holds approve")                                    # an unknown answer is a refusal, never a pass

    def test_the_group_members_changed(self) -> None:
        row = stored(target_kind="group", target_id="example-group", member_ids_json=json.dumps(["a", "b"]),
                     spec_json=pt.canonical_json(validate_spec(good_spec(target={"group_id": "example-group"}), NOW)))
        arguments = {"target": {"group_id": "example-group"}}
        self.assertEqual([], admit(row, current_members=["b", "a"], **arguments))                         # the order does not matter
        self.only(admit(row, current_members=["a", "b", "c"], **arguments), "The repositories in the group example-group changed since template")
        self.only(admit(row, current_members=["a"], **arguments), "changed since template")
        self.only(admit(row, current_members=[], **arguments), "is no longer registered or has no repositories")
        self.only(admit(row, current_members=None, **arguments), "is no longer registered or has no repositories")

    def test_no_active_job_submit_token(self) -> None:
        sentence = self.only(admit(active_job_token=False), "has no active access token with the job:submit scope")
        self.assertIn("revoked, expired or lack the scope", sentence)
        self.assertEqual([], [word for word in ("<", ">") if word in sentence])                          # no placeholder in the recommended command (F-053)

    def test_unreadable_or_missing_state_is_a_refusal(self) -> None:
        missing = admission(None, [], NOW, principal_id="p", target={}, risk="LOW", confirmer_ok=True, current_members=["x"], active_job_token=True)
        self.assertIn("There is no plan template", missing[0])
        for bad in ({"spec_json": "not json"}, {"spec_json": "{}"}, {"expires_at": "soon"}, {"member_ids_json": "oops"}, {"latest_version": None}):
            with self.subTest(bad=bad):
                refusals = admit(stored(**bad))
                self.assertTrue(refusals)
                self.assertIn("Nothing was started.", refusals[0])
        row = stored()
        del row["target_kind"]
        self.assertIn("cannot be read safely", admit(row)[0])

    def test_every_problem_is_reported_not_only_the_first(self) -> None:
        refusals = admit(risk="HIGH", confirmer_ok=False, active_job_token=False, principal_id="another-automation")
        self.assertEqual(4, len(refusals), refusals)


class PlanAdmissionTests(unittest.TestCase):
    def only(self, refusals: list[str], words: str) -> str:
        self.assertEqual(1, len(refusals), refusals)
        self.assertIn(words, refusals[0])
        self.assertIn("Nothing was started.", refusals[0])
        return refusals[0]

    def test_work_inside_the_template_is_admitted(self) -> None:
        self.assertEqual([], plan_admission(stored(), [node()]))
        self.assertEqual([], plan_admission(stored(), [node(write_scope=["docs/**"]), node(node_id="two", write_scope=["src/pkg/a.py", "src/pkg/*.py"], minimum_tier="standard")]))
        self.assertEqual([], plan_admission(stored(), [node(write_scope=["docs/a/b/**", "docs/*/x.md"])]))      # a narrower pattern is inside a wider one

    def test_a_write_scope_outside_the_template_is_refused(self) -> None:
        sentence = self.only(plan_admission(stored(), [node(write_scope=["config/app.toml"])]), "would change 'config/app.toml', which is outside what template")
        self.assertIn("'docs/**'", sentence)
        self.only(plan_admission(stored(), [node(write_scope=["docs/ok.md", "src/other/x.py"])]), "'src/other/x.py'")
        for pattern in ("**", "*", "docs", "src/**", "src/pkg/**", "../docs/a.md", "/docs/a.md", "src/pkg/a/b.py", "src/*/x.py", "docs/../src/a.py"):
            with self.subTest(pattern=pattern):
                self.assertTrue(plan_admission(stored(), [node(write_scope=[pattern])]), pattern)         # wider, equal-depth-different or unsafe: never admitted

    def test_a_missing_required_check_is_refused(self) -> None:
        self.only(plan_admission(stored(), [node(checks=[])]), f"requires every plan to run the check `{CHECK}`")
        self.only(plan_admission(stored(), [node(checks=["python3 -m py_compile a.py"])]), "requires every plan to run the check")
        self.assertEqual([], plan_admission(stored(), [node(checks=[]), node(node_id="two", checks=[CHECK])]))     # an all-documentation plan needs it on one step only

    def test_every_step_that_can_change_code_carries_every_required_check(self) -> None:
        code = node(node_id="code", write_scope=["src/pkg/a.py"], checks=[])
        sentence = self.only(plan_admission(stored(), [code]), "task code can change files that are not documentation")
        self.assertIn(f"`{CHECK}`", sentence)
        self.assertIn("on that step", sentence)
        self.assertEqual([], plan_admission(stored(), [dict(code, checks=[CHECK])]))
        # the audit attack: a check on a trivial docs step no longer covers a code step
        self.only(plan_admission(stored(), [node(node_id="docs", checks=[CHECK]), code]), "task code can change")
        # a documentation-only step is admitted without the check when a code step carries it
        self.assertEqual([], plan_admission(stored(), [node(node_id="docs", checks=[]), dict(code, checks=[CHECK])]))
        self.assertEqual(2, len(plan_admission(stored(), [dict(code, node_id="a"), dict(code, node_id="b")])))     # refused per step

    def test_documentation_only_is_judged_from_the_write_scope_and_fails_closed(self) -> None:
        for scope_ in (["docs/**"], ["docs/*"], ["docs/a.md", "docs/b.py"], ["docs/../src/a.md/../x"], ["docs/a/../b.md"], ["docs/a.mdx"]):
            with self.subTest(scope=scope_):
                refusals = plan_admission(stored(), [node(node_id="x", write_scope=scope_, checks=[])])
                self.assertTrue(any("can change files that are not documentation" in text for text in refusals), (scope_, refusals))
        for scope_ in (["docs/**/*.md"], ["docs/a.MD", "docs/b.rst", "docs/d.adoc", "docs/e.markdown"]):
            with self.subTest(scope=scope_):
                refusals = plan_admission(stored(), [node(node_id="x", write_scope=scope_, checks=[]), node(node_id="y", checks=[CHECK])])
                self.assertEqual([], refusals)

    def test_txt_files_are_build_inputs_not_documentation(self) -> None:
        for name in ("requirements.txt", "CMakeLists.txt", "docs/constraints.txt"):
            with self.subTest(name=name):
                refusals = plan_admission(stored(), [node(node_id="x", write_scope=[name], checks=[])])
                self.assertTrue(any("can change files that are not documentation" in text for text in refusals), refusals)

    def test_a_plan_of_documentation_steps_only_still_needs_the_check_once(self) -> None:
        self.only(plan_admission(stored(), [node(checks=[]), node(node_id="two", checks=[])]), "requires every plan to run the check")

    def test_a_tier_above_the_ceiling_is_refused(self) -> None:
        self.assertEqual([], plan_admission(stored(), [node(minimum_tier="standard")]))
        self.only(plan_admission(stored(), [node(minimum_tier="advanced")]), "needs the advanced tier, but template")
        self.only(plan_admission(stored(), [node(minimum_tier="terra")]), "needs the advanced tier")      # a legacy spelling is compared canonically
        self.only(plan_admission(stored(), [node(minimum_tier="unknown")]), "does not say which capability tier")
        self.only(plan_admission(stored(), [{"node_id": "x", "write_scope": ["docs/a.md"], "checks": [CHECK]}]), "does not say which capability tier")

    def test_too_many_tasks_are_refused(self) -> None:
        nodes = [node(node_id=f"n{index}") for index in range(5)]
        self.only(plan_admission(stored(), nodes), "This plan has 5 tasks, but template")
        self.assertEqual([], plan_admission(stored(), nodes[:4]))

    def test_a_template_of_one_task_says_one_task(self) -> None:
        nodes = [node(node_id=f"n{index}") for index in range(2)]
        sentence = self.only(plan_admission(stored(spec_json=pt.canonical_json(validate_spec(good_spec(max_tasks=1), NOW))), nodes), "This plan has 2 tasks, but template")
        self.assertIn("allows at most 1 task. Nothing was started", sentence)

    def test_a_node_that_does_not_say_what_it_changes_is_refused(self) -> None:
        self.only(plan_admission(stored(), [node(write_scope=[])]), "does not say which paths it may change")
        self.only(plan_admission(stored(), [node(write_scope=None)]), "does not say which paths it may change")
        self.assertIn("has no tasks", plan_admission(stored(), [])[0])
        self.assertTrue(plan_admission(stored(), ["not a node"]))

    def test_an_unreadable_template_refuses_everything(self) -> None:
        self.assertIn("cannot be read safely", plan_admission(stored(spec_json="{}"), [node()])[0])
        self.assertIn("cannot be read safely", plan_admission({}, [node()])[0])


# ============================================================================================================== the token rule
class TokenRuleTests(GroupWorld):
    def test_job_submit_is_a_scope_and_in_no_preset(self) -> None:
        self.assertIn("job:submit", SCOPES)
        for name, scopes in TOKEN_PRESETS.items():
            self.assertNotIn("job:submit", scopes, name)
        self.assertNotIn("job:submit", ACTION_SCOPES)
        self.assertNotIn("job:submit", self.local.scopes)             # the workstation's own door is a person's, so it does not hold it

    def test_it_is_issuable_to_an_automation_principal(self) -> None:
        issued = self.tokens.issue(principal_id="example-automation", kind="automation", scopes=["job:submit"], expires_in_seconds=3600, actor="test")
        self.assertEqual(["job:submit"], issued["scopes"])
        principal = self.tokens.authenticate("Bearer " + issued["token"])
        self.assertEqual(("automation", frozenset({"job:submit"})), (principal.kind, principal.scopes))

    def test_a_human_token_is_refused_it_in_plain_words_and_nothing_is_issued(self) -> None:
        before = self.db.query("SELECT COUNT(*) FROM operator_tokens")[0][0]
        for scopes in (["job:submit"], ["read", "job:submit"]):
            with self.assertRaises(Exception) as context:
                self.tokens.issue(principal_id="pat-phone", kind="human", scopes=scopes, expires_in_seconds=3600, actor="test")
            message = str(context.exception)
            self.assertIn("for an automation principal only", message)
            self.assertIn("Nothing was issued.", message)
            self.assertIn("--kind automation", message)
        self.assertEqual(before, self.db.query("SELECT COUNT(*) FROM operator_tokens")[0][0])
        self.assertEqual([], self.db.query("SELECT 1 FROM operator_principals WHERE principal_id='pat-phone'"))

    def test_replace_refuses_it_for_a_human_token_and_allows_it_for_automation(self) -> None:
        human = self.tokens.issue(principal_id="pat-phone", kind="human", scopes=["read"], expires_in_seconds=3600, actor="test")
        with self.assertRaisesRegex(Exception, "for an automation principal only.*Nothing was changed"):
            self.tokens.replace(human["token_id"], scopes=["read", "job:submit"], expires_in_seconds=3600, actor="test", reason="try")
        self.assertEqual("ACTIVE", next(item for item in self.tokens.list() if item["token_id"] == human["token_id"])["status"])      # the old token was not revoked
        robot = self.tokens.issue(principal_id="example-automation", kind="automation", scopes=["read"], expires_in_seconds=3600, actor="test")
        replaced = self.tokens.replace(robot["token_id"], scopes=["job:submit"], expires_in_seconds=3600, actor="test", reason="needs the scope")
        self.assertEqual(["job:submit"], replaced["scopes"])

    def test_a_scope_cannot_be_granted_to_a_human_token_afterwards(self) -> None:
        human = self.tokens.issue(principal_id="pat-phone", kind="human", scopes=["read"], expires_in_seconds=3600, actor="test")
        with self.assertRaisesRegex(Exception, "for an automation principal only.*Nothing was granted"):
            self.tokens.grant_scope(human["token_id"], "job:submit", actor="test", reason="try")


# ============================================================================================================== the intents
class TemplateWorld(GroupWorld):
    """Alice owns the three repositories (an operator); Dana has approve on all three; Bob has edit; Fay has review; Erin has edit on two; Root is an administrator; Carol's device belongs to nobody.
    Gil may read all three.  ``example-automation`` is an automation principal with ``job:submit`` (and ``work:submit``)."""

    def setUp(self) -> None:
        super().setUp()
        self.templates = self.service.plan_templates
        self.robot_token, self.automation = self.token_principal("example-automation", "automation", "job:submit", "work:submit")
        self.accounts.create("Gil", "operator", actor="test")
        self.people["gil-phone"], _ = self.token_principal("gil-phone", "human", *ACTION_SCOPES)
        self.accounts.attach("gil-phone", "Gil", actor="test")
        for repository in MEMBERS:
            self.accounts.grant(repository, "Gil", "read", actor="test")
        self.accounts.create("Hal", "operator", actor="test")
        self.people["hal-phone"], _ = self.token_principal("hal-phone", "human", *ACTION_SCOPES)
        self.accounts.attach("hal-phone", "Hal", actor="test")

    # ---- the states
    def spec(self, **over: object) -> dict:
        spec = {"principal_id": "example-automation", "target": {"repository_id": REPOSITORY}, "risk_ceiling": "MEDIUM", "write_scope": ["docs/**"], "required_checks": [CHECK],
                "max_tier": "standard", "max_tasks": 4, "expires_at": (self.clock() + timedelta(days=30)).isoformat(timespec="seconds"), "description": "Keep the documentation in step."}
        spec.update(over)
        return spec

    def group_spec(self, **over: object) -> dict:
        return self.spec(target={"group_id": GROUP}, **over)

    def who(self, device: str):
        return self.local if device == "local" else self.automation if device == "robot" else self.principal(device)

    def digest(self, device: str, spec: dict, target: str = "new") -> str:
        return self.service.preview(self.who(device), "plan_template.set", target, {"spec": spec})["precondition_digest"]

    def confirm(self, device: str, spec: dict, target: str = "new", *, digest: str | None = None) -> dict:
        """Preview, then send the decision bound to that preview, as the command line does; returns the intent's result."""
        principal = self.who(device)
        envelope = self.service.new_envelope("plan_template.set", target, {"spec": spec}, precondition_digest=digest or self.digest(device, spec, target))
        outcome = self.service.submit(principal, envelope)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def revoke(self, device: str, template_id: str, reason: str = "no longer needed") -> dict:
        outcome = self.service.submit(self.who(device), self.service.new_envelope("plan_template.revoke", template_id, {"reason": reason}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def refusal(self, device: str, intent: str, target: str, params: dict) -> str | None:
        """The plain refusal of ``_plan_template_refusal`` and the same through the pipeline's ``_authorize``; the two must agree."""
        principal = self.who(device)
        message = self.service._plan_template_refusal(principal, intent, target, params)
        try:
            self.service._authorize(principal, self.service.new_envelope(intent, target, params), self.service.specs[intent])
            piped = None
        except IntentForbidden as exc:
            piped = str(exc)
        self.assertEqual(message is None, piped is None, (device, intent, message, piped))
        return message

    def judge(self, template_id: str, **over: object) -> list[str]:
        arguments = {"principal_id": "example-automation", "target": {"repository_id": REPOSITORY}, "risk": "LOW"}
        arguments.update(over)
        with self.db.transaction() as connection:
            return self.templates.judge(connection, template_id, **arguments)


class SetTests(TemplateWorld):
    def test_alice_confirms_a_template_and_it_is_kept_with_its_digest_and_audited(self) -> None:
        spec = self.spec()
        done = self.confirm("alice-phone", spec)
        self.assertRegex(done["template_id"], r"^pt-[0-9a-f]{16}$")
        self.assertEqual((1, None, "repository", REPOSITORY, [REPOSITORY]), (done["version"], done["previous_version"], done["target_kind"], done["target_id"], done["members"]))
        row = self.templates.latest(done["template_id"])
        canonical = validate_spec(spec, self.clock())
        self.assertEqual((pt.spec_digest(canonical), pt.canonical_json(canonical)), (row["spec_sha256"], row["spec_json"]))
        account = acc.account_of_principal(self.db, "alice-phone")
        self.assertEqual(("alice-phone", account["account_id"]), (row["confirmed_by"], row["confirmed_by_account"]))
        (event,) = self.audit("PLAN_TEMPLATE_CONFIRMED")
        details = json.loads(event["details_json"])
        self.assertEqual((done["template_id"], 1, row["spec_sha256"]), (details["template_id"], details["version"], details["spec_sha256"]))
        self.assertEqual(row["intent_id"], event["intent_id"])               # the audit row and the ledger row are one intent
        self.assertTrue(row["intent_id"].startswith("intent-"))
        self.assertIn("is confirmed for example-automation", done["message"])

    def test_the_preview_says_what_the_principal_may_then_submit_where_and_up_to_what_risk(self) -> None:
        shown = self.service.preview(self.principal("alice-phone"), "plan_template.set", "new", {"spec": self.spec()})["preview"]
        text = "\n".join(shown["changes"])
        for words in ("example-automation may then submit work without a person confirming each plan", f"where: {REPOSITORY}", "up to this risk: MEDIUM", "changing only: docs/**", CHECK,
                      "at most 4 tasks", "This is a new template (version 1)."):
            self.assertIn(words, text)
        self.assertIsNone(shown["blocked"])
        self.assertTrue(any("Nothing outside these bounds is admitted" in warning for warning in shown["warnings"]))
        self.assertFalse(any("job:submit scope yet" in warning for warning in shown["warnings"]))          # the principal has its token
        other = self.service.preview(self.principal("alice-phone"), "plan_template.set", "new", {"spec": self.spec(principal_id="gil-phone")})["preview"]
        self.assertIn("is a person's principal", other["blocked"])

    def test_a_new_version_needs_a_new_confirmation_supersedes_the_old_one_and_shows_what_changed(self) -> None:
        done = self.confirm("alice-phone", self.spec())
        template_id = done["template_id"]
        changed = self.spec(risk_ceiling="HIGH", max_tasks=8)
        shown = self.service.preview(self.principal("alice-phone"), "plan_template.set", template_id, {"spec": changed})["preview"]
        self.assertIn("Risk ceiling: MEDIUM -> HIGH", "\n".join(shown["changes"]))
        self.assertIn("Max tasks: 4 -> 8", "\n".join(shown["changes"]))
        self.assertTrue(any("HIGH" in warning for warning in shown["warnings"]))
        ceiling = " ".join(warning for warning in shown["warnings"] if warning.startswith("The risk ceiling is HIGH"))
        self.assertIn("The risk ceiling is HIGH: the automation principal may submit plans as risky as that. A plan that risky starts no task until a person lets it.", ceiling)
        self.assertNotIn("without a person looking", ceiling)
        again = self.confirm("alice-phone", changed, template_id)
        self.assertEqual((template_id, 2, 1), (again["template_id"], again["version"], again["previous_version"]))
        self.assertEqual("SUPERSEDED", self.templates.standing({**self.templates.version(template_id, 1), "latest_version": 2}))
        sentences = self.judge(template_id, version=1)
        self.assertTrue(any("was replaced by version 2" in sentence for sentence in sentences), sentences)
        self.assertEqual([], self.judge(template_id))                                                    # the newest version is the one in force
        self.assertEqual(2, len(self.audit("PLAN_TEMPLATE_CONFIRMED")))

    def test_every_version_is_judged_against_a_digest_a_stale_one_is_refused(self) -> None:
        spec = self.spec()
        stale = self.digest("alice-phone", spec)
        self.confirm("alice-phone", self.spec(description="Another template."))                          # (a different template: the digest of this one is unaffected)
        self.confirm("alice-phone", spec, digest=stale)
        done = self.templates.list()
        self.assertEqual(2, len(done))
        first = done[0]["template_id"]
        old = self.digest("alice-phone", self.spec(max_tasks=2), first)
        self.confirm("alice-phone", self.spec(max_tasks=3), first)                                        # the template moved on to version 2
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.set", first, {"spec": self.spec(max_tasks=2)}, precondition_digest=old))
        self.assertEqual(2, self.templates.latest(first)["version"])                                     # nothing was written by the refused one

    def test_a_digest_for_another_specification_does_not_confirm_this_one(self) -> None:
        shown = self.digest("alice-phone", self.spec(max_tasks=2))
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.set", "new", {"spec": self.spec(max_tasks=3)}, precondition_digest=shown))
        self.assertEqual([], self.templates.list())

    def test_the_digest_covers_the_principal_kind_and_the_group_members(self) -> None:
        facts = self.templates.facts("new", validate_spec(self.group_spec(), self.clock()))
        self.assertEqual(("automation", sorted(MEMBERS)), (facts["principal_kind"], facts["members"]))
        before = self.digest("local", self.group_spec())
        self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")
        self.assertNotEqual(before, self.digest("local", self.group_spec()))                              # a group that changed since the preview is a different decision
        with self.assertRaises(IntentPreconditionFailed):
            self.service.submit(self.local, self.service.new_envelope("plan_template.set", "new", {"spec": self.group_spec()}, precondition_digest=before))

    def test_a_decision_without_a_digest_is_refused(self) -> None:
        with self.assertRaises(IntentInvalid) as context:
            self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.set", "new", {"spec": self.spec()}))
        self.assertIn("needs a precondition_digest", str(context.exception))

    def test_the_state_is_checked_in_words(self) -> None:
        for spec, words in ((self.spec(principal_id="no-such-principal"), "There is no principal called 'no-such-principal'"),
                            (self.spec(principal_id="gil-phone"), "is a person's principal, not an automation principal"),
                            (self.spec(target={"repository_id": "not-registered"}), "'not-registered' is not registered"),
                            (self.spec(target={"group_id": "no-such-group"}), "'no-such-group' is not registered, or it has no repositories")):
            with self.subTest(words=words):
                shown = self.service.preview(self.local, "plan_template.set", "new", {"spec": spec})["preview"]
                self.assertIn(words, shown["blocked"])
                self.assertIn("Nothing was saved.", shown["blocked"])
                outcome = self.service.submit(self.local, self.service.new_envelope("plan_template.set", "new", {"spec": spec},
                                                                                    precondition_digest=self.digest("local", spec)))
                self.assertEqual("FAILED", outcome["outcome"])
                self.assertIn(words, outcome["error"]["message"])
        self.assertEqual([], self.templates.list())

    def test_an_invalid_specification_is_refused_before_anything_else(self) -> None:
        for spec, words in ((self.spec(risk_ceiling="SEVERE"), "risk_ceiling"), (self.spec(write_scope=["../x"]), "write_scope"), (self.spec(max_tier="godlike"), "max_tier"),
                            (self.spec(expires_at="2020-01-01T00:00:00Z"), "expires_at"), (self.spec(required_checks=["make"]), "required check")):
            with self.subTest(words=words), self.assertRaisesRegex(IntentInvalid, words):
                self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.set", "new", {"spec": spec}, precondition_digest="0" * 64))
        with self.assertRaisesRegex(IntentInvalid, "unsupported field"):
            self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.set", "new", {"spec": self.spec(), "extra": 1}, precondition_digest="0" * 64))
        with self.assertRaisesRegex(IntentInvalid, "params.spec"):
            self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.set", "new", {}, precondition_digest="0" * 64))
        with self.assertRaisesRegex(IntentInvalid, "target of plan_template.set"):
            self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.set", "pt-short", {"spec": self.spec()}, precondition_digest="0" * 64))

    def test_a_revoked_template_cannot_be_changed_a_new_one_is_made(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        self.revoke("alice-phone", template_id)
        shown = self.service.preview(self.principal("alice-phone"), "plan_template.set", template_id, {"spec": self.spec(max_tasks=2)})["preview"]
        self.assertIn("was revoked, so it cannot be changed", shown["blocked"])
        self.assertEqual(1, self.templates.latest(template_id)["version"])
        with self.assertRaisesRegex(IntentForbidden, "not shared with you"):          # a template that does not exist reads the same as one the person may not see
            self.service.preview(self.principal("alice-phone"), "plan_template.set", "pt-ffffffffffffffff", {"spec": self.spec()})

    def test_a_group_template_snapshots_its_members(self) -> None:
        done = self.confirm("alice-phone", self.group_spec())
        self.assertEqual((sorted(MEMBERS), "group", GROUP), (done["members"], done["target_kind"], done["target_id"]))
        self.assertEqual(sorted(MEMBERS), json.loads(self.templates.latest(done["template_id"])["member_ids_json"]))

    def test_the_ledger_is_immutable(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        self.revoke("alice-phone", template_id)
        with closing(sqlite3.connect(self.db.path, isolation_level=None)) as connection:
            for statement in ("UPDATE plan_templates SET target_id='x'", "DELETE FROM plan_templates",
                              "UPDATE plan_template_events SET reason='x'", "DELETE FROM plan_template_events"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_a_confirmed_template_is_not_in_the_settings_document(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        record = SettingsStore(self.db).current()
        self.assertNotIn(template_id, json.dumps(record.values, default=str))
        self.assertNotIn("plan_template", json.dumps(record.values, default=str).lower())


# --------------------------------------------------------------------------------------------------------------- who may set and revoke
class PermissionTests(TemplateWorld):
    LEVELS = (None, "read", "edit", "review", "approve")

    def setUp(self) -> None:
        super().setUp()
        self.target_kinds = {"repository": (self.spec(), [REPOSITORY]), "group": (self.group_spec(), list(MEMBERS))}

    def give(self, level: str | None, projects: list[str]) -> None:
        for project in MEMBERS:
            if acc.grants_of(self.db, self.account_id("Hal")).get(project):
                self.accounts.revoke(project, "Hal", actor="test")
        if level is not None:
            for project in projects:
                self.accounts.grant(project, "Hal", level, actor="test")

    def account_id(self, name: str) -> str:
        return str(self.db.query("SELECT account_id FROM accounts WHERE name=?", (name,))[0][0])

    def test_an_operator_by_level_and_target_kind_is_allowed_only_with_approve_on_every_member(self) -> None:
        for kind, (spec, members) in self.target_kinds.items():
            for level in self.LEVELS:
                self.give(level, members)
                with self.subTest(role="operator", kind=kind, level=level):
                    refused = self.refusal("hal-phone", "plan_template.set", "new", {"spec": spec})
                    self.assertEqual(level == "approve", refused is None, refused)
                    if level is None:
                        self.assertIn("not shared with you", refused)                                       # nothing says whether the project exists
                    elif level != "approve":
                        self.assertIn("needs approve access", refused)
                        self.assertIn("Ask the", refused)

    def test_approve_on_all_but_one_member_of_a_group_is_refused_naming_the_one(self) -> None:
        self.give("approve", [REPOSITORY, SECOND])
        self.assertIn("not shared with you", self.refusal("hal-phone", "plan_template.set", "new", {"spec": self.group_spec()}))      # she cannot read the third: it says nothing of it
        self.accounts.grant(THIRD, "Hal", "read", actor="test")
        refused = self.refusal("hal-phone", "plan_template.set", "new", {"spec": self.group_spec()})
        self.assertIn(THIRD, refused)
        self.assertIsNone(self.refusal("hal-phone", "plan_template.set", "new", {"spec": self.spec()}))      # a single repository she does hold approve on

    def test_an_administrator_account_is_allowed_at_every_level_and_for_both_target_kinds_until_it_is_disabled(self) -> None:
        self.accounts.create("Ivy", "admin", actor="test")
        self.people["ivy-phone"], _ = self.token_principal("ivy-phone", "human", *ACTION_SCOPES)
        self.accounts.attach("ivy-phone", "Ivy", actor="test")
        for kind, (spec, members) in self.target_kinds.items():
            for level in self.LEVELS:
                for project in MEMBERS:
                    if acc.grants_of(self.db, self.account_id("Ivy")).get(project):
                        self.accounts.revoke(project, "Ivy", actor="test")
                if level is not None:
                    for project in members:
                        self.accounts.grant(project, "Ivy", level, actor="test")
                with self.subTest(role="admin", kind=kind, level=level):
                    self.assertIsNone(self.refusal("ivy-phone", "plan_template.set", "new", {"spec": spec}))
        ivy = self.principal("ivy-phone")
        self.accounts.set_state("Ivy", "disabled", actor="test")
        self.assertIn("Your account is disabled", self.service._plan_template_refusal(ivy, "plan_template.set", "new", {"spec": self.spec()}))

    def test_an_administrator_the_owner_the_workstation_and_the_matrix_of_people(self) -> None:
        spec = self.group_spec()
        table = {"root-phone": True, "alice-phone": True, "dana-phone": True, "local": True,                      # admin, owner, approve, workstation
                 "bob-phone": False, "fay-phone": False, "erin-phone": False, "gil-phone": False, "carol-phone": False, "hal-phone": False}
        for device, allowed in table.items():
            with self.subTest(device=device):
                refused = self.refusal(device, "plan_template.set", "new", {"spec": spec})
                self.assertEqual(allowed, refused is None, refused)
        for device in ("alice-phone", "root-phone", "dana-phone"):
            self.assertIsNone(self.refusal(device, "plan_template.set", "new", {"spec": self.spec()}))

    def test_a_device_that_belongs_to_no_account_is_refused_once_accounts_exist(self) -> None:
        refused = self.refusal("carol-phone", "plan_template.set", "new", {"spec": self.spec()})
        self.assertIn("does not belong to a person's account", refused)

    def test_a_disabled_account_and_the_emergency_administrator_are_refused(self) -> None:
        dana = self.principal("dana-phone")
        self.accounts.set_state("Dana", "disabled", actor="test")
        self.assertIn("Your account is disabled", self.service._plan_template_refusal(dana, "plan_template.set", "new", {"spec": self.spec()}))
        with self.assertRaises(Exception):
            self.principal("dana-phone")                                                                     # and a disabled account's device does not even sign in
        from forgecommand.intents import Principal
        emergency = Principal("emergency-admin", "human", frozenset(SCOPES), "emergency")
        message = self.service._plan_template_refusal(emergency, "plan_template.set", "new", {"spec": self.spec()})
        self.assertIn("admin changes only", message)
        with self.assertRaises(IntentForbidden):
            self.service._authorize(emergency, self.service.new_envelope("plan_template.set", "new", {"spec": self.spec()}), self.service.specs["plan_template.set"])

    def test_moving_a_template_to_another_target_needs_approve_on_the_old_target_too(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]                                 # for REPOSITORY
        moved = self.spec(target={"repository_id": SECOND})
        self.give("approve", [SECOND])
        self.accounts.grant(REPOSITORY, "Hal", "read", actor="test")
        refused = self.refusal("hal-phone", "plan_template.set", template_id, {"spec": moved})
        self.assertIn(REPOSITORY, refused or "")                                                              # she has approve on the new target only
        self.give("approve", [REPOSITORY, SECOND])
        self.assertIsNone(self.refusal("hal-phone", "plan_template.set", template_id, {"spec": moved}))
        self.give("approve", [REPOSITORY])
        self.assertIsNotNone(self.refusal("hal-phone", "plan_template.set", template_id, {"spec": moved}))      # the new target is hers to judge as well
        self.assertIsNone(self.refusal("hal-phone", "plan_template.set", template_id, {"spec": self.spec(max_tasks=2)}))   # the same target: approve on it is enough
        done = self.confirm("alice-phone", moved, template_id)
        self.assertEqual((2, SECOND), (done["version"], done["target_id"]))

    def test_automation_is_refused_both_intents_in_plain_words_even_holding_work_submit(self) -> None:
        self.assertIn("work:submit", self.automation.scopes)
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        with self.assertRaises(IntentForbidden) as context:
            self.service.submit(self.automation, self.service.new_envelope("plan_template.set", "new", {"spec": self.spec()}, precondition_digest=self.digest("alice-phone", self.spec())))
        self.assertIn("human decision", str(context.exception))
        self.assertIn("Automation principals cannot do this", str(context.exception))
        with self.assertRaises(IntentForbidden) as context:
            self.service.submit(self.automation, self.service.new_envelope("plan_template.revoke", template_id, {"reason": "try"}))
        self.assertIn("this is an automation token", str(context.exception))
        self.assertIn("Nothing was done.", str(context.exception))
        self.assertEqual(1, len(self.templates.list()))
        self.assertEqual([], self.judge(template_id))                                                        # and the template is untouched

    def test_a_token_without_work_submit_cannot_send_either(self) -> None:
        _token, reader = self.token_principal("pat-reader", "human", "read")
        with self.assertRaisesRegex(IntentForbidden, "work:submit"):
            self.service.submit(reader, self.service.new_envelope("plan_template.revoke", ID, {"reason": "try"}))

    def test_revoking_needs_approve_on_the_stored_target_or_an_administrator_or_the_workstation(self) -> None:
        for kind, (spec, members) in self.target_kinds.items():
            for level in self.LEVELS:
                template_id = self.confirm("alice-phone", spec)["template_id"]
                self.give(level, members)
                with self.subTest(kind=kind, level=level):
                    refused = self.refusal("hal-phone", "plan_template.revoke", template_id, {"reason": "x"})
                    self.assertEqual(level == "approve", refused is None, refused)
        template_id = self.confirm("alice-phone", self.group_spec())["template_id"]
        self.give(None, [])
        for device, allowed in (("root-phone", True), ("local", True), ("dana-phone", True), ("alice-phone", True), ("bob-phone", False), ("gil-phone", False), ("carol-phone", False)):
            with self.subTest(device=device):
                self.assertEqual(allowed, self.refusal(device, "plan_template.revoke", template_id, {"reason": "x"}) is None)
        self.assertIn("not shared with you", self.refusal("hal-phone", "plan_template.revoke", "pt-ffffffffffffffff", {"reason": "x"}) or "")

    def test_a_reader_cannot_see_the_state_of_a_template_it_may_not_change(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        with self.assertRaises(IntentForbidden):
            self.service.precondition("plan_template.revoke", template_id, {"reason": "x"}, principal=self.principal("gil-phone"))
        reading = self.service.precondition("plan_template.revoke", template_id, {"reason": "x"}, principal=self.principal("alice-phone"))
        self.assertTrue(reading["precondition_digest"])

    def test_the_list_shows_a_reader_only_what_it_may_read(self) -> None:
        self.confirm("alice-phone", self.spec())
        self.confirm("alice-phone", self.group_spec(description="A group template."))
        self.assertEqual(2, len(self.templates.list(self.service.viewer(self.principal("gil-phone")))))      # read on all three
        self.assertEqual(0, len(self.templates.list(self.service.viewer(self.principal("hal-phone")))))
        self.assertEqual(1, len(self.templates.list(self.service.viewer(self.principal("erin-phone")))))     # read on two of three: the group one is hidden
        self.assertEqual(2, len(self.templates.list()))


class RevokeTests(TemplateWorld):
    def test_revocation_takes_effect_at_once_is_audited_and_a_second_one_is_a_no_op_that_says_so(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        self.assertEqual([], self.judge(template_id))
        done = self.revoke("alice-phone", template_id, "the automation moved")
        self.assertEqual((template_id, 1, True, False), (done["template_id"], done["version"], done["revoked"], done["already_revoked"]))
        sentences = self.judge(template_id)                                                                   # on the very next call, with nothing cached
        self.assertTrue(any("was revoked, so it can no longer be used" in sentence for sentence in sentences), sentences)
        (event,) = self.db.query("SELECT * FROM plan_template_events")
        self.assertEqual((template_id, 1, "REVOKED", "alice-phone", "the automation moved"), (event["template_id"], event["version"], event["event_type"], event["actor"], event["reason"]))
        self.assertTrue(event["intent_id"].startswith("intent-"))
        (audited,) = self.audit("PLAN_TEMPLATE_REVOKED")
        self.assertEqual(event["intent_id"], audited["intent_id"])
        again = self.revoke("alice-phone", template_id, "again")
        self.assertTrue(again["already_revoked"])
        self.assertIn("was already revoked, so nothing changed", again["message"])
        self.assertEqual((1, 1), (len(self.db.query("SELECT 1 FROM plan_template_events")), len(self.audit("PLAN_TEMPLATE_REVOKED"))))

    def test_only_the_newest_version_is_revoked_and_the_older_ones_stay_superseded(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        self.confirm("alice-phone", self.spec(max_tasks=2), template_id)
        done = self.revoke("alice-phone", template_id)
        self.assertEqual(2, done["version"])
        self.assertEqual([(2,)], [tuple(row) for row in self.db.query("SELECT version FROM plan_template_events")])

    def test_a_reason_is_required_and_bounded_and_may_not_be_a_secret(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        for params, words in (({}, "needs a reason"), ({"reason": ""}, "needs a reason"), ({"reason": "x" * 501}, "needs a reason"), ({"reason": "-----BEGIN PRIVATE KEY-----"}, "looks like it holds a secret")):
            with self.subTest(params=params), self.assertRaisesRegex(IntentInvalid, words):
                self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.revoke", template_id, params))
        with self.assertRaisesRegex(IntentInvalid, "target of plan_template.revoke"):
            self.service.submit(self.principal("alice-phone"), self.service.new_envelope("plan_template.revoke", "new", {"reason": "x"}))
        self.assertEqual([], self.db.query("SELECT 1 FROM plan_template_events"))

    def test_an_unknown_template_cannot_be_revoked(self) -> None:
        outcome = self.service.submit(self.local, self.service.new_envelope("plan_template.revoke", "pt-ffffffffffffffff", {"reason": "x"}))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("There is no plan template", outcome["error"]["message"])

    def test_the_preview_of_a_revocation_says_what_stops(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        shown = self.service.preview(self.principal("alice-phone"), "plan_template.revoke", template_id, {"reason": "retired"})["preview"]
        self.assertIn("stops being usable at once", "\n".join(shown["changes"]))
        self.assertIsNone(shown["blocked"])
        self.revoke("alice-phone", template_id)
        self.assertEqual("Nothing would change.", self.service.preview(self.principal("alice-phone"), "plan_template.revoke", template_id, {"reason": "retired"})["preview"]["blocked"])


class RegressionTests(TemplateWorld):
    def test_work_submit_stays_refused_for_an_automation_principal_holding_work_submit_and_job_submit(self) -> None:
        self.assertTrue({"work:submit", "job:submit"} <= self.automation.scopes)
        params = {"request": "Tidy the docs", "repository_id": REPOSITORY, "risk": "LOW"}
        envelope = self.service.new_envelope("work.submit", "work", params, precondition_digest=self.service.precondition_digest("work.submit", "work", params))
        with self.assertRaises(IntentForbidden) as context:
            self.service.submit(self.automation, envelope)
        self.assertIn("needs a human principal", str(context.exception))
        self.assertEqual([], self.db.query("SELECT 1 FROM controller_intents WHERE intent_type='work.submit'"))          # nothing was accepted, so no plan and no request exists
        self.assertEqual([], self.db.query("SELECT 1 FROM plan_templates"))

    def test_the_new_intents_are_in_the_rules_map_and_not_on_the_dashboard(self) -> None:
        for name in ("plan_template.set", "plan_template.revoke"):
            self.assertEqual(("plan_template", "approve"), request_authority.INTENT_ACCESS[name])
            self.assertNotIn(name, DASHBOARD_ACTIONS)
        self.assertTrue(self.service.specs["plan_template.set"].human_only)
        self.assertFalse(self.service.specs["plan_template.revoke"].human_only)
        self.assertEqual({"work:submit"}, {self.service.specs[name].scope for name in ("plan_template.set", "plan_template.revoke")})
        self.assertEqual(set(self.service.specs), set(request_authority.INTENT_ACCESS))

    def test_an_intent_with_the_kind_but_no_branch_for_it_cannot_exist(self) -> None:
        self.assertIn("plan_template", {kind for kind, _ in request_authority.INTENT_ACCESS.values()})


# ============================================================================================================== judge
class JudgeTests(TemplateWorld):
    def test_the_exact_matching_case_is_admitted_and_each_change_of_state_is_refused_on_the_next_call(self) -> None:
        template_id = self.confirm("dana-phone", self.spec())["template_id"]
        self.assertEqual([], self.judge(template_id))
        self.assertEqual([], self.judge(template_id, risk="MEDIUM"))
        sentences = self.judge(template_id, risk="HIGH")
        self.assertEqual(1, len(sentences))
        self.assertIn("This job asks for HIGH risk, but template", sentences[0])

    def test_no_job_submit_token_revoked_expired_or_without_the_scope(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        self.assertEqual([], self.judge(template_id))
        issued = self.tokens.issue(principal_id="example-automation", kind="automation", scopes=["job:submit"], expires_in_seconds=600, actor="test")      # a second, short token
        self.tokens.revoke(self.db.query("SELECT token_id FROM operator_tokens WHERE principal_id='example-automation' ORDER BY issued_at,rowid LIMIT 1")[0][0], actor="test", reason="rotate")
        self.assertEqual([], self.judge(template_id))                                                         # the second one still holds the scope
        self.clock.advance(seconds=601)
        self.assertTrue(any("no active access token with the job:submit scope" in sentence for sentence in self.judge(template_id)))
        fresh = self.tokens.issue(principal_id="example-automation", kind="automation", scopes=["job:submit"], expires_in_seconds=3600, actor="test")
        self.assertEqual([], self.judge(template_id))
        self.tokens.revoke(fresh["token_id"], actor="test", reason="the last one goes")
        self.assertTrue(any("no active access token" in sentence for sentence in self.judge(template_id)))      # revoking the last token refuses at once
        self.assertIsNotNone(issued)

    def test_a_token_without_the_scope_is_not_enough(self) -> None:
        _token, other = self.token_principal("other-automation", "automation", "read", "work:submit")
        template_id = self.confirm("alice-phone", self.spec(principal_id="other-automation"))["template_id"]
        sentences = self.judge(template_id, principal_id="other-automation")
        self.assertEqual(1, len(sentences), sentences)
        self.assertIn("no active access token with the job:submit scope", sentences[0])
        self.assertIsNotNone(other)

    def test_a_device_restricted_to_reading_holds_no_scope(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        self.assertEqual([], self.judge(template_id))
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO device_restrictions(principal_id,restricted_at,restricted_by) VALUES('example-automation','t','test')")
        self.assertTrue(any("no active access token" in sentence for sentence in self.judge(template_id)))

    def test_the_wrong_principal_target_or_a_person_as_the_principal(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        self.assertTrue(any("is for the automation principal example-automation" in sentence for sentence in self.judge(template_id, principal_id="pat-phone")))
        self.assertTrue(any("but this job is for repository_id" in sentence for sentence in self.judge(template_id, target={"repository_id": SECOND})))
        self.assertTrue(any("There is no plan template" in sentence for sentence in self.judge("pt-ffffffffffffffff")))
        self.assertTrue(any("There is no plan template" in sentence for sentence in self.judge("not an id")))

    def test_expiry_is_judged_at_every_call(self) -> None:
        template_id = self.confirm("alice-phone", self.spec(expires_at=(self.clock() + timedelta(days=2)).isoformat(timespec="seconds")))["template_id"]
        self.tokens.issue(principal_id="example-automation", kind="automation", scopes=["job:submit"], expires_in_seconds=86_400 * 5, actor="test")
        self.assertEqual([], self.judge(template_id))
        self.clock.advance(days=3)
        sentences = self.judge(template_id)
        self.assertTrue(any("expired on" in sentence for sentence in sentences), sentences)

    def test_the_confirmer_losing_approve_or_the_account_being_disabled_refuses_at_once(self) -> None:
        template_id = self.confirm("dana-phone", self.spec())["template_id"]            # Dana holds approve by a grant
        self.assertEqual([], self.judge(template_id))
        self.accounts.revoke(REPOSITORY, "Dana", actor="test")
        sentences = self.judge(template_id)
        self.assertTrue(any("no longer holds approve on example/forgecommand" in sentence for sentence in sentences), sentences)
        self.accounts.grant(REPOSITORY, "Dana", "edit", actor="test")
        self.assertTrue(any("no longer holds approve" in sentence for sentence in self.judge(template_id)))      # a lower level is not enough
        self.accounts.grant(REPOSITORY, "Dana", "approve", actor="test")
        self.assertEqual([], self.judge(template_id))                                                         # nothing is cached: it comes back with the right
        self.accounts.set_state("Dana", "disabled", actor="test")
        self.assertTrue(any("no longer holds approve" in sentence and "disabled or removed" in sentence for sentence in self.judge(template_id)))
        self.accounts.set_state("Dana", "active", actor="test")
        self.assertEqual([], self.judge(template_id))

    def test_a_removed_account_does_not_keep_the_authority_and_a_moved_device_does_not_matter(self) -> None:
        template_id = self.confirm("dana-phone", self.spec())["template_id"]
        self.accounts.detach("dana-phone", actor="test")                                 # the device moved away; the account still holds approve
        self.assertEqual([], self.judge(template_id))                                    # (the authority is the account's, not the device's)
        account_id = self.db.query("SELECT account_id FROM accounts WHERE name='Dana'")[0][0]
        with self.db.transaction() as connection:                                        # an administrator removed the account (which is a disabled one too, but this is the stronger fact)
            connection.execute("INSERT INTO account_removals(account_id,removed_at,removed_by,tokens_revoked) VALUES(?,'t','test',0)", (account_id,))
        self.assertTrue(any("no longer holds approve" in sentence for sentence in self.judge(template_id)))

    def test_an_owner_and_an_administrator_confirmer_stay_in_force_and_the_workstation_always_does(self) -> None:
        owned = self.confirm("alice-phone", self.spec())["template_id"]
        admin = self.confirm("root-phone", self.spec(description="Admin template."))["template_id"]
        local = self.confirm("local", self.spec(description="Workstation template."))["template_id"]
        for template_id in (owned, admin, local):
            self.assertEqual([], self.judge(template_id), template_id)
        row = self.templates.latest(local)
        self.assertEqual((None, True), (row["confirmed_by_account"], row["confirmed_by"].startswith("local:")))
        self.accounts.set_state("Alice", "disabled", actor="test")
        self.accounts.set_state("Root", "disabled", actor="test")
        self.assertTrue(any("no longer holds approve" in sentence for sentence in self.judge(owned)))
        self.assertTrue(any("no longer holds approve" in sentence for sentence in self.judge(admin)))
        self.assertEqual([], self.judge(local))                                          # a template confirmed at the workstation stays valid until revoked or expired
        self.revoke("local", local)
        self.assertTrue(self.judge(local))

    def test_a_group_whose_members_changed_is_refused_until_it_is_confirmed_again(self) -> None:
        spec = self.group_spec()
        template_id = self.confirm("alice-phone", spec)["template_id"]
        arguments = {"target": {"group_id": GROUP}}
        self.assertEqual([], self.judge(template_id, **arguments))
        self.groups.set_members(GROUP, [FOURTH], add=True, actor="test")
        sentences = self.judge(template_id, **arguments)
        self.assertTrue(any("changed since template" in sentence for sentence in sentences), sentences)
        self.groups.set_members(GROUP, [FOURTH], add=False, actor="test")
        self.assertEqual([], self.judge(template_id, **arguments))                       # back to the confirmed set: the same decision holds

    def test_a_group_confirmer_needs_approve_on_every_member(self) -> None:
        template_id = self.confirm("dana-phone", self.group_spec())["template_id"]
        arguments = {"target": {"group_id": GROUP}}
        self.assertEqual([], self.judge(template_id, **arguments))
        self.accounts.revoke(THIRD, "Dana", actor="test")
        self.assertTrue(any("no longer holds approve" in sentence for sentence in self.judge(template_id, **arguments)))

    def test_a_deleted_group_or_repository_is_refused(self) -> None:
        template_id = self.confirm("alice-phone", self.group_spec())["template_id"]
        self.groups.delete(GROUP, actor="test")
        sentences = self.judge(template_id, target={"group_id": GROUP})
        self.assertTrue(any("is no longer registered or has no repositories" in sentence for sentence in sentences), sentences)

    def test_judge_writes_nothing_and_reads_inside_the_callers_transaction(self) -> None:
        template_id = self.confirm("dana-phone", self.spec())["template_id"]
        before = (len(self.audit("PLAN_TEMPLATE_CONFIRMED")), len(self.db.query("SELECT 1 FROM audit_events")), len(self.db.query("SELECT 1 FROM project_owners")))
        with self.db.transaction() as connection:                                       # the caller's write transaction is open: a read that opened its own write would wait for it
            self.assertEqual([], self.templates.judge(connection, template_id, principal_id="example-automation", target={"repository_id": REPOSITORY}, risk="LOW"))
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('plan-template-test','x','t')")
        self.assertEqual(before, (len(self.audit("PLAN_TEMPLATE_CONFIRMED")), len(self.db.query("SELECT 1 FROM audit_events")), len(self.db.query("SELECT 1 FROM project_owners"))))

    def test_unreadable_state_is_a_refusal(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        class Broken:
            def execute(self, *args, **kwargs):
                raise sqlite3.OperationalError("boom")
        sentences = self.templates.judge(Broken(), template_id, principal_id="example-automation", target={"repository_id": REPOSITORY}, risk="LOW")
        self.assertEqual(1, len(sentences))
        self.assertIn("could not be read", sentences[0])

    def test_describe_and_show_report_where_a_template_stands(self) -> None:
        template_id = self.confirm("alice-phone", self.spec())["template_id"]
        (item,) = self.templates.list()
        self.assertEqual(("IN_FORCE", True, template_id), (item["standing"], item["principal_has_token"], item["template_id"]))
        self.revoke("alice-phone", template_id)
        shown = self.templates.show(template_id)
        self.assertEqual("REVOKED", shown["standing"])
        self.assertEqual(["no longer needed"], [item["reason"] for item in shown["revocations"]])
        with self.assertRaisesRegex(pt.PlanTemplateError, "There is no plan template"):
            self.templates.show("pt-ffffffffffffffff")
        with self.assertRaisesRegex(pt.PlanTemplateError, "not shared with you"):
            self.templates.show(template_id, self.service.viewer(self.principal("hal-phone")))


if __name__ == "__main__":
    unittest.main()
