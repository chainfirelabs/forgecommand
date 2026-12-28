"""Review policy model, independence rules, and the review decision flow through a real Controller."""
from __future__ import annotations

import copy
import json
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import Mock

from jsonschema import Draft202012Validator

from forgecommand import cli
from forgecommand.controller import Controller
from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import ConfigurationError
from forgecommand.review_policy import (
    EVIDENCE_PACKET_KEYS, ModelFacts, legacy_review_policy, parse_policy, profile_permits_no_model_review, resolve_policy,
    check_model_independence, check_session_independence, session_id_for, validate_review_packet,
)
from forgecommand.states import TaskState
from forgecommand.structured_agents import ReviewRequest, StructuredReview
from tests.review_world import ReviewWorld
from tests import fast_fixtures
from tests.job_world import LegacyReviewRouter


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "src/forgecommand/schemas/review-policy-v1.schema.json").read_text(encoding="utf-8"))


def policy(rules: list[dict], policy_id: str = "p1") -> dict:
    return {"schema_version": "1.0", "policy_id": policy_id, "version": "1", "rules": rules}


def rule(rule_id: str = "r1", mode: str = "CROSS_MODEL", **match: object) -> dict:
    reviewer = {"CROSS_MODEL": {"role": "review", "min_tier": None, "independence": "MODEL"},
                "SAME_MODEL_INDEPENDENT": {"role": "review", "min_tier": "sol", "independence": "SESSION"}}.get(mode)
    return {"rule_id": rule_id, "match": match or {"risk": ["LOW", "MEDIUM"]}, "mode": mode, "reviewer": reviewer, "on_unavailable": "ESCALATE_HUMAN"}


# FR-27: risk is re-derived from the changed files; only docs/tests/markdown paths classify as LOW.
LOW_PATH = "docs/feature.md"


class PolicyModelTests(unittest.TestCase):
    def test_valid_policies_parse_digest_and_match_the_schema(self) -> None:
        body = policy([rule("a", "CROSS_MODEL", risk=["HIGH"]), rule("b", "SAME_MODEL_INDEPENDENT", task_kinds=["docs"], repositories=["r"]),
                       rule("c", "DETERMINISTIC_ONLY", risk=["MEDIUM"]), rule("d", "NO_MODEL_REVIEW", risk=["LOW"], max_changed_files=2, max_changed_bytes=500)])
        for item in (body, json.loads(json.dumps(legacy_review_policy_object()))):
            Draft202012Validator(SCHEMA).validate(item)
        parsed = parse_policy(body)
        self.assertEqual(payload_sha256(body), parsed.digest)
        changed = copy.deepcopy(body); changed["rules"][0]["match"]["risk"] = ["LOW"]
        self.assertNotEqual(parsed.digest, parse_policy(changed).digest)

    def test_malformed_policies_are_refused_plainly(self) -> None:
        bad = {
            "unknown top field": {**policy([rule()]), "extra": 1}, "no rules": policy([]), "bad schema": {**policy([rule()]), "schema_version": "2.0"},
            "unknown mode": policy([{**rule(), "mode": "TRUST_ME"}]), "duplicate rule ids": policy([rule("x"), rule("x")]),
            "unknown match key": policy([{**rule(), "match": {"colour": ["red"]}}]), "bad risk": policy([rule("x", "CROSS_MODEL", risk=["TRIVIAL"])]),
            "cross needs model independence": policy([{**rule(), "reviewer": {"role": "review", "min_tier": None, "independence": "SESSION"}}]),
            "same-model needs session independence": policy([{**rule("x", "SAME_MODEL_INDEPENDENT"), "reviewer": {"role": "review", "min_tier": None, "independence": "MODEL"}}]),
            "wrong reviewer role": policy([{**rule(), "reviewer": {"role": "plan", "min_tier": None, "independence": "MODEL"}}]),
            "model mode without reviewer": policy([{**rule(), "reviewer": None}]),
            "unavailable must escalate": policy([{**rule(), "on_unavailable": "SKIP"}]),
            "deterministic names a reviewer": policy([{**rule("x", "DETERMINISTIC_ONLY", risk=["LOW"]), "reviewer": {"role": "review", "min_tier": None, "independence": "MODEL"}}]),
            "deterministic for HIGH risk": policy([rule("x", "DETERMINISTIC_ONLY", risk=["HIGH"])]),
            "deterministic with no risk bound": policy([rule("x", "DETERMINISTIC_ONLY", max_changed_files=1)]),
            "no-model for MEDIUM": policy([rule("x", "NO_MODEL_REVIEW", risk=["MEDIUM"], max_changed_files=1, max_changed_bytes=1)]),
            "no-model without size limits": policy([rule("x", "NO_MODEL_REVIEW", risk=["LOW"])]),
            "unknown min tier": policy([{**rule(), "reviewer": {"role": "review", "min_tier": "titan", "independence": "MODEL"}}]),
            "compat is reserved": policy([{**rule(), "compat": "legacy-identity-string"}]),
            "size must be positive": policy([rule("x", "CROSS_MODEL", max_changed_files=0)]),
        }
        for label, body in bad.items():
            with self.subTest(label), self.assertRaisesRegex(ConfigurationError, "review policy"):
                parse_policy(body)

    def test_rules_match_on_risk_size_kind_and_repository_first_match_wins(self) -> None:
        parsed = parse_policy(policy([
            rule("tiny-docs", "NO_MODEL_REVIEW", risk=["LOW"], task_kinds=["documentation"], max_changed_files=2, max_changed_bytes=1000),
            rule("repo-strict", "SAME_MODEL_INDEPENDENT", repositories=["acme/core"]),
            rule("default", "CROSS_MODEL"),
        ]))
        change = dict(risk="LOW", task_kind="documentation", repository_id="acme/other", files=1, size_bytes=900)
        self.assertEqual("tiny-docs", parsed.select_rule(**change).rule_id)
        self.assertEqual("default", parsed.select_rule(**{**change, "files": 3}).rule_id)
        self.assertEqual("default", parsed.select_rule(**{**change, "size_bytes": 1001}).rule_id)
        self.assertEqual("default", parsed.select_rule(**{**change, "task_kind": "implementation"}).rule_id)
        self.assertEqual("repo-strict", parsed.select_rule(**{**change, "task_kind": "implementation", "repository_id": "acme/core"}).rule_id)
        self.assertIsNone(parsed.select_rule(**{**change, "risk": "HIGH"}), "no rule matches HIGH risk here")
        # An unknown size can never satisfy a size bound.
        self.assertEqual("default", parsed.select_rule(**{**change, "files": None, "size_bytes": None}).rule_id)

    def test_absent_policy_translates_to_the_legacy_default_and_references_resolve(self) -> None:
        legacy = legacy_review_policy()
        self.assertEqual(("legacy-default", "LEGACY_DEFAULT"), (legacy.policy_id, legacy.source))
        only = legacy.rules[0]
        self.assertEqual(("CROSS_MODEL", ("LOW", "MEDIUM"), "legacy-identity-string"), (only.mode, only.risks, only.compat))
        self.assertIsNone(legacy.select_rule(risk="HIGH", task_kind=None, repository_id="r", files=1, size_bytes=1))
        self.assertEqual(legacy.digest, resolve_policy({"profiles": {"p": {}}}, "p").digest)
        self.assertEqual(legacy.digest, resolve_policy({}, None).digest)
        body = {"profiles": {"p": {"review_policy": "p1"}}, "review_policies": {"p1": policy([rule()])}}
        self.assertEqual("p1", resolve_policy(body, "p").policy_id)
        for broken in ({"profiles": {"p": {"review_policy": "missing"}}, "review_policies": {}}, {"profiles": {"p": {"review_policy": "p1"}}, "review_policies": {"p1": policy([rule()], "other")}}):
            with self.assertRaisesRegex(ConfigurationError, "review polic"):
                resolve_policy(broken, "p")
        self.assertTrue(profile_permits_no_model_review({"profiles": {"p": {"allow_no_model_review": True}}}, "p"))
        self.assertFalse(profile_permits_no_model_review({"profiles": {"p": {"allow_no_model_review": 1}}}, "p"))

    def test_shipped_policies_json_has_no_review_policy_so_it_translates_to_the_legacy_default(self) -> None:
        shipped = json.loads((Path(__file__).resolve().parents[1] / "config" / "policies.json").read_text(encoding="utf-8"))
        self.assertNotIn("review_policies", shipped)
        self.assertTrue(all("review_policy" not in profile for profile in shipped["profiles"].values()))
        self.assertEqual("legacy-default", resolve_policy(shipped, "personal_private").policy_id)


def legacy_review_policy_object() -> dict:
    return policy([{"rule_id": "legacy-default", "match": {"risk": ["LOW", "MEDIUM"]}, "mode": "CROSS_MODEL",
                    "reviewer": {"role": "review", "min_tier": None, "independence": "MODEL"}, "on_unavailable": "ESCALATE_HUMAN"}], "legacy-default")


class IndependenceRuleTests(unittest.TestCase):
    def test_cross_model_needs_a_different_provider_and_served_model_never_just_a_different_endpoint(self) -> None:
        executor = ModelFacts("acme", "orbit-7", "c" * 64)
        self.assertEqual((True, "provider and served model differ"), check_model_independence(executor, ModelFacts("zeta", "quill-2", "d" * 64)))
        self.assertFalse(check_model_independence(executor, ModelFacts("acme", "orbit-7", "d" * 64))[0], "same model behind another endpoint ID is not independent")
        self.assertTrue(check_model_independence(executor, ModelFacts("zeta", "orbit-7"))[0], "same served name under another provider is a different model identity")
        self.assertFalse(check_model_independence(executor, ModelFacts("zeta", "quill-2", "c" * 64))[0], "a shared catalog digest means the same artifact under another label")
        self.assertFalse(check_model_independence(ModelFacts("acme", "orbit-7", None, "e" * 64), ModelFacts("zeta", "quill-2", None, "e" * 64))[0])
        self.assertTrue(check_model_independence(ModelFacts("acme", "orbit-7", "c" * 64), ModelFacts("zeta", "quill-2", None))[0], "an unknown digest on one side does not block distinct models")
        self.assertNotEqual(ModelFacts("acme", "orbit-7").identity_digest(), ModelFacts("zeta", "orbit-7").identity_digest())

    def test_unknown_identity_fields_fail_closed(self) -> None:
        for executor, reviewer in ((None, ModelFacts("z", "q")), (ModelFacts("a", "o"), None), (ModelFacts(None, "o"), ModelFacts("z", "q")),
                                   (ModelFacts("a", None), ModelFacts("z", "q")), (ModelFacts("a", "o"), ModelFacts("", "q")), (ModelFacts("a", "o"), ModelFacts("z", None))):
            with self.subTest(executor=executor, reviewer=reviewer):
                self.assertFalse(check_model_independence(executor, reviewer)[0])
        self.assertIsNone(ModelFacts("a", None).identity_digest())

    def test_session_independence_requires_a_fresh_distinct_session(self) -> None:
        fresh = session_id_for("a" * 64, "SESSION")
        self.assertEqual(fresh, session_id_for("a" * 64, "SESSION")); self.assertNotEqual(fresh, session_id_for("b" * 64, "SESSION"))
        self.assertTrue(check_session_independence(fresh, ("runner-1", "session-9"))[0])
        self.assertFalse(check_session_independence(fresh, ("runner-1", fresh))[0], "the same session is refused")
        self.assertFalse(check_session_independence("runner-1", ("runner-1",))[0], "a reviewer cannot reuse the executor's runner ID")
        for missing in (None, ""):
            self.assertFalse(check_session_independence(missing, ())[0])

    def test_the_reviewer_packet_is_bounded_evidence_only_never_a_transcript(self) -> None:
        packet = {"base_sha": "a" * 40, "candidate_sha": "b" * 40, "changed_files": ["x"], "checks": [], "candidate_diff": {"sha256": "c" * 64, "byte_count": 1, "preview": "", "truncated": False}}
        validate_review_packet(packet)
        for extra in ("worker_transcript", "terminal_output", "session_log", "prompt"):
            with self.subTest(extra), self.assertRaisesRegex(ConfigurationError, "unexpected"):
                validate_review_packet({**packet, extra: "worker said hello"})
        with self.assertRaises(ConfigurationError):
            validate_review_packet({"base_sha": "a" * 40})
        with self.assertRaisesRegex(ConfigurationError, "bound"):
            validate_review_packet({**packet, "changed_files": ["f" * 400] * 1000})
        self.assertEqual({"base_sha", "candidate_sha", "changed_files", "checks", "candidate_diff"}, set(EVIDENCE_PACKET_KEYS))

    def test_environment_reviewer_model_independence_is_about_the_model_not_the_endpoint_id(self) -> None:
        def binding(provider, served, catalog="c" * 64):
            return {"executor_identity_json": json.dumps({"capability_id": "cap-a", "endpoint_id": "endpoint-a", "runtime_identity": {"provider": provider, "served_model_id": served, "catalog_digest": catalog}})}
        independent = Controller._reviewer_model_independent
        self.assertTrue(independent(binding("acme", "orbit-7"), {"provider": "zeta", "served_model_id": "quill-2", "catalog_digest": "d" * 64}))
        self.assertFalse(independent(binding("acme", "orbit-7"), {"provider": "acme", "served_model_id": "orbit-7", "catalog_digest": "d" * 64}), "same served model behind a second endpoint ID")
        self.assertTrue(independent(binding("acme", "orbit-7"), {"provider": "zeta", "served_model_id": "quill-2", "catalog_digest": "c" * 64}), "endpoint catalog digests are not compared on the environment route")
        self.assertFalse(independent(binding("acme", None), {"provider": "zeta", "served_model_id": "quill-2"}), "unknown executor field fails closed")
        self.assertFalse(independent({"executor_identity_json": "not json"}, {"provider": "zeta", "served_model_id": "quill-2"}))
        self.assertFalse(independent({}, {"provider": "zeta", "served_model_id": "quill-2"}))
        generator = {"executor_identity_json": json.dumps({"actor": "controller-fixture", "kind": "QUALIFICATION_FIXTURE_GENERATOR", "suite_digest": "9" * 64})}
        self.assertTrue(independent(generator, {"provider": "zeta", "served_model_id": "quill-2"}), "a fixture generator is not a model")
        self.assertFalse(independent({"executor_identity_json": json.dumps({"kind": "SOMETHING_ELSE"})}, {"provider": "zeta", "served_model_id": "quill-2"}))


class LegacyEquivalenceReviewTests(ReviewWorld):
    """With no review policy and nothing enabled, review behaves exactly as before and now also records a decision."""

    def pass_router(self, identity: str = "example-model-a", mode: str = "CODEX", decision: str = "PASS") -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview(decision, "reviewed bounded patch", ("note",) if decision != "PASS" else (), ("fix it",) if decision == "REWORK" else ()), mode, identity)
        self.controller.review_router = router
        return router

    def test_legacy_pass_reaches_integration_and_records_both_rows(self) -> None:
        receipt = self.candidate_attempt()
        router = self.pass_router()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"]); self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(receipt["task_id"]))
        compat = self.db.query("SELECT status,mode,reviewer_model_identity FROM automated_reviews WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        self.assertEqual(("PASS", "CODEX", "example-model-a"), tuple(compat))
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("legacy-default", "legacy-default", "CROSS_MODEL", "LEGACY_IDENTITY", "PASS", 0, 0),
                         (decision["policy_id"], decision["rule_id"], decision["mode"], decision["independence_basis"], decision["decision"], decision["escalated"], decision["human_gated"]))
        self.assertEqual(("openai", "gpt-5.6-sol", "codex-cli-v1"), (decision["reviewer_provider"], decision["reviewer_served_model_id"], decision["reviewer_adapter_id"]))
        self.assertEqual(legacy_review_policy().digest, decision["policy_digest"])
        self.assertEqual(1, router.legacy.call_count)

    def test_legacy_self_review_and_unavailable_reviewer_escalate_and_the_escalation_is_persisted(self) -> None:
        receipt = self.candidate_attempt()
        executor = json.loads(self.db.query("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["result_packet_json"])["model_identity"]
        self.pass_router(identity=executor, mode="LOCAL_FALLBACK")
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"]); self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", 1, 1), (decision["decision"], decision["escalated"], decision["human_gated"]))
        self.assertIn("own execution", decision["findings_json"])

    def test_legacy_rework_then_idempotent_replay(self) -> None:
        receipt = self.candidate_attempt()
        self.pass_router(decision="REWORK")
        self.assertEqual("REWORK_QUEUED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertEqual("REWORK", self.decision_row(receipt["attempt_id"])["decision"])
        replay = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertTrue(replay["idempotent_replay"] if "idempotent_replay" in replay else replay["outcome"] == "NOT_ELIGIBLE")
        self.assertEqual(1, self.db.query("SELECT COUNT(*) AS n FROM review_decisions")[0]["n"])

    def test_high_risk_work_is_never_auto_reviewed_and_stays_human_gated(self) -> None:
        receipt = self.controller_tests.dispatch_run_owned(task_id="high-risk")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET risk_class='HIGH' WHERE task_id=?", (receipt["task_id"],))
        self.assertEqual("NOT_ELIGIBLE", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertEqual([], self.db.query("SELECT * FROM review_decisions"))

    def test_review_show_cli_is_read_only_and_reports_the_decision(self) -> None:
        receipt = self.candidate_attempt()
        self.pass_router()
        self.controller.run_automated_review(receipt["attempt_id"])
        import contextlib
        import io
        with sqlite3.connect(self.db.path) as connection:
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["--root", str(self.root), "review", "show", "--attempt-id", receipt["attempt_id"]])
        shown = json.loads(out.getvalue())
        self.assertEqual(0, code); self.assertEqual("PASS", shown["review_decision"]["decision"]); self.assertEqual("PASS", shown["automated_review"]["status"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["--root", str(self.root), "review", "show", "--attempt-id", "attempt-unknown"])
        self.assertEqual(0, code); self.assertIsNone(json.loads(out.getvalue())["review_decision"])


class PolicyModeFlowTests(ReviewWorld):
    def router(self, *, decision: str = "PASS") -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview(decision, "bounded review", (), ()), "CODEX", "example-model-a")
        self.controller.review_router = router
        return router

    def failing_check(self, attempt_id: str) -> None:
        self.set_checks(attempt_id, False)

    def test_deterministic_only_has_no_reviewer_and_changed_work_still_needs_a_human(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        receipt = self.candidate_attempt(); self.set_checks(receipt["attempt_id"], True)  # FR-27: the checks are the only evidence, so there must be some
        router = self.router()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual(("HUMAN_REVIEW_REQUIRED", "DETERMINISTIC_ONLY"), (outcome["outcome"], outcome["mode"]))
        router.legacy.assert_not_called()
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("DETERMINISTIC_ONLY", "PASS", 1, 0, None, None, None), (decision["mode"], decision["decision"], decision["human_gated"], decision["escalated"],
                         decision["reviewer_provider"], decision["reviewer_identity_digest"], decision["reviewer_session_id"]))
        compat = self.db.query("SELECT status,reviewer_model_identity FROM automated_reviews WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        self.assertEqual(("ESCALATE", None), tuple(compat), "the compatibility row never claims a model approved the change")

    def test_deterministic_failure_escalates_even_without_a_model(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        receipt = self.candidate_attempt(); self.failing_check(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", "FAILED_DETERMINISTIC_CHECK"), (decision["decision"], decision["failure_class"]))

    def test_no_model_review_is_low_risk_small_profile_permitted_and_passing(self) -> None:
        match = {"risk": ["LOW"], "max_changed_files": 2, "max_changed_bytes": 4096}
        self.set_policy([self.rule("tiny", "NO_MODEL_REVIEW", match=match)], permit_no_model_review=True)
        receipt = self.candidate_attempt(risk="LOW", path=LOW_PATH); self.set_checks(receipt["attempt_id"], True)
        router = self.router()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual(("HUMAN_REVIEW_REQUIRED", "NO_MODEL_REVIEW"), (outcome["outcome"], outcome["mode"]))
        router.legacy.assert_not_called()
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("NO_MODEL_REVIEW", "PASS", 1), (decision["mode"], decision["decision"], decision["human_gated"]))

    def test_no_model_review_is_refused_when_not_permitted_not_low_too_big_or_without_passing_checks(self) -> None:
        match = {"risk": ["LOW"], "max_changed_files": 2, "max_changed_bytes": 4096}
        # Not permitted by the profile.
        self.set_policy([self.rule("tiny", "NO_MODEL_REVIEW", match=match)], permit_no_model_review=False)
        receipt = self.candidate_attempt("not-permitted", risk="LOW", path=LOW_PATH); self.set_checks(receipt["attempt_id"], True)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertIn("does not permit", self.decision_row(receipt["attempt_id"])["findings_json"])
        # MEDIUM risk: the rule does not even match, so a human decides.
        self.set_policy([self.rule("tiny", "NO_MODEL_REVIEW", match=match)], permit_no_model_review=True)
        medium = self.candidate_attempt("medium-risk", risk="MEDIUM"); self.set_checks(medium["attempt_id"], True)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(medium["attempt_id"])["outcome"])
        self.assertIn("no review policy rule matches", self.decision_row(medium["attempt_id"])["findings_json"])
        # Over the size threshold.
        self.set_policy([self.rule("tiny", "NO_MODEL_REVIEW", match={"risk": ["LOW"], "max_changed_files": 2, "max_changed_bytes": 5})], permit_no_model_review=True)
        big = self.candidate_attempt("too-big", content="X = 'a bounded but over-threshold change'\n", risk="LOW", path=LOW_PATH); self.set_checks(big["attempt_id"], True)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(big["attempt_id"])["outcome"])
        self.assertIn("no review policy rule matches", self.decision_row(big["attempt_id"])["findings_json"])

    def test_no_model_review_with_no_recorded_checks_is_not_enough(self) -> None:
        self.set_policy([self.rule("tiny", "NO_MODEL_REVIEW", match={"risk": ["LOW"], "max_changed_files": 2, "max_changed_bytes": 4096})], permit_no_model_review=True)
        receipt = self.candidate_attempt(risk="LOW", path=LOW_PATH); self.failing_check(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", "FAILED_DETERMINISTIC_CHECK"), (decision["decision"], decision["failure_class"]))

    def test_deterministic_failure_overrides_a_model_pass(self) -> None:
        receipt = self.candidate_attempt(); self.failing_check(receipt["attempt_id"])
        self.router()
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", "FAILED_DETERMINISTIC_CHECK", 1), (decision["decision"], decision["failure_class"], decision["escalated"]))
        self.assertEqual("ESCALATE", self.db.query("SELECT status FROM automated_reviews WHERE attempt_id=?", (receipt["attempt_id"],))[0]["status"])

    def test_same_model_independent_passes_with_a_fresh_session_and_a_bounded_packet_only(self) -> None:
        self.set_policy([self.rule("fresh", "SAME_MODEL_INDEPENDENT")])
        receipt = self.candidate_attempt()
        router = self.router()
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("SAME_MODEL_INDEPENDENT", "SESSION_DISTINCT", "PASS"), (decision["mode"], decision["independence_basis"], decision["decision"]))
        self.assertTrue(decision["reviewer_session_id"].startswith("review-session-"))
        request = router.legacy.call_args.args[0]
        self.assertTrue(set(request.evidence) <= EVIDENCE_PACKET_KEYS)
        self.assertNotIn("transcript", json.dumps(request.evidence).lower())

    def test_same_session_as_the_executor_is_refused(self) -> None:
        self.set_policy([self.rule("fresh", "SAME_MODEL_INDEPENDENT")])
        receipt = self.candidate_attempt()
        row = self.controller._automated_review_context(receipt["attempt_id"])
        executor, evidence = self.controller._review_evidence(row)
        request = ReviewRequest(row["plan_id"], row["task_id"], receipt["attempt_id"], row["base_sha"], row["result_commit_sha"], executor, evidence)
        stolen = session_id_for(request.digest, "SESSION")
        with self.db.transaction() as connection:
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,session_id,token_digest,started_at)
                   VALUES('runner-x',?,?,?,'omp-acp',1,?, 'EXITED',?,?,'now')""", (receipt["task_id"], receipt["attempt_id"], receipt["dispatch_id"], "c" * 64, stolen, "t" * 64))
        router = self.router()
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", "UNPROVEN", "POLICY_DENIAL"), (decision["decision"], decision["independence_basis"], decision["failure_class"]))
        self.assertIn("equals an executor", decision["findings_json"])

    def test_cross_model_with_legacy_reviewers_proves_a_different_model_or_escalates(self) -> None:
        self.set_policy([self.rule("cross", "CROSS_MODEL")])
        receipt = self.candidate_attempt()
        self.router()  # primary reviewer, a different provider and model from the executor
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("MODEL_DISTINCT", "openai", "gpt-5.6-sol"), (decision["independence_basis"], decision["reviewer_provider"], decision["reviewer_served_model_id"]))
        self.assertNotEqual(decision["executor_identity_digest"], decision["reviewer_identity_digest"])

    def test_cross_model_unknown_executor_identity_fails_closed(self) -> None:
        self.set_policy([self.rule("cross", "CROSS_MODEL")])
        receipt = self.candidate_attempt()
        packet = json.loads(self.db.query("SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["result_packet_json"])
        packet["model_identity"] = "mystery-provider/mystery-model"
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_packet_json=? WHERE attempt_id=?", (json.dumps(packet), receipt["attempt_id"]))
        self.router()
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        decision = self.decision_row(receipt["attempt_id"])
        self.assertEqual(("ESCALATE", "UNPROVEN"), (decision["decision"], decision["independence_basis"]))
        self.assertIn("cannot be proven", decision["findings_json"])

    def test_no_matching_rule_and_an_invalid_policy_both_escalate_to_a_human(self) -> None:
        self.set_policy([self.rule("only-medium", "CROSS_MODEL", match={"risk": ["MEDIUM"]})])
        receipt = self.candidate_attempt(path=LOW_PATH)  # a docs change stays LOW, so the MEDIUM-only rule does not match
        router = self.router()
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        router.legacy.assert_not_called()
        self.assertEqual("no-rule", self.decision_row(receipt["attempt_id"])["rule_id"])
        self.controller.policy_body["review_policies"]["test-policy"]["rules"][0]["mode"] = "TRUST_ME"
        other = self.candidate_attempt("invalid-policy-task")
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(other["attempt_id"])["outcome"])
        self.assertEqual("invalid-policy", self.decision_row(other["attempt_id"])["policy_id"])


class AdapterReviewerFlowTests(ReviewWorld):
    """Mock reviewers with arbitrary provider/model names, selected from enablement + Fleet + qualification data."""

    def run_with(self, key: str, mode: str = "CROSS_MODEL", **kwargs):
        self.set_policy([self.rule("policy-rule", mode, **kwargs)])
        self.enable_reviewer(key)
        receipt = self.candidate_attempt()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        return receipt, outcome, self.decision_row(receipt["attempt_id"])

    def test_cross_model_mock_reviewer_with_arbitrary_names_passes_and_everything_is_recorded(self) -> None:
        receipt, outcome, decision = self.run_with("peer")
        self.assertEqual("PASS", outcome["outcome"]); self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(receipt["task_id"]))
        self.assertEqual(("peer-reviewer-v1", "capability-peer", "endpoint-peer", "zeta-labs", "quill-2", "local", "MODEL_DISTINCT"),
                         (decision["reviewer_adapter_id"], decision["reviewer_capability_id"], decision["reviewer_endpoint_id"], decision["reviewer_provider"],
                          decision["reviewer_served_model_id"], decision["reviewer_machine_id"], decision["independence_basis"]))
        self.assertEqual(64, len(decision["reviewer_url_digest"])); self.assertEqual(64, len(decision["reviewer_adapter_digest"]))
        invocation = self.db.query("SELECT role,session_id FROM assistant_invocation_intents")[0]
        self.assertEqual(("reviewer", decision["reviewer_session_id"]), (invocation["role"], invocation["session_id"]))
        self.assertEqual("SUCCEEDED", self.db.query("SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id DESC LIMIT 1")[0]["event_type"])
        received = json.loads(self.review_log.read_text(encoding="utf-8").splitlines()[0])
        self.assertTrue(set(received["evidence_keys"]) <= EVIDENCE_PACKET_KEYS)

    def test_a_same_served_model_behind_a_new_endpoint_id_is_rejected_by_cross_model(self) -> None:
        receipt, outcome, decision = self.run_with("twin")
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"]); self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))
        self.assertEqual(("ESCALATE", "UNPROVEN", "endpoint-twin"), (decision["decision"], decision["independence_basis"], decision["reviewer_endpoint_id"]))
        self.assertIn("different endpoint ID does not make it independent", decision["findings_json"])
        self.assertEqual([], self.db.query("SELECT * FROM assistant_invocation_intents"), "a non-independent reviewer is never even called")
        self.assertFalse(self.review_log.exists())

    def test_the_same_model_passes_in_same_model_independent_mode_with_a_fresh_session(self) -> None:
        receipt, outcome, decision = self.run_with("twin", "SAME_MODEL_INDEPENDENT")
        self.assertEqual("PASS", outcome["outcome"])
        self.assertEqual(("SESSION_DISTINCT", "example-provider", "example-small"), (decision["independence_basis"], decision["reviewer_provider"], decision["reviewer_served_model_id"]))

    def test_rework_malformed_output_and_an_unavailable_reviewer(self) -> None:
        receipt, outcome, decision = self.run_with("rework")
        self.assertEqual(("REWORK_QUEUED", "REWORK"), (outcome["outcome"], decision["decision"]))

    def test_malformed_reviewer_output_escalates_and_is_persisted(self) -> None:
        receipt, outcome, decision = self.run_with("garbled")
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        self.assertEqual(("ESCALATE", "MALFORMED_RESULT", 1), (decision["decision"], decision["failure_class"], decision["escalated"]))
        self.assertEqual("FAILED", self.db.query("SELECT event_type FROM assistant_invocation_events ORDER BY sequence_id DESC LIMIT 1")[0]["event_type"])

    def test_unavailable_reviewer_escalates_to_a_human(self) -> None:
        # The fixture suite passes (Down behaves for fixtures); a real request makes the backend fail.
        receipt, outcome, decision = self.run_with("down")
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        self.assertEqual(("ESCALATE", 1), (decision["decision"], decision["escalated"])); self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))

    def test_disabled_adapter_is_not_selected_and_legacy_routing_applies_again(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        self.lifecycle.disable("peer-reviewer-v1", actor="operator-one", reason="fixture")
        router = LegacyReviewRouter(); router.legacy.return_value = (StructuredReview("PASS", "legacy", (), ()), "CODEX", "example-model-a")
        self.controller.review_router = router
        receipt = self.candidate_attempt()
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertEqual(1, router.legacy.call_count)
        self.assertEqual(("openai", "codex-cli-v1"), (self.decision_row(receipt["attempt_id"])["reviewer_provider"], self.decision_row(receipt["attempt_id"])["reviewer_adapter_id"]))

    def test_a_minimum_tier_the_enabled_reviewer_meets_is_accepted(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL", min_tier="terra")])
        self.enable_reviewer("peer")
        attempt = self.candidate_attempt()
        self.assertEqual("PASS", self.controller.run_automated_review(attempt["attempt_id"])["outcome"])


class ReviewDecisionLedgerTests(ReviewWorld):
    def test_database_constraints_make_the_review_safety_rules_physical(self) -> None:
        self.set_policy([self.rule("det", "DETERMINISTIC_ONLY")])
        receipt = self.candidate_attempt(); self.set_checks(receipt["attempt_id"], True)
        self.controller.run_automated_review(receipt["attempt_id"])
        base = dict(self.decision_row(receipt["attempt_id"]))
        for name in ("sequence_id", "decision_id", "payload_sha256", "attempt_id"):
            base.pop(name)
        def insert(attempt_id: str, **overrides) -> None:
            row = {**base, "decision_id": "d-" + attempt_id, "payload_sha256": __import__("hashlib").sha256(attempt_id.encode()).hexdigest(), "attempt_id": attempt_id, **overrides}
            with self.db.transaction() as connection:
                connection.execute(f"INSERT INTO review_decisions({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))
        # Needs a real attempt row for the foreign key.
        other = self.candidate_attempt("second-task")
        reviewer = dict(reviewer_provider="p", reviewer_identity_digest="a" * 64, reviewer_session_id="s", reviewer_adapter_id="a")
        for label, overrides in {
            "no-model decision naming a reviewer": reviewer,
            "no-model decision that is not human gated": {"human_gated": 0},
            "escalation flag disagrees with decision": {"escalated": 1},
            "bad mode": {"mode": "TRUST_ME"},
            "cross-model approval with identical identity digests": {"mode": "CROSS_MODEL", "independence_basis": "MODEL_DISTINCT", "reviewer_identity_digest": "a" * 64, "executor_identity_digest": "a" * 64, "reviewer_session_id": None, "reviewer_provider": None, "reviewer_adapter_id": None},
            "cross-model approval with no proven basis": {"mode": "CROSS_MODEL", "independence_basis": "NOT_APPLICABLE", "human_gated": 0, "reviewer_provider": None, "reviewer_identity_digest": None, "reviewer_session_id": None, "reviewer_adapter_id": None},
            "same-model approval without a distinct session": {"mode": "SAME_MODEL_INDEPENDENT", "independence_basis": "SESSION_DISTINCT", "human_gated": 0, "reviewer_session_id": None, "reviewer_provider": None, "reviewer_identity_digest": None, "reviewer_adapter_id": None},
            "reviewer session equal to the executor session": {"mode": "SAME_MODEL_INDEPENDENT", "independence_basis": "SESSION_DISTINCT", "human_gated": 0, "executor_session_id": "same", "reviewer_session_id": "same", "reviewer_provider": None, "reviewer_identity_digest": None, "reviewer_adapter_id": None},
        }.items():
            with self.subTest(label), self.assertRaises(sqlite3.IntegrityError):
                insert(other["attempt_id"], **overrides)
        for statement in ("UPDATE review_decisions SET rule_id='x'", "DELETE FROM review_decisions"):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"), self.db.transaction() as connection:
                connection.execute(statement)
        with self.assertRaises(sqlite3.IntegrityError):
            insert(receipt["attempt_id"])


class InterruptedReviewReplayTests(ReviewWorld):
    """P8-05: a review row saved but the task left in AUTOMATED_REVIEW (a crash between the two writes) is finished by the replay, once."""

    pass_router = LegacyEquivalenceReviewTests.pass_router

    def strand(self, decision: str) -> dict:
        receipt = self.candidate_attempt()
        self.pass_router(decision=decision)
        self.controller.run_automated_review(receipt["attempt_id"])
        with self.db.transaction() as connection:    # the crash: the review row stays, the task is back where it was
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.AUTOMATED_REVIEW, receipt["task_id"]))
        return receipt

    def moves(self, task_id: str) -> int:
        return self.db.query("SELECT COUNT(*) AS n FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND reason LIKE '%after an interruption%'", (task_id,))[0]["n"]

    def test_stranded_pass_moves_once(self) -> None:
        receipt = self.strand("PASS")
        first = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual(("PASS", True), (first["outcome"], first["idempotent_replay"]))
        self.assertEqual(TaskState.READY_FOR_INTEGRATION, self.task_state(receipt["task_id"]))
        self.assertEqual(1, self.moves(receipt["task_id"]))
        self.assertEqual("NOT_ELIGIBLE", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])   # a second replay is a no-op
        self.assertEqual(1, self.moves(receipt["task_id"]))

    def test_stranded_rework_is_queued_once(self) -> None:
        receipt = self.strand("REWORK")
        first = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual(("REWORK_QUEUED", True), (first["outcome"], first["idempotent_replay"]))
        self.assertEqual(TaskState.QUEUED, self.task_state(receipt["task_id"]))
        self.assertEqual(2, self.moves(receipt["task_id"]))
        self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual(2, self.moves(receipt["task_id"]))

    def test_stranded_escalation_goes_to_a_person(self) -> None:
        receipt = self.strand("ESCALATE")
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(receipt["task_id"]))

    def test_stranded_unknown_status_goes_to_a_person(self) -> None:
        other = self.strand("PASS")
        with self.db.transaction() as connection:
            connection.execute("UPDATE automated_reviews SET status='PENDING' WHERE attempt_id=?", (other["attempt_id"],))
        self.assertEqual("HUMAN_REVIEW_REQUIRED", self.controller.run_automated_review(other["attempt_id"])["outcome"])
        self.assertEqual(TaskState.HUMAN_APPROVAL_REQUIRED, self.task_state(other["task_id"]))

    def test_a_task_already_moved_is_not_moved_again(self) -> None:
        receipt = self.strand("PASS")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.INTEGRATING, receipt["task_id"]))
        self.assertEqual("NOT_ELIGIBLE", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        self.assertEqual(TaskState.INTEGRATING, self.task_state(receipt["task_id"]))
        self.assertEqual("PASS", self.controller._apply_recorded_review_decision(receipt["attempt_id"])["outcome"])  # noqa: SLF001 - the test calls the recorded-decision step directly; even a direct call leaves it
        self.assertEqual(TaskState.INTEGRATING, self.task_state(receipt["task_id"]))

    def test_recovery_queues_a_task_stranded_in_rework(self) -> None:
        receipt = self.candidate_attempt()
        self.pass_router(decision="REWORK")
        self.controller.run_automated_review(receipt["attempt_id"])
        with self.db.transaction() as connection:    # the crash between the two rework moves
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.REWORK, receipt["task_id"]))
        self.assertEqual([receipt["task_id"]], self.controller._recover_stranded_review_rework())  # noqa: SLF001 - the test runs the stranded-rework recovery directly
        self.assertEqual(TaskState.QUEUED, self.task_state(receipt["task_id"]))
        self.assertEqual([], self.controller._recover_stranded_review_rework())  # noqa: SLF001 - the test runs the stranded-rework recovery directly

    def test_recovery_leaves_rework_awaiting_a_retry_decision(self) -> None:
        receipt = self.candidate_attempt()
        self.pass_router(decision="REWORK")
        self.controller.run_automated_review(receipt["attempt_id"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (TaskState.REWORK, receipt["task_id"]))
            connection.execute(
                "INSERT INTO retry_decisions(decision_id,schema_version,task_id,attempt_id,failure_class,action,reason,policy_version,retry_count,approval_required,status,created_at)"
                " VALUES('rd-p805','1.0',?,?,'FAILED_CHECK','RETRY','waiting','v',0,1,'WAITING_APPROVAL','2026-01-01T00:00:00Z')", (receipt["task_id"], receipt["attempt_id"]))
        self.assertEqual([], self.controller._recover_stranded_review_rework())  # noqa: SLF001 - the test runs the stranded-rework recovery directly
        self.assertEqual(TaskState.REWORK, self.task_state(receipt["task_id"]))


if __name__ == "__main__":
    unittest.main()
