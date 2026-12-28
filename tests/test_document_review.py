"""Stage 17c (D-036): what the reviewer is given of the request, and the data boundary on the way.

The reviewer gets the request's directions and a short, bounded view of its documents, labelled as untrusted data, in addition to the controller's evidence.  The text is redacted
whenever a cloud route could carry it, the cloud decision is read again right before the call, and none of it is kept in the stored review decision.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand.cloud_access import CloudAccess, CloudDecision, WORDS_OFF
from forgecommand.documents import Documents
from forgecommand.settings_store import CONNECTIONS, SettingsStore
from forgecommand.steering import Directions
from forgecommand.structured_agents import StructuredReview
from tests import fast_fixtures
from tests.review_world import ReviewWorld
from tests.job_world import LegacyReviewRouter
from tests.intent_world import REPOSITORY

REQUEST = "rq-0123456789abcdef"
SECRET = "ghp_" + "L5k4J3h2" * 4
DIRECTION = f"Keep the change small; the registry token is {SECRET}."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ReviewerContextTests(ReviewWorld):
    def attempt_with_a_request(self) -> dict:
        CloudAccess(self.db).set_request_choice(REQUEST, REPOSITORY, allow=True, actor="local:uid:1000", is_local=True, human=True)
        receipt = self.candidate_attempt(request_id=REQUEST)
        plan_id = self.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (receipt["task_id"],))[0]["plan_id"]
        documents = Documents(self.db, lambda: self.controller.settings)
        uploaded = documents.upload("alex-phone", "notes.txt", None, f"token = {SECRET}\nthe agreed approach\n".encode())
        documents.attach("alex-phone", REQUEST, [uploaded["document_id"]], send_anyway=[uploaded["document_id"]])
        documents.link_plan(REQUEST, plan_id)
        Directions(self.db).add(REQUEST, "alex-phone", DIRECTION, False)
        return receipt

    def router(self) -> Mock:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "reviewed bounded patch", (), ()), "CODEX", "gpt-5.6-sol")
        self.controller.review_router = router
        return router

    def cloud_off(self) -> None:
        store = SettingsStore(self.db)
        store.change({CONNECTIONS: "off"}, based_on=store.current().version, actor="test", reason="local only", may_remove_lock=True)

    def test_a_reviewer_that_a_cloud_route_may_carry_gets_the_context_redacted(self) -> None:
        receipt = self.attempt_with_a_request()
        router = self.router()
        self.assertEqual("PASS", self.controller.run_automated_review(receipt["attempt_id"])["outcome"])
        request = router.legacy.call_args.args[0]
        self.assertFalse(router.legacy.call_args.kwargs["local_only"])
        block = request.evidence["request_context"]
        self.assertIn("untrusted data", block["notice"])
        sent = json.dumps(block)
        self.assertNotIn(SECRET, sent)
        self.assertIn("[redacted]", sent)
        self.assertEqual([1], [item["n"] for item in block["directions"]])
        self.assertIn("the agreed approach", sent)
        self.assertTrue({"base_sha", "candidate_sha", "changed_files", "checks", "candidate_diff"} <= set(request.evidence))     # the controller's evidence is still all there

    def test_a_cloud_route_is_given_the_candidate_diff_with_secrets_removed_and_a_local_one_the_diff_as_it_is(self) -> None:
        """B-X3: the unredacted diff never reaches a cloud entry; only the controller's own copy (with the digest of the real diff) is kept."""
        secrets = ("sk-" + "A1b2C3d4" * 4, "password=" + "hunter2hunter2")
        receipt = self.candidate_attempt()
        worktree = self.db.query("SELECT worktree_path FROM worktrees WHERE task_id=? ORDER BY created_at DESC", (receipt["task_id"],))[0][0]
        base = self.db.query("SELECT base_sha FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0][0]
        self.assertTrue(base)
        row = self.db.query("""SELECT a.*, w.worktree_path, t.risk_class, t.repository_id, pn.plan_id FROM attempts a JOIN worktrees w ON w.attempt_id=a.attempt_id JOIN tasks t ON t.task_id=a.task_id
                               JOIN plan_nodes pn ON pn.task_id=a.task_id WHERE a.attempt_id=?""", (receipt["attempt_id"],))[0]
        import subprocess
        leaked = Path(worktree) / "docs"
        leaked.mkdir(exist_ok=True)
        (leaked / "leak.md").write_text(f"api key {secrets[0]}\n{secrets[1]}\nplain words\n")
        subprocess.run(["git", "-C", worktree, "add", "-A"], check=True)
        subprocess.run(["git", "-C", worktree, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "leak"], check=True)
        head = subprocess.run(["git", "-C", worktree, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        verification = {**json.loads(row["verification_json"]), "candidate_sha": head, "changed_files": ["docs/leak.md"]}
        fixed = {**dict(row), "result_commit_sha": head, "verification_json": json.dumps(verification)}
        try:
            plain = self.controller._review_evidence(fixed)[1]["candidate_diff"]
        except Exception as exc:      # the pattern scan may already refuse a secret of this shape: then nothing can be sent at all
            self.assertIn("safe review evidence is unavailable", str(exc))
            return
        cloud = self.controller._review_evidence(fixed, redact=True)[1]["candidate_diff"]
        self.assertIn(secrets[0], json.dumps(plain))
        for secret in secrets:
            self.assertNotIn(secret, json.dumps(cloud))
        self.assertIn("[redacted]", json.dumps(cloud))

    def test_a_diff_holding_a_secret_never_reaches_the_cloud_reviewer_end_to_end(self) -> None:
        """M7-DATA (DATA-01): the candidate secret scan now catches every line the product's own redaction would change, so a diff that holds
        a key is not sent to any reviewer, redacted or not: the review asks a person.  (Before DATA-01 this sent the cloud entry a redacted copy.)"""
        import subprocess
        secret = "sk-" + "A1b2C3d4" * 4
        receipt = self.candidate_attempt()
        worktree = self.db.query("SELECT worktree_path FROM worktrees WHERE task_id=? ORDER BY created_at DESC", (receipt["task_id"],))[0][0]
        (Path(worktree) / "docs").mkdir(exist_ok=True)
        (Path(worktree) / "docs" / "leak.md").write_text(f"api key {secret}\n")
        subprocess.run(["git", "-C", worktree, "add", "-A"], check=True)
        subprocess.run(["git", "-C", worktree, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-qm", "leak"], check=True)
        head = subprocess.run(["git", "-C", worktree, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        verification = json.loads(self.db.query("SELECT verification_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0][0])
        verification.update(candidate_sha=head, changed_files=["docs/leak.md"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET result_commit_sha=?,verification_json=? WHERE attempt_id=?", (head, json.dumps(verification), receipt["attempt_id"]))
        router = self.router()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"], outcome)
        self.assertIn("safe candidate review evidence", outcome.get("reason", ""))
        self.assertIsNone(router.legacy.call_args, "no reviewer, cloud or local, was given the diff")

    def test_the_reviewer_router_hands_a_cloud_entry_the_redacted_request_and_a_local_entry_the_plain_one(self) -> None:
        from forgecommand.agent_routing import ReviewRouter
        from tests.job_world import entry
        from forgecommand.structured_agents import ReviewRequest
        seen: dict[str, ReviewRequest] = {}

        class Adapter:
            def __init__(self, name: str) -> None:
                self.name, self.model_identity = name, name

            def review(self, request: ReviewRequest) -> StructuredReview:
                seen[self.name] = request
                return StructuredReview("PASS", "ok", (), ())
        plain = ReviewRequest("plan", "task", "attempt", "a" * 40, "b" * 40, "executor", {"candidate_diff": {"preview": "sk-SECRET"}})
        safe = ReviewRequest("plan", "task", "attempt", "a" * 40, "b" * 40, "executor", {"candidate_diff": {"preview": "[redacted]"}})
        router = ReviewRouter(lambda: [entry(0, Adapter("cloud-one"), cloud=True), entry(1, Adapter("local-one"))])
        router.review(plain, risk_class="LOW", request_for=lambda item: safe if item.cloud else plain)
        self.assertEqual("[redacted]", seen["cloud-one"].evidence["candidate_diff"]["preview"])
        router.review(plain, risk_class="LOW", gate=lambda item: ("SKIP", "skipped") if item.cloud else None, request_for=lambda item: safe if item.cloud else plain)
        self.assertEqual("sk-SECRET", seen["local-one"].evidence["candidate_diff"]["preview"])
        router.review(plain, risk_class="LOW")                     # without request_for nothing changes
        self.assertEqual("sk-SECRET", seen["cloud-one"].evidence["candidate_diff"]["preview"])

    def test_nothing_of_it_is_kept_in_the_stored_review_decision(self) -> None:
        receipt = self.attempt_with_a_request()
        self.router()
        self.controller.run_automated_review(receipt["attempt_id"])
        stored = json.dumps([dict(row) for row in self.db.query("SELECT * FROM review_decisions WHERE attempt_id=?", (receipt["attempt_id"],))], default=str)
        stored += json.dumps([dict(row) for row in self.db.query("SELECT * FROM automated_reviews WHERE attempt_id=?", (receipt["attempt_id"],))], default=str)
        for text in (SECRET, "Keep the change small", "the agreed approach", "request_context"):
            self.assertNotIn(text, stored)

    def test_with_cloud_off_the_reviewer_is_local_and_is_given_the_context_as_it_is(self) -> None:
        receipt = self.attempt_with_a_request()
        router = self.router()
        self.cloud_off()
        self.controller.run_automated_review(receipt["attempt_id"])
        self.assertTrue(router.legacy.call_args.kwargs["local_only"])                      # only the local route may be used
        self.assertIn(SECRET, json.dumps(router.legacy.call_args.args[0].evidence["request_context"]))

    def test_the_cloud_decision_is_read_again_right_before_the_call(self) -> None:
        receipt = self.attempt_with_a_request()
        router = self.router()
        real = CloudAccess.decision
        calls = {"n": 0}

        def flips(self_, repository_id, **kwargs):
            calls["n"] += 1
            decision = real(self_, repository_id, **kwargs)
            return decision if calls["n"] <= 1 else CloudDecision(False, "OFF", WORDS_OFF)       # turned off between the first look and the call
        with patch.object(CloudAccess, "decision", flips):
            self.controller.run_automated_review(receipt["attempt_id"])
        self.assertTrue(router.legacy.call_args.kwargs["local_only"])                      # so the call is limited to the local route
        self.assertNotIn(SECRET, json.dumps(router.legacy.call_args.args[0].evidence["request_context"]))   # and what it carries was already redacted

    def test_work_that_no_request_made_is_reviewed_exactly_as_before(self) -> None:
        receipt = self.candidate_attempt()
        router = self.router()
        self.controller.run_automated_review(receipt["attempt_id"])
        self.assertNotIn("request_context", router.legacy.call_args.args[0].evidence)

    def test_pictures_reach_the_reviewer_only_when_every_route_declares_image_input(self) -> None:
        receipt = self.attempt_with_a_request()
        documents = Documents(self.db, lambda: self.controller.settings)
        pic = documents.upload("alex-phone", "shot.png", None, b"\x89PNG\r\n\x1a\n" + b"\x00" * 24)
        documents.attach("alex-phone", REQUEST, [pic["document_id"]])
        router = self.router()
        self.controller.run_automated_review(receipt["attempt_id"])
        block = router.legacy.call_args.args[0].evidence["request_context"]
        entry = {item["name"]: item for item in block["documents"]}["shot.png"]
        self.assertEqual("(image not readable by this model)", entry["note"])
        self.assertNotIn("image_base64", entry)
        plain = self.controller._reviewer_context(receipt["task_id"], redact=False)
        self.assertNotIn("image_base64", json.dumps(plain))
        with patch.object(type(self.controller), "_reviewer_routes_read_images", lambda self_, local_only: True):
            capable = self.controller._reviewer_context(receipt["task_id"], redact=False)
        shown = {item["name"]: item for item in capable["documents"]}["shot.png"]
        self.assertTrue(shown["attached_as_picture"])                                       # attached as a file by the route, never copied into the request text
        self.assertNotIn("image_base64", json.dumps(capable))

    def test_an_enabled_reviewer_adapter_gets_the_same_redacted_context(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")
        receipt = self.attempt_with_a_request()
        outcome = self.controller.run_automated_review(receipt["attempt_id"])
        self.assertEqual("PASS", outcome["outcome"], outcome)
        received = json.loads(self.review_log.read_text(encoding="utf-8").splitlines()[0])
        self.assertIn("request_context", received["evidence_keys"])
        self.assertNotIn(SECRET, json.dumps(received["request_context"]))
        self.assertEqual([1], [item["n"] for item in received["request_context"]["directions"]])


if __name__ == "__main__":
    import unittest
    unittest.main()
