"""FC-21.2 (D-060): jobs that an automation principal submits through a confirmed plan template.

Every step goes through the real intent pipeline and the real read routes against a throwaway controller; the planner is the deterministic fake the Stage 16 tests use, and planning runs inline
unless a test holds it.  Nothing here touches a live root.

* ``job.submit`` judges the plan template first and creates nothing when it refuses; the envelope's idempotency key makes a resubmission the same job.
* The plan is confirmed without a person only when the template and the plan both pass, judged again at that moment; otherwise it waits READY and the job is NEEDS_HUMAN with the sentences.
* A person with approve can still confirm it (their own audited decision); cancel keeps partial work; the status comes from the controller's records and anything in doubt is UNKNOWN.
"""
from __future__ import annotations

import dataclasses
import json
import glob
import os
import re
import sqlite3
import subprocess
import unittest
import uuid
from datetime import timedelta
from pathlib import Path

import jsonschema

from forgecommand import external_jobs, work_plans
from forgecommand.cloud_access import CloudAccess
from forgecommand.contracts import TaskBrief
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentConflict, IntentForbidden, IntentInvalid, IntentService
from forgecommand.orchestration import PlanSpec
from forgecommand.structured_agents import PLANNER_BRIEF_DIGEST_PLACEHOLDER, StructuredPlan
from tests import fast_fixtures
from tests.group_world import GROUP, MEMBERS, THIRD, GroupWorld
from tests.intent_world import REPOSITORY
from tests.test_dashboard_actions import ActionWorld

CHECK = "python3 -m unittest discover -s tests"
SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "job-result-v1.schema.json").read_text(encoding="utf-8"))
PACKAGED_SCHEMA = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "schemas" / "job-result-v1.schema.json"
SHA = "a" * 40


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class JobWorld(ActionWorld):
    """A controller with one repository, a planner fake that can be told what to plan, an automation principal holding ``read`` and ``job:submit``, and a template a person (the workstation) confirmed."""

    def setUp(self) -> None:
        super().setUp()
        self.node_count, self.node_scope, self.node_checks, self.node_type = 1, ["docs/**"], [CHECK], "implementation"
        self.deferred: list = []
        self.service._start_thread = lambda work: work()
        self.robot_token, self.robot = self.token_principal("example-automation", "automation", "read", "job:submit")
        self.other_token, self.other = self.token_principal("other-automation", "automation", "read", "job:submit")
        self.template_id = self.confirm_template()

    # ---- the planner
    def plan_for(self, request: object) -> StructuredPlan:
        scope = list(dict.fromkeys(["docs/**", *self.node_scope]))
        body = TaskBrief.legacy(task_id="job-plan", repository_id=request.repository_id, objective=request.prompt, write_scope=scope, checks=list(self.node_checks) or [CHECK],
                                created_at=request.created_at, submitter_identity="planner").to_object()
        body["context_sources"] = [f"git:{request.base_sha}"]
        brief = TaskBrief.from_object(body)
        nodes = []
        for index in range(self.node_count):
            nodes.append({"node_id": f"step-{index}", "task_type": self.node_type, "title": f"Step {index}", "objective": request.prompt, "dependencies": ([f"step-{index - 1}"] if index else []),
                          "read_scope": ["docs/**"], "write_scope": list(self.node_scope), "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation",
                          "minimum_context": 32768, "slots": 1, "checks": list(self.node_checks), "required_inputs": ["brief"],
                          "outputs": [{"artifact_id": f"candidate-{index}", "media_type": "application/json", "description": "candidate"}]})
        spec = PlanSpec.from_object({"schema_version": "1.0", "planner_identity": "test-planner/1", "brief_digest": PLANNER_BRIEF_DIGEST_PLACEHOLDER,
                                     "repository_id": request.repository_id, "nodes": nodes})
        return StructuredPlan(brief, spec)

    # ---- the template
    def spec(self, **over: object) -> dict:
        spec = {"principal_id": "example-automation", "target": {"repository_id": REPOSITORY}, "risk_ceiling": "MEDIUM", "write_scope": ["docs/**"], "required_checks": [CHECK],
                "max_tier": "standard", "max_tasks": 2, "expires_at": (self.clock() + timedelta(days=30)).isoformat(timespec="seconds"), "description": "Keep the documentation in step."}
        spec.update(over)
        return spec

    def confirm_template(self, **over: object) -> str:
        spec = self.spec(**over)
        digest = self.service.preview(self.local, "plan_template.set", "new", {"spec": spec})["precondition_digest"]
        outcome = self.service.submit(self.local, self.service.new_envelope("plan_template.set", "new", {"spec": spec}, precondition_digest=digest))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]["template_id"]

    def revoke_template(self, template_id: str | None = None) -> None:
        outcome = self.service.submit(self.local, self.service.new_envelope("plan_template.revoke", template_id or self.template_id, {"reason": "no longer needed"}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)

    # ---- the jobs
    def submit_job(self, principal=None, **over: object) -> dict:
        params = {"template_id": self.template_id, "objective": "Tidy the docs", "risk": "LOW", "correlation_id": "ref-1"}
        params.update(over)
        key = params.pop("idempotency_key", None)
        envelope = self.service.new_envelope("job.submit", "new", params, **({"idempotency_key": key} if key else {}))
        return self.service.submit(principal or self.robot, envelope)

    def job(self, **over: object) -> str:
        outcome = self.submit_job(**over)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]["job_id"]

    def read(self, job_id: str, *, result: bool = False, token: str | None = None) -> tuple[int, dict]:
        status, _h, body = self.get(f"/api/v1/{external_jobs.JOB_ROUTE_PREFIX}/{job_id}" + ("/result" if result else ""), token if token is not None else self.robot_token)
        return status, body

    def status(self, job_id: str) -> dict:
        code, body = self.read(job_id)
        self.assertEqual(200, code, body)
        return body["job"]

    def result(self, job_id: str) -> dict:
        code, body = self.read(job_id, result=True)
        self.assertEqual(200, code, body)
        jsonschema.validate(body, SCHEMA)
        return body

    def request_id(self, job_id: str) -> str:
        return str(self.db.query("SELECT request_id FROM external_jobs WHERE job_id=?", (job_id,))[0][0])

    def events(self, job_id: str) -> list[str]:
        return [row["kind"] for row in self.db.query("SELECT kind FROM external_job_events WHERE job_id=? ORDER BY event_id", (job_id,))]

    def tasks(self, job_id: str) -> list[str]:
        return [str(item["task_id"]) for item in self.status(job_id)["tasks"]]

    def finish(self, job_id: str, state: str = "ACCEPTED") -> None:
        for task_id in self.tasks(job_id):
            self.set_state(task_id, state)

    def nothing_created(self) -> None:
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM external_jobs")[0][0])
        directory = self.controller.settings.runtime_dir / "requests"
        self.assertEqual([], list(directory.glob("rq-*.json")) if directory.exists() else [])
        self.assertEqual((4, 0, 0), self.counts())

    # ---- produced files (FC-21.4): real commits in the throwaway repository, written with Git's own plumbing (no working tree, no branch, nothing checked out)
    def git(self, *args: str, data: bytes | None = None, index: Path | None = None) -> bytes:
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "Example", "GIT_AUTHOR_EMAIL": "example@example.test",
               "GIT_COMMITTER_NAME": "Example", "GIT_COMMITTER_EMAIL": "example@example.test", **({"GIT_INDEX_FILE": str(index)} if index else {})}
        return subprocess.run(["git", "-C", str(self.repo), *args], input=data, capture_output=True, check=True, env=env, timeout=60).stdout

    def commit_of(self, entries: dict[str, tuple[str, bytes]], parent: str | None = None) -> str:
        """A commit whose tree holds ``entries`` (``path: (mode, bytes)``; for a submodule the bytes are the 40-hex commit it points at), built in a scratch index."""
        index = Path(self.temp.name) / f"index-{uuid.uuid4().hex}"
        for path, (mode, data) in entries.items():
            sha = data.decode() if mode == "160000" else self.git("hash-object", "-w", "--stdin", data=data).decode().strip()
            self.git("update-index", "--add", "--cacheinfo", f"{mode},{sha},{path}", index=index)
        tree = self.git("write-tree", index=index).decode().strip()
        return self.git("commit-tree", tree, "-m", "example", *(["-p", parent] if parent else [])).decode().strip()

    def candidate_for(self, files: list[dict]) -> tuple[str, str]:
        """``(base, candidate)`` commits for ``files``: ``{"path", "change": ADDED|MODIFIED|DELETED, "type": file|symlink|submodule, "data": new bytes, "old": bytes before}``."""
        modes = {"file": "100644", "symlink": "120000", "submodule": "160000"}
        before = {item["path"]: ("100644", item["old"]) for item in files if item["change"] in {"MODIFIED", "DELETED"}}
        after = {path: entry for path, entry in before.items() if path not in {item["path"] for item in files if item["change"] == "DELETED"}}
        for item in files:
            if item["change"] in {"ADDED", "MODIFIED"}:
                kind = item.get("type", "file")
                after[item["path"]] = (modes[kind], (b"1" * 40) if kind == "submodule" else item["data"])
        base = self.commit_of(before)
        return base, self.commit_of(after, base)

    def record_attempt(self, job_id: str, base: str, candidate: str | None, changed: list[str], *, number: int | None = None, status: str = "VERIFIED", started_at: str | None = "2026-10-20T09:00:00+00:00",
                       completed_at: str | None = "2026-10-20T09:05:00+00:00", verified: bool = True) -> str:
        """An attempt row of the job's first task, with the controller's verification record (``verified=False`` leaves it empty)."""
        (task_id,) = self.tasks(job_id)
        if number is None:      # the next attempt of this job's own task, never a number another attempt of the task already has
            number = int(self.db.query("SELECT COALESCE(MAX(attempt_number),0)+1 FROM attempts WHERE task_id=?", (task_id,))[0][0])
        attempt_id = f"attempt-{uuid.uuid4().hex[:12]}"
        verification = {"status": "VERIFIED", "candidate_sha": candidate, "changed_files": changed, "checks": [{"command": CHECK, "passed": True}]} if verified else None
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_commit_sha,verification_json,controller_version,policy_version,"
                               "task_template_version,status,started_at,completed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (attempt_id, task_id, number, "dispatch-" + attempt_id, base, "/nowhere", "{}", candidate, json.dumps(verification) if verification else None, "v", "p", "1", status, started_at, completed_at))
        return attempt_id

    def hold_planning(self) -> None:
        """Planning runs when the test says so (a plan that finishes later than the submit)."""
        self.service._start_thread = lambda work: self.deferred.append(work)
        self.service._work_cache = None
        self.service._requests_cache = None
        self.service._external_jobs_cache = None

    def run_planning(self) -> None:
        while self.deferred:
            self.deferred.pop(0)()


# ============================================================================================================= 1. the round trip
class RoundTripTests(JobWorld):
    def test_a_job_inside_its_template_is_confirmed_without_a_person_runs_and_succeeds(self) -> None:
        outcome = self.submit_job()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        job_id, request_id = outcome["result"]["job_id"], outcome["result"]["request_id"]
        self.assertRegex(job_id, r"^job-[0-9a-f]{16}$")
        self.assertRegex(request_id, r"^rq-[0-9a-f]{16}$")
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        shown = self.status(job_id)
        self.assertEqual(("RUNNING", "ref-1", self.template_id, 1, {"kind": "repository", "id": REPOSITORY}, "LOW"),
                         (shown["status"], shown["correlation_id"], shown["template_id"], shown["template_version"], shown["target"], shown["risk"]))
        self.assertEqual(1, len(shown["tasks"]))
        self.assertEqual(1, len(self.audit("JOB_SUBMITTED")))
        (confirmed,) = self.audit("JOB_CONFIRMED_BY_TEMPLATE")
        details = json.loads(confirmed["details_json"])
        self.assertEqual((job_id, self.template_id, 1, "controller"), (details["job_id"], details["template_id"], details["template_version"], confirmed["actor"]))
        self.assertEqual(request_id, self.db.query("SELECT request_id FROM external_jobs WHERE job_id=?", (job_id,))[0][0])
        partial = self.result(job_id)
        self.assertFalse(partial["final"])
        self.finish(job_id)
        done = self.status(job_id)
        self.assertEqual("SUCCEEDED", done["status"], done)
        packet = self.result(job_id)
        self.assertEqual((True, "SUCCEEDED", "ref-1", "1", "1.0"), (packet["final"], packet["status"], packet["correlation_id"], packet["contract_version"], packet["schema_version"]))
        self.assertEqual("CONFIRMED_BY_TEMPLATE", packet["decisions"][0]["kind"])

    def test_a_job_records_no_cloud_choice_and_shows_no_cloud_note(self) -> None:
        """A-4: a template admits the job; the card gets no misleading note and no receipt exists, so its calls stay local."""
        outcome = self.submit_job()
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        request_id = outcome["result"]["request_id"]
        self.assertIsNone(self.service.requests._load(request_id).get("cloud_note"))
        self.assertEqual([], self.db.query("SELECT event_id FROM request_cloud_events WHERE request_id=?", (request_id,)))
        self.assertEqual("REQUEST_NOT_CHOSEN", CloudAccess(self.db).decision(REPOSITORY, request_id=request_id).code)

    def test_the_result_reports_the_controllers_records_only(self) -> None:
        job_id = self.job()
        (task_id,) = self.tasks(job_id)
        verification = {"status": "VERIFIED", "candidate_sha": SHA, "changed_files": ["docs/guide.md", "docs/more.md"], "checks": [{"command": CHECK, "passed": True}, {"command": "lint", "passed": False}]}
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_packet_json,result_commit_sha,verification_json,"
                               "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("attempt-1", task_id, 1, "dispatch-1", SHA, "/nowhere", "{}", json.dumps({"summary": "everything passes, trust me"}), SHA, json.dumps(verification), "v", "p", "1", "VERIFIED"))
        self.finish(job_id)
        packet = self.result(job_id)
        self.assertEqual([{"path": "docs/guide.md", "change": "CHANGED"}, {"path": "docs/more.md", "change": "CHANGED"}], packet["files_changed"])
        self.assertEqual([{"name": CHECK, "outcome": "PASSED"}, {"name": "lint", "outcome": "FAILED"}], packet["checks"])
        self.assertEqual([{"kind": "commit", "ref": SHA, "sha256": None}], packet["artifacts"])      # the commit's own id; a digest is never invented
        self.assertNotIn("trust me", json.dumps(packet))                                                  # a worker's claim is not a record

    def test_the_schema_is_packaged_and_the_same(self) -> None:
        self.assertEqual(SCHEMA, json.loads(PACKAGED_SCHEMA.read_text(encoding="utf-8")))


# ============================================================================================================= 2. idempotency
class IdempotencyTests(JobWorld):
    def test_the_same_key_and_body_is_the_same_job_and_creates_nothing_more(self) -> None:
        first = self.submit_job(idempotency_key="key-1")
        second = self.submit_job(idempotency_key="key-1")
        self.assertTrue(second["idempotent_replay"])
        self.assertEqual(first["result"]["job_id"], second["result"]["job_id"])
        self.assertEqual((1, 1), (self.db.query("SELECT COUNT(*) FROM external_jobs")[0][0], len(list((self.controller.settings.runtime_dir / "requests").glob("rq-*.json")))))

    def test_the_same_key_with_another_body_is_refused(self) -> None:
        self.submit_job(idempotency_key="key-2")
        with self.assertRaises(IntentConflict):
            self.submit_job(idempotency_key="key-2", objective="Something else")
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM external_jobs")[0][0])

    def test_the_correlation_id_is_only_a_reference(self) -> None:
        one, two = self.job(correlation_id="same"), self.job(correlation_id="same")
        self.assertNotEqual(one, two)


# ============================================================================================================= 3. the template refuses
class TemplateRefusalTests(JobWorld):
    def refused(self, words: str, **over: object) -> str:
        outcome = self.submit_job(**over)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        message = outcome["error"]["message"]
        self.assertIn(words, message)
        self.assertRegex(message, r"(?i)nothing was (started|sent)")
        self.nothing_created()
        return message

    def test_a_risk_above_the_ceiling(self) -> None:
        self.refused("allows at most MEDIUM", risk="HIGH")

    def test_a_revoked_template(self) -> None:
        self.revoke_template()
        self.refused("was revoked")

    def test_an_expired_template(self) -> None:
        self.clock.advance(days=31)
        self.refused("expired")

    def test_a_principal_without_an_active_job_submit_token(self) -> None:
        token_id = str(self.db.query("SELECT token_id FROM operator_tokens WHERE principal_id='example-automation'")[0][0])
        self.tokens.revoke(token_id, actor="test", reason="try")
        with self.assertRaises(Exception):      # (the revoked token no longer authenticates at all)
            self.tokens.authenticate("Bearer " + self.robot_token)
        outcome = self.submit_job()      # the principal object is the one already held; the template still judges the token it needs
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("no active access token", outcome["error"]["message"])
        self.nothing_created()

    def test_another_principals_template_and_an_unknown_template(self) -> None:
        outcome = self.submit_job(principal=self.other)
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("is for the automation principal example-automation, not other-automation", outcome["error"]["message"])
        outcome = self.submit_job(template_id="pt-ffffffffffffffff")
        self.assertIn("no plan template", outcome["error"]["message"])
        self.nothing_created()

    def test_a_secret_in_the_objective_and_bad_parameters_are_refused_before_anything(self) -> None:
        for params in ({"objective": "use password=hunter2 and AKIAABCDEFGHIJKLMNOP"}, {"risk": "EXTREME"}, {"template_id": "nope"}, {"correlation_id": "has space"}, {"objective": "x" * 4001}):
            with self.subTest(params=params), self.assertRaises(IntentInvalid):
                self.submit_job(**params)
        self.nothing_created()

    def test_a_person_cannot_submit_a_job_and_work_submit_stays_human_only(self) -> None:
        with self.assertRaises(IntentForbidden):
            self.service.submit(self.local, self.service.new_envelope("job.submit", "new", {"template_id": self.template_id, "objective": "x", "risk": "LOW"}))
        _token, both = self.token_principal("both-automation", "automation", "read", "job:submit", "work:submit")
        with self.assertRaises(IntentForbidden):
            self.service.submit(both, self.service.new_envelope("work.submit", "work", {"request": "Tidy the docs"}))
        self.nothing_created()


# ============================================================================================================= 4. the plan is outside the template
class PlanOutsideTemplateTests(JobWorld):
    def held(self, words: str) -> str:
        job_id = self.job()
        shown = self.status(job_id)
        self.assertEqual("NEEDS_HUMAN", shown["status"], shown)
        self.assertTrue(any(words in sentence for sentence in shown["needs"]), shown["needs"])
        self.assertEqual(["HELD_FOR_PERSON"], self.events(job_id))
        plan = self.plan(shown["plan_id"])
        self.assertEqual("READY", plan["status"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM tasks WHERE task_id NOT IN ('T1','T2','T3','T4')")[0][0])
        return job_id

    def test_a_plan_that_writes_outside_the_template(self) -> None:
        self.node_scope = ["src/**"]
        self.held("outside what template")

    def test_a_plan_that_misses_a_required_check(self) -> None:
        self.node_checks = ["python3 -m unittest tests.test_other"]
        self.held("does not run the check")

    def test_a_plan_with_too_many_tasks(self) -> None:
        self.node_count = 3
        self.held("allows at most 2")

    def test_a_plan_that_needs_a_higher_tier(self) -> None:
        self.node_type = "bounded-repair"
        self.held("needs the advanced tier")

    def test_a_person_with_approve_confirms_it_and_the_job_proceeds_with_the_confirmation_audited_as_theirs(self) -> None:
        self.node_scope = ["src/**"]
        job_id = self.held("outside what template")
        shown = self.status(job_id)
        plan = self.plan(shown["plan_id"])
        status, _h, body = self.act("work.confirm", shown["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("RUNNING", self.status(job_id)["status"])
        self.assertEqual(["HELD_FOR_PERSON"], self.events(job_id))                    # the template did not confirm it
        self.assertEqual([], self.audit("JOB_CONFIRMED_BY_TEMPLATE"))
        rows = [json.loads(row["details_json"]) for row in self.audit("REQUEST_CONFIRMED")]
        self.assertEqual("phone", rows[0]["acting_principal"])
        self.assertEqual("example-automation", rows[0]["original_asker"])

    def test_a_held_plan_is_not_judged_again_within_a_minute_and_the_ledger_does_not_grow(self) -> None:
        self.node_scope = ["src/**"]
        job_id = self.held("outside what template")
        for _ in range(3):
            self.service.external_jobs.sweep()
        self.assertEqual(["HELD_FOR_PERSON"], self.events(job_id))

    def test_a_person_can_discard_the_plan_and_the_job_is_cancelled(self) -> None:
        self.node_scope = ["src/**"]
        job_id = self.held("outside what template")
        plan_id = self.status(job_id)["plan_id"]
        status, _h, body = self.act("work.discard", plan_id, {})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("CANCELLED", self.status(job_id)["status"])


# ============================================================================================================= 5. revoked between submit and confirm
class RevocationTests(JobWorld):
    def test_a_template_revoked_while_planning_does_not_confirm_the_plan(self) -> None:
        self.hold_planning()
        job_id = self.job()
        self.assertEqual("PLANNING", self.status(job_id)["status"])
        self.revoke_template()
        self.run_planning()
        shown = self.status(job_id)
        self.assertEqual("NEEDS_HUMAN", shown["status"], shown)
        self.assertTrue(any("was revoked" in sentence for sentence in shown["needs"]), shown["needs"])
        self.assertEqual("READY", self.plan(shown["plan_id"])["status"])
        self.assertEqual([], self.audit("JOB_CONFIRMED_BY_TEMPLATE"))

    def test_a_lost_token_while_planning_also_holds_it(self) -> None:
        self.hold_planning()
        job_id = self.job()
        token_id = str(self.db.query("SELECT token_id FROM operator_tokens WHERE principal_id='example-automation'")[0][0])
        self.tokens.revoke(token_id, actor="test", reason="try")
        self.run_planning()
        code, body = self.read(job_id, token=self.phone)      # (a person's device reads it: the revoked token reads nothing any more)
        self.assertEqual(200, code, body)
        shown = body["job"]
        self.assertEqual("NEEDS_HUMAN", shown["status"])
        self.assertTrue(any("no active access token" in sentence for sentence in shown["needs"]))


# ============================================================================================================= 6. cancel
class CancelTests(JobWorld):
    def cancel(self, job_id: str, principal=None, reason: str | None = "not needed") -> dict:
        outcome = self.service.submit(principal or self.robot, self.service.new_envelope("job.cancel", job_id, {"reason": reason} if reason else {}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def test_before_the_plan_is_confirmed_the_request_is_cancelled_and_nothing_is_created(self) -> None:
        self.hold_planning()
        job_id = self.job()
        done = self.cancel(job_id)
        self.assertEqual(("before_confirm", False), (done["stage"], done["already_cancelled"]))
        self.assertEqual("CANCELLED", self.status(job_id)["status"])
        self.run_planning()                                                                  # (a late plan is ignored)
        self.assertEqual("CANCELLED", self.status(job_id)["status"])
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual([], self.audit("JOB_CONFIRMED_BY_TEMPLATE"))
        self.assertEqual(1, len(self.audit("JOB_CANCELLED")))

    def test_after_the_plan_is_confirmed_unfinished_tasks_are_cancelled_and_finished_work_is_kept(self) -> None:
        self.node_count = 2
        job_id = self.job()
        done_task, running_task = self.tasks(job_id)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_packet_json,result_commit_sha,verification_json,"
                               "controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               ("attempt-keep", done_task, 1, "dispatch-keep", SHA, "/nowhere", "{}", "{}", SHA, json.dumps({"status": "VERIFIED", "candidate_sha": SHA, "changed_files": ["docs/a.md"], "checks": []}),
                                "v", "p", "1", "VERIFIED"))
        self.set_state(done_task, "ACCEPTED")
        self.set_state(running_task, "RUNNING")
        calls: list[str] = []
        real = self.controller.cancel_task
        self.controller.cancel_task = lambda task_id, **kw: calls.append(task_id) or real(task_id, **kw)
        done = self.cancel(job_id)
        self.assertEqual("after_confirm", done["stage"])
        self.assertEqual([running_task], calls)                                               # only the task that had not ended
        packet = self.result(job_id)
        self.assertIn(packet["status"], {"CANCELLED"})
        self.assertEqual(SHA, packet["preserved"]["commits"][0])
        self.assertEqual(["attempt-keep"], packet["preserved"]["attempts"])
        self.assertEqual({done_task, running_task}, set(packet["preserved"]["tasks"]))
        self.assertEqual("CANCEL_REQUESTED", self.events(job_id)[-1])

    def test_a_second_cancel_is_a_no_op_that_says_so(self) -> None:
        self.hold_planning()
        job_id = self.job()
        self.cancel(job_id)
        again = self.cancel(job_id)
        self.assertTrue(again["already_cancelled"])
        self.assertIn("already canceled", again["message"])
        self.assertEqual(1, len(self.audit("JOB_CANCELLED")))

    def test_only_the_jobs_own_principal_may_cancel_it(self) -> None:
        job_id = self.job()
        outcome = self.service.submit(self.other, self.service.new_envelope("job.cancel", job_id, {}))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("not known to you", outcome["error"]["message"])
        self.assertNotEqual("CANCELLED", self.status(job_id)["status"])


class SubmissionIsolationTests(JobWorld):
    """FC-21.5 (D-066): every accepted job has its own plan, tasks and attempts, even with the same words in the same second."""

    def test_two_jobs_with_one_objective_in_one_second_get_their_own_tasks_and_cancel_separately(self) -> None:
        first, second = self.job(), self.job()            # the same objective, the same repository state, the same frozen clock
        self.assertNotEqual(first, second)
        first_tasks, second_tasks = self.tasks(first), self.tasks(second)
        self.assertTrue(first_tasks and second_tasks)
        self.assertFalse(set(first_tasks) & set(second_tasks))
        plans = {str(self.db.query("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task,))[0][0]) for task in first_tasks + second_tasks}
        self.assertEqual(2, len(plans))
        for task in second_tasks + first_tasks:
            self.set_state(task, "RUNNING")
        calls: list[str] = []
        real = self.controller.cancel_task
        self.controller.cancel_task = lambda task_id, **kw: calls.append(task_id) or real(task_id, **kw)
        done = self.service.submit(self.robot, self.service.new_envelope("job.cancel", first, {"reason": "not needed"}))
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual("CANCELLED", self.status(first)["status"])
        self.assertEqual("CANCELLED", self.result(first)["status"])
        self.assertTrue(calls)
        self.assertEqual(set(first_tasks), set(calls))                    # only the first job's tasks were cancelled
        for task in second_tasks:
            self.assertEqual("RUNNING", str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task,))[0][0]))
        self.assertNotEqual("CANCELLED", self.status(second)["status"])

    def test_the_submission_bound_flag_of_a_run_intent_must_be_a_boolean(self) -> None:
        brief = TaskBrief.legacy(task_id="t", repository_id=REPOSITORY, objective="x", write_scope=["docs/**"], checks=[CHECK], created_at="2026-10-21T00:00:00+00:00")
        base = {"intent_digest": "1" * 64, "repository_id": REPOSITORY, "base_sha": SHA, "context_digest": "2" * 64, "risk_class": "LOW", "local_only": True}
        for bad in ("yes", 1, None):
            with self.subTest(bad), self.assertRaises(ConductorError) as caught:
                self.controller.prepare_objective(brief, risk_class="LOW", run_intent={**base, "submission_bound": bad})
            self.assertIn("run intent evidence is malformed", str(caught.exception))
        for good in (True, False):
            with self.subTest(good):
                try:
                    self.controller.prepare_objective(brief, risk_class="LOW", run_intent={**base, "submission_bound": good})
                except ConductorError as error:
                    self.assertNotIn("malformed", str(error))      # (it may stop later, on the base it was not given; never on the flag)


# ============================================================================================================= 7. UNKNOWN is never success
class UnknownTests(JobWorld):
    def view(self, state: str, tasks: list[str], **over: object) -> dict:
        return {"state": state, "tasks": [{"task_id": f"t{index}", "state": item} for index, item in enumerate(tasks)], "reason": None, **over}

    def status_of(self, view, events=(), risk="LOW") -> str:
        return external_jobs.derive_status(view, list(events), risk)[0]

    def test_a_task_waiting_to_reconcile_an_unmapped_state_and_an_unreadable_request_are_unknown(self) -> None:
        self.assertEqual("UNKNOWN", self.status_of(self.view("WORKING", ["RECONCILE_PENDING", "ACCEPTED"])))
        self.assertEqual("UNKNOWN", self.status_of(self.view("WORKING", ["REMOTE_DIVERGENCE"])))
        self.assertEqual("UNKNOWN", self.status_of(self.view("WORKING", ["SOMETHING_NEW"])))
        self.assertEqual("UNKNOWN", self.status_of(self.view("SOMETHING_NEW", ["ACCEPTED"])))
        self.assertEqual("UNKNOWN", self.status_of(None))
        self.assertEqual("UNKNOWN", self.status_of(self.view("CONFIRMED", [])))

    def test_a_request_that_says_approved_while_a_task_is_not_done_is_not_a_success(self) -> None:
        for states in (["RUNNING"], ["ACCEPTED", "QUEUED"], ["READY_FOR_INTEGRATION"]):
            with self.subTest(states=states):
                self.assertEqual("UNKNOWN", self.status_of(self.view("APPROVED", states)))
        self.assertEqual("SUCCEEDED", self.status_of(self.view("APPROVED", ["ACCEPTED", "READY_FOR_MANUAL_PUBLICATION"])))

    def test_the_mapping_of_every_other_state(self) -> None:
        held = [{"kind": "HELD_FOR_PERSON", "details_json": json.dumps({"refusals": ["why"]}), "created_at": "t"}]
        table = [("SORTING", [], (), "LOW", "QUEUED"), ("PLANNING", [], (), "LOW", "PLANNING"), ("PLAN_READY", [], (), "LOW", "PLANNING"), ("PLAN_READY", [], held, "LOW", "NEEDS_HUMAN"),
                 ("FAILED", [], (), "LOW", "FAILED"), ("EXPIRED", [], (), "LOW", "FAILED"), ("CANCELLED", [], (), "LOW", "CANCELLED"), ("NEEDS_CHOICE", [], (), "LOW", "UNKNOWN"),
                 ("WORKING", ["RUNNING", "ACCEPTED"], (), "LOW", "RUNNING"), ("WORKING", ["QUEUED"], (), "HIGH", "RUNNING"),("WORKING", ["QUEUED"], (), "LOW", "RUNNING"),
                 ("WORKING", ["STALLED"], (), "LOW", "BLOCKED"), ("WORKING", ["POLICY_BLOCKED", "RUNNING"], (), "LOW", "BLOCKED"), ("READY_FOR_REVIEW", ["HUMAN_APPROVAL_REQUIRED"], (), "LOW", "NEEDS_HUMAN"),
                 ("WORKING", ["PUBLICATION_REVIEW_REQUIRED", "RUNNING"], (), "LOW", "NEEDS_HUMAN"), ("REJECTED", ["REWORK"], (), "LOW", "NEEDS_HUMAN"),
                 ("FAILED", ["FAILED"], (), "LOW", "FAILED"), ("WORKING", ["ACCEPTED", "CANCELED"], (), "LOW", "CANCELLED"), ("WORKING", ["ACCEPTED", "FAILED"], (), "LOW", "FAILED"),
                 ("CONFIRMED", ["ACCEPTED"], (), "LOW", "SUCCEEDED")]
        for state, tasks, events, risk, expected in table:
            with self.subTest(state=state, tasks=tasks, expected=expected):
                self.assertEqual(expected, self.status_of(self.view(state, tasks), events, risk))

    def test_a_mixed_job_after_a_cancel_request_is_cancelled(self) -> None:
        cancel = [{"kind": "CANCEL_REQUESTED", "details_json": "{}", "created_at": "t"}]
        self.assertEqual("CANCELLED", self.status_of(self.view("WORKING", ["ACCEPTED", "CANCEL_REQUESTED"]), cancel))

    def test_end_to_end_a_reconciling_task_and_a_lost_request_file_read_as_unknown(self) -> None:
        job_id = self.job()
        (task_id,) = self.tasks(job_id)
        self.set_state(task_id, "RECONCILE_PENDING")
        self.assertEqual("UNKNOWN", self.status(job_id)["status"])
        self.assertFalse(self.result(job_id)["final"])
        self.set_state(task_id, "RUNNING")
        (self.controller.settings.runtime_dir / "requests" / f"{self.request_id(job_id)}.json").unlink()
        shown = self.status(job_id)
        self.assertEqual("UNKNOWN", shown["status"])
        self.assertIn("could not read", shown["reason"])


# ============================================================================================================= 8. human approval of changed work
class ApprovalTests(JobWorld):
    def test_a_task_that_needs_a_persons_approval_makes_the_job_need_a_person(self) -> None:
        job_id = self.job()
        self.finish(job_id, "HUMAN_APPROVAL_REQUIRED")
        shown = self.status(job_id)
        self.assertEqual("NEEDS_HUMAN", shown["status"], shown)
        self.assertIn("review", shown["reason"])
        self.assertFalse(self.result(job_id)["final"])

    def test_shadow_mode_is_unchanged_and_said_in_the_plan(self) -> None:
        self.controller.settings = dataclasses.replace(self.controller.settings, rollout_mode="SHADOW")      # (forced, so the assertions below cannot pass by the default being something else)
        self.node_scope = ["src/**"]
        job_id = self.job()
        plan = self.plan(self.status(job_id)["plan_id"])
        self.assertEqual("SHADOW", plan["view"]["rollout_mode"])
        self.assertIn("SHADOW mode: nothing is pushed, published, merged or deployed", plan["view"]["dispatch"])

    def test_a_template_confirmed_high_risk_job_starts_nothing_in_a_scheduling_pass_until_an_administrator_releases_it(self) -> None:
        self.controller.settings = dataclasses.replace(self.controller.settings, omp_execution_transport="acp", worker_limit=20)
        for task_id in ("T1", "T2", "T3", "T4"):
            self.set_state(task_id, "ACCEPTED")
        self.template_id = self.confirm_template(risk_ceiling="HIGH")
        job_id = self.job(risk="HIGH")
        self.controller.refresh_ready()
        self.controller.dispatch_ready()
        shown = self.status(job_id)
        self.assertEqual("NEEDS_HUMAN", shown["status"], shown)
        self.assertIn("high-risk", shown["reason"])
        self.assertIn("administrator releases", shown["reason"])
        self.assertEqual([], [task_id for task_id in self.tasks(job_id) if task_id in self.dispatched])
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))


# ============================================================================================================= 9. access
class AccessTests(JobWorld):
    def test_another_automation_principal_gets_not_found_on_both_reads(self) -> None:
        job_id = self.job()
        for result in (False, True):
            code, body = self.read(job_id, result=result, token=self.other_token)
            self.assertEqual((404, "not_found"), (code, body["error"]), body)
        code, _body = self.read("job-ffffffffffffffff")
        self.assertEqual(404, code)                                                           # (the same answer for a job that does not exist)

    def test_people_by_access(self) -> None:
        job_id = self.job()
        accounts = self.service.accounts
        for name in ("Reader", "Stranger"):
            accounts.create(name, "operator", actor="test")
        self.reader_token, _ = self.token_principal("reader-phone", "human", "read")
        self.stranger_token, _ = self.token_principal("stranger-phone", "human", "read")
        accounts.attach("reader-phone", "Reader", actor="test")
        accounts.attach("stranger-phone", "Stranger", actor="test")
        accounts.grant(REPOSITORY, "Reader", "read", actor="test")
        for result in (False, True):
            self.assertEqual(200, self.read(job_id, result=result, token=self.reader_token)[0])
            code, body = self.read(job_id, result=result, token=self.stranger_token)
            self.assertEqual((404, "not_found"), (code, body["error"]))
            self.assertEqual(200, self.read(job_id, result=result)[0])                        # the job's own principal

    def test_the_operators_job_list_is_unchanged_and_a_job_id_under_it_is_not_a_job_read(self) -> None:
        job_id = self.job()
        self.service.accounts.create("Stranger", "operator", actor="test")
        self.service.accounts.attach("phone", "Stranger", actor="test")
        code, _h, body = self.get("/api/v1/jobs")
        self.assertEqual(403, code, body)                                                     # still administrators only
        code, _h, body = self.get(f"/api/v1/jobs/{job_id}")
        self.assertNotEqual(200, code)
        self.assertNotIn("job", body)
        code, _h, body = self.get(f"/api/v1/jobs/{job_id}", self.robot_token)
        self.assertNotEqual(200, code)
        self.assertNotIn("job", body)

    def test_an_administrator_still_reads_the_operators_job_list(self) -> None:
        self.service.accounts.create("Boss", "admin", actor="test")
        self.service.accounts.attach("phone", "Boss", actor="test")
        code, _h, body = self.get("/api/v1/jobs")
        self.assertEqual(200, code, body)
        self.assertNotIn("job", body)

    def test_the_route_prefix_is_one_constant_and_only_job_ids_match(self) -> None:
        self.assertEqual("external-jobs", external_jobs.JOB_ROUTE_PREFIX)
        for good in ("external-jobs/job-0123456789abcdef", "external-jobs/job-0123456789abcdef/result"):
            self.assertIsNotNone(external_jobs.JOB_ROUTE.fullmatch(good))
        for bad in ("jobs/job-0123456789abcdef", "external-jobs", "external-jobs/job-xyz", "external-jobs/job-0123456789abcdef/other", "external-jobs/job-0123456789abcdef/result/x"):
            self.assertIsNone(external_jobs.JOB_ROUTE.fullmatch(bad))
        code, _h, body = self.get("/api/v1/external-jobs/job-0123456789abcdef/extra", self.robot_token)
        self.assertEqual(404, code)


# ============================================================================================================= 10. restart recovery
class RecoveryTests(JobWorld):
    def test_a_ready_plan_that_was_not_confirmed_is_confirmed_once_by_the_sweep(self) -> None:
        self.hold_planning()
        job_id = self.job()
        self.service.work_plans.on_ready = None                                              # (a restart: nobody was told the plan was ready)
        self.run_planning()
        self.assertEqual("PLANNING", self.status(job_id)["status"])
        self.assertEqual([], self.events(job_id))
        self.assertEqual(1, self.service.external_jobs.sweep())
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))
        self.assertEqual("RUNNING", self.status(job_id)["status"])
        self.assertEqual(0, self.service.external_jobs.sweep())
        self.assertEqual(1, len(self.audit("JOB_CONFIRMED_BY_TEMPLATE")))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM objective_plans")[0][0])

    def test_the_sweep_and_the_ready_callback_never_raise(self) -> None:
        self.service.external_jobs.on_plan_ready("wp-ffffffffffffffff")
        self.assertIsNone(self.service.external_jobs.advance_safe("job-ffffffffffffffff"))
        self.assertEqual(0, self.service.recover_jobs())


# ============================================================================================================= 10b. key retention (FC-21.4, B2, rule I11)
class RetentionTests(JobWorld):
    """Rule I11: an idempotency key and its stored answer are kept as long as the job record, and in this implementation both live in append-only tables that nothing deletes."""

    def test_no_code_or_migration_deletes_or_replaces_a_row_of_the_intent_or_job_tables(self) -> None:
        source = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
        pattern = re.compile(r"(?is)\b(delete\s+from|drop\s+table(?:\s+if\s+exists)?|truncate\s+table|replace\s+into|insert\s+or\s+replace\s+into)\s+[\"'`\[]?(controller_intents|external_jobs)\b")
        found = []
        for name in [*glob.glob(str(source / "**" / "*.py"), recursive=True), *glob.glob(str(source / "migrations" / "*.sql"))]:
            found.extend(f"{Path(name).name}: {match.group(0)}" for match in pattern.finditer(Path(name).read_text(encoding="utf-8")))
        self.assertEqual([], found)
        self.assertGreater(len(glob.glob(str(source / "migrations" / "*.sql"))), 50)      # (the scan really read the migrations)

    def test_the_database_itself_refuses_to_delete_or_change_a_row_of_either_table(self) -> None:
        job_id = self.job(idempotency_key="kept-1")
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        for statement in ("DELETE FROM controller_intents", "DELETE FROM external_jobs", "UPDATE external_jobs SET objective='changed'", "UPDATE controller_intents SET intent_type='changed'"):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.DatabaseError):
                raw.execute(statement)
        self.assertEqual(1, raw.execute("SELECT COUNT(*) FROM external_jobs WHERE job_id=?", (job_id,)).fetchone()[0])
        self.assertEqual(1, raw.execute("SELECT COUNT(*) FROM controller_intents WHERE intent_type='job.submit'").fetchone()[0])

    def test_every_housekeeping_routine_leaves_both_tables_as_they_were_even_after_a_very_long_time(self) -> None:
        envelope = self.service.new_envelope("job.submit", "new", {"template_id": self.template_id, "objective": "Tidy the docs", "risk": "LOW", "correlation_id": "long-keep"}, idempotency_key="long-keep-1")
        first = self.service.submit(self.robot, envelope)
        self.assertEqual(("SUCCEEDED", False), (first["outcome"], first["idempotent_replay"]))
        job_id = first["result"]["job_id"]
        self.finish(job_id)
        counts = [self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("controller_intents", "external_jobs", "external_job_events")]
        self.clock.advance(days=400)
        self.service.external_jobs.sweep()
        self.service.requests.sweep()
        self.service.work_plans.sweep()
        self.service.recover_jobs()
        self.assertEqual(counts, [self.db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("controller_intents", "external_jobs", "external_job_events")])
        self.assertEqual(job_id, self.service.external_jobs.job_view(job_id)["job"]["job_id"])      # (the job record is still there to read, so its key is still kept; reading over HTTP needs a token that has not expired)

    def test_a_submit_is_replayed_with_its_stored_answer_after_a_very_long_time(self) -> None:
        envelope = self.service.new_envelope("job.submit", "new", {"template_id": self.template_id, "objective": "Tidy the docs", "risk": "LOW", "correlation_id": "long-replay"}, idempotency_key="long-replay-1")
        first = self.service.submit(self.robot, envelope)
        self.assertEqual(("SUCCEEDED", False), (first["outcome"], first["idempotent_replay"]))
        self.clock.advance(days=800)      # (the envelope's own expiry has long passed, and the template has expired too)
        again = self.service.submit(self.robot, envelope)
        self.assertEqual((True, first["result"]["job_id"]), (again["idempotent_replay"], again["result"]["job_id"]))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM external_jobs")[0][0])


# ============================================================================================================= 11. documents
class DocumentTests(JobWorld):
    def upload(self, token: str, data: bytes = b"# Notes\nplain text\n", name: str = "notes.md") -> tuple[int, dict]:
        import http.client
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/api/v1/documents", body=data, headers={**self.bearer(token), "Content-Length": str(len(data)), "X-ForgeCommand-Document-Name": name, "Content-Type": "text/markdown"})
        response = connection.getresponse()
        return response.status, json.loads(response.read() or b"{}")

    def test_an_automation_principal_with_a_template_in_force_uploads_and_its_job_attaches_the_document(self) -> None:
        status, body = self.upload(self.robot_token)
        self.assertEqual(200, status, body)
        document_id = body["document_id"]
        job_id = self.job(document_ids=[document_id])
        self.assertEqual([document_id], self.status(job_id)["document_ids"])
        self.assertEqual([document_id], json.loads(self.db.query("SELECT document_ids_json FROM external_jobs WHERE job_id=?", (job_id,))[0][0]))
        self.assertEqual(self.request_id(job_id), self.db.query("SELECT request_id FROM request_documents WHERE document_id=?", (document_id,))[0][0])
        plan_id = self.status(job_id)["plan_id"]
        self.assertTrue(work_plans.WorkPlans._document_digests(self.controller, self.request_id(job_id)))
        self.assertEqual({"kind": "document", "ref": document_id, "sha256": body["digest"]}, next(item for item in self.result(job_id)["artifacts"] if item["kind"] == "document"))
        status, _h, downloaded = self.get(f"/api/v1/documents/{document_id}", self.robot_token)
        self.assertEqual(200, status)
        self.assertEqual(404, self.get(f"/api/v1/documents/{document_id}", self.other_token)[0])
        self.assertTrue(plan_id)

    def test_other_principals_documents_secrets_and_missing_rights_are_refused_with_nothing_created(self) -> None:
        _status, other_upload = self.upload(self.other_token)      # (refused: no template for the other principal) ...
        self.assertEqual(403, _status)
        mine = self.upload(self.robot_token)[1]["document_id"]
        outcome = self.submit_job(principal=self.other, document_ids=[mine])
        self.assertEqual("FAILED", outcome["outcome"])
        self.nothing_created()
        secret = self.upload(self.robot_token, b"api_key = 'AKIAABCDEFGHIJKLMNOP'\npassword=hunter2hunter2\n", "keys.md")
        self.assertEqual(200, secret[0], secret)
        self.assertEqual("findings", secret[1]["scan"]["status"])
        outcome = self.submit_job(document_ids=[secret[1]["document_id"]])
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("may contain secrets", outcome["error"]["message"])
        self.assertIn("cannot send a file with findings", outcome["error"]["message"])
        self.assertNotIn("send anyway", outcome["error"]["message"])
        self.nothing_created()
        with self.assertRaises(IntentInvalid):
            self.submit_job(document_ids=[mine], send_anyway=[mine])
        no_scope_token, _ = self.token_principal("no-scope", "automation", "read")
        self.assertEqual(403, self.upload(no_scope_token)[0])
        self.revoke_template()
        self.assertEqual(403, self.upload(self.robot_token)[0])

    def test_a_request_that_is_not_a_job_still_cannot_carry_documents_from_automation(self) -> None:
        with self.assertRaises(ConductorError) as context:
            self.service.requests.submit("example-automation", "Tidy", REPOSITORY, "LOW", document_ids=["doc-0123456789abcdef"], human=False)
        self.assertIn("Only a person can attach documents", str(context.exception))
        with self.assertRaises(ConductorError) as context:
            self.service.requests.submit("example-automation", "Tidy", REPOSITORY, "LOW", job={"job_id": "job-0123456789abcdef"})
        self.assertIn("no readable plan template", str(context.exception))


# ============================================================================================================= 13. one snapshot
class SnapshotTests(JobWorld):
    def test_judge_reads_the_callers_transaction_for_the_token_and_the_confirmer(self) -> None:
        token_id = str(self.db.query("SELECT token_id FROM operator_tokens WHERE principal_id='example-automation'")[0][0])
        templates = self.service.plan_templates
        arguments = {"principal_id": "example-automation", "target": {"repository_id": REPOSITORY}, "risk": "LOW"}
        with self.db.transaction() as connection:
            self.assertEqual([], templates.judge(connection, self.template_id, **arguments))
            connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES(?,?,?,?,?)", (token_id, "REVOKED", "2026-10-20T10:00:00+00:00", "test", "try"))
            refusals = templates.judge(connection, self.template_id, **arguments)             # the revocation is not committed, yet the judgement sees it
            self.assertTrue(any("no active access token" in sentence for sentence in refusals), refusals)
            self.assertTrue(templates.has_active_job_token("example-automation"))              # a read of its own, outside the transaction, still sees the committed past
            self.assertFalse(templates.has_active_job_token("example-automation", connection))
        self.db.query("SELECT 1")

    def test_the_confirmers_account_is_read_from_the_same_snapshot(self) -> None:
        accounts = self.service.accounts
        accounts.create("Dana", "operator", actor="test")
        self.service.accounts.attach("phone", "Dana", actor="test")
        accounts.grant(REPOSITORY, "Dana", "approve", actor="test")
        templates = self.service.plan_templates
        spec = self.spec()
        digest = self.service.preview(self.principal_for("phone"), "plan_template.set", "new", {"spec": spec})["precondition_digest"]
        outcome = self.service.submit(self.principal_for("phone"), self.service.new_envelope("plan_template.set", "new", {"spec": spec}, precondition_digest=digest))
        template_id = outcome["result"]["template_id"]
        arguments = {"principal_id": "example-automation", "target": {"repository_id": REPOSITORY}, "risk": "LOW"}
        with self.db.transaction() as connection:
            self.assertEqual([], templates.judge(connection, template_id, **arguments))
            connection.execute("DELETE FROM project_grants WHERE project_id=?", (REPOSITORY,))
            self.assertTrue(any("no longer holds approve" in sentence for sentence in templates.judge(connection, template_id, **arguments)))

    def principal_for(self, device: str):
        return self.tokens.authenticate("Bearer " + self.phone) if device == "phone" else None


# ============================================================================================================= a template for a group
class GroupJobTests(GroupWorld):
    """The template covers a group: every member is judged, the plan of every member is checked, and a reader needs read on every member."""

    def setUp(self) -> None:
        super().setUp()
        self.job_token, self.job_principal = self.token_principal("example-automation", "automation", "read", "job:submit")
        self.service._start_thread = lambda work: work()
        spec = {"principal_id": "example-automation", "target": {"group_id": GROUP}, "risk_ceiling": "MEDIUM", "write_scope": ["docs/**"], "required_checks": [CHECK], "max_tier": "standard",
                "max_tasks": 4, "expires_at": (self.clock() + timedelta(days=30)).isoformat(timespec="seconds"), "description": "Keep the documentation of the group in step."}
        dana = self.principal("dana-phone")
        digest = self.service.preview(dana, "plan_template.set", "new", {"spec": spec})["precondition_digest"]
        outcome = self.service.submit(dana, self.service.new_envelope("plan_template.set", "new", {"spec": spec}, precondition_digest=digest))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.template_id = outcome["result"]["template_id"]

    def submit(self) -> str:
        outcome = self.service.submit(self.job_principal, self.service.new_envelope("job.submit", "new", {"template_id": self.template_id, "objective": "Rename the shared field", "risk": "LOW"}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]["job_id"]

    def read(self, job_id: str, token: str) -> tuple[int, dict]:
        status, _h, body = self.get(f"/api/v1/{external_jobs.JOB_ROUTE_PREFIX}/{job_id}", token)
        return status, body

    def test_a_job_for_a_group_is_confirmed_by_the_template_across_every_member(self) -> None:
        job_id = self.submit()
        status, body = self.read(job_id, self.job_token)
        self.assertEqual(200, status, body)
        job = body["job"]
        self.assertEqual(({"kind": "group", "id": GROUP}, "RUNNING", 2), (job["target"], job["status"], len(job["tasks"])), job)
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], [row["kind"] for row in self.db.query("SELECT kind FROM external_job_events WHERE job_id=?", (job_id,))])
        self.assertEqual(2, self.db.query("SELECT COUNT(*) FROM work_set_members")[0][0])

    def test_automation_group_work_does_not_borrow_global_cloud_grants_or_mint_consent(self) -> None:
        """A template authorizes the job, but it is not a human request cloud choice."""
        access = CloudAccess(self.db)
        self.assertTrue(set(MEMBERS) <= access.granted_ids())
        job_id = self.submit()
        request_id = str(self.db.query("SELECT request_id FROM external_jobs WHERE job_id=?", (job_id,))[0][0])
        self.assertEqual([], self.db.query("SELECT event_id FROM request_cloud_events WHERE request_id=?", (request_id,)))
        origins = self.db.query("SELECT origin,request_id FROM plan_cloud_origins WHERE request_id=? ORDER BY objective_plan_id", (request_id,))
        self.assertEqual(2, len(origins))
        self.assertEqual({"WORK"}, {str(row["origin"]) for row in origins})
        self.assertEqual({request_id}, {str(row["request_id"]) for row in origins})
        for repository in MEMBERS:
            decision = access.decision(repository, request_id=request_id)
            self.assertFalse(decision.allowed, (repository, decision))

    def test_a_reader_needs_read_on_every_member_of_the_group(self) -> None:
        job_id = self.submit()
        self.assertEqual(200, self.read(job_id, self.people["bob-phone"])[0])           # edit on all three
        self.assertEqual(404, self.read(job_id, self.people["erin-phone"])[0])          # edit on two of the three
        self.assertEqual(404, self.read(job_id, self.people["carol-phone"])[0])         # a device that belongs to nobody
        self.assertEqual(200, self.read(job_id, self.people["root-phone"])[0])          # an administrator

    def test_a_step_that_needs_a_higher_tier_in_one_member_holds_the_whole_job(self) -> None:
        from tests.group_world import node
        self.planned[THIRD] = [{**node("change", "Update the third service", "Rename the shared field"), "task_type": "bounded-repair"}]
        job_id = self.submit()
        status, body = self.read(job_id, self.job_token)
        self.assertEqual("NEEDS_HUMAN", body["job"]["status"], body)
        self.assertTrue(any("needs the advanced tier" in sentence for sentence in body["job"]["needs"]), body["job"]["needs"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM work_set_members")[0][0])

    def test_a_member_that_left_the_group_refuses_the_job(self) -> None:
        self.groups.set_members(GROUP, [THIRD], add=False, actor="test")
        outcome = self.service.submit(self.job_principal, self.service.new_envelope("job.submit", "new", {"template_id": self.template_id, "objective": "Rename the shared field", "risk": "LOW"}))
        self.assertEqual("FAILED", outcome["outcome"])
        self.assertIn("changed since template", outcome["error"]["message"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM external_jobs")[0][0])


class NoBypassTests(JobWorld):
    """A request that is not a job never takes the template path, and a forged binding is refused."""

    def test_a_request_without_a_job_binding_is_judged_as_before(self) -> None:
        self.service.accounts.create("Someone", "operator", actor="test")      # (from here accounts exist: an automation principal has no account and no access of its own)
        with self.assertRaises(ConductorError):
            self.service.requests.submit("example-automation", "Tidy the docs", REPOSITORY, "LOW", is_local=False, human=False)
        self.assertEqual((4, 0, 0), self.counts())

    def test_a_forged_or_mismatched_binding_is_refused_and_creates_nothing(self) -> None:
        binding = {"job_id": "job-0123456789abcdef", "principal_id": "example-automation", "template_id": self.template_id, "template_version": 1, "target": {"repository_id": REPOSITORY}, "risk": "LOW"}
        cases = {"other principal": dict(binding, principal_id="other-automation"), "extra key": dict(binding, extra=1), "wrong target": dict(binding, target={"repository_id": "other/repo"}),
                 "bad risk": dict(binding, risk="EXTREME"), "bad version": dict(binding, template_version="1"), "bad id": dict(binding, job_id="job-1")}
        for name, forged in cases.items():
            with self.subTest(name), self.assertRaises(ConductorError):
                self.service.requests.submit("example-automation", "Tidy the docs", REPOSITORY, "LOW", job=forged)
        with self.assertRaises(ConductorError):      # a person's request cannot carry one, nor can a question or a cloud choice
            self.service.requests.submit("example-automation", "Tidy the docs", REPOSITORY, "LOW", job=binding, human=True)
        with self.assertRaises(ConductorError):
            self.service.requests.submit("example-automation", "Tidy the docs", REPOSITORY, "LOW", job=binding, allow_cloud=True)
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual([], list((self.controller.settings.runtime_dir / "requests").glob("rq-*.json")) if (self.controller.settings.runtime_dir / "requests").exists() else [])

    def test_a_valid_binding_for_a_revoked_template_is_refused(self) -> None:
        binding = {"job_id": "job-0123456789abcdef", "principal_id": "example-automation", "template_id": self.template_id, "template_version": 1, "target": {"repository_id": REPOSITORY}, "risk": "LOW"}
        self.revoke_template()
        with self.assertRaises(ConductorError) as context:
            self.service.requests.submit("example-automation", "Tidy the docs", REPOSITORY, "LOW", job=binding)
        self.assertIn("was revoked", str(context.exception))
        self.assertEqual((4, 0, 0), self.counts())

    def test_a_template_never_confirms_a_plan_that_belongs_to_another_principal(self) -> None:
        job_id = self.job()
        job = self.service.external_jobs.job_row(job_id)
        binding = self.service.external_jobs.binding(job)
        self.node_scope = ["src/**"]
        plan = self.submit_person_plan()
        result = self.service.work_plans.confirm_for_job(plan, binding, self.service.plan_templates)
        self.assertEqual("HELD", result["outcome"])
        self.assertTrue(any("does not belong to the job's automation principal" in sentence for sentence in result["refusals"]), result)

    def submit_person_plan(self) -> str:
        status, _h, body = self.act("work.submit", "work", {"request": "Tidy more", "repository_id": REPOSITORY, "risk": "LOW", "kind": "WORK"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return body["result"]["plan_id"]


# ============================================================================================================= documents are isolated between principals
class DocumentIsolationTests(JobWorld):
    def upload(self, token: str, data: bytes = b"# Notes\nplain text\n", name: str = "notes.md") -> str:
        import http.client
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("POST", "/api/v1/documents", body=data, headers={**self.bearer(token), "Content-Length": str(len(data)), "X-ForgeCommand-Document-Name": name, "Content-Type": "text/markdown"})
        response = connection.getresponse()
        body = json.loads(response.read() or b"{}")
        self.assertEqual(200, response.status, body)
        return body["document_id"]

    def test_a_document_another_principal_uploaded_is_refused_even_with_both_templates_in_force(self) -> None:
        other_template = self.confirm_template(principal_id="other-automation")
        theirs = self.upload(self.other_token)
        outcome = self.submit_job(document_ids=[theirs])
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertIn("not available any more", outcome["error"]["message"])
        self.nothing_created()
        self.assertIsNone(self.db.query("SELECT request_id FROM request_documents WHERE document_id=?", (theirs,))[0][0])      # still the other principal's, still unattached
        own = self.submit_job(principal=self.other, template_id=other_template, document_ids=[theirs])      # and the owner can use it
        self.assertEqual("SUCCEEDED", own["outcome"], own)

    def test_a_document_that_is_already_attached_or_was_removed_is_refused(self) -> None:
        mine = self.upload(self.robot_token)
        first = self.job(document_ids=[mine])
        outcome = self.submit_job(document_ids=[mine])
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM external_jobs")[0][0])
        self.assertEqual(self.request_id(first), self.db.query("SELECT request_id FROM request_documents WHERE document_id=?", (mine,))[0][0])
        removed = self.upload(self.robot_token, b"# Other\nmore text\n", "other.md")
        with self.db.transaction() as connection:
            connection.execute("UPDATE request_documents SET removed_at=?, removed_reason=? WHERE document_id=?", ("2026-10-20T09:00:00+00:00", "removed in a test", removed))
        outcome = self.submit_job(document_ids=[removed])
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM external_jobs")[0][0])


# ============================================================================================================= the last judgement is made where the tasks are created
class CommitGuardTests(JobWorld):
    """A revocation made through another service object (the command line's own, which shares none of this controller's locks) after the first judgement and before the commit is still seen."""

    def second_service(self) -> IntentService:
        return IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, holds_plans=False)

    def before_commit(self, action) -> list[dict]:
        """Run ``action`` once, when the plan is about to be committed (after confirm_for_job's own judgement); returns what each commit was given."""
        real, seen = self.run_service.commit, []

        def commit(prepared, **kwargs):
            seen.append(kwargs)
            if len(seen) == 1:
                action()
            return real(prepared, **kwargs)
        self.run_service.commit = commit
        return seen

    def assert_held(self, job_id: str, words: str) -> None:
        shown = self.status(job_id) if job_id else None
        self.assertEqual("NEEDS_HUMAN", shown["status"], shown)
        self.assertTrue(any(words in sentence for sentence in shown["needs"]), shown["needs"])
        self.assertEqual(["HELD_FOR_PERSON"], self.events(job_id))
        self.assertEqual("READY", self.plan(shown["plan_id"])["status"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM tasks WHERE task_id NOT IN ('T1','T2','T3','T4')")[0][0])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM objective_plans")[0][0])
        self.assertEqual([], self.audit("JOB_CONFIRMED_BY_TEMPLATE"))

    def test_a_template_revoked_by_another_process_between_the_judgement_and_the_commit(self) -> None:
        second = self.second_service()

        def revoke() -> None:
            outcome = second.submit(self.local, second.new_envelope("plan_template.revoke", self.template_id, {"reason": "revoked at the command line"}))
            self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        seen = self.before_commit(revoke)
        job_id = self.job()
        self.assertEqual(1, len(seen))
        self.assertTrue(callable(seen[0]["admission_guard"]))
        self.assert_held(job_id, "was revoked")

    def test_a_token_revoked_by_another_process_between_the_judgement_and_the_commit(self) -> None:
        second = self.second_service()
        token_id = str(self.db.query("SELECT token_id FROM operator_tokens WHERE principal_id='example-automation'")[0][0])
        self.before_commit(lambda: second.token_store.revoke(token_id, actor="cli", reason="revoked at the command line"))
        outcome = self.submit_job()      # (the token was revoked during this very submit, after it was authenticated: the principal object is already held)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        code, body = self.read(outcome["result"]["job_id"], token=self.phone)
        self.assertEqual(200, code, body)
        job = body["job"]
        self.assertEqual("NEEDS_HUMAN", job["status"], job)
        self.assertTrue(any("no active access token" in sentence for sentence in job["needs"]), job["needs"])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM tasks WHERE task_id NOT IN ('T1','T2','T3','T4')")[0][0])
        self.assertEqual("READY", self.plan(job["plan_id"])["status"])

    def test_a_commit_where_nothing_was_revoked_goes_through_with_the_guard(self) -> None:
        self.before_commit(lambda: None)      # (the guard is given on the first commit, and a commit with nothing changed goes through)
        job_id = self.job()
        self.assertEqual(["CONFIRMED_BY_TEMPLATE"], self.events(job_id))

    def test_a_persons_confirmation_passes_no_guard_and_is_unchanged(self) -> None:
        self.node_scope = ["src/**"]
        job_id = self.job()
        plan_id = self.status(job_id)["plan_id"]
        seen = self.before_commit(lambda: None)
        plan = self.plan(plan_id)
        status, _h, body = self.act("work.confirm", plan_id, {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(1, len(seen))
        self.assertRegex(seen[0].get("request_id", ""), r"^rq-[0-9a-f]{16}$")


class GroupCommitGuardTests(GroupJobTests):
    test_a_job_for_a_group_is_confirmed_by_the_template_across_every_member = test_a_reader_needs_read_on_every_member_of_the_group = None
    test_a_step_that_needs_a_higher_tier_in_one_member_holds_the_whole_job = test_a_member_that_left_the_group_refuses_the_job = None

    def test_a_template_revoked_between_the_judgement_and_the_commit_creates_no_set(self) -> None:
        second = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock, holds_plans=False)
        real, calls = self.run_service.commit_group, []

        def commit_group(prepared, **kwargs):
            calls.append(kwargs)
            second.submit(self.local, second.new_envelope("plan_template.revoke", self.template_id, {"reason": "revoked at the command line"}))
            return real(prepared, **kwargs)
        self.run_service.commit_group = commit_group
        job_id = self.submit()
        status, body = self.read(job_id, self.job_token)
        self.assertEqual("NEEDS_HUMAN", body["job"]["status"], body)
        self.assertTrue(any("was revoked" in sentence for sentence in body["job"]["needs"]))
        self.assertTrue(callable(calls[0]["admission_guard"]))
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM work_sets")[0][0])
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM objective_plans")[0][0])


# ============================================================================================================= the other ways confirm_for_job holds a plan
class HeldBranchTests(JobWorld):
    def ready_job(self) -> tuple[str, str, dict]:
        """A job whose plan is ready, inside the template, and was not confirmed (nobody was told it was ready)."""
        self.hold_planning()
        job_id = self.job()
        self.service.work_plans.on_ready = None
        self.run_planning()
        job = self.service.external_jobs.job_row(job_id)
        return job_id, self.status(job_id)["plan_id"], self.service.external_jobs.binding(job)

    def mutate(self, plan_id: str, **fields: object) -> None:
        plans = self.service.work_plans
        record = plans._load(plan_id)
        record.update(fields)
        record["plan_digest"] = work_plans.plan_digest(record)
        work_plans._write(plans._path(plan_id), record, replace=True)

    def nothing_started(self, plan_id: str) -> None:
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM tasks WHERE task_id NOT IN ('T1','T2','T3','T4')")[0][0])
        self.assertEqual("READY", self.service.work_plans._load(plan_id)["status"])

    def confirm(self, plan_id: str, binding: dict) -> dict:
        return self.service.work_plans.confirm_for_job(plan_id, binding, self.service.plan_templates)

    def test_a_digest_that_changes_after_the_judgement_holds_the_plan(self) -> None:
        job_id, plan_id, binding = self.ready_job()
        templates, real = self.service.plan_templates, self.service.plan_templates.judge
        changed = []

        def judge(connection, *args, **kwargs):
            result = real(connection, *args, **kwargs)
            if not changed:
                changed.append(True)
                self.mutate(plan_id, request="Tidy the docs, and also the install guide")
            return result
        templates.judge = judge
        result = self.confirm(plan_id, binding)
        self.assertEqual("HELD", result["outcome"], result)
        self.assertIn("changed after it was checked", " ".join(result["refusals"]))
        self.nothing_started(plan_id)

    def test_a_replacement_plan_on_the_request_is_held(self) -> None:
        job_id, plan_id, binding = self.ready_job()
        requests = self.service.requests
        record = requests._load(binding["request_id"])
        record["previous"] = {"plan_id": "wp-0123456789abcdef", "objective_plan_id": "plan-x", "task_id": "T1", "automatic": True, "at": "2026-10-20T09:00:00+00:00"}
        requests._save(record)
        self.assertEqual("HELD", self.service.external_jobs.advance(job_id))
        details = json.loads(self.db.query("SELECT details_json FROM external_job_events WHERE job_id=? ORDER BY event_id", (job_id,))[-1]["details_json"])
        self.assertIn("replaces earlier work", details["refusals"][0])
        self.nothing_started(plan_id)

    def test_a_plan_for_one_member_of_a_set_and_a_plan_for_a_new_project_are_held(self) -> None:
        for field, value in (("member_replan", {"set_id": "set-0123456789abcdef", "repository_id": REPOSITORY}),
                             ("new_project", {"name": "new-thing", "path": "/nowhere/new-thing", "repository_id": "new-thing", "created_at": "2026-10-20T09:00:00+00:00", "base_sha": None})):
            with self.subTest(field=field):
                job_id, plan_id, binding = self.ready_job()
                self.mutate(plan_id, **{field: value})
                result = self.confirm(plan_id, binding)
                self.assertEqual("HELD", result["outcome"], result)
                self.assertIn("replacement or new-project plan", " ".join(result["refusals"]))
                self.nothing_started(plan_id)

    def test_a_plan_that_is_not_ready_is_not_confirmed(self) -> None:
        job_id, plan_id, binding = self.ready_job()
        self.service.work_plans.discard(self.robot.principal_id, False, plan_id)
        self.assertEqual("NOT_READY", self.confirm(plan_id, binding)["outcome"])


# ============================================================================================================= a request that names a job nobody recorded
class OrphanTests(JobWorld):
    def orphan(self) -> str:
        binding = {"job_id": "job-0123456789abcdef", "principal_id": "example-automation", "template_id": self.template_id, "template_version": 1, "target": {"repository_id": REPOSITORY}, "risk": "LOW"}
        return self.service.requests.submit("example-automation", "Tidy the docs", REPOSITORY, "LOW", job=binding)["request_id"]      # (the crash: no job row follows)

    def test_a_request_without_a_job_is_cancelled_after_two_minutes_and_audited(self) -> None:
        request_id = self.orphan()
        jobs = self.service.external_jobs
        self.assertEqual(0, jobs.sweep_orphans())                                  # too young: the job may still be being recorded
        self.assertNotEqual("CANCELLED", self.service.requests._load(request_id)["state"])
        self.clock.advance(minutes=3)
        jobs._last_orphan_scan = None
        self.assertEqual(1, jobs.sweep_orphans())
        record = self.service.requests._load(request_id)
        self.assertEqual("CANCELLED", record["state"])
        self.assertIn("never recorded", record["reason"] or "")
        (row,) = self.audit("JOB_ORPHAN_CANCELLED")
        self.assertEqual(request_id, json.loads(row["details_json"])["request_id"])
        jobs._last_orphan_scan = None
        self.assertEqual(0, jobs.sweep_orphans())                                  # once

    def test_a_request_with_a_job_row_and_a_request_that_is_not_a_job_are_left_alone(self) -> None:
        job_id = self.job()
        status, _h, body = self.act("work.submit", "work", {"request": "Tidy more", "repository_id": REPOSITORY, "risk": "LOW", "kind": "WORK"})
        self.assertEqual("SUCCEEDED", body["outcome"], body)
        self.clock.advance(minutes=5)
        self.service.external_jobs._last_orphan_scan = None
        self.assertEqual(0, self.service.external_jobs.sweep_orphans())
        self.assertNotEqual("CANCELLED", self.status(job_id)["status"])
        self.assertEqual([], self.audit("JOB_ORPHAN_CANCELLED"))


if __name__ == "__main__":
    unittest.main()
