"""FC-PX-11 worker side, W1-BE: the stop notice's ``cause: prerequisite`` (real git stores, the negotiation tests' stub controller, no network).

A job accepted on an incremental bundle (the grant names ``bundle_prerequisites``: only a controller that offered this machine the project cache sends it) whose repository then cannot be
made from the cache says so in its stop notice, so that controller does not charge the attempt.  An older controller's schema refuses an unknown member of the notice, so the cause is
never sent without that capability.  The real controller's stop handler is Lane B's and is not driven here: the controller side (kind failed, job ACCEPTED, kind STEP, ``offers``) is
proved on its own branch (tests/test_px11_controller_seams.py).
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.worker import executor as executor_module
from forgecommand.worker.executor import JobExecution, JobFailed, PrerequisiteFailed
from forgecommand.worker.project_cache import CacheHold
from forgecommand.worker.workcopy import WorkCopy, WorkCopyError
from jsonschema import Draft202012Validator

from forgecommand.worker_protocol import validate
from tests.test_px11_worker_cache import Project, git
from tests.test_px11_worker_negotiation import Controller, NegotiationWorld

OLD_SCHEMA = Path(__file__).parent / "fixtures" / "px11" / "worker-protocol-v1.schema.b93cadc0.json"      # (the schema before any project-cache member: a controller from before PX-11)


def old_validate(body: dict[str, Any]) -> None:
    schema = json.loads(OLD_SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator({"$ref": "#/$defs/stoppedRequest", "$defs": schema["$defs"]}).validate(body)


class StopNoticeController(Controller):
    def __init__(self) -> None:
        super().__init__()
        self.bodies: list[dict[str, Any]] = []

    def post_json(self, path: str, body: dict, *, timeout: float | None = None) -> Any:  # noqa: ARG002
        if path.rsplit("/", 1)[1] == "stopped":
            self.bodies.append(dict(body))
        return super().post_json(path, body, timeout=timeout)


def broken(*_args: Any, **_kwargs: Any) -> None:
    raise WorkCopyError("no space")


class StopCauseWorld(NegotiationWorld):
    controller: StopNoticeController

    def setUp(self) -> None:
        super().setUp()
        self.controller = StopNoticeController()
        self.client = self.controller      # type: ignore[assignment]

    def incremental(self) -> tuple[Project, str, str, JobExecution]:
        """A healthy cache and an incremental job (the cache serves it), so the pre-accept proof passes; the controller then holds the grant's ``bundle_prerequisites``."""
        return self.scenario(damage=False)

    def only_notice(self) -> dict[str, Any]:
        self.assertEqual(1, len(self.controller.bodies), self.controller.bodies)
        return self.controller.bodies[0]


class CauseSentTests(StopCauseWorld):
    def test_1_clone_and_plain_copy_both_fail_after_accept_the_notice_is_failed_with_cause_prerequisite_and_fits_this_schema(self) -> None:
        _source, _first, _second, job = self.incremental()
        with patch.object(CacheHold, "clone_into", broken), patch.object(CacheHold, "copy_into", broken):
            job.guarded()
        self.assertEqual(["accept", "stopped"], self.controller.posts, "accepted, then the one stop notice")
        body = self.only_notice()
        self.assertEqual("failed", body["kind"])
        self.assertEqual("prerequisite", body["cause"])
        self.assertIn("no space", body["proof"])
        validate("stoppedRequest", body)      # (this branch's schema)
        with self.assertRaises(Exception):
            old_validate(body)      # (and an older controller's schema refuses it, which is why the worker sends it only with the capability)

    def test_1b_a_plain_copy_that_works_is_not_a_stop_at_all(self) -> None:
        _source, _first, second, job = self.incremental()
        with patch.object(CacheHold, "clone_into", broken):
            self.drive(job)
        self.assertEqual([], self.controller.bodies)
        self.assertEqual(second, git(job.workcopy.work, "rev-parse", "HEAD"))

    def test_1c_the_working_copy_cannot_be_made_from_the_cache_store_in_prepare_is_the_same_cause(self) -> None:
        _source, _first, _second, job = self.incremental()
        job.fetch()
        self.controller.posts.clear()
        job.config = SimpleNamespace(agent_executable="/bin/true", endpoint=lambda name: SimpleNamespace(model_identity=None))      # type: ignore[assignment]
        with patch.object(WorkCopy, "prepare", broken), patch.object(JobExecution, "_local_packet", lambda self: {"attempt_id": "a1", "result_template": {}}), \
                patch.object(JobExecution, "_refuse_shared_directories", lambda *a: None), patch.object(JobExecution, "_require_offered_configuration", lambda *a: None):
            with self.assertRaises(PrerequisiteFailed):
                job.prepare_and_start()

    def test_the_proof_is_the_worker_words_and_the_body_is_otherwise_todays(self) -> None:
        _source, _first, _second, job = self.incremental()
        with patch.object(CacheHold, "clone_into", broken), patch.object(CacheHold, "copy_into", broken):
            job.guarded()
        self.assertEqual({"proof", "kind", "cause"}, set(self.only_notice()))


class CauseNeverSentTests(StopCauseWorld):
    def test_2_an_older_controller_sends_no_prerequisites_so_the_same_failure_has_no_cause_and_fits_the_older_schema(self) -> None:
        """No cache capability: the runner has no cache epoch and the grant no ``bundle_prerequisites``.  A failure of the working copy after accept is today's failed notice."""
        self.runner.cache_epoch = None
        source = self.project()
        base = source.commit()
        job = self.job(source.bundle(base, self.base / "a.bundle"), base)
        with patch.object(WorkCopy, "prepare", broken):
            job.guarded()
        body = self.only_notice()
        self.assertEqual({"proof", "kind"}, set(body))
        self.assertEqual("failed", body["kind"])
        old_validate(body)      # (the schema of a controller from before PX-11)
        validate("stoppedRequest", body)

    def test_2b_even_the_typed_failure_carries_no_cause_when_the_grant_has_no_prerequisites(self) -> None:
        self.runner.cache_epoch = None
        source = self.project()
        base = source.commit()
        job = self.job(source.bundle(base, self.base / "a.bundle"), base)
        with patch.object(JobExecution, "_prepare_and_start", lambda self: (_ for _ in ()).throw(PrerequisiteFailed("x"))):
            job.guarded()
        self.assertEqual({"proof", "kind"}, set(self.only_notice()))

    def test_a_full_bundle_job_whose_working_copy_cannot_be_made_in_prepare_has_no_cause(self) -> None:
        source = self.project()
        base = source.commit()
        job = self.job(source.bundle(base, self.base / "a.bundle"), base)
        job.fetch()
        job.config = SimpleNamespace(agent_executable="/bin/true", endpoint=lambda name: SimpleNamespace(model_identity=None))      # type: ignore[assignment]
        with patch.object(WorkCopy, "prepare", broken), patch.object(JobExecution, "_local_packet", lambda self: {"attempt_id": "a1", "result_template": {}}), \
                patch.object(JobExecution, "_refuse_shared_directories", lambda *a: None), patch.object(JobExecution, "_require_offered_configuration", lambda *a: None):
            with self.assertRaises(JobFailed) as caught:
                job.prepare_and_start()
        self.assertNotIsInstance(caught.exception, PrerequisiteFailed)

    def test_3_an_agent_failure_after_accept_has_no_cause_even_on_a_cache_capable_job(self) -> None:
        _source, _first, _second, job = self.incremental()
        with patch.object(JobExecution, "_prepare_and_start", lambda self: (_ for _ in ()).throw(JobFailed("The agent did not start on this machine, so the step was not run."))):
            job.guarded()
        body = self.only_notice()
        self.assertEqual("failed", body["kind"])
        self.assertNotIn("cause", body)
        validate("stoppedRequest", body)

    def test_3b_a_failure_of_the_agents_result_has_no_cause(self) -> None:
        _source, _first, _second, job = self.incremental()
        job.fetch()
        job.hand_over("failed", "the agent ended without publishing a result")
        self.assertNotIn("cause", self.only_notice())

    def test_3c_a_cancel_and_an_interrupt_never_carry_a_cause_even_when_the_failure_was_the_cache(self) -> None:
        for kind in ("cancel", "interrupt", "fence"):
            with self.subTest(kind=kind):
                self.controller.bodies.clear()
                _source, _first, _second, job = self.incremental()
                job.fetch()
                job.stop_kind = kind
                job.stop_requested.set()
                job.fail_job("no space", prerequisite=True)
                body = self.only_notice()
                self.assertNotIn("cause", body)
                validate("stoppedRequest", body)

    def test_3d_recovered_never_carries_a_cause(self) -> None:
        _source, _first, _second, job = self.incremental()
        job.fetch()
        job.hand_over("recovered", "the controller asked for the work as recovered evidence", prerequisite=True)
        self.assertNotIn("cause", self.only_notice())

    def test_a_failure_before_accept_is_the_released_path_with_no_stop_notice(self) -> None:
        _source, _first, _second, job = self.scenario(damage=True)
        self.controller.full_bundle = None      # (no full bundle to send: the rebase is refused, the job is let go before it is accepted)
        with patch.object(executor_module.JobExecution, "request_full_inputs_after_cache_miss", lambda self, miss: None):
            job.guarded()
        self.assertEqual([], self.controller.bodies)
        self.assertNotIn("accept", self.controller.posts)

    def test_the_machine_test_kind_carries_no_cause(self) -> None:
        _source, _first, _second, job = self.incremental()
        job.kind = "MACHINE_TEST"
        job.fetch()
        job.fail_job("no space", prerequisite=True)
        self.assertNotIn("cause", self.only_notice())


if __name__ == "__main__":
    unittest.main()
