"""FC-21.3 (D-061): the real service passes the job contract suite.

The suite (``tests/job_contract_suite.py``) is the one the fixture server passes too (``tests/test_job_contract_fixture.py``).  Here it talks over HTTP to the real controller's authenticated
listener, started in-process on 127.0.0.1 against a throwaway controller, as the FC-21.2 tests do (``tests/test_external_jobs.py``); the planner is the deterministic fake, and ``drive`` puts the
controller's own task rows into the states that the controller's own records would reach, with the FC-21.2 helpers.  Nothing here touches a live root.
"""
from __future__ import annotations

import json
import unittest

from forgecommand.intents import ACTIONS_PER_MINUTE
from tests import fast_fixtures
from tests.job_contract_suite import UNSEEN, JobContractSuite
from tests.test_external_jobs import JobWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ServiceContractTests(JobContractSuite, JobWorld):
    """The controller behind the contract: two automation principals (only the first has a plan template in force), a reader and a writer."""

    def setUp(self) -> None:
        super().setUp()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.token_a, self.token_b = self.robot_token, self.other_token
        self.token_read_only = self.token_principal("example-reader", "automation", "read")[0]
        self.token_submit_only = self.token_principal("example-writer", "automation", "job:submit")[0]
        # the deployment's opt-in for example-automation (token_a), as an administrator would make it at the command line: a receiver on this machine over plain http, two secrets in force (a rotation)
        from forgecommand.settings_store import CALLBACK_HTTP, SettingsStore
        store = SettingsStore(self.db)
        store.change({CALLBACK_HTTP: "on"}, based_on=store.current().version, actor="Alex", reason="receivers of the contract suite are on this machine", may_remove_lock=False)
        callbacks = self.service.external_jobs.callbacks
        first = callbacks.enable("example-automation", ["127.0.0.1"], allow_http=True, actor="Alex")
        second = callbacks.rotate("example-automation", overlap="7d", actor="Alex")
        self.callback_secret_list = [second["secret"], first["secret"]]

    # ---- the harness the suite needs
    def revoked_template_id(self) -> str:
        template_id = self.template_id
        self.revoke_template(template_id)
        return template_id

    def release_planning(self) -> None:
        """Planning runs at once again (an earlier ``begin`` may have held it)."""
        self.service._start_thread = lambda work: work()
        self.service._work_cache = None
        self.service._requests_cache = None
        self.service._external_jobs_cache = None

    def begin(self, status: str) -> str:
        self.node_scope = ["docs/**"]
        self.release_planning()
        if status in {"QUEUED", "PLANNING"}:
            self.hold_planning()                     # the plan is made only when the test says so, so the job is still being planned
        elif status == "NEEDS_HUMAN":
            self.node_scope = ["src/**"]             # a plan that writes outside the template waits for a person
        return "Update the install guide."

    def drive(self, job_id: str, status: str, stopping: bool = False) -> None:
        current = self.status(job_id)["status"]
        if current == status and not stopping:
            return
        if status == "QUEUED":
            # The controller starts a job's request in PLANNING at once, so a request that is still being sorted is made by writing that state to the request record, as a restart in
            # between would leave it; the job then reads QUEUED from the controller's own record.
            path = self.controller.settings.runtime_dir / "requests" / f"{self.request_id(job_id)}.json"
            record = json.loads(path.read_text(encoding="utf-8"))
            record["state"] = "SORTING"
            path.write_text(json.dumps(record), encoding="utf-8")
        elif stopping:
            outcome = self.service.submit(self.robot, self.service.new_envelope("job.cancel", job_id, {}))
            self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
            for task_id in self.tasks(job_id):
                self.set_state(task_id, "CANCEL_REQUESTED")
        else:
            states = {"RUNNING": "RUNNING", "NEEDS_HUMAN": "HUMAN_APPROVAL_REQUIRED", "BLOCKED": "STALLED", "UNKNOWN": "RECONCILE_PENDING", "SUCCEEDED": "ACCEPTED", "FAILED": "FAILED",
                      "CANCELLED": "CANCELED"}
            self.finish(job_id, states[status])
        self.assertEqual(status, self.status(job_id)["status"])

    def settle(self, job_id: str) -> None:
        self.finish(job_id, "CANCELED")

    def produce(self, job_id: str, files: list[dict]) -> dict:
        """Real commits in the throwaway repository, and the attempt and verification records the controller would have written for them."""
        base, candidate = self.candidate_for(files)
        self.record_attempt(job_id, base, candidate, [item["path"] for item in files])
        return {"commit": candidate}

    # ---- the completion callback (addendum 1): this test drives what the serving loop would
    def callback_secrets(self) -> list[str]:
        return list(self.callback_secret_list)

    def allow_callback_http(self, on: bool) -> None:
        from forgecommand.settings_store import CALLBACK_HTTP, SettingsStore
        store = SettingsStore(self.db)
        store.change({CALLBACK_HTTP: "on" if on else "off"}, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def end_callbacks(self) -> None:
        self.service.external_jobs.callbacks.disable("example-automation", actor="Alex")

    def restore_callbacks(self) -> None:
        pass      # (every test has a controller of its own)

    def deliver_callbacks(self) -> None:
        self.clock.advance(seconds=6)      # (detection runs at most every five seconds)
        jobs = self.service.external_jobs
        jobs.sweep_callbacks()
        jobs.callbacks.pump(wait=True)

    def callback_time_passes(self, seconds: int) -> None:
        self.clock.advance(seconds=seconds)

    def provoke_rate_limit(self) -> None:
        """The real limit: this principal's writes in the last minute are counted whether or not they are accepted, so thirty cheap refusals use the allowance up."""
        for _ in range(ACTIONS_PER_MINUTE):
            self.send(self.envelope("job.cancel", UNSEEN, {}))

    def end_rate_limit(self) -> None:
        self.mono.now += 61


if __name__ == "__main__":
    unittest.main()
