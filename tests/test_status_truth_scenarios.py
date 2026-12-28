"""Row 120: what the Status page says about running workers, publication records and integration records is true.

The served page and its real scripts run on the small DOM of ``tests/modal_world.py``.  The capacity answer goes through the real ``visibility.anonymise_capacity``,
so an unshared row carries exactly the fields the controller sends to a reader who may not read that work.
"""
from __future__ import annotations

import json
import unittest

from forgecommand.visibility import Reading, anonymise_capacity
from tests import fast_fixtures
from tests.modal_world import run_scenario
from tests.test_modal_sheets import STATUS


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


READER = Reading(sees_all=False, admin_view=False, task_ok=lambda task_id, repository_id: task_id == "task-mine", project_ok=lambda repository_id: False)


def worker(task: str, *, elapsed: int, quiet: int, state: str = "BUSY") -> dict:
    return {"worker_id": "worker-" + task, "task_id": task, "repository_id": "example/repository", "attempt_number": 1, "role": "builder", "capability_id": "capability-example",
            "started_at": "2026-10-26T09:00:00+00:00", "elapsed_seconds": elapsed, "last_activity_at": "2026-10-26T09:00:00+00:00", "last_activity_seconds": quiet,
            "activity_source": "agent", "stale_after_seconds": 600, "state": state, "display_name": "Example work " + task}


def capacity(rows: list[dict], more: bool = False) -> dict:
    return anonymise_capacity({"running": rows, "running_has_more": more, "slots": {"in_use": len(rows), "model_slots": 60, "worker_limit": 60},
                               "machines": {"total": 2, "online": 2, "unknown": 0}, "recent_attempts": []}, READER)


class StatusTruth(unittest.TestCase):
    def open(self, cap: dict, local: dict | None = None) -> dict:
        boot = "boot(['shell.js','sidebar.js','fleet.js','status.js']);"
        self.assertEqual(1, STATUS.count(boot))
        routes = ("const before=ROUTES;ROUTES=(url,method,body)=>{if(url.startsWith('/api/v1/capacity'))return [200,{data:" + json.dumps(cap) + ",meta:{}}];"
                  "if(url.startsWith('/api/v1/fleet?'))return [200,{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}}];"      # (the snapshot is read after the Fleet)
                  "const answer=before(url,method,body);if(url.startsWith('/api/v1/dashboard'))Object.assign(answer[1].data," + json.dumps(local or {}) + ");return answer;};\n")
        scenario = STATUS.replace(boot, routes + boot.replace("boot([", "boot(['theme.js',")) + r"""
const rows=(id,tag,cell)=>select($(id),tag).map(node=>select(node,cell).map(part=>part.textContent));
out.running=rows('running','tr','td');out.runningText=$('running').textContent;
out.summary=$('card-capacity-summary').textContent;out.card=$('card-capacity').textContent;
out.health=$('hc-workers-pill').textContent.replace(/^[^A-Za-z0-9]+/,'');out.healthText=$('hc-workers-text').textContent;
out.publications=rows('publications','article','strong');out.integration=rows('integration','article','strong');
out.local=$('card-local-summary').textContent;
out.publicationsText=$('publications').textContent;out.integrationText=$('integration').textContent;
"""
        return run_scenario(self, "status.html", "/status", scenario)

    def test_an_unshared_long_run_is_not_called_stuck(self) -> None:
        cap = capacity([worker("task-other", elapsed=5000, quiet=5)])
        self.assertNotIn("last_activity_seconds", cap["running"][0])      # (the hiding rule is unchanged)
        seen = self.open(cap)
        cells = seen["running"][-1]
        self.assertEqual("not shown", cells[5], cells)
        for place in ("runningText", "summary", "health", "healthText"):
            self.assertNotIn("may be stuck", seen[place], place)
        self.assertEqual("2 of 2 online", seen["health"])

    def test_every_stuck_count_counts_only_the_rows_the_reader_can_judge(self) -> None:
        seen = self.open(capacity([worker("task-mine", elapsed=5000, quiet=1200), worker("task-other", elapsed=5000, quiet=1200)]))
        mine, other = seen["running"][-2:]
        self.assertIn("No activity for 20 minutes - it may be stuck", mine[5])      # (a row the reader can see keeps the rule)
        self.assertEqual("not shown", other[5])
        self.assertIn("1 may be stuck", seen["summary"])
        self.assertNotIn("2 may be stuck", seen["summary"])
        self.assertEqual("1 may be stuck", seen["health"])
        self.assertIn("2 workers running.", seen["healthText"])

    def test_a_cut_list_says_more_workers_are_running(self) -> None:
        seen = self.open(capacity([worker("task-mine", elapsed=5000, quiet=1200), worker("task-other", elapsed=50, quiet=5)], more=True))
        self.assertIn("more than 2 workers running", seen["summary"])
        self.assertIn("at least 1 may be stuck", seen["summary"])
        self.assertEqual("At least 1 may be stuck", seen["health"])
        self.assertIn("More than 2 workers running.", seen["healthText"])
        self.assertIn("Only 2 running workers are listed here, and more are running.", seen["runningText"])

    def test_a_complete_list_says_nothing_about_more(self) -> None:
        seen = self.open(capacity([worker("task-mine", elapsed=50, quiet=5)]))
        self.assertIn("1 worker running", seen["summary"])
        for place in ("summary", "healthText", "runningText"):
            self.assertNotIn("more", seen[place].lower(), place)

    def test_each_publication_receipt_state_has_true_words(self) -> None:
        expected = {
            "PENDING": ("No publication recorded yet", "Nothing recorded yet"),
            "RECORDED": ("Reported as published, not yet verified", "Publication recorded locally"),
            "VERIFIED": ("Published: the approved commit was seen at the target", "Publication evidence verified"),
            "DIVERGED": ("Publication not confirmed: a different commit was seen at the target", "Publication target diverged"),
            "UNKNOWN": ("Publication not confirmed", "Unknown"),
            "LATER_STATE": ("Publication state not recognized", "LATER_STATE (state not recognized by this page)"),
        }
        records = [{"intent_id": "intent-" + state.lower(), "receipt_state": state, "published": False, "task_id": "task-mine", "task_name": "Example work"} for state in expected]
        seen = self.open(capacity([]), {"publications": records})
        self.assertEqual(len(expected), len(seen["publications"]), seen["publications"])
        for (state, words), shown in zip(expected.items(), seen["publications"], strict=True):
            with self.subTest(state=state):
                self.assertEqual(list(words), shown[:2])
        self.assertNotIn("Not published", seen["publicationsText"])

    def test_the_record_summary_says_when_a_list_is_cut(self) -> None:
        integration = [{"integration_job_id": "job-" + str(n), "status": "ABANDONED", "local_truth": "Recorded", "task_id": "task-mine", "task_name": "Example work"} for n in (1, 2)]
        publication = [{"intent_id": "intent-1", "receipt_state": "PENDING", "task_id": "task-mine", "task_name": "Example work"}]
        whole = self.open(capacity([]), {"local_integration": integration, "publications": publication})
        self.assertEqual("2 integration records · 1 publication record", whole["local"])
        cut = self.open(capacity([]), {"local_integration": integration, "local_integration_has_more": True, "publications": publication, "publications_has_more": True})
        self.assertEqual("at least 2 integration records · at least 1 publication record", cut["local"])
        half = self.open(capacity([]), {"local_integration": integration, "publications": publication, "publications_has_more": True})
        self.assertEqual("2 integration records · at least 1 publication record", half["local"])

    def test_the_two_ended_integration_states_read_differently(self) -> None:
        records = [{"integration_job_id": "job-" + status.lower(), "status": status, "local_truth": "Local integration status recorded", "task_id": "task-mine", "task_name": "Example work"}
                   for status in ("VERIFIED_NO_CHANGE", "ABANDONED")]
        seen = self.open(capacity([]), {"local_integration": records})
        self.assertEqual(["Checked: there was no change to integrate", "Closed before it finished"], [shown[1] for shown in seen["integration"]], seen["integration"])
        self.assertNotIn("not recognized", seen["integrationText"])


if __name__ == "__main__":
    unittest.main()
