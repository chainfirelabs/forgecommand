"""Stage 14 (D-019): the attention decision model, the guided walk-through, the approval view, and guided publishing."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import sqlite3
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import attention, cli, render, task_names
from forgecommand.attention import AttentionItem, Decider, Seams
from forgecommand.cli import main
from forgecommand.database import read_only_connection
from forgecommand.errors import ConductorError
from forgecommand.intents import local_principal
from tests import fast_fixtures
from tests.environment_advance_fixture import ReceiptFixture
from tests.intent_world import IntentWorld

ENTER = "\n"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Script:
    """Scripted terminal: answers are consumed in order; running out is end of input.  A callable answer runs when its question is asked."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.asked: list[str] = []
        self.said: list[str] = []
        self.paged: list[tuple[str, str]] = []

    def ask(self, question: str):
        self.asked.append(question)
        if not self.answers:
            return None
        answer = self.answers.pop(0)
        return answer() if callable(answer) else answer

    def seams(self, *, interactive: bool = True) -> Seams:
        return Seams(interactive=lambda: interactive, ask=self.ask, say=self.said.append, pager=lambda text, pointer: self.paged.append((text, pointer)))

    @property
    def text(self) -> str:
        return "\n".join(self.said)


class AttentionWorld(IntentWorld):
    """A controller root whose tasks can be put in front of a person with real Git evidence behind them."""

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def candidate(self, task_id: str = "T1", *, reviewer: bool = True, claim_files: tuple[str, ...] = ("README.md",), state: str = "HUMAN_APPROVAL_REQUIRED") -> dict:
        """A verified candidate for ``task_id``: a real commit over the repository's base, plus the rows the controller would have written."""
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-b", f"forge/{task_id}")
        (self.repo / "src").mkdir(exist_ok=True)
        (self.repo / "src" / "a.py").write_text("one\ntwo\nthree\n")
        (self.repo / "README.md").write_text("test\nmore\n")
        self.git("add", "-A")
        self.git("commit", "-qm", f"candidate {task_id}")
        sha = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        verification = {"status": "VERIFIED", "candidate_sha": sha, "changed_files": ["README.md", "src/a.py"],
                        "checks": [{"command": "python -m unittest", "passed": True, "returncode": 0}]}
        packet = {"status": "SUCCESS", "summary": "Worker says: everything is perfect and I only touched docs.", "changed_files": list(claim_files)}
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute(
            "INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,result_packet_json,result_commit_sha,controller_version,"
            "policy_version,task_template_version,status,verification_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"attempt-{task_id}", task_id, 1, f"dispatch-{task_id}", base, "/nonexistent", "{}", json.dumps(packet), sha, "t", "t", "t", "VERIFIED", json.dumps(verification)))
        raw.execute("INSERT INTO worktrees(worktree_id,repository_id,task_id,attempt_id,branch_name,base_sha,worktree_path,state,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (f"wt-{task_id}", "example/forgecommand", task_id, f"attempt-{task_id}", f"forge/{task_id}", base, str(self.repo), "VERIFIED", "2026-10-07T00:00:00+00:00"))
        if reviewer:
            from forgecommand.environment_contracts import canonical_json_bytes, payload_sha256
            fields = ("decision_id", "plan_id", "task_id", "attempt_id", "policy_id", "policy_digest", "rule_id", "mode", "independence_basis", "reviewer_capability_id",
                      "reviewer_endpoint_id", "reviewer_url_digest", "reviewer_adapter_id", "reviewer_adapter_digest", "reviewer_provider", "reviewer_served_model_id",
                      "reviewer_machine_id", "reviewer_session_id", "executor_session_id", "executor_identity_digest", "reviewer_identity_digest", "request_digest",
                      "output_digest", "evidence_digest", "decision", "failure_class", "escalated", "human_gated")
            body = {name: None for name in fields}
            body.update(decision_id=f"rd-{task_id}", plan_id="plan", task_id=task_id, attempt_id=f"attempt-{task_id}", policy_id="policy", policy_digest="b" * 64, rule_id="rule",
                        mode="CROSS_MODEL", independence_basis="LEGACY_IDENTITY", reviewer_served_model_id="reviewer-model-x", request_digest="c" * 64, evidence_digest="d" * 64,
                        decision="PASS", escalated=0, human_gated=0, findings=["The change matches the goal.", "Tests cover the new file."], created_at="2026-10-07T00:01:00+00:00")
            columns = [*fields, "created_at"]
            raw.execute(f"INSERT INTO review_decisions(payload_sha256,payload_json,findings_json,{','.join(columns)}) VALUES(?,?,?,{','.join('?' for _ in columns)})",
                        (payload_sha256(body), canonical_json_bytes(body).decode("utf-8"), json.dumps(body["findings"], sort_keys=True, separators=(",", ":")), *(body[name] for name in columns)))
        raw.execute("UPDATE tasks SET state=?,current_attempt=1 WHERE task_id=?", (state, task_id))
        raw.commit()
        return {"base": base, "sha": sha}

    def reader(self):
        from forgecommand.controller import Controller
        return Controller.from_root(self.root, read_only=True)

    def items(self, **kwargs):
        return attention.list_items(self.reader(), service=self.service, **kwargs)

    def decider(self) -> Decider:
        def submit(intent_type, target, params, *, key=None, precondition=None):
            return cli._submit_local(self.service, self.state_dir, intent_type, target, params, key=key, precondition=precondition)
        return Decider(self.service, submit)

    def walk(self, script: Script, **kwargs):
        return attention.walk(lambda: attention.list_items(self.reader(), service=self.service), self.controller, self.decider, script.seams(**kwargs))

    def events(self, task_id: str | None = None) -> list[str]:
        sql, params = "SELECT event_type FROM audit_events", ()
        if task_id:
            sql, params = sql + " WHERE task_id=?", (task_id,)
        return [row[0] for row in self.db.query(sql + " ORDER BY audit_id", params)]

    def intent_types(self) -> list[str]:
        return [row["intent_type"] for row in self.intent_rows()]

    def add_failed_runtime(self, index: int = 0, task_id: str = "T4") -> str:
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        runner = f"runner-{index:03d}"
        raw.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (f"fattempt-{index}", task_id, 50 + index, f"fd-{index}", "a" * 40, "/nonexistent", "{}", "t", "t", "t", "FAILED"))
        raw.execute("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,completed_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (runner, task_id, f"fattempt-{index}", f"fd-{index}", "omp-acp", 1, "c" * 64, "FAILED", "d" * 64,
                                                          "2026-01-01T00:00:00+00:00", f"2026-01-01T00:00:{index:02d}+00:00"))
        raw.commit()
        return runner


class ModelTests(AttentionWorld):
    def test_nothing_waiting_is_an_empty_list_and_standby_is_not_an_item(self) -> None:
        self.assertEqual([], self.items())
        self.service.submit(self.local, self.envelope("controller.pause", "controller"))
        self.service.submit(self.local, self.envelope("controller.drain", "controller"))
        listing = attention.listing(self.items(), self.reader())
        self.assertEqual((0, {"paused": True, "workers_drain": True}), (listing["count"], listing["standby"]))

    def test_the_approval_item_is_built_from_controller_records_and_not_from_the_workers_claim(self) -> None:
        facts = self.candidate("T1", claim_files=("docs/never-touched.md",))
        item = next(i for i in self.items() if i.kind == attention.APPROVAL)
        summary = item.summary
        self.assertEqual("T1", item.subject)
        self.assertEqual(["README.md", "src/a.py"], [f["path"] for f in summary["files"]])  # the controller's verification record, not the claim
        self.assertEqual({"README.md": (1, 0), "src/a.py": (3, 0)}, {f["path"]: (f["added"], f["removed"]) for f in summary["files"]})
        self.assertEqual((4, 0, True), (summary["lines_added"], summary["lines_removed"], summary["lines_available"]))
        self.assertEqual([{"command": "python -m unittest", "passed": True}], summary["checks"])
        self.assertEqual(("PASS", ["The change matches the goal.", "Tests cover the new file."]), (summary["review"]["decision"], summary["review"]["reasons"]))
        self.assertEqual((facts["base"], facts["sha"]), (summary["base_sha"], summary["candidate_sha"]))
        self.assertEqual("LOW", summary["risk"])
        self.assertIn("worker's claim", " ".join(label for label, _ in item.evidence))
        self.assertNotIn("never-touched", json.dumps(item.to_object()["facts"]))
        self.assertEqual(["a", "w", "r", "c"], [c.key for c in item.choices])      # (FC-33.2: Approve with direction beside Approve)
        self.assertTrue(all(c.precondition_digest for c in item.choices))
        self.assertTrue(item.choice("a").human_only)
        self.assertIn("SHADOW", summary["approving"])
        self.assertIn("nothing", summary["approving"].lower())

    def test_an_unverified_task_shows_no_diff_and_says_why(self) -> None:
        self.ready_for_review("T2")
        item = next(i for i in self.items() if i.subject == "T2")
        self.assertEqual(([], False), (item.summary["files"], item.summary["verified"]))
        self.assertIsNone(item.summary["diff"])
        self.assertIn("not recorded a verified candidate", " ".join(item.summary["notes"]))
        with self.assertRaises(ConductorError):
            attention.full_diff(self.controller.git, item.summary)

    def test_items_are_listed_most_urgent_first_and_each_kind_is_present(self) -> None:
        self.candidate("T1")
        self.ready_for_review("T2", state="STALLED")
        self.add_failed_runtime(0, "T3")
        self.service.submit(self.local, self.envelope("controller.emergency_stop", "controller"))
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('dispatch_configuration_reload_blocked','true','2026-10-07T00:00:00+00:00')")
        items = self.items()
        self.assertEqual([attention.EMERGENCY_STOP, attention.APPROVAL, attention.REWORK_DECISION, attention.FAILED_RUNTIME, attention.CONFIGURATION_BLOCKED],
                         [i.kind for i in items if i.kind != attention.OTHER])
        self.assertEqual(sorted(i.urgency for i in items), [i.urgency for i in items])
        subjects = [i.subject for i in items]
        self.assertEqual(len(subjects), len(set(subjects)), "no item appears twice")
        self.assertEqual(1, attention.exit_status(items))  # an emergency stop is a blocked item

    def test_no_item_prints_the_same_long_text_twice(self) -> None:
        """Row 150: in the words an item prints, one long text shows once (the approval's "What approving does" was printed again as the choice's effect)."""
        self.candidate("T1")
        self.ready_for_review("T2", state="STALLED")
        self.add_failed_runtime(0, "T3")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('dispatch_configuration_reload_blocked','true','2026-10-07T00:00:00+00:00')")
        for item in self.items():
            lines = render.attention_item_lines(item.to_object())
            values = [line.split(": ", 1)[-1] for line in lines if len(line) > 60 and not line.startswith("To handle it")]
            self.assertEqual(sorted(set(values)), sorted(values), "\n".join(lines))

    def test_other_operator_items_are_listed_with_their_command_and_no_inline_choice(self) -> None:
        injected = [
            {"subject": "health:database", "state": "BLOCKED", "reason": "The database schema does not match.", "next_action": "forgecommand doctor", "evidence_ref": "database"},
            {"subject": "health:paused", "state": "WAITING", "reason": "The paused switch is on.", "next_action": "forgecommand resume", "evidence_ref": "paused"},
            {"subject": "health:qualification", "state": "NEEDS_OPERATOR_ACTION", "reason": "No valid qualification.", "next_action": "forgecommand qualification run --endpoint E --activate", "evidence_ref": "qualification"},
            {"subject": "task:T9", "state": "FAILED", "reason": "The work failed a controller check.", "next_action": "forgecommand task show T9", "evidence_ref": "T9"},
        ]
        with self.db.transaction() as connection:
            found = attention.collect(connection, self.controller.settings, operator_items=injected)
        self.assertEqual([attention.QUALIFICATION, attention.OTHER, attention.OTHER], [i.kind for i in found])
        self.assertEqual("forgecommand qualification run --endpoint E --activate", found[0].command)
        self.assertEqual(["database", "T9"], sorted((i.subject for i in found[1:]), key=lambda name: name != "database"))
        self.assertEqual(["forgecommand doctor", "forgecommand task show T9"], sorted((i.command for i in found[1:])))
        self.assertTrue(all(not i.choices for i in found))
        self.assertNotIn("health:paused", json.dumps([i.to_object() for i in found]))
        self.assertEqual(1, attention.exit_status(found))

    def test_an_approval_recorded_in_shadow_mode_is_handled_and_does_not_come_back(self) -> None:
        self.ready_for_review("T1")
        self.assertEqual(["T1"], [i.subject for i in self.items()])
        item = self.items()[0]
        self.decider().submit("task.approve", "T1", {"reason": "ok"}, precondition=item.choice("a").precondition_digest)
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0][0])  # SHADOW: the approval is an audit record only
        self.assertEqual([], self.items())
        facts_connection = read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False)
        with facts_connection as connection:
            self.assertEqual(0, attention.count_items(connection, self.controller.settings))

    def test_the_count_matches_the_list_and_is_what_status_reports(self) -> None:
        self.ready_for_review("T1", "T2")
        listed = self.items()
        with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
            self.assertEqual(len(listed), attention.count_items(connection, self.controller.settings))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(0, main(["--root", str(self.root), "status"]))
        self.assertEqual(2, json.loads(out.getvalue())["attention_count"])


class ApprovalViewTests(AttentionWorld):
    def test_the_view_says_each_controller_fact_in_words(self) -> None:
        self.candidate("T1")
        text = "\n".join(render.attention_item_lines(self.items()[0].to_object(), number=1, total=1))
        for expected in ('[1 of 1] Step "task T1" is waiting for your decision', "Goal: task T1", "Risk: low", "Files changed: 2, +4 lines -0 lines", "- README.md (+1 -0)",
                         "- src/a.py (+3 -0)", "passed: python -m unittest", "Independent reviewer: passed the change", "Reviewer's reasons (the reviewer's own words, shown as evidence):",
                         "The change matches the goal.", "Worker's own summary (the worker's claim, not verified)", "Approving records your decision only", "Rejecting sends the step back", "nothing is integrated, pushed or published",
                         "You can:", "a - Approve", "r - Reject", "c - Cancel the task"):
            self.assertIn(expected, text)

    def test_a_task_with_no_review_and_no_checks_says_so(self) -> None:
        self.candidate("T1", reviewer=False)
        lines = render.approval_view_lines(self.items()[0].summary)
        self.assertIn("Independent reviewer: no review was recorded for this attempt", lines)

    def test_the_full_diff_comes_from_the_controllers_git_over_its_recorded_commits(self) -> None:
        self.candidate("T1", claim_files=("somewhere/else.py",))
        text, pointer = attention.full_diff(self.controller.git, self.items()[0].summary)
        self.assertIn("+++ b/src/a.py", text)
        self.assertNotIn("somewhere/else.py", text)
        self.assertIn("git -C", pointer)


class ListingSafetyTests(AttentionWorld):
    def test_a_list_whose_state_keeps_moving_is_refused_instead_of_shown_with_a_digest_for_other_state(self) -> None:
        self.ready_for_review("T1")
        counter = iter(range(100))

        def moving(connection, settings, **kwargs):
            number = next(counter)
            return [AttentionItem(attention.OTHER, f"moving-{number}", "moving", "BLOCKED", command="forgecommand doctor")]

        with patch("forgecommand.attention.collect", moving), self.assertRaisesRegex(ConductorError, "changing too quickly"):
            attention.list_items(self.reader(), service=self.service)

    def test_the_pager_falls_back_to_a_bounded_print_with_a_pointer_when_none_is_available(self) -> None:
        text = "\n".join(f"line {n}" for n in range(300))
        err = io.StringIO()
        with patch.dict(os.environ, {"PAGER": "definitely-not-a-pager-program"}), contextlib.redirect_stderr(err):
            attention._default_pager(text, "git -C /repo diff a..b")
        shown = err.getvalue()
        self.assertIn("line 199", shown)
        self.assertNotIn("line 200\n", shown)
        self.assertIn("100 more lines. To read all of it, run: git -C /repo diff a..b", shown)

    def test_the_default_pager_is_less_with_raw_control_characters_and_the_diff_is_sent_to_it(self) -> None:
        calls = []
        with patch.dict(os.environ, {}, clear=False), patch("forgecommand.attention.shutil.which", return_value="/usr/bin/less"), \
                patch("forgecommand.attention.sys.stdout.isatty", return_value=True, create=True), \
                patch("forgecommand.attention.subprocess.run", side_effect=lambda argv, **kwargs: calls.append((argv, kwargs))):
            os.environ.pop("PAGER", None)
            attention._default_pager("the diff", "pointer")
        self.assertEqual([(["/usr/bin/less", "-R"], {"input": b"the diff", "check": False})], calls)


class WalkTests(AttentionWorld):
    def test_approve_goes_through_the_same_path_and_audit_events_as_the_direct_command(self) -> None:
        self.candidate("T1")
        self.ready_for_review("T2")
        start = len(self.events())
        result = self.walk(Script("a", ENTER, "q"))
        guided = self.events()[start:]
        self.assertEqual(["INTENT_ACCEPTED", "TASK_APPROVED", "INTENT_COMPLETED"], guided)
        # the direct command (same intent, same precondition path) on the other task writes exactly the same kinds of events
        cli._submit_local(self.service, self.state_dir, "task.approve", "T2", {"reason": "direct"})
        self.assertEqual(guided, self.events()[start + len(guided):])
        reasons = {row["task_id"]: row["reason"] for row in self.audit("TASK_APPROVED")}
        self.assertEqual({"T1": "Approved after reviewing the summary", "T2": "direct"}, reasons)
        self.assertEqual(1, len(result["decisions"]))

    def test_a_typed_reason_replaces_the_default(self) -> None:
        self.ready_for_review("T1")
        self.walk(Script("a", "Looks right to me", "q"))
        self.assertEqual("Looks right to me", self.db.query("SELECT reason FROM audit_events WHERE event_type='TASK_APPROVED'")[0]["reason"])

    def test_reject_goes_through_the_reject_intent(self) -> None:
        self.ready_for_review("T1")
        result = self.walk(Script("r", ENTER))
        self.assertEqual(["task.reject"], self.intent_types())
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0][0])  # (a reject with attempts left is queued again at once, HO-WEB-15)
        self.assertEqual(1, len(result["decisions"]))

    def test_skip_quit_and_end_of_input_decide_nothing(self) -> None:
        self.ready_for_review("T1", "T2")
        for answers in (("s", "s"), ("q",), ()):
            before = (self.events(), self.intent_types())
            result = self.walk(Script(*answers))
            self.assertEqual(before, (self.events(), self.intent_types()), answers)
            self.assertEqual([], result["decisions"])
        self.assertEqual({"HUMAN_APPROVAL_REQUIRED"}, {row[0] for row in self.db.query("SELECT state FROM tasks WHERE task_id IN ('T1','T2')")})

    def test_a_task_item_prints_the_show_this_task_in_full_line_with_the_root_and_the_id_only(self) -> None:
        self.ready_for_review("T1")
        script = Script("q")
        self.walk(script)
        title = task_names.in_sentence("T1", None)
        expected = f"Show this task in full: forgecommand --root {shlex.quote(str(self.controller.settings.root))} task show T1 --json"
        self.assertIn(expected, script.said)
        self.assertEqual(1, sum(line.startswith("Show this task in full:") for line in script.said))
        self.assertNotIn(title, expected)

    def test_the_walk_prints_every_command_with_the_root_on_a_non_default_root_and_without_it_on_the_default(self) -> None:
        cancel = "forgecommand task cancel T9 --reason \"why\""
        item = AttentionItem(attention.REWORK_DECISION, "T9", "Step T9 stopped and needs a decision", "NEEDS_OPERATOR_ACTION", command=cancel, urgency=40)
        root = str(self.controller.settings.root)
        script = Script()
        attention.walk(lambda: [item], self.controller, self.decider, script.seams())
        lines = [line for line in script.text.splitlines() if "task cancel" in line]
        self.assertEqual(2, len(lines))          # (the item's own words and the walk's "To handle it, run" line)
        for line in lines:
            self.assertIn(f"forgecommand --root {shlex.quote(root)} task cancel T9", line)
        self.assertEqual(cancel, item.command)    # (the stored item keeps its words)
        default = Script()
        with patch.object(attention, "_terminal_root", return_value=None):
            attention.walk(lambda: [item], self.controller, self.decider, default.seams())
        self.assertNotIn("--root", default.text)
        self.assertIn(f"To handle it, run: {cancel}", default.text)

    def test_an_item_about_no_task_prints_no_show_this_task_in_full_line(self) -> None:
        self.add_failed_runtime(0, "T4")
        script = Script("q")
        self.walk(script)
        self.assertNotIn("Show this task in full", script.text)

    def test_an_unknown_key_is_asked_again_and_end_of_input_at_the_reason_decides_nothing(self) -> None:
        self.ready_for_review("T1")
        script = Script("zzz", "a", None)
        result = self.walk(script)
        self.assertIn("Please type one of", script.text)
        self.assertEqual([], self.intent_types())
        self.assertEqual([], result["decisions"] and [d for d in result["decisions"] if d["decided"]])

    def test_a_stale_precondition_re_presents_the_item_and_nothing_is_decided_twice(self) -> None:
        self.candidate("T1")

        def move_the_state_while_the_operator_is_looking() -> str:
            raw = sqlite3.connect(self.controller.settings.database)
            raw.execute("UPDATE attempts SET result_commit_sha=? WHERE task_id='T1'", ("f" * 40,))
            raw.commit()
            raw.close()
            return ENTER

        script = Script("a", move_the_state_while_the_operator_is_looking, "a", ENTER, "q")
        result = self.walk(script)
        self.assertIn("This changed while you were looking; showing it again.", script.text)
        self.assertEqual(1, len(self.audit("TASK_APPROVED")))
        self.assertEqual(1, len([d for d in result["decisions"] if d["decided"]]))
        refusals = self.audit("INTENT_REFUSED")
        self.assertEqual(1, len(refusals), "the stale request was refused on the audit trail and only the fresh one went through")
        self.assertIn("precondition", json.loads(refusals[0]["details_json"]).get("code", "precondition"))

    def test_the_diff_key_pages_the_controllers_diff_and_decides_nothing(self) -> None:
        self.candidate("T1")
        script = Script("d", "d", "s")
        self.walk(script)
        self.assertEqual(2, len(script.paged))
        self.assertIn("+++ b/src/a.py", script.paged[0][0])
        self.assertEqual([], self.intent_types())

    def test_a_controller_refusal_is_reported_and_the_walk_continues(self) -> None:
        self.ready_for_review("T1", "T2")

        def retire_the_first_task_while_it_is_shown() -> str:
            raw = sqlite3.connect(self.controller.settings.database)
            raw.execute("UPDATE tasks SET state='ACCEPTED' WHERE task_id='T1'")
            raw.commit()
            raw.close()
            return ENTER

        script = Script("a", retire_the_first_task_while_it_is_shown, "a", ENTER)
        result = self.walk(script)
        self.assertEqual(["T2"], [row["task_id"] for row in self.audit("TASK_APPROVED")])
        self.assertEqual(1, len(result["decisions"]))

    def test_failed_runtimes_are_acknowledged_through_the_existing_path_with_a_default_reason(self) -> None:
        runner = self.add_failed_runtime(0, "T4")
        result = self.walk(Script("k", ENTER))
        self.assertEqual(["runtime.acknowledge_failure"], self.intent_types())
        row = self.audit("RUNTIME_FAILURE_ACKNOWLEDGED")[0]
        self.assertEqual((runner, "Failure reviewed; the preserved result was handled"), (json.loads(row["details_json"])["runner_id"], row["reason"]))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM runtime_runs WHERE state='FAILED'")[0][0], "the failed runtime row is preserved")
        self.assertEqual(0, result["remaining"])

    def test_the_emergency_stop_is_cleared_with_a_reason_and_a_human_only_decision(self) -> None:
        self.service.submit(self.local, self.envelope("controller.emergency_stop", "controller", {"reason": "disk filling up"}))
        item = self.items()[0]
        self.assertEqual(attention.EMERGENCY_STOP, item.kind)
        self.assertIn("disk filling up", json.dumps(item.to_object()["evidence"]))
        self.assertTrue(item.choice("x").human_only)
        self.walk(Script("x", ENTER))
        self.assertFalse(self.flag("emergency_stop"))
        self.assertEqual("Emergency stop cleared after checking the cause", self.audit("KILL_SWITCH_CHANGED")[-1]["reason"])

    def test_a_stalled_task_offers_retry_and_cancel(self) -> None:
        self.ready_for_review("T1", state="STALLED")
        item = self.items()[0]
        self.assertEqual((attention.REWORK_DECISION, ["t", "c"]), (item.kind, [c.key for c in item.choices]))
        self.walk(Script("t", ENTER))
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0][0])
        self.assertEqual(["task.retry"], self.intent_types())

    def test_cancel_asks_for_confirmation_first_and_declining_decides_nothing(self) -> None:
        self.ready_for_review("T1")
        self.walk(Script("c", "n", "s"))
        self.assertEqual([], self.intent_types())
        self.walk(Script("c", "y", ENTER))      # (FC-31.2: Enter alone is not a reason: there is no default to accept, so nothing is decided)
        self.assertEqual([], self.intent_types())
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0][0])
        script = Script("c", "y", "Not needed any more")
        self.walk(script)
        self.assertEqual(["task.cancel"], self.intent_types())
        self.assertEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0][0])
        self.assertIn("Reason (type why; an empty answer decides nothing):", script.asked)
        self.assertEqual("Not needed any more", self.db.query("SELECT reason FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED'")[0][0])

    def test_items_without_an_inline_choice_are_shown_with_their_command_and_nothing_is_asked(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('dispatch_configuration_reload_blocked','true','2026-10-07T00:00:00+00:00')")
        script = Script()
        result = self.walk(script)
        self.assertEqual([], script.asked)
        self.assertIn("To handle it, run: forgecommand status", script.text)
        self.assertEqual(1, result["walked"])


class GuidedCommandTests(AttentionWorld):
    def test_guided_approve_shows_the_summary_asks_then_decides_with_the_default_reason(self) -> None:
        self.candidate("T1")
        script = Script("y", ENTER)
        result = attention.guided_task_decision(self.controller, "approve", "T1", self.decider(), script.seams())
        self.assertEqual({"approve": "T1"}, result)
        self.assertIn("What approving does", script.text)
        self.assertIn("[y/N, d = show the full diff]", script.asked[0])
        self.assertEqual("Approved after reviewing the summary", self.db.query("SELECT reason FROM audit_events WHERE event_type='TASK_APPROVED'")[0]["reason"])

    def test_declining_or_end_of_input_decides_nothing(self) -> None:
        self.candidate("T1")
        for answers in (("n",), (ENTER,), (), ("y", None)):
            result = attention.guided_task_decision(self.controller, "approve", "T1", self.decider(), Script(*answers).seams())
            self.assertFalse(result["decided"], answers)
        self.assertEqual([], self.intent_types())

    def test_the_diff_key_uses_the_pager_seam_and_asks_again(self) -> None:
        self.candidate("T1")
        script = Script("d", "n")
        attention.guided_task_decision(self.controller, "approve", "T1", self.decider(), script.seams())
        self.assertEqual(1, len(script.paged))
        self.assertIn("diff --git a/src/a.py b/src/a.py", script.paged[0][0])
        self.assertEqual(2, len(script.asked))

    def test_a_state_change_while_the_summary_is_shown_shows_it_again_instead_of_deciding_blind(self) -> None:
        self.candidate("T1")

        def change() -> str:
            raw = sqlite3.connect(self.controller.settings.database)
            raw.execute("UPDATE attempts SET result_commit_sha=? WHERE task_id='T1'", ("e" * 40,))
            raw.commit()
            raw.close()
            return "y"

        script = Script(change, ENTER, "y", ENTER)
        result = attention.guided_task_decision(self.controller, "approve", "T1", self.decider(), script.seams())
        self.assertEqual({"approve": "T1"}, result)
        self.assertIn("This changed while you were looking; showing it again.", script.text)
        self.assertEqual(1, len(self.audit("TASK_APPROVED")))

    def test_guided_reject_and_retry(self) -> None:
        self.candidate("T1")
        self.ready_for_review("T2", state="STALLED")
        self.assertEqual({"reject": "T1"}, attention.guided_task_decision(self.controller, "reject", "T1", self.decider(), Script("y", "Not what I asked for").seams()))
        self.assertEqual({"retry": "T2"}, attention.guided_task_decision(self.controller, "retry", "T2", self.decider(), Script("y", ENTER).seams()))
        self.assertEqual(["Not what I asked for", "Queued again with the direction given when the change was rejected", "Retried after review"], [row["reason"] for row in self.db.query(
            "SELECT reason FROM audit_events WHERE event_type='TASK_STATE_CHANGED' AND actor LIKE 'local%' ORDER BY audit_id")])

    def test_guided_cancel_shows_what_the_task_holds_and_asks(self) -> None:
        self.candidate("T1")
        script = Script("n")
        result = attention.guided_cancel(self.controller, "T1", self.decider(), script.seams())
        self.assertFalse(result["canceled"])
        self.assertIn(f"Its worktree is kept at {self.repo}", script.text)
        self.assertIn("never destroys the only recoverable result", script.text)
        self.assertEqual("HUMAN_APPROVAL_REQUIRED", self.db.query("SELECT state FROM tasks WHERE task_id='T1'")[0][0])
        result = attention.guided_cancel(self.controller, "T2", self.decider(), Script("y", ENTER).seams())      # (Enter alone is not a reason)
        self.assertFalse(result["canceled"])
        self.assertNotEqual("CANCELED", self.db.query("SELECT state FROM tasks WHERE task_id='T2'")[0][0])
        result = attention.guided_cancel(self.controller, "T2", self.decider(), Script("y", "No longer needed").seams())
        self.assertEqual("CANCELED", str(result["state"]))

    def test_guided_acknowledge_lists_the_failures_and_asks(self) -> None:
        self.add_failed_runtime(0)
        self.add_failed_runtime(1)
        script = Script("y", "Handled")
        result = attention.guided_acknowledge(self.controller, None, self.decider(), script.seams())
        self.assertEqual(2, result["count"])
        self.assertIn("2 failed worker runs have not been acknowledged", script.text)
        self.assertEqual("Handled", self.audit("RUNTIME_FAILURE_ACKNOWLEDGED")[0]["reason"])
        self.assertEqual(0, attention.guided_acknowledge(self.controller, None, self.decider(), Script("y").seams())["count"])

    def test_guided_acknowledge_declined_acknowledges_nothing(self) -> None:
        self.add_failed_runtime(0)
        self.assertEqual(0, attention.guided_acknowledge(self.controller, None, self.decider(), Script("n").seams())["count"])
        self.assertEqual([], self.audit("RUNTIME_FAILURE_ACKNOWLEDGED"))


class CommandLineTests(AttentionWorld):
    def run_cli(self, *argv: str, seams: Seams | None = None, plain: bool = False) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        environment = {"FORGECOMMAND_OUTPUT": "plain"} if plain else {}
        patches = [patch.dict(os.environ, environment)]
        if seams is not None:
            patches.append(patch("forgecommand.attention.default_seams", return_value=seams))
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = main(["--root", str(self.root), *argv])
        return status, out.getvalue(), err.getvalue()

    def test_attention_list_in_json_and_words_decides_nothing(self) -> None:
        self.candidate("T1")
        self.service.submit(self.local, self.envelope("controller.pause", "controller"))
        before = self.events()
        status, out, _ = self.run_cli("attention", "--list")
        listing = json.loads(out)
        self.assertEqual((0, 1, "APPROVAL"), (status, listing["count"], listing["items"][0]["kind"]))
        self.assertEqual("forgecommand task approve T1", listing["items"][0]["command"])
        status, text, _ = self.run_cli("attention", plain=True)
        self.assertEqual(0, status)
        for expected in ("1 item waiting on you, most urgent first:", '1. Step "task T1" is waiting for your decision', "Run: forgecommand task approve T1", "What to do next:", f"forgecommand --root {shlex.quote(str(self.root))} attention"):
            self.assertIn(expected, text)
        self.assertEqual(before, self.events())

    def test_attention_with_nothing_waiting_says_so_and_shows_the_standby_state(self) -> None:
        self.service.submit(self.local, self.envelope("controller.pause", "controller"))
        status, text, _ = self.run_cli("attention", plain=True)
        self.assertEqual(0, status)
        self.assertIn("Nothing needs your attention.", text)
        self.assertIn("Dispatch is paused - safe standby", text)

    def test_a_blocked_item_gives_exit_one(self) -> None:
        self.service.submit(self.local, self.envelope("controller.emergency_stop", "controller"))
        self.assertEqual(1, self.run_cli("attention", "--list")[0])

    def test_attention_on_a_terminal_walks_through_and_decides_through_the_existing_path(self) -> None:
        self.candidate("T1")
        script = Script("a", ENTER)
        status, out, _ = self.run_cli("attention", seams=script.seams(), plain=True)
        self.assertEqual(0, status)
        self.assertEqual(1, len(self.audit("TASK_APPROVED")))
        self.assertIn("Walk-through finished: 1 item shown, 1 decided, 0 refused.", out)

    def test_json_mode_never_interacts_even_on_a_terminal(self) -> None:
        self.ready_for_review("T1")
        script = Script("a", ENTER)
        status, out, _ = self.run_cli("attention", seams=script.seams())
        self.assertEqual((0, 1, []), (status, json.loads(out)["count"], script.asked))
        self.assertEqual([], self.intent_types())

    def test_task_approve_without_a_reason_is_a_usage_error_off_a_terminal_and_with_one_behaves_as_before(self) -> None:
        self.ready_for_review("T1")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            main(["--root", str(self.root), "task", "approve", "T1"])
        self.assertEqual(2, stopped.exception.code)
        status, out, _ = self.run_cli("task", "approve", "T1", "--reason", "fine")
        self.assertEqual((0, {"approve": "T1"}), (status, json.loads(out)))

    def test_task_approve_on_a_terminal_without_a_reason_is_guided(self) -> None:
        self.candidate("T1")
        script = Script("y", ENTER)
        status, out, _ = self.run_cli("task", "approve", "T1", seams=script.seams(), plain=True)
        self.assertEqual(0, status)
        self.assertEqual(1, len(self.audit("TASK_APPROVED")))
        self.assertIn("What approving does", script.text)

    def test_json_mode_on_a_terminal_still_requires_the_reason(self) -> None:
        self.ready_for_review("T1")
        with contextlib.redirect_stderr(io.StringIO()), patch("forgecommand.attention.default_seams", return_value=Script().seams()), self.assertRaises(SystemExit):
            main(["--root", str(self.root), "task", "approve", "T1"])

    def test_task_cancel_is_unchanged_off_a_terminal_and_asked_on_one(self) -> None:
        status, out, _ = self.run_cli("task", "cancel", "T3", "--reason", "Canceled in the test")
        self.assertEqual((0, "CANCELED"), (status, json.loads(out)["state"]))
        script = Script("n")
        status, out, _ = self.run_cli("task", "cancel", "T4", seams=script.seams(), plain=True)
        self.assertEqual("QUEUED", self.db.query("SELECT state FROM tasks WHERE task_id='T4'")[0][0])
        self.assertIn('Cancel step "task T4"? [y/N]', script.asked[0])

    def test_acknowledge_failures_on_a_terminal_without_a_reason_is_guided(self) -> None:
        self.add_failed_runtime(0)
        script = Script("y", ENTER)
        status, _, _ = self.run_cli("acknowledge-failures", seams=script.seams(), plain=True)
        self.assertEqual(0, status)
        self.assertEqual(1, len(self.audit("RUNTIME_FAILURE_ACKNOWLEDGED")))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["--root", str(self.root), "acknowledge-failures"])

    def test_guided_publishing_off_a_terminal_is_refused_with_the_manual_route(self) -> None:
        status, out, _ = self.run_cli("publication", "publish", "intent-x")
        self.assertEqual(1, status)
        self.assertEqual("PUBLISH_NEEDS_TERMINAL", json.loads(out)["error"]["code"])

    def test_status_says_how_many_items_need_attention(self) -> None:
        self.ready_for_review("T1", "T2")
        status, text, _ = self.run_cli("status", plain=True)
        self.assertEqual(0, status)
        start = f"forgecommand --root {shlex.quote(str(self.root))} "   # (this controller is on a non-default root, so its commands carry it)
        self.assertIn(f"2 items need your attention - run `{start}attention`", text)
        self.assertIn(f"Go through what is waiting for you: {start}attention", text)


class PlainOutputOnARealRootTests(AttentionWorld):
    """The dedicated renderers on the results real commands produce, not only on hand-written examples."""

    def plain(self, *argv: str) -> str:
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main(["--root", str(self.root), *argv])
        self.assertEqual(0, status, out.getvalue() + err.getvalue())
        self.assertNotIn("Result of `forgecommand", out.getvalue(), argv)
        self.assertNotIn("could not be put into words", out.getvalue(), argv)
        return out.getvalue()

    def test_read_commands_speak_in_words(self) -> None:
        self.candidate("T1")
        self.ready_for_review("T2", state="BLOCKED")
        expected = {
            ("tasks",): ("Tasks: 4", "- T1: human approval required - task T1 (risk low)", "1 task is waiting for your decision - run `forgecommand attention`"),
            ("blockers",): ("Blocked or waiting tasks:", "- T2: blocked"),
            ("workers",): ("Slots in use: 0 of", "No worker is running now."),
            ("capabilities",): ("No worker capability has been observed yet.", "forgecommand capabilities --refresh"),
            ("task", "show", "T1"): ("Task T1: human approval required", "Goal: task T1", "forgecommand trace T1"),
            ("trace", "T1"): ("Trace of task T1: human approval required", "- attempt 1: verified", "- review of attempt 1: pass"),
            ("review", "show", "--attempt-id", "attempt-T1"): ("Review of attempt attempt-T1: the reviewer passed the change", "- The change matches the goal."),
            ("machine", "list"): ("Machines: 1", "- local:"),
            ("machine", "show", "--machine-id", "local"): ("Machine local (this controller host)",),
        }
        for argv, fragments in expected.items():
            text = self.plain(*argv)
            for fragment in fragments:
                self.assertIn(fragment, text, (argv, fragment))

    def test_backups_are_described_when_created_and_when_verified(self) -> None:
        created = self.plain("backup")
        self.assertIn("Backup written to:", created)
        path = next(line.split(": ", 1)[1] for line in created.splitlines() if line.startswith("Backup written to:"))
        verified = self.plain("backup", "verify", path)
        self.assertIn(f"Backup verified: {path}", verified)
        self.assertIn("Files checked:", verified)


class AttentionPointerRootTests(unittest.TestCase):
    """The two terminal pointers in the attention text carry --root on a non-default root."""

    ROOT = "/srv/some controller"
    LISTING = {"items": [{"title": "Approve the change", "state": "WAITING", "facts": [], "command": "forgecommand task approve T1"}]}
    WALKED = {"walked": 1, "decisions": [], "refused": [], "remaining": 2}

    def last_line(self, result: dict, root: str | None) -> str:
        text = render.render(("attention",), result, root=root) if root else render.render(("attention",), result)
        return text.rstrip().splitlines()[-1]

    def test_the_listing_pointer_names_the_root_before_attention(self) -> None:
        line = self.last_line(self.LISTING, self.ROOT)
        self.assertIn("Go through them one by one in a terminal: forgecommand --root '/srv/some controller' attention", line)

    def test_the_walk_finished_pointer_names_the_root_before_attention(self) -> None:
        line = self.last_line(self.WALKED, self.ROOT)
        self.assertIn("run `forgecommand --root '/srv/some controller' attention` again", line)

    def test_both_pointers_are_unchanged_on_the_default_root(self) -> None:
        listing, walked = self.last_line(self.LISTING, None), self.last_line(self.WALKED, None)
        self.assertNotIn("--root", listing)
        self.assertNotIn("--root", walked)
        self.assertIn("in a terminal: forgecommand attention", listing)
        self.assertIn("run `forgecommand attention` again", walked)


class PublishingTests(ReceiptFixture):
    """Guided publishing over a real approved publication intent (the Slice 7 fixture) and a registered local bare authority."""

    def setUp(self) -> None:
        super().setUp()
        self.bare = self._registered_local_bare_authority()
        _execution, self.intent = self._approved(remote_url=str(self.bare))
        self.state_dir = Path(self.controller.settings.database).parent
        from forgecommand.intents import IntentService
        self.service = IntentService(self.controller.db, root=self.controller.settings.root, controller_provider=lambda: self.controller)

    def decider(self) -> Decider:
        def submit(intent_type, target, params, *, key=None, precondition=None):
            return cli._submit_local(self.service, self.state_dir, intent_type, target, params, key=key, precondition=precondition)
        return Decider(self.service, submit)

    def integration_sha(self) -> str:
        return self.controller.db.query("SELECT integration_sha FROM environment_publication_intents WHERE intent_id=?", (self.intent,))[0][0]

    def push_it(self) -> None:
        row = self.controller.db.query("SELECT integration_jobs.integration_sha,worktree_path FROM environment_publication_intents JOIN integration_jobs USING(integration_job_id) WHERE intent_id=?", (self.intent,))[0]
        subprocess.run(["git", "-C", str(self.bare), "fetch", "--no-tags", str(row["worktree_path"]), row["integration_sha"]], check=True)
        subprocess.run(["git", "-C", str(self.bare), "update-ref", "refs/heads/manual-release", row["integration_sha"]], check=True)

    def records(self) -> int:
        return self.controller.db.query("SELECT COUNT(*) FROM manual_publication_records")[0][0]

    def test_the_publication_is_listed_with_its_commit_and_the_publish_choice(self) -> None:
        from forgecommand.controller import Controller
        items = [i for i in attention.list_items(Controller.from_root(self.controller_root, read_only=True), service=self.service) if i.kind == attention.PUBLICATION]
        self.assertEqual([self.intent], [i.subject for i in items])
        text = "\n".join(render.attention_item_lines(items[0].to_object()))
        self.assertIn(f"Commit: {self.integration_sha()[:12]}", text)
        self.assertIn("origin refs/heads/manual-release", text)
        self.assertEqual("forgecommand publication publish " + self.intent, items[0].command)
        self.assertEqual(["p"], [c.key for c in items[0].choices])
        row = self.controller.db.query("SELECT t.task_id,t.display_name,t.objective FROM tasks t JOIN environment_publication_intents p ON p.task_id=t.task_id WHERE p.intent_id=?", (self.intent,))[0]
        self.assertEqual(task_names.shown(row["display_name"], row["objective"]), dict(items[0].facts)["Task"])      # (ECO-D-224: the step's name; the id stays in task_id)
        self.assertEqual(row["task_id"], items[0].to_object()["task_id"])

    def test_the_commands_are_shown_and_declining_records_nothing(self) -> None:
        before = (self.records(), len(self.controller.db.query("SELECT * FROM controller_intents")))
        script = Script("n")
        result = attention.guided_publish(self.controller, self.intent, self.decider(), script.seams())
        self.assertEqual("NOT_RECORDED", result["status"])
        self.assertEqual("Nothing was recorded; run this again after publishing.", result["message"])
        self.assertIn("ForgeCommand will not run these commands", script.text)
        self.assertIn("push --porcelain", script.text)
        self.assertIn(f"Commit: {self.integration_sha()}", script.text)
        self.assertEqual("Have you run them? [y/N]", script.asked[0])
        self.assertEqual(before, (self.records(), len(self.controller.db.query("SELECT * FROM controller_intents"))))
        for nothing in (Script(ENTER), Script()):
            self.assertEqual("NOT_RECORDED", attention.guided_publish(self.controller, self.intent, self.decider(), nothing.seams())["status"])
        self.assertEqual(before[0], self.records())

    def test_confirming_attests_and_verifies_with_deterministic_keys_and_a_repeat_is_idempotent(self) -> None:
        self.push_it()
        result = attention.guided_publish(self.controller, self.intent, self.decider(), Script("y").seams())
        self.assertEqual(("VERIFIED", "VERIFIED"), (result["status"], result["receipt_state"]))
        self.assertIn("Verified:", result["message"])
        keys = attention.publication_keys(self.intent, self.integration_sha(), 1)
        recorded = {row["idempotency_key"] for row in self.controller.db.query("SELECT idempotency_key FROM controller_intents")}
        self.assertIn(f"attest:{keys['attest']}", recorded)
        self.assertEqual(keys, attention.publication_keys(self.intent, self.integration_sha(), 1), "derived only from the intent id, the commit and the chain")
        self.assertGreaterEqual(self.intent_chain(), 3)  # the root record, your attestation, and the verification
        before = (self.records(), len(self.controller.db.query("SELECT * FROM controller_intents")))
        again = attention.guided_publish(self.controller, self.intent, self.decider(), Script("y").seams())
        self.assertEqual("ALREADY_VERIFIED", again["status"])
        self.assertEqual(before, (self.records(), len(self.controller.db.query("SELECT * FROM controller_intents"))))
        from forgecommand.controller import Controller
        self.assertEqual([], [i for i in attention.list_items(Controller.from_root(self.controller_root, read_only=True), service=self.service) if i.kind == attention.PUBLICATION])

    def intent_chain(self) -> int:
        return len(self.controller.environment_publication_status(self.intent)["chain_ids"])

    def test_an_unverifiable_remote_is_explained_and_rerunning_verifies_without_attesting_again(self) -> None:
        result = attention.guided_publish(self.controller, self.intent, self.decider(), Script("y").seams())  # nothing was pushed
        self.assertIn(result["status"], {"UNKNOWN", "DIVERGED"})
        self.assertIn("Not verified", result["message"])
        self.assertTrue(any("publication publish" in line for line in result["next"]))
        def attests():
            return len([row for row in self.controller.db.query("SELECT intent_type FROM controller_intents") if row["intent_type"] == "publication.attest"])
        self.assertEqual(1, attests())
        self.push_it()
        script = Script("y")
        final = attention.guided_publish(self.controller, self.intent, self.decider(), script.seams())
        self.assertEqual("VERIFIED", final["status"])
        self.assertEqual(1, attests(), "the attestation is never recorded twice")
        self.assertEqual("Verify it now? [y/N]", script.asked[0])

    def test_publication_status_and_commands_speak_in_words_on_the_real_intent(self) -> None:
        out = io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, main(["--root", str(self.controller_root), "publication", "status", self.intent]))
            self.assertEqual(0, main(["--root", str(self.controller_root), "publication", "commands", self.intent]))
        text = out.getvalue()
        for fragment in (f"Publication {self.intent}: complete locally, not published yet", "Published by ForgeCommand: no", f"Publish it: forgecommand publication publish {self.intent}",
                         "ForgeCommand will not run them; you run them yourself:", "push --porcelain", f"After you have run them: forgecommand publication publish {self.intent}"):
            self.assertIn(fragment, text)
        self.assertNotIn("Result of `forgecommand", text)

    def test_a_recorded_attestation_replays_instead_of_recording_twice(self) -> None:
        self.push_it()
        attention.guided_publish(self.controller, self.intent, self.decider(), Script("y").seams())
        keys = attention.publication_keys(self.intent, self.integration_sha(), 1)
        before = (self.records(), len(self.controller.db.query("SELECT * FROM controller_intents")))
        params = {"attestation": f"Operator confirmed at the terminal that the commands shown for publication {self.intent} (commit {self.integration_sha()[:12]}) were run.",
                  "reason": attention.DEFAULT_REASONS["publish"], "idempotency_key": keys["attest"]}
        principal = local_principal(self.state_dir)
        key = f"attest:{keys['attest']}"[:128]
        replay = self.service.submit(principal, self.service.new_envelope("publication.attest", self.intent, params, idempotency_key=key,
                                                                          precondition_digest=self.service.recorded_precondition(principal, key)))
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(before, (self.records(), len(self.controller.db.query("SELECT * FROM controller_intents"))))

    def test_the_walk_offers_publish_for_the_item_and_declining_there_decides_nothing(self) -> None:
        from forgecommand.controller import Controller
        reader = Controller.from_root(self.controller_root, read_only=True)
        script = Script("p", "n")
        result = attention.walk(lambda: attention.list_items(reader, service=self.service), self.controller, self.decider, script.seams())
        self.assertEqual([False], [d["decided"] for d in result["decisions"]])
        self.assertEqual(1, result["remaining"])


class RendererTests(unittest.TestCase):
    def test_the_attention_listing_and_walk_results_in_words(self) -> None:
        item = AttentionItem(attention.OTHER, "database", "Database needs attention", "BLOCKED", (("What", "The schema does not match."),), (), (), "forgecommand doctor").to_object()
        text = render.render(("attention",), {"count": 1, "items": [item]})
        self.assertIn("1. Database needs attention (blocked)", text)
        self.assertIn("Run: forgecommand doctor", text)
        done = render.render(("attention",), {"walked": 2, "decisions": [{"choice": "Approve", "subject": "T1", "decided": True}], "refused": [], "remaining": 1, "items": []})
        self.assertIn("2 items shown, 1 decided, 0 refused", done)
        self.assertIn("1 item needs your attention - run `forgecommand attention` again", done)


if __name__ == "__main__":
    unittest.main()
