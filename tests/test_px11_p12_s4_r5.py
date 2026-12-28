"""P12-S4-R5 (ECO-D-167): the guard check and the opt-in grant's commit are ordered against guard reports by one per-machine "guard order" lock.

Design note: forgecommand-temp/results/px11/p12-s4-r5-design.md.  ``ProjectCache.remember_space_report`` holds ``guard_order(machine)`` while it replaces the report; the grant in
``_x_optin`` holds it across [read the latest report -> refuse if guard-off -> write and commit].  A guard-off report therefore lands before the check (the grant is refused, nothing
is written) or after the commit (the ordinary order; ``wire`` withholds the grant while guard-off).  There is no compensating revoke.  A revoke never takes the lock.

The races are deterministic: threads, ``threading.Event`` barriers and an instrumented lock that signals just before it blocks; no sleeps.
"""

from __future__ import annotations

import sqlite3
import threading
import unittest
from typing import Any, Callable
from unittest import mock

from forgecommand.process_group_optin import GRANTED, ProcessGroupOptIns
from forgecommand.project_cache import ProjectCache
from tests.test_px11_r9_process_group_optin import GUARD_OFF, MACHINE, REVOKE, SET, OptInWorld, fallback
from tests.test_px11_r9_process_group_optin import setUpModule  # noqa: F401  (the module-level scratch-database setup)

WAIT = 10  # an upper bound for a barrier that should open at once; a hang fails the test instead of the run


class _Watched:
    """A threading.Lock that records which thread is about to block on it (set just before ``acquire`` waits)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.waiting: dict[str, threading.Event] = {}
        self.taken = 0

    def expect(self, name: str) -> threading.Event:
        """``name`` is "report" (the test's report thread) or "grant" (any other thread but the main one: the intent may run on a server thread)."""
        self.waiting[name] = threading.Event()
        return self.waiting[name]

    def acquire(self, *args: Any, **kwargs: Any) -> bool:
        event = self.waiting.get(_role())
        if event is not None:
            event.set()
        got = self._lock.acquire(*args, **kwargs)
        if got:
            self.taken += 1
        return got

    def release(self) -> None:
        self._lock.release()

    def locked(self) -> bool:
        return self._lock.locked()

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, *exc: Any) -> None:
        self.release()


def _role() -> str:
    thread = threading.current_thread()
    return "report" if thread.name == "report" else "main" if thread is threading.main_thread() else "grant"


class _Run(threading.Thread):
    def __init__(self, name: str, work: Callable[[], Any]) -> None:
        super().__init__(name=name, daemon=True)
        self.work, self.result, self.error = work, None, None

    def run(self) -> None:
        try:
            self.result = self.work()
        except BaseException as exc:  # noqa: BLE001 - surfaced by the test
            self.error = exc

    def finish(self, test: unittest.TestCase) -> Any:
        self.join(WAIT)
        test.assertFalse(self.is_alive(), f"{self.name} did not finish")
        if self.error is not None:
            raise self.error
        return self.result


class GuardOrderWorld(OptInWorld):
    def setUp(self) -> None:
        super().setUp()
        self.watched = _Watched()
        self.assertTrue(hasattr(self.cache, "_guard_order"), "ProjectCache keeps the per-machine guard order locks")
        self.cache._guard_order[MACHINE] = self.watched

    def granted_rows(self) -> list:
        return self.db.query("SELECT audit_id FROM audit_events WHERE event_type=?", (GRANTED,))

    def grant_carried(self, answer: dict | None) -> bool:
        return answer is not None and answer.get("state") == "granted"

    def next_carried(self) -> bool:
        return self.grant_carried(self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"])

    # ---- the races
    def race_report_wins(self) -> dict:
        """The guard-off report holds the guard order lock (it has replaced the report) while the grant waits for it."""
        self.report(fallback("no_job_cgroup"))  # guard on
        before = len(self.granted_rows())
        real = ProjectCache._keep_space_report
        inside, go = threading.Event(), threading.Event()

        def keep(cache: ProjectCache, machine_id: str, value: Any) -> None:
            real(cache, machine_id, value)
            if threading.current_thread().name == "report":
                inside.set()
                go.wait(WAIT)

        with mock.patch.object(ProjectCache, "_keep_space_report", keep):
            report = _Run("report", lambda: self.report(GUARD_OFF))
            report.start()
            self.assertTrue(inside.wait(WAIT), "the guard-off report holds the lock")
            waiting = self.watched.expect("grant")
            grant = _Run("grant", lambda: self.change("alex-phone", SET, MACHINE, {}))
            grant.start()
            self.assertTrue(waiting.wait(WAIT), "the grant waits for the guard order lock")
            go.set()
            reply = report.finish(self)
            status, body = grant.finish(self)
        after_on = self.report(fallback("no_job_cgroup"))["process_group_optin"]  # a later guard-on report
        return {"status": status, "outcome": body.get("outcome"), "state": self.optins.state(MACHINE)["state"], "new_grant_rows": len(self.granted_rows()) - before,
                "guard_off_reply_carried": self.grant_carried(reply["process_group_optin"]), "guard_on_reply_carried": self.grant_carried(after_on),
                "next_answer_carried": self.next_carried()}

    def race_grant_wins(self) -> dict:
        """The grant holds the guard order lock (its check passed, guard on) when the guard-off report arrives: the report waits until the commit."""
        if self.optins.state(MACHINE)["state"] == "granted":
            self.optins.change(MACHINE, grant=False, by="test", reason="reset between attempts")  # (directly: the action endpoint is rate limited per person)
        self.report(fallback("no_job_cgroup"))  # guard on
        before = len(self.granted_rows())
        real = ProcessGroupOptIns.change
        inside, go = threading.Event(), threading.Event()
        seen: dict = {}

        def change(optins: ProcessGroupOptIns, machine_id: str, **kwargs: Any) -> dict:
            if kwargs.get("grant") and _role() != "report":
                inside.set()
                go.wait(WAIT)
            return real(optins, machine_id, **kwargs)

        with mock.patch.object(ProcessGroupOptIns, "change", change):
            grant = _Run("grant", lambda: self.change("alex-phone", SET, MACHINE, {}))
            grant.start()
            self.assertTrue(inside.wait(WAIT), "the grant passed its check and holds the lock")
            waiting = self.watched.expect("report")
            report = _Run("report", lambda: self.report(GUARD_OFF))
            report.start()
            self.assertTrue(waiting.wait(WAIT), "the guard-off report waits for the guard order lock")
            seen["report_still_guard_on"] = self.cache.space_report(MACHINE).get("words") != GUARD_OFF["words"]
            go.set()
            status, body = grant.finish(self)
            reply = report.finish(self)
        seen.update({"status": status, "outcome": body.get("outcome"), "state": self.optins.state(MACHINE)["state"], "new_grant_rows": len(self.granted_rows()) - before,
                     "guard_off_reply_carried": self.grant_carried(reply["process_group_optin"]), "next_answer_while_off_carried": self.next_carried()})
        seen["guard_on_reply_carried"] = self.grant_carried(self.report(fallback("no_job_cgroup"))["process_group_optin"])
        seen["next_answer_after_on_carried"] = self.next_carried()
        return seen

    def assert_report_wins(self, seen: dict) -> None:
        self.assertEqual(422, seen["status"], seen)
        self.assertNotEqual("SUCCEEDED", seen["outcome"], seen)
        self.assertNotEqual("granted", seen["state"], seen)
        self.assertEqual(0, seen["new_grant_rows"], "no grant was committed")
        self.assertFalse(seen["guard_off_reply_carried"] or seen["guard_on_reply_carried"] or seen["next_answer_carried"], seen)

    def assert_grant_wins(self, seen: dict) -> None:
        self.assertTrue(seen["report_still_guard_on"], "the guard-off report was not remembered before the commit")
        self.assertEqual(("SUCCEEDED", "granted", 1), (seen["outcome"], seen["state"], seen["new_grant_rows"]), seen)
        self.assertFalse(seen["guard_off_reply_carried"], "the reply to the guard-off report carries no grant")
        self.assertFalse(seen["next_answer_while_off_carried"], "nor /worker/next while guard-off")
        self.assertTrue(seen["guard_on_reply_carried"] and seen["next_answer_after_on_carried"], "the grant committed before guard-off is sent after guard-on (ordinary order)")


class GuardOrderTests(GuardOrderWorld):
    def test_a_commit_failure_while_a_guard_off_report_races_leaves_no_grant(self) -> None:
        """Sol PX11-W3P12-R4, adapted: the grant's COMMIT raises while a guard-off report waits for the lock.  Nothing is granted and nothing is compensated."""
        self.report(fallback("no_job_cgroup"))
        real_connect, real_change, real_remember = self.db.connect, ProcessGroupOptIns.change, ProjectCache.remember_space_report
        state: dict = {"failing": False, "raised": 0}
        waiting = self.watched.expect("report")
        ready, go = threading.Event(), threading.Event()

        def remember(cache: ProjectCache, machine_id: str, raw: Any) -> bool:
            if threading.current_thread().name == "report":  # its database work is done; it pauses just before it takes the guard order lock
                ready.set()
                go.wait(WAIT)
            return real_remember(cache, machine_id, raw)

        report = _Run("report", lambda: self.report(GUARD_OFF))

        class FailingCommit:
            def __init__(self, connection: sqlite3.Connection) -> None:
                self._connection = connection

            def __getattr__(self, name: str) -> Any:
                return getattr(self._connection, name)

            def commit(self) -> None:
                go.set()
                assert waiting.wait(WAIT), "the guard-off report waits for the lock during the grant's commit"
                state["raised"] += 1
                raise sqlite3.OperationalError("disk I/O error (injected at the grant's commit)")

        def connect(*args: Any, **kwargs: Any) -> Any:
            connection = real_connect(*args, **kwargs)
            return FailingCommit(connection) if state["failing"] and _role() != "report" else connection

        def change(optins: ProcessGroupOptIns, machine_id: str, **kwargs: Any) -> dict:
            state["failing"] = bool(kwargs.get("grant"))
            try:
                return real_change(optins, machine_id, **kwargs)
            finally:
                state["failing"] = False

        with mock.patch.object(ProjectCache, "remember_space_report", remember):
            report.start()
            self.assertTrue(ready.wait(WAIT), "the guard-off report is on its way")
            with mock.patch.object(self.db, "connect", connect), mock.patch.object(ProcessGroupOptIns, "change", change):
                status, body = self.change("alex-phone", SET, MACHINE, {})
            go.set()
        reply = report.finish(self)
        self.assertEqual(1, state["raised"], "the commit failure was injected")
        later = self.report(fallback("no_job_cgroup"))["process_group_optin"]
        seen = {"status": status, "outcome": body.get("outcome"), "state": self.optins.state(MACHINE)["state"], "grant_rows": len(self.granted_rows()),
                "replies_carried": [self.grant_carried(reply["process_group_optin"]), self.grant_carried(later), self.next_carried()]}
        print(f"EVIDENCE commit_failure action_status={status} outcome={seen['outcome']} optin_state_after={seen['state']} grant_rows={seen['grant_rows']} "
              f"answers_carried_grant={seen['replies_carried']}")
        self.assertNotEqual("SUCCEEDED", seen["outcome"], body)
        self.assertNotEqual("granted", seen["state"])
        self.assertEqual(0, seen["grant_rows"], "the failed commit left no grant row")
        self.assertEqual([False, False, False], seen["replies_carried"], "no answer carries a grant: the guard-off reply, the later guard-on reply, /worker/next")

    def test_race_report_wins_refuses_with_no_committed_grant(self) -> None:
        seen = self.race_report_wins()
        print(f"EVIDENCE report_wins action_status={seen['status']} outcome={seen['outcome']} optin_state_after={seen['state']} grant_rows={seen['new_grant_rows']} "
              f"next_answer_carried_grant={seen['next_answer_carried']} guard_on_reply_carried_grant={seen['guard_on_reply_carried']}")
        self.assert_report_wins(seen)

    def test_race_grant_wins_report_waits_for_the_commit_and_the_grant_is_sent_after_guard_on(self) -> None:
        seen = self.race_grant_wins()
        print(f"EVIDENCE grant_wins action_status={seen['status']} outcome={seen['outcome']} optin_state_after={seen['state']} "
              f"guard_off_reply_carried_grant={seen['guard_off_reply_carried']} after_guard_on_carried_grant={seen['guard_on_reply_carried']}")
        self.assert_grant_wins(seen)

    def test_revoke_while_guard_off_does_not_take_the_guard_order_lock_and_is_sent(self) -> None:
        self.report(fallback("no_job_cgroup"))
        self.must("alex-phone", SET, MACHINE, {})
        self.report(GUARD_OFF)
        taken = self.watched.taken
        with self.watched:  # someone holds the guard order lock: a revoke must not wait for it
            revoke = _Run("revoke", lambda: self.change("alex-phone", REVOKE, MACHINE, {}))
            revoke.start()
            status, body = revoke.finish(self)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(taken + 1, self.watched.taken, "only the test took the lock; the revoke did not")
        self.assertEqual("revoked", self.optins.state(MACHINE)["state"])
        self.assertEqual("revoked", self.report(GUARD_OFF)["process_group_optin"]["state"], "the revoke is sent while guard-off")
        self.assertEqual("revoked", self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"]["state"])

    def test_an_earlier_grant_is_not_sent_while_guard_off(self) -> None:
        self.report(fallback("no_job_cgroup"))
        self.must("alex-phone", SET, MACHINE, {})
        self.assertFalse(self.grant_carried(self.report(GUARD_OFF)["process_group_optin"]))
        self.assertFalse(self.next_carried())
        status, body = self.change("alex-phone", SET, MACHINE, {})  # the action endpoint, directly: already granted, and guard-off
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(1, len(self.granted_rows()))

    def test_a_grant_while_guard_off_is_refused_and_writes_nothing(self) -> None:
        self.report(GUARD_OFF)
        status, body = self.change("alex-phone", SET, MACHINE, {})
        self.assertEqual(422, status, body)
        self.assertEqual([], self.granted_rows())

    def test_the_lock_is_per_machine_and_a_report_never_touches_the_database_under_it(self) -> None:
        self.assertIsNot(self.cache.guard_order(MACHINE), self.cache.guard_order("other-machine"))
        self.assertIs(self.cache.guard_order("other-machine"), self.cache.guard_order("other-machine"))
        with mock.patch.object(self.db, "connect", side_effect=AssertionError("no database under the guard order lock")), mock.patch.object(
            self.db, "transaction", side_effect=AssertionError("no database under the guard order lock")
        ):
            self.assertTrue(self.cache.remember_space_report(MACHINE, GUARD_OFF))


class GuardOrderRepeatTests(GuardOrderWorld):
    def test_race_report_wins_twenty_times(self) -> None:
        ran = 0
        for attempt in range(20):
            with self.subTest(attempt=attempt):
                self.assert_report_wins(self.race_report_wins())
                ran += 1
        print(f"RACE report_wins ran={ran}/20")
        self.assertEqual(20, ran)
        self.assertEqual([], self.granted_rows(), "no grant was ever committed")

    def test_race_grant_wins_twenty_times(self) -> None:
        ran = 0
        for attempt in range(20):
            with self.subTest(attempt=attempt):
                self.assert_grant_wins(self.race_grant_wins())
                ran += 1
        print(f"RACE grant_wins ran={ran}/20")
        self.assertEqual(20, ran)
        self.assertEqual(20, len(self.granted_rows()), "each grant committed once; none was compensated")


if __name__ == "__main__":
    unittest.main()
