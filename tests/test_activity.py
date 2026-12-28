"""Stage 18a (D-037): the live activity feed of every agent: the sink and store (redaction, caps, sequence rules), the local agent's hook, the JSON and Server-Sent Events routes."""
from __future__ import annotations

import http.client
import json
import os
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import activity
from forgecommand.activity import ActivityError, ActivityGap, ActivitySink, ActivityStore, normalize_event, read_events
from forgecommand.errors import ConductorError
from forgecommand.runtime.acp import ACPCallbackDispatcher, ACPProtocolError
from tests import fast_fixtures
from tests.account_world import SharingWorld

SECRET_ONE = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
SECRET_TWO = "SEEDEDSECRETVALUE7731"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FeedWorld(SharingWorld):
    """A controller database with real tasks, an attempt to attach a feed to, and the authenticated listener."""

    def add_attempt(self, attempt_id: str = "attempt-1", task_id: str = "T1", status: str = "RUNNING") -> str:
        with self.db.transaction() as connection:
            number = connection.execute("SELECT COUNT(*) FROM attempts WHERE task_id=?", (task_id,)).fetchone()[0] + 1
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (attempt_id, task_id, number, "dispatch-" + attempt_id, "a" * 40, "/nowhere", "{}", "v", "p1", "1.0", status))
        return attempt_id

    def everything(self) -> str:
        """Every row of the feed and the audit trail as text, to prove a seeded secret is nowhere."""
        return json.dumps([[dict(row) for row in self.db.query(f"SELECT * FROM {table}")] for table in ("activity_events", "activity_streams", "audit_events")], default=str)


class SinkTests(FeedWorld):
    def test_pieces_of_agent_text_are_joined_into_one_message(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt, "local")
        for piece in ("I will ", "read the ", "file first."):
            sink.message(piece)
        self.assertEqual([], read_events(self.db, attempt), "short pieces wait to be joined")
        sink.command_started("t-1", "python3 -m unittest")
        events = read_events(self.db, attempt)
        self.assertEqual(["message", "command_started"], [item["type"] for item in events])
        self.assertEqual("I will read the file first.", events[0]["body"]["text"])
        self.assertEqual([1, 2], [item["seq"] for item in events])

    def test_a_long_message_is_written_without_waiting_and_flush_writes_the_rest(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt)
        sink.message("word " * 150)
        self.assertEqual(1, len(read_events(self.db, attempt)))
        sink.message("tail")
        sink.flush()
        self.assertEqual("word tail", read_events(self.db, attempt)[-1]["body"]["text"], "the last word of a long run waits for what follows it, so a secret is never cut in the middle")

    def test_every_kind_is_kept_in_its_plain_shape(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt)
        sink.command_started("t-1", "python3 -m unittest discover -s tests -q")
        sink.command_finished("t-1", 0, "d" * 64, 120, False)
        sink.check_result("python3 -m unittest discover -s tests -q", 0, "d" * 64)
        sink.file_changed("/workspace/src/app.py")
        kinds = [(item["type"], item["body"]) for item in read_events(self.db, attempt)]
        self.assertEqual([("command_started", {"command": "python3 -m unittest discover -s tests -q", "command_id": "t-1"}),
                          ("command_finished", {"command_id": "t-1", "exit_code": 0, "output_bytes": 120, "output_sha256": "d" * 64, "truncated": False}),
                          ("check_result", {"command": "python3 -m unittest discover -s tests -q", "exit_code": 0, "output_sha256": "d" * 64}),
                          ("file_changed", {"path": "/workspace/src/app.py"})], kinds)

    def test_a_seeded_secret_is_in_no_message_command_or_path_anywhere(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt)
        sink.message(f"The key is {SECRET_ONE} and api_key={SECRET_TWO} for the call.")
        sink.command_started("t-1", f"curl -H 'Authorization: Bearer {SECRET_ONE}' --data api_key={SECRET_TWO} https://example.test/")
        sink.file_changed(f"/workspace/config/token={SECRET_TWO}.txt")
        sink.flush()
        for text in (self.everything(), json.dumps(read_events(self.db, attempt))):
            self.assertNotIn(SECRET_ONE, text)
            self.assertNotIn(SECRET_TWO, text)

    def test_the_store_redacts_again_what_a_worker_uploaded(self) -> None:
        attempt = self.add_attempt()
        store = ActivityStore(self.db)
        done = store.accept_remote_chunk(attempt, 1, [{"type": "message", "body": {"text": f"token {SECRET_ONE} and password={SECRET_TWO}"}},
                                                      {"type": "file_changed", "body": {"path": f"/workspace/{SECRET_ONE}"}}])
        self.assertEqual((2, 3), (done["accepted"], done["next_seq"]))
        text = self.everything() + json.dumps(store.events(attempt))
        self.assertNotIn(SECRET_ONE, text)
        self.assertNotIn(SECRET_TWO, text)
        self.assertEqual("remote", store.stream_state(attempt)["source"])

    def test_an_event_is_at_most_two_kilobytes_whatever_it_is_given(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt)
        sink.command_started("t" * 500, "é" * 5000)
        sink.file_changed("p/" * 3000)
        for row in self.db.query("SELECT body_json FROM activity_events"):
            self.assertLessEqual(len(row["body_json"].encode("utf-8")), 2048)
        self.assertEqual(2, len(read_events(self.db, attempt)))
        kind, body = normalize_event("message", {"text": "x" * 10_000, "transcript": "never kept", "other": 1})
        self.assertEqual({"text"}, set(body))
        self.assertLessEqual(len(json.dumps(body).encode()), 2048)
        with self.assertRaises(ActivityError):
            normalize_event("transcript", {"text": "x"})

    def test_the_event_count_cap_keeps_one_truncation_marker_and_drops_the_rest(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt)
        with patch.object(activity, "MAX_EVENTS", 5):
            for number in range(9):
                sink.file_changed(f"src/file{number}.py")
        events = read_events(self.db, attempt)
        self.assertEqual(["file_changed"] * 5 + ["truncated"], [item["type"] for item in events])
        self.assertEqual("event limit", events[-1]["body"]["reason"])
        state = ActivityStore(self.db).stream_state(attempt)
        self.assertEqual((True, 6, 9), (state["truncated"], state["event_count"], state["last_seq"]), "later events are counted as seen but not kept")
        sink.file_changed("src/later.py")
        self.assertEqual(6, len(read_events(self.db, attempt)))

    def test_the_size_cap_keeps_one_truncation_marker(self) -> None:
        attempt = self.add_attempt()
        sink = ActivitySink(self.db, attempt)
        with patch.object(activity, "MAX_BYTES", 400):
            for number in range(20):
                sink.message("m" * 120 + str(number))
                sink.flush()
        events = read_events(self.db, attempt, limit=200)
        self.assertEqual(1, [item["type"] for item in events].count("truncated"))
        self.assertEqual("size limit", events[-1]["body"]["reason"])
        self.assertLess(len(events), 6)

    def test_the_real_caps_are_the_contract_numbers(self) -> None:
        self.assertEqual((2048, 5000, 1024 * 1024), (activity.MAX_EVENT_BYTES, activity.MAX_EVENTS, activity.MAX_BYTES))

    def test_recording_never_raises_when_the_attempt_or_database_is_wrong(self) -> None:
        sink = ActivitySink(self.db, "no-such-attempt")
        sink.file_changed("src/a.py")
        sink.message("x " * 450)
        self.assertGreaterEqual(sink.failures, 2)

        class Broken:
            def transaction(self):
                raise RuntimeError("gone")
        broken = ActivitySink(Broken(), "attempt-x")
        broken.command_started("t", "echo hi")
        self.assertEqual(1, broken.failures)

    def test_the_events_go_with_the_attempt(self) -> None:
        attempt = self.add_attempt()
        ActivitySink(self.db, attempt).file_changed("src/a.py")
        self.assertEqual(1, len(read_events(self.db, attempt)))
        with self.db.transaction() as connection:
            connection.execute("DELETE FROM attempts WHERE attempt_id=?", (attempt,))
        self.assertEqual([], read_events(self.db, attempt))
        self.assertIsNone(ActivityStore(self.db).stream_state(attempt))


class RemoteChunkTests(FeedWorld):
    def chunk(self, first: int, count: int, label: str = "f") -> list[dict]:
        return [{"type": "file_changed", "body": {"path": f"src/{label}{first + index}.py"}} for index in range(count)]

    def test_chunks_are_stored_in_order_and_an_exact_replay_changes_nothing(self) -> None:
        attempt = self.add_attempt()
        store = ActivityStore(self.db)
        self.assertEqual({"accepted": 3, "replayed": False, "next_seq": 4, "truncated_dropped": 0}, store.accept_remote_chunk(attempt, 1, self.chunk(1, 3)))
        before = self.everything()
        again = store.accept_remote_chunk(attempt, 1, self.chunk(1, 3))
        self.assertEqual((0, True, 4), (again["accepted"], again["replayed"], again["next_seq"]))
        self.assertEqual(before, self.everything())
        partial = store.accept_remote_chunk(attempt, 2, self.chunk(2, 4))
        self.assertEqual((2, False, 6), (partial["accepted"], partial["replayed"], partial["next_seq"]), "only the part that is new is stored")
        self.assertEqual([1, 2, 3, 4, 5], [item["seq"] for item in store.events(attempt)])

    def test_a_gap_is_refused_with_the_sequence_the_controller_expects(self) -> None:
        attempt = self.add_attempt()
        store = ActivityStore(self.db)
        store.accept_remote_chunk(attempt, 1, self.chunk(1, 2))
        with self.assertRaises(ActivityGap) as caught:
            store.accept_remote_chunk(attempt, 5, self.chunk(5, 1))
        self.assertEqual(3, caught.exception.expected)
        with self.assertRaises(ActivityGap) as first:
            ActivityStore(self.db).accept_remote_chunk(self.add_attempt("attempt-2"), 2, self.chunk(2, 1))
        self.assertEqual(1, first.exception.expected)
        self.assertEqual(2, len(store.events(attempt)))

    def test_malformed_and_oversized_chunks_and_local_attempts_are_refused(self) -> None:
        attempt = self.add_attempt()
        store = ActivityStore(self.db)
        for first, events in ((0, self.chunk(1, 1)), (1, []), (1, self.chunk(1, 65)), (1, [{"type": "unknown_kind", "body": {"reason": "x"}}]), (1, [{"type": "message"}]), (True, self.chunk(1, 1))):
            with self.assertRaises(ActivityError):
                store.accept_remote_chunk(attempt, first, events)
        local = self.add_attempt("attempt-local")
        ActivitySink(self.db, local, "local").file_changed("src/a.py")
        with self.assertRaisesRegex(ActivityError, "recorded by the controller itself"):
            store.accept_remote_chunk(local, 2, self.chunk(2, 1))

    def test_after_the_cap_a_workers_numbers_still_advance(self) -> None:
        attempt = self.add_attempt()
        store = ActivityStore(self.db)
        with patch.object(activity, "MAX_EVENTS", 3):
            store.accept_remote_chunk(attempt, 1, self.chunk(1, 5))
            more = store.accept_remote_chunk(attempt, 6, self.chunk(6, 2))
        self.assertEqual(8, more["next_seq"])
        self.assertEqual(["file_changed", "file_changed", "file_changed", "truncated"], [item["type"] for item in store.events(attempt)])


class DispatcherHookTests(unittest.TestCase):
    class Recorder:
        def __init__(self) -> None:
            self.calls: list[tuple] = []
            self.failures = 0

        def __getattr__(self, name: str):
            if name.startswith("_"):
                raise AttributeError(name)
            return lambda *args: self.calls.append((name, *args))

    class Mediator:
        session_id = "session"
        store = type("Store", (), {"database": None})()
        def __init__(self, kind: str = "required-check") -> None:
            self.kind = kind
        def terminal_command(self, **_kwargs):
            return "terminal", type("Command", (), {"kind": self.kind})()
        def write_text(self, *, path, content, callback_id):
            return {"written": True} if not path.endswith("RESULT.json") else {"written": True, "result_digest": "x"}

    class Executor:
        def start(self, **_kwargs):
            return None
        def result(self, _terminal_id, *, wait=False, timeout_seconds=60):
            return {"exit_code": 0, "termination_reason": None, "output": "all passed", "output_truncated": False}
        def kill(self, *_args, **_kwargs):
            return False

    def dispatcher(self, kind: str = "required-check"):
        recorder = self.Recorder()
        return ACPCallbackDispatcher(mediator=self.Mediator(kind), executor=self.Executor(), runner_id="runner", activity=recorder), recorder

    def test_a_required_check_yields_started_finished_and_check_result_once(self) -> None:
        dispatcher, recorder = self.dispatcher()
        dispatcher.dispatch({"method": "terminal/create", "params": {"command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace"}})
        dispatcher.dispatch({"method": "terminal/output", "params": {"terminalId": "terminal"}})
        dispatcher.dispatch({"method": "terminal/wait_for_exit", "params": {"terminalId": "terminal"}})
        names = [call[0] for call in recorder.calls]
        self.assertEqual(["command_started", "command_finished", "check_result"], names)
        digest = __import__("hashlib").sha256(b"all passed").hexdigest()
        self.assertEqual(("command_finished", "terminal", 0, digest, 10, False), recorder.calls[1])
        self.assertEqual(("check_result", "python3 -m unittest discover -s tests -q", 0, digest), recorder.calls[2])
        self.assertNotIn("all passed", json.dumps(recorder.calls), "the output itself is never passed on")

    def test_other_commands_have_no_check_result(self) -> None:
        dispatcher, recorder = self.dispatcher("git-inspect")
        dispatcher.dispatch({"method": "terminal/create", "params": {"command": "git status --porcelain", "cwd": "/workspace"}})
        dispatcher.dispatch({"method": "terminal/wait_for_exit", "params": {"terminalId": "terminal"}})
        self.assertEqual(["command_started", "command_finished"], [call[0] for call in recorder.calls])

    def test_agent_text_and_file_writes_are_passed_on_but_the_result_packet_is_not(self) -> None:
        dispatcher, recorder = self.dispatcher()
        dispatcher.mediator.store = type("S", (), {"database": None})()
        with patch("forgecommand.runtime.acp.RuntimeRunStore") as store:
            dispatcher.dispatch({"method": "session/update", "params": {"sessionId": "session", "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Reading now."}}}})
            dispatcher.dispatch({"method": "session/update", "params": {"sessionId": "session", "update": {"sessionUpdate": "tool_call", "title": "x"}}})
            self.assertEqual(2, store.return_value.heartbeat.call_count)
        dispatcher.dispatch({"method": "fs/write_text_file", "id": 5, "params": {"sessionId": "session", "path": "/workspace/src/a.py", "content": "x"}})
        dispatcher.dispatch({"method": "fs/write_text_file", "id": 6, "params": {"sessionId": "session", "path": "/workspace/RESULT.json", "content": "{}"}})
        self.assertEqual([("message", "Reading now."), ("file_changed", "/workspace/src/a.py")], recorder.calls)

    def test_a_broken_feed_never_changes_what_the_agent_is_told(self) -> None:
        class Broken:
            failures = 0
            def command_started(self, *args):
                raise RuntimeError("disk full")
            def command_finished(self, *args):
                raise RuntimeError("disk full")
        dispatcher = ACPCallbackDispatcher(mediator=self.Mediator(), executor=self.Executor(), runner_id="runner", activity=Broken())
        created = dispatcher.dispatch({"method": "terminal/create", "params": {"command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace"}})
        waited = dispatcher.dispatch({"method": "terminal/wait_for_exit", "params": {"terminalId": "terminal"}})
        self.assertEqual(({"terminalId": "terminal"}, {"exitCode": 0, "signal": None}), (created, waited))
        self.assertEqual(3, dispatcher.activity.failures, "each of the three notes failed and was counted")

    def test_without_a_feed_nothing_changes(self) -> None:
        dispatcher = ACPCallbackDispatcher(mediator=self.Mediator(), executor=self.Executor(), runner_id="runner")
        self.assertIsNone(dispatcher.activity)
        self.assertEqual({"terminalId": "terminal"}, dispatcher.dispatch({"method": "terminal/create", "params": {"command": "python3 -m unittest discover -s tests -q", "cwd": "/workspace"}}))


class SupervisorConfigTests(unittest.TestCase):
    def test_the_activity_key_is_checked(self) -> None:
        from forgecommand.runtime import acp_supervisor
        import tempfile
        base = {"runner_id": "r", "database": "/x", "token_path": "/t", "control_socket_path": "/c", "prompt": "p", "worktree": "/w", "worker_identity": "w", "model_identity": "m",
                "omp_executable": "/o", "omp_version": "v", "agent_tool_sha256": "a" * 64, "launch_arguments": ["a"], "launch_environment": {}, "task_packet": {}}
        with tempfile.TemporaryDirectory() as directory:
            for feed, good in (({"attempt_id": "a-1", "source": "local"}, True), ({"attempt_id": "a-1", "source": "remote"}, True), ({"attempt_id": "", "source": "local"}, False),
                               ({"attempt_id": "a-1", "source": "elsewhere"}, False), ({"attempt_id": "a-1", "source": "local", "extra": 1}, False), ("x", False)):
                path = Path(directory) / "supervisor.json"
                path.unlink(missing_ok=True)
                fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
                os.write(fd, json.dumps({**base, "activity": feed}).encode())
                os.close(fd)
                if good:
                    self.assertEqual(feed, acp_supervisor._load_config(path)["activity"])
                else:
                    with self.assertRaisesRegex(ACPProtocolError, "activity feed"):
                        acp_supervisor._load_config(path)


class RouteTests(FeedWorld):
    def setUp(self) -> None:
        super().setUp()
        self.attempt = self.add_attempt()
        sink = ActivitySink(self.db, self.attempt)
        for number in range(1, 8):
            sink.file_changed(f"src/f{number}.py")

    def fetch(self, path: str, token: str | None = None, **headers: str):
        return self.get(path, token, **headers)

    def test_the_json_route_pages_and_says_whether_the_step_still_runs(self) -> None:
        status, _h, body = self.fetch(f"/api/v1/attempts/{self.attempt}/activity?limit=3")
        self.assertEqual(200, status)
        self.assertEqual([1, 2, 3], [item["seq"] for item in body["events"]])
        self.assertEqual((3, True, False), (body["next_after"], body["running"], body["truncated"]))
        status, _h, body = self.fetch(f"/api/v1/attempts/{self.attempt}/activity?after=3&limit=100")
        self.assertEqual([4, 5, 6, 7], [item["seq"] for item in body["events"]])
        status, _h, body = self.fetch(f"/api/v1/attempts/{self.attempt}/activity?after=7")
        self.assertEqual(([], 7), (body["events"], body["next_after"]))
        status, _h, body = self.fetch(f"/api/v1/attempts/{self.attempt}/activity?limit=100000")
        self.assertEqual(200, status)
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET status='VERIFIED' WHERE attempt_id=?", (self.attempt,))
        self.assertFalse(self.fetch(f"/api/v1/attempts/{self.attempt}/activity")[2]["running"])

    def test_an_unknown_attempt_and_an_unreadable_one_get_the_same_plain_answer(self) -> None:
        self.set_up_accounts()
        unknown = self.read("alice-phone", "/api/v1/attempts/attempt-nope/activity")
        hidden = self.read("bob-phone", f"/api/v1/attempts/{self.attempt}/activity")
        self.assertEqual(404, unknown[0])
        self.assertEqual(unknown, hidden)
        self.assertEqual(404, self.read("bob-phone", f"/api/v1/attempts/{self.attempt}/activity/stream")[0])
        status, body = self.read("root-phone", f"/api/v1/attempts/{self.attempt}/activity")
        self.assertEqual((200, 7), (status, len(body["events"])), "an administrator sees everything")
        self.assertEqual(401, self.get(f"/api/v1/attempts/{self.attempt}/activity", token="")[0])

    def open_stream(self, token: str, path: str | None = None, **headers: str) -> http.client.HTTPResponse:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        connection.request("GET", path or f"/api/v1/attempts/{self.attempt}/activity/stream", headers={**self.bearer(token), **headers})
        response = connection.getresponse()
        response._connection = connection  # keep it alive for the caller
        return response

    @staticmethod
    def read_stream(response: http.client.HTTPResponse) -> list[dict]:
        found, current = [], {}
        while True:
            line = response.fp.readline()
            if not line:
                break
            text = line.decode("utf-8").rstrip("\n")
            if text == "":
                if current:
                    found.append(current)
                    if current.get("event") == "end":
                        break
                current = {}
            elif text.startswith(":") or text.startswith("retry:"):
                continue
            else:
                name, _, value = text.partition(": ")
                current[name] = value
        return found

    def test_the_stream_sends_typed_events_with_ids_and_ends_cleanly(self) -> None:
        with patch("forgecommand.service.ACTIVITY_STREAM_SECONDS", 1.5), patch("forgecommand.service.ACTIVITY_POLL_SECONDS", 0.1):
            response = self.open_stream(self.phone)
            self.assertEqual(200, response.status)
            self.assertTrue(response.getheader("Content-Type").startswith("text/event-stream"))
            self.assertEqual("no-store", response.getheader("Cache-Control"))
            events = self.read_stream(response)
        self.assertEqual([str(number) for number in range(1, 8)], [item["id"] for item in events[:7]])
        self.assertEqual({"file_changed"}, {item["event"] for item in events[:7]})
        self.assertEqual("src/f1.py", json.loads(events[0]["data"])["body"]["path"])
        self.assertEqual(("end", {"reason": "lifetime", "last": 7}), (events[-1]["event"], json.loads(events[-1]["data"])))

    def test_a_reconnecting_page_resumes_after_its_last_event_id(self) -> None:
        with patch("forgecommand.service.ACTIVITY_STREAM_SECONDS", 1.0), patch("forgecommand.service.ACTIVITY_POLL_SECONDS", 0.1):
            events = self.read_stream(self.open_stream(self.phone, **{"Last-Event-ID": "4"}))
            self.assertEqual(["5", "6", "7"], [item["id"] for item in events if item.get("event") != "end"])
            ActivitySink(self.db, self.attempt).file_changed("src/new.py")
            later = self.read_stream(self.open_stream(self.phone, **{"Last-Event-ID": "7"}))
            self.assertEqual(["8"], [item["id"] for item in later if item.get("event") != "end"])
            by_query = self.read_stream(self.open_stream(self.phone, f"/api/v1/attempts/{self.attempt}/activity/stream?after=6"))
            self.assertEqual(["7", "8"], [item["id"] for item in by_query if item.get("event") != "end"])

    def test_a_finished_attempts_stream_ends_by_itself(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET status='VERIFIED' WHERE attempt_id=?", (self.attempt,))
        with patch("forgecommand.service.ACTIVITY_STREAM_SECONDS", 30.0), patch("forgecommand.service.ACTIVITY_POLL_SECONDS", 0.1), patch("forgecommand.service.ACTIVITY_FINISHED_GRACE_SECONDS", 0.3):
            started = time.monotonic()
            events = self.read_stream(self.open_stream(self.phone, **{"Last-Event-ID": "7"}))
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual("finished", json.loads(events[-1]["data"])["reason"])

    def hold_streams(self, tokens: list[str]) -> list[http.client.HTTPResponse]:
        held = []
        for token in tokens:
            response = self.open_stream(token)
            self.assertEqual(200, response.status)
            held.append(response)
        return held

    def test_a_person_has_at_most_four_streams_and_a_listener_sixteen(self) -> None:
        extra = [self.token_principal(f"viewer-{number}", "human", "read")[0] for number in range(5)]
        # The streams are closed by the test itself; their lifetime only has to outlast opening sixteen of them on a loaded machine (a short lifetime let the
        # first ones end, and free their places, before the overflow was tried).
        with patch("forgecommand.service.ACTIVITY_STREAM_SECONDS", 60.0), patch("forgecommand.service.ACTIVITY_POLL_SECONDS", 0.2):
            first = self.hold_streams([extra[0]] * 4)
            refused = self.open_stream(extra[0])
            self.assertEqual(429, refused.status)
            self.assertIn("four live views", json.loads(refused.read())["message"])
            self.assertEqual(200, self.fetch(f"/api/v1/attempts/{self.attempt}/activity", extra[0])[0], "the JSON route is not a stream")
            more = self.hold_streams([extra[1]] * 4 + [extra[2]] * 4 + [extra[3]] * 4)
            overflow = self.open_stream(extra[4])
            self.assertEqual(503, overflow.status)
            self.assertIn("Too many live views", json.loads(overflow.read())["message"])
            self.assertEqual(200, self.fetch("/api/v1/tasks", extra[4])[0], "ordinary requests still have their own slots")
            for response in first + more:
                response._connection.close()
                response.close()
            deadline, status = time.monotonic() + 10, None
            while time.monotonic() < deadline:       # (the server frees a place when it notices the closed connection: poll for it instead of guessing how long that takes)
                reopened = self.open_stream(extra[4])
                status = reopened.status
                if status == 200:
                    break
                reopened.read()
                time.sleep(0.1)
            self.assertEqual(200, status, "closed streams free their places")

    def test_a_stream_ends_when_the_readers_access_goes_away(self) -> None:
        self.set_up_accounts()
        self.name_first_owner("alice-phone", "example/forgecommand")
        with self.db.transaction() as connection:
            connection.execute("UPDATE attempts SET status='RUNNING' WHERE attempt_id=?", (self.attempt,))
        with patch("forgecommand.service.ACTIVITY_STREAM_SECONDS", 8.0), patch("forgecommand.service.ACTIVITY_POLL_SECONDS", 0.1), patch("forgecommand.service.ACTIVITY_RECHECK_SECONDS", 0.3):
            response = self.open_stream(self.people["root-phone"])
            self.assertEqual(200, response.status)
            self.accounts.set_state("Root", "disabled", actor="test")
            events = self.read_stream(response)
        self.assertEqual("closed", json.loads(events[-1]["data"])["reason"])


if __name__ == "__main__":
    unittest.main()
