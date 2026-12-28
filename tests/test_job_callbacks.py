"""FC-28 (D-084): the job-completion callback (job contract v1, addendum 1).

* the deployment opt-in at the command line (``principal callback enable|rotate|disable|show``) and the deployment setting ``jobs.callback_plain_http``;
* the refusals of a ``callback_url`` at ``job.submit`` (one test each), the idempotency of the URL, and that the URL is never returned or audited;
* the detection (``job.finished`` once, ``job.needs_human`` per entry and capped, nothing for BLOCKED, a job that starts in NEEDS_HUMAN, a bounded sweep, and a job that detection never changes);
* the delivery (the schedule on a fake clock, redirects, refused addresses and hosts, a restart, the signatures during a rotation overlap, a slow receiver that cannot block the loop).

Everything runs against a throwaway controller; the network is a fake that records what it was asked to send.  Nothing here touches a live root.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
import unittest
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable
from unittest import mock

import jsonschema

from forgecommand import external_jobs, job_callbacks as jc, key_store
from forgecommand import https_client as http
from forgecommand.errors import ConductorError
from forgecommand.settings_store import CALLBACK_HTTP, DEFAULTS, SettingsStore
from tests import fast_fixtures
from tests.test_external_jobs import JobWorld
from tests.test_settings_cli import SettingsCliWorld

HOST = "receiver.example.test"
URL = f"https://{HOST}/hooks/forge?token=query-secret-1234"
ACTOR = "local:uid:1000"
STATUS_SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "job-status-v1.schema.json").read_text(encoding="utf-8"))
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def stop_between_record_and_start(test: unittest.TestCase, begin: Callable[[], Any], stop: Callable[[], Any], owner: object, lock_name: str, name: str) -> Any:
    """STATE-TEARDOWN repair: ``begin`` records a thread named ``name`` and starts it; ``stop`` is called while that ``start()`` is held back.  When the record and the start are not one step under
    ``lock`` (the defect), ``stop`` runs in the window and meets a thread that is recorded but not started (``RuntimeError: cannot join thread before it is started``).  When they are, the lock is held
    across the start, so ``stop`` waits for it and joins a started thread.  ``lock_name`` names ``owner``'s lock.  Returns what ``stop`` returned."""
    lock = vars(owner)[lock_name]
    real_start = threading.Thread.start
    recorded, go = threading.Event(), threading.Event()
    held: list[threading.Thread] = []

    def gated(thread: threading.Thread) -> None:
        if thread.name == name and not held:
            held.append(thread)
            recorded.set()
            go.wait(10)
        real_start(thread)

    outcome: dict[str, Any] = {}

    def capture(key: str, call: Callable[[], Any]) -> None:
        try:
            outcome[key] = call()
        except BaseException as exc:  # noqa: BLE001 - reported by the test below
            outcome[key + ":error"] = exc

    with mock.patch.object(threading.Thread, "start", gated):
        starter = threading.Thread(target=capture, args=("begin", begin), name="test-starter", daemon=True)
        starter.start()
        test.assertTrue(recorded.wait(10), f"no thread named {name} was started, so the test proved nothing")
        try:
            if lock.acquire(blocking=False):      # (the record was made and the lock let go before the start: stop() runs in the window)
                lock.release()
                stop_result = stop()
            else:                                 # (the lock is held across the start: stop() waits for it)
                stopper = threading.Thread(target=capture, args=("stop", stop), name="test-stopper", daemon=True)
                stopper.start()
                go.set()
                stopper.join(10)
                test.assertFalse(stopper.is_alive())
                if "stop:error" in outcome:
                    raise outcome["stop:error"]
                stop_result = outcome["stop"]
        finally:
            go.set()
            starter.join(10)
    test.assertNotIn("begin:error", outcome)
    test.assertFalse(held[0].is_alive(), "stop() returned while the thread it should have waited for was running")
    return stop_result


class CallbackWorld(JobWorld):
    """A controller whose network is a fake: ``sent`` holds every request it was asked to make, ``answers`` the statuses (or failures) it should give, in order."""

    def setUp(self) -> None:
        super().setUp()
        self.sent: list[dict] = []
        self.answers: list = []
        self.addresses: dict[str, list[str]] = {}
        self.plain_http = False
        self.rig()

    def rig(self) -> jc.JobCallbacks:
        """(Re)attach the fakes to the callbacks of the current ``ExternalJobs`` (a test that rebuilds the service calls this again)."""
        self.callbacks = self.service.external_jobs.callbacks
        self.callbacks._send = self.fake_send
        self.callbacks._resolver = lambda host, port, timeout: self.addresses.get(host, ["203.0.113.7"])
        self.callbacks._plain_http = lambda: self.plain_http
        self.callbacks._context = object()
        self.callbacks._monotonic = lambda: 0.0      # (the time budget of a sweep is tested on its own)
        return self.callbacks

    def fake_send(self, url, **kwargs):
        self.sent.append({"url": url, **kwargs})
        answer = self.answers.pop(0) if self.answers else 204
        if isinstance(answer, BaseException):
            raise answer
        if callable(answer):
            return answer()
        return http.Response(answer)

    # ---- the opt-in
    def enable(self, hosts=(HOST,), allow_http=False, principal="example-automation") -> dict:
        return self.callbacks.enable(principal, list(hosts), allow_http=allow_http, actor=ACTOR)

    def callback_job(self, url: str = URL, **over) -> str:
        return self.job(callback_url=url, **over)

    def row(self, sql: str, *args):
        return [dict(item) for item in self.db.query(sql, args)]

    def deliveries(self, job_id: str | None = None) -> list[dict]:
        return self.row("SELECT * FROM job_callback_deliveries" + (" WHERE job_id=?" if job_id else "") + " ORDER BY created_at, rowid", *((job_id,) if job_id else ()))

    def detect(self) -> int:
        self.clock.advance(seconds=6)
        return self.service.external_jobs.sweep_callbacks()

    def pump(self) -> int:
        return self.callbacks.pump(wait=True)

    def due(self, seconds: int = 400) -> None:
        self.clock.advance(seconds=seconds)

    def body_of(self, delivery: dict) -> dict:
        return json.loads(delivery["body"])


# ====================================================================================================== R1, R2: the opt-in
class RegistrationTests(CallbackWorld):
    def test_enable_prints_a_32_byte_lower_case_hex_secret_once_and_stores_it_only_sealed(self) -> None:
        shown = self.enable()
        self.assertRegex(shown["secret"], HEX64)
        self.assertEqual(shown["secret_id"], self.row("SELECT secret_id FROM job_callback_secrets")[0]["secret_id"])
        stored = self.row("SELECT * FROM job_callback_secrets")[0]
        self.assertNotIn(shown["secret"], json.dumps(stored))
        self.assertEqual({"enc_version", "nonce_hex", "ciphertext_hex", "tag_hex"}, set(json.loads(stored["sealed_json"])))
        key = self.callbacks._controller_key(create=False)
        self.assertEqual(shown["secret"], key_store.unseal(key, "job-callback:example-automation", shown["secret_id"], json.loads(stored["sealed_json"])))
        with self.assertRaises(key_store.KeyUnavailable):
            key_store.unseal(b"\x01" * 32, "job-callback:example-automation", shown["secret_id"], json.loads(stored["sealed_json"]))      # not recoverable without the controller key
        with self.assertRaises(key_store.KeyUnavailable):
            key_store.unseal(key, "job-callback:other-automation", shown["secret_id"], json.loads(stored["sealed_json"]))                  # nor moved to another principal

    def test_the_secret_is_nowhere_in_the_database_file_the_audit_the_show_or_the_job_reads(self) -> None:
        shown = self.enable()
        secret = shown["secret"]
        job_id = self.callback_job()
        self.detect()
        self.finish(job_id)
        self.detect()
        self.pump()
        everything = json.dumps(self.show()) + json.dumps(self.status(job_id)) + json.dumps(self.result(job_id)) + json.dumps(self.row("SELECT * FROM audit_events"), default=str)
        self.assertNotIn(secret, everything)
        for path in Path(self.db.path).parent.glob("controller.sqlite3*"):
            self.assertNotIn(secret.encode(), path.read_bytes(), path.name)

    def test_every_stored_secret_is_a_sealed_object_and_no_plain_secret_is_in_a_full_dump(self) -> None:
        first = self.enable()
        second = self.callbacks.rotate("example-automation", actor=ACTOR)
        with self.db.transaction(immediate=False) as connection:
            dump = "\n".join(connection.iterdump())
        for shown in (first, second):
            self.assertNotIn(shown["secret"], dump)
        stored = self.row("SELECT sealed_json FROM job_callback_secrets")
        self.assertEqual(2, len(stored))
        for item in stored:
            sealed = json.loads(item["sealed_json"])
            self.assertEqual({"enc_version", "nonce_hex", "ciphertext_hex", "tag_hex"}, set(sealed))
            self.assertNotRegex(item["sealed_json"], r"[0-9a-f]{64}.*[0-9a-f]{64}.*[0-9a-f]{64}.*[0-9a-f]{64}")      # (nonce, ciphertext and tag only: the plain secret is not a field)
            self.assertNotIn(first["secret"], item["sealed_json"])

    def show(self, principal="example-automation") -> dict:
        return self.callbacks.show(principal, actor=ACTOR)

    def test_every_command_is_audited_with_the_actor_and_never_with_a_secret(self) -> None:
        shown = self.enable(allow_http=True)
        rotated = self.callbacks.rotate("example-automation", overlap="2h", actor=ACTOR)
        self.show()
        self.callbacks.disable("example-automation", actor=ACTOR)
        rows = self.row("SELECT actor,event_type,details_json FROM audit_events WHERE event_type LIKE 'JOB_CALLBACK_%' ORDER BY audit_id")
        self.assertEqual(["JOB_CALLBACK_ENABLED", "JOB_CALLBACK_ROTATED", "JOB_CALLBACK_SHOWN", "JOB_CALLBACK_DISABLED"], [row["event_type"] for row in rows])
        self.assertEqual({ACTOR}, {row["actor"] for row in rows})
        for row in rows:
            self.assertNotIn(shown["secret"], row["details_json"])
            self.assertNotIn(rotated["secret"], row["details_json"])
        self.assertEqual({"principal_id": "example-automation", "hosts": [HOST], "allow_http": True, "secret_id": shown["secret_id"]}, json.loads(rows[0]["details_json"]))

    def test_a_principal_that_is_not_an_automation_principal_is_refused(self) -> None:
        for principal in ("phone", "no-such-principal"):
            with self.subTest(principal=principal), self.assertRaises(jc.CallbackRefused) as caught:
                self.enable(principal=principal)
            self.assertIn("Nothing was changed.", str(caught.exception))
        self.assertEqual([], self.row("SELECT * FROM job_callback_registrations"))

    def test_one_to_five_hosts_only_and_only_host_names(self) -> None:
        self.assertEqual(["a.example.test", "b.example.test"], jc.checked_hosts(["B.example.test", "a.example.test", "a.example.test"]))
        self.assertEqual(["127.0.0.1"], jc.checked_hosts("127.0.0.1"))
        too_many = [f"h{number}.example.test" for number in range(6)]
        for bad in ([], too_many, ["https://example.test"], ["example.test:8443"], ["example.test/path"], ["*.example.test"], [""], [5], None, ["exa mple.test"], ["1.2.3"]):
            with self.subTest(hosts=bad), self.assertRaises(jc.CallbackRefused):
                jc.checked_hosts(bad)
        self.assertEqual(5, len(jc.checked_hosts(too_many[:5])))

    def test_enable_twice_is_refused_and_enable_after_disable_makes_a_new_secret(self) -> None:
        first = self.enable()
        with self.assertRaises(jc.CallbackRefused) as caught:
            self.enable()
        self.assertIn("rotate", str(caught.exception))
        self.callbacks.disable("example-automation", actor=ACTOR)
        second = self.enable(hosts=["other.example.test"])
        self.assertNotEqual(first["secret"], second["secret"])
        self.assertEqual(["other.example.test"], self.callbacks.registration("example-automation")["hosts"])

    def test_rotate_overlap_defaults_to_24_hours_is_at_most_7_days_and_two_secrets_are_then_in_force(self) -> None:
        first = self.enable()
        second = self.callbacks.rotate("example-automation", actor=ACTOR)
        self.assertEqual(24 * 3600, second["overlap_seconds"])
        active = self.callbacks._active_secrets("example-automation")
        self.assertEqual([second["secret_id"], first["secret_id"]], [item["secret_id"] for item in active])
        self.assertIsNone(active[0]["expires_at"])
        self.assertIsNotNone(active[1]["expires_at"])
        for value, seconds in (("7d", 7 * 86400), ("90s", 90), ("12h", 43200), (None, 86400)):
            self.assertEqual(seconds, jc.overlap_seconds(value))
        for bad in ("8d", "169h", "soon", "-1", "1w"):
            with self.subTest(overlap=bad), self.assertRaises(jc.CallbackRefused):
                jc.overlap_seconds(bad)
        self.due(24 * 3600 + 1)
        self.assertEqual([second["secret_id"]], [item["secret_id"] for item in self.callbacks._active_secrets("example-automation")])

    def test_a_third_rotation_inside_the_overlap_is_allowed_and_a_fourth_is_refused(self) -> None:
        self.enable()
        self.callbacks.rotate("example-automation", actor=ACTOR)
        self.callbacks.rotate("example-automation", actor=ACTOR)
        with self.assertRaises(jc.CallbackRefused):
            self.callbacks.rotate("example-automation", actor=ACTOR)
        self.assertEqual(3, len(self.callbacks._active_secrets("example-automation")))

    def test_disable_retires_every_secret_wipes_it_and_ends_pending_deliveries_refused(self) -> None:
        self.enable()
        self.callbacks.rotate("example-automation", actor=ACTOR)
        job_id = self.callback_job()
        self.detect()
        self.finish(job_id)
        self.detect()
        self.assertEqual("pending", self.deliveries(job_id)[0]["state"])
        done = self.callbacks.disable("example-automation", actor=ACTOR)
        self.assertEqual((2, 1), (done["secrets_retired"], done["deliveries_refused"]))
        self.assertEqual([None, None], [row["sealed_json"] for row in self.row("SELECT sealed_json FROM job_callback_secrets")])
        delivery = self.deliveries(job_id)[0]
        self.assertEqual(("refused", "registration_retired"), (delivery["state"], delivery["last_error"]))
        self.assertEqual(0, self.pump())
        self.assertEqual([], self.sent)

    def test_show_lists_hosts_http_and_secret_ids_and_times_and_never_a_secret(self) -> None:
        shown = self.enable(hosts=["b.example.test", HOST], allow_http=True)
        rotated = self.callbacks.rotate("example-automation", overlap="1h", actor=ACTOR)
        view = self.show()
        self.assertEqual((True, ["b.example.test", HOST], True), (view["enabled"], view["hosts"], view["allow_http"]))
        self.assertFalse(view["plain_http_in_effect"])
        self.assertEqual({shown["secret_id"], rotated["secret_id"]}, {item["secret_id"] for item in view["secrets"]})
        self.assertTrue(all({"secret_id", "created_at", "expires_at"} == set(item) for item in view["secrets"]))
        self.assertNotIn(shown["secret"], json.dumps(view))
        self.assertNotIn(rotated["secret"], json.dumps(view))
        self.assertEqual({"principal_id", "enabled", "state"}, {"principal_id", "enabled", "state"} & set(self.show("other-automation")))
        self.assertFalse(self.show("other-automation")["enabled"])

    def test_the_http_setting_is_off_by_default_and_enable_http_alone_does_not_turn_it_on(self) -> None:
        self.assertEqual("off", DEFAULTS[CALLBACK_HTTP])
        self.assertFalse(SettingsStore(self.db).current().callback_plain_http)
        shown = self.enable(allow_http=True)
        self.assertTrue(shown["allow_http"] and not shown["plain_http_in_effect"])
        self.assertIn("not in effect", shown["note"])


# ====================================================================================================== R2: the setting
def settings_module_words() -> str:
    from forgecommand import settings_store as module
    return " ".join(module.SETTING_WORDS) + " " + CALLBACK_HTTP


class SettingTests(SettingsCliWorld):
    def test_the_setting_is_off_by_default_validated_and_survives_export_and_import(self) -> None:
        store = self.store()
        self.assertFalse(store.current().callback_plain_http)
        self.assertEqual("jobs.callback_plain_http", CALLBACK_HTTP)
        for bad in ("yes", True, 1, None, "maybe", ""):
            with self.subTest(value=bad), self.assertRaises(ConductorError) as caught:
                store.change({CALLBACK_HTTP: bad}, based_on=0, actor="Alex", reason="t", may_remove_lock=False)
            self.assertIn("either on or off", str(caught.exception))
        done = store.change({CALLBACK_HTTP: "on"}, based_on=0, actor="Alex", reason="a receiver on this machine", may_remove_lock=False)
        self.assertEqual([CALLBACK_HTTP], done["changed"])
        self.assertTrue(store.current().callback_plain_http)
        self.assertEqual("on", store.export()["settings"][CALLBACK_HTTP])
        store.change({CALLBACK_HTTP: "off"}, based_on=1, actor="Alex", reason="off again", may_remove_lock=False)
        self.assertFalse(store.current().callback_plain_http)
        exported = store.export()
        self.assertEqual("off", exported["settings"][CALLBACK_HTTP])
        exported["settings"][CALLBACK_HTTP] = "on"
        self.assertEqual([CALLBACK_HTTP], store.import_document(exported, actor="Alex", reason="restored")["changed"])
        self.assertTrue(store.current().callback_plain_http)
        self.assertTrue(any("plain http" in line for line in store.plan({CALLBACK_HTTP: "off"}).lines))
        self.assertIn("jobs.callback_plain_http", settings_module_words())

    def test_an_older_document_without_the_key_loads_with_it_off_and_keeps_its_digest(self) -> None:
        from forgecommand import settings_store as module
        before = {key: value for key, value in DEFAULTS.items() if key not in (CALLBACK_HTTP, *module.AGENT_KEYS, module.UNATTENDED_RENEWAL, module.PROJECT_CACHE_CAP)}
        self.assertEqual(module.PRE_CALLBACK_HTTP_KEYS, frozenset(before))
        digest = module.digest_of_values(before)
        document = json.dumps(before, sort_keys=True, separators=(",", ":"))
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_settings_versions(version,based_on,document_json,document_digest,changed_at,changed_by,reason) VALUES(1,0,?,?,?,?,?)",
                               (document, digest, "2026-10-26T00:00:00+00:00", "Alex", "older release"))
        record = self.store().current()
        self.assertTrue(record.readable)
        self.assertEqual(("off", digest), (record.values[CALLBACK_HTTP], record.digest))

    def test_the_command_line_sets_it_with_the_usual_confirmation(self) -> None:
        code, out, err = self.cli("settings", "set", CALLBACK_HTTP, "on", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("on", self.store().current().values[CALLBACK_HTTP])
        self.assertIn("Job-completion callbacks over plain http: off (job-completion callbacks use https only) → on (", err)


# ====================================================================================================== R1: the command line
class CommandLineTests(SettingsCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.tokens.issue(principal_id="example-automation", kind="automation", scopes=["job:submit"], expires_in_seconds=86_400 * 30, actor="test")

    def test_enable_rotate_show_and_disable_at_the_command_line(self) -> None:
        code, out, err = self.cli("principal", "callback", "enable", "--principal", "example-automation", "--host", HOST, "--host", "other.example.test")
        self.assertEqual(0, code, out + err)
        enabled = json.loads(out)
        self.assertRegex(enabled["secret"], HEX64)
        self.assertEqual(sorted([HOST, "other.example.test"]), enabled["hosts"])
        plain = self.cli("principal", "callback", "show", "--principal", "example-automation", json_output=False)[1]
        self.assertIn(f"Hosts: other.example.test, {HOST}", plain)
        self.assertNotIn(enabled["secret"], plain)
        code, out, err = self.cli("principal", "callback", "rotate", "--principal", "example-automation", "--overlap", "2h")
        rotated = json.loads(out)
        self.assertEqual((0, 7200), (code, rotated["overlap_seconds"]))
        self.assertNotEqual(enabled["secret"], rotated["secret"])
        code, out, err = self.cli("principal", "callback", "disable", "--principal", "example-automation")
        self.assertEqual((0, "disabled"), (code, json.loads(out)["state"]))
        self.assertEqual(4, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type LIKE 'JOB_CALLBACK_%'")))      # (enable, show, rotate, disable: show is audited too)

    def test_the_secret_is_shown_once_in_plain_words_and_redacted_in_the_cli_log(self) -> None:
        code, out, err = self.cli("principal", "callback", "enable", "--principal", "example-automation", "--host", HOST, json_output=False)
        self.assertEqual(0, code, out + err)
        secret = re.search(r"^    ([0-9a-f]{64})$", out, re.M).group(1)
        self.assertIn("shown only once", out)
        (line,) = [line for line in out.splitlines() if "forgecommand principal callback show" in line]
        self.assertIn("--principal example-automation", line)
        logs = list((Path(self.root) / "state").rglob("cli*.json*")) if (Path(self.root) / "state").exists() else []
        for path in logs:
            self.assertNotIn(secret, path.read_text(encoding="utf-8", errors="ignore"))

    def test_a_person_a_missing_principal_and_bad_hosts_are_refused_in_plain_words(self) -> None:
        self.tokens.issue(principal_id="alex-phone", kind="human", scopes=["read"], expires_in_seconds=86_400, actor="test")
        for args in (("--principal", "alex-phone", "--host", HOST), ("--principal", "nobody", "--host", HOST), ("--principal", "example-automation", "--host", "https://example.test")):
            with self.subTest(args=args):
                code, out, err = self.cli("principal", "callback", "enable", *args)
                self.assertNotEqual(0, code)
                self.assertIn("JOB_CALLBACK", out + err)
                self.assertIn("Nothing was changed", out + err)
        self.assertEqual([], self.db.query("SELECT 1 FROM job_callback_registrations"))

    def test_the_commands_exist_only_at_the_command_line_not_as_intents(self) -> None:
        from forgecommand.intents import IntentService
        service = IntentService(self.db, root=self.root)
        self.assertFalse([name for name in service.specs if "callback" in name])


# ====================================================================================================== R3: the callback_url at job.submit
class SubmitTests(CallbackWorld):
    def refused(self, url, words: str, kind: str = "JobRefused") -> dict:
        outcome = self.submit_job(callback_url=url)
        self.assertEqual("FAILED", outcome["outcome"], outcome)
        self.assertEqual(kind, outcome["error"]["type"])
        self.assertIn(words, outcome["error"]["message"])
        self.assertNotIn("query-secret", json.dumps(outcome))
        self.assertNotIn(HOST, outcome["error"]["message"])
        self.nothing_created()
        self.assertEqual([], self.row("SELECT * FROM job_callbacks"))
        return outcome

    def invalid(self, url) -> str:
        from forgecommand.intents import IntentInvalid
        with self.assertRaises(IntentInvalid) as caught:
            self.service.submit(self.robot, self.service.new_envelope("job.submit", "new", {"template_id": self.template_id, "objective": "Tidy", "risk": "LOW", "callback_url": url}))
        self.assertNotIn("query-secret", str(caught.exception))
        self.nothing_created()
        return str(caught.exception)

    def test_a_job_with_a_callback_url_is_accepted_stored_and_the_url_is_never_returned(self) -> None:
        self.enable()
        job_id = self.callback_job()
        stored = self.row("SELECT * FROM job_callbacks")
        self.assertEqual([(job_id, "example-automation", HOST, "https")], [(item["job_id"], item["principal_id"], item["host"], item["transport"]) for item in stored])
        self.assertNotIn("url", stored[0])
        for needle in (URL, "query-secret", "/hooks/forge", "token="):      # (the address is sealed at rest: not in the row, and not anywhere in the database file)
            self.assertNotIn(needle, json.dumps(stored[0], default=str), needle)
            for path in Path(self.db.path).parent.glob("controller.sqlite3*"):
                self.assertNotIn(needle.encode(), path.read_bytes(), f"{needle} in {path.name}")
        self.assertEqual({"enc_version", "nonce_hex", "ciphertext_hex", "tag_hex"}, set(json.loads(stored[0]["url_sealed"])))
        self.assertEqual(URL, key_store.unseal(self.callbacks._controller_key(create=False), f"job-callback-url:{job_id}", "url", json.loads(stored[0]["url_sealed"])))
        with self.assertRaises(key_store.KeyUnavailable):
            key_store.unseal(self.callbacks._controller_key(create=False), "job-callback-url:job-ffffffffffffffff", "url", json.loads(stored[0]["url_sealed"]))      # not movable to another job
        self.assertEqual(hashlib.sha256(URL.encode()).hexdigest(), stored[0]["url_sha256"])
        for reply in (self.status(job_id), self.result(job_id), self.submit_job(callback_url=URL, idempotency_key="again-1"), self.submit_job(callback_url=URL, idempotency_key="again-1")):
            self.assertNotIn("query-secret", json.dumps(reply))
            self.assertNotIn(HOST, json.dumps(reply))
        self.assertEqual({"transport": "https", "events": []}, self.status(job_id)["callback"])
        audit = " ".join(str(row["details_json"]) + str(row["reason"]) for row in self.row("SELECT * FROM audit_events"))
        self.assertNotIn("query-secret", audit)
        self.assertNotIn("/hooks/forge", audit)
        submitted = json.loads(self.row("SELECT details_json FROM audit_events WHERE event_type='JOB_SUBMITTED'")[0]["details_json"])
        self.assertEqual({"host": HOST, "transport": "https", "url_sha256": hashlib.sha256(URL.encode()).hexdigest()}, submitted["callback"])
        for table, column in (("controller_intents", "result_json"), ("controller_intents", "request_digest")):
            self.assertNotIn("query-secret", " ".join(str(row[0]) for row in self.db.query(f"SELECT {column} FROM {table}")))

    def test_a_job_without_a_callback_url_has_callback_null_and_changes_nothing(self) -> None:
        job_id = self.job()
        self.assertIsNone(self.status(job_id)["callback"])
        self.assertEqual([], self.row("SELECT * FROM job_callbacks"))
        jsonschema.validate({"schema_version": "1.0", "contract_version": "1", "job": self.status(job_id)}, STATUS_SCHEMA)

    def test_refused_when_the_principal_has_no_active_callback_registration(self) -> None:
        self.refused(URL, "Callbacks are not enabled for this automation principal")
        self.enable()
        self.callbacks.disable("example-automation", actor=ACTOR)
        self.refused(URL, "Callbacks are not enabled for this automation principal")

    def test_refused_when_another_principal_is_the_one_with_a_registration(self) -> None:
        self.enable(principal="other-automation")
        outcome = self.submit_job(callback_url=URL)
        self.assertEqual("FAILED", outcome["outcome"])
        self.nothing_created()

    def test_a_person_cannot_submit_a_job_at_all(self) -> None:
        self.enable()
        from forgecommand.intents import IntentForbidden
        with self.assertRaises(IntentForbidden):
            self.submit_job(principal=self.local, callback_url=URL)
        self.nothing_created()

    def test_refused_for_a_host_outside_the_principals_list(self) -> None:
        self.enable()
        for url in ("https://elsewhere.example.test/hook", f"https://sub.{HOST}/hook", f"https://{HOST}.evil.example.test/hook", "https://example.test/hook", "https://127.0.0.1/hook"):
            with self.subTest(url=url):
                self.refused(url, "not on the list of hosts an administrator allowed")

    def test_a_host_is_compared_in_lower_case_and_an_address_literal_in_its_compact_form(self) -> None:
        self.enable(hosts=[HOST, "::1"])
        self.assertEqual(HOST, self.callbacks.check_url("example-automation", f"https://{HOST.upper()}/hook")["host"])
        self.assertEqual("::1", self.callbacks.check_url("example-automation", "https://[0:0:0:0:0:0:0:1]/hook")["host"])

    def test_refused_for_a_url_that_is_not_absolute_or_has_credentials_or_a_fragment(self) -> None:
        self.enable()
        for url in ("/hooks/forge", "hooks/forge", f"//{HOST}/hook", f"ftp://{HOST}/hook", "https:///hook", f"https://user@{HOST}/hook", f"https://user:pw@{HOST}/hook", f"https://{HOST}/hook#frag",
                    f"https://{HOST}/hook#", f"https://{HOST}/ho ok", f"https://{HOST}/hook\n", f"https://{HOST}\\@evil.example.test/hook", f"https://{HOST}:notaport/hook", f"https://{HOST}:0/hook", "", 5, None, ["x"]):
            with self.subTest(url=url):
                if url is None:
                    continue
                self.assertNotIn(HOST, self.invalid(url))

    def test_refused_when_longer_than_2_kib(self) -> None:
        self.enable()
        long = f"https://{HOST}/" + "a" * (2048 - len(f"https://{HOST}/"))
        self.assertEqual(2048, len(long))
        self.callbacks.check_url("example-automation", long)
        self.assertIn("2,048 bytes", self.invalid(long + "a"))
        self.assertIn("2,048 bytes", self.invalid(f"https://{HOST}/" + "é" * 1100))      # (bytes, not characters)

    def test_refused_for_a_port_that_is_not_allowed(self) -> None:
        self.enable()
        for port in (22, 25, 1023, 65536 if False else 70, 1, 3):
            with self.subTest(port=port):
                self.refused(f"https://{HOST}:{port}/hook", "a port that callbacks do not use")
        for port in (443, 80, 1024, 8443, 65535):
            with self.subTest(allowed=port):
                self.assertEqual(HOST, self.callbacks.check_url("example-automation", f"https://{HOST}:{port}/hook")["host"])

    def test_refused_for_plain_http_unless_the_setting_and_the_principal_both_allow_it(self) -> None:
        plain = f"http://{HOST}/hook"
        self.enable()
        self.refused(plain, "plain http")                                    # neither
        self.plain_http = True
        self.refused(plain, "plain http")                                    # the setting only
        self.callbacks.disable("example-automation", actor=ACTOR)
        self.enable(allow_http=True)
        self.plain_http = False
        self.refused(plain, "plain http")                                    # the principal only
        self.plain_http = True
        job_id = self.job(callback_url=plain)                                # both
        self.assertEqual("http", self.status(job_id)["callback"]["transport"])

    def test_the_url_is_part_of_the_idempotency_digest(self) -> None:
        self.enable()
        first = self.submit_job(callback_url=URL, idempotency_key="k-url")
        self.assertEqual("SUCCEEDED", first["outcome"])
        same = self.submit_job(callback_url=URL, idempotency_key="k-url")
        self.assertEqual((first["result"]["job_id"], True), (same["result"]["job_id"], same["idempotent_replay"]))
        from forgecommand.intents import IntentConflict
        for other in (URL + "&a=1", f"https://{HOST}/other", None):
            with self.subTest(other=other), self.assertRaises(IntentConflict):
                self.submit_job(idempotency_key="k-url", **({"callback_url": other} if other else {}))
        self.assertEqual(1, len(self.row("SELECT * FROM job_callbacks")))

    def test_a_refused_url_leaves_no_request_job_or_callback_and_the_message_names_the_cause_and_next_step(self) -> None:
        outcome = self.refused(URL, "leave callback_url out")
        self.assertIn("nothing was started", outcome["error"]["message"])
        self.assertIn("forgecommand principal callback enable", outcome["error"]["message"])

    def test_the_job_read_with_a_callback_validates_against_the_revised_schema_and_never_has_the_url(self) -> None:
        self.enable()
        job_id = self.callback_job()
        self.finish(job_id)
        self.detect()
        self.pump()
        read = self.status(job_id)["callback"]
        jsonschema.validate({"schema_version": "1.0", "contract_version": "1", "job": self.status(job_id)}, STATUS_SCHEMA)
        self.assertEqual("https", read["transport"])
        (event,) = read["events"]
        self.assertEqual({"event", "delivery_id", "state", "attempts", "last_error", "delivered_at"}, set(event))
        self.assertEqual(("job.finished", "delivered", 1, None), (event["event"], event["state"], event["attempts"], event["last_error"]))
        self.assertNotIn("query-secret", json.dumps(self.status(job_id)))


# ====================================================================================================== R4: events and detection
class DetectionTests(CallbackWorld):
    def setUp(self) -> None:
        super().setUp()
        self.enable()

    def events(self, job_id: str) -> list[tuple[str, int]]:
        return [(row["event"], row["ordinal"]) for row in self.deliveries(job_id)]

    def test_finished_is_queued_once_when_the_result_first_reads_final(self) -> None:
        job_id = self.callback_job()
        self.assertEqual(0, self.detect())
        self.finish(job_id)
        self.assertEqual(1, self.detect())
        self.assertEqual([("job.finished", 1)], self.events(job_id))
        self.assertTrue(self.result(job_id)["final"])
        for _ in range(3):
            self.assertEqual(0, self.detect())
        self.assertEqual([("job.finished", 1)], self.events(job_id))
        self.assertEqual(1, self.row("SELECT finished FROM job_callbacks")[0]["finished"])

    def test_the_body_is_a_pointer_only_in_compact_json_with_keys_in_a_fixed_order(self) -> None:
        job_id = self.callback_job()
        self.finish(job_id)
        self.detect()
        (delivery,) = self.deliveries(job_id)
        self.assertEqual(f'{{"event":"job.finished","job_id":"{job_id}","status":"SUCCEEDED","final":true,"result_url":"/api/v1/external-jobs/{job_id}","schema_version":"1.0"}}', delivery["body"])
        self.assertEqual(["event", "job_id", "status", "final", "result_url", "schema_version"], list(json.loads(delivery["body"])))
        self.assertNotIn("Tidy", delivery["body"])
        self.assertEqual(external_jobs.JOB_ROUTE_PREFIX, jc.JOB_READ_PATH.split("/")[3])
        self.assertRegex(delivery["delivery_id"], r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

    def test_finished_is_not_queued_while_a_cancelled_task_is_still_stopping(self) -> None:
        job_id = self.callback_job()
        outcome = self.service.submit(self.robot, self.service.new_envelope("job.cancel", job_id, {}))
        self.assertEqual("SUCCEEDED", outcome["outcome"])
        for task_id in self.tasks(job_id):
            self.set_state(task_id, "CANCEL_REQUESTED")
        self.assertFalse(self.result(job_id)["final"])
        self.assertEqual(0, self.detect())
        self.assertEqual([], self.events(job_id))
        for task_id in self.tasks(job_id):
            self.set_state(task_id, "CANCELED")
        self.assertEqual(1, self.detect())
        self.assertEqual([("job.finished", 1)], self.events(job_id))

    def test_needs_human_is_queued_each_time_the_status_enters_it_and_at_most_ten_times(self) -> None:
        job_id = self.callback_job()
        seen = []
        for round_number in range(12):
            self.finish(job_id, "HUMAN_APPROVAL_REQUIRED")
            self.assertEqual("NEEDS_HUMAN", self.status(job_id)["status"])
            seen.append(self.detect())
            self.assertEqual(0, self.detect(), "staying in NEEDS_HUMAN queues nothing")
            self.finish(job_id, "RUNNING")
            self.assertEqual("RUNNING", self.status(job_id)["status"])
            self.assertEqual(0, self.detect())
        self.assertEqual([1] * 10 + [0, 0], seen)
        self.assertEqual([("job.needs_human", n) for n in range(1, 11)], self.events(job_id))
        self.assertEqual(10, self.row("SELECT needs_human_count FROM job_callbacks")[0]["needs_human_count"])
        self.finish(job_id)
        self.assertEqual(1, self.detect())
        self.assertEqual("job.finished", self.events(job_id)[-1][0])

    def test_blocked_and_every_other_status_queue_nothing(self) -> None:
        job_id = self.callback_job()
        for state, status in (("STALLED", "BLOCKED"), ("RECONCILE_PENDING", "UNKNOWN"), ("RUNNING", "RUNNING")):
            self.finish(job_id, state)
            self.assertEqual(status, self.status(job_id)["status"])
            self.assertEqual(0, self.detect(), status)
        self.assertEqual([], self.deliveries())

    def test_blocked_then_needs_human_is_an_entry_from_another_status(self) -> None:
        job_id = self.callback_job()
        self.finish(job_id, "STALLED")
        self.detect()
        self.finish(job_id, "HUMAN_APPROVAL_REQUIRED")
        self.assertEqual(1, self.detect())
        self.assertEqual([("job.needs_human", 1)], self.events(job_id))

    def test_a_job_submitted_already_in_needs_human_emits_on_the_first_sweep(self) -> None:
        self.node_scope = ["src/**"]
        job_id = self.callback_job()
        self.assertEqual("NEEDS_HUMAN", self.status(job_id)["status"])
        self.assertEqual(1, self.detect())
        (delivery,) = self.deliveries(job_id)
        self.assertEqual(("job.needs_human", 1, False), (delivery["event"], delivery["ordinal"], json.loads(delivery["body"])["final"]))
        self.assertEqual("NEEDS_HUMAN", json.loads(delivery["body"])["status"])

    def test_needs_human_then_finished_are_queued_in_that_order(self) -> None:
        job_id = self.callback_job()
        self.finish(job_id, "HUMAN_APPROVAL_REQUIRED")
        self.detect()
        self.finish(job_id)
        self.detect()
        self.assertEqual([("job.needs_human", 1), ("job.finished", 1)], self.events(job_id))

    def test_the_sweep_is_throttled_to_every_five_seconds(self) -> None:
        job_id = self.callback_job()
        self.finish(job_id)
        self.clock.advance(seconds=6)
        self.callbacks._last_sweep = self.clock()
        self.assertEqual(0, self.service.external_jobs.sweep_callbacks())
        self.clock.advance(seconds=4)
        self.assertEqual(0, self.service.external_jobs.sweep_callbacks())
        self.clock.advance(seconds=2)
        self.assertEqual(1, self.service.external_jobs.sweep_callbacks())
        self.assertEqual(1, len(self.deliveries(job_id)))

    def test_the_sweep_is_bounded_in_jobs_and_in_time(self) -> None:
        jobs = [self.callback_job(idempotency_key=f"bulk-{number}") for number in range(jc.SWEEP_LIMIT + 5)]
        for job_id in jobs:
            self.finish(job_id)
        self.assertEqual(jc.SWEEP_LIMIT, self.detect())
        self.assertEqual(5, self.detect())      # the ones not yet looked at are first in line the next time
        self.assertEqual(0, self.detect())
        looked = []
        self.callbacks._monotonic = iter([0.0, 0.1, 5.0, 5.1, 5.2, 5.3]).__next__
        more = [self.callback_job(idempotency_key=f"late-{number}") for number in range(3)]
        for job_id in more:
            self.finish(job_id)
        count = self.callbacks.sweep(lambda job_id: looked.append(job_id) or ("SUCCEEDED", True), force=True)
        self.assertEqual((1, 1), (count, len(looked)), "the time budget ends the pass early")

    def test_detection_never_changes_the_job_or_its_records(self) -> None:
        job_id = self.callback_job()
        self.finish(job_id)
        before = [self.row(f"SELECT * FROM {table}") for table in ("external_jobs", "external_job_events", "tasks", "attempts")]
        status, result = self.status(job_id), self.result(job_id)
        self.detect()
        self.pump()
        self.assertEqual(before, [self.row(f"SELECT * FROM {table}") for table in ("external_jobs", "external_job_events", "tasks", "attempts")])
        self.assertEqual((status["status"], result["final"]), (self.status(job_id)["status"], self.result(job_id)["final"]))

    def test_a_job_that_cannot_be_read_is_skipped_and_one_that_raises_does_not_stop_the_others(self) -> None:
        first, second = self.callback_job(idempotency_key="a"), self.callback_job(idempotency_key="b")
        self.finish(first)
        self.finish(second)

        def status_of(job_id):
            if job_id == first:
                raise RuntimeError("boom")
            return ("SUCCEEDED", True)
        self.assertEqual(1, self.callbacks.sweep(status_of, force=True))
        self.assertEqual([second], [row["job_id"] for row in self.deliveries()])
        self.assertEqual(0, self.callbacks.sweep(lambda job_id: None, force=True))

    def test_jobs_of_a_principal_whose_callbacks_were_disabled_are_not_swept(self) -> None:
        job_id = self.callback_job()
        self.callbacks.disable("example-automation", actor=ACTOR)
        self.finish(job_id)
        self.assertEqual(0, self.detect())
        self.assertEqual([], self.deliveries())

    def test_a_job_with_no_callback_is_never_swept(self) -> None:
        job_id = self.job()
        self.finish(job_id)
        self.assertEqual(0, self.detect())
        self.assertEqual([], self.deliveries())


# ====================================================================================================== R5: delivery
class DeliveryTests(CallbackWorld):
    def setUp(self) -> None:
        super().setUp()
        self.secret = self.enable()
        self.job_id = self.callback_job()
        self.finish(self.job_id)
        self.detect()

    def delivery(self) -> dict:
        (item,) = self.deliveries(self.job_id)
        return item

    def test_stop_waits_for_a_delivery_recorded_but_not_yet_started(self) -> None:
        """STATE-TEARDOWN repair: a stop() between pump() recording a delivery thread and starting it neither raises nor leaves the delivery running."""
        self.assertEqual([], stop_between_record_and_start(self, self.callbacks.pump, self.callbacks.stop, self.callbacks, "_lock", "forgecommand-callback"))
        self.assertEqual(0, self.callbacks.pump(), "nothing is started after stop()")

    def test_stop_waits_for_a_sweep_recorded_but_not_yet_started(self) -> None:
        """STATE-TEARDOWN repair: the same for start_sweep() (the sweep thread is recorded, then started)."""
        self.clock.advance(seconds=60)
        def begin() -> None:
            self.assertTrue(self.callbacks.start_sweep(lambda job_id: None))

        self.assertEqual([], stop_between_record_and_start(self, begin, self.callbacks.stop, self.callbacks, "_lock", "forgecommand-callback-sweep"))
        self.assertFalse(self.callbacks.start_sweep(lambda job_id: None), "no sweep is started after stop()")

    def test_a_delivery_is_signed_with_the_headers_and_the_exact_body_and_the_answer_is_discarded(self) -> None:
        self.assertEqual(1, self.pump())
        (request,) = self.sent
        delivery = self.delivery()
        self.assertEqual(("POST", URL, True), (request["method"], request["url"], request["discard_body"]))
        headers = request["headers"]
        self.assertEqual(("job.finished", delivery["delivery_id"]), (headers["X-ForgeCommand-Event"], headers["X-ForgeCommand-Delivery"]))
        stamp = headers["X-ForgeCommand-Timestamp"]
        self.assertRegex(stamp, r"^[0-9]{10}$")
        self.assertEqual(delivery["body"].encode(), request["body"])
        expected = "sha256=" + hmac.new(self.secret["secret"].encode(), f"{stamp}.".encode() + request["body"], hashlib.sha256).hexdigest()
        self.assertEqual(expected, headers["X-ForgeCommand-Signature"])
        self.assertEqual((HOST, ["203.0.113.7"], False, 10.0), (request["allowed_host"], list(request["pinned"]), request["plain_http"], request["total_seconds"]))
        self.assertEqual(("delivered", 1, None), (delivery["state"], delivery["attempts"], delivery["last_error"]))
        self.assertIsNotNone(delivery["delivered_at"])
        self.assertNotIn("Authorization", headers)
        self.assertEqual(0, self.pump())

    def test_the_worked_signature_example(self) -> None:
        secret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        body = b'{"event":"job.finished","job_id":"job-0123456789abcdef","status":"SUCCEEDED","final":true,"result_url":"/api/v1/external-jobs/job-0123456789abcdef","schema_version":"1.0"}'
        self.assertEqual("sha256=" + hmac.new(secret.encode(), b"1792000000." + body, hashlib.sha256).hexdigest(), jc.sign(secret, 1792000000, body))
        self.assertRegex(jc.sign(secret, 1792000000, body), r"^sha256=[0-9a-f]{64}$")
        self.assertNotEqual(jc.sign(secret, 1792000000, body), jc.sign(secret, 1792000001, body))
        self.assertNotEqual(jc.sign(secret, 1792000000, body), jc.sign(secret, 1792000000, body + b" "))

    def test_any_2xx_succeeds(self) -> None:
        for number, status in enumerate((200, 201, 202, 204, 299)):
            with self.subTest(status=status):
                if number:
                    self.reset_delivery()
                self.answers = [status]
                self.pump()
                self.assertEqual(("delivered", 1), (self.delivery()["state"], self.delivery()["attempts"]))

    def test_four_attempts_at_0_10_60_and_300_seconds_after_the_one_before_then_failed(self) -> None:
        self.answers = [500, 503, 404, 502]
        for attempt, wait in enumerate((0, 10, 60, 300), 1):
            if wait:
                self.clock.advance(seconds=wait - 1)
                self.assertEqual(0, self.pump(), f"attempt {attempt} is not made a second early")
                self.clock.advance(seconds=1)
            self.assertEqual(1, self.pump(), attempt)
            state = self.delivery()
            self.assertEqual(("pending" if attempt < 4 else "failed", attempt, "http_status"), (state["state"], state["attempts"], state["last_error"]))
        self.assertEqual(4, len(self.sent))
        self.assertEqual(1, len({item["headers"]["X-ForgeCommand-Delivery"] for item in self.sent}))
        self.assertEqual(1, len({item["body"] for item in self.sent}))
        self.due(3600)
        self.assertEqual(0, self.pump(), "no fifth attempt")
        self.assertEqual("failed", self.delivery()["state"])
        self.assertIsNone(self.delivery()["delivered_at"])
        self.assertEqual("JOB_CALLBACK_FAILED", self.row("SELECT event_type FROM audit_events WHERE event_type LIKE 'JOB_CALLBACK_%' ORDER BY audit_id DESC")[0]["event_type"])
        self.assertEqual((10, 60, 300), jc.RETRY_DELAYS)

    def test_a_retry_is_not_made_before_its_time(self) -> None:
        self.answers = [500]
        self.pump()
        row = self.delivery()
        self.assertEqual("pending", row["state"])
        for waited, expected in ((2, 0), (2, 0), (9, 1)):      # (the clock is the real one plus a step, so a loaded machine adds a little: stay well inside the 10 seconds)
            self.clock.advance(seconds=waited)
            self.assertEqual(expected, self.pump(), waited)
            if expected:
                break
        self.assertEqual(2, len(self.sent))
        self.assertEqual("delivered", self.delivery()["state"])
        self.assertEqual(2, self.delivery()["attempts"])

    def test_the_delivery_id_the_body_and_the_event_are_the_same_on_every_attempt(self) -> None:
        self.answers = [500, 500, 204]
        first = self.delivery()
        for wait in (0, 11, 61):
            self.due(wait)
            self.pump()
        self.assertEqual(3, len(self.sent))
        self.assertEqual({first["delivery_id"]}, {item["headers"]["X-ForgeCommand-Delivery"] for item in self.sent})
        self.assertEqual({first["body"].encode()}, {item["body"] for item in self.sent})
        self.assertEqual(first["delivery_id"], self.delivery()["delivery_id"])
        self.assertEqual(3, self.delivery()["attempts"])

    def test_a_redirect_a_timeout_and_a_connection_error_are_retried_and_a_redirect_is_not_followed(self) -> None:
        self.answers = [http.HttpsFailure(http.REDIRECT), http.HttpsFailure(http.TIMEOUT), http.HttpsFailure(http.UNREACHABLE), http.HttpsFailure(http.CERTIFICATE)]
        seen = []
        for wait in (0, 11, 61, 301):
            self.due(wait)
            self.pump()
            seen.append(self.delivery()["last_error"])
        self.assertEqual(["redirect", "timeout", "unreachable", "certificate"], seen)
        self.assertEqual("failed", self.delivery()["state"])
        self.assertEqual(4, len(self.sent))

    def test_the_real_client_does_not_follow_a_redirect(self) -> None:
        import http.server as http_server
        hits = []

        class Handler(http_server.BaseHTTPRequestHandler):
            def do_POST(self):      # noqa: N802
                hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                self.end_headers()

            def log_message(self, *args):
                pass
        server = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        import ssl
        with self.assertRaises(http.HttpsFailure) as caught:
            http.request(f"http://127.0.0.1:{server.server_port}/hook", method="POST", body=b"{}", allowed_host="127.0.0.1", context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), total_seconds=5,
                         pinned=["127.0.0.1"], plain_http=True, discard_body=True)
        self.assertEqual((http.REDIRECT, ["/hook"]), (caught.exception.kind, hits))

    def test_a_refused_address_ends_refused_with_no_further_attempt(self) -> None:
        for address in ("169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1", "::ffff:169.254.169.254"):
            with self.subTest(address=address):
                self.addresses[HOST] = ["203.0.113.7", address]      # one refused address among good ones refuses the whole target
                self.sent.clear()
                if address != "169.254.169.254":
                    self.reset_delivery()
                self.pump()
                self.assertEqual([], self.sent)
                state = self.delivery()
                self.assertEqual(("refused", "address", 1), (state["state"], state["last_error"], state["attempts"]))
                self.due(301)
                self.assertEqual(0, self.pump())

    def reset_delivery(self) -> None:
        """A delivery that has ended is final, so the next case gets a new job with its own delivery (and it becomes the one ``delivery()`` shows)."""
        self.job_id = self.callback_job(idempotency_key="again-" + uuid.uuid4().hex)
        self.finish(self.job_id)
        self.detect()

    def test_the_host_is_resolved_afresh_on_every_attempt(self) -> None:
        seen = []
        self.callbacks._resolver = lambda host, port, timeout: seen.append(host) or ["203.0.113.7"]
        self.answers = [500, 204]
        self.pump()
        self.due(11)
        self.pump()
        self.assertEqual([HOST, HOST], seen)
        self.addresses = {}
        self.assertEqual(["203.0.113.7"], list(self.sent[0]["pinned"]))

    def test_a_name_that_does_not_resolve_is_retried_as_unreachable(self) -> None:
        def broken(host, port, timeout):
            raise OSError("no such host")
        self.callbacks._resolver = broken
        self.pump()
        state = self.delivery()
        self.assertEqual(("pending", "unreachable", 1, []), (state["state"], state["last_error"], state["attempts"], self.sent))

    def test_a_host_removed_from_the_list_ends_refused(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE job_callback_registrations SET hosts_json=? WHERE principal_id='example-automation'", (json.dumps(["other.example.test"]),))
        self.pump()
        self.assertEqual([], self.sent)
        state = self.delivery()
        self.assertEqual(("refused", "host_not_allowed"), (state["state"], state["last_error"]))
        self.assertEqual("JOB_CALLBACK_REFUSED", self.row("SELECT event_type FROM audit_events WHERE event_type LIKE 'JOB_CALLBACK_%' ORDER BY audit_id DESC")[0]["event_type"])

    def test_a_registration_retired_after_the_event_was_queued_ends_refused(self) -> None:
        with self.db.transaction() as connection:      # (retired by a path other than `disable`, which would already have refused the row)
            connection.execute("UPDATE job_callback_registrations SET state='disabled' WHERE principal_id='example-automation'")
        self.pump()
        self.assertEqual(("refused", "registration_retired", []), (self.delivery()["state"], self.delivery()["last_error"], self.sent))

    def test_plain_http_is_checked_again_at_every_attempt(self) -> None:
        self.callbacks.disable("example-automation", actor=ACTOR)
        self.plain_http = True
        self.enable(allow_http=True)
        job_id = self.callback_job(f"http://{HOST}/hook", idempotency_key="plain")
        self.finish(job_id)
        self.detect()
        self.plain_http = False                                    # turned off after the job was accepted
        self.pump()
        self.assertEqual([], self.sent)
        (state,) = [row for row in self.deliveries(job_id)]
        self.assertEqual(("refused", "http_not_allowed"), (state["state"], state["last_error"]))

    def test_plain_http_goes_out_as_http_only_when_both_sides_allow_it(self) -> None:
        self.callbacks.disable("example-automation", actor=ACTOR)
        self.plain_http = True
        self.enable(allow_http=True)
        job_id = self.callback_job(f"http://{HOST}:8080/hook", idempotency_key="plain")
        self.finish(job_id)
        self.detect()
        self.pump()
        (request,) = self.sent
        self.assertEqual((f"http://{HOST}:8080/hook", True), (request["url"], request["plain_http"]))
        self.assertEqual("delivered", self.deliveries(job_id)[0]["state"])

    def test_two_signatures_during_the_overlap_newest_first_and_one_after_it(self) -> None:
        rotated = self.callbacks.rotate("example-automation", overlap="1h", actor=ACTOR)
        self.pump()
        (request,) = self.sent
        stamp, body = request["headers"]["X-ForgeCommand-Timestamp"], request["body"]
        signatures = request["headers"]["X-ForgeCommand-Signature"].split(",")
        self.assertEqual([jc.sign(rotated["secret"], int(stamp), body), jc.sign(self.secret["secret"], int(stamp), body)], signatures)
        self.sent.clear()
        self.answers = [500]
        self.reset_delivery()
        self.due(3601)
        self.pump()
        (request,) = self.sent
        self.assertEqual([jc.sign(rotated["secret"], int(request["headers"]["X-ForgeCommand-Timestamp"]), request["body"])], request["headers"]["X-ForgeCommand-Signature"].split(","))

    def test_an_address_that_cannot_be_unsealed_ends_refused_and_nothing_is_sent(self) -> None:
        with self.db.transaction() as connection:      # (as after a restore on another machine: sealed under a key this controller does not have)
            connection.execute("UPDATE job_callbacks SET url_sealed=?", (json.dumps({"enc_version": 1, "nonce_hex": "00" * 16, "ciphertext_hex": "00" * 32, "tag_hex": "00" * 32}),))
        self.pump()
        self.assertEqual(("refused", "no_secret", []), (self.delivery()["state"], self.delivery()["last_error"], self.sent))
        self.assertEqual(1, self.delivery()["attempts"])

    def test_a_principal_switched_off_after_the_claim_and_before_the_send_gets_nothing(self) -> None:
        """L5: the registration is read in the step that claims the attempt and once more right before the send (after the name lookup, which can take a while)."""
        def lookup(host, port, timeout):
            with self.db.transaction() as connection:      # (the state alone: the secrets are still in force, so only the check right before the send can stop it)
                connection.execute("UPDATE job_callback_registrations SET state='disabled'")
            return ["203.0.113.7"]
        self.callbacks._resolver = lookup
        self.pump()
        self.assertEqual([], self.sent)
        self.assertEqual(("refused", "registration_retired"), (self.delivery()["state"], self.delivery()["last_error"]))

    def test_a_principal_switched_off_before_the_claim_is_refused_in_the_claiming_step(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE job_callback_registrations SET state='disabled'")
        claimed = self.callbacks._claim(self.delivery()["delivery_id"], self.clock())
        self.assertEqual(("registration_retired", 1), (claimed[0]["early_error"], claimed[1]))

    def test_a_delivery_with_no_usable_secret_ends_refused(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE job_callback_secrets SET sealed_json=?", (json.dumps({"enc_version": 1, "nonce_hex": "00" * 16, "ciphertext_hex": "00" * 32, "tag_hex": "00" * 32}),))
        self.pump()
        self.assertEqual(("refused", "no_secret", []), (self.delivery()["state"], self.delivery()["last_error"], self.sent))

    def test_it_resumes_after_a_restart_from_the_outbox(self) -> None:
        self.answers = [500]
        self.pump()
        self.assertEqual("pending", self.delivery()["state"])
        self.service._external_jobs_cache = None      # (the process stopped; a new one starts with nothing in memory)
        fresh = self.rig()
        self.assertIsNot(self.callbacks, None)
        self.assertEqual(0, fresh.pump(wait=True), "not yet due")
        self.due(11)
        self.assertEqual(1, fresh.pump(wait=True))
        self.assertEqual(("delivered", 2), (self.delivery()["state"], self.delivery()["attempts"]))
        self.assertEqual(2, len(self.sent))

    def test_a_crash_in_the_middle_of_an_attempt_counts_the_attempt_and_never_makes_a_fifth(self) -> None:
        for expected in range(1, 5):
            claimed = self.callbacks._claim(self.delivery()["delivery_id"], self.clock())
            self.assertEqual(expected, claimed[1])
            self.due(400)      # (the attempt never finished: its row stays pending with the next time already set)
        self.assertEqual(4, self.delivery()["attempts"])
        self.assertEqual("pending", self.delivery()["state"])
        self.assertEqual(0, len(self.sent))
        self.assertEqual(1, self.pump())
        self.assertEqual(("failed", 4), (self.delivery()["state"], self.delivery()["attempts"]))
        self.assertEqual([], self.sent)

    def test_a_slow_receiver_does_not_block_the_loop_and_concurrency_is_bounded(self) -> None:
        for number in range(8):
            job_id = self.callback_job(idempotency_key=f"slow-{number}")
            self.finish(job_id)
        self.detect()
        gate = threading.Event()
        running, peak, lock = [0], [0], threading.Lock()

        def slow():
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            gate.wait(5)
            with lock:
                running[0] -= 1
            return http.Response(204)
        self.answers = [slow] * 20
        began = time.monotonic()
        started = self.callbacks.pump()
        self.assertLess(time.monotonic() - began, 1.0, "the loop's call returns at once whatever the receiver does")
        self.assertEqual(jc.MAX_CONCURRENT, started)
        self.assertEqual(0, self.callbacks.pump(), "no more than the bound are in flight")
        began = time.monotonic()
        self.assertEqual("pending", self.deliveries()[0]["state"])
        self.status(self.job_id)      # a request is served meanwhile
        self.assertLess(time.monotonic() - began, 2.0)
        gate.set()
        deadline = time.monotonic() + 10
        while not self.callbacks.idle() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertLessEqual(peak[0], jc.MAX_CONCURRENT)
        self.assertEqual(jc.MAX_CONCURRENT, len([row for row in self.deliveries() if row["state"] == "delivered"]))
        self.assertEqual(jc.MAX_CONCURRENT, len(self.sent))

    def test_detection_runs_on_its_own_thread_so_a_slow_derivation_cannot_hold_the_loop(self) -> None:
        gate = threading.Event()
        calls = []

        def slow(job_id):
            calls.append(job_id)
            gate.wait(5)
            return ("SUCCEEDED", True)
        later = self.callback_job(idempotency_key="later")
        self.finish(later)
        self.clock.advance(seconds=6)
        began = time.monotonic()
        self.assertTrue(self.callbacks.start_sweep(slow))
        self.assertLess(time.monotonic() - began, 1.0)
        self.assertFalse(self.callbacks.start_sweep(slow), "one pass at a time")
        self.clock.advance(seconds=6)
        self.assertFalse(self.callbacks.start_sweep(slow), "still running")
        gate.set()
        deadline = time.monotonic() + 10
        while not self.callbacks.idle() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual([later], calls)
        self.assertEqual("job.finished", self.deliveries(later)[0]["event"])

    def test_the_serving_loops_hook_never_raises_and_does_both_jobs(self) -> None:
        with self.db.transaction() as connection:      # (nothing is due, so only the detection thread has work)
            connection.execute("UPDATE job_callback_deliveries SET next_attempt_at=?", (jc._iso(self.clock() + timedelta(days=1)),))
        self.clock.advance(seconds=6)
        self.service.run_callbacks()
        deadline = time.monotonic() + 10
        while not self.callbacks.idle() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.callbacks._send = None
        self.assertEqual(0, self.service.run_callbacks())

    def test_a_failing_delivery_never_changes_the_job(self) -> None:
        before = (self.status(self.job_id)["status"], self.result(self.job_id)["final"], self.row("SELECT COUNT(*) AS n FROM external_job_events")[0]["n"])
        self.answers = [500] * 4
        for wait in (0, 11, 61, 301):
            self.due(wait)
            self.pump()
        self.assertEqual("failed", self.delivery()["state"])
        self.assertEqual(before, (self.status(self.job_id)["status"], self.result(self.job_id)["final"], self.row("SELECT COUNT(*) AS n FROM external_job_events")[0]["n"]))
        (event,) = self.status(self.job_id)["callback"]["events"]
        self.assertEqual(("failed", 4, "http_status", None), (event["state"], event["attempts"], event["last_error"], event["delivered_at"]))

    def test_nothing_secret_is_logged_by_a_delivery(self) -> None:
        with self.assertLogs("forgecommand", level="DEBUG") as logs:
            import logging
            logging.getLogger("forgecommand").debug("marker")
            self.answers = [RuntimeError("boom " + URL)]
            self.pump()
        text = "\n".join(logs.output)
        for needle in (self.secret["secret"], "query-secret", URL):
            self.assertNotIn(needle, text)

    def test_the_audit_of_a_delivery_has_the_host_and_a_digest_and_nothing_of_the_url(self) -> None:
        self.pump()
        row = self.row("SELECT details_json FROM audit_events WHERE event_type='JOB_CALLBACK_DELIVERED'")[0]
        details = json.loads(row["details_json"])
        self.assertEqual((HOST, hashlib.sha256(URL.encode()).hexdigest(), "https", 1), (details["host"], details["url_sha256"], details["transport"], details["attempts"]))
        self.assertNotIn("query-secret", row["details_json"])
        self.assertNotIn("/hooks", row["details_json"])


class HttpClientTests(unittest.TestCase):
    def test_the_client_discards_the_answer_of_a_success_without_reading_it(self) -> None:
        import http.server as http_server
        import ssl

        class Handler(http_server.BaseHTTPRequestHandler):
            def do_POST(self):      # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(200)
                self.send_header("Content-Length", str(3 * 1024 * 1024))
                self.end_headers()
                self.wfile.write(b"x" * 1024)      # (a promise of 3 MiB that is never kept: the rest never comes)
                self.wfile.flush()
                time.sleep(3)

            def log_message(self, *args):
                pass
        server = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        url = f"http://127.0.0.1:{server.server_port}/hook"
        began = time.monotonic()
        reply = http.request(url, method="POST", body=b"{}", allowed_host="127.0.0.1", context=context, total_seconds=5, pinned=["127.0.0.1"], plain_http=True, discard_body=True)
        self.assertEqual((200, b""), (reply.status, reply.body))
        self.assertLess(time.monotonic() - began, 2.0)
        with self.assertRaises(http.HttpsFailure) as caught:      # without the option the same answer holds the call until its time runs out
            http.request(url, method="POST", body=b"{}", allowed_host="127.0.0.1", context=context, total_seconds=1, pinned=["127.0.0.1"], plain_http=True)
        self.assertEqual(http.TIMEOUT, caught.exception.kind)

    def test_plain_http_is_refused_by_the_client_unless_the_caller_says_so(self) -> None:
        import ssl
        with self.assertRaises(http.HttpsFailure) as caught:
            http.request("http://127.0.0.1:9/hook", method="POST", body=b"{}", allowed_host="127.0.0.1", context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), total_seconds=1, pinned=["127.0.0.1"])
        self.assertEqual(http.ADDRESS, caught.exception.kind)

    def test_a_host_other_than_the_allowed_one_is_refused_before_anything_is_sent(self) -> None:
        import ssl
        with self.assertRaises(http.HttpsFailure) as caught:
            http.request("https://other.example.test/hook", method="POST", body=b"{}", allowed_host="receiver.example.test", context=ssl.create_default_context(), total_seconds=1)
        self.assertEqual(http.ADDRESS, caught.exception.kind)


# ====================================================================================================== the migration and the advertisement
class AdvertisementTests(CallbackWorld):
    def test_the_contract_read_advertises_the_completion_callback_feature(self) -> None:
        status, _headers, body = self.get("/api/v1/external-jobs/contract", self.robot_token)
        self.assertEqual(200, status)
        self.assertEqual(["completion-callback"], body["features"])
        self.assertEqual(external_jobs.contract_document(), body)

    def test_a_controller_with_no_registration_still_advertises_it(self) -> None:
        self.assertEqual(["completion-callback"], external_jobs.contract_document()["features"])
        self.assertEqual([], self.row("SELECT * FROM job_callback_registrations"))


class MigrationRulesTests(CallbackWorld):
    def test_the_tables_refuse_what_the_rules_forbid(self) -> None:
        import sqlite3
        self.enable()
        job_id = self.callback_job()
        self.finish(job_id)
        self.detect()
        delivery = self.deliveries(job_id)[0]
        with self.db.transaction() as connection:
            for sql, args in (("DELETE FROM job_callback_deliveries", ()), ("DELETE FROM job_callbacks", ()), ("DELETE FROM job_callback_secrets", ()), ("DELETE FROM job_callback_registrations", ()),
                              ("UPDATE job_callback_deliveries SET body='{}'", ()), ("UPDATE job_callback_deliveries SET delivery_id=?", ("0" * 8 + "-0000-0000-0000-" + "0" * 12,)),
                              ("UPDATE job_callback_deliveries SET attempts=5", ()), ("UPDATE job_callback_deliveries SET last_error='anything'", ()), ("UPDATE job_callback_deliveries SET state='delivered'", ()),
                              ("UPDATE job_callback_deliveries SET state='bogus',next_attempt_at=NULL", ()), ("UPDATE job_callbacks SET transport='ftp'", ()), ("UPDATE job_callbacks SET needs_human_count=11", ()),
                              ("UPDATE job_callback_registrations SET allow_http=2", ()), ("UPDATE job_callback_registrations SET hosts_json='[]'", ()),
                              ("UPDATE job_callback_registrations SET hosts_json=?", (json.dumps(["a", "b", "c", "d", "e", "f"]),)), ("UPDATE job_callback_secrets SET sealed_json=NULL", ())):
                with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError):
                    connection.execute("SAVEPOINT s")
                    try:
                        connection.execute(sql, args)
                    finally:
                        connection.execute("ROLLBACK TO s")
        with self.db.transaction() as connection:      # an end state is fixed
            connection.execute("UPDATE job_callback_deliveries SET state='refused',next_attempt_at=NULL,last_error='address' WHERE delivery_id=?", (delivery["delivery_id"],))
        with self.db.transaction() as connection, self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE job_callback_deliveries SET state='pending',next_attempt_at='2026-10-26T00:00:00+00:00' WHERE delivery_id=?", (delivery["delivery_id"],))


# ====================================================================================================== the reference verifier
class ReferenceVerifierUnitTests(unittest.TestCase):
    SECRET = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    BODY = b'{"event":"job.finished","job_id":"job-0123456789abcdef","status":"SUCCEEDED","final":true,"result_url":"/api/v1/external-jobs/job-0123456789abcdef","schema_version":"1.0"}'
    STAMP = 1792000000

    def headers(self, **over) -> dict:
        from tests.fixtures import job_callback_verify as verifier
        base = {"X-ForgeCommand-Timestamp": str(self.STAMP), "X-ForgeCommand-Signature": verifier.signature(self.SECRET, self.STAMP, self.BODY), "X-ForgeCommand-Event": "job.finished",
                "X-ForgeCommand-Delivery": "0f8fad5b-d9cb-469f-a165-70867728950e"}
        base.update(over)
        return base

    def test_the_closed_results_and_the_worked_example(self) -> None:
        from tests.fixtures import job_callback_verify as v
        self.assertEqual(("valid", "missing_header", "bad_timestamp", "stale_timestamp", "bad_signature", "no_secret"), v.RESULTS)
        self.assertEqual("sha256=f38656c3987298c181159e3630de04b962e0acb880797a85d5bdccc26318e5e4", v.signature(self.SECRET, self.STAMP, self.BODY))
        self.assertEqual(v.VALID, v.verify(self.headers(), self.BODY, [self.SECRET], self.STAMP))

    def test_header_names_are_matched_without_regard_to_case_and_one_good_signature_among_several_is_enough(self) -> None:
        from tests.fixtures import job_callback_verify as v
        lower = {name.lower(): value for name, value in self.headers().items()}
        self.assertEqual(v.VALID, v.verify(lower, self.BODY, [self.SECRET], self.STAMP))
        mixed = self.headers(**{"X-ForgeCommand-Signature": "sha256=" + "0" * 64 + ", " + v.signature(self.SECRET, self.STAMP, self.BODY)})
        self.assertEqual(v.VALID, v.verify(mixed, self.BODY, [self.SECRET], self.STAMP))
        self.assertEqual(v.VALID, v.verify(self.headers(), self.BODY, ["f" * 64, self.SECRET], self.STAMP))
        for bad in ("", "sha256=", "sha256=ABC", "md5=" + "0" * 32, "sha256=" + "A" * 64, "sha256=" + "0" * 63, ",".join(["sha256=" + "0" * 64] * 9)):
            with self.subTest(signature=bad):
                self.assertEqual(v.BAD_SIGNATURE, v.verify(self.headers(**{"X-ForgeCommand-Signature": bad}), self.BODY, [self.SECRET], self.STAMP))
        for stamp in ("1.5", "-1", " ", "0x10", "1" * 13):
            with self.subTest(timestamp=stamp):
                self.assertEqual(v.BAD_TIMESTAMP, v.verify(self.headers(**{"X-ForgeCommand-Timestamp": stamp}), self.BODY, [self.SECRET], self.STAMP))

    def test_a_signature_over_a_different_timestamp_or_secret_is_refused_before_the_clock_is_looked_at(self) -> None:
        from tests.fixtures import job_callback_verify as v
        self.assertEqual(v.BAD_SIGNATURE, v.verify(self.headers(**{"X-ForgeCommand-Timestamp": str(self.STAMP + 1)}), self.BODY, [self.SECRET], self.STAMP + 10_000))
        self.assertEqual(v.STALE_TIMESTAMP, v.verify(self.headers(), self.BODY, [self.SECRET], self.STAMP + 10_000))

    def test_deliveries_are_remembered_for_24_hours(self) -> None:
        from tests.fixtures import job_callback_verify as v
        seen = v.SeenDeliveries()
        self.assertTrue(seen.first_time("a", 1000.0))
        self.assertFalse(seen.first_time("a", 1000.0 + 86_399))
        self.assertTrue(seen.first_time("b", 1000.0 + 86_399))
        self.assertTrue(seen.first_time("a", 1000.0 + 86_401 + 86_400))
        self.assertEqual(("job.finished", "0f8fad5b-d9cb-469f-a165-70867728950e"), (v.event_of(self.headers()), v.delivery_id_of(self.headers())))
        self.assertIsNone(v.event_of({}))


class AddressFormTests(CallbackWorld):
    """(FC-28 review) an address accepted at job.submit is judged the same way at delivery, whatever form of the same IPv6 literal was sent."""

    def test_a_submitted_ipv6_literal_in_a_non_compact_form_is_delivered_not_refused(self) -> None:
        self.enable(hosts=("2606:4700:4700::1111",))
        job = self.callback_job("https://[2606:4700:4700:0000::1111]/hook")
        self.finish(job)
        self.detect()
        self.pump()
        (item,) = self.deliveries(job)
        self.assertEqual(("delivered", None), (item["state"], item["last_error"]))
        self.assertEqual(1, len(self.sent))


if __name__ == "__main__":
    unittest.main()
