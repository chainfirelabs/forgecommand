"""FC-32.3: attachments on Work messages, the cloud_analysis decision, the explicit ``local`` flag, downloads and purge.

* **Migration 077** (schema 76 to 77) rebuilds ``decisions`` (the new source ``cloud_analysis``) and ``request_documents`` (the word-processor type), keeping every row and every trigger, and adds
  ``project_instruction_documents``.
* **A queued instruction holds files** (the person's own waiting uploads, judged like a direction's), keeps them from the 24-hour sweep while it waits, attaches them to its request when it starts and releases
  them to the sweep when it is withdrawn.  The thread shows each file's name, size and whether its text was read.
* **The cloud_analysis decision** is created once per request when attachments need reading beyond local text parsing, cloud reading is not already allowed for the request and no local image route exists.
  Allow runs the existing per-request consent and planning goes on; Continue plans with the parsed text only.  Under the lock, with connections off or no cloud route, only Continue is offered; the lock engaged
  while pending refuses Allow.  Whoever may run ``allow_cloud`` may answer; a stale digest is a 412.  Nothing reaches a cloud route without the request's consent.
* **The allowlist ``local`` flag** is validated and false by default; the registry's local image analysis follows it, never ``offline_capable``.
* **Downloads** are attachments with the safe headers, for the project's members only; anyone else, a removed or a purged document gets the same not-found.
* **Purge** removes a project's documents.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import adapter_allowlist, capability_registry, database as database_module
from forgecommand import work_project_purge
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.documents import DOCX_TYPE, Documents
from forgecommand.errors import ConfigurationError
from forgecommand.settings_store import CONNECTIONS, LOCK, SettingsStore
from tests import fast_fixtures
from tests.document_world import DocumentMixin
from tests.intent_world import REPOSITORY
from tests.schema_downgrade import SCHEMA80_NEW_KEYS, drop_schema77_objects
from tests.test_schema_upgrade_equivalence import _snapshot
from tests.test_work_project_migration import historical, project as insert_project
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_work_projects import ProjectWorld

SCRIPT = Path(database_module.__file__).parent / "migrations" / "077_message_attachments.sql"
NOW = "2026-10-29T12:00:00+00:00"
WP = "pj-" + "a" * 16
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
NOTE = b"# Notes\n\nChange the parser.\n"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ------------------------------------------------------------------------------------------------------------ migration 077
class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "controller.sqlite3"

    def test_the_step_is_pinned_atomic_and_verified(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[77])
        self.assertTrue(MIGRATION_STEPS[77].atomic)
        self.assertEqual(("_verify_message_attachments_shape",), MIGRATION_STEPS[77].verifiers)
        self.assertEqual(("_snapshot_tables_77",), MIGRATION_STEPS[77].pre_hooks)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 77;"))

    def test_the_upgrade_from_76_with_data_keeps_every_row_and_every_trigger(self) -> None:
        historical(self.path, 76)
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            insert_project(connection, WP)
            for number, source in enumerate(("plan_confirmation", "clarification", "agent_question", "rejection", "policy", "directory_access")):
                connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,recommended_json,alternative_json,allows_text,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                   (f"dc-{number:016x}", WP, source, f"ref-{number}", '["T1"]', f"prompt {number}", '{"label":"a","action":"b"}', None, number % 2, NOW))
                connection.execute("INSERT INTO decision_events(decision_id,state,actor,created_at) VALUES(?,?,?,?)", (f"dc-{number:016x}", "PENDING", "controller", NOW))
            connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES('dc-0000000000000005','ANSWERED','recommended','alice',?)", (NOW,))
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at) VALUES('dg-0000000000000001',?,'/srv/example/a','/srv/example','dc-0000000000000005','alice',?)", (WP, NOW))
            for number, (request, attached, removed) in enumerate(((None, None, None), ("rq-" + "1" * 16, NOW, None), ("rq-" + "1" * 16, NOW, "gone"))):
                connection.execute(
                    "INSERT INTO request_documents(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary,request_id,attached_at,attached_by,removed_at,removed_reason) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (f"doc-{number:016x}", f"{number:064x}", f"file{number}.md", "text/markdown", 10 + number, "alice-phone", NOW, "clean", "ok", request, attached, "alice-phone" if request else None, NOW if removed else None, removed))
            connection.commit()
            decisions = list(connection.execute("SELECT * FROM decisions ORDER BY rowid"))
            events = list(connection.execute("SELECT * FROM decision_events ORDER BY event_id"))
            documents = list(connection.execute("SELECT * FROM request_documents ORDER BY rowid"))
            triggers = {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('decisions','decision_events','request_documents','project_path_grants')")}
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(decisions, list(connection.execute("SELECT * FROM decisions ORDER BY rowid")), "every decision, in order, with every value")
            self.assertEqual(events, list(connection.execute("SELECT * FROM decision_events ORDER BY event_id")))
            self.assertEqual(documents, list(connection.execute("SELECT * FROM request_documents ORDER BY rowid")), "every document row, in order, with every value")
            self.assertEqual(1, connection.execute("SELECT COUNT(*) FROM project_path_grants").fetchone()[0])
            self.assertEqual(triggers, {name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name IN ('decisions','decision_events','request_documents','project_path_grants')")},
                             "every trigger, including the purge guards and the grant checks")
            for name in ("decisions_no_delete", "decision_events_no_delete", "project_instruction_documents_no_delete"):
                self.assertIn("work_project_purges", connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (name,)).fetchone()[0], f"{name} keeps the purge guard")
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])
            connection.execute("PRAGMA foreign_keys=ON")
            for statement in ("UPDATE decisions SET prompt='changed'", "DELETE FROM decisions", "DELETE FROM decision_events", "UPDATE request_documents SET name='x' WHERE document_id='doc-0000000000000001'",
                              "DELETE FROM request_documents WHERE document_id='doc-0000000000000001'", "DELETE FROM project_path_grants"):
                with self.assertRaises(sqlite3.IntegrityError, msg=statement):
                    connection.execute(statement)
            connection.execute("DELETE FROM request_documents WHERE document_id='doc-0000000000000000'")      # (an upload that was never attached can still be swept)
        backup, = self.root.glob("controller.sqlite3.pre-v76-*.sqlite")
        with closing(sqlite3.connect(backup)) as old:
            self.assertEqual(decisions, list(old.execute("SELECT * FROM decisions ORDER BY rowid")))

    def test_the_new_values_are_taken_and_nothing_else(self) -> None:
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            insert_project(connection, WP)
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES('dc-" + "1" * 16 + "',?,'cloud_analysis','rq-1','[]','p',0,?)", (WP, NOW))
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES('dc-" + "2" * 16 + "',?,'other','rq-2','[]','p',0,?)", (WP, NOW))
            base = ("doc-" + "1" * 16, "1" * 64, "a.docx", DOCX_TYPE, 5, "alice", NOW, "not_scanned", "n")
            columns = "document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary"
            connection.execute(f"INSERT INTO request_documents({columns}) VALUES(?,?,?,?,?,?,?,?,?)", base)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(f"INSERT INTO request_documents({columns}) VALUES(?,?,?,?,?,?,?,?,?)", ("doc-" + "2" * 16, "2" * 64, "a.zip", "application/zip", *base[4:]))

    def test_an_upgrade_equals_a_fresh_install_and_the_downgrade_helper_removes_exactly_the_new_objects(self) -> None:
        Database(self.path).migrate()
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema77_objects(connection)
            connection.execute("PRAGMA user_version=76")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual({("table", "project_instruction_documents"), ("trigger", "project_instruction_documents_no_update"), ("trigger", "project_instruction_documents_no_delete"),
                          ("table", "task_name_allocations"), ("trigger", "task_name_allocations_no_update"), ("trigger", "task_name_allocations_no_delete"), ("index", "project_messages_task_ref_idx"),
                          ("table", "folder_bindings"), ("trigger", "folder_bindings_no_update"), ("trigger", "folder_bindings_no_delete"),
                          *sorted(SCHEMA80_NEW_KEYS)},      # (the helper takes schemas 80, 79 and 78 off first: their objects go with schema 77's)
                         {key for key in fresh if key not in gone})
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))

    def test_the_verifier_refuses_a_weakened_media_type_list_or_a_missing_trigger(self) -> None:
        Database(self.path).migrate()
        for statement in ("DROP TRIGGER request_documents_no_delete_attached", "DROP TRIGGER project_instruction_documents_no_update", "DROP INDEX request_documents_uploader_idx"):
            path = self.root / (hashlib.sha256(statement.encode()).hexdigest()[:12] + ".sqlite3")
            Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(statement)
                connection.commit()
            with self.assertRaises(ConfigurationError, msg=statement):
                Database(path).connect()


# ------------------------------------------------------------------------------------------------------------ the allowlist flag and the registry
class AllowlistFlagTests(unittest.TestCase):
    ENTRY = {"implementation_id": "x-v1", "module": "forgecommand.adapter_builtins", "attribute": "X", "module_sha256": None, "profile_type": "assistant", "adapter_kind": "kind-x",
             "protocol": "herdr-structured-assistant-v1", "operations": ["complete", "cancel", "telemetry"]}

    def parse(self, **extra: object):
        return adapter_allowlist.parse_allowlist({"schema_version": "1.0", "implementations": [{**self.ENTRY, **extra}]})[0]

    def test_local_defaults_to_false_and_is_validated(self) -> None:
        self.assertFalse(self.parse().local)
        self.assertTrue(self.parse(local=True).local)
        self.assertFalse(self.parse(local=False).local)
        for bad in ("yes", 1, None, [True]):
            with self.subTest(bad=bad), self.assertRaises(ConfigurationError) as caught:
                self.parse(local=bad)
            self.assertIn("local must be true or false", str(caught.exception))
        with self.assertRaises(ConfigurationError):
            self.parse(extra_field=1)

    def test_the_digest_of_an_allowlist_that_never_says_local_is_what_it_was(self) -> None:
        self.assertNotIn("local", self.parse().to_object())
        self.assertEqual(True, self.parse(local=True).to_object()["local"])

    def test_the_shipped_allowlist_marks_nothing_local(self) -> None:
        shipped = Path(adapter_allowlist.__file__).parents[2] / "config" / "adapters.json"
        for item in json.loads(shipped.read_text())["implementations"]:
            self.assertFalse(item.get("local", False))

    def loaded(self, *, local: bool, offline: bool, images: bool = True):
        entry = adapter_allowlist.AllowlistEntry("x-v1", "m", "A", None, "assistant", "kind-x", "p", ("complete",), local)
        implementation = SimpleNamespace(descriptor=SimpleNamespace(supports_offline=offline), accepts_images=images)
        return SimpleNamespace(loaded={"x-v1": SimpleNamespace(entry=entry, implementation=implementation)})

    def settings(self, state: str = "on"):
        return SimpleNamespace(state=state, readable=True, skills=[], mcp_connections=[])

    def build(self, loaded, state: str = "on", **extra):
        return capability_registry.build(record=lambda: self.settings(state), loaded=lambda: loaded, route_configured=lambda: True, can_read=None, **extra)

    def test_local_image_analysis_follows_the_flag_and_never_offline_capable(self) -> None:
        for local, offline, expected in ((True, False, True), (False, True, False), (True, True, True), (False, False, False)):
            with self.subTest(local=local, offline=offline):
                shown = self.build(self.loaded(local=local, offline=offline), state="off")
                self.assertEqual(expected, shown["image_analysis"]["local"]["available"])
                self.assertEqual(expected, shown["image_analysis"]["available"])
                self.assertEqual(1 if local else 0, shown["adapters"]["local"])
                self.assertEqual(1 if offline else 0, shown["adapters"]["offline_capable"])
        self.assertFalse(self.build(self.loaded(local=True, offline=False, images=False))["image_analysis"]["local"]["available"], "local but takes no images")
        kinds = self.build(self.loaded(local=True, offline=False), show_kinds=True)["adapters"]["kinds"]
        self.assertEqual([{"kind": "kind-x", "profile_type": "assistant", "accepts_images": True, "offline_capable": False, "local": True}], kinds)

    def test_the_attachments_section_says_what_this_reader_can_do_and_the_docx_parser(self) -> None:
        shown = self.build(self.loaded(local=False, offline=False))
        work = shown["attachments"]["work_messages"]
        self.assertTrue(work["available"])
        self.assertEqual(20, work["max_files"])
        self.assertIn(DOCX_TYPE, shown["attachments"]["attachment_types"]["documents"])
        self.assertIn("image/png", shown["attachments"]["attachment_types"]["images"])
        self.assertIn("docx", shown["parsers"])
        refused = self.build(self.loaded(local=False, offline=False), upload_refusal="These credentials cannot ask for work.")
        self.assertEqual({"available": False, "reason": "These credentials cannot ask for work."}, refused["attachments"]["work_messages"])
        missing = capability_registry.build(record=lambda: self.settings(), loaded=lambda: self.loaded(local=False, offline=False), route_configured=lambda: True, can_read=None,
                                            which=lambda name: "/usr/bin/" + name, isfile=lambda path: False)
        self.assertFalse(missing["parsers"]["docx"]["available"])
        self.assertIn("not installed", missing["parsers"]["docx"]["reason"])


# ------------------------------------------------------------------------------------------------------------ the world
class AttachWorld(DocumentMixin, ProjectWorld):
    """Alice owns a project (and its repository), Bob is a collaborator, Dana is no member.  Cloud connections are on and the repository is granted (the planner mocks answer both routes)."""

    def setUp(self) -> None:
        super().setUp()
        self.project = self.begin(text="First request")["work_project_id"]
        self.share(self.project, "Bob", "collaborator")
        self.clock.advance(seconds=5)

    # ---- files
    def up(self, name: str, data: bytes, device: str = "alice-phone", declared: str | None = None) -> str:
        return self.uploaded(name, data, self.people[device], declared)["document_id"]

    def submit(self, ids: list[str], text: str = "Look at the attachment", device: str = "alice-phone", **params: object) -> dict:
        params.setdefault("work_project_id", self.project)
        return self.submit_work(text, token=self.people[device], repository_id=REPOSITORY, risk="LOW", document_ids=ids, **params)

    def cloud_events(self, request_id: str) -> list[str]:
        return [row[0] for row in self.sql("SELECT choice FROM request_cloud_events WHERE request_id=? ORDER BY event_id", request_id)]

    def decisions(self, source: str = "cloud_analysis") -> list[dict]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("SELECT d.*,(SELECT e.state FROM decision_events e WHERE e.decision_id=d.decision_id ORDER BY e.event_id DESC LIMIT 1) AS state FROM decisions d WHERE d.source=? "
                                      "ORDER BY d.created_at,d.decision_id", (source,)).fetchall()
        return [dict(row) for row in rows]

    def sweep(self) -> dict:
        return self.service.project_projector.run_once()

    def answer(self, device: str, decision: str, choice: str = "recommended") -> tuple[int, dict]:
        return self.try_intent(device, "decision.answer", decision, {"choice": choice})

    def planner_calls(self) -> int:
        return self.codex.complete.call_count + self.local_planner.complete.call_count

    def state_of(self, request_id: str) -> str:
        return self.service._requests().get(request_id)["state"]

    def held_picture_request(self, **params: object) -> tuple[str, str]:
        """A request with one picture: it waits (nothing planned), and the next pass of the projector asks.  Returns (request id, decision id)."""
        before = self.planner_calls()
        result = self.submit([self.up("shot.png", PNG)], **params)
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", result["state"], result)
        self.assertEqual(before, self.planner_calls(), "nothing was planned or sent anywhere")
        self.sweep()
        found = [item for item in self.decisions() if item["source_ref"] == result["request_id"]]
        self.assertEqual(1, len(found), self.decisions())
        return result["request_id"], found[0]["decision_id"]

    def set_cloud(self, *, connections: str | None = None, lock: bool | None = None) -> None:
        store = SettingsStore(self.db)
        changes: dict[str, object] = {}
        if connections is not None:
            changes[CONNECTIONS] = connections
        if lock is not None:
            changes[LOCK] = lock
        store.change(changes, based_on=store.current().version, actor="test", reason="test setup", may_remove_lock=True)


# ------------------------------------------------------------------------------------------------------------ instructions hold files
class InstructionFilesTests(AttachWorld):
    def setUp(self) -> None:
        super().setUp()
        self.finish_first()
        self.people["alice-long"], _ = self.token_principal("alice-long", "human", *ACTION_SCOPES, seconds=30 * 86400)      # (the clock is moved by days below; the ordinary tokens last an hour)
        self.accounts.attach("alice-long", "Alice", actor="test")

    def finish_first(self) -> None:
        first = self.sql("SELECT request_id FROM work_project_requests")[0][0]
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_link", self.project, repository_id=REPOSITORY)[0])
        self.act("request.cancel", first, {"reason": "test"}, self.people["alice-phone"])

    def queue(self, ids: list[str], text: str = "Read the notes", device: str = "alice-phone", **extra: object) -> tuple[int, dict]:
        return self.try_intent(device, "project.instruction.queue", self.project, {"text": text, "document_ids": ids, **extra})

    def test_a_queued_instruction_holds_the_files_and_the_thread_and_the_list_show_them(self) -> None:
        note, other = self.up("notes.md", NOTE), self.up("data.csv", b"a,b\n1,2\n")
        status, body = self.queue([note, other])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        instruction = body["result"]["instruction_id"]
        self.assertEqual([note, other], [row[0] for row in self.sql("SELECT document_id FROM project_instruction_documents WHERE instruction_id=? ORDER BY rowid", instruction)])
        listed = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/instructions")[1]["instructions"][-1]
        self.assertEqual(["notes.md", "data.csv"], [item["name"] for item in listed["attachments"]])
        self.assertEqual({"document_id": note, "name": "notes.md", "media_type": "text/markdown", "size_bytes": len(NOTE), "kind": "text", "parse": "plain", "parse_words": "Text: read as it is.",
                          "removed": False, "download": f"/api/v1/documents/{note}"}, listed["attachments"][0])
        self.sweep()
        page = self.read("alice-phone", f"/api/v1/work-projects/{self.project}/messages")[1]["messages"]
        queued = [m for m in page if m["refs"].get("instruction") == instruction and m["kind"] == "operator"][0]
        self.assertEqual(["notes.md", "data.csv"], [item["name"] for item in queued["attachments"]])
        self.assertNotIn("digest", json.dumps(queued["attachments"]), "never a digest, path or content")

    def test_the_files_are_judged_like_a_directions(self) -> None:
        mine = self.up("a.md", NOTE)
        theirs = self.up("b.md", NOTE, device="bob-phone")
        status, body = self.queue([theirs])
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), "someone else's upload")
        self.assertEqual([], self.sql("SELECT * FROM project_instructions WHERE text='Read the notes'"))
        self.assertIn("Nothing was queued", json.dumps(body))
        self.assertEqual(200, self.queue([mine])[0])
        self.assertNotEqual("SUCCEEDED", self.queue([mine])[1].get("outcome"), "already held by an instruction")
        secret = self.up("env.txt", b"password: AKIAABCDEFGHIJKLMNOP\n")
        self.assertIn("may contain secrets", json.dumps(self.queue([secret])[1]))
        status, body = self.queue([secret], send_anyway=[secret])
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual([(1,)], self.sql("SELECT send_anyway FROM project_instruction_documents WHERE document_id=?", secret))
        many = []
        with closing(sqlite3.connect(self.db.path)) as connection:      # (21 waiting uploads: the upload limits themselves are tested elsewhere)
            for number in range(21):
                connection.execute("INSERT INTO request_documents(document_id,digest,name,media_type,size_bytes,uploader,uploaded_at,scan_status,scan_summary) VALUES(?,?,?,?,?,?,?,?,?)",
                                   (f"doc-{number:016x}", f"{number:064x}", f"f{number}.md", "text/markdown", 5, self.principal("alice-phone").principal_id, self.clock().astimezone(UTC).isoformat(timespec="seconds"), "clean", "ok"))
                many.append(f"doc-{number:016x}")
            connection.commit()
        self.assertIn(self.queue(many)[0], (400, 422), "at most 20 files")
        self.assertEqual(400, self.try_intent("alice-phone", "project.instruction.queue", self.project, {"text": "x", "send_anyway": [mine]})[0])

    def test_files_are_not_swept_while_the_instruction_waits_but_are_after_it_is_withdrawn(self) -> None:
        document = self.up("notes.md", NOTE)
        instruction = self.queue([document])[1]["result"]["instruction_id"]
        self.clock.advance(seconds=3 * 86400)
        self.assertEqual(0, self.service.documents.sweep()["expired"], "held by a waiting instruction")
        self.assertEqual(1, len(self.sql("SELECT 1 FROM request_documents WHERE document_id=?", document)))
        self.assertEqual(200, self.try_intent("alice-long", "project.instruction.withdraw", instruction, {})[0])
        self.assertEqual(1, self.service.documents.sweep()["expired"], "released to the normal sweep")
        self.assertEqual([], self.sql("SELECT 1 FROM request_documents WHERE document_id=?", document))

    def test_when_the_instruction_starts_its_files_are_attached_to_its_request_even_after_a_day(self) -> None:
        document = self.up("notes.md", NOTE)
        instruction = self.queue([document], text="Use the notes")[1]["result"]["instruction_id"]
        self.clock.advance(seconds=2 * 86400)
        self.sweep()
        request_id = self.sql("SELECT request_id FROM project_instruction_events WHERE instruction_id=? AND state='STARTED'", instruction)[0][0]
        row, = self.sql("SELECT request_id,attached_by,direction_id FROM request_documents WHERE document_id=?", document)
        self.assertEqual((request_id, "alice-phone", None), row)
        self.assertEqual(["notes.md"], [item["name"] for item in self.service.documents.for_request(request_id)])
        self.assertEqual("text/markdown", self.service.documents.for_request(request_id)[0]["media_type"])
        self.sweep()
        page = self.read("alice-long", f"/api/v1/work-projects/{self.project}/messages?limit=200")[1]["messages"]
        started = [m for m in page if m["kind"] == "operator" and m["refs"].get("request") == request_id]
        self.assertEqual(["notes.md"], [item["name"] for item in started[0]["attachments"]], "the request's own text shows the files attached to it")

    def test_a_file_that_went_missing_withdraws_the_instruction_in_plain_words(self) -> None:
        document = self.up("notes.md", NOTE)
        self.pause_project()
        instruction = self.queue([document])[1]["result"]["instruction_id"]
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE request_documents SET removed_at='2026-10-29T00:00:00+00:00',removed_reason='gone' WHERE document_id=?", (document,))
            connection.commit()
        self.resume_project()
        self.sweep()
        state, reason = self.sql("SELECT state,reason_code FROM project_instruction_events WHERE instruction_id=? ORDER BY event_id DESC LIMIT 1", instruction)[0]
        self.assertEqual(("WITHDRAWN", "refused"), (state, reason))
        self.assertIn("not available any more", self.sql("SELECT body FROM project_messages WHERE source_event=?", f"instruction:{instruction}:withdrawn")[0][0])

    def pause_project(self) -> None:
        self.assertEqual("SUCCEEDED", self.intent("alice-phone", "work_project.pause", self.project, reason="test")[1].get("outcome"))

    def resume_project(self) -> None:
        self.assertEqual("SUCCEEDED", self.intent("alice-phone", "work_project.resume", self.project)[1].get("outcome"))


# ------------------------------------------------------------------------------------------------------------ the cloud_analysis decision
class AnalysisDecisionTests(AttachWorld):
    def test_text_that_can_be_read_here_needs_no_decision_and_plans_at_once(self) -> None:
        result = self.submit([self.up("notes.md", NOTE)])
        self.assertEqual("PLAN_READY", self.state_of(result["request_id"]))
        self.sweep()
        self.assertEqual([], self.decisions())

    def test_a_picture_holds_the_request_and_one_decision_is_asked_once(self) -> None:
        request_id, decision = self.held_picture_request()
        row, = self.decisions()
        self.assertEqual(self.project, row["work_project_id"])
        self.assertIn("No local image or document analysis is available for this request.", row["prompt"])
        self.assertIn("1 picture", row["prompt"])
        recommended = json.loads(row["recommended_json"])
        self.assertEqual({"label": "Allow cloud access for this request", "action": "request.allow_cloud"}, {k: recommended[k] for k in ("label", "action")})
        self.assertTrue(recommended.get("description"))  # FC-31.7a: each option carries a plain description
        alternative = json.loads(row["alternative_json"])
        self.assertEqual({"label": "Continue without image or document analysis", "action": "request.continue_without_analysis"}, {k: alternative[k] for k in ("label", "action")})
        self.assertTrue(alternative.get("description"))
        self.assertEqual(0, row["allows_text"])
        self.assertEqual("PENDING", row["state"])
        self.sweep()
        self.sweep()
        self.assertEqual(1, len(self.decisions()), "created once")
        view = self.service._requests().get(request_id)
        self.assertEqual(("NEEDS_ANALYSIS_CHOICE", "Waiting for your choice about the attachments"), (view["state"], view["state_label"]))
        self.assertTrue(view["can_cancel"])
        self.assertNotIn("ALLOW", self.cloud_events(request_id), "no consent was recorded")
        message = self.sql("SELECT kind,body FROM project_messages WHERE source_event=?", f"decision:{decision}:pending")[0]
        self.assertEqual("decision", message[0])
        self.assertIn("Allow cloud access for this request", message[1])

    def test_allow_records_the_requests_consent_and_planning_goes_on(self) -> None:
        request_id, decision = self.held_picture_request()
        status, body = self.answer("alice-phone", decision)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("request.allow_cloud", body["result"]["applied"])
        self.assertIn("ALLOW", self.cloud_events(request_id))
        self.assertEqual("PLAN_READY", self.state_of(request_id))
        self.assertGreaterEqual(self.planner_calls(), 1)
        self.assertEqual(["PENDING", "ANSWERED", "APPLIED"], [row[0] for row in self.sql("SELECT state FROM decision_events WHERE decision_id=? ORDER BY event_id", decision)])
        self.sweep()
        self.assertEqual(1, len(self.decisions()), "never asked again")
        self.assertEqual("APPLIED", self.decisions()[0]["state"])

    def test_continue_plans_with_the_parsed_text_only_says_so_and_sends_nothing_to_the_cloud(self) -> None:
        request_id, decision = self.held_picture_request()
        status, body = self.answer("alice-phone", decision, "alternative")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("request.continue_without_analysis", body["result"]["applied"])
        self.assertEqual("PLAN_READY", self.state_of(request_id))
        self.assertNotIn("ALLOW", self.cloud_events(request_id), "no consent for the cloud was recorded")
        self.sweep()
        bodies = [row[0] for row in self.sql("SELECT body FROM project_messages WHERE work_project_id=? ORDER BY seq", self.project)]
        self.assertTrue(any("Pictures, and documents that could not be read as text, were not analyzed and were not sent to the cloud." in text for text in bodies), bodies)
        self.assertEqual(1, len(self.decisions()))
        context = [call.args[0].context for call in self.local_planner.complete.call_args_list + self.codex.complete.call_args_list][-1]
        pictures = [entry for entry in (context.get("request_documents") or {}).get("documents", []) if entry.get("attached_as_picture")]
        self.assertEqual([], pictures, "no picture was handed to any route")

    def test_cloud_already_allowed_for_the_request_asks_nothing(self) -> None:
        result = self.submit([self.up("shot.png", PNG)], allow_cloud=True)
        self.assertEqual("PLAN_READY", self.state_of(result["request_id"]))
        self.sweep()
        self.assertEqual([], self.decisions())

    def test_a_local_image_route_means_no_decision_and_offline_capable_alone_does_not(self) -> None:
        with patch.object(self.service, "_local_image_reading", return_value=True):
            self.service._requests_cache = None
            result = self.submit([self.up("shot.png", PNG)])
            self.assertEqual("PLAN_READY", self.state_of(result["request_id"]))
        self.service._requests_cache = None
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.submit([self.up("other.png", PNG + b"1")])["state"])

    def test_a_qualified_local_picture_reader_asks_nothing_and_none_asks_the_question(self) -> None:
        """FC-32.4, acceptance 2 and 3: the hold follows the route helper; no picture bytes are written to the audit trail or the messages."""
        import base64
        from forgecommand.job_routes import JobRoutes, LocalPictureReaders
        with patch.object(JobRoutes, "local_picture_readers", return_value=LocalPictureReaders(("local-large",), None, 1)):
            result = self.submit([self.up("shot.png", PNG)])
            self.assertEqual("PLAN_READY", self.state_of(result["request_id"]))
            self.sweep()
            self.assertEqual([], self.decisions(), "a local route reads the picture: no cloud question")
        self.service._requests_cache = None
        with patch.object(JobRoutes, "local_picture_readers", return_value=LocalPictureReaders((), "none")):
            self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.submit([self.up("other.png", PNG + b"1")])["state"], "a flagged endpoint whose picture case has not passed")
        encoded = base64.b64encode(PNG).decode()[:40]
        for table in ("audit_events", "project_messages"):
            self.assertNotIn(encoded, json.dumps(self.sql(f"SELECT * FROM {table}")), table)

    def test_a_request_with_more_pictures_than_the_local_reader_takes_still_asks_the_question(self) -> None:
        """FC-32.4 repair: readable locally only when every eligible picture fits max_pictures; exactly max_pictures asks nothing, one more asks."""
        from forgecommand.job_routes import JobRoutes, LocalPictureReaders
        reader = LocalPictureReaders(("local-large",), None, 2)
        with patch.object(JobRoutes, "local_picture_readers", return_value=reader):
            fits = self.submit([self.up("one.png", PNG + b"1"), self.up("two.png", PNG + b"2")])
            self.assertEqual("PLAN_READY", self.state_of(fits["request_id"]))
            self.sweep()
            self.assertEqual([], self.decisions(), "exactly max_pictures: no question")
            self.service._requests_cache = None
            over = self.submit([self.up("a.png", PNG + b"a"), self.up("b.png", PNG + b"b"), self.up("c.png", PNG + b"c")])
            self.assertEqual("NEEDS_ANALYSIS_CHOICE", over["state"], "max_pictures + 1: the person is asked, nothing is dropped unannounced")
            self.sweep()
            self.assertEqual(1, len(self.decisions()))
            self.assertIn("3 pictures", self.decisions()[0]["prompt"])

    def test_the_intent_check_takes_the_request_s_picture_count(self) -> None:
        from forgecommand.job_routes import LocalPictureReaders
        routes = SimpleNamespace(local_picture_readers=lambda kinds: LocalPictureReaders(("local-large",), None, 2))
        with patch.object(self.service, "_controller", return_value=SimpleNamespace(job_routes=lambda: routes)):
            self.assertEqual([True, True, True, False], [self.service._local_image_reading(count) for count in (None, 0, 2, 3)])

    def test_the_local_flag_alone_no_longer_reaches_the_gate_it_must_be_a_usable_planner_route(self) -> None:
        """FC-32.4 closes the FC-32.3 gap: an allowlisted kind marked local that takes images skips the question only when it is a usable non-cloud planner route."""
        from forgecommand.job_routes import LocalPictureReaders
        for flag, offline in ((True, False), (False, True)):
            entry = adapter_allowlist.AllowlistEntry("x-v1", "m", "A", None, "assistant", "kind-x", "p", ("complete",), flag)
            adapters = SimpleNamespace(loaded={"x-v1": SimpleNamespace(entry=entry, implementation=SimpleNamespace(descriptor=SimpleNamespace(supports_offline=offline), accepts_images=True))})
            seen: list[list[str]] = []
            routes = SimpleNamespace(local_picture_readers=lambda kinds: seen.append(list(kinds)) or LocalPictureReaders((), "none"))
            with patch.object(self.service, "_lifecycle", return_value=SimpleNamespace(loaded=adapters)), patch.object(self.service, "_controller", return_value=SimpleNamespace(job_routes=lambda: routes)):
                self.assertFalse(self.service._local_image_reading(), (flag, offline))
            self.assertEqual([["kind-x"]] if flag else [[]], seen, "only a kind that takes images and is marked local is handed to the route check")
        routes = SimpleNamespace(local_picture_readers=lambda kinds: LocalPictureReaders(("local-large",), None))
        with patch.object(self.service, "_controller", return_value=SimpleNamespace(job_routes=lambda: routes)):
            self.assertTrue(self.service._local_image_reading(), "a usable qualified local planner route that reads pictures")

    def test_a_document_that_could_not_be_read_also_asks(self) -> None:
        with patch.object(Documents, "needs_reading", return_value={"pictures": 0, "unread": 2}):
            result = self.submit([self.up("notes.md", NOTE)])
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", result["state"])
        self.sweep()
        self.assertIn("2 documents that could not be read as text", self.decisions()[0]["prompt"])

    def test_under_the_lock_or_with_connections_off_only_continue_is_offered_with_the_reason(self) -> None:
        for kwargs, words in (({"lock": True}, "air-gapped lock is on"), ({"lock": False, "connections": "off"}, "Cloud connections are off")):
            self.set_cloud(**kwargs)
            request_id, decision = self.held_picture_request()
            row = [item for item in self.decisions() if item["decision_id"] == decision][0]
            self.assertIsNone(row["recommended_json"], kwargs)
            self.assertIn("Continue without image or document analysis", row["alternative_json"])
            self.assertIn(words, row["prompt"])
            self.assertIn("only choice is to continue", row["prompt"])
            self.assertEqual(200, self.answer("alice-phone", decision, "alternative")[0])
            self.assertEqual("PLAN_READY", self.state_of(request_id))
            self.assertNotIn("ALLOW", self.cloud_events(request_id))

    def test_no_cloud_route_offers_only_continue(self) -> None:
        with patch("forgecommand.intents.cloud_route_configured", return_value=False):
            request_id, decision = self.held_picture_request()
        row = [item for item in self.decisions() if item["decision_id"] == decision][0]
        self.assertIsNone(row["recommended_json"])
        self.assertIn("no cloud route is set up", row["prompt"])

    def test_the_lock_engaged_while_pending_refuses_allow_at_answer_time_and_changes_nothing(self) -> None:
        before = self.planner_calls()
        request_id, decision = self.held_picture_request()
        self.set_cloud(lock=True)
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), "the card was read before the lock; the settings are part of what it is bound to")
        # a fresh read of the card, then the answer: refused in the executor with the reason
        reading = self.get(f"/api/v1/intents/precondition?type=decision.answer&target={decision}", self.people["alice-phone"])[2]
        envelope = self.service.new_envelope("decision.answer", decision, {"choice": "recommended"}, idempotency_key="k-lock", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual("FAILED", body.get("outcome"), body)
        self.assertIn("air-gapped lock is on", json.dumps(body))
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.state_of(request_id))
        self.assertEqual("PENDING", self.decisions()[0]["state"])
        self.assertNotIn("ALLOW", self.cloud_events(request_id))
        self.assertEqual(before, self.planner_calls(), "nothing was planned")

    def test_authority_is_what_allow_cloud_needs_and_a_stale_digest_is_a_412(self) -> None:
        request_id, decision = self.held_picture_request()
        self.assertEqual(404, self.answer("dana-phone", decision)[0], "no member: the project is not known")
        for device, name in (("bob-phone", "collaborator without the right to grant cloud use"), ("dana-phone", "no member")):
            for choice in ("recommended", "alternative"):
                status, body = self.answer(device, decision, choice)
                self.assertIn(status, (403, 404, 422), (name, choice, body))
                if device == "bob-phone":
                    self.assertIn("Ask an administrator to allow cloud access", json.dumps(body), "the words allow_cloud gives")
                self.assertEqual("PENDING", self.decisions()[0]["state"])
        self.assertEqual("NEEDS_ANALYSIS_CHOICE", self.state_of(request_id))
        # a viewer reads but cannot answer
        self.share(self.project, "Dana", "viewer")
        self.assertEqual(403, self.answer("dana-phone", decision)[0])
        # the same answer as the owner needs the digest the card was read with
        reading = self.get(f"/api/v1/intents/precondition?type=decision.answer&target={decision}", self.people["alice-phone"])[2]
        self.set_cloud(connections="off")
        envelope = self.service.new_envelope("decision.answer", decision, {"choice": "recommended"}, idempotency_key="k-stale", precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people["alice-phone"])
        self.assertEqual(412, status, body)
        self.assertEqual("PENDING", self.decisions()[0]["state"])
        # an administrator may answer (the same rule allow_cloud applies)
        self.set_cloud(connections="on")
        self.assertEqual("SUCCEEDED", self.answer("root-phone", decision)[1].get("outcome"))
        self.assertIn("ALLOW", self.cloud_events(request_id))

    def test_cancelling_the_held_request_settles_the_question_and_a_second_answer_changes_nothing(self) -> None:
        request_id, decision = self.held_picture_request()
        self.assertEqual("SUCCEEDED", self.act("request.cancel", request_id, {"reason": "test"}, self.people["alice-phone"])[2].get("outcome"))
        self.sweep()
        self.assertEqual("SUPERSEDED", self.decisions()[0]["state"])
        status, body = self.answer("alice-phone", decision)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"))
        self.assertEqual([], [item for item in self.cloud_events(request_id) if item == "ALLOW"])

    def test_allowing_cloud_on_the_requests_own_card_answers_the_question_too(self) -> None:
        request_id, decision = self.held_picture_request()
        status, _h, body = self.act("request.allow_cloud", request_id, {}, self.people["alice-phone"])
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        self.sweep()
        self.assertEqual("SUPERSEDED", self.decisions()[0]["state"])
        self.assertEqual("PLAN_READY", self.state_of(request_id))
        self.assertEqual(1, len(self.decisions()))

    def test_a_job_request_never_waits_for_a_person(self) -> None:
        flow = self.service._requests()
        record = {"request_id": "rq-" + "9" * 16}
        with patch.object(Documents, "needs_reading", return_value={"pictures": 1, "unread": 0}):
            self.assertIsNone(flow._hold_for_analysis({**record, "analysis_choice": "text_only"}, resolved=REPOSITORY, members=None, source="api", synchronous=True, fields={}))


# ------------------------------------------------------------------------------------------------------------ downloads and purge
class DownloadTests(AttachWorld):
    def attached(self, name: str = "notes.md", data: bytes = NOTE) -> tuple[str, str]:
        document = self.up(name, data)
        request_id = self.submit([document])["request_id"]
        return request_id, document

    def test_a_member_gets_the_file_as_a_download_with_the_safe_headers(self) -> None:
        _request, document = self.attached("page.md", b"# <script>alert(1)</script>\n")
        for device in ("alice-phone", "bob-phone", "root-phone"):
            status, headers, body = self.download(document, self.people[device])
            self.assertEqual(200, status, device)
            self.assertEqual("application/octet-stream", headers["content-type"])
            self.assertTrue(headers["content-disposition"].startswith('attachment; filename="page.md"'), headers["content-disposition"])
            self.assertEqual("nosniff", headers["x-content-type-options"])
            self.assertEqual("sandbox", headers["content-security-policy"])
            self.assertEqual("no-store", headers["cache-control"])
            self.assertNotIn("inline", headers["content-disposition"])
        self.share(self.project, "Dana", "viewer")
        self.assertEqual(200, self.download(document, self.people["dana-phone"])[0], "a viewer is a reader")

    def test_a_header_is_never_sent_twice(self) -> None:
        import http.client
        _request, document = self.attached()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", f"/api/v1/documents/{document}", headers=self.bearer(self.people["alice-phone"]))
        response = connection.getresponse()
        response.read()
        names = [name.lower() for name, _value in response.getheaders()]
        connection.close()
        self.assertEqual(1, names.count("content-security-policy"))
        self.assertEqual(1, names.count("x-content-type-options"))
        self.assertEqual(1, names.count("cache-control"))

    def test_a_non_member_and_a_missing_document_get_the_same_not_found(self) -> None:
        _request, document = self.attached()
        status, _h, body = self.download(document, self.people["dana-phone"])
        missing_status, _h, missing = self.download("doc-" + "0" * 16, self.people["dana-phone"])
        self.assertEqual((404, 404), (status, missing_status))
        self.assertEqual(body["error"], missing["error"])
        self.assertEqual(body["message"].replace(document, "X"), missing["message"].replace("doc-" + "0" * 16, "X"), "the same words")

    def test_a_removed_document_and_a_blocked_account_get_not_found(self) -> None:
        request_id, document = self.attached()
        self.assertEqual(200, self.download(document, self.people["bob-phone"])[0])
        self.accounts.block("Bob", actor="test") if hasattr(self.accounts, "block") else None
        if hasattr(self.accounts, "block"):
            self.assertIn(self.download(document, self.people["bob-phone"])[0], (403, 404))
        self.service.documents.remove_for_request(request_id, "test")
        self.assertEqual(404, self.download(document, self.people["alice-phone"])[0])

    def test_a_file_held_by_a_queued_instruction_is_for_its_uploader_only_until_it_is_attached(self) -> None:
        document = self.up("held.md", NOTE)
        self.assertEqual(200, self.download(document, self.people["alice-phone"])[0])
        self.assertEqual(404, self.download(document, self.people["bob-phone"])[0])


class PurgeTests(AttachWorld):
    def test_a_purge_removes_the_projects_documents_and_files_and_keeps_another_projects(self) -> None:
        attached = self.up("notes.md", NOTE)
        self.submit([attached])
        waiting = self.up("held.md", NOTE + b"more")
        self.assertEqual(200, self.try_intent("alice-phone", "project.instruction.queue", self.project, {"text": "Later", "document_ids": [waiting]})[0])
        other_project = self.begin(text="Another project", repository_id=REPOSITORY)["work_project_id"]
        kept = self.up("keep.md", b"keep this\n")
        self.submit([kept], work_project_id=other_project)
        kept_digest = self.sql("SELECT digest FROM request_documents WHERE document_id=?", kept)[0][0]
        directory = self.service.documents.directory()
        files_before = set(p.name for p in directory.iterdir())
        digests = {row[0] for row in self.sql("SELECT digest FROM request_documents WHERE document_id IN (?,?)", attached, waiting)}
        self.assertTrue(digests <= files_before)
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("UPDATE work_projects SET state='DELETED',deleted_at='2026-01-01T00:00:00+00:00',retention_days=1 WHERE work_project_id=?", (self.project,))
            connection.commit()
        now = datetime(2026, 10, 29, tzinfo=UTC)
        with self.db.transaction(immediate=False) as connection:
            found = [item for item in work_project_purge.candidates(connection, now) if item["work_project_id"] == self.project][0]
        removed = work_project_purge.purge(self.db, self.project, expected_identity=found["identity"], plan_digest="d" * 64, actor="test", now=now, documents=self.service.documents)
        self.assertEqual(1, removed["project_instruction_documents"])
        self.assertEqual([], self.sql("SELECT 1 FROM project_instruction_documents"))
        self.assertEqual([], self.sql("SELECT 1 FROM request_documents WHERE document_id=?", waiting), "the upload that was never attached is deleted")
        row, = self.sql("SELECT removed_at,removed_reason FROM request_documents WHERE document_id=?", attached)
        self.assertEqual("the work project was purged", row[1])
        self.assertTrue(row[0])
        self.assertFalse(digests & set(p.name for p in directory.iterdir()), "their stored files are gone")
        self.assertEqual(404, self.download(attached, self.people["alice-phone"])[0])
        self.assertIn(kept_digest, set(p.name for p in directory.iterdir()), "another project's file is kept")
        self.assertEqual(200, self.download(kept, self.people["alice-phone"])[0])
        audit = [json.loads(r[0]) for r in self.sql("SELECT details_json FROM audit_events WHERE event_type='WORK_PROJECT_PURGED'")][-1]
        self.assertEqual(2, audit["documents"])


class NoNamesTests(unittest.TestCase):
    def test_the_new_modules_name_no_model_vendor_or_product(self) -> None:
        import re
        banned = re.compile(r"codex|claude|opus|sonnet|haiku|gemini|qwen|openai|anthropic|gpt-|llama|ollama", re.I)
        for name in ("docx_extract.py", "decisions.py", "capability_registry.py", "project_instructions.py", "work_project_purge.py"):
            source = (Path(database_module.__file__).parent / name).read_text(encoding="utf-8")
            self.assertIsNone(banned.search(source), name)
        self.assertIsNone(banned.search(SCRIPT.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
