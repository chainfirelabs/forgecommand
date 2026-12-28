"""FC-QUAL-FAST QF-6e1: the durable once-per-window marker of unattended renewal (contract R7, S7).

Schema 90 gives a Fleet requalification job a ``renewal_key``; ``renewal_key()`` makes it from the expiring records a job would renew; ``unattended_suppressed`` and ``start_unattended`` use it so
the same renewal is not tried again by the controller on its own, whatever came of the first try, until a person has renewed from the Status page."""
from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from forgecommand import database as database_module, fleet_requalify as fr, qualification_run as qrun, timeline
from forgecommand.database import CURRENT_SCHEMA_VERSION, MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from tests import fast_fixtures
from tests import test_qf6d2_unattended_activation as qf6d2
from tests.schema_downgrade import drop_schema90_objects
from tests.test_qf6d1_unattended_columns import insert, job_row, unattended
from tests.test_schema_upgrade_equivalence import _snapshot

KEY = qf6d2.KEY
OTHER = "b" * 64
RECORDS = [("q-1", "1" * 64, "2026-12-01T00:00:00+00:00"), ("q-2", "2" * 64, "2026-12-02T00:00:00+00:00")]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


def job_id(number: int) -> str:
    return "rj-" + f"{number:016x}"


class SchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()

    def test_the_script_and_plan_are_pinned(self) -> None:
        script = Path(database_module.__file__).parent / "migrations" / "090_requalify_renewal_key.sql"
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), MIGRATION_DIGESTS[90])
        self.assertEqual(("_verify_requalify_renewal_key_shape",), MIGRATION_STEPS[90].verifiers)
        self.assertTrue(MIGRATION_STEPS[90].atomic)
        self.assertTrue(script.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 90;"))

    def test_a_fresh_install_has_the_column_and_the_trigger(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("renewal_key", [row[1] for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")][-1])
            self.assertIn("fleet_requalify_jobs_renewal_key_insert", {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'")})

    def test_an_upgrade_from_89_keeps_every_row_with_a_null_key_and_equals_a_fresh_install(self) -> None:
        fresh = _snapshot(self.path)
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema90_objects(connection)
            connection.execute("PRAGMA user_version=89")
            insert(connection, job_row("FAILED", job_id(7), hold_deadline_at="2026-11-01T00:00:00+00:00"))
            connection.execute("INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,dispatch_before_json,endpoints_json,created_at,updated_at,finished_at,"
                               "trigger,renewal_setting_version,renewal_enabled_by) VALUES(?,'NEEDS_PERSON','fleet-one',?, 'e1','EXPIRING','x','{}','[]','2026-11-01T00:00:00+00:00','2026-11-01T00:00:00+00:00',"
                               "'2026-11-01T00:00:00+00:00','unattended',3,'admin-1')", (job_id(8), "a" * 64))      # a job schema 89 recorded: unattended, and no key
            insert(connection, job_row("REQUALIFYING", job_id(9)))
            connection.commit()
            before = [tuple(row) for row in connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY rowid")]
            self.assertEqual(3, len(before))
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            after = [tuple(row) for row in connection.execute("SELECT * FROM fleet_requalify_jobs ORDER BY rowid")]
            self.assertEqual([row + (None,) for row in before], after)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))
            self.assertEqual({"fleet_requalify_jobs_immutable_fields", "fleet_requalify_jobs_immutable_finished", "fleet_requalify_jobs_immutable_delete", "fleet_requalify_jobs_renewal_key_insert"},
                             {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='fleet_requalify_jobs'")})
            with self.assertRaisesRegex(sqlite3.IntegrityError, "immutable"):          # the rules of schemas 87 and 89 are kept
                connection.execute("UPDATE fleet_requalify_jobs SET hold_deadline_at='2026-10-01T00:00:00+00:00' WHERE job_id=?", (job_id(7),))
        Database(self.path).migrate()                                                    # a current database opens again unchanged
        self.assertEqual(set(fresh) - {("table", "fleet_requalify_jobs")}, set(_snapshot(self.path)) - {("table", "fleet_requalify_jobs")})

    def test_a_new_unattended_job_must_carry_a_key_and_an_attended_job_must_not(self) -> None:
        bad = {
            "unattended without a key": {k: v for k, v in unattended().items() if k != "renewal_key"},
            "unattended with a NULL key": unattended(renewal_key=None),
            "attended with a key": job_row(renewal_key=KEY),
            "key too short": unattended(renewal_key="a" * 63),
            "key too long": unattended(renewal_key="a" * 65),
            "key not lower-case hex": unattended(renewal_key="A" * 64),
            "key with a stray character": unattended(renewal_key="g" * 64),
        }
        with closing(sqlite3.connect(self.path)) as connection:
            for name, row in bad.items():
                with self.subTest(name), self.assertRaises(sqlite3.IntegrityError):
                    insert(connection, row)
            self.assertEqual(0, connection.execute("SELECT COUNT(*) FROM fleet_requalify_jobs").fetchone()[0])
            insert(connection, unattended(job_id=job_id(1), renewal_key=KEY))             # the good shapes are accepted
            insert(connection, job_row("FAILED", job_id(2)))

    def test_the_key_is_immutable(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            insert(connection, unattended(job_id=job_id(1)))
            insert(connection, job_row("FAILED", job_id(2)))
            for statement in ("UPDATE fleet_requalify_jobs SET renewal_key='%s' WHERE job_id='%s'" % (OTHER, job_id(1)),
                              "UPDATE fleet_requalify_jobs SET renewal_key=NULL WHERE job_id='%s'" % job_id(1),
                              "UPDATE fleet_requalify_jobs SET renewal_key='%s' WHERE job_id='%s'" % (KEY, job_id(2))):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"):
                    connection.execute(statement)
            connection.execute("UPDATE fleet_requalify_jobs SET message='working' WHERE job_id=?", (job_id(1),))      # the rest of an active job still changes
            self.assertEqual("c" * 64, connection.execute("SELECT renewal_key FROM fleet_requalify_jobs WHERE job_id=?", (job_id(1),)).fetchone()[0])

    def test_the_verifier_notices_a_weakened_object(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_requalify_renewal_key_shape(connection)
            definition = connection.execute("SELECT sql FROM sqlite_master WHERE name='fleet_requalify_jobs_immutable_fields'").fetchone()[0]
            connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
            connection.execute(definition.replace("  OR NEW.renewal_key IS NOT OLD.renewal_key\n", ""))
            with self.assertRaises(Exception):
                Database._verify_requalify_renewal_key_shape(connection)
            connection.execute("DROP TRIGGER fleet_requalify_jobs_immutable_fields")
            connection.execute(definition)
            Database._verify_requalify_renewal_key_shape(connection)
            connection.execute("DROP TRIGGER fleet_requalify_jobs_renewal_key_insert")
            with self.assertRaises(Exception):
                Database._verify_requalify_renewal_key_shape(connection)


class KeyTests(unittest.TestCase):
    def test_it_is_a_deterministic_sha256_hex(self) -> None:
        key = fr.renewal_key(RECORDS)
        self.assertEqual(key, fr.renewal_key(list(RECORDS)))
        self.assertTrue(fr.is_renewal_key(key))

    def test_it_does_not_depend_on_the_order(self) -> None:
        self.assertEqual(fr.renewal_key(RECORDS), fr.renewal_key(reversed(RECORDS)))
        self.assertEqual(fr.renewal_key(RECORDS), fr.renewal_key([list(item) for item in RECORDS][::-1]))

    def test_it_changes_with_the_record_id_the_digest_or_the_expiry(self) -> None:
        base = fr.renewal_key(RECORDS)
        changed = {
            "id": [("q-9", *RECORDS[0][1:]), RECORDS[1]],
            "digest": [(RECORDS[0][0], "9" * 64, RECORDS[0][2]), RECORDS[1]],
            "expiry": [(*RECORDS[0][:2], "2026-12-01T00:00:01+00:00"), RECORDS[1]],
            "one more record": [*RECORDS, ("q-3", "3" * 64, "2026-12-03T00:00:00+00:00")],
            "one fewer record": RECORDS[:1],
        }
        for name, records in changed.items():
            with self.subTest(name):
                self.assertNotEqual(base, fr.renewal_key(records))

    def test_a_datetime_expiry_reads_as_its_utc_text(self) -> None:
        moment = datetime(2026, 12, 1, tzinfo=UTC)
        self.assertEqual(fr.renewal_key([("q-1", "1" * 64, "2026-12-01T00:00:00+00:00")]), fr.renewal_key([("q-1", "1" * 64, moment)]))

    def test_nothing_to_renew_or_a_malformed_record_has_no_key(self) -> None:
        for bad in ([], [("q-1", "1" * 64)], [("q-1", "", "2026-12-01T00:00:00+00:00")], [("q-1", "1" * 64, None)], [None]):
            with self.subTest(bad), self.assertRaises(ValueError):
                fr.renewal_key(bad)

    def test_it_is_not_made_from_an_activation_event(self) -> None:
        self.assertEqual({"records"}, set(fr.renewal_key.__code__.co_varnames[:fr.renewal_key.__code__.co_argcount]))


class SuppressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.addCleanup(self.connection.close)

    def add(self, number: int, trigger: str, state: str = "FAILED", fleet: str = "fleet-one", key: str | None = KEY, **extra) -> str:
        row = unattended(state, job_id=job_id(number), fleet_id=fleet, renewal_key=key) if trigger == "unattended" else job_row(state, job_id(number), fleet_id=fleet)
        insert(self.connection, {**row, **extra})
        return job_id(number)

    def suppressed(self, fleet: str = "fleet-one", key: str = KEY):
        return fr.unattended_suppressed(self.connection, fleet, key)

    def test_nothing_suppresses_when_there_is_no_earlier_job(self) -> None:
        self.assertIsNone(self.suppressed())
        self.add(1, "attended")
        self.assertIsNone(self.suppressed())

    def test_an_earlier_unattended_job_suppresses_whatever_state_it_ended_in(self) -> None:
        for number, state in enumerate(("FAILED", "CANCELED", "NEEDS_PERSON", "DECLINED", "INTERRUPTED", "ACTIVATED", "REQUALIFYING"), start=1):
            with self.subTest(state):
                extra = {"plan_json": "{}", "plan_digest": "b" * 64} if state == "ACTIVATED" else {}
                earlier = self.add(number, "unattended", state, fleet=f"fleet-{state}", **extra)
                self.assertEqual(earlier, self.suppressed(f"fleet-{state}"))

    def test_an_attended_job_recorded_after_it_clears_it(self) -> None:
        self.add(1, "unattended", "NEEDS_PERSON")
        self.assertEqual(job_id(1), self.suppressed())
        self.add(2, "attended", "DECLINED")
        self.assertIsNone(self.suppressed())

    def test_an_attended_job_recorded_before_it_does_not(self) -> None:
        self.add(1, "attended")
        self.add(2, "unattended", "FAILED")
        self.assertEqual(job_id(2), self.suppressed())

    def test_the_order_recorded_decides_not_the_clock(self) -> None:
        self.add(1, "unattended", "FAILED", created_at="2026-11-05T00:00:00+00:00", updated_at="2026-11-05T00:00:00+00:00", finished_at="2026-11-05T00:00:00+00:00")
        self.add(2, "attended", "FAILED", created_at="2026-11-01T00:00:00+00:00", updated_at="2026-11-01T00:00:00+00:00", finished_at="2026-11-01T00:00:00+00:00")      # a clock that stepped back
        self.assertIsNone(self.suppressed())

    def test_another_fleet_is_not_suppressed_and_does_not_clear(self) -> None:
        self.add(1, "unattended", "FAILED")
        self.assertIsNone(self.suppressed("fleet-two"))
        self.add(2, "attended", "DECLINED", fleet="fleet-two")
        self.assertEqual(job_id(1), self.suppressed(), "an attended job on another Fleet does not clear it")

    def test_another_key_is_not_suppressed_and_a_newer_job_with_another_key_does_not_clear(self) -> None:
        self.add(1, "unattended", "FAILED")
        self.assertIsNone(self.suppressed(key=OTHER))
        self.add(2, "unattended", "NEEDS_PERSON", key=OTHER)
        self.assertEqual(job_id(1), self.suppressed())
        self.assertEqual(job_id(2), self.suppressed(key=OTHER))

    def test_a_newer_passing_job_that_was_not_activated_does_not_clear_it(self) -> None:
        self.add(1, "unattended", "FAILED")
        self.add(2, "unattended", "DECLINED", plan_json="{}", plan_digest="b" * 64)
        self.assertEqual(job_id(2), self.suppressed())

    def test_a_job_from_before_the_schema_has_no_key_and_suppresses_nothing(self) -> None:
        self.connection.execute("INSERT INTO fleet_requalify_jobs(job_id,state,fleet_id,manifest_digest,activation_event_id,cause,actor,dispatch_before_json,endpoints_json,created_at,updated_at,finished_at) "
                                "VALUES(?,'FAILED','fleet-one',?,'e1','EXPIRING','x','{}','[]','t','t','t')", (job_id(1), "a" * 64))
        self.assertIsNone(self.suppressed())

    def test_it_survives_the_controller_restarting(self) -> None:
        earlier = self.add(1, "unattended", "NEEDS_PERSON")
        self.connection.commit()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as reopened:
            reopened.row_factory = sqlite3.Row
            self.assertEqual(earlier, fr.unattended_suppressed(reopened, "fleet-one", KEY))
            self.assertEqual(KEY, reopened.execute("SELECT renewal_key FROM fleet_requalify_jobs WHERE job_id=?", (earlier,)).fetchone()[0])


class StartTests(qf6d2.UnattendedWorld):
    """``start_unattended`` stores the key and refuses a suppressed start; a settings change that leaves the job NEEDS_PERSON leaves the Fleet expiring, so the same key comes round again."""

    def needs_person(self) -> dict:
        """An unattended job that ends NEEDS_PERSON (the settings move while it runs), leaving the Fleet expiring."""
        self.set_setting("on")
        self.clock = self.active_expiring_in(1)
        return self.run_unattended(before=lambda *_a: self.set_setting("on", key=qf6d2.REMOTE_RESTARTS), clock=self.clock)

    def rows(self) -> list[dict]:
        return self.controller.db.query("SELECT job_id,state,trigger,renewal_key FROM fleet_requalify_jobs ORDER BY rowid")

    def test_the_job_stores_the_key_and_the_audit_names_it(self) -> None:
        self.set_setting("on")
        started = self.requalifier(clock=self.active_expiring_in(1)).start_unattended(KEY)
        self.assertEqual(KEY, self.controller.db.query("SELECT renewal_key k FROM fleet_requalify_jobs WHERE job_id=?", (started["job_id"],))[0]["k"])
        self.assertIn(KEY, self.controller.db.query("SELECT details_json d FROM audit_events WHERE event_type='FLEET_REQUALIFY_STARTED'")[0]["d"])
        self.assertEqual(KEY, self.job(started["job_id"])["renewal_key"])

    def test_an_attended_job_has_no_key(self) -> None:
        self.requalifier(clock=self.active_expiring_in(1)).start("local:uid:1000")
        self.assertEqual([None], [row["renewal_key"] for row in self.rows()])

    def test_a_missing_or_malformed_key_is_refused_and_nothing_changes(self) -> None:
        self.set_setting("on")
        requalifier = self.requalifier(clock=self.active_expiring_in(1))
        for bad in (None, "", "a" * 63, "A" * 64, 5):
            with self.subTest(bad), self.assertRaises(fr.RequalifyRefused) as caught:
                requalifier.start_unattended(bad)
            self.assertEqual("UNATTENDED_KEY_INVALID", caught.exception.code)
        with self.assertRaises(TypeError):
            requalifier.start_unattended()
        self.assertEqual([], self.rows())
        self.assertEqual(qf6d2.ALL_OFF, self.switches())

    def test_the_same_key_is_refused_after_the_first_job_needed_a_person_and_nothing_changes(self) -> None:
        first = self.needs_person()
        self.assertEqual(fr.NEEDS_PERSON, self.job(first["job_id"])["state"])
        head = self.head_event()
        with self.assertRaises(fr.RequalifyRefused) as caught:
            self.requalifier(clock=self.clock).start_unattended(KEY)
        self.assertEqual("UNATTENDED_SUPPRESSED", caught.exception.code)
        self.assertIn(first["job_id"], str(caught.exception))
        self.assertIn("Status page", str(caught.exception))
        self.assertEqual([first["job_id"]], [row["job_id"] for row in self.rows()])
        self.assertEqual(qf6d2.ALL_OFF, self.switches())
        self.assertEqual(head, self.head_event())
        self.assertEqual(1, self.audit_types().count("FLEET_REQUALIFY_STARTED"))

    def test_another_key_is_not_suppressed(self) -> None:
        first = self.needs_person()
        again = self.requalifier(clock=self.clock).start_unattended(OTHER)
        self.assertNotEqual(first["job_id"], again["job_id"])
        self.assertEqual([KEY, OTHER], [row["renewal_key"] for row in self.rows()])

    def test_a_person_renewing_after_it_lifts_the_suppression(self) -> None:
        first = self.needs_person()
        attended = self.requalifier(clock=self.clock).start("local:uid:1000")
        self.requalifier(clock=self.clock).cancel("local:uid:1000", attended["job_id"])      # the person looks and cancels: still a person having renewed from the Status page
        again = self.requalifier(clock=self.clock).start_unattended(KEY)
        self.assertEqual(3, len(self.rows()))
        self.assertNotEqual(first["job_id"], again["job_id"])

    def test_two_starts_with_the_same_key_at_once_give_one_job(self) -> None:
        self.set_setting("on")
        clock = self.active_expiring_in(1)
        requalifier = self.requalifier(clock=clock)
        original = requalifier._activate_unattended
        requalifier._activate_unattended = lambda controller, jid: (self.set_setting("on", key=qf6d2.REMOTE_RESTARTS), original(controller, jid))[1]
        barrier = threading.Barrier(2)
        outcomes: list[object] = []

        def attempt() -> None:
            barrier.wait()
            try:
                outcomes.append(requalifier.start_unattended(KEY, background=False))
            except (fr.RequalifyRefused, qrun.QualificationRefusal) as exc:      # (the second may also meet the endpoint's run lock, which is judged first)
                outcomes.append(exc)
        threads = [threading.Thread(target=attempt) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(2, len(outcomes))
        self.assertEqual(1, len([item for item in outcomes if isinstance(item, dict)]), outcomes)
        self.assertEqual(1, len(self.rows()))
        # and a start after both have finished is still refused (the key is kept by the first job)
        with self.assertRaises(fr.RequalifyRefused):
            self.requalifier(clock=clock).start_unattended(KEY)
        self.assertEqual(1, len(self.rows()))


class TimelineTests(unittest.TestCase):
    def test_needs_person_has_words_and_activated_is_true_for_both_ways(self) -> None:
        kind, words = timeline._EVENTS["FLEET_REQUALIFY_NEEDS_PERSON"]
        self.assertEqual("fleet", kind)
        self.assertIn("person", words)
        self.assertIn("unattended", timeline._EVENTS["FLEET_REQUALIFY_ACTIVATED"][1])
        self.assertIn("person confirmed", timeline._EVENTS["FLEET_REQUALIFY_ACTIVATED"][1])


if __name__ == "__main__":
    unittest.main()
