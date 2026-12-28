"""FC-43c1: the endpoint hold and the per-attempt end-check record (migration 081).

* Migration: a fresh install and an upgrade from schema 80 end with the same objects; the rows read back; the event table is append only; an end check settles once and is never removed.
* Dispatch: a held endpoint is refused with ENDPOINT_HELD before anything is created; each dispatched attempt gets a PENDING end-check row that the trust rule refuses; CHANGED and UNCONFIRMED
  are refused with their own codes; an attempt with no row (dispatched before schema 81) is judged as before.
* Release (``fleet.release_hold``): refused without a fresh matching observation (naming only the fields that differ) and allowed with one; refused for a device that belongs to nobody, for no
  credential and for a stale digest; a signed-in administrator needs no specially scoped token.
Everything runs in a throwaway tree over a fake model server; no live root, port 8765, 8766 or 8000.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, request_authority
from forgecommand import database as database_module
from forgecommand import endpoint_hold as hold
from forgecommand import endpoint_release as release_module
from forgecommand.errors import ConductorError
from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.intents import DASHBOARD_ACTIONS, TOKEN_PRESETS, IntentAuthenticationError, IntentForbidden, IntentPreconditionFailed, IntentService, Principal
from forgecommand.request_authority import INTENT_ACCESS
from forgecommand.credentials import SESSION_TOKEN_PREFIX
from tests import fast_fixtures
from tests.account_world import SharingWorld
from tests.schema_downgrade import SCHEMA81_NEW_KEYS, SCHEMA81_TABLES, SCHEMA83_TABLES, SCHEMA84_TABLES, SCHEMA85_TABLES, SCHEMA88_TABLES, SCHEMA92_TABLES, drop_schema81_objects
from tests.test_fc43_model_swap import SwapWorld
from tests.test_model_change import ENDPOINT, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

SCRIPT = Path(database_module.__file__).parent / "migrations" / "081_endpoint_holds.sql"
NOW = "2026-11-05T12:00:00Z"


def _snapshot(path: Path) -> dict[tuple[str, str], tuple[str, str]]:
    with closing(sqlite3.connect(path)) as connection:
        return {(row[0], row[1]): (str(row[2]), str(row[3])) for row in connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        Database(self.path).migrate()
        self.connection = sqlite3.connect(self.path)
        self.addCleanup(self.connection.close)
        self.connection.execute("PRAGMA foreign_keys=ON")

    def test_the_script_the_pin_and_the_step_are_what_the_migration_is(self) -> None:
        self.assertEqual(99,database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[81])
        self.assertTrue(MIGRATION_STEPS[81].atomic)
        self.assertEqual(("_verify_endpoint_holds_shape",), MIGRATION_STEPS[81].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version = 81;"))
        self.assertEqual(99,self.connection.execute("PRAGMA user_version").fetchone()[0])

    def test_an_upgrade_from_schema_80_gives_the_same_objects_as_a_fresh_install(self) -> None:
        fresh = _snapshot(self.path)
        self.connection.close()
        with closing(sqlite3.connect(self.path)) as connection:
            drop_schema81_objects(connection)
            connection.execute("PRAGMA user_version=80")
            connection.commit()
        gone = _snapshot(self.path)
        self.assertEqual(SCHEMA81_NEW_KEYS, {key for key in fresh if key not in gone})
        self.assertEqual(set(SCHEMA81_TABLES) | set(SCHEMA83_TABLES) | set(SCHEMA84_TABLES) | set(SCHEMA85_TABLES) | set(SCHEMA88_TABLES) | set(SCHEMA92_TABLES), {name for (kind, name) in SCHEMA81_NEW_KEYS if kind == "table"})
        Database(self.path).migrate()
        self.assertEqual(fresh, _snapshot(self.path))
        with closing(sqlite3.connect(self.path)) as connection:
            Database._verify_endpoint_holds_shape(connection)

    def test_a_dropped_trigger_is_refused_at_open(self) -> None:
        self.connection.execute("DROP TRIGGER attempt_end_checks_settle_once")
        self.connection.commit()
        with self.assertRaisesRegex(Exception, "schema-81 endpoint holds immutable triggers are incomplete"):
            Database._verify_endpoint_holds_shape(self.connection)

    def test_rows_read_back_and_the_history_is_append_only(self) -> None:
        c = self.connection
        c.execute("INSERT INTO endpoint_holds(endpoint_id,reason_code,source,set_at,set_by) VALUES('ep-1','MODEL_CHANGE_DETECTED','watch',?,'controller')", (NOW,))
        c.execute("INSERT INTO endpoint_hold_events(endpoint_id,event,reason_code,source,actor,detail_json,occurred_at) VALUES('ep-1','SET','MODEL_CHANGE_DETECTED','watch','controller','{}',?)", (NOW,))
        c.commit()
        row = c.execute("SELECT reason_code,source,set_by,released_at FROM endpoint_holds WHERE endpoint_id='ep-1'").fetchone()
        self.assertEqual(("MODEL_CHANGE_DETECTED", "watch", "controller", None), tuple(row))
        self.assertEqual(1, c.execute("SELECT COUNT(*) FROM endpoint_hold_events WHERE endpoint_id='ep-1'").fetchone()[0])
        for sql in ("UPDATE endpoint_hold_events SET actor='x'", "DELETE FROM endpoint_hold_events", "DELETE FROM endpoint_holds"):
            with self.subTest(sql=sql):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    c.execute(sql)
        for bad in ("lower_case", "", "WITH SPACE"):
            with self.subTest(reason=bad):
                with self.assertRaises(sqlite3.IntegrityError):
                    c.execute("INSERT INTO endpoint_holds(endpoint_id,reason_code,source,set_at,set_by) VALUES('ep-2',?,'watch',?,'x')", (bad, NOW))
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("INSERT INTO endpoint_holds(endpoint_id,reason_code,source,set_at,set_by) VALUES('ep-3','X','nobody',?,'x')", (NOW,))
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("INSERT INTO endpoint_hold_events(endpoint_id,event,reason_code,source,actor,detail_json,occurred_at) VALUES('ep-1','SET','X','watch','a','not json',?)", (NOW,))

    def test_an_end_check_names_an_attempt_settles_once_and_is_never_removed(self) -> None:
        c = self.connection
        with self.assertRaises(sqlite3.IntegrityError):      # no attempt of that name
            c.execute("INSERT INTO attempt_end_checks(attempt_id,outcome,created_at) VALUES('no-such-attempt','PENDING',?)", (NOW,))
        c.commit()
        c.execute("PRAGMA foreign_keys=OFF")
        c.execute("INSERT INTO attempt_end_checks(attempt_id,outcome,created_at) VALUES('a-1','PENDING',?)", (NOW,))
        with self.assertRaises(sqlite3.IntegrityError):      # a settled row needs a time and a pending one has none
            c.execute("UPDATE attempt_end_checks SET outcome='MATCH' WHERE attempt_id='a-1'")
        c.execute("UPDATE attempt_end_checks SET outcome='MATCH',settled_at=?,observed_json='{\"catalog_digest\":\"x\"}' WHERE attempt_id='a-1'", (NOW,))
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            c.execute("UPDATE attempt_end_checks SET outcome='CHANGED',settled_at=? WHERE attempt_id='a-1'", (NOW,))
        with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
            c.execute("DELETE FROM attempt_end_checks WHERE attempt_id='a-1'")
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("INSERT INTO attempt_end_checks(attempt_id,outcome,created_at) VALUES('a-2','WRONG',?)", (NOW,))


class HoldWorld(SwapWorld):
    def hold_endpoint(self, reason: str = "MODEL_CHANGE_DETECTED", source: str = "watch") -> None:
        with self.controller.db.transaction() as connection:
            self.assertTrue(hold.set_hold(connection, ENDPOINT, reason_code=reason, source=source, actor="controller", at=NOW))

    def attempts(self) -> int:
        with self.controller.db.transaction(immediate=False) as connection:
            return int(connection.execute("SELECT COUNT(*) FROM attempts").fetchone()[0])

    def end_check(self, attempt_id: str) -> str | None:
        with self.controller.db.transaction(immediate=False) as connection:
            return hold.end_check_outcome(connection, attempt_id)

    def hold_events(self) -> list[tuple[str, str, str]]:
        with self.controller.db.transaction(immediate=False) as connection:
            return [(row["event"], row["source"], row["actor"]) for row in connection.execute("SELECT * FROM endpoint_hold_events ORDER BY event_id")]


class DispatchAndTrustTests(HoldWorld):
    def test_dispatch_writes_a_pending_end_check_that_the_trust_rule_refuses(self) -> None:
        attempt_id = self.dispatch("D")["attempt_id"]
        self.assertEqual("PENDING", self.end_check(attempt_id))
        self.assertEqual("unqualified_capability:" + hold.MODEL_IDENTITY_UNCONFIRMED, self.trust(attempt_id))
        with self.controller.db.transaction(immediate=False) as connection:
            row = connection.execute("SELECT * FROM attempt_end_checks WHERE attempt_id=?", (attempt_id,)).fetchone()
        self.assertEqual((None, None), (row["observed_json"], row["settled_at"]))

    def test_a_match_is_trusted_as_before(self) -> None:
        attempt_id = self.dispatch("D")["attempt_id"]
        fast_fixtures.settle_end_check(self.controller.db, attempt_id, "MATCH")
        self.assertIsNone(self.trust(attempt_id))

    def test_changed_and_unconfirmed_are_refused_with_their_own_codes(self) -> None:
        first = self.dispatch("D")["attempt_id"]
        second = self.dispatch("E")["attempt_id"]
        fast_fixtures.settle_end_check(self.controller.db, first, "CHANGED")
        fast_fixtures.settle_end_check(self.controller.db, second, "UNCONFIRMED")
        self.assertEqual("unqualified_capability:" + hold.MODEL_CHANGED_DURING_WORK, self.trust(first))
        self.assertEqual("unqualified_capability:" + hold.MODEL_IDENTITY_UNCONFIRMED, self.trust(second))

    def test_an_attempt_with_no_end_check_row_predates_schema_81_and_is_judged_as_before(self) -> None:
        with patch("forgecommand.qualification_gate.insert_pending_end_check"):      # (what an attempt of an older release looks like: it was dispatched without a row)
            attempt_id = self.dispatch("D")["attempt_id"]
        self.assertIsNone(self.end_check(attempt_id))
        self.assertIsNone(self.trust(attempt_id))

    def test_a_held_endpoint_is_refused_before_anything_is_created_and_a_release_lets_it_through(self) -> None:
        self.hold_endpoint("MODEL_CHANGED_DURING_WORK", "end_check")
        before = self.attempts()
        with self.assertRaises(hold.EndpointHeld) as refused:
            self.dispatch("D")
        message = str(refused.exception)
        self.assertEqual(before, self.attempts())
        self.assertTrue(message.startswith("ENDPOINT_HELD:"), message)
        self.assertIn("on hold", message)                                  # what failed
        self.assertIn("MODEL_CHANGED_DURING_WORK", message)
        self.assertIn("Work already running there is not stopped", message)   # why it matters
        self.assertIn(f"forgecommand fleet release-hold {ENDPOINT}", message)  # what to do
        with self.controller.db.transaction() as connection:
            self.assertTrue(hold.release_hold(connection, ENDPOINT, actor="test", at=NOW))
            self.assertFalse(hold.release_hold(connection, ENDPOINT, actor="test", at=NOW))
        dispatched = self.dispatch("E")["attempt_id"]
        self.assertEqual("PENDING", self.end_check(dispatched))
        self.assertEqual([("SET", "end_check", "controller"), ("RELEASED", "person", "test")], self.hold_events())


class ReleaseTests(HoldWorld):
    def setUp(self) -> None:
        super().setUp()
        self.hold_endpoint()

    def release(self) -> dict:
        return release_module.release(self.controller.db, self.fresh(), ENDPOINT, actor="operator-one", seams=self.mcs())

    def still_held(self) -> bool:
        with self.controller.db.transaction(immediate=False) as connection:
            return hold.active_hold(connection, ENDPOINT) is not None

    def test_a_release_is_refused_while_the_server_differs_and_names_only_the_fields(self) -> None:
        self.change_server()
        with self.assertRaises(release_module.ReleaseRefused) as refused:
            self.release()
        message = str(refused.exception)
        self.assertIn("differs in: served_model_id, catalog_digest, harness_digest, config_digest, build", message)
        self.assertTrue(self.still_held())
        self.assertEqual([("SET", "watch", "controller")], self.hold_events())
        with self.assertRaises(hold.EndpointHeld):
            self.dispatch("D")

    def test_only_the_changed_field_is_named(self) -> None:
        self.set_files("v2")
        with self.assertRaises(release_module.ReleaseRefused) as refused:
            self.release()
        self.assertIn("differs in: config_digest)", str(refused.exception))
        self.assertNotIn("v2", str(refused.exception))
        self.assertTrue(self.still_held())

    def test_an_unobservable_server_keeps_the_hold(self) -> None:
        self.write_engine("0" * 64, "ref", running=False)
        with self.assertRaises(release_module.ReleaseRefused) as refused:
            self.release()
        self.assertIn("could not be observed", str(refused.exception))
        self.assertIn("harness", str(refused.exception))
        self.assertTrue(self.still_held())

    def test_a_fresh_matching_observation_releases_and_dispatch_still_needs_its_own_qualification(self) -> None:
        self.change_server()
        self.revert_server()
        result = self.release()
        self.assertEqual(("RELEASED", ENDPOINT), (result["status"], result["endpoint_id"]))
        self.assertFalse(self.still_held())
        with self.controller.db.transaction(immediate=False) as connection:
            detail = json.loads(connection.execute("SELECT detail_json FROM endpoint_hold_events WHERE event='RELEASED'").fetchone()[0])
        self.assertEqual({"catalog_digest", "harness_digest", "config_digest"}, set(detail["observed"]))
        self.assertTrue(all(len(value) == 64 for value in detail["observed"].values()))      # digests only
        self.assertEqual([("SET", "watch", "controller"), ("RELEASED", "person", "operator-one")], self.hold_events())
        self.assertEqual("PENDING", self.end_check(self.dispatch("D")["attempt_id"]))
        with self.assertRaises(release_module.ReleaseRefused):
            self.release()      # no longer held

    def test_the_intent_releases_under_a_current_digest_and_refuses_a_stale_one(self) -> None:
        service = IntentService(self.controller.db, root=self.root, controller_provider=lambda: self.controller, transport_provider=lambda: "acp")
        state_dir = Path(self.controller.settings.database).parent
        service.release_hold_seams = self.mcs()
        digest = service.precondition("fleet.release_hold", ENDPOINT, {})["precondition_digest"]
        with self.assertRaises(IntentPreconditionFailed):
            cli._submit_local(service, state_dir, "fleet.release_hold", ENDPOINT, {}, precondition="0" * 64)
        self.assertTrue(self.still_held())
        self.change_server()
        with self.assertRaisesRegex(ConductorError, "differs in: served_model_id"):
            cli._submit_local(service, state_dir, "fleet.release_hold", ENDPOINT, {}, precondition=digest)
        self.assertTrue(self.still_held())
        self.revert_server()
        result = cli._submit_local(service, state_dir, "fleet.release_hold", ENDPOINT, {}, precondition=digest)
        self.assertEqual("RELEASED", result["status"])
        self.assertFalse(self.still_held())
        # the same digest after the release is stale: the facts it bound (held now) are gone
        with self.assertRaises(IntentPreconditionFailed):
            cli._submit_local(service, state_dir, "fleet.release_hold", ENDPOINT, {}, precondition=digest)


class AuthorityTests(SharingWorld):
    def setUp(self) -> None:
        super().setUp()
        self.set_up_accounts()
        self.spec = self.service.specs["fleet.release_hold"]
        self.envelope = self.service.new_envelope("fleet.release_hold", ENDPOINT, {})

    def refused(self, principal: Principal) -> str | None:
        try:
            self.service._authorize(principal, self.envelope, self.spec)
        except IntentForbidden as exc:
            return str(exc)
        return None

    def test_the_intent_is_a_system_control_for_a_human_and_is_not_a_dashboard_action(self) -> None:
        self.assertEqual(("system", None), INTENT_ACCESS["fleet.release_hold"])
        self.assertTrue(self.spec.human_only)
        self.assertIn("fleet.release_hold", DASHBOARD_ACTIONS)      # (FC-43e1: the Fleet section offers Cancel)
        self.assertEqual(set(self.service.specs), set(request_authority.INTENT_ACCESS))

    def test_a_signed_in_administrator_without_a_specially_scoped_token_is_allowed(self) -> None:
        self.token_principal("root-session", "human", "read")      # (a device name for the account to attach; the sign-in below carries no token of its own)
        self.accounts.attach("root-session", "Root", actor="test")
        session = Principal("root-session", "human", frozenset(TOKEN_PRESETS["dashboard-actions"]), "token", SESSION_TOKEN_PREFIX + "abc123", "session")
        self.assertIsNone(self.refused(session))
        self.assertIn(self.spec.scope, session.scopes)      # the ordinary sign-in already carries it; no token was issued for this

    def test_a_device_that_belongs_to_nobody_is_refused(self) -> None:
        message = self.refused(self.principal("carol-phone"))
        self.assertIn("changes the whole system", message or "")

    def test_the_refusal_tells_an_administrator_how_to_attach_the_device(self) -> None:
        self.assertIn("this device does not belong to a person's account", self.refused(self.principal("carol-phone")) or "")

    def test_no_credential_is_refused(self) -> None:
        with self.assertRaises(IntentAuthenticationError):
            self.tokens.authenticate(None)

    def test_a_token_without_the_scope_is_refused(self) -> None:
        _secret, principal = self.token_principal("reader", "human", "read")
        with self.assertRaisesRegex(IntentForbidden, "fleet:requalify"):
            self.service.submit(principal, self.service.new_envelope("fleet.release_hold", ENDPOINT, {}, precondition_digest="a" * 64))

    def test_automation_is_refused_even_with_the_scope(self) -> None:
        _secret, principal = self.token_principal("robot2", "automation", "read", "fleet:requalify")
        with self.assertRaisesRegex(IntentForbidden, "human"):
            self.service.submit(principal, self.service.new_envelope("fleet.release_hold", ENDPOINT, {}, precondition_digest="a" * 64))


if __name__ == "__main__":
    unittest.main()
