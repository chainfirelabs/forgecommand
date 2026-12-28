"""FC-41.4 NF3e2b: the dashboard addresses (``api_allow_origins``) apply to the running controller on save, with no restart.

Scratch roots and ephemeral loopback ports only; no live controller.  Public seams: the origin holder, ``Controller.apply_live_settings``, the listener over HTTP and the Admin card.
"""
from __future__ import annotations

import http.client
import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.api_origins import OriginHolder
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from forgecommand.intents import OperatorTokens
from forgecommand.service import BackgroundServer, build_api_server
from unittest.mock import patch
from tests import fast_fixtures
from tests.password_world import SIGN_IN, PasswordWorld
from tests.test_intent_transports import call

ONE, TWO, FLAG = "https://one.example.test", "https://two.example.test", "https://flag.example.test"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Holder(unittest.TestCase):
    def test_a_flag_only_origin_is_never_removed_by_a_save(self) -> None:
        holder = OriginHolder(flags=(FLAG,), saved=())
        self.assertFalse(holder.set_saved(()))
        self.assertEqual((FLAG,), holder.snapshot())
        self.assertTrue(holder.set_saved((ONE,)))
        self.assertEqual((FLAG, ONE), holder.snapshot())
        self.assertTrue(holder.set_saved(()))
        self.assertEqual((FLAG,), holder.snapshot())

    def test_a_saved_only_origin_follows_the_saved_list_and_one_loaded_at_start_is_not_pinned(self) -> None:
        holder = OriginHolder(flags=(), saved=(ONE, TWO))
        self.assertEqual((ONE, TWO), holder.snapshot())
        holder.set_saved((TWO,))
        self.assertEqual((TWO,), holder.snapshot())               # ONE was loaded from the saved list at start: removing it removes it
        holder.set_saved((TWO, ONE))
        self.assertEqual((TWO, ONE), holder.snapshot())

    def test_an_origin_in_both_stays_while_the_flag_names_it_and_is_listed_once(self) -> None:
        holder = OriginHolder(flags=(FLAG, ONE), saved=(ONE, TWO))
        self.assertEqual((FLAG, ONE, TWO), holder.snapshot())
        holder.set_saved((TWO,))
        self.assertEqual((FLAG, ONE, TWO), holder.snapshot())     # the flag still names ONE
        holder.set_saved(())
        self.assertEqual((FLAG, ONE), holder.snapshot())

    def test_a_request_keeps_one_snapshot_while_a_save_lands_and_the_next_request_sees_the_new_one(self) -> None:
        holder = OriginHolder(flags=(FLAG,), saved=(ONE,))
        first = holder.begin_request()
        holder.set_saved((TWO,))
        self.assertEqual(first, holder.current())                 # the whole request keeps the old generation
        self.assertEqual((FLAG, ONE), holder.current())
        holder.end_request()
        self.assertEqual((FLAG, TWO), holder.current())
        self.assertEqual((FLAG, TWO), holder.begin_request())
        holder.end_request()


class ControllerWorld(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(repo)
        registry_path.write_text(json.dumps(registry))
        self.config = self.root / "config" / "controller.json"
        self.controller = Controller.from_root(self.root)
        self.projected: list[tuple[str, ...]] = []
        self.controller.origin_projector = self.projected.append

    def save_origins(self, *origins: str) -> None:
        self.config.write_text(json.dumps({**json.loads(self.config.read_text()), "api_allow_origins": list(origins)}, indent=2) + "\n")

    def audits(self, event: str) -> list[dict]:
        return [dict(row) for row in self.controller.db.query("SELECT actor,reason,details_json FROM audit_events WHERE event_type=?", (event,))]


class LiveApply(ControllerWorld):
    def test_a_save_reaches_the_holder_with_the_audit_the_source_and_before_after(self) -> None:
        holder = OriginHolder(flags=(FLAG,), saved=())
        self.controller.origin_holder = holder
        self.save_origins(ONE)
        self.assertEqual(["api_allow_origins"], self.controller.apply_live_settings(actor="alex", source="admin"))
        self.assertEqual((FLAG, ONE), holder.snapshot())
        self.assertEqual((ONE,), self.controller.settings.api_allow_origins)
        self.assertEqual([(FLAG, ONE)], self.projected)
        details = json.loads(self.audits("SETTINGS_APPLIED_LIVE")[0]["details_json"])
        self.assertEqual(("admin", "alex", ["api_allow_origins"]), (details["source"], details["actor"], details["keys"]))
        self.assertEqual({"before": [], "after": [ONE]}, details["changes"]["api_allow_origins"])

    def test_removing_a_saved_origin_keeps_a_flag_origin_and_unchanged_saves_record_nothing(self) -> None:
        holder = OriginHolder(flags=(FLAG,), saved=())
        self.controller.origin_holder = holder
        self.save_origins(FLAG, ONE)
        self.controller.apply_live_settings()
        self.save_origins(ONE)                                    # the flag's address leaves the saved list
        self.controller.apply_live_settings()
        self.assertEqual((FLAG, ONE), holder.snapshot())
        self.assertEqual([], self.controller.apply_live_settings())
        self.assertEqual(2, len(self.audits("SETTINGS_APPLIED_LIVE")))

    def test_an_idle_command_line_save_applies_at_the_next_dispatch_cycle_with_the_cycle_as_source(self) -> None:
        holder = OriginHolder(saved=())
        self.controller.origin_holder = holder
        self.save_origins(TWO)
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.dispatch_ready()
        self.assertEqual((TWO,), holder.snapshot())
        self.assertEqual("dispatch-cycle", json.loads(self.audits("SETTINGS_APPLIED_LIVE")[0]["details_json"])["source"])

    def test_a_failed_live_apply_at_the_cycle_cannot_leave_a_removed_origin_in_the_holder(self) -> None:
        holder = OriginHolder(saved=())
        self.controller.origin_holder = holder
        self.save_origins(ONE, TWO)
        self.controller.apply_live_settings()
        self.assertEqual((ONE, TWO), holder.snapshot())
        body = json.loads(self.config.read_text())
        self.config.write_text(json.dumps({**body, "api_allow_origins": [TWO], "omp_executable": str(self.root / "other-omp")}, indent=2) + "\n")
        with patch.object(Controller, "apply_live_settings", side_effect=ConductorError("simulated")), patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.dispatch_ready()
        self.assertEqual((TWO,), self.controller.settings.api_allow_origins)
        self.assertEqual((TWO,), holder.snapshot())

    def test_a_failed_record_write_still_applies_and_is_audited_in_plain_words(self) -> None:
        holder = OriginHolder(flags=(), saved=())
        self.controller.origin_holder = holder

        def broken(_origins: tuple[str, ...]) -> None:
            raise OSError("disk full")
        self.controller.origin_projector = broken
        self.save_origins(ONE)
        with self.assertLogs("forgecommand.controller", level="WARNING") as logged:
            self.assertEqual(["api_allow_origins"], self.controller.apply_live_settings(actor="alex"))
        self.assertEqual((ONE,), holder.snapshot())               # the holder decides; the record is only a projection
        self.assertIn("could not be rewritten", logged.output[0])
        stale = self.audits("API_LISTENER_RECORD_STALE")
        self.assertEqual(1, len(stale))
        self.assertIn("apply now", json.dumps(stale))
        self.assertEqual(1, len(self.audits("SETTINGS_APPLIED_LIVE")))

    def test_with_no_listener_a_save_still_applies_to_the_settings(self) -> None:
        self.save_origins(ONE)
        self.assertEqual(["api_allow_origins"], self.controller.apply_live_settings())
        self.assertEqual((ONE,), self.controller.settings.api_allow_origins)
        self.assertEqual([], self.projected)


class OverHttp(PasswordWorld):
    def post_from(self, origin: str, port: int) -> int:
        status, _h, _b = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", SIGN_IN, headers={"Origin": origin, "Host": f"127.0.0.1:{port}"}, body={"name": "Alex", "password": "x"})
        return status

    def test_the_listener_judges_each_request_by_the_holder_with_no_restart(self) -> None:
        holder = OriginHolder(flags=(FLAG,), saved=(ONE,))
        server = build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=OperatorTokens(self.db), allowed_origins=holder)
        self.addCleanup(BackgroundServer(server, "test-origins").start().stop)
        port = server.server_address[1]
        self.assertNotEqual(403, self.post_from(ONE, port))
        self.assertEqual(403, self.post_from(TWO, port))
        holder.set_saved((TWO,))
        self.assertNotEqual(403, self.post_from(TWO, port))
        self.assertEqual(403, self.post_from(ONE, port))          # removed: refused at once
        self.assertNotEqual(403, self.post_from(FLAG, port))      # a flag origin survives the save


if __name__ == "__main__":
    unittest.main()
