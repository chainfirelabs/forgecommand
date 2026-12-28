"""FC-QUAL-FAST QF-6e3b: the requalify answer names the enabled assistant adapters that must be bound again after an activation, and a failed unattended requalification is never hidden."""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

from forgecommand import attention, fleet_requalify as fr, operator_state as ops
from forgecommand.adapter_contracts import AssistantAdapterProfile
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.adapter_world import ADAPTERS, AdapterWorld
from tests.test_qf6d1_unattended_columns import insert, unattended
from tests.test_qf6e2_unattended_trigger import TriggerWorld

OLD = "orbit-planner-v1"
QUILL = "quill-reviewer-v1"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class NoticeTests(AdapterWorld):
    def lines(self, **kwargs) -> list[str]:
        with self.db.transaction(immediate=False) as connection:
            return fr.rebind_notice(connection, **kwargs)

    def test_an_activation_that_changes_nothing_gives_no_rebind_line_and_a_disabled_adapter_none_either(self) -> None:
        self.prove("orbit"); self.enable("orbit")
        with self.db.transaction(immediate=False) as connection:
            answer = fr.assess(connection, self.settings)
            lines = fr.rebind_notice(connection)
        self.assertEqual([], lines, "the binding carries across an activation with the same manifest and qualification")
        self.assertEqual(lines, answer["adapter_notice"])
        self.activate_fleet("activation-two")
        self.assertEqual([], self.lines())
        self.lifecycle.disable(OLD, actor="operator-one", reason="fixture")
        self.assertEqual([], self.lines())

    def test_a_rebind_line_when_the_activation_to_come_would_not_carry_the_binding(self) -> None:
        self.prove("orbit"); self.enable("orbit")
        (line,) = self.lines(qualification_snapshot=[])   # the coming activation no longer holds the bound record (R4)
        self.assertIn(f"forgecommand adapter rebind {OLD} --plan", line)
        self.assertIn("--confirm <digest> --actor <your-name> --reason <text>", line)
        self.assertTrue(line.startswith("After activation, enabled assistant adapters must be bound again"))
        (line,) = self.lines(manifest_digest="0" * 64)   # another Fleet manifest (R3)
        self.assertIn(f"rebind {OLD} --plan", line)
        self.deactivate_and_activate_fleet("activation-two")   # a deactivation in between (R2b), seen by the answer itself
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual(1, len(fr.assess(connection, self.settings)["adapter_notice"]))

    def test_an_expired_adapter_gets_the_not_usable_line_only(self) -> None:
        self.prove("orbit")
        self.enable("orbit")

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):  # type: ignore[no-untyped-def]
                return datetime(3000, 1, 1, tzinfo=UTC)
        with patch("forgecommand.adapter_ledger.datetime", Later):
            (line,) = self.lines()
        self.assertTrue(line.startswith(f"Adapter {OLD} is not usable now: "), line)
        self.assertIn("a rebind will not fix this", line)
        self.assertIn(f"see `forgecommand adapter probe {OLD}`", line)
        self.assertNotIn("must be bound again", line)

    def test_the_notice_is_not_part_of_the_digest_and_a_failed_read_still_gives_a_line(self) -> None:
        with self.db.transaction(immediate=False) as connection:
            before = fr.assess(connection, self.settings)["digest"]
        self.prove("orbit")
        self.enable("orbit")
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual(before, fr.assess(connection, self.settings)["digest"])
        broken = MagicMock()
        broken.execute.side_effect = sqlite3.OperationalError("no such table")
        (line,) = fr.rebind_notice(broken)
        self.assertIn("could not be listed", line)
        self.assertIn("may need a rebind", line)


class ThreeAdaptersTests(AdapterWorld):
    """Each enabled adapter is judged on its own; one adapter that cannot be read never hides the others."""
    adapters = {"orbit": ADAPTERS["orbit"], "quill": ADAPTERS["quill"]}

    def test_two_evaluated_lines_and_one_conservative_line(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.prove("quill")
        self.enable("quill")
        third = "orbit-planner-v1-extra"
        profile = self.profile_object("orbit", adapter_id=third)
        self.lifecycle.register(profile, profile_type="assistant", actor="operator-one", reason="fixture")
        plan = self.lifecycle.conformance_plan(third, conformance_id="conformance-extra", mode="registry")
        self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")
        self.lifecycle.enable(third, confirm=self.lifecycle.enable_plan(third)["payload_sha256"], actor="operator-one", reason="fixture")
        real = AssistantAdapterProfile.from_object.__func__

        def parse(cls, value, registry=None):  # type: ignore[no-untyped-def]
            if value["object_id"] == third:
                raise ConfigurationError("malformed profile row")
            return real(cls, value, registry)
        with self.db.transaction(immediate=False) as connection:
            self.assertEqual([], fr.rebind_notice(connection))   # all three carry
        with patch.object(AssistantAdapterProfile, "from_object", classmethod(parse)):
            with self.db.transaction(immediate=False) as connection:
                carrying = fr.rebind_notice(connection)
                changed = fr.rebind_notice(connection, qualification_snapshot=[])
        self.assertEqual([f"Adapter {third}: its state could not be read, so it may need `forgecommand adapter rebind {third} --plan` after activation"], carrying)
        self.assertEqual(3, len(changed))
        self.assertTrue(any(f"rebind {OLD} --plan" in line and line.startswith("After activation") for line in changed))
        self.assertTrue(any(f"rebind {QUILL} --plan" in line and line.startswith("After activation") for line in changed))
        self.assertTrue(any(line.startswith(f"Adapter {third}: its state could not be read") for line in changed))


class CarriedRebindTests(AdapterWorld):
    def test_rebind_on_a_carried_binding_refuses_with_the_carry_words_and_writes_nothing(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.activate_fleet("activation-two")   # same Fleet, manifest and snapshot: the binding carries
        tables = ("assistant_adapter_profiles", "adapter_enablement_events", "adapter_conformance_events", "adapter_conformance_plans")
        existing = [t for t in tables if self.db.query("SELECT name FROM sqlite_master WHERE name=?", (t,))]
        self.assertIn("assistant_adapter_profiles", existing)
        before = {t: self.db.query(f"SELECT COUNT(*) AS n FROM {t}")[0]["n"] for t in existing}
        with self.assertRaises(ConfigurationError) as caught:
            self.lifecycle.rebind_plan(OLD)
        words = str(caught.exception)
        self.assertIn(f"Adapter {OLD}'s binding carries to the current Fleet activation (same Fleet manifest and qualification). There is nothing to rebind.", words)
        self.assertNotIn("payload_sha256", words)
        self.assertEqual(before, {t: self.db.query(f"SELECT COUNT(*) AS n FROM {t}")[0]["n"] for t in existing})
        self.assertIsNotNone(self.lifecycle.select("planner"), "the adapter keeps working")

    def test_the_guide_command_on_a_test_built_scratch_database_gives_the_same_words(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.activate_fleet("activation-two")
        code, out = self.run_cli("adapter", "rebind", OLD, "--plan")   # the command the guide gives, against the scratch root of this test (no server, no live port)
        self.assertNotEqual(0, code)
        self.assertIn("There is nothing to rebind.", json.dumps(out))
        self.assertNotIn("payload_sha256", out)


class RuntimeAdapterTests(unittest.TestCase):
    def test_an_enabled_runtime_adapter_gives_no_line(self) -> None:
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.execute("CREATE TABLE adapter_enablement_events(sequence_id INTEGER PRIMARY KEY, adapter_id TEXT, event_type TEXT)")
            connection.execute("CREATE TABLE assistant_adapter_profiles(adapter_id TEXT)")
            connection.executemany("INSERT INTO adapter_enablement_events(adapter_id, event_type) VALUES(?,?)", [("runtime-one", "ENABLED"), ("assistant-one", "ENABLED")])
            connection.execute("INSERT INTO assistant_adapter_profiles VALUES('assistant-one')")
            lines = fr.rebind_notice(connection)
        self.assertEqual(1, len(lines))   # the profile row is not parseable here, so the conservative line names it
        self.assertIn("rebind assistant-one --plan", lines[0])
        self.assertIn("could not be read", lines[0])


class FailedUnattendedTests(TriggerWorld):
    def failed(self) -> None:
        moment = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            insert(connection, unattended("FAILED", created_at=moment, updated_at=moment, finished_at=moment, message="Model server unreachable."))
            connection.commit()

    def collect(self, operator_items: list[dict]) -> list:
        with self.controller.db.transaction(immediate=False) as connection:
            return attention.collect(connection, self.controller.settings, operator_items=operator_items, dashboard=True)

    def test_a_failed_unattended_job_is_shown_on_the_qualification_item(self) -> None:
        self.due()
        self.failed()
        entry = {"subject": "health:qualification", "state": ops.DEGRADED, "reason": "A qualification expires soon. Requalify before then.", "next_action": "forgecommand status"}
        (item,) = [item for item in self.collect([entry]) if item.subject == "qualification"]
        self.assertIn("Last requalification", [name for name, _ in item.facts])
        self.assertIn("Model server unreachable.", " ".join(text for _, text in item.facts))

    def test_with_no_other_qualification_item_the_failure_still_raises_one(self) -> None:
        self.due()
        self.failed()
        (item,) = [item for item in self.collect([]) if item.subject == "qualification"]
        self.assertEqual("The automatic requalification failed", item.title)
        self.assertIn("Last requalification", [name for name, _ in item.facts])

    def test_nothing_to_do_does_not_hide_the_failure_in_the_dashboard_parts(self) -> None:
        self.due()
        self.failed()
        with self.controller.db.transaction(immediate=False) as connection:
            quiet = {"code": fr.NOTHING_TO_DO, "eligible": False, "fleet_id": None, "endpoints": [], "reason": "", "steps": [], "adapter_notice": []}
            with patch.object(fr, "assess", return_value=quiet):
                facts, choices = attention._requalify_parts(connection, self.controller.settings, datetime.now(UTC))  # noqa: SLF001
        self.assertIn("Last requalification", [name for name, _ in facts])
        self.assertEqual((), choices)

    def test_an_old_or_attended_failure_raises_nothing(self) -> None:
        self.due()
        old = (datetime.now(UTC) - timedelta(days=3)).isoformat()
        with closing(sqlite3.connect(self.controller.db.path)) as connection:
            insert(connection, unattended("FAILED", created_at=old, updated_at=old, finished_at=old))
            connection.commit()
        self.assertEqual([], [item for item in self.collect([]) if item.subject == "qualification"])


if __name__ == "__main__":
    unittest.main()
