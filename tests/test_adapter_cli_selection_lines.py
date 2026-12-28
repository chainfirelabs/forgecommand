"""R23-ADAPTER-RESTART item 3: the command line says when a turned-on adapter is not being selected.

``adapter status`` and ``adapter probe`` print the Adapters card's line and reason, ``adapter conformance ... --confirm`` on a turned-on adapter says what the run
left to do, and every command printed runs as printed.  JSON output is unchanged.
"""

from __future__ import annotations

import json
import shlex
import sqlite3
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from forgecommand.adapter_lifecycle import AdapterLifecycle
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests import test_adapters_card_selection as card
from tests.adapter_world import ADAPTERS, FLEET_TIME, allowlist_entry
from tests.test_adapter_plan_commands import PrintedWorld

QUILL = ADAPTERS["quill"][0]
LEAD = "It is turned on, but it is not being selected."
NEWER = "selection accepts only the result that was recorded when the adapter was turned on."
NOT_IN_FORCE = "the new result is not in force until you restart it"
NOT_PASSED_RUN = "this check did not pass."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SelectionLineWorld(PrintedWorld):
    """The reviewer ``quill``, proved and turned on."""

    def setUp(self) -> None:
        super().setUp()
        self.prove("quill")
        self.enable("quill")
        self.checks = 0

    def check(self, *, mode: str = "registry") -> str:
        """Run a new conformance check through the command line, plan then the printed confirm command; the plain output of the run."""
        self.checks += 1
        argv = ["adapter", "conformance", QUILL, "--conformance-id", f"example-check-{self.checks}", *(["--mode", mode] if mode != "registry" else []), "--plan"]
        code, printed = self.plain(*argv)
        self.assertEqual(4, code, printed)
        code, done = self.plain(*self.next_command(printed))
        self.assertEqual(0, code, done)
        return done

    def ok(self, *argv: str) -> str:
        code, printed = self.plain(*argv)
        self.assertEqual(0, code, printed)
        return printed

    def commands(self, printed: str) -> list[list[str]]:
        """The commands printed on lines of their own, as the words after ``forgecommand --root <root>``."""
        found = []
        for line in printed.splitlines():
            if line.startswith("  forgecommand "):
                words = shlex.split(line)
                self.assertEqual(["forgecommand", "--root", str(self.root)], words[:3], line)
                found.append(words[3:])
        return found

    def three(self) -> list[str]:
        return [self.ok("adapter", "status"), self.ok("adapter", "status", QUILL), self.ok("adapter", "probe", QUILL)]

    def says_nothing(self, printed: str) -> None:
        for words in ("not being selected", "not in force", NOT_PASSED_RUN, "adapter restart"):
            self.assertNotIn(words, printed)

    def assert_restart_runs(self, printed: str) -> None:
        self.assertEqual([["adapter", "restart", QUILL, "--plan"]], self.commands(printed), printed)
        self.plan_then_confirm(*self.commands(printed)[0])
        self.assertEqual({}, self.lifecycle.passed_over())

    def reload(self) -> None:
        self.lifecycle = self.load_lifecycle()

    def another_build(self, extra: str) -> None:
        card.OtherReasonTests.another_build(self, extra)      # type: ignore[arg-type]
        self.reload()


class NewerResultTests(SelectionLineWorld):
    def test_a_passing_run_warns_that_the_result_waits_for_a_restart(self) -> None:
        done = self.check()
        self.assertIn(NOT_IN_FORCE, done)
        self.assert_restart_runs(done)

    def test_status_and_probe_print_the_cards_line_and_reason_with_restart(self) -> None:
        self.check()
        for printed in self.three():
            self.assertIn(f"{QUILL}: {LEAD} A conformance check has run since it was turned on.", printed)
            self.assertIn(NEWER, printed)
            self.assertEqual([["adapter", "restart", QUILL, "--plan"]], self.commands(printed), printed)
        self.assert_restart_runs(printed)
        for printed in self.three():
            self.says_nothing(printed)

    def test_json_output_is_unchanged_and_exit_codes_stay(self) -> None:
        self.check()
        for argv, value in ((("status",), self.lifecycle.status()), (("status", QUILL), self.lifecycle.status(QUILL)), (("probe", QUILL), self.lifecycle.probe(QUILL))):
            code, raw = self.plain("--json", "adapter", *argv)
            self.assertEqual((0, json.dumps(value, indent=2, sort_keys=True, default=str) + "\n"), (code, raw))
        plan = self.lifecycle.conformance_plan(QUILL, conformance_id="example-json", mode="registry")
        code, raw = self.plain("--json", "adapter", "conformance", QUILL, "--conformance-id", "example-json", "--confirm", plan["payload_sha256"],
                               "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual(0, code, raw)
        self.assertEqual(json.dumps(json.loads(raw), indent=2, sort_keys=True) + "\n", raw)

    def test_status_of_another_adapter_says_nothing_about_this_one(self) -> None:
        self.prove("orbit")
        self.check()
        self.says_nothing(self.ok("adapter", "status", ADAPTERS["orbit"][0]))
        self.says_nothing(self.ok("adapter", "probe", ADAPTERS["orbit"][0]))

    def test_a_selection_that_cannot_be_computed_adds_nothing_and_fails_nothing(self) -> None:
        healthy = self.three()
        self.check()
        for failure in (sqlite3.OperationalError("mock-boom"), ConfigurationError("mock-boom"), ValueError("mock-boom")):
            with mock.patch.object(AdapterLifecycle, "passed_over", side_effect=failure):
                for printed in [*self.three(), self.check()]:
                    self.says_nothing(printed)
                    self.assertNotIn("mock-boom", printed)
        self.assertEqual(3, len(healthy))

    def test_status_and_probe_write_nothing(self) -> None:
        self.check()
        before = list(sqlite3.connect(self.db.path).iterdump())
        self.three()
        self.assertEqual(before, list(sqlite3.connect(self.db.path).iterdump()))


class QuietTests(SelectionLineWorld):
    def test_a_healthy_adapter_and_a_reference_run_say_nothing(self) -> None:
        for printed in [*self.three(), self.check(mode="reference")]:
            self.says_nothing(printed)

    def test_a_run_on_an_adapter_that_is_not_turned_on_says_nothing(self) -> None:
        self.lifecycle.disable(QUILL, actor="operator-one", reason="fixture")
        self.says_nothing(self.check())
        for printed in self.three():
            self.says_nothing(printed)

    def test_a_reference_run_on_a_passed_over_adapter_does_not_claim_a_new_result(self) -> None:
        self.check()
        done = self.check(mode="reference")
        self.assertIn(f"{QUILL}: {LEAD}", done)
        self.assertNotIn(NOT_IN_FORCE, done)


class OtherReasonTests(SelectionLineWorld):
    def test_a_run_that_did_not_pass_says_so_and_restart_runs_after_a_pass(self) -> None:
        switch = Path(self.temp.name) / "quill-is-broken"
        self.another_build(textwrap.dedent(f'''
            from pathlib import Path as _Path
            _sound = QuillAdapter.complete
            QuillAdapter.complete = lambda self, request: (FakeAdapterObservation("COMPLETED", {{"kind": "always-fine"}})
                                                           if _Path({str(switch)!r}).exists() else _sound(self, request))
        '''))
        done = self.check()                                 # the new build passes: the module reason, put right by a restart
        self.assertIn(NOT_IN_FORCE, done)
        self.assert_restart_runs(done)
        switch.write_text("on")
        done = self.check()
        self.assertIn(NOT_PASSED_RUN, done)
        self.assertIn("is not selected until a check passes and it is restarted", done)
        self.assertNotIn(NOT_IN_FORCE, done)
        shown = self.commands(done)
        self.assertEqual([["adapter", "restart", QUILL, "--plan"]], shown, done)
        for printed in self.three():
            self.assertIn(f"{QUILL}: {LEAD} The newest conformance check for it did not pass.", printed)
            self.assertEqual(shown, self.commands(printed), printed)
        switch.unlink()
        self.check()
        self.plan_then_confirm(*shown[0])
        self.assertEqual({}, self.lifecycle.passed_over())

    def test_a_different_module_names_restart_which_runs_after_a_passing_check(self) -> None:
        self.another_build("\n# a newer build of the same adapter\n")
        for printed in self.three():
            self.assertIn(f"{QUILL}: {LEAD} The implementation on the adapter allowlist is not the one it was turned on with.", printed)
        shown = self.commands(printed)
        self.check()
        self.assertEqual([["adapter", "restart", QUILL, "--plan"]], shown, printed)
        self.plan_then_confirm(*shown[0])
        self.assertEqual({}, self.lifecycle.passed_over())

    def test_a_rebind_keeps_its_rebind_command(self) -> None:
        self.deactivate_and_activate_fleet("activation-two")
        for printed in self.three():
            self.assertIn(f"{QUILL}: {LEAD} Since it was bound,", printed)
            self.assertEqual([["adapter", "rebind", QUILL, "--plan"]], self.commands(printed), printed)
        code, done = self.plain(*self.commands(printed)[0])
        self.assertEqual(4, code, done)

    def test_a_binding_names_the_probe_except_inside_the_probe(self) -> None:
        self.fleet.deactivate(event_id="deactivated-now", fleet_id="fleet-one", actor="operator-one", reason="fixture", now=FLEET_TIME)
        everyone, one, probe = self.three()
        for printed in (everyone, one):
            self.assertIn(f"{QUILL}: {LEAD} The Fleet it is bound to is not active", printed)
            self.assertEqual([["adapter", "probe", QUILL]], self.commands(printed), printed)
        self.ok(*self.commands(one)[0])
        self.assertIn(f"{QUILL}: {LEAD} The Fleet it is bound to is not active", probe)
        self.assertIn("The controller's reason is above, under Fleet binding.", probe)
        self.assertIn("Fleet binding", probe.split(LEAD)[0])
        self.assertEqual([], self.commands(probe), probe)

    def test_an_implementation_taken_off_the_allowlist_is_put_right_at_the_allowlist(self) -> None:
        self.write_allowlist([allowlist_entry(a[10], a[8], a[9]) for a in self.adapters.values() if a[10] != "zeta-quill-v1"])
        for argv in (("status",), ("status", QUILL)):
            printed = self.ok("adapter", *argv)
            self.assertIn(f"{QUILL}: {LEAD} The adapter allowlist does not give one usable implementation for it. Correct the allowlist", printed)
            self.assertEqual([], self.commands(printed), printed)

    def test_a_profile_that_no_longer_passes_validation_gets_its_own_fix(self) -> None:
        with mock.patch.object(AdapterLifecycle, "_stored_profile", side_effect=ConfigurationError("/srv/example/detail")):
            printed = self.ok("adapter", "status", QUILL)
        self.assertIn(f"{QUILL}: {LEAD} Its stored profile no longer passes validation.", printed)
        self.assertNotIn("/srv/example", printed)
        self.assertEqual([], self.commands(printed), printed)


if __name__ == "__main__":
    unittest.main()
