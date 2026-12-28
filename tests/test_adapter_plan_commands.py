"""R22-ADAPTERS item 2: every adapter command that is shown can be run as printed, in the order it needs.

Each test takes the command out of the printed text or the page and runs it on a test controller through ``cli.main``.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shlex
import unittest
from unittest.mock import patch

from forgecommand import cli
from forgecommand.adapter_web import NOT_SELECTED, WORDS, with_id
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.adapter_world import ADAPTERS, REPO, AdapterWorld
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node

ORBIT = ADAPTERS["orbit"][0]
SHOWN = re.compile(r"forgecommand (adapter (?:conformance|rebind|probe|enable|restart)[^();.'`]*?)(?=\)| under |;|'|`|\.$|$)")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def shown_in(text: str) -> list[str]:
    return [found.strip() for found in SHOWN.findall(text)]


class PrintedWorld(AdapterWorld):
    def plain(self, *argv: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        # the test package asks for JSON everywhere; these tests read what a person sees
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": ""}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--root", str(self.root), *argv])
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue() + err.getvalue()

    def next_command(self, printed: str) -> list[str]:
        """The one confirm command the plain plan output gives, with the two things only the person knows filled in."""
        lines = [line for line in printed.splitlines() if " --confirm " in line]
        self.assertEqual(1, len(lines), printed)
        command = lines[0][lines[0].index("forgecommand "):]
        self.assertIn("--actor <your name> --reason \"<why>\"", command)
        words = shlex.split(command.replace("<your name>", "operator-one").replace("<why>", "fixture"))
        self.assertEqual(["forgecommand", "--root", str(self.root)], words[:3])
        return words[3:]

    def plan_then_confirm(self, *argv: str) -> dict[str, object]:
        code, raw = self.plain("--json", *argv)
        self.assertEqual(4, code, raw)
        plan = json.loads(raw)
        code, printed = self.plain(*argv)
        self.assertEqual(4, code, printed)
        self.assertIn(f"Plan digest in full: {plan['payload_sha256']}", printed)
        code, done = self.plain(*self.next_command(printed))
        self.assertEqual(0, code, done)
        return plan


class PlainPlanTests(PrintedWorld):
    def register(self) -> None:
        self.lifecycle.register(self.profile_object("orbit"), profile_type="assistant", actor="operator-one", reason="fixture")

    def test_conformance_then_enable_run_from_the_plain_output(self) -> None:
        self.register()
        self.plan_then_confirm("adapter", "conformance", ORBIT, "--conformance-id", "example-check-1", "--plan")
        plan = self.plan_then_confirm("adapter", "enable", ORBIT, "--plan")
        self.assertEqual(ORBIT, plan["payload"]["adapter_id"])
        self.assertEqual("ENABLED", self.lifecycle.status(ORBIT)["adapters"][0]["state"])

    def test_a_reference_mode_check_keeps_its_mode_in_the_confirm_command(self) -> None:
        self.register()
        self.plan_then_confirm("adapter", "conformance", ORBIT, "--conformance-id", "example-check-2", "--mode", "reference", "--plan")

    def test_rebind_runs_from_the_plain_output(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.deactivate_and_activate_fleet("activation-two")
        plan = self.plan_then_confirm("adapter", "rebind", ORBIT, "--plan")
        self.assertEqual("ENABLED", self.lifecycle.status(plan["payload"]["new_adapter_id"])["adapters"][0]["state"])

    def test_json_output_is_the_plan_and_nothing_else(self) -> None:
        self.prove("orbit")
        code, raw = self.plain("--json", "adapter", "enable", ORBIT, "--plan")
        self.assertEqual((4, self.lifecycle.enable_plan(ORBIT)), (code, json.loads(raw)))


class ShownCommandTests(PrintedWorld):
    def run_shown(self, text: str) -> int:
        commands = shown_in(text)
        self.assertEqual(1, len(commands), text)
        code, printed = self.plain(*shlex.split(commands[0]))
        self.assertNotEqual(2, code, f"{commands[0]!r} is not a complete command: {printed}")
        return code

    def test_the_refusal_words_of_the_card_give_commands_that_run(self) -> None:
        self.prove("orbit")
        for kind in ("not_conformant", "module_changed"):
            self.assertEqual(4, self.run_shown(with_id(WORDS[kind][0], ORBIT)), kind)
            self.assertIn("a conformance id that has not been used before", WORDS[kind][0])
        self.deactivate_and_activate_fleet("activation-two")
        self.assertEqual(4, self.run_shown(with_id(WORDS["binding_stale"][0], ORBIT)))

    def test_the_commands_under_a_turned_on_adapter_run(self) -> None:
        self.prove("orbit")
        self.enable("orbit")
        self.assertEqual(0, self.run_shown(NOT_SELECTED["binding"][1].format(id=ORBIT)))
        self.deactivate_and_activate_fleet("activation-two")
        self.assertEqual(4, self.run_shown(NOT_SELECTED["rebind"][1].format(id=ORBIT)))

    def test_the_enable_refusal_for_an_unproved_adapter_gives_a_check_command_that_runs(self) -> None:
        self.lifecycle.register(self.profile_object("orbit"), profile_type="assistant", actor="operator-one", reason="fixture")
        with self.assertRaises(ConfigurationError) as refused:
            self.lifecycle.enable_plan(ORBIT)
        self.assertEqual(4, self.run_shown(str(refused.exception)))

    def test_no_lifecycle_message_names_the_probe_without_its_adapter(self) -> None:
        source = (REPO / "src" / "forgecommand" / "adapter_lifecycle.py").read_text(encoding="utf-8")
        self.assertEqual([], re.findall(r"forgecommand adapter probe(?! \{)", source))


SHEET = r"""
(async()=>{
  boot({'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,
    '/api/v1/adapters/__ID__/enable-plan':__PLAN__,'/api/v1/adapters':__VIEW__});
  for(let i=0;i<60;i++)await new Promise(done=>setImmediate(done));
  all(E('adapters'),n=>n.tag==='button'&&n.textContent==='Turn on')[0].click();
  for(let i=0;i<60;i++)await new Promise(done=>setImmediate(done));
  const body=E('adapter-sheet-body');
  console.log(JSON.stringify({text:all(body,n=>n.tag==='p').map(n=>n.textContent),commands:all(body,n=>n.tag==='code').map(n=>n.textContent)}));
  process.exit(0);
})();
"""


class SheetFallbackTests(PrintedWorld):
    adapters = {"orbit": ADAPTERS["orbit"]}

    def test_an_account_that_cannot_confirm_here_gets_both_steps_in_order(self) -> None:
        self.prove("orbit")
        row = {**self.lifecycle.status(ORBIT)["adapters"][0], "adapter_id": ORBIT, "state": "REGISTERED", "registry_conformance": "CONFORMANT"}
        plan = self.lifecycle.enable_plan(ORBIT)
        answer = {"plan": plan, "plan_digest": plan["payload_sha256"], "effect": {"roles": []}}
        page = SHEET.replace("__VIEW__", json.dumps({"adapters": [row]})).replace("__ID__", ORBIT).replace("__PLAN__", json.dumps(answer))
        seen = run_node(self, ADMIN_NODE + page, "admin.js")
        self.assertEqual([f"forgecommand adapter enable {ORBIT} --plan",
                          f"forgecommand adapter enable {ORBIT} --confirm <plan digest> --actor <your name> --reason \"<why>\""], seen["commands"], seen["text"])
        self.assertIn("<plan digest> is the value step 1 prints as Plan digest in full.", " ".join(seen["text"]))
        code, printed = self.plain(*shlex.split(seen["commands"][0])[1:])
        self.assertEqual(4, code, printed)
        shown = re.search(r"Plan digest in full: ([0-9a-f]{64})", printed)
        self.assertIsNotNone(shown, printed)
        filled = seen["commands"][1].replace("<plan digest>", shown.group(1)).replace("<your name>", "operator-one").replace("<why>", "fixture")
        code, done = self.plain(*shlex.split(filled)[1:])
        self.assertEqual(0, code, done)


if __name__ == "__main__":
    unittest.main()
