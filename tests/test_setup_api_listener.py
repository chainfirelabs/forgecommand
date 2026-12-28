"""``forgecommand setup api-listener``.  Offline: the service manager, the TCP probe, the listener record, the sign-in facts, the terminal and the clock are fakes."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import cli, model_change as mc, setup_reset, setup_api_listener as sal, setup_worker_listener as swl
from forgecommand import workstation_setup as ws
from forgecommand.api_origins import OriginHolder
from forgecommand.errors import ConductorError, ConfigurationError

from tests.test_setup_reset import FakeRunner
from tests.test_setup_worker_listener import Clock, path_line, record_a_repair_without_the_agent_program

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}
ADDRESS = "127.0.0.1:8799"            # a scratch port: nothing is ever bound in these tests
ORIGIN = "https://dash.example.test"
SAVED = "https://saved.example.test"
NO_ORIGINS_LIST_WORDS = ("To withdraw those addresses, on a workstation install, run forgecommand setup api-listener --no-origins --plan "
                         "(it takes every address off the start line and keeps the listener on); "
                         "in a container, unset FORGECOMMAND_API_ALLOW_ORIGIN in the compose environment and start again; "
                         "on Kubernetes, change the chart value listener.allowOrigins and run helm upgrade. "
                         "The addresses in this list stay allowed after that.")
SECRET = "SETUP-CODE-7f3a9c-NEVER-STORED"
NO_SIGN_IN = {"ready": False, "accounts": False}
READY = {"ready": True, "accounts": True}


class Status:
    """The listener record as ``intents.api_listener_status`` reports it: ``before`` until the service restarts, then ``after``."""

    def __init__(self, runner: FakeRunner, after: dict | None = None) -> None:
        self.runner, self.after = runner, after

    def __call__(self) -> dict:
        restarted = any(call[1] == "restart" for call in self.runner.calls)
        if restarted and self.after is not None:
            return self.after
        return {"enabled": False, "address": None, "pid": None, "started_at": None, "waiting_for_token": False}


def waiting(address: str = ADDRESS) -> dict:
    return {"enabled": True, "address": address, "pid": 4242, "started_at": "2026-01-01T00:00:10Z", "waiting_for_token": True}


class ApiListenerTests(unittest.TestCase):
    def setUp(self) -> None:
        # cli.main leaves the process-wide output state as the last command set it (JSON mode included); these tests need words mode, and put it back after.
        state = cli.output_state()
        saved = (state.json, state.command, state.records, state.argv, state.state_frozen, state.root)
        self.addCleanup(lambda: (setattr(state, "json", saved[0]), setattr(state, "command", saved[1]), setattr(state, "records", saved[2]),
                                 setattr(state, "argv", saved[3]), setattr(state, "state_frozen", saved[4]), setattr(state, "root", saved[5])))
        state.reset(json_mode=False, command=())
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        home = self.base / "home"
        home.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        for tool in ("systemctl", "git"):
            (self.bin / tool).write_text("#!/bin/sh\nexit 0\n")
            (self.bin / tool).chmod(0o755)
        self.env = {"HOME": str(home), "XDG_STATE_HOME": str(home / "state"), "XDG_CONFIG_HOME": str(home / "cfg"), "XDG_DATA_HOME": str(home / "data"), "PATH": str(self.bin)}
        self.roots = setup_reset.setup_roots(self.env)
        self.unit = self.roots["unit"]
        patched = mock.patch.object(sys, "executable", str(self.base / "venv/bin/python"))
        patched.start()
        self.addCleanup(patched.stop)
        # cli.main(["--json", ...]) in an earlier module leaves the process-wide output state in JSON mode, which switches the first-account offer off; each test gets its own.
        fresh_output = mock.patch.object(cli, "_OUTPUT", type(cli.output_state())())
        fresh_output.start()
        self.addCleanup(fresh_output.stop)
        inspection =ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.roots["state"], repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.unit, env=self.env)
        planned = ws.plan(inspection, mode="CLEAN")
        ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.original = self.unit.read_bytes()
        self.clock = Clock()

    # ---------------------------------------------------------------------------------------------- helpers
    def _args(self, **kw) -> argparse.Namespace:
        values = {"address": ADDRESS, "origins": [ORIGIN], "no_origins": False, "plan": False, "confirm": None}
        values.update(kw)
        return argparse.Namespace(**values)

    def _run(self, runner=None, connector=None, facts=None, status=None, terminal=False, ask=None, account_runner=None, **kw) -> tuple[int, list[dict]]:
        emitted: list[dict] = []
        runner = runner or FakeRunner()
        read = facts if callable(facts) else (lambda: dict(facts or READY))       # a callable stands for a database that changes while the command runs
        with mock.patch.object(cli, "emit", side_effect=emitted.append):
            answers = read()["ready"]        # by default the port answers exactly when a way to sign in exists, as the service behaves
            code = sal.execute(self._args(**kw), runner, self.env, connector=connector or (lambda host, port: answers), facts=read,
                               listener_status=status or Status(runner, waiting()), terminal=lambda: terminal, ask=ask or (lambda question: ""),
                               account_runner=account_runner or (lambda namespace: 0), clock=self.clock, sleep=self.clock.sleep)
        return code, emitted

    def _digest(self, **kw) -> str:
        code, out = self._run(plan=True, **kw)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        return out[0]["digest"]

    def _exec(self) -> str:
        return next(line for line in self.unit.read_text().splitlines() if line.startswith("ExecStart="))

    def _setup_files(self) -> dict:
        return {p: p.read_bytes() for p in (self.roots["state"] / "setup").rglob("*") if p.is_file()}

    def _assert_restored(self) -> None:
        """The unit is back byte for byte, and setup's own record of the service agrees: a later setup run starts from the old settings."""
        self.assertEqual(self.original, self.unit.read_bytes())
        last = swl.last_applied_plan(self.roots["state"], str(self.unit), hashlib.sha256(self.original).hexdigest())
        self.assertIsNotNone(last)
        self.assertNotIn("api_listen", last["payload"]["inspection"]["payload"]["inputs"])
        self.assertNotIn("--api-listen", self._exec())

    # ---------------------------------------------------------------------------------------------- the plan
    def test_plan_shows_the_change_and_changes_nothing(self) -> None:
        before = self._setup_files()
        code, out = self._run(plan=True, facts=NO_SIGN_IN)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        plan = out[0]
        self.assertEqual("PLAN", plan["status"])
        self.assertEqual((str(self.unit), ADDRESS, [ORIGIN]), (plan["unit"], plan["listen"], plan["origins"]))
        self.assertNotIn("--api-listen", plan["exec_before"])
        self.assertIn(f"--api-listen {ADDRESS} --api-allow-origin {ORIGIN}", plan["exec_after"])
        for key in ("restart", "health_check", "rollback", "sign_in", "account"):
            self.assertTrue(plan[key], key)
        self.assertIn("no way to sign in", plan["sign_in"].lower())
        self.assertIn("waiting", plan["health_check"])
        self.assertIn("forgecommand setup api-listener", plan["next"][0])
        self.assertIn(f"--confirm {plan['digest']}", plan["next"][0])
        self.assertEqual(self.original, self.unit.read_bytes())
        self.assertEqual(before, self._setup_files())
        self.assertEqual(plan["digest"], self._digest(facts=NO_SIGN_IN))

    def test_start_lines_longer_than_three_hundred_characters_are_shown_whole(self) -> None:
        for count, width in ((8, 8), (16, 13)):          # one line well over 300 characters, one over the shared refusal cut of 1000
            origins = [f"https://{'plum' * width}{n:02d}.example.test" for n in range(count)]
            code, out = self._run(plan=True, origins=origins)
            self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
            plan = out[0]
            self.assertGreater(len(plan["exec_after"]), 1000 if count == 16 else 300)
            for origin in origins:
                self.assertIn(f"--api-allow-origin {origin}", plan["exec_after"])
            self.assertTrue(plan["exec_after"].endswith(f"--api-allow-origin {origins[-1]}"), "the start line after was cut")
            self.assertEqual(self._exec().removeprefix("ExecStart="), plan["exec_before"])
            shown = sal.describe(sal.make_plan(self.env, address=ADDRESS, origins=origins, facts=lambda: dict(READY)))
            self.assertEqual(plan["exec_after"], shown["exec_after"])
            self.assertEqual(plan["exec_after"], json.loads(json.dumps(shown))["exec_after"])
        self.assertEqual(1, len(self._exec().splitlines()))

    def test_a_long_start_line_is_printed_whole_as_words(self) -> None:
        origins = [f"https://{'plum' * 13}{n:02d}.example.test" for n in range(8)]
        argv = ["setup", "api-listener", "--address", ADDRESS, "--plan", *[a for o in origins for a in ("--origin", o)]]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict("os.environ", self.env, clear=True), mock.patch.object(cli, "_OUTPUT", type(cli.output_state())()), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(ws.xdg_paths(self.env)[0].parent), *argv])
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code, err.getvalue())
        line = next(row for row in out.getvalue().splitlines() if row.startswith("Exec after: "))
        self.assertGreater(len(line), 450)
        for origin in origins:
            self.assertIn(f"--api-allow-origin {origin}", line)
        self.assertTrue(line.endswith(f"--api-allow-origin {origins[-1]}"), line[-100:])

    def test_the_put_back_command_after_a_change_is_printed_whole_as_words(self) -> None:
        from forgecommand.render import render
        folder = "/home/example/" + "plum" * 20
        undo = f"forgecommand setup rollback --plan {folder}/plan.json --record {folder}/record.json --confirm {'a' * 64}"
        listening = {"status": "LISTENING", "unit": f"{folder}/unit", "record_digest": "a" * 64, "rollback_command": undo}
        incomplete = {"status": "RESTORE_INCOMPLETE", "failed": "the restart failed", "restored": [], "unit": f"{folder}/unit",
                      "problems": [f"the previous unit could not be restored automatically (no space). The backup is under {folder}/backup; put it back with {undo}"]}
        self.assertIn(f"Rollback command: {undo}", render(("setup", "api-listener"), listening))
        self.assertIn(undo, render(("setup", "api-listener"), incomplete))

    def test_a_long_unproven_refusal_keeps_its_next_step_whole(self) -> None:
        """The api listener has no --adopt: the refusal sends the person to the wizard, and that step is never cut."""
        long_lines = "".join(f"# hand note {n} " + "x" * 190 + "\n" for n in range(30))
        self.unit.write_text(self.original.decode() + long_lines)
        code, shown = self._cli("setup", "api-listener", "--address", ADDRESS, "--plan")
        message = shown["error"]["message"]
        self.assertEqual((cli.EXIT_REFUSED, "SETUP_API_LISTENER_UNIT_UNPROVEN"), (code, shown["error"]["code"]))
        self.assertLessEqual(len(message), 1000)
        self.assertTrue(message.endswith("run `forgecommand setup wizard`. It repairs the service and keeps a copy of the unit it replaces. Then run this command again."), message[-300:])
        self.assertIn("more changed lines", message)            # the count of the lines left out
        self.assertIn("# hand note 0", message)                 # the first changed line is still shown

    def test_a_plan_with_a_way_to_sign_in_checks_the_port(self) -> None:
        plan = self._run(plan=True, facts=READY)[1][0]
        self.assertIn("accept a connection", plan["health_check"])
        self.assertNotIn("account", plan)

    def test_the_default_address_is_loopback(self) -> None:
        plan = self._run(plan=True, address=None, origins=[])[1][0]
        self.assertEqual(sal.DEFAULT_ADDRESS, plan["listen"])
        self.assertTrue(plan["listen"].startswith("127.0.0.1:"))

    def test_refusals_change_nothing(self) -> None:
        cases = {"not loopback": dict(address="192.0.2.10:8799"), "a name": dict(address="host.example.test:8799"), "no port": dict(address="127.0.0.1"),
                 "the dashboard port": dict(address=f"127.0.0.1:{ws.DEFAULT_DASHBOARD_PORT}"), "not an origin": dict(origins=["ftp://dash.example.test"]),
                 "an origin with a path": dict(origins=[ORIGIN + "/x"])}
        for label, kw in cases.items():
            with self.subTest(label):
                with self.assertRaises(ConductorError) as raised:
                    self._run(plan=True, **kw)
                self.assertTrue(raised.exception.code.startswith("SETUP_API_LISTENER_"), raised.exception.code)
                self.assertIn("Next:", str(raised.exception))
                self.assertEqual(self.original, self.unit.read_bytes())

    def test_the_same_settings_again_are_a_plain_refusal(self) -> None:
        self._run(confirm=self._digest())
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True)
        self.assertEqual("SETUP_API_LISTENER_NOOP", raised.exception.code)

    # ---------------------------------------------------------------------------------------------- the kept dashboard addresses
    def _cli(self, *argv: str) -> tuple[int, dict]:
        """A real command against this test's scratch controller: the exit code and the JSON it printed."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict("os.environ", self.env, clear=True), mock.patch.object(cli, "_OUTPUT", type(cli.output_state())()), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--root", str(ws.xdg_paths(self.env)[0].parent), "--json", *argv])
            except SystemExit as exc:
                code = int(exc.code or 0)
        text = out.getvalue().strip() or err.getvalue().strip()
        return code, json.loads(text) if text.startswith("{") else {"text": text}

    def _saved(self) -> list[str]:
        rows = self._cli("setup", "setting", "list")[1]["settings"]
        return next(row for row in rows if row["key"] == "api_allow_origins")["current"]

    def _change_saved(self, flag: str, origin: str) -> None:
        code, planned = self._cli("setup", "setting", "api_allow_origins", flag, origin)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code, planned)
        code, done = self._cli("setup", "setting", "api_allow_origins", flag, origin, "--confirm", planned["digest"])
        self.assertEqual(cli.EXIT_OK, code, done)

    def test_origin_and_inspect_cannot_empty_the_start_line_addresses_while_the_listener_stays_on(self) -> None:
        """Only --no-origins does that (below)."""
        self._run(confirm=self._digest())
        running = self.unit.read_bytes()
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True, origins=None)                                  # leaving --origin out keeps the address
        self.assertEqual("SETUP_API_LISTENER_NOOP", raised.exception.code)
        for word in ("", "none"):
            with self.subTest(command="api-listener", origin=word):
                with self.assertRaises(ConductorError) as raised:
                    self._run(plan=True, origins=[word])
                self.assertEqual("SETUP_API_LISTENER_ORIGIN", raised.exception.code)
            with self.subTest(command="inspect", origin=word):
                code, refused = self._cli("setup", "inspect", "--api-allow-origin", word)
                self.assertNotEqual(cli.EXIT_OK, code)
                self.assertIn("is not an origin", json.dumps(refused))
        code, kept = self._cli("setup", "inspect")
        self.assertEqual([ORIGIN], kept["payload"]["inputs"]["api_allow_origins"])
        code, off = self._cli("setup", "inspect", "--no-api-listen")           # setup inspect drops them only by turning the listener off
        self.assertEqual((cli.EXIT_OK, False, False), (code, "api_listen" in off["payload"]["inputs"], "api_allow_origins" in off["payload"]["inputs"]))
        code, both = self._cli("setup", "inspect", "--no-api-listen", "--api-listen", ADDRESS)
        self.assertNotEqual(cli.EXIT_OK, code)
        self.assertIn("not allowed with argument", json.dumps(both))
        self.assertEqual(running, self.unit.read_bytes())

    def test_off_and_on_again_drops_the_start_line_addresses(self) -> None:
        """The older two-step way, with the listener off in between; --no-origins keeps it on."""
        self._run(confirm=self._digest())
        code, off = self._cli("setup", "inspect", "--no-api-listen", "--omp-executable", _OMP["omp_executable"], "--omp-configuration-root", _OMP["omp_configuration_root"])
        self.assertEqual(cli.EXIT_OK, code, off)
        planned = ws.plan(off, mode="REPAIR", scope="SERVICE")
        ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.assertNotIn("--api-listen", self._exec())
        self._run(confirm=self._digest(origins=None), origins=None)
        self.assertIn(f"--api-listen {ADDRESS}", self._exec())
        self.assertNotIn("--api-allow-origin", self._exec())

    def test_removing_the_last_saved_address_leaves_the_start_line_address_allowed(self) -> None:
        self._change_saved("--add", ORIGIN)
        self._run(confirm=self._digest())
        self._change_saved("--remove", ORIGIN)
        self.assertEqual([], self._saved())                                     # the saved list can be emptied
        self.assertIn(f"--api-allow-origin {ORIGIN}", self._exec())             # the start line is not touched
        holder = OriginHolder(flags=(ORIGIN,), saved=(ORIGIN,))
        holder.set_saved(())
        self.assertEqual((ORIGIN,), holder.snapshot())                          # and the running listener still allows it
        code, refused = self._cli("setup", "setting", "api_allow_origins", "--remove", ORIGIN)
        self.assertNotEqual(cli.EXIT_OK, code)
        self.assertIn("(the list is empty)", json.dumps(refused))

    def test_the_saved_list_says_what_a_removal_does_not_reach(self) -> None:
        rows = self._cli("setup", "setting", "list")[1]["settings"]
        words = next(row for row in rows if row["key"] == "api_allow_origins")["does"]
        self.assertIn("An address given with --api-allow-origin when the controller started stays allowed even after you remove it from this list.", words)
        self.assertIn(NO_ORIGINS_LIST_WORDS, words.split("Change with")[1])         # after "Change with": a command, so the Admin card leaves it out

    # ---------------------------------------------------------------------------------------------- --no-origins (ECO-D-248)
    def test_no_origins_withdraws_the_start_line_addresses_and_keeps_the_listener_on(self) -> None:
        self._run(confirm=self._digest())
        self._change_saved("--add", SAVED)
        self.assertIn(f"--api-listen {ADDRESS} --api-allow-origin {ORIGIN}", self._exec())
        code, out = self._run(plan=True, address=None, origins=None, no_origins=True)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        plan = out[0]
        self.assertEqual((ADDRESS, [], [ORIGIN], [SAVED]), (plan["listen"], plan["origins"], plan["withdrawn"], plan["saved_origins"]))
        self.assertIn(f"--api-listen {ADDRESS}", plan["exec_after"])
        self.assertNotIn("--api-allow-origin", plan["exec_after"])
        self.assertEqual(f"The start line stops allowing these dashboard addresses: {ORIGIN}. The listener stays on at {ADDRESS}.", plan["withdraw"])
        self.assertIn(f"These addresses are saved in the settings and stay allowed after the restart: {SAVED}.", plan["saved"])
        self.assertIn("forgecommand setup api-listener --no-origins --confirm " + plan["digest"], plan["next"][0])
        for key in ("restart", "health_check", "rollback"):
            self.assertTrue(plan[key], key)
        runner = FakeRunner()
        code, out = self._run(runner=runner, confirm=plan["digest"], address=None, origins=None, no_origins=True)
        self.assertEqual((cli.EXIT_OK, "LISTENING", ADDRESS, []), (code, out[0]["status"], out[0]["listen"], out[0]["origins"]))
        self.assertIn(f"--api-listen {ADDRESS}", self._exec())
        self.assertNotIn("--api-allow-origin", self._exec())
        self.assertIn(("--user", "restart", ws.UNIT_NAME), [tuple(call) for call in runner.calls])
        self.assertEqual([SAVED], self._saved())                                 # the saved list is not touched

    def test_no_origins_says_when_no_saved_address_stays_allowed(self) -> None:
        self._run(confirm=self._digest())
        plan = self._run(plan=True, address=None, origins=None, no_origins=True)[1][0]
        self.assertEqual([], plan["saved_origins"])
        self.assertEqual("No dashboard address is saved in the settings, so none stays allowed after the restart.", plan["saved"])

    def test_no_origins_fails_health_and_rolls_back(self) -> None:
        self._run(confirm=self._digest())
        running = self.unit.read_bytes()
        digest = self._run(plan=True, address=None, origins=None, no_origins=True)[1][0]["digest"]
        code, out = self._run(confirm=digest, address=None, origins=None, no_origins=True, connector=lambda host, port: False)
        self.assertEqual((cli.EXIT_REFUSED, "ROLLED_BACK"), (code, out[0]["status"]))
        self.assertTrue(out[0]["next"][0].startswith("The dashboard addresses were not withdrawn: the service did not become healthy"), out[0]["next"])
        self.assertEqual(running, self.unit.read_bytes())

    def test_no_origins_refusals_change_nothing(self) -> None:
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True, address=None, origins=None, no_origins=True)     # the listener is off
        self.assertEqual("SETUP_API_LISTENER_LISTENER_OFF", raised.exception.code)
        self.assertIn("It does not turn the listener on.", str(raised.exception))
        self.assertEqual(self.original, self.unit.read_bytes())
        self._run(confirm=self._digest())
        running = self.unit.read_bytes()
        for name, kw in {"--origin": dict(address=None, origins=[ORIGIN]), "--address": dict(address=ADDRESS, origins=None)}.items():
            with self.subTest(option=name), self.assertRaises(ConductorError) as raised:
                self._run(plan=True, no_origins=True, **kw)
            self.assertEqual("SETUP_API_LISTENER_NO_ORIGINS", raised.exception.code)
            self.assertIn(f"--no-origins and {name} cannot be used together.", str(raised.exception))
        code, refused = self._cli("setup", "api-listener", "--no-origins", "--origin", ORIGIN, "--plan")
        self.assertNotEqual(cli.EXIT_OK, code)
        self.assertIn("--no-origins and --origin cannot be used together.", json.dumps(refused))
        self.assertEqual(running, self.unit.read_bytes())

    def test_no_origins_with_none_on_the_start_line_has_nothing_to_do(self) -> None:
        self._run(confirm=self._digest(origins=[]), origins=[])
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True, address=None, origins=None, no_origins=True)
        self.assertEqual("SETUP_API_LISTENER_NOOP", raised.exception.code)
        self.assertIn("The start line has no dashboard addresses, so there is nothing to withdraw.", str(raised.exception))

    def test_replacing_the_start_line_addresses_says_which_saved_ones_stay_allowed(self) -> None:
        """Issues row 151: a plan that drops a start-line address says the same two sentences as --no-origins, so a saved address is not a surprise."""
        self._run(confirm=self._digest())
        self._change_saved("--add", ORIGIN)
        other = "https://other.example.test"
        plan = self._run(plan=True, origins=[other])[1][0]
        self.assertEqual([ORIGIN], plan["withdrawn"])
        self.assertEqual(f"The start line stops allowing these dashboard addresses: {ORIGIN}. The listener stays on at {ADDRESS}.", plan["withdraw"])
        self.assertIn(f"These addresses are saved in the settings and stay allowed after the restart: {ORIGIN}.", plan["saved"])
        keep = self._run(plan=True, origins=[ORIGIN, other])[1][0]               # nothing dropped: no new lines
        self.assertNotIn("withdraw", keep)
        self.assertNotIn("saved", keep)

    def test_no_origins_is_an_option_of_the_command(self) -> None:
        code, out = self._cli("setup", "api-listener", "--no-origins", "--plan")
        self.assertNotIn("unrecognized arguments", json.dumps(out))
        self.assertNotEqual(cli.EXIT_OK, code)
        self.assertIn("SETUP_API_LISTENER_LISTENER_OFF", json.dumps(out))

    # ---------------------------------------------------------------------------------------------- digest and edited unit
    def test_a_stale_or_malformed_digest_changes_nothing(self) -> None:
        digest = self._digest()
        for label, kw, code in (("malformed", dict(confirm="abc"), "SETUP_API_LISTENER_DIGEST"), ("zeros", dict(confirm="0" * 64), "SETUP_API_LISTENER_PLAN_STALE"),
                                ("another origin", dict(confirm=digest, origins=["https://other.example.test"]), "SETUP_API_LISTENER_PLAN_STALE"),
                                ("another port", dict(confirm=digest, address="127.0.0.1:8798"), "SETUP_API_LISTENER_PLAN_STALE"),
                                ("sign-in changed", dict(confirm=digest, facts=NO_SIGN_IN), "SETUP_API_LISTENER_PLAN_STALE")):
            with self.subTest(label):
                runner = FakeRunner()
                with self.assertRaises(ConductorError) as raised:
                    self._run(runner=runner, **kw)
                self.assertEqual(code, raised.exception.code)
                self.assertEqual(self.original, self.unit.read_bytes())
                self.assertEqual([], runner.calls)

    def test_an_edited_unit_is_refused_with_its_changed_lines(self) -> None:
        edited = self.original.decode().replace("serve", "serve --quiet-hand-edit", 1) + "# edited elsewhere\n"
        self.unit.write_text(edited)
        for kw in (dict(plan=True), dict(confirm="0" * 64)):
            with self.subTest(kw):
                with self.assertRaises(ConductorError) as raised:
                    self._run(**kw)
                self.assertEqual("SETUP_API_LISTENER_UNIT_UNPROVEN", raised.exception.code)
                message = str(raised.exception)
                self.assertIn("quiet-hand-edit", message)
                self.assertIn("forgecommand setup wizard", message)
                self.assertEqual(1, message.count("Next:"))
                self.assertEqual(edited, self.unit.read_text())

    def test_a_refusal_through_the_parser_is_the_json_refusal_shape(self) -> None:
        self.unit.write_text(self.original.decode() + "# edited\n")
        args = cli.build_parser().parse_args(["setup", "api-listener", "--address", ADDRESS, "--plan"])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(cli.output_state(), "json", True):
            code = sal.run(args, FakeRunner(), self.env, facts=lambda: dict(READY), connector=lambda host, port: True)
        self.assertEqual((cli.EXIT_REFUSED, "SETUP_API_LISTENER_UNIT_UNPROVEN"), (code, json.loads(out.getvalue())["error"]["code"]))
        self.assertNotIn("Traceback", err.getvalue())

    def test_the_command_is_registered_with_its_flags(self) -> None:
        args = cli.build_parser().parse_args(["setup", "api-listener", "--address", ADDRESS, "--origin", ORIGIN, "--origin", "http://[2001:db8::1]:8080", "--plan"])
        self.assertEqual((ADDRESS, [ORIGIN, "http://[2001:db8::1]:8080"], True, None), (args.address, args.origins, args.plan, args.confirm))
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            cli.build_parser().parse_args(["setup", "api-listener"])

    # ---------------------------------------------------------------------------------------------- confirm
    def test_confirm_with_a_way_to_sign_in_waits_for_the_port(self) -> None:
        digest = self._digest()
        runner = FakeRunner()
        probes: list[tuple[str, int]] = []
        code, out = self._run(runner=runner, confirm=digest, connector=lambda host, port: probes.append((host, port)) or True)
        self.assertEqual((cli.EXIT_OK, "LISTENING"), (code, out[0]["status"]))
        self.assertIn(f"--api-listen {ADDRESS} --api-allow-origin {ORIGIN}", self._exec())
        self.assertEqual(["show", "daemon-reload", "restart", "is-active"], [call[1] for call in runner.calls])
        self.assertEqual([("127.0.0.1", 8799)], probes)
        self.assertIn("forgecommand setup rollback --plan ", out[0]["rollback_command"])
        sha = hashlib.sha256(self.unit.read_bytes()).hexdigest()
        inputs = swl.last_applied_plan(self.roots["state"], str(self.unit), sha)["payload"]["inspection"]["payload"]["inputs"]
        self.assertEqual((ADDRESS, [ORIGIN]), (inputs["api_listen"], inputs["api_allow_origins"]))    # later setup runs start from these settings
        entry = next(e for e in setup_reset.build_plan(self.env, False, FakeRunner())["entries"] if e["path"] == str(self.unit))
        self.assertEqual("REMOVE", entry["action"])         # setup reset still knows the rewritten unit as its own

    def test_confirm_without_a_way_to_sign_in_checks_that_the_listener_waits(self) -> None:
        digest = self._digest(facts=NO_SIGN_IN)
        runner = FakeRunner()
        probes: list = []
        code, out = self._run(runner=runner, confirm=digest, facts=NO_SIGN_IN, connector=lambda host, port: probes.append(1) or False)
        result = out[0]
        self.assertEqual((cli.EXIT_OK, "WAITING_FOR_SIGN_IN"), (code, result["status"]))
        said = " ".join(result["next"])
        self.assertIn("forgecommand account create", said)
        self.assertIn("forgecommand account setup-code", said)
        self.assertIn("--api-listen", self._exec())

    def test_the_old_record_does_not_count_as_waiting(self) -> None:
        digest = self._digest(facts=NO_SIGN_IN)
        runner = FakeRunner()
        stale = waiting()
        status = Status(runner, stale)
        with mock.patch.object(Status, "__call__", lambda self: stale):     # the same record before and after the restart
            code, out = self._run(runner=runner, confirm=digest, facts=NO_SIGN_IN, status=status, connector=lambda host, port: False)
        self.assertEqual("ROLLED_BACK", out[0]["status"])
        self._assert_restored()

    # ---------------------------------------------------------------------------------------------- each failing step puts everything back
    def test_each_failing_step_restores_the_unit_and_the_settings(self) -> None:
        def once(text):
            seen: list = []
            return lambda args: (seen.append(1) or (1, text)) if not seen else (0, "")
        cases = {
            "reload": (dict(answers={"daemon-reload": once("reload refused")}), READY, None, "daemon-reload"),
            "restart": (dict(answers={"restart": once("Job failed")}), READY, None, "restart"),
            "not active": ({}, READY, None, "healthy"),
            "port closed": ({}, READY, lambda host, port: False, "healthy"),
            "no waiting record": ({}, NO_SIGN_IN, lambda host, port: False, "healthy"),
        }
        for label, (runner_kw, facts, connector, word) in cases.items():
            with self.subTest(label):
                digest = self._digest(facts=facts)
                runner = FakeRunner(**runner_kw)
                if label == "not active":       # inactive after the new unit's restart, active again after the restore's restart
                    runner.answers["is-active"] = lambda args, r=runner: (3, "failed\n") if sum(c[1] == "restart" for c in r.calls) == 1 else (0, "active\n")
                status = Status(runner, waiting() if label != "no waiting record" else None)
                code, out = self._run(runner=runner, confirm=digest, facts=facts, connector=connector, status=status)
                self.assertEqual(cli.EXIT_REFUSED, code)
                self.assertEqual("ROLLED_BACK", out[0]["status"], out[0])
                self.assertIn(word, out[0]["failed"])
                self.assertEqual(["daemon-reload", "restart"], [call[1] for call in runner.calls if call[1] in {"daemon-reload", "restart"}][-2:])
                self._assert_restored()
                self.assertEqual(digest, self._digest(facts=facts))        # a later run plans from the old settings again

    def test_a_failed_write_changes_nothing(self) -> None:
        digest = self._digest()
        runner = FakeRunner()
        with mock.patch.object(ws, "apply", side_effect=ConfigurationError("no space left")), self.assertRaises(ConductorError) as raised:
            self._run(runner=runner, confirm=digest)
        self.assertEqual("SETUP_API_LISTENER_APPLY", raised.exception.code)
        self.assertEqual([], [call for call in runner.calls if call[1] in {"daemon-reload", "restart"}])
        self._assert_restored()

    def test_a_restore_that_cannot_restart_says_so_plainly(self) -> None:
        code, out = self._run(runner=FakeRunner(answers={"restart": (1, "Job failed")}), confirm=self._digest())
        self.assertEqual((cli.EXIT_REFUSED, "RESTORE_INCOMPLETE"), (code, out[0]["status"]))
        self.assertEqual(self.original, self.unit.read_bytes())
        self.assertIn("after the restore", " ".join(out[0]["problems"]))

    def test_a_missing_or_stopped_service_manager_refuses_before_writing(self) -> None:
        digest = self._digest()
        for label, runner in (("no manager", FakeRunner(answers={"show": (1, "Failed to connect to bus")})), ("not active", FakeRunner(active="inactive")),
                              ("other unit", FakeRunner(fragment="/etc/systemd/user/other.service"))):
            with self.subTest(label):
                with self.assertRaises(ConductorError) as raised:
                    self._run(runner=runner, confirm=digest)
                self.assertEqual("SETUP_API_LISTENER_MANAGER", raised.exception.code)
                self.assertEqual(self.original, self.unit.read_bytes())
                self.assertEqual([], [call for call in runner.calls if call[1] in {"daemon-reload", "restart"}])

    # ---------------------------------------------------------------------------------------------- the first administrator account
    def test_the_first_account_is_offered_on_a_terminal_and_no_secret_is_kept(self) -> None:
        digest = self._digest(facts=NO_SIGN_IN)
        calls: list[argparse.Namespace] = []

        def account(namespace: argparse.Namespace) -> int:      # stands in for `forgecommand account ...`: the code goes to the terminal only
            calls.append(namespace)
            if namespace.account_command == "setup-code":
                cli.output_state().records.append({"result": {"setup_code": SECRET}})
                print(f"Give Alex this one-time setup code now: {SECRET}")
            return 0
        questions: list[str] = []
        terminal_out = io.StringIO()
        records_before = list(cli.output_state().records)
        made = lambda: {"accounts": any(n.account_command == "create" for n in calls), "ready": any(n.account_command == "setup-code" for n in calls)}   # noqa: E731
        with contextlib.redirect_stdout(terminal_out):
            code, out = self._run(confirm=digest, facts=made, terminal=True, ask=lambda question: questions.append(question) or "Alex", account_runner=account,
                                  connector=lambda host, port: any(n.account_command == "setup-code" for n in calls))
        self.assertEqual(cli.EXIT_OK, code)
        self.assertEqual(["create", "setup-code"], [n.account_command for n in calls])
        self.assertEqual(("Alex", "admin", False), (calls[0].name, calls[0].role, calls[0].yes))
        self.assertEqual(("Alex", False), (calls[1].name, calls[1].yes))
        self.assertEqual(1, len(questions))
        self.assertIn(SECRET, terminal_out.getvalue())                       # the person sees it
        self.assertEqual("LISTENING", out[-1]["status"])
        everything = json.dumps(out) + json.dumps(cli.output_state().records, default=str) + repr([vars(n) for n in calls])
        self.assertNotIn(SECRET, everything)
        self.assertEqual(records_before, list(cli.output_state().records))
        for path in self.base.rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET.encode(), path.read_bytes(), path)

    def _no_prompt(self, json_mode: bool, terminal: bool) -> None:
        asked: list = []
        digest = self._digest(facts=NO_SIGN_IN)
        with mock.patch.object(cli.output_state(), "json", json_mode):
            code, out = self._run(confirm=digest, facts=NO_SIGN_IN, ask=lambda question: asked.append(question) or "Alex",
                                  account_runner=lambda namespace: asked.append(namespace) or 0, terminal=terminal)
        self.assertEqual((cli.EXIT_OK, "WAITING_FOR_SIGN_IN"), (code, out[0]["status"]))
        self.assertEqual(1, len(out))
        self.assertIn("forgecommand account create", " ".join(out[0]["next"]))
        self.assertNotRegex(" ".join(out[0]["next"]), r"\bNAME\b")
        self.assertEqual([], asked)

    def test_without_a_terminal_the_next_commands_are_printed_instead(self) -> None:
        self._no_prompt(json_mode=False, terminal=False)

    def test_with_json_output_nobody_is_asked(self) -> None:
        self._no_prompt(json_mode=True, terminal=True)

    def test_an_empty_name_or_a_no_creates_nothing_and_says_what_to_run(self) -> None:
        digest = self._digest(facts=NO_SIGN_IN)
        calls: list = []
        code, out = self._run(confirm=digest, facts=NO_SIGN_IN, terminal=True, ask=lambda question: "", account_runner=lambda namespace: calls.append(namespace) or 0)
        self.assertEqual([], calls)
        self.assertIn("forgecommand account create", " ".join(out[-1]["next"]))

    def test_an_existing_account_is_not_offered_again(self) -> None:
        facts = {"ready": False, "accounts": True}
        calls: list = []
        code, out = self._run(confirm=self._digest(facts=facts), facts=facts, terminal=True, ask=lambda question: "Alex", account_runner=lambda namespace: calls.append(namespace) or 0)
        self.assertEqual("WAITING_FOR_SIGN_IN", out[0]["status"])
        self.assertEqual([], calls)
        self.assertNotIn("account create", " ".join(out[0]["next"]))
        self.assertIn("forgecommand account setup-code", " ".join(out[0]["next"]))

    # ---------------------------------------------------------------------------------------------- the first account through the real account command
    def _real_offer(self, replies: list[str]) -> tuple[dict, str, list[str], dict]:
        """``offer_first_account`` with the real ``account create`` and ``account setup-code`` against this test's scratch controller database.  Only the
        terminal (its y/N answers) and the TCP probe are fakes.  Returns the result, everything printed, the setup codes issued, and the plan."""
        from forgecommand import qualification_run
        from forgecommand.credentials import Credentials
        from forgecommand.config import Settings
        plan = sal.make_plan(self.env, address=ADDRESS, origins=[ORIGIN], facts=lambda: dict(NO_SIGN_IN))
        state = Path(Settings.from_root(Path(plan["controller_root"])).database).parent        # what the controller's first start makes
        for folder in (state.parent, state):
            folder.mkdir(mode=0o700, exist_ok=True)
        answers = iter(replies)
        issued: list[str] = []
        original = Credentials.issue_setup_code

        def spy(credentials, *args, **kwargs):
            done = original(credentials, *args, **kwargs)
            issued.append(str(done["once"]["setup_code"]))
            return done
        terminal = io.StringIO()
        records_before = list(cli.output_state().records)
        with mock.patch.object(qualification_run, "interactive_terminal", return_value=True), \
                mock.patch.object(qualification_run, "_default_ask", side_effect=lambda question: next(answers)), \
                mock.patch.object(Credentials, "issue_setup_code", spy), contextlib.redirect_stdout(terminal), contextlib.redirect_stderr(terminal):
            result = sal.offer_first_account(plan, ask=lambda question: "Alex", account_runner=cli.run_accounts, connector=lambda host, port: bool(issued),
                                             clock=self.clock, sleep=self.clock.sleep)
        self.assertEqual(records_before, list(cli.output_state().records))
        return result, terminal.getvalue(), issued, plan

    def _assert_nowhere(self, secret: str, result: dict) -> None:
        self.assertNotIn(secret, json.dumps(result))
        self.assertNotIn(secret, json.dumps(cli.output_state().records, default=str))
        for path in self.base.rglob("*"):
            if path.is_file():
                self.assertNotIn(secret.encode(), path.read_bytes(), path)

    def test_real_account_path_both_yes_makes_the_account_and_one_code_for_the_terminal_only(self) -> None:
        result, printed, issued, plan = self._real_offer(["y", "y"])
        self.assertEqual("LISTENING", result["status"], printed[-1500:])
        self.assertEqual(1, len(issued))
        self.assertIn(issued[0], printed)                    # the person sees it
        self._assert_nowhere(issued[0], result)
        # When the wizard runs the same command as a child process, that child logs its result; the log redacts every key named like a secret.
        from forgecommand.security import sensitive_key
        self.assertTrue(all(sensitive_key(key) for key in ("setup_code", "setup_code_link", "setup_code_qr")))
        self.assertEqual({"ready": True, "accounts": True}, sal.sign_in_facts(Path(plan["controller_root"])))

    def test_real_account_path_no_to_create_says_no_account_was_made(self) -> None:
        result, printed, issued, plan = self._real_offer(["n"])
        self.assertEqual("NO_ACCOUNT_MADE", result["status"], result)
        self.assertIn("You answered no, so no account was made.", result["next"])
        self.assertNotIn("setup code shown above", " ".join(result["next"]))
        self.assertIn("forgecommand account create Alex --role admin", " ".join(result["next"]))
        self.assertEqual([], issued)
        self.assertEqual({"ready": False, "accounts": False}, sal.sign_in_facts(Path(plan["controller_root"])))

    def test_real_account_path_no_to_the_code_says_the_account_has_no_code(self) -> None:
        result, printed, issued, plan = self._real_offer(["y", "n"])
        self.assertEqual("ACCOUNT_WITHOUT_CODE", result["status"], result)
        said = " ".join(result["next"])
        self.assertIn("you answered no to the setup code", said)
        self.assertNotIn("shown above", said)
        self.assertIn("forgecommand account setup-code Alex", said)
        self.assertEqual([], issued)
        self.assertEqual({"ready": False, "accounts": True}, sal.sign_in_facts(Path(plan["controller_root"])))

    def test_an_account_command_that_did_nothing_is_reported_as_unfinished(self) -> None:
        plan = sal.make_plan(self.env, address=ADDRESS, origins=[ORIGIN], facts=lambda: dict(NO_SIGN_IN))
        result = sal.offer_first_account(plan, ask=lambda question: "Alex", account_runner=lambda namespace: 0, connector=lambda host, port: False,
                                         clock=self.clock, sleep=self.clock.sleep, facts=lambda: dict(NO_SIGN_IN))
        self.assertEqual("NO_ACCOUNT_MADE", result["status"])
        self.assertIn("ended without making it", result["next"][0])

    # ---------------------------------------------------------------------------------------------- issues row 151: the agent program's folder on PATH
    def _record_without_the_agent_program(self) -> Path:
        """The agent program sits beside the Python that ran the last setup, so that folder is on the unit's PATH although the record names no agent program.
        (This command only rebuilds a unit that is exactly what that record wrote, and a setup run from another Python would rewrite the launcher too.)"""
        folder = self.base / "venv" / "bin"
        record_a_repair_without_the_agent_program(self, self.env, self.roots, folder)
        return folder

    def test_the_agent_folder_the_unit_has_on_its_path_stays_there(self) -> None:
        folder = self._record_without_the_agent_program()
        before = path_line(self.unit)
        self.assertIn(str(folder), before)
        self._run(confirm=self._digest())
        self.assertIn("--api-listen", self._exec())
        self.assertEqual(before, path_line(self.unit), "the rebuilt unit changed the PATH it had")

    def _kept_for(self, unit_text: str) -> str | None:
        inputs = {"config_root": str(ws.xdg_paths(self.env)[0])}
        return sal.setup_agent_path.kept_program(inputs, unit_text)

    def test_a_unit_older_than_the_service_path_keeps_the_trusted_agent_folder(self) -> None:
        folder = self._record_without_the_agent_program()
        older = "\n".join(line for line in self.unit.read_text().split("\n") if not line.startswith(("Environment=PATH=", 'Environment="PATH=')))
        self.assertNotIn("PATH=", older)
        kept = self._kept_for(older)
        self.assertEqual(str(folder / "agent-tool"), kept, "a rebuild of a unit with no PATH line dropped the agent program's folder")

    def test_an_older_unit_does_not_take_a_folder_others_can_write(self) -> None:
        folder = self._record_without_the_agent_program()
        folder.chmod(0o777)
        older = "\n".join(line for line in self.unit.read_text().split("\n") if not line.startswith(("Environment=PATH=", 'Environment="PATH=')))
        self.assertIsNone(self._kept_for(older))

    def test_a_configured_program_off_the_unit_path_is_refused_with_the_repair_commands(self) -> None:
        """R39 item 2: the folder of the configured program is never added by this command, and leaving it off without a word is refused."""
        self._record_without_the_agent_program()
        settings = Path(ws.xdg_paths(self.env)[0]) / "controller.json"
        body = json.loads(settings.read_text())
        other = self.base / "elsewhere" / "bin"
        other.mkdir(parents=True)
        other.chmod(0o755)
        (other / "agent-tool").write_text("#!/bin/sh\nexit 0\n")
        (other / "agent-tool").chmod(0o755)
        body[ws.AGENT_PROGRAM_INPUT] = str(other / "agent-tool")
        settings.write_text(json.dumps(body))
        before = self.unit.read_bytes()
        with self.assertRaises(ConductorError) as raised:
            self._digest()
        self.assertTrue(raised.exception.code.endswith("_AGENT_PATH"), raised.exception.code)
        said = str(raised.exception)
        self.assertIn(f"--omp-executable {other / 'agent-tool'}", said)
        self.assertIn("forgecommand setup apply --plan setup-service-plan.json --confirm PAYLOAD_SHA256", said)
        self.assertEqual(before, self.unit.read_bytes())

    def test_the_command_reaches_the_refusal_the_command_line_prints(self) -> None:
        from forgecommand import model_change as mc
        from tests.test_setup_worker_listener import refused_message
        long_what = "The unit could not be planned: " + "z " * 700 + "."
        for name, exc in (("refusal", mc.refuse("SETUP_API_LISTENER_PLAN", long_what, "Why.", "run `forgecommand setup wizard`, then try again.")),
                          ("other", ConductorError(long_what + " Next: run `forgecommand setup wizard`, then try again."))):
            with self.subTest(name):
                code, message = refused_message(sal.run, sal, exc)
                self.assertEqual(cli.EXIT_REFUSED, code)
                self.assertLessEqual(len(message), swl.REFUSAL_LIMIT)
                self.assertTrue(message.startswith("The unit could not be planned: "), message[:60])
                self.assertTrue(message.endswith("Next: run `forgecommand setup wizard`, then try again."), message[-120:])

    def test_a_path_set_beside_another_variable_counts_as_the_unit_having_a_path(self) -> None:
        self._record_without_the_agent_program()
        shared = "[Service]\nEnvironment=FOO=1 PATH=/usr/bin:/bin\nExecStart=/usr/bin/true\n"
        self.assertIsNone(self._kept_for(shared), "a unit whose PATH shares an Environment= line was treated as having no PATH")

    def test_the_suggested_port_is_never_the_port_that_was_refused(self) -> None:
        """Issues row 151 (c): a refusal for a port another listener holds suggests a port that passes the same checks."""
        with mock.patch.object(ws, "DEFAULT_DASHBOARD_PORT", 8766):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                sal.make_plan(self.env, address="127.0.0.1:8766", origins=[])
        self.assertNotIn("--address 127.0.0.1:8766", str(caught.exception))
        suggested = int(str(caught.exception).rsplit("--address 127.0.0.1:", 1)[1].split(".")[0])
        self.assertFalse(ws.port_is_busy(suggested))

    def test_a_busy_port_is_not_suggested(self) -> None:
        busy = lambda port: port == 8767        # noqa: E731 - the next port up is held by something else
        with mock.patch.object(ws, "DEFAULT_DASHBOARD_PORT", 8766), mock.patch.object(ws, "_port_is_busy", busy):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                sal.make_plan(self.env, address="127.0.0.1:8766", origins=[])
        self.assertNotIn("127.0.0.1:8767", str(caught.exception))


class CutRefusalTests(unittest.TestCase):
    """Issues row 151: the api listener cuts a long refusal the way the worker listener does, so its Next part is never dropped."""

    def test_run_cuts_a_long_refusal_without_dropping_its_next_part(self) -> None:
        from tests.test_setup_worker_listener import LONG_FRONT, NEXT, refused_message
        code, message = refused_message(sal.run, sal, f"{LONG_FRONT}. {NEXT}")
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertLessEqual(len(message), swl.REFUSAL_LIMIT)
        self.assertTrue(message.endswith(" ... " + NEXT), message[-80:])


if __name__ == "__main__":
    unittest.main()
