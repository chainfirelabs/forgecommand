"""``forgecommand setup worker-listener``.  Offline: the service manager, the ``ip`` tool, the TCP probe and the clock are all fakes."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import itertools
import json
import os
import shlex
import socket
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

from forgecommand import cli, setup_reset, setup_worker_listener as swl
from forgecommand import file_names as fn
from forgecommand.render import render
from forgecommand import workstation_setup as ws
from forgecommand.errors import ConductorError, ConfigurationError

from tests.test_setup_reset import FakeRunner

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}
MODEL = "192.0.2.5"
OWN = "192.0.2.10"
ROUTE = f"{MODEL} dev eth9 src {OWN} uid 1000\n    cache\n"
ADDRESSES = f"2: eth9    inet {OWN}/24 brd 192.0.2.255 scope global eth9\\       valid_lft forever\n2: eth9    inet6 2001:db8::10/64 scope global\n"


class FakeIp:
    def __init__(self, route: str = ROUTE, addresses: str = ADDRESSES) -> None:
        self.route, self.addresses, self.calls = route, addresses, []

    def __call__(self, argv, env):
        self.calls.append(list(argv)[1:])
        return (0, self.route) if argv[1] == "route" else (0, self.addresses)


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps = 0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        self.now += seconds


class _Harness(unittest.TestCase):
    """A scratch install the setup wizard made, with the helpers that run ``setup worker-listener`` against it."""

    def setUp(self) -> None:
        state = cli.output_state()      # one object per process: ``cli.main`` leaves its JSON-or-words choice, command and records there
        kept = mock.patch.dict(vars(state), records=list(state.records))      # a copy of the list, because a command run directly appends to it
        kept.start()
        self.addCleanup(kept.stop)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        home = self.base / "home"
        home.mkdir()
        self.bin = self.base / "bin"
        self.bin.mkdir()
        for tool in ("systemctl", "ip", "git"):
            (self.bin / tool).write_text("#!/bin/sh\nexit 0\n")
            (self.bin / tool).chmod(0o755)
        self.env = {"HOME": str(home), "XDG_STATE_HOME": str(home / "state"), "XDG_CONFIG_HOME": str(home / "cfg"), "XDG_DATA_HOME": str(home / "data"), "PATH": str(self.bin)}
        self.roots = setup_reset.setup_roots(self.env)
        self.unit = self.roots["unit"]
        patched = mock.patch.object(sys, "executable", str(self.base / "venv/bin/python"))
        patched.start()
        self.addCleanup(patched.stop)
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.roots["state"], repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.unit, env=self.env)
        planned = ws.plan(inspection, mode="CLEAN")
        ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.original = self.unit.read_bytes()
        self.ip = FakeIp()
        self.clock = Clock()

    # ---------------------------------------------------------------------------------------------- helpers
    def _args(self, **kw) -> argparse.Namespace:
        values = {"model_host": MODEL, "address": None, "names": [], "allow_unspecified_bind": False, "adopt": False, "plan": False, "confirm": None}
        values.update(kw)
        return argparse.Namespace(**values)

    def _run(self, runner=None, connector=None, ip=None, env=None, **kw) -> tuple[int, list[dict]]:
        emitted: list[dict] = []
        with mock.patch.object(cli, "emit", side_effect=emitted.append):
            code = swl.execute(self._args(**kw), runner or FakeRunner(), env or self.env, ip_runner=ip or self.ip, connector=connector or (lambda host, port: True),
                           clock=self.clock, sleep=self.clock.sleep)
        return code, emitted

    def _digest(self, **kw) -> str:
        code, out = self._run(plan=True, **kw)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        return out[0]["digest"]

    def _exec(self) -> str:
        return next(line for line in self.unit.read_text().splitlines() if line.startswith("ExecStart="))


class WorkerListenerTests(_Harness):
    # ---------------------------------------------------------------------------------------------- the plan
    def test_plan_shows_the_change_and_writes_nothing(self) -> None:
        evidence = {p: p.read_bytes() for p in (self.roots["state"] / "setup").rglob("*") if p.is_file()}
        code, out = self._run(plan=True)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        plan = out[0]
        self.assertEqual("PLAN", plan["status"])
        self.assertEqual(str(self.unit), plan["unit"])
        self.assertEqual("eth9", plan["interface"])
        self.assertEqual(f"{OWN}:9443", plan["listen"])
        self.assertEqual([OWN], plan["names"])
        self.assertNotIn("--worker-listen", plan["exec_before"])
        self.assertIn(f"--worker-listen {OWN}:9443 --worker-name {OWN}", plan["exec_after"])
        for key in ("restart", "health_check", "rollback"):
            self.assertTrue(plan[key], key)
        self.assertIn("restart", plan["restart"])
        self.assertEqual(self.original, self.unit.read_bytes())
        self.assertEqual(evidence, {p: p.read_bytes() for p in (self.roots["state"] / "setup").rglob("*") if p.is_file()})
        self.assertEqual(plan["digest"], self._digest())

    def test_start_lines_longer_than_three_hundred_characters_are_shown_whole(self) -> None:
        tail = " --quill-marker " + "-".join(f"fern{n:03d}" for n in range(60))
        self.assertGreater(len(tail), 450)
        text = self.unit.read_text()
        old = next(line for line in text.splitlines() if line.startswith("ExecStart="))
        self.unit.write_text(text.replace(old, old + tail))      # a start line changed by hand: --adopt shows it as it is now
        names = [f"w{n}-" + "plum" * 12 + ".example.test" for n in range(8)]
        code, out = self._run(plan=True, adopt=True, names=names)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        plan = out[0]
        self.assertTrue(plan["exec_before"].endswith(tail), "the start line before was cut")
        self.assertGreater(len(plan["exec_before"]), 450)
        self.assertGreater(len(plan["exec_after"]), 450)
        for name in names:
            self.assertIn(f"--worker-name {name}", plan["exec_after"])
        self.assertTrue(plan["exec_after"].endswith(f"--worker-name {names[-1]}"), "the start line after was cut")

    def _words(self, *argv: str) -> tuple[int, list[str]]:
        """The real command through ``cli.main`` with the words output; returns the exit code and the printed lines."""
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict("os.environ", self.env, clear=True), mock.patch.object(swl, "run_systemctl", self.ip), mock.patch.object(cli, "_OUTPUT", type(cli.output_state())()), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(ws.xdg_paths(self.env)[0].parent), "setup", "worker-listener", "--model-host", MODEL, *argv])
        return code, out.getvalue().splitlines()

    def test_long_start_lines_are_printed_whole_as_words(self) -> None:
        tail = " --quill-marker " + "-".join(f"fern{n:03d}" for n in range(60))
        text = self.unit.read_text()
        old = next(line for line in text.splitlines() if line.startswith("ExecStart="))
        self.unit.write_text(text.replace(old, old + tail))
        names = [f"w{n}-" + "plum" * 12 + ".example.test" for n in range(8)]
        code, lines = self._words("--plan", "--adopt", *[a for n in names for a in ("--name", n)])
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code, lines)
        after = next(row for row in lines if row.startswith("Exec after: "))
        self.assertGreater(len(after), 450)
        for name in names:
            self.assertIn(f"--worker-name {name}", after)
        self.assertTrue(after.endswith(f"--worker-name {names[-1]}"), after[-100:])
        before = next(row for row in lines if row.startswith("Exec before: "))
        self.assertTrue(before.endswith(tail.strip()), before[-100:])

    def test_the_adopt_note_is_printed_whole_as_words(self) -> None:
        backup = "/home/example/" + "plum" * 40 + "/backup/unit.copy"
        note = ("The unit was changed outside setup. Applying this replaces it; setup first keeps a copy of it exactly as it is now at "
                f"{backup}, and the result names the one command that puts it back.")
        self.assertGreater(len(note), 300)
        plan = {"status": "PLAN", "adopted": True, "adopt_note": note, "unit": "unit", "exec_before": "a", "exec_after": "b"}
        shown = render(("setup", "worker-listener"), plan)
        self.assertIn(note, [row.split("Adopt note: ", 1)[-1] for row in shown.splitlines()], shown)
        self.assertNotIn("...", shown)

    def test_line_separators_in_a_words_value_are_folded(self) -> None:
        for breaker in ("\n", " ", " ", "\x85", "\t"):
            with self.subTest(breaker=repr(breaker)):
                plan = {"status": "PLAN", "exec_after": f"first{breaker}Exec before: forged", "rollback_command": f"one{breaker}Two: forged"}
                shown = render(("setup", "worker-listener"), plan)
                self.assertEqual(1, sum(row.startswith("Exec after: ") for row in shown.splitlines()), shown)
                self.assertFalse(any(row.startswith(("Exec before: ", "Two: ")) for row in shown.splitlines()), shown)

    def test_the_put_back_command_after_a_change_is_printed_whole_as_words(self) -> None:
        folder = "/home/example/" + "plum" * 20
        undo = f"forgecommand setup rollback --plan {folder}/plan.json --record {folder}/record.json --confirm {'a' * 64}"
        self.assertGreater(len(undo), 300)
        listening = {"status": "LISTENING", "unit": f"{folder}/unit", "listen": f"{OWN}:9443", "names": [OWN], "record_digest": "a" * 64, "rollback_command": undo}
        incomplete = {"status": "RESTORE_INCOMPLETE", "failed": "the restart failed", "restored": [], "unit": f"{folder}/unit",
                      "problems": [f"the previous unit could not be restored automatically (no space). The backup is under {folder}/backup; put it back with {undo}"]}
        self.assertIn(f"Rollback command: {undo}", render(("setup", "worker-listener"), listening))
        self.assertIn(undo, render(("setup", "worker-listener"), incomplete))

    def test_a_given_address_name_and_port_are_used(self) -> None:
        code, out = self._run(plan=True, address=f"{OWN}:9555", names=["worker.example.test", OWN])
        self.assertIn(f"--worker-listen {OWN}:9555 --worker-name worker.example.test --worker-name {OWN}", out[0]["exec_after"])

    def test_refusals_before_anything_is_written(self) -> None:
        cases = {
            "name_not_ip": dict(model_host="model.example.test"),
            "loopback_model": dict(model_host="127.0.0.1"),
            "address_not_ip": dict(address="host.example.test:9443"),
            "address_no_port": dict(address=OWN),
            "address_other_interface": dict(address="192.0.2.77:9443"),
            "unspecified_without_flag": dict(address="0.0.0.0:9443", names=[OWN]),
            "unspecified_without_name": dict(address="0.0.0.0:9443", allow_unspecified_bind=True),
            "bad_name": dict(names=["bad name"]),
        }
        for label, kw in cases.items():
            with self.subTest(label):
                with self.assertRaises(ConductorError) as raised:
                    self._run(plan=True, **kw)
                self.assertTrue(str(raised.exception))
                self.assertEqual(self.original, self.unit.read_bytes())

    def test_every_interface_needs_the_flag_and_a_name_and_is_then_planned(self) -> None:
        code, out = self._run(plan=True, address="0.0.0.0:9443", names=[OWN], allow_unspecified_bind=True)
        self.assertIn("--worker-listen 0.0.0.0:9443 --worker-name " + OWN + " --worker-allow-unspecified-bind", out[0]["exec_after"])

    def test_ipv6_address_on_the_interface_is_accepted(self) -> None:
        code, out = self._run(plan=True, address="[2001:db8::10]:9443")
        self.assertEqual("[2001:db8::10]:9443", out[0]["listen"])

    # ---------------------------------------------------------------------------------------------- FC-44m3a: same machine
    def test_a_model_host_on_this_machine_listens_on_loopback_by_default(self) -> None:
        ip = FakeIp(route=f"local {MODEL} dev lo src {MODEL} uid 1000\n    cache <local>\n", addresses="1: lo    inet 127.0.0.1/8 scope host lo\\\n1: lo    inet6 ::1/128 scope host\n")
        code, out = self._run(plan=True, ip=ip)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        self.assertEqual("lo", out[0]["interface"])
        self.assertTrue(out[0]["same_machine"])
        self.assertEqual("127.0.0.1:9443", out[0]["listen"])
        self.assertEqual(["127.0.0.1"], out[0]["names"])
        self.assertIn("--worker-listen 127.0.0.1:9443 --worker-name 127.0.0.1", out[0]["exec_after"])
        self.assertEqual(self.original, self.unit.read_bytes())

    def test_on_this_machine_an_explicit_address_must_be_loopback_or_one_it_owns(self) -> None:
        route = f"local {MODEL} dev lo src {MODEL} uid 1000\n"
        everything = f"1: lo    inet 127.0.0.1/8 scope host lo\\\n2: eth9    inet {MODEL}/24 scope global eth9\\\n2: eth9    inet 192.0.2.99/24 scope global secondary eth9\n"
        ip = FakeIp(route=route, addresses=everything)
        for good in ("127.0.0.1:9555", f"{MODEL}:9443", "192.0.2.99:9443"):
            with self.subTest(good):
                code, out = self._run(plan=True, ip=ip, address=good)
                self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True, ip=ip, address="192.0.2.77:9443")
        self.assertEqual("SETUP_WORKER_LISTENER_ADDRESS", getattr(raised.exception, "code", ""))
        self.assertIn("this machine", str(raised.exception))
        self.assertIn("Next:", str(raised.exception))
        self.assertEqual(self.original, self.unit.read_bytes())

    # ---------------------------------------------------------------------------------------------- FC-44m3a: refusals never show a traceback
    def _cli(self, argv: list[str], *, ip=None, env=None):
        """The real ``run`` (not ``execute``) through the real parser, with ``--json``; returns (exit code, parsed stdout, stderr)."""
        import contextlib
        import io
        import json
        args = cli.build_parser().parse_args(argv)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(cli._OUTPUT, "json", True):
            code = swl.run(args, FakeRunner(), env or self.env, ip_runner=ip or self.ip, connector=lambda host, port: True, clock=self.clock, sleep=self.clock.sleep)
        return code, json.loads(out.getvalue()), err.getvalue()

    def test_a_refusal_is_the_json_refusal_shape_with_a_non_zero_exit_and_no_traceback(self) -> None:
        base = ["setup", "worker-listener", "--plan"]
        hand_edited = self.unit
        cases = {
            "SETUP_WORKER_LISTENER_ADDRESS": (["--model-host", "model.example.test"], {}),
            "SETUP_WORKER_LISTENER_ROUTE": (["--model-host", MODEL], {"ip": lambda argv, env: (2, "RTNETLINK answers: Network is unreachable")}),
        }
        for code_name, (extra, kw) in cases.items():
            with self.subTest(code_name):
                code, shown, err = self._cli([*base[:2], *extra, "--plan"], **kw)
                self.assertEqual(cli.EXIT_REFUSED, code)
                self.assertEqual(code_name, shown["error"]["code"])
                self.assertIn("Next:", shown["error"]["message"])
                self.assertNotIn("Traceback", err)
        hand_edited.write_text(hand_edited.read_text() + "\n# edited by hand\n")      # the unit is no longer what setup wrote
        code, shown, err = self._cli(["setup", "worker-listener", "--model-host", MODEL, "--plan"])
        self.assertEqual((cli.EXIT_REFUSED, "SETUP_WORKER_LISTENER_UNIT_UNPROVEN"), (code, shown["error"]["code"]))
        self.assertIn("--adopt", shown["error"]["message"])
        self.assertNotIn("Traceback", err)

    def _hand_edit(self) -> str:
        edited = self.original.decode().replace("serve", "serve --quiet-hand-edit", 1) + "# edited elsewhere\n"
        self.unit.write_text(edited)
        return edited

    def test_a_unit_changed_outside_setup_is_refused_with_its_changed_lines_and_the_adopt_command(self) -> None:
        self._hand_edit()
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True)
        message = str(raised.exception)
        self.assertIn("changed outside setup", message)
        self.assertIn("quiet-hand-edit", message)        # the changed lines are shown
        self.assertIn("--adopt --plan", message)
        self.assertNotIn("ExecStart line", message)
        self.assertNotIn("yourself", message)
        self.assertEqual(1, message.count("Next:"))
        self.assertEqual("SETUP_WORKER_LISTENER_" + swl.UNPROVEN, raised.exception.code)
        with self.assertRaises(ConductorError):
            self._run(confirm="0" * 64)
        self.assertIn("# edited elsewhere", self.unit.read_text())

    def test_a_long_unproven_refusal_keeps_its_adopt_command_whole(self) -> None:
        """Issues row 151: the refusal is cut at 1000 characters; the changed lines are shortened first, never the --adopt command."""
        long_lines = "".join(f"# hand note {n} " + "x" * 190 + "\n" for n in range(30))
        self.unit.write_text(self.original.decode() + long_lines)
        code, shown, _err = self._cli(["setup", "worker-listener", "--model-host", MODEL, "--name", "worker-with-a-long-name.example.test", "--plan"])
        message = shown["error"]["message"]
        self.assertEqual((cli.EXIT_REFUSED, "SETUP_WORKER_LISTENER_UNIT_UNPROVEN"), (code, shown["error"]["code"]))
        self.assertLessEqual(len(message), 1000)
        self.assertTrue(message.endswith(f"forgecommand setup worker-listener --model-host {MODEL} --address {OWN}:9443 --name worker-with-a-long-name.example.test --adopt --plan)."), message[-300:])
        self.assertIn("would be replaced: - ExecStart=", message)      # the first changed line is still shown
        self.assertIn("more changed lines", message)            # and the count of the ones left out

    def test_no_record_of_any_setup_names_the_wizard_and_no_execstart_text(self) -> None:
        import shutil
        shutil.rmtree(self.roots["state"] / "setup" / "applies")
        self.unit.write_text(self.original.decode() + "# edited elsewhere\n")
        for adopt in (False, True):
            with self.assertRaises(ConductorError) as raised:
                self._run(plan=True, adopt=adopt)
            self.assertIn("Next: run `forgecommand setup wizard`", str(raised.exception))
            self.assertNotIn("ExecStart", str(raised.exception))

    def test_adopt_plans_shows_the_replaced_lines_and_confirm_leaves_the_old_unit_restorable(self) -> None:
        import contextlib
        import io
        import shlex
        edited = self._hand_edit()
        code, out = self._run(plan=True, adopt=True)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        plan = out[0]
        self.assertTrue(plan["adopted"])
        self.assertTrue(any("quiet-hand-edit" in line for line in plan["replaced_lines"]))
        self.assertLessEqual(len(plan["replaced_lines"]), swl.LINE_LIMIT + 1)
        self.assertIn("--adopt", plan["next"][0])
        self.assertEqual(edited, self.unit.read_text())      # a plan writes nothing
        code, done = self._run(confirm=plan["digest"], adopt=True)
        self.assertEqual((cli.EXIT_OK, "LISTENING"), (code, done[0]["status"]))
        self.assertIn("--worker-listen", self._exec())
        undo = done[0]["rollback_command"]
        self.assertIn("forgecommand setup rollback --plan ", undo)
        self.assertIn(undo, " ".join(done[0]["next"]))
        argv = shlex.split(undo)[1:]
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown):
            self.assertEqual(0, cli.main(argv))
        self.assertEqual(edited.encode(), self.unit.read_bytes())       # the hand-edited unit is back, byte for byte

    def test_a_changed_digest_binding_includes_adopt(self) -> None:
        self._hand_edit()
        with self.assertRaises(ConductorError) as raised:
            self._run(confirm="0" * 64, adopt=True)
        self.assertIn("not the current plan's digest", str(raised.exception))

    def test_a_proven_unit_needs_no_adopt_and_is_not_marked_adopted(self) -> None:
        _code, out = self._run(plan=True, adopt=True)
        self.assertFalse(out[0].get("adopted", False))
        self.assertNotIn("replaced_lines", out[0])

    def test_changed_lines_are_bounded(self) -> None:
        lines = swl.changed_lines("\n".join(f"a{n}" for n in range(100)), "\n".join(f"b{n}" + "x" * 500 for n in range(100)))
        self.assertEqual(swl.LINE_LIMIT + 1, len(lines))
        self.assertTrue(all(len(line) <= 202 or line.startswith("...") for line in lines))

    def test_an_incomplete_restore_names_the_rollback_command(self) -> None:
        digest = self._digest()
        runner = FakeRunner(answers={"restart": (1, "Job failed")})
        with mock.patch.object(ws, "rollback", side_effect=ConfigurationError("boom")):
            _code, out = self._run(runner=runner, confirm=digest)
        self.assertEqual("RESTORE_INCOMPLETE", out[0]["status"])
        said = " ".join(out[0]["problems"] + out[0]["next"])
        self.assertIn("forgecommand setup rollback --plan ", said)
        self.assertNotIn("yourself", said)

    def test_a_missing_unit_is_refused(self) -> None:
        self.unit.unlink()
        with self.assertRaises(ConductorError):
            self._run(plan=True)

    def test_the_route_failing_is_a_plain_refusal(self) -> None:
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True, ip=lambda argv, env: (2, "RTNETLINK answers: Network is unreachable"))
        self.assertIn("route", str(raised.exception))

    def test_the_ip_tool_missing_is_a_plain_refusal(self) -> None:
        env = {**self.env, "PATH": str(self.base)}
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True, env=env)
        self.assertIn("iproute2", str(raised.exception))

    # ---------------------------------------------------------------------------------------------- confirm
    def test_confirm_rewrites_the_unit_restarts_and_waits_for_the_port(self) -> None:
        digest = self._digest()
        runner = FakeRunner()
        probes: list[tuple[str, int]] = []
        code, out = self._run(runner=runner, confirm=digest, connector=lambda host, port: probes.append((host, port)) or True)
        self.assertEqual(cli.EXIT_OK, code)
        self.assertEqual("LISTENING", out[0]["status"])
        self.assertIn(f"--worker-listen {OWN}:9443 --worker-name {OWN}", self._exec())
        self.assertEqual([["--user", "show", ws.UNIT_NAME, "-p", "FragmentPath", "-p", "ActiveState", "-p", "UnitFileState", "-p", "DropInPaths"], ["--user", "daemon-reload"],
                          ["--user", "restart", ws.UNIT_NAME], ["--user", "is-active", ws.UNIT_NAME]], runner.calls)
        self.assertEqual([(OWN, 9443)], probes)

    def test_a_listener_on_every_interface_is_probed_on_this_machine(self) -> None:
        probes: list[tuple[str, int]] = []
        kw = dict(address="0.0.0.0:9443", names=[OWN], allow_unspecified_bind=True)
        code, out = self._run(confirm=self._digest(**kw), connector=lambda host, port: probes.append((host, port)) or True, **kw)
        self.assertEqual("LISTENING", out[0]["status"])
        self.assertEqual([("127.0.0.1", 9443)], probes)

    def test_reset_still_recognises_the_rewritten_unit(self) -> None:
        self._run(confirm=self._digest())
        new_sha = hashlib.sha256(self.unit.read_bytes()).hexdigest()
        self.assertNotEqual(hashlib.sha256(self.original).hexdigest(), new_sha)
        self.assertIn(new_sha, setup_reset._applied_digests(self.roots["state"])[str(self.unit)])
        entry = next(e for e in setup_reset.build_plan(self.env, False, FakeRunner())["entries"] if e["path"] == str(self.unit))
        self.assertEqual("REMOVE", entry["action"])

    def test_a_second_change_starts_from_the_first(self) -> None:
        self._run(confirm=self._digest())
        kw = dict(address=f"{OWN}:9444", names=["worker.example.test"])
        code, out = self._run(confirm=self._digest(**kw), **kw)
        self.assertEqual("LISTENING", out[0]["status"])
        self.assertIn(f"--worker-listen {OWN}:9444 --worker-name worker.example.test", self._exec())
        self.assertNotIn("9443", self._exec())

    def test_a_stale_or_malformed_digest_changes_nothing(self) -> None:
        for given in ("abc", "0" * 64):
            with self.subTest(given):
                with self.assertRaises(ConductorError):
                    self._run(confirm=given)
                self.assertEqual(self.original, self.unit.read_bytes())

    def test_health_failure_restores_the_previous_unit_and_restarts_it(self) -> None:
        digest = self._digest()
        runner = FakeRunner()
        code, out = self._run(runner=runner, confirm=digest, connector=lambda host, port: False)
        self.assertEqual(cli.EXIT_REFUSED, code)
        result = out[0]
        self.assertEqual("ROLLED_BACK", result["status"])
        self.assertIn("did not become healthy", result["failed"])
        self.assertEqual(self.original, self.unit.read_bytes())
        names = [call[1] for call in runner.calls]
        self.assertEqual(["show", "daemon-reload", "restart"], names[:3])
        self.assertEqual(["daemon-reload", "restart", "is-active"], names[-3:])
        self.assertTrue(any("restored" in line for line in result["restored"]))
        self.assertLessEqual(self.clock.sleeps, swl.HEALTH_SECONDS + 1)
        self.assertGreaterEqual(self.clock.now, swl.HEALTH_SECONDS)

    def test_a_failed_restart_restores_the_previous_unit(self) -> None:
        digest = self._digest()
        attempts = []

        def restart(args):
            attempts.append(args)
            return (1, "Job failed") if len(attempts) == 1 else (0, "")
        runner = FakeRunner(answers={"restart": restart})
        code, out = self._run(runner=runner, confirm=digest)
        self.assertEqual("ROLLED_BACK", out[0]["status"])
        self.assertIn("restart", out[0]["failed"])
        self.assertEqual(self.original, self.unit.read_bytes())
        self.assertEqual(2, len(attempts))

    def test_a_failed_reload_restores_the_previous_unit(self) -> None:
        digest = self._digest()
        calls = []

        def reload(args):
            calls.append(args)
            return (1, "reload refused") if len(calls) == 1 else (0, "")
        code, out = self._run(runner=FakeRunner(answers={"daemon-reload": reload}), confirm=digest)
        self.assertEqual("ROLLED_BACK", out[0]["status"])
        self.assertEqual(self.original, self.unit.read_bytes())

    def test_a_restore_that_cannot_restart_says_so_plainly(self) -> None:
        digest = self._digest()
        runner = FakeRunner(answers={"restart": (1, "Job failed")})
        code, out = self._run(runner=runner, confirm=digest)
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertEqual("RESTORE_INCOMPLETE", out[0]["status"])
        self.assertEqual(self.original, self.unit.read_bytes())
        self.assertIn("after the restore", " ".join(out[0]["problems"]))

    def test_a_failed_attempt_can_be_tried_again(self) -> None:
        digest = self._digest()
        self._run(confirm=digest, connector=lambda host, port: False)
        self.assertEqual(self.original, self.unit.read_bytes())
        code, out = self._run(confirm=self._digest())
        self.assertEqual("LISTENING", out[0]["status"])
        self.assertIn("--worker-listen", self._exec())

    # ---------------------------------------------------------------------------------------------- a plan read now and confirmed later
    def _time_passes(self) -> None:
        """From here on every moment setup records is ten minutes after the one before, as when a person reads a plan before confirming it."""
        start, step = fn.current_moment(), itertools.count(1)
        patched = mock.patch.object(fn, "current_moment", side_effect=lambda: start + timedelta(minutes=10 * next(step)))
        patched.start()
        self.addCleanup(patched.stop)

    def test_a_plan_confirmed_later_is_accepted(self) -> None:
        self._time_passes()
        code, out = self._run(confirm=self._digest())
        self.assertEqual((cli.EXIT_OK, "LISTENING"), (code, out[0]["status"]))
        self.assertIn(f"--worker-listen {OWN}:9443", self._exec())

    def test_the_digest_still_confirms_after_a_failed_attempt_put_everything_back(self) -> None:
        self._time_passes()
        digest = self._digest()
        self.assertEqual("ROLLED_BACK", self._run(confirm=digest, connector=lambda host, port: False)[1][0]["status"])
        self.assertEqual("LISTENING", self._run(confirm=digest)[1][0]["status"])

    def test_the_same_plan_read_later_shows_the_same_text_and_digest(self) -> None:
        self._time_passes()
        self.assertEqual(self._run(plan=True)[1], self._run(plan=True)[1])
        self._hand_edit()
        self.assertEqual(self._run(plan=True, adopt=True)[1], self._run(plan=True, adopt=True)[1])

    def test_an_adopt_plan_confirmed_later_keeps_the_copy_where_the_plan_said(self) -> None:
        self._time_passes()
        edited = self._hand_edit().encode()
        note = self._run(plan=True, adopt=True)[1][0]["adopt_note"]
        digest = self._digest(adopt=True)
        self.assertEqual("LISTENING", self._run(confirm=digest, adopt=True)[1][0]["status"])
        kept = [p for p in (self.roots["state"] / "setup" / "backups").iterdir() if p.read_bytes() == edited]
        self.assertEqual(1, len(kept))
        self.assertIn(str(kept[0]), note)

    def test_a_change_after_the_plan_still_refuses_its_digest(self) -> None:
        self._time_passes()
        digest = self._digest()
        cases = {"another name": dict(names=["worker.example.test"]), "another port": dict(address=f"{OWN}:9555"),
                 "another interface": dict(ip=FakeIp(route=ROUTE.replace("eth9", "eth8"))), "another model host": dict(model_host="192.0.2.6")}
        for label, kw in cases.items():
            with self.subTest(label):
                with self.assertRaises(ConductorError) as raised:
                    self._run(confirm=digest, **kw)
                self.assertEqual("SETUP_WORKER_LISTENER_PLAN_STALE", raised.exception.code)
                self.assertEqual(self.original, self.unit.read_bytes())
        edited = self._hand_edit()
        digest = self._digest(adopt=True)
        self.unit.write_text(edited + "# edited again\n")
        with self.assertRaises(ConductorError) as raised:
            self._run(confirm=digest, adopt=True)
        self.assertEqual("SETUP_WORKER_LISTENER_PLAN_STALE", raised.exception.code)
        self.assertEqual(edited + "# edited again\n", self.unit.read_text())

    def test_a_missing_service_manager_refuses_before_writing(self) -> None:
        digest = self._digest()
        only_ip = self.base / "only-ip"      # `ip` is found, `systemctl` is not
        only_ip.mkdir()
        (only_ip / "ip").write_text("#!/bin/sh\nexit 0\n")
        (only_ip / "ip").chmod(0o755)
        cases = (("no systemctl", FakeRunner(), {**self.env, "PATH": str(only_ip)}),
                 ("no manager", FakeRunner(answers={"show": (1, "Failed to connect to bus: No medium found")}), self.env),
                 ("not active", FakeRunner(active="inactive"), self.env),
                 ("other unit", FakeRunner(fragment="/etc/systemd/user/other.service"), self.env))
        for label, runner, env in cases:
            with self.subTest(label):
                with self.assertRaises(ConductorError) as raised:
                    self._run(runner=runner, confirm=digest, env=env)
                self.assertIn("SETUP_WORKER_LISTENER_MANAGER", getattr(raised.exception, "code", ""))
                self.assertEqual(self.original, self.unit.read_bytes())
                self.assertEqual([], [call for call in runner.calls if call[1] in {"daemon-reload", "restart"}])

    def test_the_command_is_registered_with_its_flags(self) -> None:
        args = cli.build_parser().parse_args(["setup", "worker-listener", "--model-host", MODEL, "--name", "a.example.test", "--name", OWN, "--allow-unspecified-bind", "--adopt", "--plan"])
        self.assertEqual((MODEL, ["a.example.test", OWN], True, True, None, True), (args.model_host, args.names, args.allow_unspecified_bind, args.plan, args.confirm, args.adopt))
        with self.assertRaises(SystemExit):
            with mock.patch("sys.stderr"):
                cli.build_parser().parse_args(["setup", "worker-listener", "--plan"])


class AdoptDroppedListenerTests(_Harness):
    """Issues row 117: ``--adopt`` replaces a hand-edited unit, so each listener setting the new unit will not have is named, with the command that puts it back."""

    API = "127.0.0.1:8799"
    ORIGINS = ["https://" + "a" * 60 + f"{number}.example.test" for number in range(4)]

    def setUp(self) -> None:
        super().setUp()
        with socket.create_server(("127.0.0.1", 0)) as free:          # a port the system picks, released again: nothing listens on it
            self.port = free.getsockname()[1]

    def _add_by_hand(self, extra: str, *, port: bool = False, comments: int = 0) -> str:
        lines = self.original.decode().splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith("ExecStart="))
        if port:
            self.assertIn(f"--port {ws.DEFAULT_DASHBOARD_PORT}", lines[index])
            lines[index] = lines[index].replace(f"--port {ws.DEFAULT_DASHBOARD_PORT}", f"--port {self.port}")
        lines[index] += extra
        lines[index:index] = [f"# note {number} written by hand" for number in range(comments)]
        edited = "\n".join(lines) + "\n"
        self.unit.write_text(edited)
        return edited

    def _add_api_and_port(self, **kw) -> str:
        return self._add_by_hand(f" --api-listen {self.API}" + "".join(f" --api-allow-origin {origin}" for origin in self.ORIGINS), port=True, **kw)

    def _commands(self, notes: list[dict]) -> list[str]:
        return [command for note in notes for command in note["commands"]]

    def _forgecommand(self, command: str) -> tuple[int, str]:
        """A printed command, run in this process against the scratch install; ``> file`` writes what it prints."""
        words = shlex.split(command)
        self.assertEqual("forgecommand", words[0])
        target = None
        if ">" in words:
            words, target = words[:words.index(">")], self.base / words[-1]
        out, err = io.StringIO(), io.StringIO()
        before = os.getcwd()
        os.chdir(self.base)
        try:
            with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(cli, "_OUTPUT", type(cli.output_state())()), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(words[1:])
        finally:
            os.chdir(before)
        if target is not None:
            target.write_text(out.getvalue())
        return code, out.getvalue() + err.getvalue()

    def test_the_plan_and_the_confirmed_result_name_a_hand_added_listener_and_the_port_with_whole_commands(self) -> None:
        self._add_api_and_port(comments=swl.LINE_LIMIT + 5)
        plan = self._run(plan=True, adopt=True)[1][0]
        self.assertNotIn("--api-listen", "\n".join(plan["replaced_lines"]), "the capped list of replaced lines does not reach the listener")
        self.assertIn("listeners_not_kept", plan, "the plan does not say which listener the new unit will not have")
        said = "\n".join(note["what"] for note in plan["listeners_not_kept"])
        for words in (f"dashboard on port {self.port} moves to port {ws.DEFAULT_DASHBOARD_PORT}", f"authenticated listener on {self.API}", self.ORIGINS[-1]):
            self.assertIn(words, said)
        self.assertNotIn("wizard", said)
        self.assertNotIn("repair", said)
        api = f"forgecommand setup api-listener --address {self.API}" + "".join(f" --origin {origin}" for origin in self.ORIGINS) + " --plan"
        self.assertGreater(len(api), 300)
        self.assertIn(api, self._commands(plan["listeners_not_kept"]))
        shown = render(("setup", "worker-listener"), json.loads(json.dumps(plan)))
        self.assertIn(swl.NOT_KEPT_HEADER, shown)
        for command in self._commands(plan["listeners_not_kept"]):
            self.assertIn(command, [line.strip() for line in shown.splitlines()])
        code, done = self._run(confirm=plan["digest"], adopt=True)
        self.assertEqual((cli.EXIT_OK, "LISTENING"), (code, done[0]["status"]))
        self.assertEqual(plan["listeners_not_kept"], done[0]["listeners_not_kept"])
        self.assertIn(api, [line.strip() for line in render(("setup", "worker-listener"), done[0]).splitlines()])
        self.assertNotIn("--api-listen", self._exec())          # what is kept did not change

        # The printed commands, run as printed on the unit that --adopt wrote.
        *port_commands, api_command = self._commands(done[0]["listeners_not_kept"])
        self.assertEqual("systemctl --user daemon-reload", port_commands[-2])
        for command in port_commands[:-2]:
            if "PAYLOAD_SHA256" in command:
                command = command.replace("PAYLOAD_SHA256", json.loads((self.base / "setup-service-plan.json").read_text())["payload_sha256"])
            code, output = self._forgecommand(command)
            self.assertEqual(cli.EXIT_OK, code, command + output)
        self.assertIn(f"--port {self.port} ", self._exec())
        self.assertIn("--worker-listen", self._exec())
        code, output = self._forgecommand(api_command + " --json")
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code, output)
        planned = json.loads(output[output.index("{"):])["exec_after"]
        self.assertIn("--worker-listen", planned)
        self.assertIn(f"--api-listen {self.API}", planned)

    def test_a_worker_listener_that_moves_is_named_and_its_command_plans_it_again(self) -> None:
        old = f"{OWN}:9555"
        self._add_by_hand(f" --worker-listen {old} --worker-name worker.example.test")
        plan = self._run(plan=True, adopt=True)[1][0]
        [note] = plan["listeners_not_kept"]
        self.assertIn(f"worker listener on {old}", note["what"])
        self.assertIn("worker.example.test", note["what"])
        self.assertEqual([f"forgecommand setup worker-listener --model-host {MODEL} --address {old} --name worker.example.test --plan"], note["commands"])
        self.assertEqual("LISTENING", self._run(confirm=plan["digest"], adopt=True)[1][0]["status"])
        args = cli.build_parser().parse_args(shlex.split(note["commands"][0])[1:])
        code, out = self._run(plan=True, model_host=args.model_host, address=args.address, names=args.names)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code)
        self.assertIn(f"--worker-listen {old} --worker-name worker.example.test", out[0]["exec_after"])

    def test_a_name_left_out_of_the_certificate_and_another_address_are_named(self) -> None:
        self._add_by_hand(f" --worker-listen {OWN}:9443 --worker-name worker.example.test")
        [note] = self._run(plan=True, adopt=True)[1][0]["listeners_not_kept"]
        self.assertIn("leaves worker.example.test out of its certificate", note["what"])
        self.assertEqual([f"forgecommand setup worker-listener --model-host {MODEL} --address {OWN}:9443 --name worker.example.test --name {OWN} --plan"], note["commands"])
        self._add_by_hand(" --worker-listen 198.51.100.7:9443")
        [note] = self._run(plan=True, adopt=True)[1][0]["listeners_not_kept"]
        self.assertEqual(["forgecommand setup worker-listener --model-host MODEL_HOST_IP --address 198.51.100.7:9443 --plan"], note["commands"])
        self.assertIn("MODEL_HOST_IP", note["what"])

    def test_a_start_line_that_cannot_be_read_says_setup_cannot_tell(self) -> None:
        self.unit.write_text("[Service]\nExecStart=/srv/example-controller/start.sh\n")
        notes = self._run(plan=True, adopt=True)[1][0]["listeners_not_kept"]
        self.assertIn("cannot tell which listeners it has", notes[0]["what"])
        self.assertIn("forgecommand setup api-listener --plan", self._commands(notes))

    def test_nothing_is_added_when_the_new_unit_keeps_every_listener_setting(self) -> None:
        self._add_by_hand("", comments=1)
        plan = self._run(plan=True, adopt=True)[1][0]
        self.assertNotIn("listeners_not_kept", plan)
        done = self._run(confirm=plan["digest"], adopt=True)[1][0]
        self.assertNotIn("listeners_not_kept", done)


class RolledBackRecordTests(_Harness):
    """Issues row 149: a setup that was rolled back is not what setup last wrote.  After `setup rollback` both apply records stay as evidence, and neither
    --adopt nor the note for a missing unit may start from the rolled-back one, so a listener that was rolled back never comes back."""

    API = "127.0.0.1:8799"

    def _apply_a_listener(self) -> tuple[dict, dict]:
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.roots["state"], repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.unit, env=self.env, api_listen=self.API)
        planned = ws.plan(inspection, mode="REPAIR", scope="SERVICE")
        done = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.assertIn("--api-listen " + self.API, self._exec())
        return planned, done["record"]

    def _apply_and_roll_back_a_listener(self) -> None:
        planned, record = self._apply_a_listener()
        ws.rollback(planned, record, confirmation=record["payload_sha256"])
        self.assertEqual(self.original, self.unit.read_bytes())
        self.assertEqual(2, len(list((self.roots["state"] / "setup" / "applies").glob("*.json"))), "both apply records stay as evidence")

    def _repair_body(self) -> dict:
        return {"mutations": [{"path": str(self.unit), "content": self.original.decode(), "backup": None}], "confirmations": []}

    def test_adopt_does_not_start_from_a_rolled_back_plan(self) -> None:
        self._apply_and_roll_back_a_listener()
        self.unit.write_text(self.original.decode() + "# edited elsewhere\n")
        plan = self._run(plan=True, adopt=True)[1][0]
        self.assertTrue(plan["adopted"])
        self.assertNotIn("--api-listen", plan["exec_after"], "--adopt brought back the listener that was rolled back")

    def test_a_proven_unit_after_a_rollback_is_planned_from_the_setup_it_went_back_to(self) -> None:
        self._apply_and_roll_back_a_listener()
        plan = self._run(plan=True)[1][0]
        self.assertFalse(plan.get("adopted", False))
        self.assertNotIn("--api-listen", plan["exec_after"])

    def test_the_missing_unit_note_does_not_read_a_rolled_back_record(self) -> None:
        self._apply_and_roll_back_a_listener()
        self.unit.unlink()
        notes = swl.dropped_by_repair(self.env, self.unit, self._repair_body())
        said = " ".join(words + " " + " ".join(commands) for words, commands in notes)
        self.assertNotIn(self.API, said, "the note for a missing unit offers to bring back the listener that was rolled back")
        self.assertEqual([], notes)

    def _carried(self) -> dict:
        return swl.inspect_listener_inputs(self.env, unit_path=str(self.unit), state_root=str(self.roots["state"]), api_listen=None, api_allow_origins=None,
                                           dashboard_port=None, no_api_listen=False, no_worker_listen=False, carry_recorded=True)

    def test_carrying_the_recorded_listeners_never_reads_a_rolled_back_record(self) -> None:
        self._apply_and_roll_back_a_listener()
        self.unit.unlink()
        self.assertEqual({}, swl.recorded_listeners(self.env, self.unit))
        self.assertNotIn("api_listen", self._carried(), "carrying brought back the listener that was rolled back")

    def test_carrying_reads_the_record_only_for_a_missing_unit(self) -> None:
        self._apply_a_listener()
        self.assertEqual({}, swl.recorded_listeners(self.env, self.unit))          # the unit is there: the keep rule decides, not the carry
        self.unit.unlink()
        self.assertEqual(self.API, swl.recorded_listeners(self.env, self.unit)["api_listen"])
        self.assertEqual(self.API, self._carried()["api_listen"])
        without = swl.inspect_listener_inputs(self.env, unit_path=str(self.unit), state_root=str(self.roots["state"]), api_listen=None, api_allow_origins=None,
                                              dashboard_port=None, no_api_listen=False, no_worker_listen=False)
        self.assertNotIn("api_listen", without)

    def test_a_listener_that_was_not_rolled_back_is_still_named_for_a_missing_unit(self) -> None:
        self._apply_a_listener()
        self.unit.unlink()
        said = " ".join(words for words, _commands in swl.dropped_by_repair(self.env, self.unit, self._repair_body()))
        self.assertIn(f"authenticated listener on {self.API}", said)


def path_line(unit: Path) -> str:
    return next(line for line in unit.read_text().splitlines() if line.startswith(("Environment=PATH=", 'Environment="PATH=')))


def record_a_repair_without_the_agent_program(test: unittest.TestCase, env: dict, roots: dict, folder: Path) -> str:
    """Issues row 151: an agent program in ``folder`` that the controller configuration names, then a service repair whose inspection named no agent program,
    so the newest apply record has none.  Returns the program."""
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o755)
    program = folder / "agent-tool"
    program.write_text("#!/bin/sh\nexit 0\n")
    program.chmod(0o755)
    config_root = ws.xdg_paths(env)[0]
    settings = Path(config_root) / "controller.json"
    body = json.loads(settings.read_text())
    body[ws.AGENT_PROGRAM_INPUT] = str(program)
    settings.write_text(json.dumps(body))
    settings.chmod(0o600)
    inspection = ws.inspect(ws.deployment_profile(), config_root=config_root, state_root=roots["state"], repository_roots=[], launcher_path=roots["launcher"],
                            unit_path=roots["unit"], env=env)
    test.assertIsNone(inspection["payload"]["inputs"][ws.AGENT_PROGRAM_INPUT])
    planned = ws.plan(inspection, mode="REPAIR", scope="SERVICE")
    ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
    return str(program)


class AgentProgramPathTests(_Harness):
    """Issues row 151: the worker listener rebuilds the unit from the last setup record.  When that record named no agent program, the agent program's folder
    that the unit being replaced has on its PATH stays there; a folder the unit did not have is never added."""

    def setUp(self) -> None:
        super().setUp()
        self.folder = self.base / "agent" / "bin"
        record_a_repair_without_the_agent_program(self, self.env, self.roots, self.folder)

    def _listen(self) -> None:
        plan = self._run(plan=True, adopt=True)[1][0]
        self.assertEqual("LISTENING", self._run(confirm=plan["digest"], adopt=True)[1][0]["status"])
        self.assertIn("--worker-listen", self._exec())

    def test_the_agent_folder_the_unit_has_on_its_path_stays_there(self) -> None:
        line = path_line(self.unit)
        self.assertNotIn(str(self.folder), line)
        self.unit.write_text(self.unit.read_text().replace(line, line.replace("PATH=", f"PATH={self.folder}:", 1)))
        before = path_line(self.unit)
        self._listen()
        self.assertIn(str(self.folder), path_line(self.unit).split("=", 2)[2].split(":"),
                      f"the rebuilt unit left the agent program's folder off the PATH it had: {before!r} became {path_line(self.unit)!r}")

    def test_a_configured_program_off_the_unit_path_is_refused_with_the_repair_commands(self) -> None:
        """R39 item 2: a fresh ``setup inspect`` takes the configured program, so a rebuild that keeps the record's "no agent program" would leave its folder
        off the PATH without a word.  The command refuses, writes nothing, and names the commands that set the service up again with the program."""
        before = self.unit.read_bytes()
        with self.assertRaises(ConductorError) as raised:
            self._run(plan=True)
        self.assertTrue(raised.exception.code.endswith("_AGENT_PATH"), raised.exception.code)
        said = str(raised.exception)
        self.assertIn(str(self.folder / "agent-tool"), said)
        self.assertIn(f"--omp-executable {self.folder / 'agent-tool'}", said)
        self.assertIn("forgecommand setup plan --inspection setup-inspection.json --mode REPAIR --only service", said)
        self.assertIn("forgecommand setup apply --plan setup-service-plan.json --confirm PAYLOAD_SHA256", said)
        self.assertNotIn("—", said)
        self.assertEqual(before, self.unit.read_bytes())
        printed = refused_text(said)
        self.assertLessEqual(len(printed), swl.REFUSAL_LIMIT)
        self.assertIn("forgecommand setup apply --plan setup-service-plan.json --confirm PAYLOAD_SHA256", printed)

    def test_after_the_named_repair_the_listener_keeps_the_agent_folder(self) -> None:
        with self.assertRaises(ConductorError):
            self._run(plan=True)
        program = str(self.folder / "agent-tool")
        inspection = ws.inspect(ws.deployment_profile(), config_root=ws.xdg_paths(self.env)[0], state_root=self.roots["state"], repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.unit, omp_executable=program, env=self.env)
        planned = ws.plan(inspection, mode="REPAIR", scope="SERVICE")
        ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self._listen()
        self.assertIn(str(self.folder), path_line(self.unit).split("=", 2)[2].split(":"))

    def test_without_a_configured_program_the_path_stays_as_it_was(self) -> None:
        settings = Path(ws.xdg_paths(self.env)[0]) / "controller.json"
        body = json.loads(settings.read_text())
        body.pop(ws.AGENT_PROGRAM_INPUT)
        settings.write_text(json.dumps(body))
        before = path_line(self.unit)
        self._listen()
        self.assertEqual(before, path_line(self.unit))


class RefusalFitTests(unittest.TestCase):
    """R39 item 2 (c), now through the one cut that ``cli.refuse`` makes (issues row 151): the command line keeps only REFUSAL_LIMIT characters of a
    refusal.  A longer one keeps its start and its whole Next part, the command the reader runs."""

    NEXT = " Next: run `forgecommand setup worker-listener --model-host 192.0.2.5 --plan` and read it."

    def test_a_short_message_is_unchanged(self) -> None:
        message = "Short. Nothing was changed. Because." + self.NEXT
        self.assertEqual(message, refused_text(message))

    def test_a_long_message_keeps_its_start_and_its_command(self) -> None:
        message = "The start stays. " + "word " * 300 + self.NEXT
        fitted = refused_text(message)
        self.assertLessEqual(len(fitted), swl.REFUSAL_LIMIT)
        self.assertTrue(fitted.startswith("The start stays. "))
        self.assertTrue(fitted.endswith(self.NEXT), fitted[-200:])

    def test_the_command_reaches_the_refusal_the_command_line_prints(self) -> None:
        from forgecommand import model_change as mc
        long_what = "The unit could not be planned: " + "z " * 700 + "."
        for name, exc in (("refusal", mc.refuse("SETUP_WORKER_LISTENER_PLAN", long_what, "Why.", "run `forgecommand setup wizard`, then try again.")),
                          ("other", ConductorError(long_what + " Next: run `forgecommand setup wizard`, then try again."))):
            with self.subTest(name):
                code, message = refused_message(swl.run, swl, exc)
                self.assertEqual(cli.EXIT_REFUSED, code)
                self.assertLessEqual(len(message), swl.REFUSAL_LIMIT)
                self.assertTrue(message.startswith("The unit could not be planned: "), message[:60])
                self.assertTrue(message.endswith("Next: run `forgecommand setup wizard`, then try again."), message[-120:])


class WorkerInputTests(unittest.TestCase):
    def _inputs(self, **kw) -> dict:
        return {"state_root": "/s", "launcher_path": "/l/forgecommand", "config_root": "/c/config", **kw}

    def test_absent_inputs_render_the_original_unit(self) -> None:
        profile = ws.deployment_profile()
        plain = ws.render_user_unit(profile, self._inputs())
        self.assertEqual(plain, ws.render_user_unit(profile, self._inputs(worker_listen=None, worker_names=None)))
        self.assertNotIn("--worker", plain)
        golden = ws.render_user_unit(profile, self._inputs(api_listen="127.0.0.1:8791"))
        self.assertNotIn("--worker", golden)

    def test_the_worker_flags_follow_the_api_flags(self) -> None:
        text = ws.render_user_unit(ws.deployment_profile(), self._inputs(api_listen="127.0.0.1:8791", worker_listen="192.0.2.10:9443", worker_names=["a.example.test", "192.0.2.10"]))
        self.assertIn("--api-listen 127.0.0.1:8791 --worker-listen 192.0.2.10:9443 --worker-name a.example.test --worker-name 192.0.2.10\n", text)

    def test_invalid_worker_inputs_are_refused(self) -> None:
        for listen, names, allow in (("192.0.2.10:9443", [], False), (None, ["a.example.test"], False), (None, None, True), ("host.example.test:9443", ["a"], False),
                                     ("0.0.0.0:9443", ["a"], False), ("192.0.2.10:9443", ["a", "a"], False), ("192.0.2.10:9443", ["a b"], False), ("192.0.2.10:9443", ['a"b'], False)):
            with self.subTest((listen, names, allow)):
                with self.assertRaises(ConfigurationError):
                    ws.validate_worker_inputs(listen, names, allow)

    def test_the_inspection_checks_its_worker_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve() / "h"
            home.mkdir()
            env = {"HOME": str(home), "XDG_STATE_HOME": str(home / "s"), "XDG_CONFIG_HOME": str(home / "c")}
            kw = dict(env=env, **_OMP)
            bare = ws.inspect(ws.deployment_profile(), **kw)
            self.assertNotIn("worker_listen", bare["payload"]["inputs"])
            listening = ws.inspect(ws.deployment_profile(), worker_listen="192.0.2.10:9443", worker_names=["192.0.2.10"], **kw)
            self.assertEqual(["192.0.2.10"], listening["payload"]["inputs"]["worker_names"])
            self.assertNotEqual(bare["payload_sha256"], listening["payload_sha256"])
            self.assertEqual("REPAIR", ws.plan(listening, mode="REPAIR", scope="SERVICE")["payload"]["mode"])


class _Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


class InspectListenerTests(_Harness):
    """``setup inspect`` -> ``setup plan --mode REPAIR --only service`` -> ``setup apply``, run through the command line in a scratch root."""

    API = "127.0.0.1:8799"            # a scratch port: nothing is ever bound in these tests
    ORIGIN = "https://dash.example.test"

    def _cli(self, *argv: str, terminal: bool = False) -> tuple[int, str, str]:
        out, err = _Terminal() if terminal else io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def _file(self, name: str, text: str) -> str:
        path = self.base / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def _inspect(self, *options: str) -> dict:
        code, out, err = self._cli("--json", "setup", "profile")
        self.assertEqual(0, code, err)
        profile = self._file("profile.json", out)
        code, out, err = self._cli("setup", "inspect", "--profile", profile, "--omp-executable", _OMP["omp_executable"],
                                   "--omp-configuration-root", _OMP["omp_configuration_root"], *options, "--json")
        self.assertEqual(0, code, out + err)
        return json.loads(out)

    def _plan(self, inspection: dict, *options: str, terminal: bool = False) -> tuple[str, str]:
        code, out, err = self._cli("setup", "plan", "--inspection", self._file("inspection.json", json.dumps(inspection)), "--mode", "REPAIR", "--only", "service",
                                   *options, terminal=terminal)
        self.assertEqual(0, code, out + err)
        return out, err

    def _apply(self, plan_text: str) -> None:
        plan = json.loads(plan_text)
        ids = [word for item in plan["payload"]["confirmations"] for word in ("--confirm-id", item)]
        code, out, err = self._cli("--json", "setup", "apply", "--plan", self._file("plan.json", plan_text), "--confirm", plan["payload_sha256"], *ids)
        self.assertEqual(0, code, out + err)

    def _by_hand(self, *options: str) -> tuple[dict, str]:
        inspection = self._inspect(*options)
        out, err = self._plan(inspection, "--json")
        self._apply(out)
        return inspection["payload"]["inputs"], err

    def _both_listeners_on(self) -> None:
        self._by_hand("--api-listen", self.API, "--api-allow-origin", self.ORIGIN)
        code, out = self._run(confirm=self._digest())
        self.assertEqual("LISTENING", out[0]["status"])

    def test_a_worker_listener_turned_on_by_its_command_survives_a_hand_run_repair(self) -> None:
        self._both_listeners_on()
        inputs, err = self._by_hand()
        for text in (f"--worker-listen {OWN}:9443 --worker-name {OWN}", f"--api-listen {self.API}", f"--api-allow-origin {self.ORIGIN}"):
            self.assertIn(text, self._exec())
        self.assertEqual((f"{OWN}:9443", [OWN], self.API, [self.ORIGIN]), tuple(inputs.get(key) for key in ("worker_listen", "worker_names", "api_listen", "api_allow_origins")))
        self.assertNotIn("turns off", err)

    def test_the_dashboard_port_and_the_unspecified_address_choice_are_kept(self) -> None:
        with mock.patch("forgecommand.workstation_setup._port_is_busy", return_value=False):
            self._by_hand("--dashboard-port", "8811")
            kw = dict(address="0.0.0.0:9443", names=[OWN], allow_unspecified_bind=True)
            self._run(confirm=self._digest(**kw), **kw)
            inputs, _err = self._by_hand()
        self.assertEqual((8811, True), (inputs.get("dashboard_port"), inputs.get("worker_allow_unspecified")))
        self.assertIn("--port 8811 ", self._exec())
        self.assertIn("--worker-allow-unspecified-bind", self._exec())

    def test_a_given_option_wins_over_the_recorded_one(self) -> None:
        self._both_listeners_on()
        with mock.patch("forgecommand.workstation_setup._port_is_busy", return_value=False):
            inputs = self._inspect("--api-listen", "127.0.0.1:8798", "--dashboard-port", "8812")["payload"]["inputs"]
        self.assertEqual(("127.0.0.1:8798", [self.ORIGIN], 8812, f"{OWN}:9443"), tuple(inputs.get(key) for key in ("api_listen", "api_allow_origins", "dashboard_port", "worker_listen")))
        inputs = self._inspect("--api-allow-origin", "https://other.example.test")["payload"]["inputs"]
        self.assertEqual((self.API, ["https://other.example.test"]), (inputs.get("api_listen"), inputs.get("api_allow_origins")))

    def test_a_busy_dashboard_port_is_refused_by_inspect_and_again_by_apply(self) -> None:
        holder = socket.create_server(("127.0.0.1", 0))      # a free port the system picks
        self.addCleanup(holder.close)
        port = holder.getsockname()[1]
        code, out, err = self._cli("setup", "inspect", "--dashboard-port", str(port), "--json")
        self.assertNotEqual(0, code)
        self.assertIn(f"the dashboard port {port} was refused: it is already in use", out + err)
        holder.close()
        planned, _err = self._plan(self._inspect("--dashboard-port", str(port)), "--json")
        later = socket.create_server(("127.0.0.1", port))      # another program takes the port after the plan was made
        self.addCleanup(later.close)
        plan = json.loads(planned)
        ids = [word for item in plan["payload"]["confirmations"] for word in ("--confirm-id", item)]
        code, out, err = self._cli("--json", "setup", "apply", "--plan", self._file("plan.json", planned), "--confirm", plan["payload_sha256"], *ids)
        self.assertNotEqual(0, code)
        self.assertIn("it is already in use", out + err)
        self.assertEqual(self.original, self.unit.read_bytes())

    def test_the_port_check_is_skipped_when_no_port_is_named_or_the_unit_already_names_it(self) -> None:
        with mock.patch("forgecommand.workstation_setup._port_is_busy", return_value=True) as busy:
            self.unit.unlink()
            self._inspect()
            self.assertEqual(0, busy.call_count)
            self.unit.write_bytes(self.original)
            self._inspect("--dashboard-port", str(ws.DEFAULT_DASHBOARD_PORT))      # the unit on disk serves this port

    def test_the_user_guide_says_when_a_busy_dashboard_port_is_refused(self) -> None:
        guide = (Path(__file__).resolve().parents[1] / "docs" / "guides" / "setup-wizard.md").read_text(encoding="utf-8")
        section = guide.split("### Use another dashboard port\n", 1)[1].split("\n### ", 1)[0]
        self.assertNotIn("A busy port is not detected", section)
        for words in ("`setup inspect` refuses", "`setup apply` checks", "unit file already names"):
            self.assertIn(words, section)

    def test_the_off_options_turn_a_listener_off_and_the_plan_says_so_once_for_each(self) -> None:
        self._both_listeners_on()
        inspection = self._inspect("--no-worker-listen")
        self.assertNotIn("worker_listen", inspection["payload"]["inputs"])
        self.assertEqual(self.API, inspection["payload"]["inputs"]["api_listen"])
        _out, err = self._plan(inspection, "--json")
        self.assertEqual(1, err.count("turns off"), err)
        self.assertIn(f"worker listener on {OWN}:9443", err)
        inspection = self._inspect("--no-api-listen", "--no-worker-listen")
        for key in ("api_listen", "api_allow_origins", "worker_listen", "worker_names"):
            self.assertNotIn(key, inspection["payload"]["inputs"])
        for terminal, options in ((False, ("--json",)), (False, ()), (True, ())):
            out, err = self._plan(inspection, *options, terminal=terminal)
            lines = [line for line in err.splitlines() if "turns off" in line]
            self.assertEqual(2, len(lines), err)
            self.assertIn(f"authenticated listener on {self.API}", lines[0])
            self.assertIn(f"worker listener on {OWN}:9443", lines[1])
        out, _err = self._plan(inspection, "--json")
        planned = json.loads(out)
        self.assertEqual(ws.plan(inspection, mode="REPAIR", scope="SERVICE"), planned)       # the lines are not part of the plan or its digest
        self._apply(out)
        self.assertNotIn("--api-listen", self._exec())
        self.assertNotIn("--worker-listen", self._exec())

    def test_an_off_option_and_the_matching_address_are_refused_together(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            self._cli("setup", "inspect", "--api-listen", self.API, "--no-api-listen")
        self.assertEqual(cli.EXIT_USAGE, raised.exception.code)

    def test_a_hand_edited_unit_carries_nothing_and_the_plan_names_each_listener_it_turns_off(self) -> None:
        self._both_listeners_on()
        text = self.unit.read_text().replace("--api-listen ", "--api-listen=").replace(" --worker-listen ", " \\\n  --worker-listen ")
        self.unit.write_text("# edited by hand\n" + text)
        inspection = self._inspect()
        for key in ("api_listen", "worker_listen", "dashboard_port"):
            self.assertNotIn(key, inspection["payload"]["inputs"])
        out, err = self._plan(inspection, "--json")
        lines = [line for line in err.splitlines() if "turns off" in line]
        self.assertEqual(2, len(lines), err)
        self.assertIn(self.API, lines[0])
        self.assertIn(f"{OWN}:9443", lines[1])
        self._apply(out)

    def test_with_no_record_nothing_is_carried_and_inspect_still_works(self) -> None:
        self._both_listeners_on()
        applies = self.roots["state"] / "setup" / "applies"
        applies.rename(self.base / "applies-set-aside")
        inputs = self._inspect()["payload"]["inputs"]
        for key in ("api_listen", "api_allow_origins", "worker_listen", "worker_names", "dashboard_port"):
            self.assertNotIn(key, inputs)
        self.unit.unlink()
        self.assertNotIn("worker_listen", self._inspect()["payload"]["inputs"])

    def test_a_plan_that_turns_nothing_off_adds_no_line(self) -> None:
        inspection = self._inspect()
        out, err = self._plan(inspection, "--json")
        self.assertNotIn("turns off", err)
        self.assertEqual(ws.plan(inspection, mode="REPAIR", scope="SERVICE"), json.loads(out))


class OutputStateIsolationTests(unittest.TestCase):
    """Other modules run in the same process, so the tests here must give back the CLI's process-wide output state."""

    def test_each_kind_of_command_test_leaves_the_output_state_as_it_found_it(self) -> None:
        cases = (InspectListenerTests("test_with_no_record_nothing_is_carried_and_inspect_still_works"),               # through cli.main, with --json
                 WorkerListenerTests("test_adopt_plans_shows_the_replaced_lines_and_confirm_leaves_the_old_unit_restorable"),      # through cli.main, without it
                 WorkerListenerTests("test_a_refusal_is_the_json_refusal_shape_with_a_non_zero_exit_and_no_traceback"))           # the command module directly
        for case in cases:
            with self.subTest(case.id()), mock.patch.dict(vars(cli.output_state()), json=False, command=("before",), argv=[], records=[]):
                before = {**vars(cli.output_state()), "argv": [], "records": []}
                result = unittest.TestResult()
                case.run(result)
                self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
                self.assertEqual(before, vars(cli.output_state()))


LONG_FRONT = " ".join(["the listener could not start because the service said no"] * 40)    # a neutral refusal far over REFUSAL_LIMIT
NEXT = "Next: run the shown command"


def refused_message(run: object, module: object, message: str | Exception) -> tuple[int, str]:
    """``run`` with ``module.execute`` raising ``message`` (a text becomes ConductorError(message)); returns (exit code, the JSON refusal's message)."""
    state = type(cli.output_state())()
    state.json = True
    out = io.StringIO()
    failure = message if isinstance(message, Exception) else ConductorError(message)
    with mock.patch.object(module, "execute", side_effect=failure), mock.patch.object(cli, "_OUTPUT", state), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = run(argparse.Namespace())
    return code, json.loads(out.getvalue())["error"]["message"]


def refused_text(message: str) -> str:
    """The message of the JSON refusal ``cli.refuse`` prints for ``message``: the one place a refusal is cut (issues row 151)."""
    state = type(cli.output_state())()
    state.json = True
    out = io.StringIO()
    with mock.patch.object(cli, "_OUTPUT", state), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        cli.refuse("EXAMPLE_REFUSED", message)
    return json.loads(out.getvalue())["error"]["message"]


class CutRefusalTests(unittest.TestCase):
    """Issues row 151: a long refusal is cut at a word boundary with a marker, and its Next part is never dropped."""

    def assert_cut_from(self, original: str, cut: str) -> None:
        self.assertLessEqual(len(cut), swl.REFUSAL_LIMIT)
        words = set(original.split())
        self.assertEqual([], [word for word in cut.split() if word not in words and word != "..."], "the cut added words the message did not have")

    def test_a_message_within_the_limit_is_unchanged(self) -> None:
        for text in ("", "short refusal. Next: run the shown command", "x" * swl.REFUSAL_LIMIT):
            self.assertEqual(text, cli.cut_refusal(text))

    def test_a_long_message_keeps_its_next_part_whole_and_cuts_the_front_at_a_word(self) -> None:
        original = f"{LONG_FRONT}. {NEXT}"
        cut = cli.cut_refusal(original)
        self.assert_cut_from(original, cut)
        self.assertTrue(cut.endswith(" ... " + NEXT), cut[-80:])
        front = cut[: -len(" ... " + NEXT)]
        self.assertTrue(original.startswith(front + " "), "the front part was cut inside a word")

    def test_a_long_message_with_no_next_ends_at_a_word_with_the_marker(self) -> None:
        cut = cli.cut_refusal(LONG_FRONT)
        self.assert_cut_from(LONG_FRONT, cut)
        self.assertTrue(cut.endswith(" ..."), cut[-40:])
        self.assertTrue(LONG_FRONT.startswith(cut[: -len(" ...")] + " "), "the message was cut inside a word")

    def test_a_next_part_over_the_limit_is_cut_at_a_word_not_dropped(self) -> None:
        original = f"short front. Next: {LONG_FRONT}"
        cut = cli.cut_refusal(original)
        self.assert_cut_from(original, cut)
        self.assertTrue(cut.startswith("Next: ") and cut.endswith(" ..."), cut[:40] + cut[-40:])

    def test_the_unit_unproven_refusal_keeps_its_adopt_command_when_padded(self) -> None:
        why = ("ForgeCommand only rewrites a unit it can prove it wrote, so that no change it did not make is lost silently. Adopting it keeps a copy of the unit as it is now and "
               "can put it back exactly.")
        nxt = ("run the same command with --adopt to see the plan that replaces it (forgecommand setup worker-listener --model-host 192.0.2.10 --address 192.0.2.20:9443 "
               "--adopt --plan).")
        what = "The service unit /srv/example/forgecommand.service is not what setup last wrote: it was changed outside setup. These are the lines that would be replaced: "
        from forgecommand import model_change as mc
        lines = " | ".join([f"+ Environment=EXAMPLE_{n}=on" for n in range(60)])
        original = str(mc.refuse(f"{swl.CODE}_{swl.UNPROVEN}", f"{what}{lines}. Nothing was changed.", why, nxt))    # the words setup_worker_listener's refusal uses
        self.assertGreater(len(original), swl.REFUSAL_LIMIT)
        cut = cli.cut_refusal(original)
        self.assert_cut_from(original, cut)
        self.assertTrue(cut.endswith(" ... Next: " + nxt), cut[-200:])

    def test_run_cuts_a_long_refusal_without_dropping_its_next_part(self) -> None:
        code, message = refused_message(swl.run, swl, f"{LONG_FRONT}. {NEXT}")
        self.assertEqual(cli.EXIT_REFUSED, code)
        self.assertLessEqual(len(message), swl.REFUSAL_LIMIT)
        self.assertTrue(message.endswith(" ... " + NEXT), message[-80:])


if __name__ == "__main__":
    unittest.main()
