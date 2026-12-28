"""FC-41.1d2a: the setup wizard's local model steps (phase "models").

Two kinds of test.  The first use a fake command runner and a fake resolver, to pin the address rules and the argument lists the steps build.
The second run the REAL commands in a scratch controller root against a fake model server on a scratch loopback port (never the live
controller's port, no outside network), to pin that a forged record or answers file cannot make a step look done.
"""
from __future__ import annotations

import io
import json
import os
import pty
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Callable, Sequence
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from tests import wizard_fakes as fakes
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_endpoint import BASE_CONFIG

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
GUARD = ROOT.parent / "test-guard"
STATEMENT = "I accept unencrypted traffic to this server on my own network"
DIGEST = "ab" * 32
REFUSED = {"global": "8.8.8.8", "link-local": "169.254.10.10", "multicast": "224.0.0.251", "unspecified": "0.0.0.0", "link-local v6": "fe80::1"}
LAN = "192.168.1.20"


def outcome(code: int, data: Any = None) -> sw.CommandOutcome:
    return sw.CommandOutcome(code, "", "", data)


LIMITS = {"context_capacity": 65536, "output_limit": 8192, "developer_role": "yes"}      # the server's limits are always asked (FC-46l)


class FakeRunner(sw.CommandRunner):
    """Records every argument list; ``setup endpoint add`` plans and confirms in memory.  Anything else is a test failure."""

    def __init__(self, plan_error: dict[str, Any] | None = None) -> None:
        super().__init__(env={"PATH": ""})
        self.argv: list[list[str]] = []
        self.endpoints: list[dict[str, str]] = []
        self.plan_error = plan_error
        self.refuse_removal: set[str] = set()

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        self.argv.append(command)
        assert secret is None and as_json and not answer_yes and not any(item in ("--yes", "-y") for item in command), command
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": self.endpoints})
        if command[:3] == ["setup", "endpoint", "probe-role"]:
            return outcome(0, {"result": "yes", "reason": "The server answered the test message normally."})
        if command[:3] == ["setup", "endpoint", "add"]:
            url = command[command.index("--url") + 1]
            if "--plan" in command:
                if self.plan_error is not None:
                    return outcome(1, {"error": self.plan_error})
                entry = {"endpoint_id": command[3], "url": url, "served_model_id": "example-model", "model_roles": ["implementation"]}
                return outcome(4, {"status": "PLAN", "digest": DIGEST, "recorded_as_unobserved": ["provider"],
                                   "changes": {"inference_endpoints": {"before": None, "after": {"endpoints": [entry]}}}})
            if command[-2:] == ["--confirm", DIGEST]:
                roles = [command[i + 1] for i, word in enumerate(command) if word == "--role"]
                self.endpoints.append({"endpoint_id": command[3], "url": url, "model_roles": ["implementation", *roles]})
                return outcome(0, {"status": "ADDED"})
        if command[:3] == ["setup", "endpoint", "remove"]:
            if "--plan" in command:
                if command[3] in self.refuse_removal:
                    return outcome(1, {"error": {"code": "SETUP_ENDPOINT_PRIMARY", "message": f"{command[3]!r} is the primary model server. Nothing was changed. Next: keep it."}})
                row = next(item for item in self.endpoints if item["endpoint_id"] == command[3])
                return outcome(4, {"status": "PLAN", "digest": DIGEST, "removing": row, "checked": ["it is not the primary endpoint"], "network_policy": "No policy entry is involved."})
            if command[-2:] == ["--confirm", DIGEST]:
                self.endpoints = [item for item in self.endpoints if item["endpoint_id"] != command[3]]
                return outcome(0, {"status": "REMOVED"})
        if command == ["status"]:
            return outcome(0, {"paused": True, "workers_drain": True, "emergency_stop": False})
        raise AssertionError(f"unexpected command {command}")

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        raise AssertionError(f"a terminal command was run in a test with no terminal: {list(args)}")


def fake_resolver(addresses: Sequence[str]) -> Callable[[str], list[str]]:
    return lambda host: list(addresses)


class FakeRunTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_server_step(self, resolver: Callable[[str], list[str]], inputs: dict[str, str | int | bool], *, confirm: bool = True,
                        runner: FakeRunner | None = None) -> tuple[int, str, FakeRunner]:
        runner = runner or FakeRunner()
        out = io.StringIO()
        inputs = {"context_capacity": 65536, "output_limit": 8192, "developer_role": "yes", **inputs}   # the server's limits are always asked (FC-46l)
        answers = sw.Answers(confirmations={"model-server": confirm}, inputs={"model-server": inputs})
        session = sw.Session(steps=steps_module.local_model_steps(resolver)[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root,
                             runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue(), runner

    def planned_urls(self, runner: FakeRunner) -> list[str]:
        return [command[command.index("--url") + 1] for command in runner.argv if "--plan" in command]

    def test_classes_are_named_and_only_loopback_or_private_are_offered(self) -> None:
        expected = {"127.0.0.1": "loopback", "::1": "loopback", "10.1.2.3": "private", "172.20.0.5": "private", LAN: "private", "fd12:3456::1": "private",
                    "8.8.8.8": "global", "169.254.1.1": "link-local", "fe80::1": "link-local", "224.0.0.1": "multicast", "ff02::1": "multicast",
                    "0.0.0.0": "unspecified", "::": "unspecified", "100.128.0.1": "global", "100.64.0.1": "private", "not an address": "invalid", "::ffff:192.168.1.20": "private"}
        for text, kind in expected.items():
            self.assertEqual(kind, steps_module.classify_address(text), text)
        self.assertEqual({"127.0.0.1", "::1", "10.1.2.3", "172.20.0.5", LAN, "fd12:3456::1", "100.64.0.1", "::ffff:192.168.1.20"},
                         {text for text in expected if steps_module.is_offerable(text)})
        self.assertFalse(steps_module.is_offerable("127.0.0.2"))      # loopback, but only 127.0.0.1 and ::1 count as this machine

    def test_a_name_with_mixed_answers_offers_only_the_usable_one_and_stores_the_literal(self) -> None:
        answers = [*REFUSED.values(), "127.0.0.2", LAN]
        code, text, runner = self.run_server_step(fake_resolver(answers), {"endpoint_id": "lan-1", "server": "model.example.test:9000", "accepted_address": LAN,
                                                                           "plain_http_statement": STATEMENT})
        self.assertEqual([f"http://{LAN}:9000/v1"], self.planned_urls(runner))
        self.assertNotEqual(0, code)         # the run is not complete: only this step ran, and no final check exists here
        add = next(command for command in runner.argv if "--plan" in command)
        self.assertEqual([LAN], [add[index + 1] for index, word in enumerate(add) if word == "--private-target"])
        self.assertEqual([STATEMENT], [add[index + 1] for index, word in enumerate(add) if word == "--plain-http-statement"])
        flat = [word for command in runner.argv for word in command]
        for refused in (*REFUSED.values(), "127.0.0.2", "model.example.test"):
            self.assertNotIn(refused, flat)                         # never a target, never part of a stored URL, never the name
        for kind in ("global", "link-local", "multicast", "unspecified", "loopback"):
            self.assertIn(f"({kind}; ", text)
        self.assertIn(f"{LAN}  (private; can be used)", text)
        self.assertIn("never the name", text)
        self.assertIn("unencrypted", text)
        self.assertIn("https:// address is available and recommended", text)
        self.assertNotIn("no encryption (TLS)", text)
        self.assertEqual([f"http://{LAN}:9000/v1"], [row["url"] for row in runner.endpoints])
        self.assertIn(f"Done: The model server 'lan-1' is declared at http://{LAN}:9000/v1", text)

    def test_the_server_step_says_how_to_find_the_address_limits_and_reachability(self) -> None:
        code, text, _runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "lan-1", "server": "127.0.0.1:9000"})
        for words in ("output it prints when it starts", "/v1/models", "ss -ltn", "0.0.0.0:", "not 127.0.0.1:"):
            self.assertIn(words, text)

    def test_the_connection_and_fleet_steps_call_it_the_server_you_just_entered(self) -> None:
        titles = [step.title for step in steps_module.local_model_steps() + steps_module.fleet_steps()]
        self.assertIn("The server you just entered is a model connection that passes its test", titles)
        self.assertIn("The server you just entered is part of an imported Fleet", titles)

    def test_accepting_a_refused_address_declares_nothing_and_never_plans(self) -> None:
        for kind, refused in {**REFUSED, "other loopback": "127.0.0.2"}.items():
            code, text, runner = self.run_server_step(fake_resolver([*REFUSED.values(), "127.0.0.2", LAN]),
                                                      {"endpoint_id": "lan-1", "server": "model.example.test", "accepted_address": refused, "plain_http_statement": STATEMENT})
            self.assertNotEqual(0, code, kind)
            flat = [word for command in runner.argv for word in command]
            self.assertNotIn(refused, flat, kind)
            self.assertEqual([], [command for command in runner.argv if "--plan" in command or "--confirm" in command], kind)
            self.assertIn("is not one of the addresses that can be used", text, kind)
            self.assertEqual([], runner.endpoints)

    def test_a_name_whose_answers_are_all_refused_is_refused_with_the_reason(self) -> None:
        code, text, runner = self.run_server_step(fake_resolver(list(REFUSED.values())), {"endpoint_id": "lan-1", "server": "model.example.test"})
        self.assertNotEqual(0, code)
        self.assertIn("None of the addresses for model.example.test can be used", text)
        self.assertEqual([], [command for command in runner.argv if "--plan" in command])

    def test_the_wizard_the_policy_and_the_front_address_agree_on_private_ranges(self) -> None:
        from forgecommand.errors import ConfigurationError
        from forgecommand.inference_policy import ALLOWED_RANGES, PRIVATE_RANGES
        from forgecommand.worker.config import validate_front_address
        link_local = [network for network in ALLOWED_RANGES if network not in PRIVATE_RANGES]
        self.assertEqual(2, len(link_local))
        accepted = ("10.1.2.3", "172.16.0.5", "192.168.1.20", "100.64.0.1", "100.127.255.254", "fd00::1")
        refused = ("8.8.8.8", "100.128.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "127.0.0.1")
        import ipaddress
        for text in (*accepted, *refused):
            expected = text in accepted
            parsed = ipaddress.ip_address(text)
            in_list = any(parsed.version == n.version and parsed in n for n in ALLOWED_RANGES if n not in link_local)
            try:
                validate_front_address(text)
                front = True
            except ConfigurationError:
                front = False
            wizard = steps_module.is_offerable(text) and steps_module.classify_address(text) != "loopback"
            self.assertEqual((expected, expected, expected), (wizard, front, in_list), text)

    def test_a_literal_address_of_a_refused_class_is_refused_before_any_plan(self) -> None:
        for refused in (*REFUSED.values(), "127.0.0.2", "100.128.0.1"):
            host = f"[{refused}]" if ":" in refused else refused
            _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "lan-1", "server": f"http://{host}:8000/v1"})
            self.assertEqual([], [command for command in runner.argv if "--plan" in command], refused)
            self.assertIn("may only be this machine", text, refused)

    def test_a_name_that_will_not_resolve_says_so(self) -> None:
        def broken(host: str) -> list[str]:
            raise sw.WizardError(f"The name {host!r} could not be looked up, so no address is known for it.")
        _code, text, runner = self.run_server_step(broken, {"endpoint_id": "lan-1", "server": "model.example.test"})
        self.assertIn("could not be looked up", text)
        self.assertEqual([], [command for command in runner.argv if "--plan" in command])

    def test_this_machine_by_name_stores_the_literal_and_sends_no_network_arguments(self) -> None:
        _code, text, runner = self.run_server_step(fake_resolver(["::1", "127.0.0.1"]), {"endpoint_id": "local-1", "server": "localhost:8123", **LIMITS, "accepted_address": "127.0.0.1"})
        self.assertEqual(["http://127.0.0.1:8123/v1"], self.planned_urls(runner))
        flat = [word for command in runner.argv for word in command]
        self.assertNotIn("--private-target", flat)
        self.assertNotIn("--plain-http-statement", flat)
        self.assertIn("(loopback; can be used)", text)

    def test_an_address_ending_v1_models_is_normalised_and_the_person_is_told_before_the_plan(self) -> None:
        for typed in ("http://127.0.0.1:8123/v1/models", "http://127.0.0.1:8123/v1/models/", "127.0.0.1:8123/v1/"):
            _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": typed, **LIMITS})
            self.assertEqual(["http://127.0.0.1:8123/v1"], self.planned_urls(runner)[:1])
            self.assertEqual("http://127.0.0.1:8123/v1", runner.endpoints[0]["url"])
            self.assertIn("ForgeCommand will use http://127.0.0.1:8123/v1.", text)
            self.assertLess(text.index("You typed"), text.index("Nothing has been changed yet"))
        _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "http://127.0.0.1:8123/v1", **LIMITS})
        self.assertNotIn("You typed", text)

    def test_an_unreachable_server_gives_the_retry_or_new_address_failure(self) -> None:
        error = {"code": "SETUP_ENDPOINT_UNREACHABLE", "message": "The model server could not be read. Nothing was changed. Reason: the server could not be reached"}
        code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "http://127.0.0.1:8123/v1", **LIMITS}, runner=FakeRunner(plan_error=error))
        self.assertNotEqual(0, code)
        self.assertIn("Failed: The model server at http://127.0.0.1:8123/v1 did not answer, so nothing was changed.", text)
        self.assertIn("choose retry", text)
        self.assertIn("give a new address", text)
        self.assertEqual([], [command for command in runner.argv if "--confirm" in command])
        self.assertEqual([], runner.endpoints)

    def test_a_plain_no_at_the_plan_changes_nothing_and_a_yes_is_asked_after_the_plan(self) -> None:
        runner = FakeRunner()
        out = io.StringIO()
        replies = iter(["lan-1", "", "", "model.example.test", "", "65536", "8192", "", "", "", "", "", "", "", "", "no", "3"])      # the developer role is tested, not asked; max risk, slots and tier take their defaults
        asked: list[str] = []

        def read_line(prompt: str) -> str:
            asked.append(prompt)
            return next(replies)
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([LAN, "8.8.8.8"]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=None, interactive=True, read_line=read_line)
        self.assertNotEqual(0, sw.run_wizard(session))
        self.assertEqual([], [command for command in runner.argv if "--confirm" in command])
        self.assertEqual([], runner.endpoints)
        plan_at = out.getvalue().index("Nothing has been changed yet")
        self.assertTrue(any(prompt.startswith("Add this model server?") for prompt in asked))
        self.assertLess(plan_at, out.getvalue().index("You did not say yes"))

    def test_answers_mode_needs_an_explicit_true_to_apply_and_never_builds_yes(self) -> None:
        code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8123", **LIMITS}, confirm=False)
        self.assertNotEqual(0, code)
        self.assertIn("does not say true to apply", text)
        self.assertIn("setup wizard --resume", text)
        self.assertEqual([], [command for command in runner.argv if "--confirm" in command])
        code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8123", **LIMITS}, confirm=True)
        self.assertEqual(1, len([command for command in runner.argv if "--confirm" in command]))
        for command in runner.argv:
            self.assertNotIn("--yes", command)
            self.assertNotIn("-y", command)

    def test_the_default_resolver_is_the_system_one_and_the_steps_are_registered_in_the_models_phase(self) -> None:
        models = [step for step in sw.default_steps() if step.phase == "models"]
        self.assertEqual(["model-server", "model-connection", "cloud-on", "hosted-key", "hosted-connection", "hosted-jobs", "assistant-connection", "assistant-jobs", "more-servers"], [step.name for step in models])
        self.assertEqual(["127.0.0.1"], steps_module.system_resolver("127.0.0.1"))      # a literal address needs no name service


class DeclaredServerAddressTests(unittest.TestCase):
    """FC-49j2: an answers file that gives a server address must agree with the server already declared under that name."""
    run_server_step = FakeRunTests.run_server_step

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def declared(self, url: str = "http://127.0.0.1:8123/v1") -> FakeRunner:
        runner = FakeRunner()
        runner.endpoints.append({"endpoint_id": "local-1", "url": url, "model_roles": ["implementation"]})
        return runner

    def adds(self, runner: FakeRunner) -> list[list[str]]:
        return [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]]

    def test_a_literal_address_that_differs_from_the_declared_one_is_not_done_and_act_refuses(self) -> None:
        runner = self.declared()
        code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8124"}, runner=runner)
        self.assertNotEqual(0, code)
        self.assertIn("is already declared at http://127.0.0.1:8123/v1, but the address you gave is http://127.0.0.1:8124/v1. Nothing was changed.", text)
        self.assertIn("Retire the model server 'local-1'?", text)
        self.assertNotIn("configuration file", text)
        self.assertEqual([], self.adds(runner))
        self.assertEqual("http://127.0.0.1:8123/v1", runner.endpoints[0]["url"])

    def test_a_different_port_path_or_scheme_is_also_a_mismatch(self) -> None:
        for given in ("127.0.0.1:8123/other", "https://127.0.0.1:8123/v1"):
            _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": given}, runner=self.declared())
            self.assertIn("but the address you gave is", text, given)
            self.assertEqual([], self.adds(runner), given)

    def test_a_literal_address_that_matches_is_done_and_changes_nothing(self) -> None:
        _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8123"}, runner=self.declared())
        self.assertNotIn("but the address you gave is", text)
        self.assertNotIn("Nothing was changed", text)
        self.assertEqual([], self.adds(runner))

    def test_a_name_with_an_accepted_address_is_compared_by_that_address(self) -> None:
        runner = self.declared(f"http://{LAN}:9000/v1")
        _code, text, runner = self.run_server_step(fake_resolver([LAN]), {"endpoint_id": "local-1", "server": "model.example.test:9000", "accepted_address": LAN}, runner=runner)
        self.assertNotIn("but the address you gave is", text)
        self.assertEqual([], self.adds(runner))
        runner = self.declared("http://192.168.1.21:9000/v1")
        _code, text, runner = self.run_server_step(fake_resolver([LAN]), {"endpoint_id": "local-1", "server": "model.example.test:9000", "accepted_address": LAN}, runner=runner)
        self.assertIn(f"is already declared at http://192.168.1.21:9000/v1, but the address you gave is http://{LAN}:9000/v1", text)
        self.assertEqual([], self.adds(runner))

    def test_a_name_without_an_accepted_address_matches_only_when_it_points_to_the_declared_host(self) -> None:
        given = {"endpoint_id": "local-1", "server": "model.example.test:9000"}
        _code, text, runner = self.run_server_step(fake_resolver([LAN]), given, runner=self.declared(f"http://{LAN}:9000/v1"))
        self.assertNotIn("but the address you gave is", text)
        self.assertNotIn("has no accepted address", text)
        _code, text, runner = self.run_server_step(fake_resolver(["192.168.1.99"]), given, runner=self.declared(f"http://{LAN}:9000/v1"))
        self.assertIn("has no accepted address", text)
        self.assertEqual([], self.adds(runner))

    def test_an_address_that_cannot_be_read_fails_closed(self) -> None:
        runner = self.declared()
        code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "ftp://127.0.0.1:8123"}, runner=runner)
        self.assertNotEqual(0, code)
        self.assertIn("is not a web address", text)
        self.assertEqual([], self.adds(runner))


class JobsRunner(sw.CommandRunner):
    """Answers the reads the `model-jobs` step makes; a terminal command is a test failure."""

    def __init__(self, roles: list[str], assigned: dict[str, list[str]] | None = None) -> None:
        super().__init__(env={"PATH": ""})
        self.roles = roles
        self.assigned = assigned or {}

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": "local-1", "url": "http://127.0.0.1:8123/v1", "model_roles": self.roles}]})
        if command[:2] == ["models", "list"]:
            return outcome(0, {"connections": [{"id": "local-1", "kind": "local-model", "endpoint_id": "local-1"}]})
        if command[:2] == ["jobs", "show"]:
            jobs = ("planner", "reviewer", "approval_recommender", "answerer")
            return outcome(0, {"jobs": [{"job": job, "entries": [{"connection_id": name} for name in self.assigned.get(job, [])]} for job in jobs]})
        raise AssertionError(f"unexpected command {command}")


class ServerJobsTests(unittest.TestCase):
    run_server_step = FakeRunTests.run_server_step

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def test_yes_passes_the_four_job_roles_and_no_omits_them(self) -> None:
        for chosen, expected in ((True, ["planner", "reviewer", "approval_recommender", "answer"]), (False, [])):
            _code, _text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8123", **LIMITS, "server_jobs": chosen})
            adds = [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]]
            self.assertEqual(2, len(adds), chosen)       # the plan and the confirm
            workers = ["test", "documentation", "refactor", "verification"]       # the default: every worker role a new server can be qualified for
            for command in adds:
                self.assertEqual([*workers, *expected], [command[i + 1] for i, word in enumerate(command) if word == "--role"], chosen)
            self.assertEqual(["implementation", *workers, *expected], runner.endpoints[0]["model_roles"])

    def test_a_server_jobs_answer_that_is_not_a_boolean_is_refused(self) -> None:
        code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8123", **LIMITS, "server_jobs": "yes"})
        self.assertNotEqual(0, code)
        self.assertIn("must be exactly true or false", text)
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]])

    def test_an_existing_server_with_other_roles_fails_the_step_in_plain_words(self) -> None:
        runner = FakeRunner()
        runner.endpoints.append({"endpoint_id": "local-1", "url": "http://127.0.0.1:8123/v1", "model_roles": ["implementation"]})
        code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8123", **LIMITS, "server_jobs": True}, runner=runner)
        self.assertNotEqual(0, code)
        self.assertIn("already exists with the roles implementation, not the roles you chose", text)
        self.assertIn("forgecommand setup endpoint roles local-1 --role implementation --role planner --role reviewer --role approval_recommender --role answer --plan", text)
        self.assertIn("use another endpoint id", text)
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "add"]])

    def test_existing_servers_are_listed_and_kept_by_default(self) -> None:
        runner = FakeRunner()
        runner.endpoints.append({"endpoint_id": "old-1", "url": "http://127.0.0.1:8123/v1", "model_roles": ["implementation"]})
        _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8124"}, runner=runner)
        self.assertIn("already declared", text)
        self.assertIn("old-1", text)
        self.assertEqual([], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "remove"]])
        self.assertEqual(["old-1", "local-1"], [row["endpoint_id"] for row in runner.endpoints])

    def test_saying_yes_plans_shows_and_confirms_the_retirement_with_the_digest(self) -> None:
        runner = FakeRunner()
        runner.endpoints.append({"endpoint_id": "old-1", "url": "http://127.0.0.1:8123/v1", "model_roles": ["implementation"]})
        _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8124", "retire_old-1": True}, runner=runner)
        removes = [command for command in runner.argv if command[:3] == ["setup", "endpoint", "remove"]]
        self.assertEqual([["setup", "endpoint", "remove", "old-1", "--plan"], ["setup", "endpoint", "remove", "old-1", "--confirm", DIGEST]], removes)
        self.assertIn("- endpoint  old-1", text)
        self.assertIn("Retired 'old-1'", text)
        self.assertEqual(["local-1"], [row["endpoint_id"] for row in runner.endpoints])

    def test_a_refused_retirement_is_shown_and_the_wizard_goes_on(self) -> None:
        runner = FakeRunner()
        runner.endpoints.append({"endpoint_id": "old-1", "url": "http://127.0.0.1:8123/v1", "model_roles": ["implementation"]})
        runner.refuse_removal.add("old-1")
        _code, text, runner = self.run_server_step(fake_resolver([]), {"endpoint_id": "local-1", "server": "127.0.0.1:8124", "retire_old-1": True}, runner=runner)
        self.assertIn("'old-1' was NOT retired and is still declared.", text)
        self.assertIn("is the primary model server", text)
        self.assertEqual([["setup", "endpoint", "remove", "old-1", "--plan"]], [command for command in runner.argv if command[:3] == ["setup", "endpoint", "remove"]])
        self.assertEqual(["old-1", "local-1"], [row["endpoint_id"] for row in runner.endpoints])     # the add still went ahead

    def test_the_jobs_step_comes_after_activation(self) -> None:
        names = [step.name for step in sw.default_steps()]
        self.assertLess(names.index("activation"), names.index("model-jobs"))
        self.assertEqual(names.index("activation") + 3, names.index("model-jobs"))      # FC-48g3: the agent tool step sits between; issue 232: so does the requalify step
        self.assertEqual(names.index("activation") + 1, names.index("requalify-activate"))
        self.assertNotIn("model-jobs", [step.name for step in steps_module.registered_model_steps()])

    def run_jobs_step(self, runner: JobsRunner) -> tuple[int, str]:
        out = io.StringIO()
        step = [item for item in steps_module.fleet_steps() if item.name == "model-jobs"]
        answers = sw.Answers(confirmations={"model-jobs": False}, inputs={"model-jobs": {"connection_id": "local-1"}})
        session = sw.Session(steps=step, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def test_an_implementation_only_server_does_fleet_work_and_the_step_is_done(self) -> None:
        _code, text = self.run_jobs_step(JobsRunner(["implementation"]))
        self.assertIn("Done: This server does Fleet worker tasks only; the controller's own jobs fall back to a person.", text)

    def test_only_the_jobs_the_server_declares_are_listed_as_missing(self) -> None:
        _code, text = self.run_jobs_step(JobsRunner(["implementation", "planner", "answer"], assigned={"planner": ["local-1"]}))
        self.assertIn("'local-1' is not yet in the list for: answerer.", text)
        self.assertNotIn("reviewer", text)
        _code, text = self.run_jobs_step(JobsRunner(["implementation", "planner", "reviewer"]))
        self.assertIn("'local-1' is not yet in the list for: planner, reviewer.", text)


# ----------------------------------------------------------------------------- the real commands


class ModelServer(BaseHTTPRequestHandler):
    def do_GET(self) -> None:       # noqa: N802 - the name http.server calls
        body = json.dumps({"data": [{"id": "example-model"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


SHIM = f"#!{sys.executable}\nimport json, os, sys\nwith open(os.environ['FC_ARGV_LOG'], 'a') as handle:\n    handle.write(json.dumps(sys.argv[1:]) + '\\n')\nfrom forgecommand.cli import main\nif os.environ.get('FC_FAKE_SERVICE'):\n    from forgecommand import setup_endpoint\n    from forgecommand.worker.service_lookup import ServiceFound\n    setup_endpoint.detect_service = lambda address, port: ServiceFound(**json.loads(os.environ['FC_FAKE_SERVICE']), pid=1, executable='/usr/bin/example')   # FC-49r4c2c: no real listener lookup\nsys.exit(main())\n"
DRIVER = ("import shutil, sys\nfrom forgecommand import setup_wizard as sw\n"
          "sw.CommandRunner.executable = lambda self: [shutil.which('forgecommand', path=self.environment.get('PATH'))]   # FC-49b: the test's fake on its PATH\n"
          "from forgecommand.setup_wizard_steps import local_model_steps\n"
          "answers = sys.argv[3] or None\n"
          "sys.exit(sw.run_from_arguments(resume=sys.argv[2] == 'resume', answers_path=answers, plain=True, state_root=sys.argv[1], steps=local_model_steps()))\n")


class RealWorld(unittest.TestCase):
    handler: type[BaseHTTPRequestHandler] = ModelServer
    def setUp(self) -> None:
        fakes.use_path_shim(self)
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.base = Path(self._temporary.name)
        self.controller_root = self.base / "controller"
        (self.controller_root / "config").mkdir(parents=True)
        (self.controller_root / ".runtime" / "state").mkdir(parents=True, mode=0o700)
        self.config = self.controller_root / "config" / "controller.json"
        self.config.write_text(json.dumps(BASE_CONFIG, indent=2) + "\n")
        self.shim_dir = self.base / "shim"
        self.shim_dir.mkdir()
        shim = self.shim_dir / "forgecommand"
        shim.write_text(SHIM)
        shim.chmod(0o755)
        self.argv_log = self.base / "argv.log"
        self.state_root = self.base / "wizard-state"
        (self.base / "home").mkdir()
        self.server = HTTPServer(("127.0.0.1", 0), self.handler)
        self.port = int(self.server.server_address[1])
        self.assertNotEqual(8765, self.port)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.closed_port = int(probe.getsockname()[1])

    def env(self) -> dict[str, str]:
        return {"PATH": f"{self.shim_dir}{os.pathsep}/usr/bin{os.pathsep}/bin", "HOME": str(self.base / "home"), "PYTHONPATH": f"{SRC}{os.pathsep}{GUARD}",
                "TERM": "dumb", "FORGECOMMAND_ROOT": str(self.controller_root), "FC_ARGV_LOG": str(self.argv_log), "XDG_STATE_HOME": str(self.base / "xdg"),
                "XDG_CONFIG_HOME": str(self.base / "xdgc"), "FC_FAKE_SERVICE": json.dumps({"unit": "scratch-model.service", "scope": "user", "container": None})}

    def command(self, *args: str) -> tuple[int, Any, str]:
        done = subprocess.run([str(self.shim_dir / "forgecommand"), *args, "--json"], env=self.env(), cwd=self.base, capture_output=True, text=True, timeout=120,
                              stdin=subprocess.DEVNULL)
        try:
            data = json.loads(done.stdout)
        except ValueError:
            data = None
        return done.returncode, data, done.stdout + done.stderr

    def write_answers(self, inputs: dict[str, dict[str, str | int | bool]], confirmations: dict[str, bool]) -> Path:
        path = self.base / "answers.json"
        path.write_text(json.dumps({"schema_version": "1.0", "confirmations": confirmations, "inputs": inputs}))
        path.chmod(0o600)
        return path

    def forge_record(self) -> None:
        self.state_root.mkdir(exist_ok=True, mode=0o700)
        record = {"schema_version": "1.0", "reached_step": "model-jobs", "steps": {name: {"input_digest": "0" * 64} for name in ("model-server", "model-connection", "model-jobs")}}
        (self.state_root / "wizard.json").write_text(json.dumps(record))
        (self.state_root / "wizard.json").chmod(0o600)

    def wizard_with_answers(self, answers: Path, *, resume: bool) -> tuple[int, str]:
        done = subprocess.run([sys.executable, "-c", DRIVER, str(self.state_root), "resume" if resume else "start", str(answers)], env=self.env(), cwd=self.base,
                              capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
        return done.returncode, done.stdout + done.stderr

    def argv_words(self) -> list[list[str]]:
        return [json.loads(line) for line in self.argv_log.read_text().splitlines()] if self.argv_log.exists() else []

    def assert_no_yes_flag(self) -> None:
        for command in self.argv_words():
            self.assertNotIn("--yes", command)
            self.assertNotIn("-y", command)

    def endpoints(self) -> list[dict[str, Any]]:
        return json.loads(self.config.read_text()).get("inference_endpoints", {}).get("endpoints", [])


class ForgedStateTests(RealWorld):
    def test_a_forged_record_and_answers_cannot_make_an_unreachable_server_look_declared(self) -> None:
        self.forge_record()
        answers = self.write_answers({"model-server": {"endpoint_id": "local-1", "server": f"http://127.0.0.1:{self.closed_port}/v1", **LIMITS},
                                      "model-connection": {"endpoint_id": "local-1", "connection_id": "local-1"},
                                      "model-jobs": {"connection_id": "local-1"}},
                                     {"model-server": True, "model-connection": True, "model-jobs": True})
        before = self.config.read_bytes()
        code, text = self.wizard_with_answers(answers, resume=True)
        self.assertNotEqual(0, code)
        self.assertIn("Not done: No model server called 'local-1' is declared", text)
        self.assertIn(f"Failed: The model server at http://127.0.0.1:{self.closed_port}/v1 did not answer, so nothing was changed.", text)
        self.assertNotIn("Done:", text)
        self.assertNotIn("Step 2 of 3", text)                      # stopped at the first step; nothing after it ran
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.endpoints())
        self.assert_no_yes_flag()

    def test_answers_declare_the_server_by_a_name_stored_as_a_literal_and_stop_at_the_steps_that_need_a_terminal(self) -> None:
        self.forge_record()
        answers = self.write_answers({"model-server": {"endpoint_id": "local-1", "server": f"localhost:{self.port}", **LIMITS, "accepted_address": "127.0.0.1"},
                                      "model-connection": {"endpoint_id": "local-1", "connection_id": "local-1"},
                                      "model-jobs": {"connection_id": "local-1"}},
                                     {"model-server": True, "model-connection": True, "model-jobs": True})
        code, text = self.wizard_with_answers(answers, resume=True)
        self.assertNotEqual(0, code)
        self.assertIn("Done: The model server 'local-1' is declared at", text)
        found = self.endpoints()
        self.assertEqual([f"http://127.0.0.1:{self.port}/v1"], [item["url"] for item in found])
        self.assertNotIn("localhost", self.config.read_text())      # the name was never stored
        self.assertNotIn("inference_network_policy", json.loads(self.config.read_text()))
        # the next step is confirmed by a file only by naming the exact connection id (FC-HEADLESS-CONFIRM); without it the run stops there
        self.assertIn("Needs you: the answers file does not confirm adding the model connection 'local-1'", text)
        self.assertIn('"confirm_connection": "local-1"', text)
        self.assertIn("setup wizard --resume", text)
        self.assertNotIn("Step 3 of 3", text)
        _code, data, words = self.command("models", "list")
        self.assertFalse((data or {}).get("connections"), words)
        self.assert_no_yes_flag()
        confirms = [command for command in self.argv_words() if command[:3] == ["setup", "endpoint", "add"] and "--confirm" in command]
        self.assertEqual(1, len(confirms))
        self.assertRegex(confirms[0][confirms[0].index("--confirm") + 1], r"^[0-9a-f]{64}$")
        self.assertNotIn("--private-target", confirms[0])

    def test_a_forged_record_does_not_hide_a_server_that_is_no_longer_declared(self) -> None:
        # declared, recorded as done, then the configuration is reset: the step is re-checked and is not believed
        self.forge_record()
        answers = self.write_answers({"model-server": {"endpoint_id": "local-1", "server": f"127.0.0.1:{self.port}", **LIMITS},
                                      "model-connection": {"endpoint_id": "local-1", "connection_id": "local-1"}},
                                     {"model-server": True})
        self.assertIn("Done:", self.wizard_with_answers(answers, resume=True)[1])
        self.config.write_text(json.dumps(BASE_CONFIG, indent=2) + "\n")
        code, text = self.wizard_with_answers(self.write_answers({"model-server": {"endpoint_id": "local-1", "server": f"127.0.0.1:{self.closed_port}", **LIMITS}}, {}), resume=True)
        self.assertNotEqual(0, code)
        self.assertIn("Not done: No model server called 'local-1' is declared", text)
        self.assertNotIn("Done:", text)


class Terminal:
    """Drives a command on a pseudo-terminal: waits for each expected prompt (new output only), then types the reply."""

    def __init__(self, argv: list[str], env: dict[str, str], cwd: Path) -> None:
        self.master, slave = pty.openpty()
        self.process = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=cwd, close_fds=True)
        os.close(slave)
        self.text = ""

    def run(self, script: list[tuple[str, str]], limit: float = 280.0) -> tuple[int, str]:
        mark = 0
        deadline = time.monotonic() + limit
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.master], [], [], 0.3)
            if ready:
                try:
                    data = os.read(self.master, 4096)
                except OSError:
                    break
                if not data:
                    break
                self.text += data.decode("utf-8", "replace")
                if script and re.search(script[0][0], self.text[mark:]):
                    os.write(self.master, (script[0][1] + "\n").encode())
                    script.pop(0)
                    mark = len(self.text)
            elif self.process.poll() is not None:
                break
        else:
            self.process.kill()
        code = self.process.wait()
        os.close(self.master)
        assert not script, f"prompts never seen: {[item[0] for item in script]}\n{self.text[-1500:]}"
        return code, self.text


class InteractiveRealCommandTests(RealWorld):
    def test_a_person_reaches_the_server_and_the_job_refusal_is_named(self) -> None:
        url = f"http://127.0.0.1:{self.port}/v1"
        script = [(r"short name for this model server.*: $", ""),            # the default name
                  (r"Also use this server for the jobs.*: $", "yes"),
                  (r"Type change to edit one of these names.*: $", ""),     # connection, Fleet and deployment reuse the name
                  (r"Address of the model server.*: $", url),
                  (r"Context window in tokens.*: $", "65536"),
                  (r"Most tokens in one reply.*: $", "8192"),
                  (r"Max risk: the riskiest.*: $", ""),                        # the default, LOW
                  (r"Slots: how many requests.*: $", ""),                      # the default, 1
                  (r"Capability tier \[basic\]: $", ""),                       # the default, basic
                  (r"Type the number of your choice \[1\]: $", "1"),          # which worker roles the server takes: every one
                  (r"Add this model server\? Type yes.*: $", "yes"),
                  (r"Make this change\? \[y/N\] $", "y"),                     # models add's own question, answered by the person
                  *[(r"Type the number of your choice \[1\]: $", "2")] * 4,    # each of the four jobs: use only this connection (the lists are empty)
                  (r"Choose R, C, X or S: $", "3")]
        terminal = Terminal([sys.executable, "-c", DRIVER, str(self.state_root), "start", ""], self.env(), self.base)
        code, text = terminal.run(script)
        self.assertNotEqual(0, code)
        self.assertIn("The server does not accept the developer message role, so the agent tool will not use it.", text)      # the test server answers the chat request with an error
        self.assertNotIn("Does the server accept the developer message role", text)
        self.assertEqual([url], [item["url"] for item in self.endpoints()])
        self.assertIn("Done: The model server 'model-server-1' is declared at", text)
        self.assertIn("Done: The connection 'model-server-1' uses the model server 'model-server-1' and its test passed.", text)
        self.assertIn("'model-server-1' is not yet in the list for: planner, reviewer, approval_recommender, answerer.", text)
        # each job's own command refused, and said why; the step names every job that was refused
        self.assertIn("was not assigned to: planner, reviewer, approval_recommender, answerer", text)
        self.assertIn("qualified for that job in a Fleet", text)
        self.assertNotIn("Done: 'model-server-1' is in the list of every job", text)
        _code, listing, _words = self.command("models", "list")
        self.assertEqual(["model-server-1"], [item["id"] for item in listing["connections"]])
        _code, jobs, _words = self.command("jobs", "show")
        self.assertEqual([[], [], [], []], [job["entries"] for job in jobs["jobs"]])
        _code, tested, _words = self.command("models", "test", "model-server-1")
        self.assertIs(True, tested["ok"])
        # what slice e needs to know: the declared server is accepted by `fleet draft`, with the roles the person chose
        code, draft, _words = self.command("fleet", "draft", "--fleet-id", "f1", "--deployment-profile-id", "p1", "--endpoint", "model-server-1")
        self.assertEqual(0, code)
        self.assertEqual([["implementation", "test", "documentation", "refactor", "verification", "planner", "reviewer", "approval_recommender", "answer"]],
                         [item["roles"] for item in draft["payload"]["endpoints"]])
        self.assert_no_yes_flag()
        assigns = [command for command in self.argv_words() if command[:2] == ["jobs", "assign"]]
        self.assertEqual(["planner", "reviewer", "approval_recommender", "answerer"], [command[2] for command in assigns])
        self.assertEqual([["model-server-1"]] * 4, [command[3:] for command in assigns])


if __name__ == "__main__":
    unittest.main()
