"""FC-46l: setup writes the routing policy a fresh account needs, and ``setup endpoint add`` takes the server's real limits (no guessed 4096)."""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from unittest.mock import patch
from importlib.resources import files
from pathlib import Path

from forgecommand import beta_execution_policy as bep
from forgecommand import setup_endpoint as se
from forgecommand import workstation_setup as ws
from forgecommand.model_change import ModelChangeRefusal

ROOT = Path(__file__).resolve().parent.parent
_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


def _inspection(base: Path):
    return ws.inspect(ws.deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                      launcher_path=base / "bin" / "launch", unit_path=base / ".config/systemd/user/forge.service", env={"HOME": str(base)})


def _go(planned):
    return ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])


class RoutingPolicyIsWritten(unittest.TestCase):
    def test_a_clean_setup_writes_a_policy_the_reader_accepts(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t)
            planned = ws.plan(_inspection(base), mode="CLEAN")
            target = base / "config" / ws.BETA_POLICY_RELATIVE
            self.assertIn(str(target), [m["path"] for m in planned["payload"]["mutations"]], "the policy is a planned, digest-confirmed mutation")
            _go(planned)
            policy = bep.BetaExecutionPolicy.from_root(base)       # the reader that failed with "unavailable or malformed"
            self.assertEqual(6, len(policy.profiles))
            body = json.loads(target.read_text())
            self.assertEqual({"schema_version", "profile_id", "description", "execution_policy"}, set(body), "policy only: no endpoint, model or role section")

    def test_an_existing_policy_is_kept_and_a_later_setup_adds_a_missing_one(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t)
            _go(ws.plan(_inspection(base), mode="CLEAN"))
            target = base / "config" / ws.BETA_POLICY_RELATIVE
            target.write_text("edited\n")     # an operator's own file (perhaps with sections another reader uses) is never replaced
            repair = ws.plan(_inspection(base), mode="REPAIR")
            self.assertNotIn(str(target), [m["path"] for m in repair["payload"]["mutations"]])
            self.assertIn(str(target), repair["payload"]["unchanged"])
            _go(repair)
            self.assertEqual("edited\n", target.read_text())
            target.unlink()      # an account set up before this file existed
            again = ws.plan(_inspection(base), mode="REPAIR")
            self.assertEqual([str(target)], [m["path"] for m in again["payload"]["mutations"]])

    def test_the_shipped_policy_and_the_example_cannot_drift(self) -> None:
        shipped = json.loads(files("forgecommand").joinpath("data", "beta-2.0-execution-policy.json").read_text(encoding="utf-8"))
        example = json.loads((ROOT / "examples/config/deployment-profiles/beta-2.0-local.json").read_text(encoding="utf-8"))
        self.assertEqual(example["execution_policy"], shipped["execution_policy"])
        self.assertEqual(example["profile_id"], shipped["profile_id"])
        self.assertIn('"data/*.json"', (ROOT / "pyproject.toml").read_text(), "the data file is package data")

    def test_the_shipped_policy_names_no_endpoint_so_nothing_acts_on_example_values(self) -> None:
        shipped = json.loads(files("forgecommand").joinpath("data", "beta-2.0-execution-policy.json").read_text(encoding="utf-8"))
        for key in ("local_inference", "endpoint_pool", "roles"):
            self.assertNotIn(key, shipped)


class EndpointLimitsAreGiven(unittest.TestCase):
    def test_the_minimum_is_the_one_the_implementation_task_plans_with(self) -> None:
        source = (ROOT / "src/forgecommand/orchestration.py").read_text(encoding="utf-8")
        self.assertIn(f"minimum_context={se.IMPLEMENTATION_MINIMUM_CONTEXT},", source)
        self.assertEqual(1, len(re.findall(r"\b32768\b", (ROOT / "src/forgecommand/setup_endpoint.py").read_text(encoding="utf-8"))), "named once")

    def test_a_context_below_the_minimum_is_refused_in_plain_words(self) -> None:
        with self.assertRaises(ModelChangeRefusal) as caught:
            se.check_limits(4096, 1024, True)
        words = str(caught.exception) + " " + str(getattr(caught.exception, "why", "")) + " " + str(getattr(caught.exception, "next", ""))
        self.assertEqual("SETUP_ENDPOINT_CONTEXT_TOO_SMALL", caught.exception.code)
        self.assertIn("32768", words)
        self.assertIn("Nothing was changed", words)

    def test_good_values_pass_and_bad_ones_are_refused(self) -> None:
        self.assertEqual((32768, 4096, False), se.check_limits(32768, 4096, False))
        for args in ((0, 1, True), (65536, 0, True), (True, 1, True), (65536, 70000, True), (65536, 8192, "yes"), (None, 8192, True)):
            with self.assertRaises(ModelChangeRefusal, msg=str(args)):
                se.check_limits(*args)

    def test_the_three_limits_are_not_argparse_required(self) -> None:
        import argparse
        parser = argparse.ArgumentParser()
        se.add_parser(parser.add_subparsers(dest="setup"))
        args = parser.parse_args(["endpoint", "add", "m1", "--url", "http://127.0.0.1:8000/v1", "--plan"])
        self.assertEqual((None, None, None), (args.context_capacity, args.max_output_tokens, args.developer_role))


from tests.test_setup_endpoint import World  # noqa: E402  (the same scratch controller root and fake model list the endpoint tests use)


class EndpointAddWritesWhatWasGiven(World):
    def test_the_given_limits_are_written_and_cover_the_digest(self) -> None:
        url = "http://127.0.0.1:8000/v1"
        _s, small = self.add("m1", url, "--context-capacity", "40000", "--max-output-tokens", "4096", "--developer-role", "no", "--plan")
        _s, large = self.add("m1", url, "--context-capacity", "65536", "--max-output-tokens", "4096", "--developer-role", "no", "--plan")
        _s, other = self.add("m1", url, "--context-capacity", "40000", "--max-output-tokens", "2048", "--developer-role", "no", "--plan")
        _s, role = self.add("m1", url, "--context-capacity", "40000", "--max-output-tokens", "4096", "--developer-role", "yes", "--plan")
        self.assertEqual(4, len({small["digest"], large["digest"], other["digest"], role["digest"]}), "each input changes the digest")
        status, done = self.add("m1", url, "--context-capacity", "40000", "--max-output-tokens", "4096", "--developer-role", "no", "--confirm", small["digest"])
        self.assertEqual(0, status, done)
        entry = self.body()["inference_endpoints"]["endpoints"][0]
        self.assertEqual((40000, 4096, False), (entry["context_capacity"], entry["max_output_tokens"], entry["supports_developer_role"]))
        self.assertEqual(1, entry["slots"], "the fields not asked stay cautious")
        self.assertEqual("LOW", entry["max_risk"])

    def test_a_small_context_is_refused_before_any_write(self) -> None:
        before = self.config.read_bytes()
        status, result = self.add("m1", "http://127.0.0.1:8000/v1", "--context-capacity", "4096", "--max-output-tokens", "1024", "--developer-role", "no", "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CONTEXT_TOO_SMALL", result["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())


class MissingLimitsAreAskedOrNamed(World):
    URL = "http://127.0.0.1:8000/v1"

    def bare(self, *extra: str, terminal: bool = False, answers: tuple[str, ...] = ()) -> tuple[int, dict, list[str]]:
        asked: list[str] = []

        def ask(prompt: str) -> str:
            asked.append(prompt)
            return answers[len(asked) - 1]

        with patch.object(se, "_at_a_terminal", lambda: terminal), patch("builtins.input", ask), patch.object(se, "role_probe", lambda url, served=None: ("unknown", "no test here")):      # no socket
            status, result = self.run_cli("setup", "endpoint", "add", "m1", "--url", self.URL, *extra)
        return status, result, asked

    def test_without_a_terminal_it_refuses_once_naming_every_missing_option(self) -> None:
        before = self.config.read_bytes()
        status, result, asked = self.bare("--plan")
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_LIMITS_MISSING", result["error"]["code"])
        words = json.dumps(result)
        for flag in ("--context-capacity", "--max-output-tokens", "--developer-role"):
            self.assertIn(flag, words)
        self.assertIn("for example --context-capacity 65536", words)
        self.assertEqual([], asked, "nothing is asked without a terminal")
        self.assertEqual(before, self.config.read_bytes())

    def test_only_the_missing_options_are_named(self) -> None:
        status, result, _asked = self.bare("--context-capacity", "65536", "--developer-role", "no", "--plan")
        self.assertEqual(1, status, result)
        text = result["error"]["message"] if isinstance(result["error"].get("message"), str) else json.dumps(result)
        self.assertIn("--max-output-tokens", text)
        self.assertNotIn("--context-capacity,", text)

    def test_at_a_terminal_each_missing_one_is_asked_and_the_plan_equals_the_given_one(self) -> None:
        status, asked_plan, asked = self.bare("--max-output-tokens", "4096", "--plan", terminal=True, answers=("40000", "no"))
        self.assertEqual(4, status, asked_plan)
        self.assertEqual(2, len(asked))
        self.assertIn("--context-capacity", asked[0])
        self.assertIn("--developer-role", asked[1])
        _s, given = self.add("m1", self.URL, "--context-capacity", "40000", "--max-output-tokens", "4096", "--developer-role", "no", "--plan")
        self.assertEqual(given["digest"], asked_plan["digest"], "the same values give the same digest")

    def test_at_a_terminal_a_typed_value_is_still_checked(self) -> None:
        status, result, _asked = self.bare("--plan", terminal=True, answers=("4096", "1024", "no"))
        self.assertEqual(1, status, result)
        self.assertEqual("SETUP_ENDPOINT_CONTEXT_TOO_SMALL", result["error"]["code"])
        status, result, _asked = self.bare("--plan", terminal=True, answers=("lots",))
        self.assertEqual("SETUP_ENDPOINT_LIMIT", result["error"]["code"])


from tests.test_setup_wizard_models import FakeRunTests  # noqa: E402


class WizardAsksForTheLimits(FakeRunTests):
    def test_the_given_limits_reach_the_command_and_nothing_is_guessed(self) -> None:
        _code, _text, runner = self.run_server_step(lambda _host: [], {"endpoint_id": "local-1", "server": "127.0.0.1:8123", "context_capacity": 40000, "output_limit": 2048, "developer_role": "no"})
        plan = next(c for c in runner.argv if c[:3] == ["setup", "endpoint", "add"] and "--plan" in c)
        self.assertEqual(["40000", "2048", "no"], [plan[plan.index(f) + 1] for f in ("--context-capacity", "--max-output-tokens", "--developer-role")])

    def test_a_small_context_is_refused_in_words_before_any_command_runs(self) -> None:
        code, text, runner = self.run_server_step(lambda _host: [], {"endpoint_id": "local-1", "server": "127.0.0.1:8123", "context_capacity": 4096})
        self.assertNotEqual(0, code)
        self.assertIn("smaller than the 32768", text)
        self.assertIn("Nothing was changed", text)
        self.assertEqual([], [c for c in runner.argv if c[:3] == ["setup", "endpoint", "add"]])
