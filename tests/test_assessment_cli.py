"""FC-27.1 (D-076, ECO-D-013): ``forgecommand assessments ...`` at the workstation command line.

A security-assessment connection is a record: the service's API address, the *name* of a stored key bound to its host, the targets it may name and its profiles.  Every change is one intent
(``assessments.add|change|remove|probe``) with the same confirmation rules as ``skill`` and ``mcp`` (terminal y/N, ``--plan``, ``--confirm DIGEST``, refusal without either).  Registering contacts
nothing; ``assessments probe`` is read-only (the service's targets and scanners; no run) and keeps an audit row.
"""
from __future__ import annotations

import io
import json
import sqlite3
import sys
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, skill_cli
from forgecommand.settings_store import ASSESSMENTS
from tests import fast_fixtures
from tests.fixtures import fake_testsecurity as fake
from tests.fixtures.fake_testsecurity import FakeTestSecurity
from tests.intent_world import REPOSITORY
from tests.test_skill_cli import SkillWorld

URL = "https://testsecurity.example.test/api"
CONFIG = {"tool_configs": [{"tool_id": fake.TOOL_ONE, "config": {"scan_timeout_minutes": 5}}]}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AssessmentWorld(SkillWorld):
    def add_key(self, name: str, host: str = "testsecurity.example.test", purpose: str = "api") -> None:
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES(?,'encrypted','{}',?,'e1','t','admin','t','admin',?)", (name, json.dumps([host]), purpose))
            connection.commit()

    def profile(self, name: str = "quick-scan", config: dict | None = None) -> str:
        path = Path(self.temp.name) / f"{name}.json"
        path.write_text(json.dumps(CONFIG if config is None else config))
        return f"{name}={path}"

    def add(self, entry_id: str = "assess-one", *extra: str, url: str = URL, key: str = "ts-key") -> dict:
        return self.apply("assessments", "add", "--id", entry_id, "--name", "Assessment one", "--url", url, "--key", key, "--target", fake.TARGET_ONE, "--target", fake.TARGET_TWO,
                          "--profile", self.profile(), *extra)

    def connections(self) -> list[dict]:
        return self.record().assessment_connections

    def setUp(self) -> None:
        super().setUp()
        self.add_key("ts-key")


class ReadingTests(AssessmentWorld):
    def test_a_fresh_install_has_none_and_the_list_says_so(self) -> None:
        code, out, err = self.cli("assessments", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("assessments", out)
        self.assertEqual({"connections": [], "problem": None, "readable": True, "version": 0}, json.loads(self.cli("assessments", "list")[1]))

    def test_list_and_inspect_show_the_entry_without_profile_options_and_never_a_key(self) -> None:
        self.add()
        (listed,) = json.loads(self.cli("assessments", "list")[1])["connections"]
        self.assertEqual(("assess-one", "registered", "deployment", "ts-key", 2, ["quick-scan"]), (listed["id"], listed["status"], listed["scope"], listed["auth_key"], listed["targets"], listed["profiles"]))
        shown = json.loads(self.cli("assessments", "inspect", "assess-one")[1])["connection"]
        self.assertEqual([fake.TARGET_ONE, fake.TARGET_TWO], shown["targets"])
        self.assertEqual(["quick-scan"], shown["profiles"])
        self.assertNotIn("scan_timeout_minutes", self.cli("assessments", "inspect", "assess-one")[1])
        code, out, _err = self.cli("assessments", "inspect", "nope", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no assessment connection called 'nope'", out)
        self.assertIn("forgecommand assessments list", out)


class ChangeTests(AssessmentWorld):
    def test_add_edit_enable_disable_and_remove_are_one_intent_each(self) -> None:
        result = self.add()
        self.assertEqual(("CHANGED", "add", "assess-one", "assessments"), (result["status"], result["action"], result["id"], result["group"]))
        (entry,) = self.connections()
        self.assertEqual(("registered", "deployment", URL, "ts-key"), (entry["status"], entry["scope"], entry["url"], entry["auth_key"]))
        self.assertRegex(entry["owner"], r"^local:uid:\d+$")
        self.assertEqual(1, len(self.intents()))
        self.apply("assessments", "enable", "assess-one")
        self.assertEqual("enabled", self.connections()[0]["status"])
        self.apply("assessments", "edit", "assess-one", "--name", "Renamed", "--target", fake.TARGET_THREE)
        self.assertEqual(("Renamed", [fake.TARGET_THREE]), (self.connections()[0]["name"], self.connections()[0]["targets"]))
        self.apply("assessments", "disable", "assess-one")
        self.assertEqual("disabled", self.connections()[0]["status"])
        self.apply("assessments", "remove", "assess-one")
        self.assertEqual([], self.connections())
        self.assertEqual(5, len(self.intents()))

    def test_the_plan_changes_nothing_and_a_digest_of_another_command_does_not_confirm(self) -> None:
        code, out, err = self.cli("assessments", "add", "--id", "assess-one", "--name", "A", "--url", URL, "--key", "ts-key", "--target", fake.TARGET_ONE, "--profile", self.profile(), "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("Plan: Register the assessment connection assess-one", out)
        self.assertIn("Registering starts no scan and reaches no address", out)
        self.assertIn("Plan digest:", out)
        self.assertEqual((0, []), (self.version(), self.connections()))
        digest = self.plan("assessments", "add", "--id", "assess-one", "--name", "A", "--url", URL, "--key", "ts-key", "--target", fake.TARGET_ONE, "--profile", self.profile())
        code, out, _err = self.cli("assessments", "add", "--id", "assess-one", "--name", "Another", "--url", URL, "--key", "ts-key", "--target", fake.TARGET_ONE, "--profile", self.profile(), "--confirm", digest)
        self.assertEqual(1, code)
        self.assertEqual([], self.connections())

    def test_without_a_terminal_and_without_a_digest_a_change_is_refused(self) -> None:
        code, out, _err = self.cli("assessments", "add", "--id", "assess-one", "--name", "A", "--url", URL, "--key", "ts-key", "--target", fake.TARGET_ONE, "--profile", self.profile(), json_output=False)
        self.assertEqual(1, code)
        self.assertIn("needs one, or a plan digest", out)
        self.assertEqual([], self.connections())

    def test_a_key_that_is_missing_or_bound_elsewhere_is_refused_in_plain_words(self) -> None:
        self.add_key("other-key", host="other.example.test")
        for key, words in (("no-such-key", "does not exist"), ("other-key", "may be sent only to other.example.test")):
            with self.subTest(key=key):
                code, out, _err = self.cli("assessments", "add", "--id", "assess-one", "--name", "A", "--url", URL, "--key", key, "--target", fake.TARGET_ONE, "--profile", self.profile(), "--plan", json_output=False)
                self.assertEqual(1, code)
                self.assertIn(words, out)
        self.assertEqual([], self.connections())

    def test_a_bad_profile_file_or_option_is_refused_before_any_intent_and_never_echoes_a_secret(self) -> None:
        secret = "ghp_" + "a1B2c3D4" * 5
        base = ["assessments", "add", "--id", "assess-one", "--name", "A", "--url", URL, "--key", "ts-key", "--target", fake.TARGET_ONE]
        folder = Path(self.temp.name)
        (folder / "list.json").write_text("[]")
        (folder / "broken.json").write_text("{not json")
        (folder / "big.json").write_text(json.dumps({"text": "x" * 9000}))
        (folder / "target.json").write_text(json.dumps({"target_id": "x"}))
        (folder / "secret.json").write_text(json.dumps({"note": secret}))
        (folder / "link.json").symlink_to(folder / "list.json")
        for label, argument, words in (("no equals sign", "quick-scan", "NAME=FILE"), ("a missing file", f"quick-scan={folder / 'missing.json'}", "plain file"), ("a link", f"quick-scan={folder / 'link.json'}", "plain file"),
                                       ("a list", f"quick-scan={folder / 'list.json'}", "one JSON object"), ("broken JSON", f"quick-scan={folder / 'broken.json'}", "not readable JSON"),
                                       ("too big", f"quick-scan={folder / 'big.json'}", "plain file"), ("a target in it", f"quick-scan={folder / 'target.json'}", "never holds"),
                                       ("a secret in it", f"quick-scan={folder / 'secret.json'}", "secret")):
            with self.subTest(label):
                code, out, err = self.cli(*base, "--profile", argument, "--plan", json_output=False)
                self.assertEqual(1, code, out + err)
                self.assertIn(words, out)
                self.assertNotIn(secret, out + err)
        self.assertEqual(([], 0), (self.connections(), len(self.intents())))
        code, out, _err = self.cli("assessments", "edit", "assess-one", "--plan", json_output=False)
        self.assertEqual(1, code)

    def test_a_project_scope_names_registered_repositories(self) -> None:
        result = self.add("assess-one", "--scope", f"project:{REPOSITORY}")
        self.assertEqual([f"project:{REPOSITORY}"], self.connections()[0]["scope"])
        code, out, _err = self.cli("assessments", "add", "--id", "assess-two", "--name", "A", "--url", URL, "--key", "ts-key", "--target", fake.TARGET_ONE, "--profile", self.profile(),
                                   "--scope", "project:acme/ghost", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("is not registered", out)
        self.assertEqual("CHANGED", result["status"])


class ProfileFromStandardInputTests(AssessmentWorld):
    class Stdin:
        def __init__(self, data: bytes) -> None:
            self.buffer = io.BytesIO(data)

    def read(self, items: list[str], data: bytes) -> list[dict]:
        with patch.object(sys, "stdin", self.Stdin(data)):
            return skill_cli._profile_options(items)

    def refusal(self, items: list[str], data: bytes) -> str:
        with self.assertRaises(cli._CliRefusal) as caught:
            self.read(items, data)
        return str(caught.exception)

    def test_name_equals_dash_reads_the_profile_from_standard_input(self) -> None:
        self.assertEqual([{"name": "quick-scan", "config": CONFIG}], self.read(["quick-scan=-"], json.dumps(CONFIG).encode()))
        mixed = self.read([self.profile("other"), "quick-scan=-"], json.dumps(CONFIG).encode())
        self.assertEqual(["other", "quick-scan"], [item["name"] for item in mixed])

    def test_same_checks_as_a_file(self) -> None:
        self.assertIn("one JSON object", self.refusal(["quick-scan=-"], b"[1]"))
        self.assertIn("not readable JSON", self.refusal(["quick-scan=-"], b"{nope"))
        self.assertIn("at most 8 KiB", self.refusal(["quick-scan=-"], b'{"a": "' + b"x" * 9000 + b'"}'))

    def test_at_most_one_dash_per_command(self) -> None:
        self.assertIn("Only one profile can be read from standard input", self.refusal(["a=-", "b=-"], b"{}"))

    def test_the_command_registers_a_profile_read_from_standard_input(self) -> None:
        """Standard input is read once per command, so the plan and the confirm each get the profile."""
        args = ("assessments", "add", "--id", "assess-one", "--name", "A", "--url", URL, "--key", "ts-key", "--target", fake.TARGET_ONE, "--profile", "quick-scan=-")
        with patch.object(sys, "stdin", self.Stdin(json.dumps(CONFIG).encode())):
            digest = self.plan(*args)
        with patch.object(sys, "stdin", self.Stdin(json.dumps(CONFIG).encode())):
            code, out, err = self.cli(*args, "--confirm", digest)
        self.assertEqual(0, code, out + err)
        self.assertEqual(["quick-scan"], [item["name"] for item in self.connections()[0]["profiles"]])


class ProbeTests(AssessmentWorld):
    def serve(self, **kwargs) -> FakeTestSecurity:
        server = FakeTestSecurity(**kwargs)
        self.addCleanup(server.stop)
        return server

    def test_the_plan_contacts_nothing_and_a_probe_with_a_key_that_cannot_be_used_sends_the_key_nowhere(self) -> None:
        server = self.serve()
        self.add_key("local-key", host="127.0.0.1")
        self.add("assess-one", url=server.url(), key="local-key")
        code, out, err = self.cli("assessments", "probe", "assess-one", "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("Plan: Check the assessment connection assess-one", out)
        self.assertIn("read-only calls only", out)
        self.assertIn("never starts a run", out)
        self.assertEqual([], server.requests)
        digest = self.plan("assessments", "probe", "assess-one")
        code, out, err = self.cli("assessments", "probe", "assess-one", "--confirm", digest)
        self.assertEqual(1, code, out + err)                                   # (the stored key has no value in this world: nothing keyed was sent)
        result = json.loads(out)
        self.assertEqual(("PROBED", "probe", "KEY_UNUSABLE", False), (result["status"], result["action"], result["probe"]["outcome"], result["probe"]["ok"]))
        self.assertEqual([None], server.keys_seen())
        self.assertEqual(["GET /api/v1/health"], server.paths())
        (audit,) = self.db.query("SELECT details_json FROM audit_events WHERE event_type='ASSESSMENT_PROBED'")
        self.assertEqual("KEY_UNUSABLE", json.loads(audit[0])["outcome"])
        plain_digest = self.plan("assessments", "probe", "assess-one")
        code, out, _err = self.cli("assessments", "probe", "assess-one", "--confirm", plain_digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Checked the assessment connection assess-one", out)
        self.assertIn("forgecommand secrets show local-key", out)

    def test_a_started_digest_of_a_stale_settings_version_is_refused(self) -> None:
        server = self.serve()
        self.add_key("local-key", host="127.0.0.1")
        self.add("assess-one", url=server.url(), key="local-key")
        digest = self.plan("assessments", "probe", "assess-one")
        self.apply("assessments", "enable", "assess-one")
        code, out, _err = self.cli("assessments", "probe", "assess-one", "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("not what that plan described", out)
        self.assertEqual([], server.requests)


if __name__ == "__main__":
    unittest.main()
