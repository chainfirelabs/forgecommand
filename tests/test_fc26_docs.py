"""FC-26 (D-074): ``docs/guides/identity-provider.md`` and ``docs/activity-api.md`` say what the code does.

Every JSON example is parsed (and the full answer validated against ``schemas/activity-v1.schema.json``), every command line is accepted by the real argument parser, the state sets of each count
are the code's own, the token and doctor examples have the real output's fields, the error examples are the real messages, every link resolves, and the schema's mirror in the package is byte for
byte the same.  No product name of an identity provider, a model or a vendor appears in either guide.
"""
from __future__ import annotations

import json
import re
import shlex
import unittest
from pathlib import Path

import jsonschema

from forgecommand import cli
from forgecommand.agent_map import HUMAN_STATES, STOPPED, TASK_PROGRESS_STATES, WAITING_STATES
from forgecommand.request_flow import _ENDED
from forgecommand.service import HUB_ONLY_WORDS
from tests import fast_fixtures
from tests.test_account_cli import CliWorld
from tests.test_activity_route import ActivityWorld
from tests.test_oidc_shared_provider import DoctorSignInTests

ROOT = Path(__file__).resolve().parents[1]
IDP = (ROOT / "docs" / "guides" / "identity-provider.md").read_text(encoding="utf-8")
ACT = (ROOT / "docs" / "activity-api.md").read_text(encoding="utf-8")
SCHEMA_TEXT = (ROOT / "schemas" / "activity-v1.schema.json").read_text(encoding="utf-8")
SCHEMA = json.loads(SCHEMA_TEXT)
INDEXES = ("docs/README.md", "docs/operations/README.md", "docs/security-model/README.md")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def json_blocks(text: str) -> list[dict]:
    return [json.loads(block) for block in re.findall(r"```json\n(.*?)\n```", text, re.S)]


def commands(text: str) -> list[list[str]]:
    out = []
    for block in re.findall(r"^[ ]*```bash(?:[ \t][^\n]*)?\n(.*?)\n[ ]*```", text, re.S | re.M):
        joined = re.sub(r"\\\n\s*", " ", block)
        for line in joined.splitlines():
            if line.strip().startswith("forgecommand "):
                out.append(shlex.split(line.strip())[1:])
    for inline in re.findall(r"`(forgecommand [^`<]+)`", text):      # (a command named in a sentence)
        out.append(shlex.split(inline)[1:])
    return out


def slug(heading: str) -> str:
    text = re.sub(r"[`*]", "", heading.strip().lower())
    return re.sub(r"[^a-z0-9 _-]", "", text).replace(" ", "-")


def anchors(path: Path) -> set[str]:
    from tests.test_assessment_docs import anchors as both_anchors      # the code host's anchors, and the docs reader's for a shipped guide
    return both_anchors(path)


class SchemaTests(unittest.TestCase):
    def test_the_package_mirror_is_byte_for_byte_the_schema(self) -> None:
        self.assertEqual(SCHEMA_TEXT.encode(), (ROOT / "src" / "forgecommand" / "schemas" / "activity-v1.schema.json").read_bytes())

    def test_the_schema_is_strict_at_every_level_and_valid(self) -> None:
        jsonschema.Draft202012Validator.check_schema(SCHEMA)

        def walk(node: object) -> None:
            if isinstance(node, dict):
                if node.get("type") == "object":
                    self.assertIs(node.get("additionalProperties"), False)
                for child in node.get("properties", {}).values():
                    walk(child)
        walk(SCHEMA)


class ExampleTests(unittest.TestCase):
    def test_every_json_example_parses_and_the_full_answer_matches_the_schema(self) -> None:
        blocks = json_blocks(ACT)
        answers = [block for block in blocks if "data" in block]
        self.assertEqual(1, len(answers))
        jsonschema.Draft202012Validator(SCHEMA).validate(answers[0])
        self.assertEqual({"schema_version", "error", "message"}, set(next(block for block in blocks if "error" in block)))
        self.assertEqual(3, len([block for block in blocks if "error" in block]))
        self.assertEqual(0, len(json_blocks(IDP)))      # (the served guide shows the doctor fields as a table)

    def test_every_command_line_in_both_guides_is_accepted_by_the_real_parser(self) -> None:
        found = commands(IDP) + commands(ACT)
        self.assertGreaterEqual(len(found), 12)
        for argv in found:
            with self.subTest(argv=" ".join(argv)):
                cli.build_parser().parse_args(argv)

    def test_the_counts_name_exactly_the_states_of_the_sets_they_are_made_from(self) -> None:
        wanted = {"work.running": TASK_PROGRESS_STATES, "work.queued": WAITING_STATES, "work.needs_person": HUMAN_STATES, "work.stopped": STOPPED, "work.finished_last_24h": _ENDED}
        for name, states in wanted.items():
            row = next(line for line in ACT.splitlines() if line.startswith(f"| `{name}`"))
            self.assertEqual(set(states), set(re.findall(r"`([A-Z_]{4,})`", row.split("|")[2])), name)

    def test_the_doc_names_every_field_of_the_answer(self) -> None:
        data = SCHEMA["properties"]["data"]["properties"]
        for name, spec in data.items():
            self.assertIn(f"`data.{name}", ACT, name)
            for child in spec.get("properties", {}):
                self.assertTrue(f"`data.{name}.{child}`" in ACT or f"`{child}`" in ACT or f"`data.{name}.*`" in ACT, (name, child))

    def test_no_identity_provider_model_or_vendor_name_and_no_bare_placeholder_command(self) -> None:
        for text in (IDP, ACT):
            for word in ("keycloak", "authentik", "okta", "auth0", "azure", "google", "github", "gitlab", "authelia", "zitadel", "dex", "openai", "anthropic", "claude", "gpt"):
                self.assertIsNone(re.search(r"\b" + word + r"\b", text, re.I), word)
            for argv in commands(text):
                for token in argv:
                    self.assertNotRegex(token, r"^(ID|NAME|ENDPOINT|TOKEN_ID|URL)$", argv)

    def test_every_link_resolves_to_a_file_and_a_heading(self) -> None:
        for source in ("guides/identity-provider.md", "activity-api.md"):
            text = (ROOT / "docs" / source).read_text(encoding="utf-8")
            for target in re.findall(r"\]\(([^)]+)\)", text):
                if target.startswith(("http://", "https://")):
                    continue
                file, _, anchor = target.partition("#")
                path = ((ROOT / "docs" / source).parent / file) if file else ROOT / "docs" / source
                self.assertTrue(path.is_file(), (source, target))
                if anchor:
                    self.assertIn(anchor, anchors(path), (source, target))

    def test_the_two_guides_are_linked_from_the_indexes_and_the_access_reference(self) -> None:
        for index in INDEXES:
            text = (ROOT / index).read_text(encoding="utf-8")
            self.assertIn("guides/identity-provider.md", text, index)
        for index in ("docs/README.md",):
            self.assertIn("activity-api.md", (ROOT / index).read_text(encoding="utf-8"), index)
        access = (ROOT / "docs" / "activity-api.md").read_text(encoding="utf-8")
        self.assertIn("hub:read", access)
        self.assertIn("hub-read", access)
        self.assertIn("/api/v1/activity", access)


class TokenExampleTests(CliWorld):
    def test_the_token_example_has_the_real_commands_fields_and_the_human_refusal(self) -> None:
        example = next(block for block in json_blocks(ACT) if "token" in block)
        code, out, err = self.cli("token", "issue", "--principal", "example-hub", "--kind", "automation", "--preset", "hub-read", "--expires-in", "90d", "--no-qr")
        self.assertEqual(0, code, out + err)
        real = json.loads(out)
        self.assertEqual(set(real), set(example))
        self.assertEqual((["hub:read"], "automation", None), (real["scopes"], real["principal_kind"], real["token_link"]))
        self.assertEqual((real["note"], example["scopes"]), (example["note"], ["hub:read"]))
        code, out, _err = self.cli("token", "issue", "--principal", "example-person", "--kind", "human", "--preset", "hub-read", "--expires-in", "90d", "--no-qr")
        self.assertEqual(1, code)
        self.assertIn("The hub:read scope is for an automation principal only", out)
        self.assertIn("Nothing was issued", out)
        self.assertIn("The hub:read scope is for an automation principal only", ACT)


class ErrorExampleTests(ActivityWorld):
    def test_the_error_examples_are_the_real_bodies(self) -> None:
        errors = [block for block in json_blocks(ACT) if "error" in block]
        _s, _h, unauthenticated = self.get("/api/v1/activity", "")
        _s, _h, hub = self.get("/api/v1/status", self.hub_token)
        token, _principal = self.token_principal("writer-only", "human", "task:cancel")
        _s, _h, noread = self.get("/api/v1/activity", token)
        _s, _h, invalid = self.get("/api/v1/activity?limit=1", self.hub_token)
        for body in (unauthenticated, hub, noread):
            self.assertIn(body, errors)
        self.assertEqual(HUB_ONLY_WORDS, hub["message"])
        self.assertIn(invalid["error"], ACT)
        self.assertIn(invalid["message"], ACT)

    def test_the_full_example_has_the_real_shape_and_fields(self) -> None:
        example = next(block for block in json_blocks(ACT) if "data" in block)
        _s, _h, real = self.get("/api/v1/activity", self.hub_token)
        self.assertEqual(set(real), set(example))
        self.assertEqual(set(real["data"]), set(example["data"]))
        self.assertEqual(set(real["meta"]), set(example["meta"]))
        for group in ("switches", "work", "operator"):
            self.assertEqual(set(real["data"][group]), set(example["data"][group]))


class DoctorExampleTests(DoctorSignInTests):
    def test_the_doctor_example_has_the_real_fields_and_the_text_line_has_the_real_shape(self) -> None:
        self.turn_on()
        report = self.report()
        item = self.check(report)
        documented = set(re.findall(r"^\| `([a-z_]+)` \|", IDP.split("forgecommand doctor --json", 1)[1], re.M))
        self.assertEqual(set(item["evidence"]), documented)
        self.assertEqual("not checked", item["evidence"]["discovery"])
        self.assertEqual("passes its checks", item["evidence"]["ca_file"])
        shown = re.sub(r"at [^;]+ is set up", "at id.example.test is set up", item["reason"])
        self.assertIn(shown, IDP)
        line = next(line for line in __import__("forgecommand.doctor", fromlist=["x"]).format_doctor(report).splitlines() if "sign_in.oidc" in line)
        self.assertTrue(line.startswith("[HEALTHY] sign_in.oidc: Sign-in through an identity provider at "))
        self.assertIn("Sign-in through an identity provider at id.example.test is set up;", IDP)

    def test_the_refusal_words_in_the_troubleshooting_table_are_the_real_ones(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "oidc.py").read_text(encoding="utf-8")
        sentences = [row.split("|")[1].strip() for row in IDP.splitlines() if row.startswith("| ") and not row.startswith(("| What", "| ---", "| Setting", "| Address", "| Field", "| `"))]
        quoted = [text for text in sentences if text.startswith(("The identity provider", "This sign-in", "Your account there", "ForgeCommand has no"))]
        self.assertGreaterEqual(len(quoted), 14)
        for text in quoted:
            self.assertIn(text.rstrip(".").lower(), source.lower(), text)
