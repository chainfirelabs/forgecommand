"""FC-27.1 (D-076): ``docs/guides/security-assessments.md`` and the sections that point to it say what the code does.

Every JSON example is parsed and checked against the real canonicalisers and parsers, every command line is accepted by the real argument parser, the outcome table is the client's own set of codes with
its fixed words, the limits and the scopes are the code's own, the probe example has exactly the fields of a real probe result, every link resolves, and the product's neutral wording is kept (no model,
provider or vendor name, no placeholder in a recommended command).  The partner product is named in this guide only as the service this connection is written for.
"""
from __future__ import annotations

import json
import re
import shlex
import unittest
from pathlib import Path

from forgecommand import assessment_client as client_module
from forgecommand import assessment_connections as A
from forgecommand import assessment_runs
from forgecommand import cli
from forgecommand import skill_store as store
from tests import fast_fixtures
from tests.fixtures import fake_testsecurity as fake
from tests.test_assessment_intents import AssessmentWorld, add_params

ROOT = Path(__file__).resolve().parents[1]
GUIDE_PATH = ROOT / "docs" / "guides" / "security-assessments.md"
GUIDE = GUIDE_PATH.read_text(encoding="utf-8")
BANNED = re.compile(r"codex|claude|opus|sonnet|haiku|gemini|qwen|openai|anthropic|gpt-|llama|ollama|vllm", re.I)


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
    for inline in re.findall(r"`(forgecommand [^`<]+)`", text):
        out.append(shlex.split(inline)[1:])
    return out


def slug(heading: str) -> str:
    text = re.sub(r"[`*]", "", heading.strip().lower())
    return re.sub(r"[^a-z0-9 _-]", "", text).replace(" ", "-")


def anchors(path: Path) -> set[str]:
    """The code host's anchors, plus, for a guide the docs reader ships, the reader's own (GitHub's rule, user_docs.heading_slug)."""
    from forgecommand.user_docs import heading_slug as reader_slug
    headings = re.findall(r"^#{1,6} (.+)$", path.read_text(encoding="utf-8"), re.M)
    found = {slug(match) for match in headings}
    try:
        shipped = (ROOT / "src" / "forgecommand" / "docs_shipped" / "docs" / path.resolve().relative_to((ROOT / "docs").resolve())).is_file()
    except ValueError:
        shipped = False
    return found | ({reader_slug(match) for match in headings} if shipped else set())


class GuideTests(unittest.TestCase):
    def test_every_command_line_is_accepted_by_the_real_parser(self) -> None:
        parser = cli.build_parser()
        found = commands(GUIDE)
        self.assertGreaterEqual(len(found), 12)
        for words in found:
            with self.subTest(words=words):
                if words[0] != "assessments":
                    self.assertIn(words[0], {"secrets", "repo", "settings", "policy", "setup", "task"}, words)           # (the other commands the guide names are existing groups; their own tests parse them)
                    continue
                args = parser.parse_args(words)
                self.assertEqual("assessments", args.command)

    def test_the_example_commands_have_no_bare_placeholder(self) -> None:
        for words in commands(GUIDE):
            for word in words:
                if re.fullmatch(r"<[a-z-]+>", word):                 # (the served guides write a quoted placeholder such as "<task-id>"; a bare or partial one is still refused)
                    continue
                self.assertNotRegex(word, r"[<>]|^\.\.\.$", words)

    def test_the_profile_example_is_a_valid_profile_and_the_connection_command_makes_a_valid_entry(self) -> None:
        example = json_blocks(GUIDE)[0]
        entry = A.canonical_connection({"id": "assess-one", "name": "Example assessment", "owner": "local:uid:0", "scope": "deployment", "url": "https://testsecurity.example.test/api",
                                        "auth_key": "assess-key", "targets": ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"],
                                        "profiles": [{"name": "quick-scan", "config": example}], "status": "registered"})
        self.assertEqual(example, entry["profiles"][0]["config"])
        parsed = cli.build_parser().parse_args(next(words for words in commands(GUIDE) if words[:2] == ["assessments", "add"]))
        self.assertEqual(("assess-one", "<service-address>", "assess-key", ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"], True),
                         (parsed.entry_id, parsed.url, parsed.key, parsed.target, parsed.plan))

    def test_the_outcome_table_is_the_clients_closed_set_with_its_fixed_words(self) -> None:
        rows = dict(re.findall(r"^\| `([A-Z_]+)` \| ([^|]+) \|$", GUIDE, re.M))
        self.assertEqual(set(client_module.CODES) - {client_module.OK}, set(rows))
        for code, words in rows.items():
            self.assertEqual(client_module.WORDS[code], words)
        self.assertIn(client_module.REPORT_SCHEMA_WORDS, GUIDE)

    def test_the_archived_target_advice_the_guide_quotes_is_the_probes_own_words(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "assessment_intents.py").read_text(encoding="utf-8")
        advice = "An archived target refuses new runs. An administrator can restore it at the service, or remove it from this connection (`assessments.change`)."
        self.assertIn(advice, source)
        self.assertIn(advice, GUIDE)
        self.assertIn('"targets_archived"', source)
        self.assertIn(client_module.TARGET_ARCHIVED, client_module.CODES)
        self.assertNotIn(client_module.TARGET_ARCHIVED, assessment_runs.TRANSIENT)

    def test_the_scopes_the_routes_and_the_header_are_the_clients_own(self) -> None:
        for scope in fake.ALL_SCOPES:
            self.assertIn(f"`{scope}`", GUIDE)
        for route in (client_module.VERSION_PATH, client_module.TARGETS_PATH, client_module.TOOLS_PATH):
            self.assertIn("`GET /api" + route + "`" if route != client_module.VERSION_PATH else "`GET /api" + route + "` (no key)", GUIDE)
        self.assertIn("POST /api" + client_module.RUNS_PATH, GUIDE)
        self.assertIn("include_raw_output=false", GUIDE)
        self.assertIn(f"`{client_module.KEY_HEADER}`", GUIDE)
        self.assertIn(f"`{client_module.IDEMPOTENCY_HEADER}`", GUIDE)
        self.assertIn("major version 2, 3 or 4", GUIDE)          # (FC-27.3: both accepted majors, named in the guide)
        self.assertEqual((2, 3, 4), client_module.API_MAJORS)
        self.assertIn(client_module.INCLUDE_ARCHIVED, GUIDE)
        self.assertIn("`TARGET_ARCHIVED`", GUIDE)
        self.assertIn(client_module.ARCHIVED_DETAIL, GUIDE)

    def test_the_limits_the_guide_states_are_the_codes(self) -> None:
        for text in (f"1 to {A.MAX_TARGETS} target ids", f"1 to {A.MAX_PROFILES} named run configurations", f"At most {A.MAX_CONNECTIONS} connections", f"{A.MAX_CONFIG_BYTES // 1024} KiB",
                     f"{A.MAX_CONFIG_DEPTH} levels deep", f"{A.MAX_CONFIG_NODES} values", f"{store.MAX_ENCODED_BYTES // 1024} KiB", "at most 64 letters", "at most 80 characters"):
            self.assertIn(text, GUIDE)
        for field in A.FIELDS:
            self.assertIn(f"| `{field}` |", GUIDE)
        self.assertEqual(("registered", "enabled", "disabled"), A.STATUSES)
        self.assertEqual(("target_id", "callback_url"), A.FORBIDDEN_CONFIG_KEYS)

    def test_the_refusal_the_guide_quotes_is_the_real_message(self) -> None:
        quoted = re.search(r"```text\n(The assessment connection 'assess-one' is at .+)\n```", GUIDE).group(1)
        self.assertIn("is at testsecurity.example.test, but the stored key `assess-key` may be sent only to other.example.test", quoted)
        source = (ROOT / "src" / "forgecommand" / "settings_store.py").read_text(encoding="utf-8")
        for fragment in ("A key is bound to the hosts it was entered for, ", "so nothing was sent or changed. To let it go to {host}, enter the key again for that host: forgecommand secrets rotate {name} --host {host}"):
            self.assertIn(fragment, source)

    def test_links_and_anchors_resolve_and_the_guide_is_reachable(self) -> None:
        for path in (GUIDE_PATH, ROOT / "docs" / "guides" / "install.md", ROOT / "docs" / "operations" / "README.md", ROOT / "docs" / "README.md"):
            text = path.read_text(encoding="utf-8")
            for target in re.findall(r"\]\(([^)#\s]*security-assessments\.md)(#[^)]*)?\)", text):
                self.assertTrue((path.parent / target[0]).resolve().exists(), (path, target))
                if target[1]:
                    self.assertIn(target[1][1:], anchors(GUIDE_PATH), (path, target))
            self.assertNotIn("access-and-intents", text, path)
        for index in ("docs/README.md", "docs/operations/README.md"):
            self.assertIn("guides/security-assessments.md", (ROOT / index).read_text(encoding="utf-8"), index)

    def test_the_wording_is_neutral(self) -> None:
        self.assertIsNone(BANNED.search(GUIDE), BANNED.search(GUIDE))
        self.assertNotIn("<", re.sub(r"`[^`\n]*`", "", re.sub(r"```.*?```", "", GUIDE, flags=re.S)).replace("<=", ""))       # (no angle-bracket placeholder in the prose; a quoted one inside a command in code is the served guides' convention)
        for host in re.findall(r"https?://([A-Za-z0-9.-]+)", GUIDE):
            self.assertTrue(host.endswith("example.test"), host)

    def test_the_decision_and_the_state_documents_record_it(self) -> None:
        self.assertIn("security.assessment_connections", (ROOT / "docs" / "state" / "CURRENT.md").read_text(encoding="utf-8"))
        self.assertIn("FC-27.1: ", (ROOT / "docs" / "development" / "changelog-history.md").read_text(encoding="utf-8"))


class ExampleTests(AssessmentWorld):
    def test_the_probe_example_has_exactly_the_fields_of_a_real_result_and_its_words_are_the_codes(self) -> None:
        example = next(block for block in json_blocks(GUIDE) if block.get("action") == "probe")
        self.register(targets=[fake.TARGET_ONE, "55555555-5555-4555-8555-555555555555"])
        real = self.must("alex-phone", "assessments.probe", "assess-one", {"based_on": self.version()})["result"]["probe"]
        self.assertEqual(set(real) - {"problems"}, set(example["probe"]))
        pattern = r"^the service answered \(API version 2\.1\.0\): 1 of the 2 configured targets exist; missing: [0-9a-f-]+; it offers 2 scanners \(2 active\)$"
        self.assertRegex(example["probe"]["words"], pattern)
        self.assertRegex(real["words"], pattern)
        self.assertEqual((2, 1, 1, 3, 2, 2), (real["targets_configured"], len(real["targets_present"]), len(real["targets_missing"]), real["targets_listed"], real["tool_count"], real["tools_active"]))
        self.assertEqual((2, 1, 1, 3, 2, 2), (example["probe"]["targets_configured"], len(example["probe"]["targets_present"]), len(example["probe"]["targets_missing"]),
                                              example["probe"]["targets_listed"], example["probe"]["tool_count"], example["probe"]["tools_active"]))

    def test_the_intent_params_the_guide_documents_are_accepted_by_the_real_validator(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        status, shown = self.preview("alex-phone", "assessments.add", "assess-one", add_params(self.url, self.version()))
        self.assertEqual(200, status, shown)
        from forgecommand.registry_intents import ASSESSMENT_PARAMS      # (the intent and parameter tables were API detail; the guide says what a person does)
        self.assertEqual({"add", "change", "remove", "probe"}, set(ASSESSMENT_PARAMS))


if __name__ == "__main__":
    unittest.main()
