"""FC-20.5a (D-055, ECO-D-006): the skill lint, its cached verdicts, and ``forgecommand skill validate``.

* Each of the five rules (format, executables, tools, platform, secrets) has a positive and a negative test; the front-matter reader has its edge cases (no block, an empty block, a malformed
  line, an unknown key, a block that is not at the top, oversize).
* Verdicts are cached, keyed by (what was checked, kind of agent tool, identity, version of the checks), immutable, and bounded.
* The identity of the agent tool comes from the installed program (its build and its file), and an identity that cannot be read is ``None``.
* The tool names the launch arguments are built from are named constants, and the arguments are byte for byte what they were.
* ``skill validate`` is one intent (registry rights, confirmed like a change), keeps verdicts, changes no setting and no status, and renders plain English and JSON; ``skill inspect`` shows the
  latest verdict for each agent tool; registering and changing a package or its declarations keep verdicts without ever refusing the registration.

Pure checks run on in-memory packages; the registry and command-line tests use the same real controller root, settings store and skill store as ``tests.test_skill_cli``.
The dispatch gate is tested in ``tests.test_skill_loading`` (``LintGateTests``) and the rights matrix in ``tests.test_registry_rights``.
"""
from __future__ import annotations

import ast
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import agent_tools, skill_lint
from forgecommand.adapter_builtins import CLAUDE_CODE_CLI_KIND
from forgecommand.database import Database
from forgecommand.errors import ConductorError, PolicyBlocked
from forgecommand.runtime import acp, omp, pod_only
from forgecommand.settings_store import SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore, SkillStoreRefused
from tests import fast_fixtures
from tests.test_skill_cli import SKILL_MD, TOKEN, SkillWorld

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
IDENTITY = "ab" * 32
HOST = {"os": "linux", "arch": "x86_64"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def lint(skill_md: str | bytes = SKILL_MD, *, tools: list[str] | None = None, programs: list[str] | None = None, kind: str = acp.RUNTIME_ADAPTER_ID, host: dict | None = None,
         extra: dict[str, bytes] | None = None) -> skill_lint.LintResult:
    files = {"SKILL.md": skill_md.encode() if isinstance(skill_md, str) else skill_md, **(extra or {})}
    return skill_lint.lint_package(files, declared_tools=tools or [], declared_executables=programs or [], adapter_kind=kind, host=host or HOST)


def rules_of(result: skill_lint.LintResult, severity: str = skill_lint.FAILURE) -> list[str]:
    return [item["rule"] for item in result.findings if item["severity"] == severity]


def messages_of(result: skill_lint.LintResult, rule: str) -> list[str]:
    return [item["message"] for item in result.findings if item["rule"] == rule]


# ============================================================================================== the front-matter reader
class FrontMatterTests(unittest.TestCase):
    def test_no_block_gives_nothing(self) -> None:
        self.assertEqual(({}, []), skill_lint.parse_front_matter("# A skill\n\nJust instructions.\n"))
        self.assertEqual(({}, []), skill_lint.parse_front_matter(""))

    def test_a_block_is_read_as_key_value_lines(self) -> None:
        text = "---\nname: Example skill\ndescription: \"Says hello\"\nos: linux\narch: 'x86_64'\n---\n# Body\n"
        self.assertEqual(({"name": "Example skill", "description": "Says hello", "os": "linux", "arch": "x86_64"}, []), skill_lint.parse_front_matter(text))

    def test_an_empty_block_is_allowed(self) -> None:
        self.assertEqual(({}, []), skill_lint.parse_front_matter("---\n---\n# Body\n"))

    def test_windows_line_endings_are_read(self) -> None:
        self.assertEqual(({"name": "x"}, []), skill_lint.parse_front_matter("---\r\nname: x\r\n---\r\n# Body\r\n"))

    def test_an_unknown_key_is_a_warning_not_a_failure(self) -> None:
        values, warnings = skill_lint.parse_front_matter("---\nname: x\nlicense: example\n---\n")
        self.assertEqual({"name": "x", "license": "example"}, values)
        self.assertEqual(1, len(warnings))
        self.assertIn("'license'", warnings[0])
        result = lint("---\nname: x\nlicense: example\n---\n# Body\n")
        self.assertEqual(skill_lint.VERDICT_PASS, result.verdict)
        self.assertEqual(["format"], rules_of(result, skill_lint.WARNING))

    def test_a_malformed_line_is_a_failure_that_never_repeats_the_line(self) -> None:
        for text in ("---\nname x\n---\n", "---\nname:\n---\n", "---\n: value\n---\n", "---\n- item\n---\n", "---\nname: x\n\n---\n", "---\n  name: x\n---\n", "---\n1name: x\n---\n"):
            with self.subTest(text=text), self.assertRaises(skill_lint.FrontMatterError) as caught:
                skill_lint.parse_front_matter(text)
            self.assertIn("front matter", str(caught.exception))
            self.assertNotIn("name x", str(caught.exception))
        result = lint("---\nsecret: " + TOKEN + "\nno colon here\n---\n")
        self.assertEqual(skill_lint.VERDICT_FAIL, result.verdict)
        self.assertNotIn(TOKEN, json.dumps(list(result.findings)))

    def test_a_key_given_twice_a_control_character_and_a_long_value_are_failures(self) -> None:
        for text in ("---\nname: a\nname: b\n---\n", "---\nname: a\x07b\n---\n", "---\nname: " + "x" * (skill_lint.MAX_VALUE_CHARS + 1) + "\n---\n"):
            with self.subTest(text=text[:30]), self.assertRaises(skill_lint.FrontMatterError):
                skill_lint.parse_front_matter(text)

    def test_a_block_that_is_not_closed_is_a_failure(self) -> None:
        with self.assertRaisesRegex(skill_lint.FrontMatterError, "not closed"):
            skill_lint.parse_front_matter("---\nname: x\n# Body with no closing line\n")
        self.assertEqual(skill_lint.VERDICT_FAIL, lint("---\nname: x\n# Body\n").verdict)

    def test_an_oversize_block_is_a_failure(self) -> None:
        many = "---\n" + "".join(f"key{index}: v\n" for index in range(skill_lint.MAX_FRONT_MATTER_LINES + 1)) + "---\n"
        with self.assertRaisesRegex(skill_lint.FrontMatterError, "not closed with a --- line within its first 32 lines"):
            skill_lint.parse_front_matter(many)
        wide = "---\n" + "".join(f"key{index}: {'v' * 200}\n" for index in range(25)) + "---\n"
        with self.assertRaisesRegex(skill_lint.FrontMatterError, "larger than 4096 bytes"):
            skill_lint.parse_front_matter(wide)
        exact = "---\n" + "".join(f"k{index:02d}: v\n" for index in range(skill_lint.MAX_FRONT_MATTER_LINES)) + "---\n"       # (the most lines it may have)
        self.assertEqual(skill_lint.MAX_FRONT_MATTER_LINES, len(skill_lint.parse_front_matter(exact)[0]))

    def test_a_block_that_is_not_at_the_top_is_only_a_warning_and_is_not_read(self) -> None:
        text = "# Title\n\n---\nos: windows\n---\n\nBody\n"
        values, warnings = skill_lint.parse_front_matter(text)
        self.assertEqual({}, values)
        self.assertEqual(1, len(warnings))
        self.assertIn("not at the top", warnings[0])
        result = lint(text)
        self.assertEqual(skill_lint.VERDICT_PASS, result.verdict)                  # (so its `os` was not read, and cannot fail the platform rule)
        self.assertEqual(["format"], rules_of(result, skill_lint.WARNING))
        self.assertEqual({}, skill_lint.parse_front_matter("\n---\nname: x\n---\n")[0])      # (a blank line first: still not the first lines)
        self.assertEqual(({}, []), skill_lint.parse_front_matter("# Title\n\nA ruled line:\n\n---\n\nand text.\n"))      # (an ordinary ruled line is not front matter)


# ============================================================================================== rule 1: format
class FormatRuleTests(unittest.TestCase):
    def test_a_plain_skill_md_passes_with_no_findings(self) -> None:
        result = lint()
        self.assertEqual((skill_lint.VERDICT_PASS, ()), (result.verdict, result.findings))
        self.assertTrue(result.passed)

    def test_a_package_without_skill_md_fails(self) -> None:
        result = skill_lint.lint_package({"notes.md": b"x"}, declared_tools=[], declared_executables=[], adapter_kind=acp.RUNTIME_ADAPTER_ID, host=HOST)
        self.assertEqual(skill_lint.VERDICT_FAIL, result.verdict)
        self.assertEqual(["format"], rules_of(result))
        self.assertIn("no SKILL.md", messages_of(result, "format")[0])

    def test_skill_md_that_is_not_utf8_text_fails(self) -> None:
        for data in (b"\xff\xfe\x00bad", b"text\x00more"):
            with self.subTest(data=data):
                result = lint(data)
                self.assertEqual(skill_lint.VERDICT_FAIL, result.verdict)
                self.assertIn("not UTF-8 text", messages_of(result, "format")[0])

    def test_a_valid_front_matter_block_passes_and_a_malformed_one_fails(self) -> None:
        self.assertEqual(skill_lint.VERDICT_PASS, lint("---\nname: Example\ndescription: Says hello\n---\n# Body\n").verdict)
        result = lint("---\nname Example\n---\n# Body\n")
        self.assertEqual((skill_lint.VERDICT_FAIL, ["format"]), (result.verdict, rules_of(result)))
        self.assertIn("Line 2 of the front matter is not written as `key: value`", messages_of(result, "format")[0])

    def test_a_platform_word_that_is_not_one_lowercase_word_fails(self) -> None:
        for line in ("os: Linux", "os: linux or mac", "arch: x86 64", "os: " + "a" * 41):
            with self.subTest(line=line):
                result = lint(f"---\n{line}\n---\n")
                self.assertEqual(skill_lint.VERDICT_FAIL, result.verdict)
                self.assertIn("must be one lowercase word", messages_of(result, "format")[0])

    def test_the_name_has_a_limit(self) -> None:
        self.assertEqual(skill_lint.VERDICT_PASS, lint("---\nname: " + "n" * 80 + "\n---\n").verdict)
        self.assertEqual(skill_lint.VERDICT_FAIL, lint("---\nname: " + "n" * 81 + "\n---\n").verdict)


# ============================================================================================== rule 2: executables
class ExecutablesRuleTests(unittest.TestCase):
    def test_programs_the_policy_allows_pass(self) -> None:
        for name in ("git", "python3", "env", "/usr/bin/git"):
            with self.subTest(name=name):
                self.assertEqual(skill_lint.VERDICT_PASS, lint(programs=[name]).verdict)
        self.assertEqual(skill_lint.VERDICT_PASS, lint(programs=["git", "python3", "env"]).verdict)

    def test_a_program_the_policy_does_not_allow_fails_naming_it(self) -> None:
        result = lint(programs=["git", "make", "formatter"])
        self.assertEqual((skill_lint.VERDICT_FAIL, ["executables", "executables"]), (result.verdict, rules_of(result)))
        text = " ".join(messages_of(result, "executables"))
        self.assertIn("'make'", text)
        self.assertIn("'formatter'", text)
        self.assertNotIn("'git'", text)
        self.assertIn("sandbox command policy", text)

    def test_the_mapping_is_the_policys_and_agrees_with_validate(self) -> None:
        self.assertEqual("/usr/bin/git", acp.CommandPolicy.executable_allowed("git"))
        self.assertEqual("/usr/bin/python3", acp.CommandPolicy.executable_allowed("python3"))
        self.assertEqual("/usr/bin/env", acp.CommandPolicy.executable_allowed("env"))
        self.assertEqual("/usr/bin/git", acp.CommandPolicy.executable_allowed("/usr/bin/git"))
        for name in ("make", "bash", "sh", "/usr/bin/bash", "/bin/git", "Git", "", "git ", "git;ls", None, 7):
            with self.subTest(name=name):
                self.assertIsNone(acp.CommandPolicy.executable_allowed(name))      # type: ignore[arg-type]
        with tempfile.TemporaryDirectory() as directory:
            policy = acp.CommandPolicy(worktree=Path(directory), required_checks=[], write_scope=[])
            for name in ("git", "python3", "env", "/usr/bin/git", "/usr/bin/python3", "/usr/bin/env", "make", "bash", "/usr/bin/bash", "sh", "/bin/git", "Git"):
                allowed = acp.CommandPolicy.executable_allowed(name) is not None
                try:
                    policy.validate(name, ("status", "--short") if name.endswith("git") else (), directory)
                    refused_as_program = False
                except PolicyBlocked as exc:
                    refused_as_program = "executable is not in the command allowlist" in str(exc)
                with self.subTest(name=name):
                    self.assertEqual(allowed, not refused_as_program)               # (validate refuses the program exactly when the helper does)
        self.assertEqual({"/usr/bin/git", "/usr/bin/python3", "/usr/bin/env"}, set(acp.ALLOWED_EXECUTABLES))


# ============================================================================================== rule 3: tools
class ToolsRuleTests(unittest.TestCase):
    def test_every_tool_the_agent_offers_passes(self) -> None:
        for kind, offered in skill_lint.ADAPTER_TOOLS.items():
            with self.subTest(kind=kind):
                self.assertEqual(skill_lint.VERDICT_PASS, lint(tools=list(offered), kind=kind).verdict)

    def test_a_tool_the_agent_does_not_offer_fails_naming_it_and_what_is_offered(self) -> None:
        result = lint(tools=["read", "search-text", "browser"])
        self.assertEqual((skill_lint.VERDICT_FAIL, ["tools", "tools"]), (result.verdict, rules_of(result)))
        text = " ".join(messages_of(result, "tools"))
        self.assertIn("'search-text'", text)
        self.assertIn("'browser'", text)
        self.assertNotIn("'read'", text)
        self.assertIn(", ".join(acp.ACP_AGENT_TOOLS), text)

    def test_the_tools_depend_on_the_kind_of_agent_tool(self) -> None:
        self.assertEqual(skill_lint.VERDICT_FAIL, lint(tools=["lsp"], kind=acp.RUNTIME_ADAPTER_ID).verdict)
        self.assertEqual(skill_lint.VERDICT_PASS, lint(tools=["lsp", "todo"], kind=omp.RUNTIME_ADAPTER_ID).verdict)

    def test_a_kind_the_controller_does_not_know_fails_only_when_tools_are_declared(self) -> None:
        self.assertEqual(skill_lint.VERDICT_FAIL, lint(tools=["read"], kind="example-adapter").verdict)
        self.assertEqual(skill_lint.VERDICT_PASS, lint(kind="example-adapter").verdict)

    def test_many_bad_names_are_summarised(self) -> None:
        result = lint(tools=[f"tool-{index}" for index in range(30)])
        self.assertEqual(skill_lint.SHOWN_PER_RULE + 1, len(messages_of(result, "tools")))
        self.assertIn("22 more declared tools", messages_of(result, "tools")[-1])


# ============================================================================================== rule 4: platform
class PlatformRuleTests(unittest.TestCase):
    def test_nothing_is_checked_when_nothing_is_declared(self) -> None:
        for host in (HOST, {"os": "plan9", "arch": "riscv"}, {}):
            with self.subTest(host=host):
                result = lint("---\nname: x\n---\n", host=host or {"os": "", "arch": ""})
                self.assertEqual((skill_lint.VERDICT_PASS, ()), (result.verdict, result.findings))

    def test_a_matching_platform_passes_with_a_note_saying_where_it_was_checked(self) -> None:
        result = lint("---\nos: linux\narch: x86_64\n---\n")
        self.assertEqual(skill_lint.VERDICT_PASS, result.verdict)
        self.assertEqual(["platform"], rules_of(result, skill_lint.NOTE))
        self.assertIn("(linux, x86_64)", messages_of(result, "platform")[0])

    def test_a_different_os_or_arch_fails(self) -> None:
        result = lint("---\nos: windows\n---\n")
        self.assertEqual((skill_lint.VERDICT_FAIL, ["platform"]), (result.verdict, rules_of(result)))
        (failure,) = [item["message"] for item in result.findings if item["severity"] == skill_lint.FAILURE]
        self.assertIn("operating system `windows`", failure)
        self.assertIn("runs on `linux`", failure)
        result = lint("---\narch: aarch64\n---\n")
        self.assertEqual((skill_lint.VERDICT_FAIL, ["platform"]), (result.verdict, rules_of(result)))
        self.assertIn("architecture `aarch64`", " ".join(messages_of(result, "platform")))

    def test_the_other_name_of_an_architecture_matches(self) -> None:
        self.assertEqual(skill_lint.VERDICT_PASS, lint("---\narch: amd64\n---\n", host={"os": "linux", "arch": "x86_64"}).verdict)
        self.assertEqual(skill_lint.VERDICT_PASS, lint("---\narch: arm64\n---\n", host={"os": "linux", "arch": "aarch64"}).verdict)
        self.assertEqual(skill_lint.VERDICT_FAIL, lint("---\narch: arm64\n---\n", host={"os": "linux", "arch": "x86_64"}).verdict)

    def test_the_machine_the_step_runs_on_is_the_one_checked(self) -> None:
        facts = {"os": "linux", "arch": "aarch64", "cpu_cores": 4}          # (the shape of a worker machine's facts)
        self.assertEqual(skill_lint.VERDICT_PASS, lint("---\narch: aarch64\n---\n", host=facts).verdict)
        self.assertEqual(skill_lint.VERDICT_FAIL, lint("---\narch: x86_64\n---\n", host=facts).verdict)

    def test_a_host_that_cannot_be_read_fails_a_declared_platform(self) -> None:
        self.assertEqual(skill_lint.VERDICT_FAIL, lint("---\nos: linux\n---\n", host={"os": "", "arch": ""}).verdict)

    def test_the_default_host_is_this_machine(self) -> None:
        facts = skill_lint.host_facts()
        self.assertEqual({"os", "arch"}, set(facts))
        self.assertTrue(all(isinstance(value, str) and value for value in facts.values()))
        files = {"SKILL.md": f"---\nos: {facts['os']}\narch: {facts['arch']}\n---\n".encode()}
        self.assertEqual(skill_lint.VERDICT_PASS, skill_lint.lint_package(files, declared_tools=[], declared_executables=[], adapter_kind=acp.RUNTIME_ADAPTER_ID).verdict)
        with patch.object(skill_lint.platform, "system", lambda: "Darwin"), patch.object(skill_lint.platform, "machine", lambda: "arm64"):
            self.assertEqual({"os": "darwin", "arch": "aarch64"}, skill_lint.host_facts())


# ============================================================================================== rule 5: secrets
class SecretsRuleTests(unittest.TestCase):
    def test_a_package_without_a_secret_passes(self) -> None:
        self.assertEqual(skill_lint.VERDICT_PASS, lint(extra={"notes/usage.md": b"Use it politely.\n", "scripts/helper.txt": b"echo hello\n"}).verdict)

    def test_a_secret_in_any_file_fails_naming_the_file_and_line_but_never_the_secret(self) -> None:
        for path, data in (("SKILL.md", f"# Skill\n\nuse {TOKEN} to sign in\n"), ("notes/usage.md", "line one\n-----BEGIN PRIVATE KEY-----\n"), ("deep/er/file.txt", f"x = {TOKEN}\n")):
            with self.subTest(path=path):
                extra = {} if path == "SKILL.md" else {path: data.encode()}
                result = lint(data if path == "SKILL.md" else SKILL_MD, extra=extra)
                self.assertEqual((skill_lint.VERDICT_FAIL, ["secrets"]), (result.verdict, rules_of(result)))
                (finding,) = [item for item in result.findings if item["rule"] == "secrets"]
                self.assertEqual(path, finding["file"])
                self.assertRegex(finding["message"], r"line \d")
                self.assertNotIn(TOKEN, json.dumps(list(result.findings)))
                self.assertNotIn("BEGIN PRIVATE KEY", json.dumps(list(result.findings)))

    def test_every_file_is_scanned_again_whatever_the_store_accepted(self) -> None:
        result = lint(extra={f"notes/file-{index}.md": f"a = {TOKEN}\n".encode() for index in range(3)})
        self.assertEqual(3, len(messages_of(result, "secrets")))


# ============================================================================================== the whole
class LintShapeTests(unittest.TestCase):
    def test_linter_version_is_a_constant_and_the_rules_are_the_five(self) -> None:
        self.assertEqual(2, skill_lint.LINTER_VERSION)          # (FC-23.2: the checks judge what the agent tool receives from its format adapter)
        self.assertEqual(("format", "executables", "tools", "platform", "secrets"), skill_lint.RULES)

    def test_lint_is_deterministic_and_pure(self) -> None:
        files = {"SKILL.md": b"---\nos: linux\nfoo: bar\n---\n# x\n", "notes.md": b"y"}
        first = skill_lint.lint_package(files, declared_tools=["a", "read"], declared_executables=["make"], adapter_kind=acp.RUNTIME_ADAPTER_ID, host=HOST)
        second = skill_lint.lint_package(dict(reversed(list(files.items()))), declared_tools=["a", "read"], declared_executables=["make"], adapter_kind=acp.RUNTIME_ADAPTER_ID, host=HOST)
        self.assertEqual(first, second)
        self.assertEqual(files, {"SKILL.md": b"---\nos: linux\nfoo: bar\n---\n# x\n", "notes.md": b"y"})

    def test_warnings_and_notes_never_fail_a_skill_and_failures_come_first(self) -> None:
        result = lint("---\nfoo: bar\nos: linux\n---\n", tools=["nope"])
        self.assertEqual(skill_lint.VERDICT_FAIL, result.verdict)
        order = [item["severity"] for item in result.findings]
        self.assertEqual(sorted(order, key=[skill_lint.FAILURE, skill_lint.WARNING, skill_lint.NOTE].index), order)

    def test_findings_are_bounded_in_number_size_and_message_length(self) -> None:
        result = lint(extra={f"notes/file-{index:02d}.md": f"a = {TOKEN}\n".encode() for index in range(60)})
        self.assertLessEqual(len(result.findings), skill_lint.MAX_FINDINGS + 1)
        self.assertLessEqual(len(json.dumps(list(result.findings))), skill_lint.MAX_FINDINGS_BYTES)
        self.assertEqual(skill_lint.VERDICT_FAIL, result.verdict)                 # (a verdict never depends on how many findings are shown)
        self.assertIn("more findings are not shown", result.findings[-1]["message"])
        long = skill_lint.bounded_findings([{"rule": "format", "severity": "failure", "message": "m" * 300, "file": "f"} for _ in range(100)])
        self.assertLessEqual(len(json.dumps(long)), skill_lint.MAX_FINDINGS_BYTES)
        self.assertTrue(all(len(item["message"]) <= skill_lint.MAX_MESSAGE_CHARS for item in skill_lint.bounded_findings([skill_lint._finding("format", "failure", "x" * 900)])))

    def test_the_subject_names_the_adapter_its_output_and_what_is_declared_for_it(self) -> None:
        base = skill_lint.subject_digest("identity", 1, IDENTITY, ["read"], ["git"])
        self.assertRegex(base, r"^[0-9a-f]{64}$")
        self.assertEqual(base, skill_lint.subject_digest("identity", 1, IDENTITY, ["read"], ["git"]))
        self.assertEqual(skill_lint.subject_digest("identity", 1, IDENTITY, ["read", "edit"], ["git", "env"]), skill_lint.subject_digest("identity", 1, IDENTITY, ["edit", "read"], ["env", "git"]))      # (order is not a difference)
        for other in (skill_lint.subject_digest("identity", 1, "cd" * 32, ["read"], ["git"]), skill_lint.subject_digest("identity", 2, IDENTITY, ["read"], ["git"]),
                      skill_lint.subject_digest("other", 1, IDENTITY, ["read"], ["git"]), skill_lint.subject_digest("identity", 1, IDENTITY, ["edit"], ["git"]),
                      skill_lint.subject_digest("identity", 1, IDENTITY, ["read"], ["env"]), skill_lint.subject_digest("identity", 1, IDENTITY, [], ["git"])):
            self.assertNotEqual(base, other)

    def test_the_module_names_no_model_vendor_or_workstation(self) -> None:
        text = (SOURCE / "skill_lint.py").read_text(encoding="utf-8").lower()
        for word in ("codex", "claude", "opus", "sonnet", "haiku", "gemini", "qwen", "openai", "anthropic", "workstation", "example-family"):
            self.assertNotIn(word, text)

    def test_the_lint_starts_nothing_and_reaches_nothing(self) -> None:
        tree = ast.parse((SOURCE / "skill_lint.py").read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module and node.level == 0}
        self.assertEqual(set(), imported & {"subprocess", "socket", "urllib", "http", "requests", "ssl"})


# ============================================================================================== the tool-name constants
class ToolConstantTests(unittest.TestCase):
    """The launch arguments are built from named constants, and are byte for byte what they were."""

    def test_the_constants_join_to_the_exact_text_the_launch_arguments_had(self) -> None:
        self.assertEqual("read,grep,glob,edit,write,bash", ",".join(acp.ACP_AGENT_TOOLS))
        self.assertEqual("read,grep,glob,edit,write,bash,lsp,todo", ",".join(omp.OMP_AGENT_TOOLS))
        self.assertEqual("read,grep,glob,edit,write,bash", ",".join(pod_only.POD_ONLY_AGENT_TOOLS))
        self.assertEqual("", ",".join(agent_tools.TOOLLESS_AGENT_TOOLS))
        self.assertIs(acp.ACP_AGENT_TOOLS, pod_only.POD_ONLY_AGENT_TOOLS)

    def test_no_launch_module_spells_the_tool_list_any_more(self) -> None:
        for name in ("runtime/acp.py", "runtime/omp.py", "runtime/pod_only.py", "agent_tools.py"):
            tree = ast.parse((SOURCE / name).read_text(encoding="utf-8"))
            literals = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
            with self.subTest(module=name):
                self.assertEqual([], [text for text in literals if text.startswith("read,grep") or text == "read,grep,glob,edit,write,bash"])

    def test_the_agent_command_line_tool_is_still_given_an_empty_tool_list(self) -> None:
        argv = agent_tools.tool_argv(agent_tools.ToolSpec(kind=CLAUDE_CODE_CLI_KIND, model="example-model"), "/usr/bin/example-program", directory="/tmp/example")
        self.assertEqual("", argv[argv.index("--tools") + 1])
        self.assertEqual(["--tools", "", "--no-session-persistence"], argv[argv.index("--tools"):argv.index("--tools") + 3])

    def test_the_adapters_the_lint_knows_are_the_two_local_runtimes(self) -> None:
        self.assertEqual({"omp-acp": acp.ACP_AGENT_TOOLS, "pane-omp": omp.OMP_AGENT_TOOLS}, dict(skill_lint.ADAPTER_TOOLS))
        for transport, kind in (("acp", acp.RUNTIME_ADAPTER_ID), ("herdr-tui", omp.RUNTIME_ADAPTER_ID)):
            settings = type("S", (), {"omp_execution_transport": transport})()
            self.assertEqual(kind, skill_lint.step_adapter_kind(settings))


# ============================================================================================== the identity of the agent tool
class IdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.program = Path(self.temp.name) / "agent-program"
        self.program.write_bytes(b"#!/bin/sh\necho example-agent/1.0.0\n")
        self.settings = type("S", (), {"omp_executable": str(self.program), "omp_execution_transport": "acp"})()
        self.build = "example-agent/1.0.0"
        self.inspector = lambda path: self.build

    def identity(self, kind: str = acp.RUNTIME_ADAPTER_ID, inspector=None):
        return skill_lint.adapter_identity(self.settings, kind, version_inspector=inspector or self.inspector)

    def test_it_is_a_stable_digest_of_the_kind_the_build_and_the_file(self) -> None:
        first = self.identity()
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertEqual(first, self.identity())

    def test_a_new_build_a_changed_file_or_another_kind_is_a_new_identity(self) -> None:
        first = self.identity()
        self.build = "example-agent/1.0.1"
        second = self.identity()
        self.assertNotEqual(first, second)
        self.program.write_bytes(b"#!/bin/sh\necho changed\n")
        third = self.identity()
        self.assertNotIn(third, {first, second})
        self.assertNotEqual(third, self.identity(omp.RUNTIME_ADAPTER_ID))

    def test_it_is_none_when_it_cannot_be_established(self) -> None:
        def refuses(path):
            raise PolicyBlocked("ACP could not attest the installed OMP version")
        self.assertIsNone(self.identity(inspector=refuses))
        self.assertIsNone(self.identity(inspector=lambda path: ""))
        self.assertIsNone(self.identity(inspector=lambda path: None))      # type: ignore[arg-type, return-value]
        self.assertIsNone(self.identity("example-adapter"))                   # (a kind the controller does not know)
        self.settings.omp_executable = str(Path(self.temp.name) / "missing")
        self.assertIsNone(self.identity())
        self.settings.omp_executable = self.temp.name                         # (a folder)
        self.assertIsNone(self.identity())
        self.program.write_bytes(b"")
        self.settings.omp_executable = str(self.program)
        self.assertIsNone(self.identity())                                    # (an empty file)
        self.assertIsNone(skill_lint.adapter_identity(object(), acp.RUNTIME_ADAPTER_ID, version_inspector=self.inspector))      # (settings with no program)

    def test_the_real_derivation_runs_the_programs_own_version_report(self) -> None:
        self.program.chmod(0o755)
        identity = skill_lint.adapter_identity(self.settings, acp.RUNTIME_ADAPTER_ID)
        self.assertRegex(identity or "", r"^[0-9a-f]{64}$")
        self.assertEqual(identity, skill_lint.adapter_identity(self.settings, acp.RUNTIME_ADAPTER_ID, version_inspector=lambda path: "example-agent/1.0.0"))

    def test_configured_adapters_lists_the_kind_this_controller_runs_with_its_identity(self) -> None:
        self.assertEqual([(acp.RUNTIME_ADAPTER_ID, self.identity())], skill_lint.configured_adapters(self.settings, version_inspector=self.inspector))
        self.settings.omp_execution_transport = "herdr-tui"
        self.assertEqual([(omp.RUNTIME_ADAPTER_ID, self.identity(omp.RUNTIME_ADAPTER_ID))], skill_lint.configured_adapters(self.settings, version_inspector=self.inspector))
        self.assertEqual([], skill_lint.configured_adapters(self.settings, version_inspector=lambda path: ""))


# ============================================================================================== the cached verdicts
class VerdictStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Database(Path(self.temp.name) / "controller.sqlite3")
        self.db.migrate()
        self.store = SkillStore(Path(self.temp.name) / "runtime")
        self.digest = self.store.add_package({"SKILL.md": SKILL_MD})
        self.verdicts = skill_lint.SkillVerdicts(self.db)
        self.entry = {"digest": self.digest, "declared_tools": [], "declared_executables": []}
        self.reads = 0
        real = self.store.read_package

        def counted(digest):
            self.reads += 1
            return real(digest)
        self.store.read_package = counted      # type: ignore[method-assign]

    def test_a_package_is_checked_once_and_then_the_kept_verdict_is_used(self) -> None:
        kept, worked_out = self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="alex", host=HOST)
        self.assertTrue(worked_out)
        self.assertEqual((skill_lint.VERDICT_PASS, [], skill_lint.LINTER_VERSION, "alex", False),
                         (kept["verdict"], kept["findings"], kept["linter_version"], kept["created_by"], kept["stale"]))
        again, worked_out = self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="someone-else", host=HOST)
        self.assertFalse(worked_out)
        self.assertEqual(kept, again)
        self.assertEqual(2, self.reads)                                          # (the package is read each time to find what its adapter makes of it, but it is not checked again)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM skill_lint_verdicts")[0][0])

    def test_a_new_identity_a_new_package_new_declarations_or_a_new_version_each_check_again(self) -> None:
        self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")
        self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, "cd" * 32, actor="a")                                   # another program
        self.verdicts.lint(self.store, self.entry, omp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")                                    # another kind
        self.verdicts.lint(self.store, {**self.entry, "declared_tools": ["read"]}, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")   # other declarations
        other = self.store.add_package({"SKILL.md": SKILL_MD + "More.\n"})
        self.verdicts.lint(self.store, {**self.entry, "digest": other}, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")             # another package
        with patch.object(skill_lint, "LINTER_VERSION", 3):
            kept, worked_out = self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")           # other checks
            self.assertTrue(worked_out)
            self.assertEqual(3, kept["linter_version"])
        self.assertEqual(6, self.reads)
        self.assertEqual(6, self.db.query("SELECT COUNT(*) FROM skill_lint_verdicts")[0][0])

    def test_a_failing_verdict_is_kept_too_and_says_why(self) -> None:
        kept, _ = self.verdicts.lint(self.store, {**self.entry, "declared_executables": ["make"]}, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")
        self.assertEqual(skill_lint.VERDICT_FAIL, kept["verdict"])
        self.assertIn("'make'", skill_lint.failure_words(kept))
        self.assertEqual(skill_lint.VERDICT_FAIL, self.verdicts.find(skill_lint.entry_subject({**self.entry, "declared_executables": ["make"]}, acp.RUNTIME_ADAPTER_ID, self.store), acp.RUNTIME_ADAPTER_ID, IDENTITY)["verdict"])

    def test_a_missing_package_is_a_refusal_and_keeps_nothing(self) -> None:
        with self.assertRaises(SkillStoreRefused):
            self.verdicts.lint(self.store, {**self.entry, "digest": "ee" * 32}, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM skill_lint_verdicts")[0][0])

    def test_recording_the_same_key_again_keeps_the_first_and_never_changes_a_row(self) -> None:
        subject = skill_lint.entry_subject(self.entry, acp.RUNTIME_ADAPTER_ID, self.store)
        first = self.verdicts.record(subject, "example-adapter", IDENTITY, skill_lint.LintResult("PASS", ()), actor="a")
        second = self.verdicts.record(subject, "example-adapter", IDENTITY, skill_lint.LintResult("FAIL", ({"rule": "format", "severity": "failure", "message": "x"},)), actor="b")
        self.assertEqual(first, second)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM skill_lint_verdicts")[0][0])

    def test_the_latest_verdict_for_each_agent_tool_newest_first_and_old_ones_are_marked_stale(self) -> None:
        subject = skill_lint.entry_subject(self.entry, acp.RUNTIME_ADAPTER_ID, self.store)
        self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")
        self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, "cd" * 32, actor="a")
        self.assertEqual([("cd" * 32, False), (IDENTITY, False)], [(item["adapter_identity"], item["stale"]) for item in self.verdicts.latest(subject)])
        with patch.object(skill_lint, "LINTER_VERSION", 3):
            self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")
            latest = self.verdicts.latest(subject)
            self.assertEqual([(IDENTITY, 3, False), ("cd" * 32, 2, True)], [(item["adapter_identity"], item["linter_version"], item["stale"]) for item in latest])
        self.assertEqual([(IDENTITY, 3, True), ("cd" * 32, 2, False)], [(item["adapter_identity"], item["linter_version"], item["stale"]) for item in self.verdicts.latest(subject)])
        self.assertEqual([], self.verdicts.latest("ff" * 32))

    def test_nothing_is_written_to_settings_or_the_registry(self) -> None:
        before = SettingsStore(self.db).current().version
        self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")
        self.assertEqual(before, SettingsStore(self.db).current().version)
        self.assertEqual([], self.db.query("SELECT * FROM audit_events WHERE event_type LIKE 'SETTINGS%'"))

    def test_a_row_cannot_be_changed(self) -> None:
        self.verdicts.lint(self.store, self.entry, acp.RUNTIME_ADAPTER_ID, IDENTITY, actor="a")
        with self.assertRaisesRegex(Exception, "immutable ledger row"):
            with self.db.transaction() as connection:
                connection.execute("UPDATE skill_lint_verdicts SET verdict='FAIL'")


# ============================================================================================== registering and changing: verdicts are kept, and never refuse a registration
class RegistrationWorld(SkillWorld):
    def setUp(self) -> None:
        super().setUp()
        self.identity: str | None = IDENTITY
        patcher = patch.object(skill_lint, "adapter_identity", lambda settings, kind, **_: self.identity)
        patcher.start()
        self.addCleanup(patcher.stop)

    def rows(self) -> list[dict]:
        return [dict(row) for row in self.db.query("SELECT * FROM skill_lint_verdicts ORDER BY sequence_id")]

    def status_of(self, entry_id: str = "example-skill") -> str:
        return [item for item in self.record().skills if item["id"] == entry_id][0]["status"]


class RegistrationTests(RegistrationWorld):
    def test_adding_a_skill_keeps_a_verdict_for_each_configured_agent_tool_and_shows_it(self) -> None:
        result = self.add_skill()
        self.assertEqual("CHANGED", result["status"])
        (row,) = self.rows()
        self.assertEqual(("PASS", IDENTITY, skill_lint.LINTER_VERSION), (row["verdict"], row["adapter_identity"], row["linter_version"]))
        self.assertTrue(row["created_by"].startswith("local:uid:"))
        self.assertEqual([{"adapter_kind": row["adapter_kind"], "adapter_identity": IDENTITY, "verdict": "PASS", "findings": [], "linter_version": skill_lint.LINTER_VERSION, "checked_now": True}], result["lint"])
        self.assertEqual("registered", self.status_of())

    def test_a_failing_check_never_refuses_or_undoes_the_registration_and_says_what_to_fix(self) -> None:
        result = self.add_skill("example-skill", "Example", "--executable", "make", "--tool", "search-text")
        self.assertEqual("CHANGED", result["status"])
        self.assertEqual(1, len(self.record().skills))
        self.assertEqual("registered", self.status_of())                         # the lint never changes the status; `validated` stays unused
        (row,) = self.rows()
        self.assertEqual("FAIL", row["verdict"])
        notes = " ".join(result["notes"])
        self.assertIn("did not pass its checks for the agent tool", notes)
        self.assertIn("forgecommand skill validate example-skill", notes)
        plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        self.assertIn("did not pass its checks", plain)
        self.assertIn("Problem: The skill declares the program 'make'", plain)

    def test_an_agent_program_that_cannot_be_identified_registers_the_skill_with_no_verdict(self) -> None:
        self.identity = None
        result = self.add_skill()
        self.assertEqual("CHANGED", result["status"])
        self.assertNotIn("lint", result)
        self.assertEqual([], self.rows())
        plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        self.assertIn("Checks: not checked yet", plain)

    def test_a_change_of_package_or_declarations_checks_again_and_anything_else_does_not(self) -> None:
        self.add_skill()
        self.assertEqual(1, len(self.rows()))
        for args, expected in ((("skill", "edit", "example-skill", "--name", "Renamed"), 1), (("skill", "edit", "example-skill", "--version", "2.0"), 1),
                               (("skill", "enable", "example-skill"), 1), (("skill", "disable", "example-skill"), 1),
                               (("skill", "edit", "example-skill", "--tool", "read"), 2), (("skill", "edit", "example-skill", "--executable", "git"), 3),
                               (("skill", "edit", "example-skill", "--package", str(self.package("other", {"SKILL.md": SKILL_MD + "Changed.\n"}))), 4)):
            with self.subTest(args=args):
                self.apply(*args)
                self.assertEqual(expected, len(self.rows()))
        self.assertEqual(["PASS"] * 4, [row["verdict"] for row in self.rows()])

    def test_changing_back_to_what_was_checked_uses_the_kept_verdict(self) -> None:
        self.add_skill()
        self.apply("skill", "edit", "example-skill", "--tool", "read")
        self.apply("skill", "edit", "example-skill", "--tool", "none")           # (the declarations are what they were when the first verdict was kept)
        self.assertEqual(2, len(self.rows()))

    def test_assigning_and_removing_never_check_anything(self) -> None:
        self.add_skill()
        self.apply("skill", "assign", "example-skill", "--to", "deployment")
        self.apply("skill", "unassign", "example-skill", "--to", "deployment")
        self.apply("skill", "remove", "example-skill")
        self.assertEqual(1, len(self.rows()))


# ============================================================================================== skill inspect
class InspectTests(RegistrationWorld):
    def test_inspect_shows_the_latest_verdict_for_each_agent_tool(self) -> None:
        self.add_skill()
        checks = json.loads(self.cli("skill", "inspect", "example-skill")[1])["checks"]
        self.assertEqual((True, skill_lint.LINTER_VERSION), (checks["ok"], checks["linter_version"]))
        (verdict,) = checks["verdicts"]
        self.assertEqual(("PASS", IDENTITY, False), (verdict["verdict"], verdict["adapter_identity"], verdict["stale"]))
        plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        self.assertIn("Checks (the latest for each agent tool):", plain)
        self.assertIn(f"identity {IDENTITY[:12]}): passed its checks", plain)
        self.assertIn("forgecommand skill validate example-skill --plan", plain)

    def test_a_second_agent_program_adds_a_second_verdict_and_a_new_version_of_the_checks_marks_the_old_stale(self) -> None:
        self.add_skill()
        self.identity = "cd" * 32
        self.apply("skill", "validate", "example-skill")
        with patch.object(skill_lint, "LINTER_VERSION", 3):
            checks = json.loads(self.cli("skill", "inspect", "example-skill")[1])["checks"]
            plain = self.cli("skill", "inspect", "example-skill", json_output=False)[1]
        # (validate checks each kind of agent tool the skill can reach: the kind the skill was registered under and the other one; every verdict was made by version 2, and the checks are now version 3)
        self.assertEqual(sorted([(acp.RUNTIME_ADAPTER_ID, "cd" * 32, True), (acp.RUNTIME_ADAPTER_ID, IDENTITY, True), (omp.RUNTIME_ADAPTER_ID, "cd" * 32, True)]),
                         sorted((item["adapter_kind"], item["adapter_identity"], item["stale"]) for item in checks["verdicts"]))
        self.assertIn("made by an older version of the checks", plain)

    def test_inspect_before_any_check_says_so(self) -> None:
        self.identity = None
        self.add_skill()
        checks = json.loads(self.cli("skill", "inspect", "example-skill")[1])["checks"]
        self.assertEqual([], checks["verdicts"])

    def test_reading_never_writes_a_verdict(self) -> None:
        self.add_skill()
        before = (len(self.rows()), self.version(), len(self.intents()))
        for _ in range(2):
            self.assertEqual(0, self.cli("skill", "inspect", "example-skill")[0])
        self.assertEqual(before, (len(self.rows()), self.version(), len(self.intents())))


# ============================================================================================== skill validate
class ValidateTests(RegistrationWorld):
    def test_validate_checks_the_package_keeps_the_verdict_and_changes_nothing_else(self) -> None:
        self.identity = None
        self.add_skill()
        self.identity = IDENTITY
        before = (self.version(), self.record().skills, len(self.rows()))
        result = self.apply("skill", "validate", "example-skill")
        self.assertEqual(("CHECKED", "validate", "example-skill"), (result["status"], result["action"], result["id"]))
        self.assertEqual(sorted([omp.RUNTIME_ADAPTER_ID, acp.RUNTIME_ADAPTER_ID]), [item["adapter_kind"] for item in result["verdicts"]])      # (a skill that names no kind is checked for every kind of agent tool)
        for verdict in result["verdicts"]:
            self.assertEqual(("PASS", IDENTITY, True, skill_lint.LINTER_VERSION), (verdict["verdict"], verdict["adapter_identity"], verdict["checked_now"], result["linter_version"]))
        self.assertEqual((before[0], before[1], 2), (self.version(), self.record().skills, len(self.rows())))      # no setting, no status, one verdict for each kind
        self.assertEqual("registered", self.status_of())

    def test_a_second_validate_uses_the_kept_verdict(self) -> None:
        self.add_skill()
        first = self.apply("skill", "validate", "example-skill")
        self.assertEqual({acp.RUNTIME_ADAPTER_ID: False, omp.RUNTIME_ADAPTER_ID: True}, {item["adapter_kind"]: item["checked_now"] for item in first["verdicts"]})      # (registration kept the configured kind's verdict)
        again = self.apply("skill", "validate", "example-skill")
        self.assertEqual([False, False], [item["checked_now"] for item in again["verdicts"]])
        self.assertEqual(2, len(self.rows()))

    def test_validate_lists_each_finding_in_plain_english_and_json(self) -> None:
        self.add_skill("example-skill", "Example", "--executable", "make", "--tool", "search-text", "--tool", "read")
        digest = self.plan("skill", "validate", "example-skill")
        code, out, err = self.cli("skill", "validate", "example-skill", "--confirm", digest, json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Checked the skill example-skill", out)
        self.assertIn("did not pass its checks", out)
        self.assertIn("Problem: The skill declares the program 'make'", out)
        self.assertIn("Problem: The skill declares the tool 'search-text'", out)
        self.assertIn("What to do next:", out)
        self.assertIn("forgecommand skill edit example-skill --package", out)
        self.assertNotIn("{", out)
        code, out, _err = self.cli("skill", "validate", "example-skill", "--confirm", digest)
        self.assertEqual("CHECKED", json.loads(out)["status"])
        self.assertEqual("FAIL", json.loads(out)["verdicts"][0]["verdict"])

    def test_a_passing_check_suggests_the_next_step_and_does_not_enable_anything(self) -> None:
        self.add_skill()
        digest = self.plan("skill", "validate", "example-skill")
        out = self.cli("skill", "validate", "example-skill", "--confirm", digest, json_output=False)[1]
        self.assertIn("passed its checks", out)
        self.assertIn("forgecommand skill enable example-skill --plan", out)
        self.assertEqual("registered", self.status_of())

    def test_the_plan_shows_the_agent_tool_writes_nothing_and_prints_the_digest(self) -> None:
        self.add_skill()
        before = (self.version(), len(self.intents()), len(self.rows()))
        code, out, err = self.cli("skill", "validate", "example-skill", "--plan")
        self.assertEqual(4, code, out + err)
        plan = json.loads(out)
        self.assertEqual("PLAN", plan["status"])
        self.assertRegex(plan["precondition_digest"], r"^[0-9a-f]{64}$")
        text = " ".join(plan["lines"])
        self.assertIn("Check the skill `example-skill`", text)
        self.assertIn(f"identity {IDENTITY[:12]}", text)
        self.assertIn("no setting or status changes", text)
        self.assertEqual(before, (self.version(), len(self.intents()), len(self.rows())))
        plain = self.cli("skill", "validate", "example-skill", "--plan", json_output=False)[1]
        self.assertIn("Plan: Check the skill example-skill", plain)
        self.assertIn("--confirm", plain)

    def test_without_a_terminal_and_without_a_digest_it_is_refused_and_nothing_changes(self) -> None:
        self.add_skill()
        before = (self.version(), len(self.intents()), len(self.rows()))
        code, out, _err = self.cli("skill", "validate", "example-skill")
        self.assertEqual(1, code)
        self.assertEqual("SKILL_NEEDS_TERMINAL", json.loads(out)["error"]["code"])
        self.assertEqual(before, (self.version(), len(self.intents()), len(self.rows())))

    def test_at_a_terminal_it_asks_and_answering_no_keeps_nothing(self) -> None:
        self.identity = None
        self.add_skill()
        self.identity = IDENTITY
        code, out, _err = self.cli("skill", "validate", "example-skill", answers=["n"], terminal=True)
        self.assertEqual((0, "DECLINED"), (code, json.loads(out)["status"]))
        self.assertEqual([], self.rows())
        code, out, err = self.cli("skill", "validate", "example-skill", answers=["y"], terminal=True)
        self.assertEqual((0, "CHECKED"), (code, json.loads(out)["status"]))
        self.assertIn("Check the skill example-skill", err)
        self.assertEqual(2, len(self.rows()))

    def test_a_stale_digest_or_a_digest_from_another_command_is_refused(self) -> None:
        self.add_skill()
        self.add_skill("other-skill", "Other")
        stale = self.plan("skill", "validate", "example-skill")
        self.apply("skill", "enable", "other-skill")                                  # the registry moved between the plan and the apply
        code, out, _err = self.cli("skill", "validate", "example-skill", "--confirm", stale)
        self.assertEqual("SKILL_PLAN_STALE", json.loads(out)["error"]["code"])
        elsewhere = self.plan("skill", "validate", "other-skill")
        code, out, _err = self.cli("skill", "validate", "example-skill", "--confirm", elsewhere)
        self.assertEqual("SKILL_PLAN_STALE", json.loads(out)["error"]["code"])
        code, out, _err = self.cli("skill", "remove", "example-skill", "--confirm", self.plan("skill", "validate", "example-skill"))
        self.assertEqual("SKILL_PLAN_STALE", json.loads(out)["error"]["code"])
        self.assertEqual(1, len(self.rows()))                                         # (the two registrations hold the same package, so one verdict covers both; validate kept none)

    def test_an_unknown_skill_and_a_malformed_id_are_refused(self) -> None:
        code, out, _err = self.cli("skill", "validate", "nope", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no skill called 'nope'", out)
        code, out, _err = self.cli("skill", "validate", "Bad Id", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("is not allowed", out)

    def test_with_no_agent_tool_to_check_against_it_says_so_and_keeps_nothing(self) -> None:
        self.identity = None
        self.add_skill()
        code, out, _err = self.cli("skill", "validate", "example-skill", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Nothing can be checked yet", out)
        self.assertIn("forgecommand doctor", out)
        self.assertEqual([], self.rows())

    def test_a_package_that_is_gone_is_refused_in_words(self) -> None:
        self.add_skill()
        for item in (Path(self.controller.settings.runtime_dir) / "skills").iterdir():
            item.unlink()
        code, out, _err = self.cli("skill", "validate", "example-skill", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("stored package is missing or damaged", out)

    def test_validate_is_one_logged_intent_with_audit_rows_and_the_result_is_logged(self) -> None:
        self.add_skill()
        before = len(self.intents())
        self.apply("skill", "validate", "example-skill")
        rows = self.intents()
        self.assertEqual(before + 1, len(rows))
        row = rows[-1]
        self.assertEqual(("skills.validate", "example-skill", "SUCCEEDED"), (row["intent_type"], row["target"], row["outcome"]))
        events = {event["event_type"] for event in self.db.query("SELECT event_type FROM audit_events WHERE intent_id=?", (row["intent_id"],))}
        self.assertLessEqual({"INTENT_ACCEPTED", "INTENT_COMPLETED"}, events)
        directory = Path(self.controller.settings.runtime_dir) / "logs" / "cli"
        logged = [json.loads(line) for path in sorted(directory.glob("cli-*.jsonl")) for line in path.read_text().splitlines()]
        last = [entry for entry in logged if entry["command"] == ["skill", "validate"]][-1]
        self.assertEqual("CHECKED", last["results"][0]["result"]["status"])

    def test_validate_never_sets_the_status_validated(self) -> None:
        self.add_skill()
        self.apply("skill", "validate", "example-skill")
        self.assertEqual("registered", self.status_of())
        self.apply("skill", "enable", "example-skill")
        self.apply("skill", "validate", "example-skill")
        self.assertEqual("enabled", self.status_of())
        self.assertNotIn("validated", {item["status"] for item in self.record().skills})

    def test_the_command_line_has_the_validate_command_and_names_it_in_its_help(self) -> None:
        import argparse
        from forgecommand import skill_cli
        parser = argparse.ArgumentParser(prog="forgecommand")
        skill_cli.add_parser(parser.add_subparsers(dest="command"))
        arguments = parser.parse_args(["skill", "validate", "example-skill", "--plan"])
        self.assertEqual(("validate", "example-skill", True), (arguments.skill_command, arguments.entry_id, arguments.plan))
        self.assertIn("validate", parser._subparsers._group_actions[0].choices["skill"].format_help())


# ============================================================================================== the intent
class IntentShapeTests(RegistrationWorld):
    def test_skills_validate_is_a_registry_level_human_only_intent_in_the_one_access_table(self) -> None:
        from forgecommand import request_authority
        self.assertEqual(("registry", None), request_authority.INTENT_ACCESS["skills.validate"])
        spec = self.service.specs["skills.validate"]
        self.assertTrue(spec.human_only and not spec.admin)
        self.assertEqual("work:submit", spec.scope)
        self.assertNotIn("mcp.validate", self.service.specs)
        self.assertNotIn("mcp.validate", request_authority.INTENT_ACCESS)

    def test_a_parameter_other_than_based_on_is_refused(self) -> None:
        from forgecommand.intents import IntentInvalid, local_principal
        self.add_skill()
        for params in ({"name": "x"}, {"status": "validated"}, {"digest": "a" * 64}):
            with self.subTest(params=params), self.assertRaises(IntentInvalid):
                self.service.preview(local_principal(self.state_dir), "skills.validate", "example-skill", {"based_on": self.version(), **params})

    def test_a_check_for_a_skill_that_is_not_there_is_refused(self) -> None:
        from forgecommand.intents import IntentInvalid, local_principal
        with self.assertRaisesRegex(IntentInvalid, "There is no skill called 'nope'"):
            self.service.preview(local_principal(self.state_dir), "skills.validate", "nope", {"based_on": self.version()})

    def test_an_outdated_check_is_blocked_in_the_preview(self) -> None:
        from forgecommand.intents import local_principal
        self.add_skill()
        shown = self.service.preview(local_principal(self.state_dir), "skills.validate", "example-skill", {"based_on": self.version() - 1})
        self.assertEqual("These settings changed since you looked; review them again.", shown["preview"]["blocked"])


if __name__ == "__main__":
    unittest.main()
