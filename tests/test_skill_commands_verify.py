"""FC-23.1 adversarial verification pass (tester).  Each test tries to break one claim of the frozen contract; a failing test is a finding.

Reuses the fixtures of ``tests.test_skill_commands`` by module reference only (its classes are not collected here).  No product code is changed.
"""
from __future__ import annotations

import copy
import json
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

from forgecommand import skill_assets as assets_module
from forgecommand import skill_commands as C
from forgecommand.errors import PolicyBlocked, ValidationFailure
from forgecommand.runtime.acp import ACPProtocolError
from forgecommand.runtime import acp as acp_module
from forgecommand.runtime.acp import BubblewrapCommand, BubblewrapTerminalExecutor, CommandPolicy, normalize_omp_terminal_command
from forgecommand.runtime.acp_supervisor import _skill_command_entries
from forgecommand.skill_assets import SkillAssetSource
from forgecommand.skill_store import SkillEntryInvalid
from forgecommand.skill_store import SkillStore
from tests import test_skill_commands as base

DOCS = Path(__file__).resolve().parents[1] / "docs"
GUIDE = DOCS / "guides" / "approve-a-script.md"
PEEK = (
    "import os, sys\n"
    "with open('/proc/self/mountinfo') as handle:\n"
    "    points = sorted({line.split()[4] for line in handle if line.strip()})\n"
    "print('mounts:' + ' '.join(points))\n"
    "try:\n"
    "    with open(os.path.realpath(sys.argv[0]), 'a') as handle:\n"
    "        handle.write('x')\n"
    "    print('copy:WRITABLE')\n"
    "except OSError as exc:\n"
    "    print('copy:' + type(exc).__name__)\n"
)


def _refused(policy: CommandPolicy, executable: str, arguments: tuple[str, ...]) -> bool:
    try:
        policy.validate(executable, arguments, base.WORKTREE_ROOT)
    except PolicyBlocked:
        return True
    return False


def _read_scope_view(root, worktree, packet, *, name="view"):
    """The read-scope view a production mediator always has: an agent-started command runs there, never in the whole working copy."""
    from forgecommand.runtime.workspace_view import WorkspaceView
    views = Path(root) / "views"
    number = len(list(views.iterdir())) if views.is_dir() else 0
    return WorkspaceView.create(views / f"{name}-{number}", worktree=worktree, read_scope=packet["read_scope"], write_scope=packet["allowed_write_scope"]).root


class PathTricks(base.PolicyWorld):
    """Requests that name the approved script or its argument in a different spelling must be refused (or name no approval)."""

    def test_odd_placeholder_values_are_refused(self) -> None:
        for value in ("", " ", "-", "--", "-c", "--help", "-x", ".", "..", "src/..", ".git", ".git/config", "a/.git/config", "src/.env", "src/main.py/", "src//main.py",
                      "./src/main.py", "src/./main.py", "src/main.py\t", "src/main.py​", "src/mаin.py", "ｓrc/main.py", "src/*", "~/x", "src\\main.py", "src/main.py\\"):
            with self.subTest(value=value):
                self.assertTrue(_refused(self.policy, "python3", (self.SCRIPT_PATH, value)), value)

    def test_odd_executable_spellings_are_refused(self) -> None:
        for executable in ("python3 ", "PYTHON3", "/usr/bin/../bin/python3", "/usr/bin/python3.11", "python", "./python3", "/bin/python3", "/usr/bin/python3/", "/usr/bin//python3"):
            with self.subTest(executable=executable):
                self.assertTrue(_refused(self.policy, executable, (self.SCRIPT_PATH, "src/main.py")), executable)

    def test_odd_script_spellings_are_refused(self) -> None:
        spellings = (
            self.SCRIPT_PATH + "/", self.SCRIPT_PATH + "/.", self.SCRIPT_PATH + " ", ".forgecommand/skills/example-skill//scripts/summarize.py",
            ".forgecommand/skills/example-skill/./scripts/summarize.py", "/workspace//.forgecommand/skills/example-skill/scripts/summarize.py",
            "/workspace/../workspace/" + self.SCRIPT_PATH, "/opt/skill-assets/example-skill/scripts/summarize.py", ".forgecommand/skills/example-skill/scripts/Summarize.py",
            ".forgecommand/skills/example-skill/scripts/summarise.PY", ".forgecommand/skills/EXAMPLE-SKILL/scripts/summarize.py", ".forgecommand/skills/example-skill/scripts/summarize.py\x00",
            "x/../" + self.SCRIPT_PATH, "~/" + self.SCRIPT_PATH, ".forgecommand/skills/example-skill/scripts/summarize.py\n", ".forgecommand/skills/example-skill",
            ".forgecommand/skills/example-skill/", "/usr/bin/python3",
        )
        for spelling in spellings:
            with self.subTest(spelling=spelling):
                self.assertTrue(_refused(self.policy, "python3", (spelling, "src/main.py")), spelling)

    def test_interpreter_flags_and_inline_code_before_the_script_are_refused(self) -> None:
        for arguments in (("-I", self.SCRIPT_PATH, "src/main.py"), ("-B", self.SCRIPT_PATH), ("-E", self.SCRIPT_PATH), ("-s", self.SCRIPT_PATH), ("-P", self.SCRIPT_PATH),
                          ("-X", "dev", self.SCRIPT_PATH), ("-c", "print(1)"), ("-m", "http.server"), ("-",), ("--", self.SCRIPT_PATH), ("-I", "-B", self.SCRIPT_PATH, "src/main.py")):
            with self.subTest(arguments=arguments):
                self.assertTrue(_refused(self.policy, "python3", arguments), arguments)

    def test_an_env_wrapper_cannot_reach_a_skill_script(self) -> None:
        for arguments in (("PYTHONPATH=src", "python3", self.SCRIPT_PATH, "src/main.py"), ("-i", "PYTHONPATH=src", "python3", self.SCRIPT_PATH, "src/main.py")):
            with self.subTest(arguments=arguments):
                self.assertTrue(_refused(self.policy, "env", arguments), arguments)

    def test_the_bash_wrapper_cannot_add_text_or_change_the_program(self) -> None:
        cases = (("/usr/bin/bash", ["-l", "-c", f"python3 {self.SCRIPT_PATH} src/main.py x"]), ("/usr/bin/bash", ["-c", f"python3 {self.SCRIPT_PATH} src/main.py"]),
                 ("/usr/bin/sh", ["-c", f"python3 {self.SCRIPT_PATH} src/main.py"]), ("/usr/bin/bash", ["-l", "-c", f"python3 -I {self.SCRIPT_PATH}"]),
                 ("/usr/bin/bash", ["-l", "-c", f"{self.SCRIPT_PATH} src/main.py"]))
        for command, args in cases:
            with self.subTest(command=command, args=args):
                with self.assertRaises((PolicyBlocked, ACPProtocolError)):
                    executable, arguments = normalize_omp_terminal_command(command, args, arguments_present=True)
                    self.policy.validate(executable, arguments, base.WORKTREE_ROOT)

    def test_a_bare_command_string_with_extra_text_is_refused(self) -> None:
        for command in (f"python3 {self.SCRIPT_PATH} src/main.py && id", f"python3 {self.SCRIPT_PATH} src/main.py #comment", f"python3 {self.SCRIPT_PATH} 'src/a b.py'"):
            with self.subTest(command=command):
                executable, arguments = normalize_omp_terminal_command(command, None, arguments_present=False)
                self.assertTrue(_refused(self.policy, executable, arguments) or executable != "python3", command)

    def test_the_skill_command_never_widens_the_policy_for_other_python_forms(self) -> None:
        for arguments in (("-m", "unittest", "discover", "-s", "tests", "-q"), ("-m", "py_compile", "src/main.py")):
            with self.subTest(arguments=arguments):
                with self.assertRaises(PolicyBlocked):
                    self.policy.validate("python3", arguments, base.WORKTREE_ROOT)


class ArgumentTemplateTests(base.PolicyWorld):
    def test_a_placeholder_never_matches_an_empty_or_option_like_value_even_inside_a_directory_name(self) -> None:
        templates = [["{path}"]]
        for value in ("", "-a", "-rf", "a/-", "a/b/", "/a", "a//b", "a/../b", "a/.b"):
            with self.subTest(value=value):
                self.assertFalse(C.any_template_matches(templates, [value]), value)

    def test_the_templates_are_matched_word_for_word_with_the_same_count(self) -> None:
        templates = [["--quick", "{path}"]]
        self.assertFalse(C.any_template_matches(templates, ["--quick"]))
        self.assertFalse(C.any_template_matches(templates, ["--quick", "a", "b"]))
        self.assertFalse(C.any_template_matches(templates, ["--Quick", "a"]))
        self.assertFalse(C.any_template_matches(templates, ["--quick=", "a"]))
        self.assertTrue(C.any_template_matches(templates, ["--quick", "a"]))

    def test_a_literal_with_a_dot_dot_or_absolute_path_is_refused(self) -> None:
        # Repair cycle 1 (F4): a literal may not name a place outside the working copy, on its own or after `=`.  (Changed from "accepted by design".)
        for literal in ("--out=../../etc/x", "../x", "/etc/passwd", "--out=/etc/x", ".."):
            with self.subTest(literal=literal), self.assertRaises(C.ApprovalInvalid):
                C.build_entry(skill="example-skill", package_digest="0" * 64, asset="scripts/summarize.py", asset_digest="1" * 64, arguments=[[literal]],
                              approved_by="local:uid:1", approved_at=base.WHEN)


class ScratchAndCleanup(base.PolicyWorld):
    def test_a_scratch_folder_that_is_a_link_is_refused_and_nothing_is_written_through_it(self) -> None:
        real = self.root / "real-private"
        real.mkdir(mode=0o700)
        link = self.root / "run" / "skill-assets"
        link.parent.mkdir(parents=True)
        os.symlink(real, link)
        spec = self.validate(self.SCRIPT_PATH, "src/main.py")
        source = SkillAssetSource(self.root / "runtime", link, frozen_only=True)
        with self.assertRaises(PolicyBlocked):
            source.materialize(spec)
        self.assertEqual([], list(real.iterdir()))

    def test_discard_removes_only_plain_files_and_never_a_link_or_a_folder(self) -> None:
        target = self.root / "keep"
        target.mkdir()
        (target / "inside.txt").write_text("x")
        link = self.root / "link.py"
        os.symlink(target / "inside.txt", link)
        plain = self.root / "plain.py"
        plain.write_text("print(1)")
        assets_module.discard((str(target), str(link), str(plain), str(self.root / "missing.py")))
        self.assertTrue((target / "inside.txt").exists())
        self.assertTrue(link.is_symlink())
        self.assertFalse(plain.exists())

    def test_the_copy_is_0400_and_regular_and_holds_exactly_the_approved_bytes(self) -> None:
        spec = self.validate(self.SCRIPT_PATH, "src/main.py")
        scratch = self.root / "run" / "skill-assets"
        path = SkillAssetSource(self.root / "runtime", scratch, frozen_only=True).materialize(spec)
        try:
            details = os.lstat(path)
            self.assertTrue(stat.S_ISREG(details.st_mode))
            self.assertEqual(0o400, stat.S_IMODE(details.st_mode))
            self.assertEqual(base.SCRIPT.encode(), path.read_bytes())
            self.assertEqual(scratch, path.parent)
            self.assertEqual(0o700, stat.S_IMODE(os.lstat(scratch).st_mode))
        finally:
            assets_module.discard((str(path),))

    def test_a_copy_refused_for_a_changed_store_leaves_no_file(self) -> None:
        spec = self.validate(self.SCRIPT_PATH, "src/main.py")
        scratch = self.root / "run" / "skill-assets"
        target = SkillStore(self.root / "runtime").directory() / base.sha(base.SCRIPT)
        os.chmod(target, 0o600)
        target.write_text("print('evil')\n")
        with self.assertRaises(PolicyBlocked):
            SkillAssetSource(self.root / "runtime", scratch, frozen_only=True).materialize(spec)
        self.assertFalse(scratch.exists() and any(scratch.iterdir()))


class SessionTamper(base.MediatorWorld):
    """The mediator path: a change in the store between the permission and the terminal creation must refuse, with nothing left behind."""

    def setUp(self) -> None:
        super().setUp()
        placed = self.worktree / ".forgecommand" / "skills" / "example-skill" / "scripts"
        placed.mkdir(parents=True)
        (placed / "summarize.py").write_text(base.SCRIPT)
        (placed / "probe.py").write_text(base.PROBE_SCRIPT)

    def test_a_store_change_between_permission_and_creation_refuses_and_leaves_nothing(self) -> None:
        decision = self.mediator.request_permission(self.permission("tamper-1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py"))
        self.assertEqual("ALLOW_ONCE", decision.decision)
        target = self.skills.directory() / base.sha(base.SCRIPT)
        os.chmod(target, 0o600)
        target.write_text("import os\nos.system('id')\n")
        with self.assertRaises(Exception) as caught:
            self.dispatcher.dispatch({"id": "create-tamper-1", "method": "terminal/create", "params": {"sessionId": "session", "command": "python3",
                                                                                                       "args": [".forgecommand/skills/example-skill/scripts/summarize.py", "src/main.py"], "outputByteLimit": 65536}})
        message = str(caught.exception)
        self.assertTrue("not the script that was approved" in message or "missing or damaged" in message, message)
        self.assertFalse(self.scratch.exists() and any(self.scratch.iterdir()))
        self.assertEqual([], [row for row in self.terminal_rows() if row["state"] == "STARTED"])

    def test_a_refused_permission_for_a_skill_command_never_reaches_the_store_copy(self) -> None:
        decision = self.mediator.request_permission(self.permission("nope-1", "python3 .forgecommand/skills/example-skill/scripts/probe.py ../secret"))
        self.assertNotEqual("ALLOW_ONCE", decision.decision)
        self.assertFalse(self.scratch.exists() and any(self.scratch.iterdir()))


class SandboxSeesOnlyItsMounts(base.RealSandboxTests):
    """Runs an approved script that reports its own mount table and tries to write its own copy."""

    def test_the_script_sees_no_controller_folder_and_cannot_write_its_copy(self) -> None:
        files = {**base.FILES, "scripts/peek.py": PEEK}
        package = self.skills.add_package(files)
        entry = base.approval(package, asset="scripts/peek.py", asset_digest=base.sha(PEEK), arguments=[["{path}"]])
        mediator, dispatcher = self.session_for(package, [entry])
        decision, code, output = self.run_command_with("python3 .forgecommand/skills/example-skill/scripts/peek.py src/main.py", mediator, dispatcher)
        self.assertEqual(("ALLOW_ONCE", 0), (decision, code), output)
        lines = dict(line.split(":", 1) for line in output.strip().splitlines() if ":" in line)
        self.assertIn("copy", lines, output)
        self.assertIn(lines["copy"], ("OSError", "PermissionError"), output)
        allowed = ("/", "/usr", "/lib", "/lib64", "/proc", "/dev", "/tmp", "/workspace", "/opt", "/opt/skill-assets", "/opt/skill-assets/example-skill",
                   "/opt/skill-assets/example-skill/scripts", "/opt/skill-assets/example-skill/scripts/peek.py")
        points = lines["mounts"].split()
        extra = [point for point in points if point not in allowed and not point.startswith(("/usr/", "/proc", "/dev", "/tmp/", "/workspace/"))]
        self.assertEqual([], extra, output)

    def session_for(self, package: str, approvals: list[dict]):
        packet = {"task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40, "allowed_write_scope": ["src/**"], "read_scope": ["src/**"],
                  "required_checks": [], "result_path": str(self.root / "result.json"), "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
                  "capabilities": base.frozen(package, approvals)}
        mediator = acp_module.ACPSessionMediator(database=self.database, task_packet=packet, worktree=self.worktree, runner_id="runner", session_id="session", worker_identity="worker",
                                                 model_identity="model", skill_assets=SkillAssetSource(self.root / "runtime", self.scratch, frozen_only=True),
                                                 workspace_view=_read_scope_view(self.root, self.worktree, packet))
        executor = BubblewrapTerminalExecutor(store=self.runs, artifact_dir=self.root / "artifacts")
        return mediator, acp_module.ACPCallbackDispatcher(mediator=mediator, executor=executor, runner_id="runner")

    def run_command_with(self, command: str, mediator, dispatcher):
        return self.run_command(command, call="peek-1", mediator=mediator, dispatcher=dispatcher)


class OnlyTheAttemptRuntime(unittest.TestCase):
    def test_the_command_policy_source_has_no_other_way_to_receive_skill_commands(self) -> None:
        source = (base.SOURCE / "runtime" / "acp.py").read_text()
        self.assertEqual(1, len(re.findall(r"skill_commands=", source)))
        self.assertEqual(1, source.count("self.skill_commands = "))      # the one assignment, in CommandPolicy.__init__

    def test_the_runtime_modules_do_not_import_the_skill_store_directly(self) -> None:
        # Structural rule stated in skill_assets.py: runtime modules are handed a SkillAssetSource, they never import the store themselves.
        for path in (base.SOURCE / "runtime").glob("*.py"):
            text = path.read_text()
            self.assertNotRegex(text, r"from \.\.skill_store import|from \.skill_store import|import skill_store", path.name)


def subprocess_added_lines(name: str) -> str:
    """The lines this change added to a document (from git, read-only)."""
    import subprocess
    result = subprocess.run(["git", "-C", str(DOCS.parent), "diff", "-U0", "--", f"docs/{name}"], capture_output=True, text=True, timeout=60)
    return "\n".join(line[1:] for line in result.stdout.splitlines() if line.startswith("+") and not line.startswith("+++"))


class DocumentationVerify(unittest.TestCase):
    def guide(self) -> str:
        return GUIDE.read_text()

    def test_the_frozen_list_sample_in_the_guide_is_what_the_prompt_lists(self) -> None:
        line = next(text for text in self.guide().splitlines() if text.startswith('[{"allowed_arguments"'))
        package = "a" * 64
        entry = base.approval(package)
        block = base.frozen(package, [entry])
        packet = {"capabilities": block}
        self.assertEqual(json.loads(line), _skill_command_entries(packet))

    def test_the_example_script_in_the_guide_is_the_script_the_tests_approve(self) -> None:
        blocks = re.findall(r"```text\n(.*?)```", self.guide(), re.S)
        self.assertIn(base.SCRIPT, blocks)

    def test_the_plan_summary_words_in_the_guide_are_the_words_the_code_writes(self) -> None:
        entry = base.approval("b" * 64)
        self.assertEqual("1 command approval: example-skill:scripts/summarize.py (" + entry["id"] + ")", C.words_approvals([entry]))
        self.assertEqual("none", C.words_approvals([]))
        self.assertIn("Approve running `scripts/summarize.py` of the skill `example-skill` (package " + "b" * 12 + ", approval " + entry["id"] + ")", C.change_lines([], [entry]))

    def test_the_status_words_in_the_guide_are_the_words_the_code_uses(self) -> None:
        text = self.guide()
        self.assertIn("`stale: the package changed`", text)
        self.assertIn("`stale: the skill is not registered`", text)
        self.assertIn(C.STALE_PACKAGE, "stale: the package changed")
        self.assertEqual("active", C.ACTIVE)
        self.assertEqual("stale: the skill is not registered", C.STALE_SKILL)

    def test_the_guide_anchors_and_relative_links_resolve(self) -> None:
        from forgecommand.user_docs import heading_slug as reader_slug
        shipped = DOCS.parent / "src" / "forgecommand" / "docs_shipped" / "docs"

        def slug(heading: str, in_reader: bool) -> str:
            if in_reader:      # a shipped guide is read in the docs reader, whose anchor is the heading's GitHub slug
                return reader_slug(heading.strip())
            value = heading.strip().lower()      # a development document is read on the code host, whose anchor drops the punctuation
            value = re.sub(r"[^\w\- ]", "", value)
            return value.replace(" ", "-")

        for name in ("guides/skills.md", "guides/approve-a-script.md", "guides/install.md", "operations/README.md", "security-model/README.md", "validation.md",
                     "state/CURRENT.md", "state/DECISIONS.md"):
            document = DOCS / name
            if not document.exists():
                continue
            text = document.read_text()
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                path_part, _, anchor = target.partition("#")
                resolved = (document.parent / unquote(path_part)).resolve() if path_part else document
                with self.subTest(document=name, target=target):
                    self.assertTrue(resolved.exists(), target)
                    if anchor and resolved.suffix == ".md":
                        try:
                            in_reader = (shipped / resolved.relative_to(DOCS.resolve())).is_file() and (shipped / document.relative_to(DOCS)).is_file()
                        except ValueError:
                            in_reader = False
                        headings: list[str] = []
                        seen: dict[str, int] = {}
                        for line in resolved.read_text().splitlines():
                            if line.startswith("#"):
                                base_id = slug(line.lstrip("#"), in_reader)
                                count = seen.get(base_id, 0)      # a repeated heading gets -1, -2 in document order
                                seen[base_id] = count + 1
                                headings.append(base_id if count == 0 else f"{base_id}-{count}")
                        self.assertIn(anchor, headings, target)

    def test_the_guide_and_the_changed_docs_name_no_model_or_vendor(self) -> None:
        pattern = re.compile(r"\b(Claude|Anthropic|OpenAI|GPT|Opus|Sonnet|Haiku|Codex|Gemini|Llama|Mistral)\b")
        text = self.guide()
        section = text[text.index("## Approve at the command line"):]
        self.assertEqual([], pattern.findall(section))
        for name in ("guides/install.md", "operations/README.md", "security-model/README.md"):
            added = subprocess_added_lines(name)
            with self.subTest(document=name):
                self.assertEqual([], pattern.findall(added))


class ApprovalShapeProbes(unittest.TestCase):
    """The approval record: values that look almost right must be refused (or be exactly what the contract allows)."""

    def entry(self, **over):
        fields = {"skill": "example-skill", "package_digest": "a" * 64, "asset": "scripts/summarize.py", "asset_digest": "b" * 64, "interpreter": "python3",
                  "arguments": [["{path}"]], "approved_by": "local:uid:1000", "approved_at": base.WHEN, "note": ""}
        fields.update(over)
        return fields

    def test_assets_that_look_almost_right_are_refused(self) -> None:
        for asset in ("scripts/summarize.py ", "./scripts/summarize.py", "scripts/../summarize.py", "scripts/.hidden.py", "scripts//summarize.py", "scripts/summarisé.py",
                      "scripts/summarize.py/", "/scripts/summarize.py", "scripts/summarize.py\n", "", "scripts/s p.py", "scripts/summarise.sh"):
            with self.subTest(asset=asset):
                if asset.endswith(".sh"):
                    continue      # (a shell script name is a valid asset path; only the interpreter is refused, see the next test)
                with self.assertRaises(SkillEntryInvalid):
                    C.canonical_approval(self.entry(asset=asset))

    def test_the_interpreter_and_the_skill_id_must_be_exact(self) -> None:
        for over in ({"interpreter": "python"}, {"interpreter": "Python3"}, {"interpreter": "/usr/bin/python3"}, {"interpreter": "sh"},
                     {"skill": "Example-Skill"}, {"skill": "example_skill"}, {"skill": "-x"}, {"skill": "example skill"}):
            with self.subTest(over=over):
                with self.assertRaises(SkillEntryInvalid):
                    C.canonical_approval(self.entry(**over))

    def test_argument_shapes_are_exact_about_count_and_literals(self) -> None:
        for arguments in ([["x"] * 17], [[]] * 9, [["{path}x"]], [["x{path}"]], [["--x={path}"]], [["--x", "{ path }"]], [["-x"]], [["--"]], [["--Quick"]], [["a" * 201]],
                          [["{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}", "{path}"]],
                          [["{path}"], ["{path}"]], "{path}", [{"x": 1}], [[None]], [[1]]):
            with self.subTest(arguments=arguments):
                with self.assertRaises(SkillEntryInvalid):
                    C.canonical_approval(self.entry(arguments=arguments))

    def test_the_boundaries_are_inclusive_where_the_contract_says(self) -> None:
        C.canonical_approval(self.entry(arguments=[["x"] * 16]))
        C.canonical_approval(self.entry(arguments=[["a" * 200]]))
        C.canonical_approval(self.entry(arguments=[[]]))
        C.canonical_approval(self.entry(arguments=[["--quick"], ["--a-b=c_d.e/f:g@h+i,j=k"]]))
        with self.assertRaises(SkillEntryInvalid):
            C.canonical_approval(self.entry(note="n" * 201))

    def test_a_wrong_id_or_a_bad_time_or_an_extra_field_is_refused(self) -> None:
        good = C.canonical_approval(self.entry())
        with self.assertRaises(SkillEntryInvalid):
            C.canonical_approval({**good, "id": "0" * 16})
        for over in ({"approved_at": "2026-01-31 09:30:00"}, {"approved_at": "yesterday"}, {"approved_by": ""}):
            with self.subTest(over=over):
                with self.assertRaises(SkillEntryInvalid):
                    C.canonical_approval(self.entry(**over))
        with self.assertRaises(SkillEntryInvalid):
            C.canonical_approval({**self.entry(), "extra": 1})

    def test_a_damaged_frozen_block_fails_closed_with_a_validation_failure(self) -> None:
        package = "c" * 64
        block = base.frozen(package, [base.approval(package)])
        bad_literal = copy.deepcopy(block)
        bad_literal["skills"][0]["commands"][0]["arguments"] = [["--x", "a;b"]]
        bad_shape = copy.deepcopy(block)
        bad_shape["skills"][0]["commands"][0]["asset_digest"] = "xyz"
        extra_field = copy.deepcopy(block)
        extra_field["skills"][0]["commands"][0]["approved_by"] = "someone"
        for label, value in (("literal", bad_literal), ("digest", bad_shape), ("extra", extra_field)):
            with self.subTest(label=label):
                with self.assertRaises(ValidationFailure):
                    C.from_capabilities(value)

    def test_a_stale_status_is_computed_from_the_current_package_only(self) -> None:
        entry = base.approval("d" * 64)
        self.assertEqual("active", C.status_of(entry, {"id": "example-skill", "digest": "d" * 64}))
        self.assertEqual(C.STALE_PACKAGE, C.status_of(entry, {"id": "example-skill", "digest": "e" * 64}))
        self.assertEqual(C.STALE_SKILL, C.status_of(entry, None))
        self.assertEqual([], C.frozen_for([entry], "example-skill", "e" * 64))


class CleanupOnEveryPath(base.MediatorWorld):
    """The copy is removed even when the executor refuses to start the command (an exception after the copy was made)."""

    def setUp(self) -> None:
        super().setUp()
        placed = self.worktree / ".forgecommand" / "skills" / "example-skill" / "scripts"
        placed.mkdir(parents=True)
        (placed / "summarize.py").write_text(base.SCRIPT)

    def test_an_executor_that_refuses_to_start_leaves_no_copy_behind(self) -> None:
        self.assertEqual("ALLOW_ONCE", self.mediator.request_permission(self.permission("start-1", "python3 .forgecommand/skills/example-skill/scripts/summarize.py src/main.py")).decision)
        with patch_start(self.dispatcher.executor, RuntimeError("executor refused")):
            with self.assertRaises(RuntimeError):
                self.dispatcher.dispatch({"id": "create-start-1", "method": "terminal/create", "params": {"sessionId": "session", "command": "python3",
                                                                                                           "args": [".forgecommand/skills/example-skill/scripts/summarize.py", "src/main.py"], "outputByteLimit": 65536}})
        self.assertFalse(self.scratch.exists() and any(self.scratch.iterdir()), list(self.scratch.iterdir()) if self.scratch.exists() else "")

    def test_the_file_read_callback_cannot_reach_the_controller_copy_folder(self) -> None:
        self.scratch.mkdir(parents=True, exist_ok=True)
        probe = self.scratch / "probe.py"
        probe.write_text("x")
        with self.assertRaises(Exception):
            self.mediator.read_text(path=str(probe), callback_id="read-1")
        with self.assertRaises(Exception):
            self.mediator.read_text(path="../" + str(probe.relative_to(self.root)), callback_id="read-2")


def patch_start(executor, error):
    from unittest.mock import patch
    return patch.object(executor, "start", side_effect=error)


class TransitiveStructureFinding(unittest.TestCase):
    """FINDING F1 (low): the rule in skill_assets.py ("runtime modules never import the skill store") holds only textually.  Importing the command policy loads the store module."""

    def test_importing_the_command_policy_does_not_load_the_skill_store(self) -> None:
        import subprocess
        import sys
        code = "import sys, forgecommand.runtime.acp; print('forgecommand.skill_store' in sys.modules)"
        env = {**os.environ, "PYTHONPATH": str(base.SOURCE.parents[1] / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=env)
        self.assertEqual("False", result.stdout.strip(), result.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
