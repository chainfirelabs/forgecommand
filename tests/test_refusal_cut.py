"""Every command's refusal is cut between words and keeps its ``Next: ...`` part (issues row 151).  The cut is made once, in the one error envelope that
``cli.refuse`` writes, so these tests go through ``cli.refuse``."""
from __future__ import annotations

import ast
import contextlib
import io
import json
import pathlib
import unittest
from unittest import mock

from forgecommand import cli
from tests import fast_fixtures

LIMIT = 1000
MARKER = " ..."
LONG_FRONT = " ".join(["the quarry gate stayed shut because the ledger keeper said wait"] * 30)    # neutral invented words, far over the limit
NEXT = "Next: open the gate log and try again"
LONG = f"{LONG_FRONT}. {NEXT}"


def _refused(message: str, *, json_mode: bool) -> str:
    """Standard output of ``cli.refuse("EXAMPLE_REFUSED", message)`` in JSON or words mode (it must return the refused exit code)."""
    state = type(cli.output_state())()
    state.json = json_mode
    out = io.StringIO()
    with mock.patch.object(cli, "_OUTPUT", state), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        status = cli.refuse("EXAMPLE_REFUSED", message)
    if status != cli.EXIT_REFUSED:
        raise AssertionError(f"refuse returned {status}")
    return out.getvalue()


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RefusalCutTests(unittest.TestCase):
    def assert_cut(self, message: str) -> None:
        self.assertLessEqual(len(message), LIMIT)
        self.assertTrue(message.endswith(" " + NEXT), message[-80:])
        front = message[:-len(NEXT) - 1]
        self.assertTrue(front.endswith(MARKER), front[-40:])
        kept = front[:-len(MARKER)]
        self.assertTrue(LONG_FRONT.startswith(kept))
        self.assertIn(LONG_FRONT[len(kept)], " .")          # the cut lands between words

    def test_long_refusal_json_keeps_next_and_cuts_between_words(self) -> None:
        envelope = json.loads(_refused(LONG, json_mode=True))
        self.assertEqual("EXAMPLE_REFUSED", envelope["error"]["code"])
        self.assert_cut(envelope["error"]["message"])

    def test_long_refusal_words_keeps_next_and_cuts_between_words(self) -> None:
        first = _refused(LONG, json_mode=False).splitlines()[0]
        self.assertTrue(first.startswith("Refused: ") and first.endswith(" (EXAMPLE_REFUSED)"), first[:40])
        self.assert_cut(first[len("Refused: "):-len(" (EXAMPLE_REFUSED)")])

    def test_message_that_fits_is_unchanged(self) -> None:
        short = "The quarry gate stayed shut. Next: open the gate log"
        exact = ("word " * 400)[:LIMIT - len(NEXT) - 1] + " " + NEXT
        self.assertEqual(LIMIT, len(exact))
        for message in (short, exact):
            with self.subTest(size=len(message)):
                self.assertEqual(message, json.loads(_refused(message, json_mode=True))["error"]["message"])

    def test_commands_pass_the_whole_failure_text_to_the_one_cut(self) -> None:
        """A command's failure text reaches the one cut whole, so a long one keeps its Next part (no earlier cut in the middle of a word)."""
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            for argv, name in ((["trace", "task-1"], "_open_read_only"), (["machine", "code", "create", "--machine-id", "example-machine"], "_run_machine_code")):
                with self.subTest(command=argv[0]):
                    out = io.StringIO()
                    with mock.patch.object(cli, name, side_effect=ValueError(LONG)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                        cli.main(["--root", root, "--json", *argv])
                    self.assert_cut(json.loads(out.getvalue())["error"]["message"])

    def test_command_modules_pass_the_whole_failure_text_to_the_one_cut(self) -> None:
        """The plan-template and ssh-machine commands (two of the command modules) hand their whole failure text on, so the Next part is kept."""
        import tempfile
        from forgecommand import plan_template_cli
        from forgecommand.errors import ConductorError
        with tempfile.TemporaryDirectory() as root:
            cases = ((["plan-template", "list"], plan_template_cli, "_read", ValueError(LONG)),
                     (["ssh-machine", "show"], cli, "_readable_database", ConductorError(LONG)))
            for argv, module, name, failure in cases:
                with self.subTest(command=argv[0]):
                    out = io.StringIO()
                    with mock.patch.object(module, name, side_effect=failure), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                        cli.main(["--root", root, "--json", *argv])
                    self.assert_cut(json.loads(out.getvalue())["error"]["message"])

    def test_remaining_command_modules_pass_the_whole_failure_text_to_the_one_cut(self) -> None:
        """The program-receive and bundle-import commands hand their whole failure text on (no earlier cut at 1000 characters), so the Next part is kept."""
        import argparse
        import tempfile
        from forgecommand import agent_program_receive, bundle_import
        with tempfile.TemporaryDirectory() as root:
            cases = ((agent_program_receive, agent_program_receive, "receive", argparse.Namespace(root=root, sha256="a" * 64, size=1)),
                     (bundle_import, bundle_import.Settings, "from_root", argparse.Namespace(root=root, source_file=None)))
            for module, target, name, args in cases:
                with self.subTest(module=module.__name__):
                    state = type(cli.output_state())()
                    state.json = True
                    out = io.StringIO()
                    with mock.patch.object(target, name, side_effect=ValueError(LONG)), mock.patch.object(cli, "_OUTPUT", state), \
                            contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                        module.run(args, io.BytesIO(b"x"))
                    self.assert_cut(json.loads(out.getvalue())["error"]["message"])

    def test_one_cut_shared_with_the_listener_commands(self) -> None:
        from forgecommand import refusal_cut, setup_worker_listener as swl
        self.assertEqual(LIMIT, swl.REFUSAL_LIMIT)
        self.assertEqual(refusal_cut.REFUSAL_LIMIT, swl.REFUSAL_LIMIT)
        self.assertIs(cli.cut_refusal, refusal_cut.cut_refusal)


TOKEN = "/quarry/" + "lantern" * 200     # one long run with no space in it, like a long path


class UnbrokenFrontTests(unittest.TestCase):
    """A front with no space before the cut keeps a hard cut of its first characters and the marker, so not every word of it is lost."""

    def test_hard_cut_keeps_the_start_of_one_long_token(self) -> None:
        cut = cli.cut_refusal(TOKEN)
        self.assertEqual(LIMIT, len(cut))
        self.assertTrue(cut.endswith(MARKER), cut[-20:])
        self.assertEqual(TOKEN[:LIMIT - len(MARKER)], cut[:-len(MARKER)])

    def test_hard_cut_with_a_next_part(self) -> None:
        cut = cli.cut_refusal(f"{TOKEN} {NEXT}")
        self.assertLessEqual(len(cut), LIMIT)
        self.assertTrue(cut.endswith(MARKER + " " + NEXT), cut[-80:])
        kept = cut[:-len(MARKER + " " + NEXT)]
        self.assertGreater(len(kept), 900)
        self.assertTrue(TOKEN.startswith(kept))

    def test_small_room_beside_a_long_next_part_is_never_exceeded(self) -> None:
        """A Next part that leaves only a few characters for the front: the whole message still fits, and the Next part is kept."""
        for room in range(3, 12):
            nxt = "Next: " + "open the gate log " * 60
            nxt = nxt[:LIMIT - 1 - room].rstrip() + "x"
            with self.subTest(room=LIMIT - 1 - len(nxt)):
                cut = cli.cut_refusal(f"{TOKEN} {nxt}")
                self.assertLessEqual(len(cut), LIMIT)
                self.assertTrue(cut.endswith(" " + nxt), cut[-40:])
                self.assertTrue(cut[:-len(nxt) - 1].endswith("..."), cut[:20])


class CutEdgeTests(unittest.TestCase):
    """The edges of the shared cut: the limit itself, one past it, and the old shorter lengths."""

    def test_message_of_exactly_the_limit_is_unchanged(self) -> None:
        message = "a" * LIMIT
        self.assertEqual(message, cli.cut_refusal(message))
        self.assertEqual(message, json.loads(_refused(message, json_mode=True))["error"]["message"])

    def test_message_one_past_the_limit_is_cut_with_the_marker(self) -> None:
        message = "a" * (LIMIT + 1)
        for cut in (cli.cut_refusal(message), json.loads(_refused(message, json_mode=True))["error"]["message"]):
            self.assertLessEqual(len(cut), LIMIT)
            self.assertTrue(cut.endswith(MARKER), cut[-20:])

    def test_old_shorter_lengths_are_not_cut_early(self) -> None:
        for size in (600, 900, 1500, 2000):
            with self.subTest(size=size):
                message = "b" * size
                for cut in (cli.cut_refusal(message), json.loads(_refused(message, json_mode=True))["error"]["message"]):
                    if size <= LIMIT:
                        self.assertEqual(message, cut)
                    else:
                        self.assertLessEqual(len(cut), LIMIT)
                        self.assertTrue(cut.endswith(MARKER), cut[-20:])
                        self.assertGreater(len(cut), LIMIT - 10)


class EarlierCutTests(unittest.TestCase):
    """No command cuts a failure text before the one cut: the message that reaches the reader keeps its Next part and ends at a whole word."""

    def _message(self, argv: list[str], target: object, name: str, failure: Exception) -> str:
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            out = io.StringIO()
            with mock.patch.object(target, name, side_effect=failure), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                cli.main(["--root", root, "--json", *argv])
            return json.loads(out.getvalue())["error"]["message"]

    def test_work_projects_pending_keeps_the_next_part(self) -> None:
        from forgecommand.errors import ConductorError
        message = self._message(["work-projects", "pending", "example-project"], cli, "_workstation_controller", ConductorError(LONG))
        RefusalCutTests().assert_cut(message)

    def test_folder_command_keeps_the_next_part(self) -> None:
        from forgecommand.config import Settings
        with mock.patch.object(Settings, "from_root", return_value=mock.Mock(database="/nowhere/example.db")), mock.patch.object(cli, "_readable_database"):    # the checks pass, then loading the controller fails
            message = self._message(["folder", "history", "example-folder"], cli, "_runtime_components", ValueError(f"{LONG_FRONT} {LONG_FRONT}. {NEXT}"))   # over 2000 characters
        RefusalCutTests().assert_cut(message)

    def test_environment_run_clarification_is_cut_at_a_word_and_keeps_the_next_part(self) -> None:
        import tempfile
        from forgecommand import environment_preview
        with tempfile.TemporaryDirectory() as root:
            out = io.StringIO()
            with mock.patch.object(environment_preview, "bounded_description", side_effect=ValueError(LONG)), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                status = cli.main(["--root", root, "--json", "run", "example prompt", "--directory", "one", "--registry", "r.json", "--policy", "p.json"])
        self.assertEqual(1, status)
        body = json.loads(out.getvalue())
        self.assertEqual("NEEDS_CLARIFICATION", body["status"])
        RefusalCutTests().assert_cut(body["message"])


class _Answer:
    """What a control socket answers: a status and a body."""
    status = 409

    def read(self) -> bytes:
        return json.dumps({"message": LONG}).encode("utf-8")


class CommandSiteCutTests(unittest.TestCase):
    """Each place that used to cut its failure text at 1000 characters now hands it whole to the one cut, so the Next part survives."""

    def _run(self, argv: list[str], *patches: object) -> str:
        import contextlib as ctx
        import tempfile
        from forgecommand.config import Settings
        from forgecommand.database import Database
        with tempfile.TemporaryDirectory() as root, ctx.ExitStack() as stack:
            fast_fixtures.copy_config(pathlib.Path(__file__).resolve().parents[1] / "config", pathlib.Path(root) / "config")
            Database(Settings.from_root(root).database).migrate()
            for item in patches:
                stack.enter_context(item)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                status = cli.main(["--root", root, "--json", *argv])
        self.assertNotEqual(0, status, out.getvalue()[-200:])
        return json.loads(out.getvalue())["error"]["message"]

    def assert_next_kept(self, message: str) -> None:
        self.assertLessEqual(len(message), LIMIT)
        self.assertTrue(message.endswith(" " + NEXT), message[-80:])
        self.assertIn(MARKER + " ", message)

    def test_agent_tool_status_keeps_the_next_part(self) -> None:
        self.assert_next_kept(self._run(["agent-tool", "status"], mock.patch.object(cli, "_open_read_only", side_effect=ValueError(LONG))))

    def test_agent_tool_qualify_start_keeps_the_next_part(self) -> None:
        from forgecommand import fleet_requalify as fr
        refused = fr.RequalifyRefused("EXAMPLE_REFUSED", LONG)
        self.assert_next_kept(self._run(["agent-tool", "qualify", "--reason", "example"], mock.patch.object(cli, "_agent_tool_candidates", return_value=None),
                                        mock.patch.object(fr.FleetRequalifier, "start", side_effect=refused)))

    def test_agent_tool_activate_keeps_the_next_part(self) -> None:
        from forgecommand import fleet_requalify as fr
        refused = fr.RequalifyRefused("EXAMPLE_REFUSED", LONG)
        self.assert_next_kept(self._run(["agent-tool", "activate", "job-1"], mock.patch.object(cli, "_agent_tool_activate_needs_terminal"),
                                        mock.patch.object(fr.FleetRequalifier, "sweep", side_effect=refused)))

    def test_requalify_fleet_keeps_the_next_part_for_a_refusal_and_for_a_conductor_error(self) -> None:
        from forgecommand import fleet_requalify as fr
        from forgecommand.errors import ConductorError
        for failure in (fr.RequalifyRefused("EXAMPLE_REFUSED", LONG), ConductorError(LONG)):
            with self.subTest(failure=type(failure).__name__):
                self.assert_next_kept(self._run(["qualification", "requalify-fleet", "--actor", "example", "--reason", "example"],
                                                mock.patch("forgecommand.qualification_run.interactive_terminal", return_value=True),
                                                mock.patch.object(fr.FleetRequalifier, "start", side_effect=failure)))

    def test_work_projects_backfill_keeps_the_next_part(self) -> None:
        from forgecommand.errors import ConductorError
        self.assert_next_kept(self._run(["work-projects", "backfill-group-links"], mock.patch.object(cli, "_readable_database", side_effect=ConductorError(LONG))))

    def test_sign_in_test_answer_from_the_controller_keeps_the_next_part(self) -> None:
        import http.client
        self.assert_next_kept(self._run(["sign-in", "oidc", "test", "--issuer", "https://id.example.test", "--client-id", "example", "--secret", "file:/nowhere/example",
                                         "--admin-group", "example-admins"],
                                        mock.patch("forgecommand.service.read_control_socket_record", return_value="/nowhere/example.sock"),
                                        mock.patch.object(http.client.HTTPConnection, "request"),
                                        mock.patch.object(http.client.HTTPConnection, "getresponse", return_value=_Answer())))


REFUSAL_CALLS = frozenset({"_refuse", "refuse", "_emit_error", "emit_error", "_CliRefusal"})
ALLOWED_SITES: dict[tuple[str, int], str] = {}      # (file name, line) -> why it is not refusal text; empty, since no site found is anything but refusal text


def _is_early_cut(node: ast.AST) -> bool:
    """``x[:N]`` with a constant upper bound, no lower bound and no step."""
    return (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice) and node.slice.lower is None and node.slice.step is None
            and isinstance(node.slice.upper, ast.Constant) and isinstance(node.slice.upper.value, int))


def _called_name(call: ast.Call) -> str | None:
    func = call.func
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None


def early_cut_sites(source: str) -> list[int]:
    """Line numbers where a ``[:N]`` cut is handed straight to a refusal call (message by position or ``message=``) or is the ``message`` of an
    ``emit({"status": ..., "message": ...})`` body."""
    lines: list[int] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        name = _called_name(node)
        if name in REFUSAL_CALLS:
            lines.extend(arg.lineno for arg in [*node.args, *(kw.value for kw in node.keywords if kw.arg == "message")] if _is_early_cut(arg))
        elif name == "emit":
            for body in node.args:
                if isinstance(body, ast.Dict):
                    keys = [key.value if isinstance(key, ast.Constant) else None for key in body.keys]
                    if "status" in keys:
                        lines.extend(value.lineno for key, value in zip(keys, body.values) if key == "message" and _is_early_cut(value))
    return sorted(lines)


def early_cuts_in(directory: pathlib.Path) -> list[str]:
    """``file:line`` of every early cut in the ``*.py`` files of ``directory`` (never the source text)."""
    found = []
    for path in sorted(directory.glob("*.py")):
        for line in early_cut_sites(path.read_text(encoding="utf-8")):
            if (path.name, line) not in ALLOWED_SITES:
                found.append(f"{path.name}:{line}")
    return found


class EarlyCutGuardTests(unittest.TestCase):
    def test_no_command_cuts_a_refusal_before_the_one_cut(self) -> None:
        src = pathlib.Path(cli.__file__).parent
        self.assertEqual([], early_cuts_in(src), "a refusal message is cut with [:N] before the one cut; pass the whole text")

    def test_scan_flags_each_call_shape(self) -> None:
        shapes = ('cli.refuse("EXAMPLE_REFUSED", str(err)[:1000])',
                  '_refuse("EXAMPLE_REFUSED", text[:1000])',
                  'emit_error("EXAMPLE_REFUSED", message=text[:1000])',
                  'raise _CliRefusal("EXAMPLE_REFUSED", text[:1000])',
                  'cli._emit_error("EXAMPLE_REFUSED", text[:1000])',
                  'cli.emit({"status": "NEEDS_CLARIFICATION", "message": text[:1000]})')
        for source in shapes:
            with self.subTest(source=source[:20]):
                self.assertEqual([1], early_cut_sites(source))

    def test_scan_leaves_clean_calls_alone(self) -> None:
        clean = ('cli.refuse("EXAMPLE_REFUSED", str(err))\n'
                 '_refuse("EXAMPLE_REFUSED", text[2:1000])\n'
                 'emit_error("EXAMPLE_REFUSED", f"the gate {name[:40]} stayed shut")\n'
                 'emit({"status": "OK", "note": text[:1000]})\n'
                 'emit({"message": text[:1000]})\n'
                 'record("EXAMPLE_REFUSED", text[:1000])\n')
        self.assertEqual([], early_cut_sites(clean))

    def test_scan_of_a_directory_names_file_and_line_only(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            pathlib.Path(root, "quarry.py").write_text('x = 1\nreturn cli.refuse("EXAMPLE_REFUSED", lantern[:1000])\n', encoding="utf-8")
            self.assertEqual(["quarry.py:2"], early_cuts_in(pathlib.Path(root)))


if __name__ == "__main__":
    unittest.main()
