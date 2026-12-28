"""Untrusted text at the human gates and on the wire: prompts, the review diff, the access log, request bodies and name checks.

Each case feeds the hostile input a worker, a model, a file name or an unauthenticated client could supply, and asserts what the
person (or the log) is shown."""
from __future__ import annotations

import ast
import inspect
import io
import logging
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import attention, service, structured_agents

SRC = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
HOSTILE = "fix \x1b]0;PWNED\x07\x1b[2J\x1b[1;1H‮looks approved\x9b1A\x00"
RAW = ("\x1b", "\x07", "\x9b", "‮", "\x00")


class PromptFilterTests(unittest.TestCase):
    """Approval prompts and the lines shown before them never carry terminal control sequences."""

    def assert_clean(self, text: str) -> None:
        for bad in RAW:
            self.assertNotIn(bad, text, f"raw {bad!r} reached the terminal: {text!r}")

    def test_the_guided_say_seam_filters(self) -> None:
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            attention._default_say("Goal: " + HOSTILE)  # noqa: SLF001
        self.assert_clean(err.getvalue())
        self.assertIn("looks approved", err.getvalue())

    def test_approval_text_marks_control_characters(self) -> None:
        shown = attention._text(HOSTILE)  # noqa: SLF001
        self.assert_clean(shown)
        self.assertIn("<U+202E>", shown)          # (marked where it was, so the person sees something is there)

    def test_the_pager_fallback_and_the_pager_input_are_filtered(self) -> None:
        with mock.patch("sys.stdout.isatty", return_value=False), mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            attention._default_pager("+" + HOSTILE + "\n+next", "forgecommand task diff 7")  # noqa: SLF001
        self.assert_clean(err.getvalue())
        sent: list[bytes] = []
        with mock.patch("sys.stdout.isatty", return_value=True), mock.patch("shutil.which", return_value="/usr/bin/less"), \
                mock.patch("subprocess.run", side_effect=lambda argv, input, check: sent.append(input)):
            attention._default_pager("+" + HOSTILE, "forgecommand task diff 7")  # noqa: SLF001
        self.assertEqual(1, len(sent))
        self.assert_clean(sent[0].decode("utf-8"))

    def test_the_yes_no_question_is_filtered(self) -> None:
        from forgecommand import qualification_run
        with mock.patch("sys.stdin", io.StringIO("n\n")), mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            qualification_run._default_ask(f"Activate Fleet {HOSTILE} now? [y/N]")  # noqa: SLF001
        self.assert_clean(err.getvalue())

    def test_the_typed_ahead_question_is_filtered(self) -> None:
        from forgecommand import terminal_input
        asked: list[str] = []
        with mock.patch("builtins.input", side_effect=lambda question: asked.append(question) or "n"):
            terminal_input.terminal_ask(f"Model {HOSTILE}: ")
        self.assert_clean(asked[0])

    def test_skill_and_template_confirmations_print_through_the_filter(self) -> None:
        for name in ("skill_cli.py", "plan_template_cli.py"):
            text = (SRC / name).read_text(encoding="utf-8")
            self.assertNotIn("print(line, file=sys.stderr)", text, f"{name} prints plan lines before a y/N question without the filter")


class ReviewDiffMarkingTests(unittest.TestCase):
    """The web review diff and file list mark hidden characters and keep Git's own lines."""

    def test_hidden_characters_are_marked_and_flagged(self) -> None:
        from forgecommand import intents
        page = intents.diff_page("+safe‮ = 1\n+zero​width\n+tab\tkept\r\n", offset=0, max_lines=400)
        self.assertNotIn("‮", page["diff"])
        self.assertNotIn("​", page["diff"])
        self.assertIn("<U+202E>", page["diff"])
        self.assertIn("<U+200B>", page["diff"])
        self.assertIn("\t", page["diff"])
        self.assertTrue(page["hidden_characters"])

    def test_lines_split_only_on_newline(self) -> None:
        from forgecommand import intents
        page = intents.diff_page("+one two\n+a\x0cb\x85c\n+last\n", offset=0, max_lines=400)
        self.assertEqual(3, page["lines_total"])
        self.assertEqual(3, len(page["diff"].split("\n")))
        self.assertTrue(all(line.startswith("+") for line in page["diff"].split("\n")))
        plain = intents.diff_page("+plain\n-old\n", offset=0, max_lines=400)
        self.assertEqual({"diff": "+plain\n-old", "lines_total": 2, "hidden_characters": False},
                         {key: plain[key] for key in ("diff", "lines_total", "hidden_characters")})

    def test_file_names_in_the_review_are_marked(self) -> None:
        shown = attention._text("src/evil‮txt.py", 200)  # noqa: SLF001
        self.assertIn("<U+202E>", shown)
        self.assertNotIn("‮", shown)

    def test_the_review_page_warns_about_hidden_characters(self) -> None:
        script = (SRC / "templates" / "review.js").read_text(encoding="utf-8")
        self.assertIn("hidden_characters", script)


class AccessLogTests(unittest.TestCase):
    """The access log line holds no raw control characters, even from a client that never signed in."""

    def test_request_line_with_escape_and_carriage_return_is_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            handler = service.make_handler(str(Path(tmp) / "none.db"))
            ours, theirs = socket.socketpair()
            self.addCleanup(ours.close)
            self.addCleanup(theirs.close)
            theirs.sendall(b"GET /nope\x1b]0;PWNED\x07\x1b[2K\r2026-11-28 INFO forgecommand operator signed in HTTP/1.1\r\nHost: x\r\n\r\n")
            theirs.shutdown(socket.SHUT_WR)
            ours.settimeout(5)
            with self.assertLogs("forgecommand", level="INFO") as logs:
                handler(ours, ("127.0.0.1", 1), mock.MagicMock())
        access = [record.getMessage() for record in logs.records if "PWNED" in record.getMessage()]
        self.assertTrue(access, logs.output)
        for message in access:
            for bad in ("\x1b", "\x07", "\r"):
                self.assertNotIn(bad, message, f"raw {bad!r} in the log line {message!r}")


DEEP = b"[" * 100_000 + b"]" * 100_000


class DeepJsonTests(unittest.TestCase):
    """A deeply nested body is a plain 'not valid JSON' refusal, never an internal error with a traceback."""

    def test_the_shared_reader_refuses_deep_nesting(self) -> None:
        with self.assertRaises(service.IntentError) as caught:
            service._request_json(DEEP, "The request body is not valid JSON.")  # noqa: SLF001
        self.assertIn("not valid JSON", str(caught.exception))

    def test_the_json_body_reader_refuses_deep_nesting(self) -> None:
        handler = service.make_handler(str(Path(tempfile.gettempdir()) / "none-m8.db"))
        probe = mock.MagicMock()
        probe.headers = {"Content-Type": "application/json", "Content-Length": str(len(DEEP))}
        probe._read_body.return_value = DEEP  # noqa: SLF001
        with self.assertRaises(service.IntentError) as caught:
            handler._json_body(probe, 1 << 20)  # noqa: SLF001
        self.assertIn("not valid JSON", str(caught.exception))

    def test_every_body_reader_uses_the_shared_reader(self) -> None:
        source = inspect.getsource(service.make_handler)
        self.assertNotIn("json.loads(body)", source)
        self.assertNotIn("json.loads(raw)", source)
        self.assertGreaterEqual(source.count("_request_json("), 3)

    def test_a_deep_model_reply_is_malformed_not_an_error(self) -> None:
        deep = b"[" * 30_000 + b"]" * 30_000
        with self.assertRaises(structured_agents.StructuredAgentMalformed):
            structured_agents._decode_response(deep)  # noqa: SLF001


class AnchoredNameTests(unittest.TestCase):
    """A name check accepts the whole value or nothing: a trailing newline is refused."""

    def test_profile_names(self) -> None:
        from forgecommand import project_sources
        with self.assertRaises(project_sources.ProjectSourceError):
            project_sources.check_profiles(["default\n"], "The host")

    def test_commit_ids(self) -> None:
        from forgecommand import folder_history
        with self.assertRaises(Exception):
            folder_history.arguments("a" * 40 + "\n", "why")
        self.assertEqual("a" * 40, folder_history.arguments("a" * 40, "why")[0])

    def test_remote_links(self) -> None:
        from forgecommand import request_flow
        self.assertIsNone(request_flow.remote_branch_link("https://example.org/a/b\n", "main"))

    def test_no_match_call_on_a_pattern_anchored_with_dollar(self) -> None:
        """Python's `$` also matches before a final newline; `.match` with it lets 'name\\n' through.  `.fullmatch` everywhere."""
        def pattern_text(node: ast.expr) -> object:
            node = node.left if isinstance(node, ast.BinOp) else node          # (a pattern built with '%' keeps its anchor in the left part)
            return node.value if isinstance(node, ast.Constant) else None

        def anchored_in(tree: ast.AST) -> set[str]:
            names: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute) \
                        and node.value.func.attr == "compile" and node.value.args and str(pattern_text(node.value.args[0])).endswith("$"):
                    names.update(t.id if isinstance(t, ast.Name) else getattr(t, "attr", "") for t in node.targets)
            return names

        trees = {path: ast.parse(path.read_text(encoding="utf-8")) for path in sorted(SRC.rglob("*.py"))}
        local = {path: anchored_in(tree) for path, tree in trees.items()}
        found: list[str] = []
        for path, tree in trees.items():
            anchored = set(local[path])
            for node in ast.walk(tree):          # (a pattern imported from a sibling module counts as well)
                if isinstance(node, ast.ImportFrom) and node.level >= 1 and node.module:
                    source = path.parents[node.level - 1].joinpath(*node.module.split(".")).with_suffix(".py")
                    anchored.update(alias.asname or alias.name for alias in node.names if alias.name in local.get(source, set()))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "match"):
                    continue
                receiver = node.func.value
                name = receiver.id if isinstance(receiver, ast.Name) else getattr(receiver, "attr", "")
                literal = name == "re" and node.args and isinstance(node.args[0], ast.Constant) and str(node.args[0].value).endswith("$")
                if literal or name in anchored or name in ("pattern", "matcher"):
                    found.append(f"{path.relative_to(SRC)}:{node.lineno}")
        self.assertEqual([], found)


if __name__ == "__main__":
    logging.disable(logging.NOTSET)
    unittest.main()
