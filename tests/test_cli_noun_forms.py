"""FC-37.8a1: one form per command noun (authority part).

``repos``, ``tasks``, bare ``workers``, ``workers-drain``, ``workers-resume`` and ``models change`` keep working, but ``main`` rewrites them to
``repo list``, ``task list``, ``workers list``, ``workers drain``, ``workers resume`` and ``models edit`` straight after parsing, so everything after
that (read-only handling, --reason rules, identity binding, output mode, dispatch, rendering, the invocation log) sees one path per action.
"""
from __future__ import annotations

import io
import json
import os
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from forgecommand import cli
from forgecommand.controller import Controller
from tests import fast_fixtures
from tests.test_models_jobs_cli import ModelsJobsWorld
from tests.test_settings_cli import SettingsCliWorld

PAIRS = (
    (("repos",), ("repo", "list")),
    (("tasks",), ("task", "list")),
    (("workers",), ("workers", "list")),
    (("workers-drain",), ("workers", "drain")),
    (("workers-resume",), ("workers", "resume")),
    (("models", "change", "x", "--model", "m"), ("models", "edit", "x", "--model", "m")),
)
CANONICAL_FIELDS = {"repo", "task", "workers", "models"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _parse(tokens: tuple[str, ...]):
    args, extra = cli.build_parser().parse_known_args(list(tokens))
    return cli._canonical_forms(args), extra


class ParseTests(unittest.TestCase):
    def test_old_and_new_forms_give_the_same_path_and_arguments(self) -> None:
        for old, new in PAIRS:
            with self.subTest(old=old):
                old_args, old_extra = _parse(old)
                new_args, new_extra = _parse(new)
                self.assertEqual(([], []), (old_extra, new_extra))
                self.assertEqual(cli._command_path(new_args), cli._command_path(old_args))
                self.assertEqual(vars(new_args), vars(old_args))

    def test_the_canonical_paths_are_the_new_forms(self) -> None:
        for old, new in PAIRS:
            self.assertEqual(new[:2], cli._command_path(_parse(old)[0]))

    def test_bare_workers_still_parses_and_the_group_has_three_verbs(self) -> None:
        self.assertEqual(("workers", "list"), cli._command_path(_parse(("workers",))[0]))
        for verb in ("list", "drain", "resume"):
            self.assertEqual(("workers", verb), cli._command_path(_parse(("workers", verb))[0]))
        with self.assertRaises(SystemExit):
            with redirect_stderr(io.StringIO()):
                cli.build_parser().parse_args(["workers", "nonsense"])

    def test_inspection_names_are_exact_paths(self) -> None:
        for tokens, name in ((("task", "list"), "task list"), (("workers", "list"), "workers list"), (("repo", "list"), "repo list"), (("tasks",), "task list"), (("workers",), "workers list"), (("repos",), "repo list")):
            self.assertEqual(name, cli._inspection_name(_parse(tokens)[0]), tokens)
        for tokens in (("workers", "drain"), ("workers", "resume"), ("workers-drain",), ("task", "add", "--brief", "b.json")):
            self.assertIsNone(cli._inspection_name(_parse(tokens)[0]), tokens)


class ListTests(SettingsCliWorld):
    def run_cli(self, *args: str, json_output: bool) -> tuple[int, str, str, list]:
        calls: list = []
        real = Controller.from_root.__func__

        def spy(klass, root, *a, **k):
            calls.append(("read_only" if k.get("read_only") else "writing"))
            return real(klass, root, *a, **k)
        with patch.object(Controller, "from_root", classmethod(spy)):
            code, out, err = self.cli(*args, json_output=json_output)
        return code, out, err, calls

    def test_each_list_gives_the_same_output_read_only(self) -> None:
        for old, new in ((("repos",), ("repo", "list")), (("tasks",), ("task", "list")), (("workers",), ("workers", "list")), (("workers",), ("workers",))[:1] + (("workers", "list"),)):
            for json_output in (True, False):
                with self.subTest(old=old, json=json_output):
                    a = self.run_cli(*old, json_output=json_output)
                    b = self.run_cli(*new, json_output=json_output)
                    self.assertEqual(0, a[0], a[1] + a[2])
                    self.assertEqual(a[:3], b[:3])
                    self.assertEqual(["read_only"], a[3])
                    self.assertEqual(["read_only"], b[3])

    def test_repos_lists_the_fixture_repositories(self) -> None:
        code, out, err, _ = self.run_cli("repos", json_output=True)
        self.assertEqual(0, code, err)
        self.assertGreaterEqual(len(json.loads(out)), 1)


class DrainResumeTests(SettingsCliWorld):
    def run_with_spy(self, *args: str):
        submitted: list = []
        real = cli._submit_local

        def spy(service, state_dir, intent_type, target, params, **kw):
            submitted.append((intent_type, target, dict(params), kw.get("key")))
            return real(service, state_dir, intent_type, target, params, **kw)
        with patch.object(cli, "_submit_local", spy):
            code, out, err = self.cli(*args)
        return code, out, err, submitted

    def switches(self):
        return [tuple(row) for row in self.db.query("SELECT key,value FROM controller_metadata WHERE key IN ('workers_drain') ORDER BY key")]

    def audit_types(self):
        return [row[0] for row in self.db.query("SELECT event_type FROM audit_events ORDER BY rowid")]

    def test_drain_and_resume_submit_the_same_intent_and_audit_in_both_forms(self) -> None:
        for old, new, intent in ((("workers-drain",), ("workers", "drain"), "controller.drain"), (("workers-resume",), ("workers", "resume"), "controller.undrain")):
            runs = []
            for form in (old, new):
                if intent == "controller.undrain":       # start from a drained controller
                    self.cli("workers", "drain")
                before = len(self.audit_types())
                code, out, err, submitted = self.run_with_spy(*form)
                runs.append((code, out, re.sub(r"intent-[0-9a-f]{32}", "intent-ID", err), submitted, self.audit_types()[before:], self.switches()))
                self.cli("workers", "resume") if intent == "controller.drain" else None
            with self.subTest(intent=intent):
                self.assertEqual(0, runs[0][0], runs[0][1] + runs[0][2])
                self.assertEqual([(intent, "controller", {}, None)], runs[0][3])
                self.assertEqual(runs[0], runs[1])

    def test_a_refused_drain_is_refused_the_same_way(self) -> None:
        outcomes = []
        for form in (("workers-drain",), ("workers", "drain")):
            with patch.object(cli, "_controller_intents", side_effect=cli._CliRefusal("NOT_ALLOWED", "The controller refused this change.")):
                outcomes.append(self.cli(*form))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertNotEqual(0, outcomes[0][0])


class ModelsEditTests(ModelsJobsWorld):
    def test_models_change_and_edit_make_the_same_history_row(self) -> None:
        rows = []
        for verb in ("change", "edit"):
            self.assertEqual(0, self.add_tool(f"tool-{verb}")[0])
            code, out, err = self.cli("models", verb, f"tool-{verb}", "--model", "other-model", "--yes")
            self.assertEqual(0, code, out + err)
            current = self.store().current()
            entry = next(item for item in current.connections if item["id"] == f"tool-{verb}")
            rows.append((code, entry["model"], self.store().history(1)[0]["summary"].replace(f"tool-{verb}", "X") if "summary" in self.store().history(1)[0] else None))
        self.assertEqual(rows[0], rows[1])
        self.assertEqual("other-model", rows[1][1])

    def test_unknown_connection_is_refused_the_same_way(self) -> None:
        a = self.cli("models", "change", "nobody", "--model", "other", "--yes")
        b = self.cli("models", "edit", "nobody", "--model", "other", "--yes")
        self.assertEqual(a, b)
        self.assertNotEqual(0, a[0])


class InstrumentedPipelineTests(SettingsCliWorld):
    """Every stage after parsing sees only the canonical fields for an old form (S3)."""

    def test_only_canonical_fields_reach_every_stage(self) -> None:
        seen: dict[str, list] = {"path": [], "reason": [], "bind": [], "main": [], "log": []}

        def snapshot(args):
            return (args.command, {k: v for k, v in vars(args).items() if k.endswith("_command")})
        real = {name: getattr(cli, name) for name in ("_command_path", "_require_reason_unless_guided", "_bind_operator_identity", "_main", "_log_invocation")}

        def wrap(key, name, index):
            def inner(*a, **k):
                seen[key].append(snapshot(a[index]))
                return real[name](*a, **k)
            return inner
        for old in (("repos",), ("tasks",), ("workers",), ("workers-drain",), ("workers-resume",)):
            for key in seen:
                seen[key].clear()
            with patch.object(cli, "_command_path", wrap("path", "_command_path", 0)), patch.object(cli, "_require_reason_unless_guided", wrap("reason", "_require_reason_unless_guided", 1)), \
                    patch.object(cli, "_bind_operator_identity", wrap("bind", "_bind_operator_identity", 0)), patch.object(cli, "_main", wrap("main", "_main", 0)), \
                    patch.object(cli, "_log_invocation", wrap("log", "_log_invocation", 0)):
                out, err = io.StringIO(), io.StringIO()
                with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}), redirect_stdout(out), redirect_stderr(err):
                    code = cli.main(["--root", str(self.root), *old])
            with self.subTest(old=old):
                self.assertEqual(0, code, out.getvalue() + err.getvalue())
                for key, snaps in seen.items():
                    self.assertTrue(snaps, key)
                    for command, fields in snaps:
                        self.assertIn(command, CANONICAL_FIELDS, key)
                        self.assertEqual(1, len(fields), (key, fields))
                        self.assertNotIn(command, {"repos", "tasks", "workers-drain", "workers-resume"})
                self.assertEqual({tuple(seen["main"][0][1].items())}, {tuple(s[1].items()) for s in seen["path"]})

    def test_models_change_is_rewritten_before_the_stages(self) -> None:
        args, _ = _parse(("models", "change", "x"))
        self.assertEqual(("models", "edit"), cli._command_path(args))


class _Tty(io.StringIO):
    def __init__(self, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


OLD_ONLY = ("repos", "tasks", "workers-drain", "workers-resume")


class PointerHelpHintTests(unittest.TestCase):
    """FC-37.8a2: stderr pointer (D5), old forms hidden from help (D6), wrong-noun hints exiting 2 (D7)."""

    def _main(self, tokens: tuple[str, ...], tty: bool) -> tuple[int, str, str]:
        out, err = io.StringIO(), _Tty(tty)

        def stop(args):
            return 0
        with redirect_stdout(out), redirect_stderr(err), patch.object(cli, "_main", stop), patch.object(cli, "_bind_operator_identity", lambda a: None), \
                patch.object(cli, "_require_reason_unless_guided", lambda p, a: None), patch.object(cli, "_log_invocation", lambda a, s: s):
            try:
                code = cli.main(list(tokens))
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def test_pointer_once_on_a_terminal_only_for_old_forms(self) -> None:
        for old, new in PAIRS:
            old_text = " ".join(old[:2] if old[0] == "models" else old[:1])
            new_text = " ".join(new[:2])
            with self.subTest(old=old):
                code, out, err = self._main(old, tty=True)
                self.assertEqual(0, code, err)
                self.assertEqual(1, err.count("\n"), err)
                self.assertEqual(f'Note: "forgecommand {old_text}" is an old form; use "forgecommand {new_text}" (same result). The old form keeps working in this release.\n', err)
                self.assertNotIn("old form", out)
                self.assertEqual("", self._main(old, tty=False)[2])
                self.assertEqual("", self._main(new, tty=True)[2])
                self.assertEqual("", self._main(new, tty=False)[2])

    def test_no_pointer_for_help_or_invalid_invocation(self) -> None:
        for tokens in (("repos", "--help"), ("models", "change", "--help"), ("models", "change"), ("workers", "foo"), ("tasks", "add", "x")):
            with self.subTest(tokens=tokens):
                code, out, err = self._main(tokens, tty=True)
                self.assertNotIn("old form; use", err)
                self.assertNotIn("old form; use", out)

    def test_top_level_and_models_help_hide_old_forms(self) -> None:
        for tokens, hidden in (((), OLD_ONLY), (("models",), ("change",))):
            code, out, err = self._main((*tokens, "--help"), tty=False)
            self.assertEqual(0, code)
            for name in hidden:
                with self.subTest(tokens=tokens, name=name):
                    self.assertIsNone(re.search(rf"(?m)(^\s+{re.escape(name)}\s)|[{{,]{re.escape(name)}[,}}]", out), out)
        self.assertIn("workers", self._main(("--help",), tty=False)[1])

    def test_old_form_help_names_its_replacement(self) -> None:
        for old, new in PAIRS:
            if old[0] == "workers" and len(old) == 1:
                continue
            tokens = old[:2] if old[0] == "models" else old[:1]
            with self.subTest(old=tokens):
                code, out, err = self._main((*tokens, "--help"), tty=True)
                self.assertEqual(0, code)
                self.assertEqual("", err)
                expected = f'Old form of "forgecommand {" ".join(new[:2])}"; use that instead.'
                self.assertIn(expected, out)
                self.assertEqual(expected, out.split("\n\n")[1].strip().split("\n")[0])

    def test_wrong_noun_words_stop_with_a_hint_and_exit_2(self) -> None:
        cases = (
            (("tasks", "add", "x", "--y"), 'did you mean "forgecommand task add x --y"?'),
            (("repos", "add", "x"), 'did you mean "forgecommand repo add x"?'),
            (("workers-drain", "foo"), 'did you mean "forgecommand workers drain foo"?'),
            (("workers-resume", "foo", "--z"), 'did you mean "forgecommand workers resume foo --z"?'),
            (("workers", "foo"), 'forgecommand workers list'),
        )
        for tokens, expected in cases:
            with self.subTest(tokens=tokens):
                code, out, err = self._main(tokens, tty=True)
                self.assertEqual(2, code)
                self.assertEqual("", out)
                self.assertIn(expected, err)
                self.assertNotIn("old form; use", err)


if __name__ == "__main__":
    unittest.main()
