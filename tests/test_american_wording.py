"""Text a person reads is written in American English: the vision case, the ``--plain`` help, a loopback refusal and a Dashboard note."""
from __future__ import annotations

import ast
import contextlib
import io
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import admin_network, attention, cli, qualification_suite as suite, render, setup_endpoint, setup_endpoint_network

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
TEMPLATES = PACKAGE / "templates"
BRITISH = re.compile(r"(?i)\b(afterwards|acknowledgements?|behaviour\w*|labelled|ticked|ticks the|tick (the|each|\"))")
# A policy key the product reads back.
KEPT = ('"acknowledgement"', "inference_network_policy.acknowledgement", "allow_plain_http, acknowledgement,")
JS_TOKEN = re.compile(r'''//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`''', re.S)


def sentences(path: Path):
    """The string literals of a Python module or a page script that hold more than one word; docstrings and comments are not among them."""
    source = path.read_text(encoding="utf-8")
    if path.suffix == ".js":
        found = [token[1:-1] for token in JS_TOKEN.findall(source) if token[0] != "/"]
    else:
        tree = ast.parse(source)
        docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body and isinstance(node.body[0], ast.Expr)}
        found = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings]
    return [text for text in found if " " in text.strip()]


def help_of(*words: str) -> str:
    """The printed help of one command, with the line wrapping removed."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
        cli.main([*words, "--help"])
    return " ".join(out.getvalue().split())


class AmericanWordingTests(unittest.TestCase):
    def test_the_vision_case_says_color(self) -> None:
        self.assertEqual("read a generated picture: name the color of its square and the digit under it", suite.VISION_CASE_SUMMARY)
        self.assertEqual("The picture shows one colored square on a white background and one black digit under it. "
                         "Reply with only the color of the square as one word, a space, and the digit, and nothing else (example: blue 5).", suite.VISION_PROMPT)
        self.assertEqual("the reply is longer than 40 characters; it should be only the color and the digit",
                         suite.vision_failure("x" * (suite.VISION_MAX_REPLY_CHARS + 1), "blue", "5"))

    def test_every_plain_flag_says_color(self) -> None:
        for words in (("setup", "wizard"), ("setup", "kubernetes"), ("setup", "kubernetes", "restore")):
            self.assertIn("plain text: no color or escape codes", help_of(*words))

    def test_the_loopback_refusal_says_recognized(self) -> None:
        with self.assertRaises(Exception) as caught:
            setup_endpoint.parse_address("http://127.0.0.2:8000/v1")
        self.assertIn("Only those two spellings are recognized as this machine.", str(caught.exception))

    def test_the_dashboard_risk_note_says_right_away(self) -> None:
        page = (TEMPLATES / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn("High and critical plans are recorded when you confirm them, but nothing is started right away. "
                      "A plan you confirm starts on the controller's next scheduling pass. "
                      "If a plan template confirmed it, its tasks wait until an administrator releases the plan in the Agent Map "
                      "or a person confirms a corrected plan for the task.", page)

    def test_approving_for_a_folder_says_afterward(self) -> None:
        approving = attention._approving_words("SHADOW", "")[0]  # noqa: SLF001
        self.assertIn("Writing the result there is a separate step you choose afterward, and a copy", approving)

    def test_switching_plain_http_off_says_acknowledgment(self) -> None:
        plan = {"notes": [], "digest": "d"}
        page = SimpleNamespace(_network_plan_for=lambda *_: (plan, None, None))
        view = admin_network.AdminNetworkSections._p_network(page, "off", {}, None)  # noqa: SLF001
        self.assertIn("Plain HTTP is switched off and the acknowledgment is removed.", str(view))
        params = {"plan_digest": "d"}
        prepared = {"kind": "network", "target": "off", "params": {key: params.get(key) for key in admin_network._PARAMS - {"actor", "plan_digest"}},  # noqa: SLF001
                    "plan": plan, "settings": None, "problem": None}
        page = SimpleNamespace(_prepared=SimpleNamespace(value=prepared))
        with mock.patch.object(setup_endpoint_network, "apply", return_value={"backup": None, "record": None}):
            done = admin_network.AdminNetworkSections._x_network(page, SimpleNamespace(principal_id="p"), "off", params)  # noqa: SLF001
        self.assertIn("plain HTTP is switched off and the acknowledgment was removed.", done["words"])

    def test_the_trace_says_normalized_and_the_stored_event_name_stays(self) -> None:
        event = {"event_type": "TASK_CHECKS_NORMALISED", "occurred_at": "2026-01-02T03:04:05+00:00", "actor": "controller"}
        lines = render._trace({"task": {"task_id": "t", "state": "QUEUED"}, "audit_events": [event]})[0]  # noqa: SLF001
        self.assertIn("task checks normalized by controller", "\n".join(lines))
        self.assertEqual("TASK_CHECKS_NORMALISED", event["event_type"])

    def test_the_page_scripts_say_checked_afterward_and_check_mark(self) -> None:
        expected = {
            "admin.js": ("Give each person their own devices afterward.", "Jobs to use it for (none checked by default)"),
            "status.js": ("The jobs that need it now are checked.",),
            "agent-map.js": ("(green, with a checked box inside a solid ring).", "Finished and accepted (green, with a check mark).",
                             "with nothing running on it (green, with a check mark)."),
        }
        for name, phrases in expected.items():
            page = (TEMPLATES / name).read_text(encoding="utf-8")
            for phrase in phrases:
                with self.subTest(page=name, phrase=phrase):
                    self.assertIn(phrase, page)

    def test_no_sentence_in_the_modules_or_page_scripts_uses_the_british_forms(self) -> None:
        left = []
        for path in sorted([*PACKAGE.rglob("*.py"), *TEMPLATES.glob("*.js")]):
            for text in sentences(path):
                for kept in KEPT:
                    text = text.replace(kept, "")
                left.extend(f"{path.name}: {found.group(0)}" for found in BRITISH.finditer(text))
        self.assertEqual([], left)

    def test_the_corrected_sentences_stay_corrected(self) -> None:
        expected = {
            "render.py": ("Failed runtimes awaiting acknowledgment", "Afterward an administrator acknowledges the use"),
            "project_init.py": ("free afterward), so it did not start.",),
            "setup_endpoint_tls.py": ("off this machine anymore, but allow_plain_http, the acknowledgment and insecure_network stay as they are.",),
            "setup_endpoint_network.py": ("off this machine anymore, but allow_plain_http, the acknowledgment and insecure_network stay as they are.",
                                          "switch plain HTTP off and drop the acknowledgment"),
            "agent_configurations.py": ("sent as a labeled, lower-priority section of the task",),
            "review_pipeline.py": ("sent as a labeled, lower-priority section of the review input",),
            "run.py": ("sent as a labeled, lower-priority section of the planner input",),
            "project_add.py": ("you must check ",),
            "settings_store.py": ("a person who wants a new project to use the cloud selects that choice.",),
            "templates/admin.js": ("and the acknowledgment is removed.", "Written acknowledgment held: ", "Check the box for each accepted tool that only reads"),
            "templates/agent-map.js": ("Check the box to stop the running step now instead",),
            "templates/dashboard.js": ('Remove it, or check "Send anyway" for it',),
        }
        for name, phrases in expected.items():
            source = (PACKAGE / name).read_text(encoding="utf-8")
            for phrase in phrases:
                with self.subTest(file=name, phrase=phrase):
                    self.assertTrue(phrase in source, f"{name} does not say: {phrase}")


if __name__ == "__main__":
    unittest.main()
