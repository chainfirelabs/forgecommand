"""Issue row 143: the guided steps name guide headings that exist, and carry the container form in a container."""
from __future__ import annotations

import inspect
import os
import re
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import fleet_requalify as fr

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ROOT / "docs" / "guides"
GUIDES = {"fleet qualification guide": "fleet-qualification.md", "model server changes guide": "model-server-changes.md",
          "agent tool guide": "agent-tool.md", "install guide": "install.md"}
PLAIN_NAME = "_guided_plain"
GUIDED_NAME = "_guided"
CONTAINER_FORM ="docker compose exec forgecommand forgecommand"


def headings(name: str) -> set[str]:
    text = (SHIPPED / name).read_text(encoding="utf-8")
    return {line.lstrip("#").strip() for line in text.splitlines() if re.match(r"#{1,6} ", line)}


class GuideHeadingTests(unittest.TestCase):
    def test_every_named_heading_exists_in_the_served_docs(self) -> None:
        source = inspect.getsource(getattr(fr, PLAIN_NAME))
        self.assertNotIn("user guide", source)
        named = re.findall(r"\((?:[^()']*; )?(" + "|".join(GUIDES) + r"), '([^']+)'\)", source)
        self.assertGreaterEqual(len(named), 6)
        for guide, heading in named:
            with self.subTest(guide=guide, heading=heading):
                self.assertIn(heading, headings(GUIDES[guide]))


class OtherHintTests(unittest.TestCase):
    OTHER = {**GUIDES, "machines guide": "machines.md", "command line guide": "administer-from-the-cli.md", "setup wizard guide": "setup-wizard.md"}

    def test_hints_in_other_modules_name_existing_headings(self) -> None:
        for module in ("operator_state.py", "doctor.py", "qualification_run.py"):
            source = (ROOT / "src" / "forgecommand" / module).read_text(encoding="utf-8")
            self.assertNotIn("user guide", source)
            named = re.findall(r"\((?:see (?:the )?)?(" + "|".join(self.OTHER) + r"), '(.+?)'\)", source)
            self.assertTrue(named, module)
            for guide, heading in named:
                with self.subTest(module=module, guide=guide, heading=heading):
                    self.assertIn(heading, headings(self.OTHER[guide]))


class ServedGuideNameTests(unittest.TestCase):
    SRC = ROOT / "src" / "forgecommand"
    SERVED = {**OtherHintTests.OTHER}

    def sources(self) -> list[Path]:
        return [p for p in sorted(self.SRC.rglob("*")) if p.suffix in (".py", ".js", ".html") and "docs_shipped" not in p.parts]

    def test_no_hint_names_a_guide_that_is_not_served(self) -> None:
        for path in self.sources():
            text = path.read_text(encoding="utf-8")
            for guide in re.findall(r"\((?:see (?:the )?)?([a-z][a-z ]*? guide), ['\"]", text):
                with self.subTest(file=path.name, guide=guide):
                    self.assertIn(guide, self.SERVED)

    def test_every_heading_a_hint_names_exists(self) -> None:
        for path in self.sources():
            text = path.read_text(encoding="utf-8")
            for guide, heading in re.findall(r"\((?:see (?:the )?)?([a-z][a-z ]*? guide), ['\"](.+?)['\"]\)", text):
                if guide in self.SERVED:
                    with self.subTest(file=path.name, guide=guide, heading=heading):
                        self.assertIn(heading, headings(self.SERVED[guide]))

    def test_the_old_operations_guide_wording_is_gone(self) -> None:
        for module in ("fleet_requalify.py", "operator_state.py", "qualification_gate.py"):
            with self.subTest(module=module):
                self.assertNotIn("operations guide", (self.SRC / module).read_text(encoding="utf-8"))
        for path in self.sources():
            with self.subTest(file=path.name):
                self.assertNotIn("(operations guide)", path.read_text(encoding="utf-8"))
                self.assertNotIn("(user guide", path.read_text(encoding="utf-8"))


class ContainerFormTests(unittest.TestCase):
    CODES = (fr.NO_ACTIVE_FLEET, fr.FLEET_DEACTIVATED, fr.IDENTITY_CHANGED, fr.UNSUPPORTED_SUITE, fr.POLICY_MINIMUM, fr.SERVICE_UNIT_UNKNOWN, fr.AGENT_TOOL_UNRECORDED)

    def steps(self, code: str, container: bool) -> str:
        env = {k: v for k, v in os.environ.items() if k != "FORGECOMMAND_CONTAINER"}
        if container:
            env["FORGECOMMAND_CONTAINER"] = "1"
        with patch.dict(os.environ, env, clear=True):
            return " ".join(getattr(fr, GUIDED_NAME)(code, "model-server-1", "fleet-one", None, "my-deployment", [("fleet-one", "model-server-1")])[1])

    def test_container_mode_prints_the_container_form(self) -> None:
        for code in self.CODES:
            with self.subTest(code=code):
                text = self.steps(code, True)
                self.assertIn(f"`{CONTAINER_FORM} ", text)
                self.assertNotRegex(text, r"`forgecommand ")

    def test_normal_mode_prints_plain_forgecommand(self) -> None:
        for code in self.CODES:
            with self.subTest(code=code):
                text = self.steps(code, False)
                self.assertNotIn("docker compose", text)
                self.assertRegex(text, r"`forgecommand ")


if __name__ == "__main__":
    unittest.main()
