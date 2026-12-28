"""M5-IDENTITY-DOCS (ECO-D-187): the words a person reads at release.

The changelog's development log lives in the archive; the README starts a new person at the user guide; user-visible text says no "beta" or "beta-2.0"
(persisted identifiers such as ``beta-2.0-v1`` stay); shipped guides name no private deployment repository; the settings-import example posts to the
signed-in listener; the UX contract names things the templates show; and the two reflink test modules skip, with a reason, where no reflink folder is set.
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "forgecommand"
DOCS = ROOT / "docs"

# Persisted identifiers that keep their name (they sit in files, audit rows and schemas that already exist); removed before the scan.
PERSISTED = ("beta-2.0-v1", "beta-2.0-local.json", "beta-2.0-execution-policy.json", "beta-2.0-local", "beta-2.0-current-stack", "deployment-profiles/beta-2.0-local",
             "v1beta", "storageclass.beta.kubernetes.io")
WORD = re.compile(r"\bbeta\b", re.IGNORECASE)


def without_persisted(text: str) -> str:
    for token in PERSISTED:
        text = text.replace(token, "")
    return text


def user_documents() -> list[Path]:
    listed = [line.strip() for line in (DOCS / "USER-DOCS.txt").read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    return [ROOT / "README.md"] + [ROOT / name for name in listed]


class ChangelogTests(unittest.TestCase):
    def test_the_changelog_is_short_and_has_a_section_per_release(self) -> None:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertNotIn("](docs/archive", text, "no link may point into the removed folder")
        for heading in ("## \\[1.0.0]", "## \\[0.4.0]", "## \\[Unreleased]"):      # (the bracket is escaped so the Docs page does not read it as a link)
            self.assertIn(heading, text)
        self.assertLess(len(text.split()), 1500, "CHANGELOG.md is the short user-facing file; the dated log is in docs/development/changelog-history.md")
        self.assertEqual([ln[:60] for ln in text.splitlines() if re.match(r"- \d{4}-\d{2}-\d{2}", ln)], [], "no dated slice entry in the short changelog")

    def test_the_development_log_is_in_git_history_and_named(self) -> None:
        text = (ROOT / "docs" / "development" / "changelog-history.md").read_text(encoding="utf-8")
        self.assertFalse((DOCS / "archive").exists())
        self.assertIn("is in git history at commit c9cb0eeb", text)
        self.assertNotIn("](docs/archive", text, "no link may point into the removed folder")
        self.assertIn("## [1.0.0]", text)
        self.assertIn("## [0.4.0]", text, "the development releases are summarized below 1.0.0")
        self.assertIn("## [Unreleased]", text)
        entries = [ln for ln in text.splitlines() if re.match(r"- \d{4}-\d{2}-\d{2}", ln)]
        self.assertTrue(entries, "the history lists dated slice entries under each version")
        long = [ln[:80] for ln in entries if len(ln) > 500]
        self.assertEqual(long, [], "a dated slice entry is one line of one or two sentences (ECO-D-516)")

    def test_the_release_text_names_no_branch_or_review_identifier(self) -> None:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        for needle in ("not merged", "ECO-D-", "Sol ", "postm2/", "phase4/"):
            self.assertNotIn(needle, text)

    def test_the_release_section_says_what_this_release_is(self) -> None:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        section = text.split("## \\[1.0.0]", 1)[1].split("\n## \\[", 1)[0]
        self.assertIn("1.0.0", section)
        self.assertIn("follow the setup wizard", section)      # (the short changelog says it this way; the old long one named the command)


class ReadmeTests(unittest.TestCase):
    def test_learn_more_points_at_the_user_guide_not_the_development_state(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        start = text.split("## Learn more", 1)[1].split("\n## ", 1)[0]
        self.assertNotIn("docs/state/", start)
        self.assertIn("docs/guides/ask-for-work.md", start)
        self.assertNotIn("docs/workstation-user-guide.md", start, "README points at the guides the Docs page serves")
        self.assertIn("docs/guides/install.md", start)
        self.assertIn("forgecommand status", text, "the opening questions say how to see the state of an installation")


class NoBetaWordsTests(unittest.TestCase):
    def test_no_user_visible_string_in_the_source_says_beta(self) -> None:
        found = []
        for path in sorted(SRC.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            docstrings = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body and isinstance(node.body[0], ast.Expr) \
                        and isinstance(getattr(node.body[0], "value", None), ast.Constant) and isinstance(node.body[0].value.value, str):
                    docstrings.add(id(node.body[0].value))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings and WORD.search(without_persisted(node.value)):
                    found.append(f"{path.relative_to(ROOT)}:{node.lineno}: {node.value[:80]}")
        self.assertEqual([], found)

    def test_no_user_document_says_beta(self) -> None:
        found = []
        for path in user_documents() + [DOCS / "README.md"]:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if WORD.search(without_persisted(line)):
                    found.append(f"{path.relative_to(ROOT)}:{number}")
        self.assertEqual([], found)


class DeploymentRepositoryTests(unittest.TestCase):
    def test_shipped_guides_and_deployment_options_name_no_private_repository(self) -> None:
        found = []
        for path in user_documents() + [DOCS / "deployment-options.md"]:
            if re.search(r"deployment\s+repository|gateway-tls\.sh", path.read_text(encoding="utf-8"), re.IGNORECASE):
                found.append(str(path.relative_to(ROOT)))
        self.assertEqual([], found)


class SettingsImportGuideTests(unittest.TestCase):
    def test_no_post_example_names_the_read_only_loopback_port(self) -> None:
        for path in user_documents():
            text = path.read_text(encoding="utf-8")
            for block in re.findall(r"```(?:bash|sh)(?:[ \t][^\n]*)?\n(.*?)```", text, re.DOTALL):
                if re.search(r"-X\s+POST|--data", block):
                    self.assertNotIn(":8765", block, f"{path.name}: a POST example names the read-only listener")

    def test_the_upload_route_is_listed_among_the_gateway_posts(self) -> None:
        self.assertIn("/api/v1/uploads", (DOCS / "guides" / "setup-wizard.md").read_text(encoding="utf-8"))


class UxContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = " ".join((DOCS / "ux-contract-v1.0.md").read_text(encoding="utf-8").split())

    def test_it_no_longer_calls_shipped_things_roadmap_work(self) -> None:
        self.assertNotIn("remain roadmap work", self.text)

    def test_the_sidebar_lists_what_chrome_has(self) -> None:
        for name in ("Review", "Skills and Tools", "Environments"):
            self.assertIn(name, self.text.split("### The sidebar and a safety bar", 1)[1][:1500])

    def test_status_matches_the_page(self) -> None:
        self.assertNotIn("folded **More detail**", self.text)
        self.assertNotIn("never changes anything", self.text)

    def test_the_plus_menu_attaches_files_and_images(self) -> None:
        self.assertNotIn("cannot be attached to a message yet", self.text)

    def test_the_agent_map_is_a_sidebar_item_and_the_action_is_cancel(self) -> None:
        self.assertNotIn("a link in the header next to Status", self.text)
        self.assertNotIn("**Release hold**, **Stop**, **Respond**", self.text)


class ReflinkModulesTests(unittest.TestCase):
    def test_both_modules_skip_with_a_reason_when_no_reflink_folder_is_set(self) -> None:
        env = {key: value for key, value in os.environ.items() if key != "FC_TEST_REFLINK_DIR"}
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT), env.get("PYTHONPATH", "")])
        for module in ("tests.test_px11_worker_reflink", "tests.test_px11_worker_reflink_evidence"):
            done = subprocess.run([sys.executable, "-m", "unittest", module, "-v"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=240, check=False)
            self.assertEqual(0, done.returncode, module + "\n" + done.stderr[-1500:])
            self.assertIn("skipped", done.stderr)
            self.assertIn("FC_TEST_REFLINK_DIR", done.stderr)
            self.assertNotIn("FAIL", done.stderr)


if __name__ == "__main__":
    unittest.main()
