"""Statements in the reference documents, compared with the code they describe: the UX contract, the Agent Map API, the context protocol, the security model, the operations documents,
the roadmap and the benchmark contract.  Reads files only; nothing here opens a database, a port or the network."""
from __future__ import annotations

import inspect
import re
import unittest
from pathlib import Path

from forgecommand import agent_map, credentials, model_change, skill_store

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SRC = ROOT / "src" / "forgecommand"
NUMBERS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19}


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def flat(text: str) -> str:
    return " ".join(text.split())


def section(text: str, heading_start: str) -> str:
    """The text from the heading that starts with ``heading_start`` to the next heading."""
    start = text.index(heading_start)
    following = re.search(r"^#{1,6} ", text[start + len(heading_start):], re.M)
    return text[start:] if following is None else text[start:start + len(heading_start) + following.start()]


def slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


class UxContract(unittest.TestCase):
    def test_the_model_swap_section_says_the_automatic_return_is_not_built(self) -> None:
        advance = inspect.getsource(model_change)
        self.assertEqual([], re.findall(r"(?<!def )(?<![\w.])rollback\(settings", advance[:advance.index("def rollback(")]), "the change flow now rolls back by itself; revisit the contract")
        swap = flat(section(read(DOCS / "ux-contract-v1.0.md"), "### Model swap"))
        self.assertIn("not part of this release", swap)
        self.assertIn("`forgecommand model rollback`", swap)


class AgentMapApi(unittest.TestCase):
    DOC = read(DOCS / "agent-map-api.md")

    def test_the_acceptance_row_counts_the_conditions_of_the_code(self) -> None:
        row = next(line for line in self.DOC.splitlines() if line.startswith("| A1 "))
        word = re.search(r"all (\w+) conditions", row)
        self.assertIsNotNone(word, row)
        self.assertEqual(len(agent_map.CONDITIONS), NUMBERS[word.group(1)], row)

    def test_the_list_of_packages_is_counted_correctly(self) -> None:
        scope = section(self.DOC, "## 14. Scope and acceptance")
        scope = scope[:scope.index("**Acceptance.**")]
        counts = re.search(r"(\w+) packages the stage was built in \(FC-22\.1 to FC-22\.5\) and (\w+) later changes", flat(scope))
        self.assertIsNotNone(counts, "the sentence before the list does not count its items")
        self.assertEqual(len(re.findall(r"^- ", scope, re.M)), NUMBERS[counts.group(1)] + NUMBERS[counts.group(2)])

    def test_the_introduction_points_at_no_guide_above_it(self) -> None:
        self.assertNotIn("guide above", self.DOC[:self.DOC.index("## 1. ")])


class ContextProtocol(unittest.TestCase):
    def test_every_repository_document_it_names_exists(self) -> None:
        named = re.findall(r"`(docs/[^`\s]+\.md)`", read(DOCS / "architecture" / "context-protocol.md"))
        self.assertTrue(named)
        self.assertEqual([], [name for name in named if not (ROOT / name).is_file()])


class SecurityModel(unittest.TestCase):
    DOC = read(DOCS / "security-model" / "README.md")

    def test_the_constant_time_check_is_said_of_the_tag(self) -> None:
        source = inspect.getsource(credentials.decrypt_seed)
        self.assertLess(source.index("compare_digest(expected, tag)"), source.index("return bytes("))
        sentences = [item for item in re.split(r"(?<=\.) ", flat(section(self.DOC, "### Password sign-in"))) if "constant time" in item and "decrypted" in item]
        self.assertEqual(1, len(sentences), sentences)
        self.assertIn("The tag is verified", sentences[0])

    def test_the_tool_gateway_is_described_as_part_of_this_source(self) -> None:
        self.assertTrue((SRC / "runtime" / "tool_gateway.py").is_file())
        loading = flat(section(self.DOC, "### Skills and tool connections, loading"))
        self.assertNotIn("source of branch", loading)
        self.assertIn("`src/forgecommand/runtime/tool_gateway.py`", loading)

    def test_the_gateway_section_uses_no_planning_labels_and_waits_for_no_decision(self) -> None:
        self.assertIn("refuse_started_with_key", read(SRC / "dispatch.py"))
        gateway = flat(section(self.DOC, "### Skills and tool connections, tool gateway"))
        self.assertEqual([], re.findall(r"\((?:[SQ]\d)(?:, [SQ]\d)*\)", gateway))
        self.assertNotIn("until a row decides", gateway)
        self.assertNotIn("until it is answered", gateway)
        self.assertIn("started program with a stored key does not start", gateway)

    def test_the_plan_template_section_knows_that_jobs_can_be_submitted(self) -> None:
        self.assertIn('specs["job.submit"]', read(SRC / "intents.py"))
        template = flat(section(self.DOC, "### Automation authority is bounded by a confirmed plan template"))
        self.assertNotIn("later release", template)
        self.assertIn("`job.submit`", template)

    def test_the_writable_folder_list_is_not_called_without_effect(self) -> None:
        for name in ("folder_import.py", "folder_write.py"):
            self.assertIn("wf.check(", read(SRC / name), name)
        self.assertIn('specs["folder.write"]', read(SRC / "intents.py"))
        writable = flat(section(self.DOC, "### Writable folders"))
        self.assertNotIn("nothing is imported from or written to a folder", writable)
        self.assertIn("`folder.write`", writable)


class OperationsDocuments(unittest.TestCase):
    LIFECYCLE = read(DOCS / "guides" / "administer-from-the-cli.md")

    def test_a_migration_said_to_be_above_is_above_and_the_named_file_exists(self) -> None:
        for match in re.finditer(r"migration (\d{3}), above", self.LIFECYCLE):
            self.assertIn(match.group(1), self.LIFECYCLE[:match.start()], match.group(0))
        named = re.findall(r"`(\d{3}_\w+\.sql)`", self.LIFECYCLE + read(DOCS / "guides" / "install.md") + read(DOCS / "guides" / "security-assessments.md"))
        self.assertEqual([], [name for name in named if not (SRC / "migrations" / name).is_file()])

    def test_every_heading_has_a_blank_line_before_it(self) -> None:
        lines, fenced, crowded = self.LIFECYCLE.splitlines(), False, []
        for number, line in enumerate(lines):
            if line.startswith("```"):
                fenced = not fenced
            elif not fenced and number and re.match(r"#{1,6} ", line) and lines[number - 1].strip():
                crowded.append(line)
        self.assertEqual([], crowded)

    def test_the_agent_created_capacity_names_the_registry_limit_of_the_code(self) -> None:
        self.assertEqual(200, skill_store.MAX_ENTRIES)
        self.assertIn("at most 256 KiB", read(DOCS / "guides" / "install.md"))

    def test_a_missing_skill_package_is_said_to_stop_the_step(self) -> None:
        self.assertIn("Its stored package is missing or damaged", read(SRC / "skill_loading.py"))
        paragraph = next(line for line in self.LIFECYCLE[self.LIFECYCLE.index("A backup made by an older release"):].split("\n"))
        self.assertNotIn("nothing uses the package", flat(paragraph))
        self.assertIn("does not start", flat(paragraph))

    def test_the_pod_only_text_links_to_a_security_model_section_that_exists(self) -> None:
        text = flat(read(DOCS / "operations" / "README.md"))
        link = re.search(r"controller quarantines, verifies and reviews\. See the \[security model\]\(\.\./security-model/README\.md#([^)]+)\)", text)
        self.assertIsNotNone(link, "no link after the pod-only trust sentence")
        headings = re.findall(r"^#{1,6} (.+)$", read(DOCS / "security-model" / "README.md"), re.M)
        self.assertIn(link.group(1), [slug(item) for item in headings])


class Roadmap(unittest.TestCase):
    DOC = read(ROOT / "docs" / "development" / "changelog-history.md")      # (the dated per-slice log; CHANGELOG.md is the short user-facing file)

    def test_a_gateway_that_is_in_the_source_is_not_said_to_be_elsewhere_or_still_deferred(self) -> None:
        self.assertTrue((SRC / "runtime" / "tool_gateway.py").is_file())
        self.assertNotIn("not on `main`", self.DOC)
        self.assertNotIn("stays deferred", self.DOC)

    def test_assessment_steps_that_are_in_the_source_are_not_said_to_follow(self) -> None:
        self.assertTrue((SRC / "migrations" / "067_assessment_steps.sql").is_file())
        self.assertIn("FC-27.2: ", self.DOC)
        self.assertNotIn("is in work: FC-27.1", self.DOC)
        self.assertNotIn("and an optional gate) follows", self.DOC)

    def test_current_work_file_says_where_planned_work_and_limits_are_kept(self) -> None:
        current = read(ROOT / "ROADMAP.md")
        self.assertIn("Planned work is in TODO.md and current limits are in LIMITATIONS.md", current)
        self.assertIn("### Slices in this release", self.DOC)


class BenchmarkContract(unittest.TestCase):
    DOC = flat(read(DOCS / "platform-benchmark-qualification.md"))

    def test_the_recommendation_limit_is_said_once_before_the_pack_is_described(self) -> None:
        opening = self.DOC[:self.DOC.index("## Platform Quick v1")]
        self.assertEqual(1, len(re.findall(r"(?:They|Recommendations) never activate", opening)))


if __name__ == "__main__":
    unittest.main()
