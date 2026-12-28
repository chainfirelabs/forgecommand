"""RC-DOCS-READER: the document reader's list children, step numbers, table marks, web links and images (DOC-19)."""
from __future__ import annotations

import unittest

from forgecommand import user_docs

PATH = "docs/guides/example.md"
KNOWN = {PATH: "example", "docs/guides/other.md": "other"}
BASE = "# Title\n\nSummary.\n\n## Part\n\n"


def lint(text: str) -> tuple[dict, list[dict]]:
    document, findings = user_docs.lint_bytes(PATH, text.encode("utf-8"), KNOWN)
    assert document is not None
    return document, findings


def blocks(text: str) -> list[dict]:
    document, findings = lint(text)
    assert findings == [], findings
    return document["sections"][0]["blocks"]


def rules(text: str) -> set[str]:
    return {f["rule"] for f in lint(text)[1]}


class ItemChildTests(unittest.TestCase):
    def test_a_step_holds_a_paragraph_a_note_and_a_code_fence(self) -> None:
        text = BASE + "1. Do it.\n   More about it.\n\n   > **Note:** Careful.\n\n   ```bash\n   echo hi\n     indented\n   ```\n2. Next.\n"
        block = blocks(text)[0]
        self.assertEqual(block["type"], "steps")
        self.assertEqual(block["items"], ["Do it.", "Next."])
        self.assertNotIn("start", block)
        self.assertEqual(block["item_blocks"], [
            [{"type": "p", "text": "More about it."}, {"type": "note", "text": "Careful."}, {"type": "code", "language": "bash", "text": "echo hi\n  indented"}],
            [],
        ])

    def test_the_code_text_matches_a_fence_at_the_left_edge(self) -> None:
        inside = blocks(BASE + "1. Run.\n\n   ```bash\n   echo a\n\n   echo b\n   ```\n")[0]["item_blocks"][0][0]
        edge = blocks(BASE + "```bash\necho a\n\necho b\n```\n")[0]
        self.assertEqual(inside["text"], edge["text"])
        self.assertEqual(inside["language"], edge["language"])

    def test_blank_lines_between_children_are_fine(self) -> None:
        block = blocks(BASE + "1. One.\n\n   First.\n\n\n   Second.\n2. Two.\n")[0]
        self.assertEqual(block["items"], ["One.", "Two."])
        self.assertEqual(block["item_blocks"][0], [{"type": "p", "text": "First."}, {"type": "p", "text": "Second."}])

    def test_a_blank_line_before_the_next_item_ends_the_list_and_the_next_keeps_its_number(self) -> None:
        found = blocks(BASE + "1. One.\n   First.\n\n2. Two.\n")
        self.assertEqual([b["type"] for b in found], ["steps", "steps"])
        self.assertEqual(found[1]["start"], 2)

    def test_a_ten_item_has_an_indent_of_four(self) -> None:
        block = blocks(BASE + "10. Ten.\n    Under ten.\n")[0]
        self.assertEqual(block["start"], 10)
        self.assertEqual(block["item_blocks"], [[{"type": "p", "text": "Under ten."}]])
        self.assertIn("list", rules(BASE + "10. Ten.\n   Three only.\n"))
        self.assertEqual(blocks(BASE + "10. Ten.\n\nThree only.\n")[0]["items"], ["Ten."])

    def test_a_bullet_has_an_indent_of_two(self) -> None:
        block = blocks(BASE + "- One.\n  Under one.\n- Two.\n")[0]
        self.assertEqual(block["type"], "list")
        self.assertEqual(block["items"], ["One.", "Two."])
        self.assertEqual(block["item_blocks"], [[{"type": "p", "text": "Under one."}], []])

    def test_a_list_without_children_has_no_item_blocks(self) -> None:
        self.assertEqual(blocks(BASE + "- One.\n- Two.\n")[0], {"type": "list", "items": ["One.", "Two."]})

    def test_a_line_at_the_left_edge_ends_the_list(self) -> None:
        found = blocks(BASE + "- One.\n  Under one.\n\nAfter.\n")
        self.assertEqual([b["type"] for b in found], ["list", "p"])
        self.assertEqual(found[1]["text"], "After.")

    def test_a_nested_list_is_refused(self) -> None:
        self.assertIn("list", rules(BASE + "- One.\n  - Nested.\n"))
        self.assertIn("list", rules(BASE + "1. One.\n   1. Nested.\n"))

    def test_an_over_indented_line_is_refused(self) -> None:
        self.assertIn("list", rules(BASE + "- One.\n    Too deep.\n"))
        self.assertIn("list", rules(BASE + "1. One.\n    Too deep.\n"))
        self.assertIn("list", rules(BASE + "1. One.\n  Too shallow.\n"))
        self.assertNotIn("list", rules(BASE + "1. One.\n   Just right.\n"))


class NotTestedMarkerTests(unittest.TestCase):
    def test_the_marker_on_a_bash_fence_adds_not_tested_and_keeps_the_language(self) -> None:
        block = blocks(BASE + "```bash not-tested=needs-docker\ndocker ps\n```\n")[0]
        self.assertEqual(block, {"type": "code", "language": "bash", "text": "docker ps", "not_tested": "needs-docker", "not_tested_reason": "needs Docker"})

    def test_a_fence_without_the_marker_has_no_not_tested_key(self) -> None:
        self.assertNotIn("not_tested", blocks(BASE + "```bash\nls\n```\n")[0])

    def test_the_marker_is_read_inside_a_step(self) -> None:
        block = blocks(BASE + "1. Run it.\n\n   ```bash not-tested=needs-admin\n   sudo ls\n   ```\n")[0]
        self.assertEqual(block["item_blocks"][0], [{"type": "code", "language": "bash", "text": "sudo ls", "not_tested": "needs-admin", "not_tested_reason": user_docs.NOT_TESTED_REASONS["needs-admin"]}])

    def test_every_slug_in_the_table_is_accepted(self) -> None:
        for slug in user_docs.NOT_TESTED_REASONS:
            with self.subTest(slug=slug):
                self.assertEqual(blocks(BASE + f"```bash not-tested={slug}\nls\n```\n")[0]["not_tested"], slug)

    def test_an_unknown_slug_is_a_finding_and_names_the_list(self) -> None:
        _document, findings = lint(BASE + "```bash not-tested=because\nls\n```\n")
        self.assertEqual([f["rule"] for f in findings], [user_docs.RULE_FENCE])
        self.assertIn("needs-docker", findings[0]["message"])

    def test_the_marker_on_a_block_that_is_not_bash_is_a_finding(self) -> None:
        for language in ("text", "json", ""):
            with self.subTest(language=language):
                self.assertEqual(rules(BASE + f"```{language} not-tested=needs-docker\nx\n```\n"), {user_docs.RULE_FENCE})


class StartNumberTests(unittest.TestCase):
    def test_an_interrupted_steps_list_keeps_its_number(self) -> None:
        block = blocks(BASE + "3. Third.\n4. Fourth.\n")[0]
        self.assertEqual(block, {"type": "steps", "items": ["Third.", "Fourth."], "start": 3})

    def test_a_list_that_starts_at_one_has_no_start(self) -> None:
        self.assertEqual(blocks(BASE + "1. One.\n2. Two.\n")[0], {"type": "steps", "items": ["One.", "Two."]})


class TableRunTests(unittest.TestCase):
    def test_marks_in_cells_add_runs_with_null_for_plain_cells(self) -> None:
        block = blocks(BASE + "| Name | **Kind** |\n|---|---|\n| plain | `code` |\n| [x](other.md) | plain |\n")[0]
        self.assertEqual(block["header"], ["Name", "Kind"])
        self.assertEqual(block["rows"], [["plain", "code"], ["x", "plain"]])
        self.assertEqual(block["header_runs"], [None, [{"t": "bold", "text": "Kind"}]])
        self.assertEqual(block["row_runs"], [[None, [{"t": "code", "text": "code"}]], [[{"t": "doc", "text": "x", "doc": "other", "anchor": ""}], None]])

    def test_header_runs_only_when_the_header_holds_a_mark(self) -> None:
        block = blocks(BASE + "| *A* | B |\n|---|---|\n| 1 | 2 |\n")[0]
        self.assertIn("header_runs", block)
        self.assertNotIn("row_runs", block)

    def test_a_plain_table_keeps_the_old_shape(self) -> None:
        self.assertEqual(blocks(BASE + "| A | B |\n|---|---|\n| 1 | 2 |\n")[0], {"type": "table", "header": ["A", "B"], "rows": [["1", "2"]]})


class WebLinkTests(unittest.TestCase):
    def test_http_and_https_are_external_link_runs(self) -> None:
        for scheme in ("http", "https"):
            block = blocks(BASE + f"See [the site]({scheme}://example.test/a).\n")[0]
            self.assertEqual(block["text"], "See the site.")
            self.assertEqual(block["runs"], [{"t": "text", "text": "See "}, {"t": "link", "text": "the site", "href": f"{scheme}://example.test/a", "external": True}, {"t": "text", "text": "."}])

    def test_other_schemes_are_still_refused(self) -> None:
        self.assertIn("link-scheme", rules(BASE + "[x](javascript:alert)\n"))
        self.assertIn("link-scheme", rules(BASE + "[x](file:///etc/hosts)\n"))

    def test_a_bare_address_stays_text(self) -> None:
        self.assertEqual(blocks(BASE + "Go to https://example.test/a now.\n")[0], {"type": "p", "text": "Go to https://example.test/a now."})


class ImageTests(unittest.TestCase):
    def test_an_image_alone_on_its_line_is_a_block(self) -> None:
        self.assertEqual(blocks(BASE + "![The sign-in page](images/sign-in.png)\n")[0], {"type": "image", "src": "images/sign-in.png", "alt": "The sign-in page"})
        for name in ("a.jpg", "a.jpeg", "a.webp", "0-b.png"):
            self.assertEqual(blocks(BASE + f"![Alt](images/{name})\n")[0]["src"], f"images/{name}")

    def test_an_image_after_a_step_child_is_a_block_too(self) -> None:
        block = blocks(BASE + "1. Look.\n\n   ![Alt text](images/look.png)\n")[0]
        self.assertEqual(block["item_blocks"], [[{"type": "image", "src": "images/look.png", "alt": "Alt text"}]])

    def test_other_targets_are_refused(self) -> None:
        for target in ("https://example.test/a.png", "http://example.test/a.png", "../images/a.png", "images/../a.png", "images/sub/a.png", "images/a.svg",
                       "images/A.png", "images/a.gif", "images/.png", "a.png", "/images/a.png"):
            self.assertIn("image", rules(BASE + f"![Alt]({target})\n"), target)

    def test_an_empty_description_is_refused(self) -> None:
        self.assertIn("image", rules(BASE + "![](images/a.png)\n"))

    def test_an_image_inside_a_sentence_is_refused(self) -> None:
        self.assertIn("image", rules(BASE + "Look at ![Alt](images/a.png) here.\n"))


if __name__ == "__main__":
    unittest.main()
