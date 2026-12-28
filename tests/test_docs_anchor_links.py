"""Every link in the docs tree that names an anchor resolves to a heading of the file it points to.

The guard reads the Markdown files of the docs tree (the guides, the READMEs, and the shipped copy of the guides), skips fenced and inline code, and checks each relative link that carries an
anchor, and each bare same-file anchor, against the headings of the target file.  The allowed anchor forms follow where the LINKING document is read: a document read on the code host uses the code-host slug
(``tests.test_assessment_docs.slug``); a shipped copy uses the docs reader's slug (``user_docs.heading_slug``, the same rule); a source guide that has a shipped copy accepts either.  The history folders are out of scope.
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

from forgecommand import user_docs
from forgecommand.user_docs import heading_slug as reader_slug
from tests.test_assessment_docs import slug as code_slug

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SHIPPED = ROOT / "src" / "forgecommand" / "docs_shipped" / "docs"
HISTORY = ("state", "implementation", "development", "reference")      # history folders, owned elsewhere
HISTORY_FILES = ("validation.md",)
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
# Links to a file that does not exist are a separate check.  The tree has none today, so the skip list is empty.
MISSING_FILE_SKIP: frozenset[str] = frozenset()


def tree_files(docs: Path, shipped: Path, readme: Path) -> list[Path]:
    found = [readme] if readme.is_file() else []
    for base in (docs, shipped):
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.md")):
            parts = path.relative_to(base).parts
            if base == docs and (parts[0] in HISTORY or parts[0] in HISTORY_FILES):
                continue
            found.append(path)
    return found


def prose(text: str) -> str:
    """The text with fenced code blocks and inline code removed."""
    out, fence = [], None
    for line in text.splitlines():
        marker = re.match(r"^\s*(`{3,}|~{3,})", line)
        if marker:
            if fence is None:
                fence = marker.group(1)[0]
            elif marker.group(1)[0] == fence:
                fence = None
            continue
        if fence is None:
            out.append(re.sub(r"`+[^`]*`+", "", line))
    return "\n".join(out)


def readers_of(path: Path, docs: Path = DOCS, shipped: Path = SHIPPED) -> frozenset[str]:
    """Where the document ``path`` is read: ``code`` (the code host) and/or ``reader`` (the docs reader).

    A copy under the shipped folder is read by the docs reader only (it is the package's bundled copy).  A source guide in docs/ that has a shipped copy is read on the code host
    and, with ``FORGECOMMAND_DOCS_SOURCE=checkout``, by the docs reader as well.  Any other document is read on the code host only.
    """
    resolved = path.resolve()
    try:
        resolved.relative_to(shipped.resolve())
        return frozenset({"reader"})
    except ValueError:
        pass
    try:
        if (shipped / resolved.relative_to(docs.resolve())).is_file():
            return frozenset({"code", "reader"})
    except ValueError:
        pass
    return frozenset({"code"})


def known_anchors(path: Path, readers: frozenset[str] = frozenset({"code"}), docs: Path = DOCS, shipped: Path = SHIPPED) -> set[str]:
    """The heading anchors a reader of the linking document sees: a heading's id is its GitHub slug on the code host and in the docs reader alike."""
    try:      # a shipped copy is the bundled source: read the target's headings from the source file
        source = docs / path.resolve().relative_to(shipped.resolve())
        path = source if source.is_file() else path
    except ValueError:
        pass
    text = path.read_text(encoding="utf-8")
    headings = re.findall(r"^#{1,6} (.+)$", text, re.M)
    found: set[str] = set()
    for make, reader in ((code_slug, "code"), (reader_slug, "reader")):
        if reader not in readers:
            continue
        seen: dict[str, int] = {}
        for match in headings:      # a repeated heading text takes -1, -2 ... on both hosts
            base = make(match)
            count = seen.get(base, 0)
            seen[base] = count + 1
            found.add(base if count == 0 else f"{base}-{count}")
    return found


def check_links(files: list[Path], docs: Path = DOCS, shipped: Path = SHIPPED) -> tuple[list[str], list[str]]:
    """Return (broken anchors, missing files) as readable lines."""
    broken, missing = [], []
    for path in files:
        readers = readers_of(path, docs, shipped)
        for target in LINK.findall(prose(path.read_text(encoding="utf-8"))):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                continue
            name, _, anchor = target.partition("#")
            folder = path.parent
            try:        # a shipped copy links to guides the bundle does not carry; its links resolve from the source folder
                folder = docs / path.resolve().parent.relative_to(shipped.resolve())
            except ValueError:
                pass
            if not anchor and name:
                if not (folder / name).exists():
                    missing.append(f"{path}: {target}")
                continue
            dest = path if not name else (folder / name)
            if not dest.is_file():
                missing.append(f"{path}: {target}")
                continue
            if dest.suffix != ".md":
                continue
            effective = readers
            if readers == {"reader"} and "reader" not in readers_of(dest, docs, shipped):
                effective = frozenset({"code"})      # a shipped copy linking to a document the bundle does not carry: that target is read on the code host
            if anchor not in known_anchors(dest, effective, docs, shipped):
                broken.append(f"{path}: {target}")
    return broken, missing


class FixtureTests(unittest.TestCase):
    def test_a_wrong_anchor_fails_and_a_right_one_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "a.md").write_text("# Alpha\n\n[ok](b.md#second-part) [bad](b.md#third-part) [self](#alpha) [badself](#omega)\n`[code](b.md#nope)`\n", encoding="utf-8")
            (base / "b.md").write_text("# Beta\n\n## Second part\n\n## Other title\n", encoding="utf-8")
            (base / "c.md").write_text("[named](b.md#other-title)\n", encoding="utf-8")
            broken, missing = check_links([base / "a.md", base / "c.md"])
            self.assertEqual([f"{base / 'a.md'}: b.md#third-part", f"{base / 'a.md'}: #omega"], broken)
            self.assertEqual([], missing)


class ReaderTests(unittest.TestCase):
    """The allowed anchors follow where the LINKING document is read, not where the target is shipped."""

    def tree(self, base: Path) -> tuple[Path, Path]:
        docs, shipped = base / "docs", base / "shipped" / "docs"
        docs.mkdir(parents=True)
        shipped.mkdir(parents=True)
        text = "# Guide\n\n## Running a skill's scripts\n"
        (docs / "guide.md").write_text(text + "\n[reader](#running-a-skills-scripts) [code](#running-a-skills-scripts)\n", encoding="utf-8")
        (shipped / "guide.md").write_text(text + "\n[reader](guide.md#running-a-skills-scripts)\n", encoding="utf-8")
        (shipped / "other.md").write_text("# Other\n\n[old](guide.md#running-a-skill-s-scripts)\n", encoding="utf-8")
        (docs / "other.md").write_text("# Other\n", encoding="utf-8")
        return docs, shipped

    def test_a_non_shipped_document_is_checked_against_the_code_host_form_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, shipped = self.tree(Path(tmp))
            (docs / "dev.md").write_text("# Dev\n\n[reader](guide.md#running-a-skill-s-scripts)\n", encoding="utf-8")
            (docs / "fine.md").write_text("# Fine\n\n[code](guide.md#running-a-skills-scripts)\n", encoding="utf-8")
            broken, missing = check_links([docs / "dev.md", docs / "fine.md"], docs, shipped)
            self.assertEqual([f"{docs / 'dev.md'}: guide.md#running-a-skill-s-scripts"], broken)
            self.assertEqual([], missing)

    def test_a_shipped_copy_is_checked_against_the_reader_form(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, shipped = self.tree(Path(tmp))
            broken, missing = check_links([shipped / "guide.md"], docs, shipped)
            self.assertEqual([], broken + missing)
            broken, _ = check_links([shipped / "other.md"], docs, shipped)
            self.assertEqual([f"{shipped / 'other.md'}: guide.md#running-a-skill-s-scripts"], broken)

    def test_a_shipped_copy_linking_to_a_non_shipped_target_uses_the_code_host_form(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, shipped = self.tree(Path(tmp))
            (docs / "dev.md").write_text("# Dev\n\n## Running a skill's scripts\n", encoding="utf-8")
            (shipped / "third.md").write_text("# Third\n\n[code](dev.md#running-a-skills-scripts) [reader](dev.md#running-a-skill-s-scripts)\n", encoding="utf-8")
            broken, missing = check_links([shipped / "third.md"], docs, shipped)
            self.assertEqual([f"{shipped / 'third.md'}: dev.md#running-a-skill-s-scripts"], broken)
            self.assertEqual([], missing)

    def test_a_shipped_source_guide_accepts_both_forms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, shipped = self.tree(Path(tmp))
            broken, missing = check_links([docs / "guide.md"], docs, shipped)
            self.assertEqual([], broken + missing)


# ---- the code-host rule, written out here on its own so it can be compared with the product's ids
FENCE_LINE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
ATX = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
INLINE_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")


def own_slug(text: str) -> str:
    """GitHub's heading rule: lower-case, drop every character that is not a letter, digit, space, hyphen or underscore, spaces to hyphens."""
    return "".join(ch for ch in text.lower() if ch.isalnum() or ch in " -_").replace(" ", "-")


def rendered(heading: str) -> str:
    """The text a reader sees for a heading line: link labels kept, code marks, emphasis marks and tags removed.  A trailing ``{#id}`` stays, as a code host keeps it."""
    text = INLINE_LINK.sub(r"\1", heading)
    text = text.replace("`", "").replace("**", "").replace("__", "")
    text = re.sub(r"(?<!\w)_([^_]+)_(?!\w)", r"\1", text)
    text = re.sub(r"(?<![\w*])\*([^*]+)\*(?![\w*])", r"\1", text)
    return re.sub(r"</?[A-Za-z][^>]*>", "", text).strip()


def heading_lines(text: str) -> list[tuple[int, str]]:
    """(level, rendered text) of every heading outside a code fence, in order."""
    found, fence = [], None
    for line in text.splitlines():
        marker = FENCE_LINE.match(line)
        if marker:
            if fence is None:
                fence = marker.group(1)[0]
            elif marker.group(1)[0] == fence:
                fence = None
            continue
        match = None if fence else ATX.match(line)
        if match:
            found.append((len(match.group(1)), rendered(match.group(2))))
    return found


def own_slugs(text: str) -> list[tuple[int, str]]:
    """(level, anchor) of every heading in file order; a repeated slug takes -1, -2 ... counted over all headings of the file."""
    seen: dict[str, int] = {}
    out = []
    for level, shown in heading_lines(text):
        base = own_slug(shown)
        count = seen.get(base, 0)
        seen[base] = count + 1
        out.append((level, base if count == 0 else f"{base}-{count}"))
    return out


def served_paths(root: Path, readme: bool = True) -> list[str]:
    """The documents of docs/USER-DOCS.txt, plus README.md and CHANGELOG.md when ``readme`` is true (README.md is not a served document)."""
    paths = [line.strip() for line in (root / "docs" / "USER-DOCS.txt").read_text(encoding="utf-8").splitlines() if line.strip() and not line.lstrip().startswith("#")]
    for extra in (("README.md", "CHANGELOG.md") if readme else ()):
        if extra not in paths:
            paths.append(extra)
    return paths


def check_tree(root: Path) -> tuple[int, list[str]]:
    """(anchor links checked, dead links) over every served document, README.md and CHANGELOG.md of the repository at ``root``."""
    root = Path(root)
    anchors: dict[Path, set[str]] = {}
    checked, dead = 0, []

    def anchors_of(path: Path) -> set[str]:
        if path not in anchors:
            anchors[path] = {slug for _level, slug in own_slugs(path.read_text(encoding="utf-8"))}
        return anchors[path]

    for rel in served_paths(root):
        path = root / rel
        if not path.is_file():
            dead.append(f"{rel}: the document is not there")
            continue
        for target in LINK.findall(prose(path.read_text(encoding="utf-8"))):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                continue
            name, hash_mark, anchor = target.partition("#")
            if not hash_mark or (not name and not anchor):
                continue
            dest = path if not name else (path.parent / unquote(name))
            if dest.suffix != ".md":
                continue
            checked += 1
            if not dest.is_file():
                dead.append(f"{rel}: {target} (no such file)")
            elif unquote(anchor).lower() not in anchors_of(dest):
                dead.append(f"{rel}: {target}")
    return checked, dead


class OwnCheckerTests(unittest.TestCase):
    def test_the_slug_rule(self) -> None:
        self.assertEqual("what-is-in-100", own_slug("What is in 1.0.0"))
        self.assertEqual("a_b----c", own_slug("A_b -- c!"))
        self.assertEqual("add-it-to-your-phones-home-screen", own_slug(rendered("Add it to your phone's home screen")))
        self.assertEqual("the-request", own_slug(rendered("The `request`")))
        self.assertEqual("see-the-guide", own_slug(rendered("See [the guide](x.md)")))

    def test_repeats_count_over_the_file_and_fences_are_ignored(self) -> None:
        text = "# T\n\n## Setup\n\n```\n## Setup\n```\n\n### Setup\n\n## Setup\n"
        self.assertEqual([(1, "t"), (2, "setup"), (3, "setup-1"), (2, "setup-2")], own_slugs(text))

    def test_a_trailing_brace_id_is_part_of_the_heading_text(self) -> None:
        self.assertEqual([(2, "setup-setup")], own_slugs("## Setup {#setup}\n"))

    def test_check_tree_counts_and_names_dead_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs" / "guides").mkdir(parents=True)
            (root / "docs" / "USER-DOCS.txt").write_text("# list\ndocs/guides/a.md\n", encoding="utf-8")
            (root / "docs" / "guides" / "a.md").write_text(
                "# A\n\n## One\n\n## One\n\n[ok](#one-1) [bad](#two) [x](b.md#part-two) [y](b.md#nope) [z](gone.md#q) [ext](https://e.org/#z) `[c](#no)`\n", encoding="utf-8")
            (root / "docs" / "guides" / "b.md").write_text("# B\n\n## Part two {#part-two}\n", encoding="utf-8")
            (root / "README.md").write_text("# R\n\n[a](docs/guides/a.md#one) [b](docs/guides/b.md#part-two-part-two)\n", encoding="utf-8")
            (root / "CHANGELOG.md").write_text("# C\n", encoding="utf-8")
            checked, dead = check_tree(root)
            self.assertEqual(7, checked)
            self.assertEqual(
                {"docs/guides/a.md: #two", "docs/guides/a.md: b.md#part-two", "docs/guides/a.md: b.md#nope", "docs/guides/a.md: gone.md#q (no such file)"},
                set(dead))


class ProductIdTests(unittest.TestCase):
    def test_the_product_heading_ids_equal_the_checkers_slugs_in_every_served_document(self) -> None:
        for rel in served_paths(ROOT, readme=False):
            text = (ROOT / rel).read_text(encoding="utf-8")
            doc, _findings = user_docs.parse_text(rel, text)
            product = []
            for section in doc["sections"]:
                product.append(section["id"])
                product.extend(b["id"] for b in section["blocks"] if b["type"] == "heading")
            ours = [slug for level, slug in own_slugs(text) if level in (2, 3)]
            self.assertEqual(ours, product, rel)


class TreeTests(unittest.TestCase):
    maxDiff = None

    def test_every_served_document_readme_and_changelog_link_resolves(self) -> None:
        checked, dead = check_tree(ROOT)
        self.assertGreater(checked, 100)
        self.assertEqual([], dead, "links whose anchor is not a heading of the target file")

    def test_every_anchor_link_in_the_docs_tree_resolves(self) -> None:
        files = tree_files(DOCS, SHIPPED, ROOT / "README.md")
        self.assertGreater(len(files), 20)
        broken, missing = check_links(files)
        broken = [line.replace(str(ROOT) + "/", "") for line in broken]
        self.assertEqual([], broken, "links whose anchor is not a heading of the target file")
        missing = [line for line in missing if line.split(": ", 1)[1] not in MISSING_FILE_SKIP]
        self.assertEqual([], [line.replace(str(ROOT) + "/", "") for line in missing], "links to a file that does not exist")


if __name__ == "__main__":
    unittest.main()
