"""Legacy-brand scan: rule matching unit tests plus the repository-wide gate."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("legacy_brand_scan", REPOSITORY / "scripts" / "legacy_brand_scan.py")
scan = importlib.util.module_from_spec(_spec)
sys.modules["legacy_brand_scan"] = scan
_spec.loader.exec_module(scan)

# Switch for the documentation pass.  While False, unclassified matches in
# current documentation (docs/** except docs/archive, skills/**, README.md) are
# deferred rather than failing.  The docs pass must set this to True so the gate
# covers the whole repository with zero unclassified references.
ENFORCE_CURRENT_DOCS = True


def write_rules(directory: Path, rules: list[dict]) -> Path:
    path = directory / "rules.json"
    path.write_text(json.dumps({"schema_version": "1.0", "rules": rules}))
    return path


def rule(**overrides) -> dict:
    base = {"id": "r1", "glob": "src/**", "class": "THIRD_PARTY", "reason": "because"}
    base.update(overrides)
    return base


class GlobTests(unittest.TestCase):
    def test_single_star_stays_within_one_component(self) -> None:
        pattern = scan.glob_to_regex("docs/*.md")
        self.assertTrue(pattern.match("docs/a.md"))
        self.assertFalse(pattern.match("docs/sub/a.md"))

    def test_double_star_crosses_components_and_may_match_none(self) -> None:
        pattern = scan.glob_to_regex("docs/**/a.md")
        self.assertTrue(pattern.match("docs/a.md"))
        self.assertTrue(pattern.match("docs/x/y/a.md"))
        self.assertFalse(pattern.match("other/a.md"))
        self.assertTrue(scan.glob_to_regex("docs/archive/**").match("docs/archive/x/y.md"))

    def test_glob_is_anchored_and_escapes_regex_characters(self) -> None:
        pattern = scan.glob_to_regex("a.b")
        self.assertTrue(pattern.match("a.b"))
        self.assertFalse(pattern.match("axb"))
        self.assertFalse(pattern.match("a.bc"))


class RuleMatchingTests(unittest.TestCase):
    def finding(self, path="src/x.py", token="herdr_pane_id", line="x = herdr_pane_id", number=3):
        return scan.Finding(path, number, token, line)

    def make(self, **overrides) -> "scan.Rule":
        item = rule(**overrides)
        return scan.Rule(item["id"], item["glob"], item["class"], item["reason"], item.get("pattern"), item.get("line_pattern"))

    def test_glob_must_match(self) -> None:
        self.assertTrue(self.make().matches(self.finding()))
        self.assertFalse(self.make().matches(self.finding(path="tests/x.py")))

    def test_pattern_applies_to_the_token_only(self) -> None:
        self.assertTrue(self.make(pattern=r"herdr_pane_id").matches(self.finding()))
        self.assertFalse(self.make(pattern=r"^herdr_workspace_id$").matches(self.finding()))
        self.assertFalse(self.make(pattern=r"forbidden").matches(self.finding(line="forbidden herdr_pane_id")))

    def test_line_pattern_applies_to_the_line(self) -> None:
        self.assertTrue(self.make(line_pattern=r"= herdr").matches(self.finding()))
        self.assertFalse(self.make(line_pattern=r"never").matches(self.finding()))

    def test_first_matching_rule_wins_and_unmatched_is_unclassified(self) -> None:
        first = self.make(id="first", **{"class": "HISTORICAL"})
        second = self.make(id="second")
        result = scan.classify([self.finding(), self.finding(path="other/x.py")], [first, second])
        self.assertEqual("first", result[0].rule.rule_id)
        self.assertIsNone(result[1].rule)

    def test_findings_report_token_and_line_for_every_occurrence(self) -> None:
        found = scan.findings_in_text("a.py", "ok\nuse Herdr and herdr_pane_id here\n")
        self.assertEqual([(2, "Herdr"), (2, "herdr_pane_id")], [(f.line_number, f.token) for f in found])

    def test_tokens_expand_over_path_characters(self) -> None:
        found = scan.findings_in_text("a.md", "see example-user/herdr-conductor, then ~/.config/herdr.")
        self.assertEqual(["example-user/herdr-conductor","~/.config/herdr."], [f.token for f in found])


class LoadRulesTests(unittest.TestCase):
    def load(self, rules):
        with tempfile.TemporaryDirectory() as directory:
            return scan.load_rules(write_rules(Path(directory), rules))

    def test_valid_rules_load(self) -> None:
        self.assertEqual(1, len(self.load([rule()])))

    def test_every_class_is_accepted_and_unknown_class_is_rejected(self) -> None:
        for name in scan.CLASSES:
            self.assertEqual(1, len(self.load([rule(**{"class": name})])))
        with self.assertRaises(scan.ClassificationError):
            self.load([rule(**{"class": "IGNORE"})])

    def test_blanket_allow_duplicate_ids_missing_reason_and_bad_regex_are_rejected(self) -> None:
        for bad in ([rule(glob="**")], [rule(glob="*")], [rule(), rule()], [rule(reason=" ")], [rule(pattern="(")], [{"id": "x"}]):
            with self.subTest(bad=bad), self.assertRaises(scan.ClassificationError):
                self.load(bad)

    def test_broad_glob_is_allowed_only_with_a_pattern(self) -> None:
        self.assertEqual(1, len(self.load([rule(glob="**", pattern=r"^herdr_pane_id$")])))

    def test_malformed_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text("{")
            with self.assertRaises(scan.ClassificationError):
                scan.load_rules(path)


class TreeScanTests(unittest.TestCase):
    def make_tree(self, root: Path) -> None:
        (root / "src").mkdir()
        (root / "src" / "a.py").write_text("herdr_pane_id = 1\nlegacy Herdr Conductor text\n")
        (root / "src" / "clean.py").write_text("print('forgecommand')\n")
        (root / "docs" / "archive").mkdir(parents=True)
        (root / "docs" / "archive" / "old.md").write_text("Herdr Conductor\n")
        (root / "docs" / "guide.md").write_text("Herdr Conductor\n")
        (root / "herdr-named-file.txt").write_text("nothing\n")
        for excluded in (".git", "build", ".runtime", "__pycache__", "x.egg-info"):
            (root / excluded).mkdir()
            (root / excluded / "skip.txt").write_text("herdr_conductor\n")
        (root / "blob.bin").write_bytes(b"\0herdr")

    def test_excluded_directories_binaries_and_clean_files_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.make_tree(root)
            paths = sorted({f.path for f in scan.scan_tree(root)})
            self.assertEqual(["docs/archive/old.md", "docs/guide.md", "herdr-named-file.txt", "src/a.py"], paths)

    def test_path_names_are_findings_with_line_zero(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); self.make_tree(root)
            named = [f for f in scan.scan_tree(root) if f.line_number == 0]
            self.assertEqual(["herdr-named-file.txt"], [f.path for f in named])

    def test_cli_exits_non_zero_on_unclassified_and_zero_when_covered(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "tree"; root.mkdir(); self.make_tree(root)
            partial = write_rules(Path(directory), [rule(id="a", glob="src/a.py", pattern=r"herdr_pane_id")])
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(1, scan.main(["--root", str(root), "--classification", str(partial)]))
            self.assertIn("UNCLASSIFIED: 4", output.getvalue())
            full = write_rules(Path(directory), [
                rule(id="a", glob="src/a.py", pattern=r"(?i)herdr"),
                rule(id="b", glob="docs/**", **{"class": "HISTORICAL"}),
                rule(id="c", glob="herdr-named-file.txt", **{"class": "RENAME"}, pattern=r"herdr"),
            ])
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(0, scan.main(["--root", str(root), "--classification", str(full)]))
            self.assertIn("UNCLASSIFIED: 0", output.getvalue())
            self.assertIn("pending RENAME/MIGRATE: 1", output.getvalue())

    def test_defer_current_docs_only_defers_docs_outside_the_archive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "tree"; root.mkdir(); self.make_tree(root)
            rules_path = write_rules(Path(directory), [rule(id="a", glob="src/a.py", pattern=r"(?i)herdr"),
                                                       rule(id="c", glob="herdr-named-file.txt", pattern=r"herdr")])
            output = StringIO()
            with redirect_stdout(output):
                # docs/archive/old.md is not deferred, so it is still unclassified.
                self.assertEqual(1, scan.main(["--root", str(root), "--classification", str(rules_path), "--defer-current-docs"]))
            self.assertIn("docs/archive/old.md", output.getvalue())
            self.assertNotIn("docs/guide.md", output.getvalue())
            self.assertTrue(scan.is_deferred_docs("docs/guide.md"))
            self.assertTrue(scan.is_deferred_docs("README.md"))
            self.assertFalse(scan.is_deferred_docs("docs/archive/old.md"))
            self.assertFalse(scan.is_deferred_docs("src/a.py"))

    def test_unused_rules_are_reported(self) -> None:
        rules = [scan.Rule("used", "src/**", "THIRD_PARTY", "r"), scan.Rule("stale", "nowhere/**", "THIRD_PARTY", "r")]
        items = scan.classify([scan.Finding("src/a.py", 1, "herdr", "herdr")], rules)
        self.assertEqual(["stale"], [r.rule_id for r in scan.unused_rules(items, rules)])


class RepositoryGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = scan.load_rules(scan.DEFAULT_CLASSIFICATION)
        cls.items = scan.classify(scan.scan_tree(REPOSITORY), cls.rules)

    def test_classification_file_has_specific_rules_without_blanket_allows(self) -> None:
        self.assertGreater(len(self.rules), 20)
        for item in self.rules:
            self.assertTrue(item.reason.strip(), item.rule_id)
            if item.glob in {"**", "*", "**/*", "src/**", "tests/**", "scripts/**"}:
                self.assertTrue(item.pattern or item.line_pattern, f"{item.rule_id} is a blanket allow")

    def test_zero_unclassified_references(self) -> None:
        summary = scan.summarize(self.items, defer_current_docs=not ENFORCE_CURRENT_DOCS)
        offenders = [f"{f.path}:{f.line_number}: {f.token}" for f in summary["unclassified"]]
        self.assertEqual([], offenders[:50], f"{len(offenders)} unclassified legacy-brand references")

    def test_no_rename_or_migrate_work_is_left_pending(self) -> None:
        pending = [i.finding for i in self.items if i.rule is not None and i.rule.classification in scan.PENDING_CLASSES]
        self.assertEqual([], [f"{f.path}:{f.line_number}" for f in pending])

    def test_no_stale_rules(self) -> None:
        self.assertEqual([], [r.rule_id for r in scan.unused_rules(self.items, self.rules)])

    def test_no_legacy_python_package_or_import_remains(self) -> None:
        for finding in self.items:
            if finding.finding.path.endswith(".py") and "herdr_conductor" in finding.finding.token:
                self.assertTrue(finding.finding.path.startswith("tests/"), f"{finding.finding.path}:{finding.finding.line_number}")


if __name__ == "__main__":
    unittest.main()
