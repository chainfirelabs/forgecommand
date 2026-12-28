#!/usr/bin/env python3
"""Classify every legacy-brand reference left in the repository.

The product was renamed from Herdr Conductor to ForgeCommand.  Not every
occurrence of the word ``herdr`` may be renamed: upstream Herdr TUI identities,
persisted repository identities, hashed contract IDs and dated evidence are
deliberately preserved.  This tool makes that decision auditable.

Every case-insensitive ``herdr`` occurrence (in file contents and in path
names) must be covered by a classification rule.  A rule is::

    {"id": ..., "glob": <path glob>, "pattern": <optional regex searched in the
     matched token>, "line_pattern": <optional regex searched in the line>,
     "class": RENAME|MIGRATE|COMPATIBILITY|HISTORICAL|THIRD_PARTY|DO_NOT_CHANGE,
     "reason": <why this is allowed to remain>}

The *token* is the maximal run of identifier/path characters around the
occurrence (for example ``herdr_pane_id`` or ``example-user/herdr-conductor``).
Rules are matched in file order and the first matching rule wins.  Any finding
without a rule is reported and the exit status is non-zero.  ``RENAME`` and
``MIGRATE`` rules are *pending work* markers: they are reported separately so
they cannot silently become permanent.

Glob syntax: ``*`` matches within one path component, ``**`` matches across
components, ``?`` matches one character.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Sequence

CLASSES = ("RENAME", "MIGRATE", "COMPATIBILITY", "HISTORICAL", "THIRD_PARTY", "DO_NOT_CHANGE")
# Classes that mean "this must still change": they are never silently accepted.
PENDING_CLASSES = ("RENAME", "MIGRATE")
# `.claude` holds local, git-ignored development-harness state (settings, temporary worktrees), not product content.
EXCLUDED_DIRECTORIES = frozenset({".git", ".claude", "build", ".runtime", "__pycache__", ".pytest_cache", ".mypy_cache"})
EXCLUDED_SUFFIXES = (".egg-info", ".pyc")
WORD = re.compile(r"herdr", re.IGNORECASE)
TOKEN_CHARACTERS = re.compile(r"[A-Za-z0-9_./~:@-]")
MAX_FILE_BYTES = 8 * 1024 * 1024
DEFAULT_CLASSIFICATION = Path(__file__).with_name("legacy_brand_classification.json")


class ClassificationError(ValueError):
    """The classification file is malformed."""


def glob_to_regex(glob: str) -> re.Pattern[str]:
    """Translate a path glob into an anchored regular expression."""
    out: list[str] = []
    index = 0
    while index < len(glob):
        char = glob[index]
        if glob.startswith("**/", index):
            out.append("(?:.*/)?"); index += 3; continue
        if glob.startswith("**", index):
            out.append(".*"); index += 2; continue
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        index += 1
    return re.compile("".join(out) + r"\Z")


@dataclass(frozen=True)
class Rule:
    rule_id: str
    glob: str
    classification: str
    reason: str
    pattern: str | None = None
    line_pattern: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "_glob", glob_to_regex(self.glob))
        object.__setattr__(self, "_pattern", re.compile(self.pattern) if self.pattern else None)
        object.__setattr__(self, "_line_pattern", re.compile(self.line_pattern) if self.line_pattern else None)

    def matches(self, finding: "Finding") -> bool:
        if not self._glob.match(finding.path):  # type: ignore[attr-defined]
            return False
        if self._pattern is not None and not self._pattern.search(finding.token):  # type: ignore[attr-defined]
            return False
        if self._line_pattern is not None and not self._line_pattern.search(finding.line):  # type: ignore[attr-defined]
            return False
        return True


@dataclass(frozen=True)
class Finding:
    path: str
    line_number: int  # 0 means the match is in the path itself
    token: str
    line: str


@dataclass(frozen=True)
class Classified:
    finding: Finding
    rule: Rule | None


def load_rules(path: Path) -> list[Rule]:
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ClassificationError(f"cannot read classification file {path}: {exc}") from exc
    if not isinstance(body, dict) or body.get("schema_version") != "1.0" or not isinstance(body.get("rules"), list):
        raise ClassificationError("classification file must be an object with schema_version 1.0 and a rules list")
    rules: list[Rule] = []
    seen: set[str] = set()
    for item in body["rules"]:
        if not isinstance(item, dict) or set(item) - {"id", "glob", "pattern", "line_pattern", "class", "reason"}:
            raise ClassificationError(f"invalid rule shape: {item!r}")
        for key in ("id", "glob", "class", "reason"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise ClassificationError(f"rule is missing {key}: {item!r}")
        if item["class"] not in CLASSES:
            raise ClassificationError(f"rule {item['id']} has unknown class {item['class']}")
        if item["id"] in seen:
            raise ClassificationError(f"duplicate rule id {item['id']}")
        if item["glob"] in {"**", "*", "**/*"} and not (item.get("pattern") or item.get("line_pattern")):
            raise ClassificationError(f"rule {item['id']} is a blanket allow")
        seen.add(item["id"])
        try:
            rules.append(Rule(item["id"], item["glob"], item["class"], item["reason"], item.get("pattern"), item.get("line_pattern")))
        except re.error as exc:
            raise ClassificationError(f"rule {item['id']} has an invalid pattern: {exc}") from exc
    return rules


def iter_files(root: Path) -> Iterator[Path]:
    for directory, names, files in os.walk(root):
        names[:] = sorted(n for n in names if n not in EXCLUDED_DIRECTORIES and not n.endswith(EXCLUDED_SUFFIXES))
        for name in sorted(files):
            if not name.endswith(EXCLUDED_SUFFIXES):
                yield Path(directory) / name


def _token(line: str, start: int, end: int) -> str:
    left, right = start, end
    while left > 0 and TOKEN_CHARACTERS.match(line[left - 1]):
        left -= 1
    while right < len(line) and TOKEN_CHARACTERS.match(line[right]):
        right += 1
    return line[left:right]


def findings_in_text(path: str, text: str) -> list[Finding]:
    found: list[Finding] = []
    for number, line in enumerate(text.splitlines(), 1):
        for match in WORD.finditer(line):
            found.append(Finding(path, number, _token(line, match.start(), match.end()), line.strip()))
    return found


def scan_tree(root: Path) -> list[Finding]:
    found: list[Finding] = []
    for file in iter_files(root):
        relative = file.relative_to(root).as_posix()
        for match in WORD.finditer(relative):
            found.append(Finding(relative, 0, _token(relative, match.start(), match.end()), relative))
        if file.is_symlink() or not file.is_file():
            continue
        try:
            if file.stat().st_size > MAX_FILE_BYTES:
                continue
            data = file.read_bytes()
        except OSError:
            continue
        if b"\0" in data:
            continue
        found.extend(findings_in_text(relative, data.decode("utf-8", errors="replace")))
    return found


def classify(findings: Iterable[Finding], rules: Sequence[Rule]) -> list[Classified]:
    result = []
    for finding in findings:
        result.append(Classified(finding, next((rule for rule in rules if rule.matches(finding)), None)))
    return result


def is_deferred_docs(path: str) -> bool:
    """Current documentation, which a later docs pass renames (docs/archive is not deferred)."""
    return (path.startswith(("docs/", "skills/")) and not path.startswith("docs/archive/")) or path in {"README.md"}


def summarize(items: Sequence[Classified], *, defer_current_docs: bool = False) -> dict[str, object]:
    classified = Counter(i.rule.classification for i in items if i.rule is not None)
    unclassified = [i.finding for i in items if i.rule is None and not (defer_current_docs and is_deferred_docs(i.finding.path))]
    deferred = [i.finding for i in items if i.rule is None and defer_current_docs and is_deferred_docs(i.finding.path)]
    return {
        "total": len(items),
        "classified": {name: classified.get(name, 0) for name in CLASSES},
        "pending_rename_or_migrate": sum(classified.get(name, 0) for name in PENDING_CLASSES),
        "unclassified": unclassified,
        "deferred_current_docs": deferred,
    }


def unused_rules(items: Sequence[Classified], rules: Sequence[Rule]) -> list[Rule]:
    used = {i.rule.rule_id for i in items if i.rule is not None}
    return [rule for rule in rules if rule.rule_id not in used]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Report legacy-brand references not covered by a classification rule.")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]), help="repository root to scan")
    parser.add_argument("--classification", default=str(DEFAULT_CLASSIFICATION), help="classification rules file")
    parser.add_argument("--defer-current-docs", action="store_true",
                        help="interim: do not fail on unclassified matches in current docs (docs/** except docs/archive, skills/**, README.md)")
    parser.add_argument("--list", action="store_true", help="print every unclassified match, not only the first 50")
    parser.add_argument("--fail-on-unused-rules", action="store_true", help="also fail when a rule matches nothing (stale rule)")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        rules = load_rules(Path(args.classification))
    except ClassificationError as exc:
        print(f"legacy-brand scan: {exc}", file=sys.stderr)
        return 2
    items = classify(scan_tree(root), rules)
    summary = summarize(items, defer_current_docs=args.defer_current_docs)
    unclassified = summary["unclassified"]  # type: ignore[assignment]
    stale = unused_rules(items, rules)
    print(f"legacy-brand scan of {root}")
    print(f"  rules: {len(rules)}  matches: {summary['total']}")
    for name in CLASSES:
        print(f"  {name:14s} {summary['classified'][name]}")  # type: ignore[index]
    print(f"  pending RENAME/MIGRATE: {summary['pending_rename_or_migrate']}")
    print(f"  deferred current docs: {len(summary['deferred_current_docs'])}")  # type: ignore[arg-type]
    print(f"  unused rules: {len(stale)}")
    print(f"  UNCLASSIFIED: {len(unclassified)}")  # type: ignore[arg-type]
    shown = unclassified if args.list else unclassified[:50]  # type: ignore[index]
    for finding in shown:
        print(f"    {finding.path}:{finding.line_number}: {finding.token}")
    if len(unclassified) > len(shown):  # type: ignore[arg-type]
        print(f"    ... {len(unclassified) - len(shown)} more (use --list)")  # type: ignore[arg-type]
    if args.fail_on_unused_rules:
        for rule in stale:
            print(f"    unused rule: {rule.rule_id}")
    return 1 if unclassified or (args.fail_on_unused_rules and stale) else 0  # type: ignore[arg-type]


if __name__ == "__main__":
    raise SystemExit(main())
