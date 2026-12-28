#!/usr/bin/env python3
"""Check that the current-state records match Git and the code (SOL-MAX H-04).

    python3 scripts/check_state_docs.py --tree DIR --tip SHA

DIR is a copy of the tree at SHA (the pre-push check passes its exported copy); Git is asked about commits from the
current directory, read-only and offline. The state block in `docs/state/CURRENT.md` ("## Now", a fenced block whose
info string is `state`) names the product version, the database schema, and the newest `main` commit the text accounts
for, with the schema at that commit. The check refuses (exit 1, one reason and one fix per finding) when the block is
missing or malformed, differs from the code, names a commit that is not behind the tip, has not caught up with the
`main` the tip contains, or when a record says "Not on `main`" about commits that are on `main` now.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

KEYS = ("version", "schema", "main", "main_schema")
MAIN_REFS = ("refs/remotes/origin/main", "refs/heads/main")
HASH = re.compile(r"`([0-9a-f]{7,40})`")
BLOCK = re.compile(r"^```state[ \t]*\n(.*?)^```[ \t]*$", re.DOTALL | re.MULTILINE)
NOW_LINE = "**Now on `main`:**"


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=False)


def resolve(name: str) -> str | None:
    result = git("rev-parse", "--verify", "-q", f"{name}^{{commit}}")
    return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None


def is_ancestor(older: str, newer: str) -> bool:
    return git("merge-base", "--is-ancestor", older, newer).returncode == 0


def sections(text: str) -> list[tuple[str, str]]:
    """Split on lines that start with '## ' (not inside a fenced block): [(heading, body)]."""
    found: list[tuple[str, list[str]]] = []
    in_fence = False
    for line in text.splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
        if not in_fence and line.startswith("## "):
            found.append((line, []))
        elif found:
            found[-1][1].append(line)
    return [(heading, "\n".join(body)) for heading, body in found]


def read_block(current: str) -> tuple[dict[str, str] | None, str]:
    """The state block inside the "## Now" section, or (None, reason)."""
    now = next((body for heading, body in sections(current) if heading.strip() == "## Now"), None)
    if now is None:
        return None, "docs/state/CURRENT.md has no '## Now' section, so there is nowhere to read the state block from."
    match = BLOCK.search(now)
    if match is None:
        return None, "the '## Now' section of docs/state/CURRENT.md has no fenced block with the info string 'state'."
    values: dict[str, str] = {}
    for line in match.group(1).splitlines():
        if not line.strip():
            continue
        key, sep, value = line.partition(":")
        if not sep or not value.strip() or key.strip() not in KEYS or key.strip() in values:
            return None, f"the state block has a line that is not 'key: value' with a new key from {', '.join(KEYS)}: {line!r}."
        values[key.strip()] = value.strip()
    missing = [key for key in KEYS if key not in values]
    if missing:
        return None, f"the state block lacks the key(s): {', '.join(missing)}."
    return values, ""


def code_facts(tree: Path) -> tuple[str | None, str | None]:
    init = (tree / "src" / "forgecommand" / "__init__.py").read_text() if (tree / "src" / "forgecommand" / "__init__.py").is_file() else ""
    database = (tree / "src" / "forgecommand" / "database.py").read_text() if (tree / "src" / "forgecommand" / "database.py").is_file() else ""
    version = re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.MULTILINE)
    schema = re.search(r"^CURRENT_SCHEMA_VERSION\s*=\s*(\d+)", database, re.MULTILINE)
    return (version.group(1) if version else None, schema.group(1) if schema else None)


def schema_at(commit: str) -> str | None:
    shown = git("show", f"{commit}:src/forgecommand/database.py")
    match = re.search(r"^CURRENT_SCHEMA_VERSION\s*=\s*(\d+)", shown.stdout, re.MULTILINE) if shown.returncode == 0 else None
    return match.group(1) if match else None


def stale_not_on_main(label: str, body: str, main_ref: str) -> list[str]:
    if "Not on `main`" not in body or any(line.startswith(NOW_LINE) for line in body.splitlines()):
        return []
    stale = []
    for name in dict.fromkeys(HASH.findall(body)):
        commit = resolve(name)
        if commit and is_ancestor(commit, main_ref):
            stale.append(name)
    if not stale:
        return []
    return [
        f"{label} says 'Not on `main`' but names commit(s) that are on `main` now: {', '.join(stale)}. "
        f"A reader would think work that has landed is still waiting. Add a line starting {NOW_LINE} saying where it landed (keep the old text; it was true when written)."
    ]


def check(tree: Path, tip_name: str) -> tuple[list[str], list[str]]:
    findings: list[str] = []
    notes: list[str] = []
    current_path = tree / "docs" / "state" / "CURRENT.md"
    if not current_path.is_file():
        return ["docs/state/CURRENT.md is missing, so the state of the work cannot be checked. Restore it."], notes
    current = current_path.read_text()
    block, reason = read_block(current)
    if block is None:
        findings.append(f"{reason} A reader cannot tell what Git and the code hold. Add the block (see docs/testing/README.md, 'Local pre-push check').")
    tip = resolve(tip_name)
    if tip is None:
        return findings + [f"the pushed commit {tip_name!r} is not known to Git here, so the state cannot be compared. Run the check inside the repository."], notes
    main_ref = next((ref for ref in MAIN_REFS if resolve(ref)), None)
    main_commit = resolve(main_ref) if main_ref else None
    if block is not None:
        version, schema = code_facts(tree)
        if version != block["version"]:
            findings.append(f"the state block says version {block['version']} but the code says {version}. Update 'version' in the block in docs/state/CURRENT.md.")
        if schema != block["schema"]:
            findings.append(f"the state block says schema {block['schema']} but the code says {schema}. Update 'schema' in the block in docs/state/CURRENT.md.")
        named = resolve(block["main"])
        if named is None:
            findings.append(f"the state block's main commit {block['main']!r} is not a commit in this repository. Name the newest main commit the text accounts for.")
        else:
            if not is_ancestor(named, tip):
                findings.append(f"the state block's main commit {block['main']} is not part of the pushed history, so the text describes a main this branch does not contain. Name a main commit that the branch contains.")
            known_mains = [commit for commit in (resolve(ref) for ref in MAIN_REFS) if commit]
            if known_mains and not any(is_ancestor(named, commit) for commit in known_mains):
                findings.append(f"the state block's main commit {block['main']} is on no main branch (it is only on this branch), so it does not name a main commit. Name the newest commit that is on main.")
            main_schema = schema_at(named)
            if main_schema != block["main_schema"]:
                findings.append(f"the state block says main was at schema {block['main_schema']} but at {block['main']} it is {main_schema}. Update 'main_schema'.")
            # A ref whose tip IS main (a release tag on the main tip) cannot name its own commit: the state
            # commit sits on top of the main commit the block names, so the block naming the tip's first parent is current.
            state_on_top = main_commit == tip and named == resolve(f"{tip}^")
            if main_commit and is_ancestor(main_commit, tip) and named != main_commit and is_ancestor(named, main_commit) and not state_on_top:
                findings.append(
                    f"the pushed commit contains main at {main_commit[:12]}, but the state block still accounts for the older {block['main']}. "
                    "Update 'main' and 'main_schema' (and the 'Where the work is' text) as part of the merge."
                )
    if main_ref is None:
        notes.append("no main branch is known here (neither refs/remotes/origin/main nor refs/heads/main), so the 'main' rules were skipped.")
    else:
        found = [("the '## Now' section of docs/state/CURRENT.md", body) for heading, body in sections(current) if heading.strip() == "## Now"]
        validation = tree / "docs" / "validation.md"
        if validation.is_file():
            found += [(f"docs/validation.md section {heading!r}", body) for heading, body in sections(validation.read_text())]
        for label, body in found:
            findings += stale_not_on_main(label, body, main_ref)
    return findings, notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tree", required=True, type=Path, help="a copy of the tree at --tip")
    parser.add_argument("--tip", required=True, help="the commit being checked")
    args = parser.parse_args()
    findings, notes = check(args.tree, args.tip)
    for note in notes:
        print(note)
    for finding in findings:
        print(f"state documents: {finding}")
    if findings:
        print(f"{len(findings)} finding(s). The state documents must match Git and the code before a push.")
        return 1
    print("state documents match Git and the code.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
