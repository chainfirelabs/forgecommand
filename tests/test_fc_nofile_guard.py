"""FC-NOFILE F5: no person-facing string in src/forgecommand tells a person to edit a configuration file by hand.

The scan reads every string literal (f-string text parts included, docstrings excluded) and fails on a phrase of the
F1 shape ("edit/add/set/update/fix/repair/change/declare/put ... <config file>", or "by hand") that is not in the short
reviewed ALLOWLIST below.  An allowlist entry that no longer matches anything also fails, so the list cannot rot.
"""
from __future__ import annotations

import ast
import functools
import re
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "forgecommand"

_FILES = r"(?:controller|worker|services|policies|repositories|adapters)\.json|deployment[- _]profiles?|\.service\b|service unit"
_VERBS = r"(?:edit|add|set|update|fix|repair|change|declare|put)"
FILE_PHRASE = re.compile(rf"\b{_VERBS}\b(?:[^.;\n]|\.(?=\S)){{0,80}}?(?:{_FILES})", re.IGNORECASE)
# "by hand" only matters next to a configuration file or unit; deleting a leftover folder or typing a command is not a file edit.
BY_HAND = re.compile(rf"(?:{_FILES}|\bjson\b|\bsection\b|\bunit\b)[^.;\n]{{0,80}}?\bby hand\b|\bby hand\b[^.;\n]{{0,60}}?(?:{_FILES}|\bjson\b)", re.IGNORECASE)

# (relative path under src/forgecommand, stable text fragment of the literal, reason)
ALLOWLIST: tuple[tuple[str, str, str], ...] = (
    # F2: recovery after a failed write naming a verified backup, or the bulk import path that is named after the guided one.
    ("model_change.py", "from its backup by hand", "F2: recovery from a verified backup when no rollback command applies"),
    ("policy_store.py", "forgecommand policy import policies.json", "F2: bulk import path, named after the guided Admin/set path"),
    ("profiles.py", "forgecommand policy import policies.json", "F2: bulk import path, named after the guided Admin page and policy set"),
    # Negations and plain descriptions, not an instruction to edit.  (worker/service_lookup "Name the service by hand" names the
# --machine --service command-line form, not a file edit; the scan no longer flags it because no config file is nearby.)
    ("setup_wizard_steps.py", "must not be edited by hand", "says the file must NOT be edited by hand, then gives the guided answer"),
    ("setup_wizard_steps.py", "launcher and the service unit", "describes a repair plan's contents; no file is edited"),
    ("setup_wizard_steps.py", "(or by hand)", "explains why a daemon reload is needed; no instruction"),
    ("worker/setup.py", "line is changed by hand", "names an SSH machine's own authorized_keys line, which the product does not manage; no product file"),
    ("worker/upgrade.py", "change the program path there by hand", "a worker run outside setup (SSH, system unit, own script) is not the product's file to rewrite"),
    ("setup_worker_listener.py", "edited by hand", "describes what the command refuses to overwrite; no instruction"),
    ("worker/endpoints_cmd.py", "model endpoints this worker records in worker.json", "help text of the guided endpoints command itself (plan, digest, --confirm); no hand edit"),
    ("workstation_setup.py", "--mode REPAIR --only service` to rewrite only", "names guided setup setting/endpoint/plan commands; the guided plan rewrites the unit"),
    # Agent-tool path, Class B: the wizard's configure step never rewrites an existing controller.json (NF1a).
    ("setup_wizard_steps.py", "in the state volume's controller.json", "Class B: agent config folder setting, no guided setter; the wizard offers retry (found by the NF1b scan)"),
    ("qualification_run.py", "set model_identity to", "Class B: no command changes an existing endpoint's model_identity (setup endpoint add makes a new entry only; found by the NF1b scan)"),
    # F4: settings with no guided setter yet (contract Part 2 F4 list, needs S1; entries go when the slice lands).
)
ALLOWLIST_F4: tuple[tuple[str, str, str], ...] = ()


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                ids.add(id(body[0].value))
    return ids


@functools.lru_cache(maxsize=1)
def _literals() -> tuple[tuple[str, int, str], ...]:
    """Every non-docstring string literal; an f-string is joined with ``{}`` for each placeholder so its text reads whole."""
    found: list[tuple[str, int, str]] = []
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skip = _docstring_nodes(tree)
        rel = path.relative_to(SRC).as_posix()
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                parts = []
                for value in node.values:
                    skip.add(id(value))
                    parts.append(value.value if isinstance(value, ast.Constant) else "{}")
                found.append((rel, node.lineno, "".join(str(part) for part in parts)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
                found.append((rel, node.lineno, node.value))
    return tuple(found)


def _hits(text: str) -> list[str]:
    return [m.group(0) for m in FILE_PHRASE.finditer(text)] + [m.group(0) for m in BY_HAND.finditer(text)]


class NoEditTheFileGuard(unittest.TestCase):
    def test_no_unreviewed_edit_the_file_text(self) -> None:
        allow = ALLOWLIST + ALLOWLIST_F4
        unreviewed = []
        for rel, line, text in _literals():
            if not _hits(text):
                continue
            if any(rel == path and fragment in text for path, fragment, _ in allow):
                continue
            unreviewed.append(f"{rel}:{line}: {text[:160]!r}")
        self.assertEqual([], unreviewed, "person-facing text must name a guided command or Admin action, never a file to edit "
                         "(FC-NOFILE F1); fix the words or add a reviewed allowlist entry with a reason")

    def test_every_allowlist_entry_still_matches(self) -> None:
        literals = _literals()
        stale = [f"{path}: {fragment!r}" for path, fragment, reason in ALLOWLIST + ALLOWLIST_F4
                 if not reason or not any(rel == path and fragment in text and _hits(text) for rel, _, text in literals)]
        self.assertEqual([], stale, "allowlist entries that no longer match a flagged literal must be removed")

    def test_the_legacy_entry_messages_name_the_upgrade_command_and_no_file(self) -> None:
        """NF3d2b: every refusal about an entry without a full identity names `forgecommand setup endpoint upgrade` in its next step, never a file to change."""
        literals = _literals()
        marks = ("legacy entry without a full identity", "describes one model with the older inference_primary_", "is not in a form this command can extend")
        found = [(rel, line) for rel, line, text in literals if any(mark in text for mark in marks)]
        self.assertGreaterEqual(len(found), 4)          # model_change, qualification_run, and the two refusals of `setup endpoint add`
        for rel, line in found:
            near = " ".join(text for other, number, text in literals if other == rel and line <= number <= line + 2)
            self.assertIn("setup endpoint upgrade", near, f"{rel}:{line}")
            self.assertNotIn("controller.json", near, f"{rel}:{line}")

    def test_scan_recognises_the_defect_shapes(self) -> None:
        for sample in ("update inference_network_policy in controller.json", "Edit the worker.json file", "repair the unit by hand",
                       "put a server in config/policies.json", "add a tls entry to deployment-profiles"):
            self.assertTrue(_hits(sample), sample)
        self.assertFalse(_hits("run forgecommand setup endpoint add ENDPOINT_ID --url ADDRESS"))


if __name__ == "__main__":
    unittest.main()
