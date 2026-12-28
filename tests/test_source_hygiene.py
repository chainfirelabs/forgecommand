"""Source hygiene guards that no behavioural test would notice (Fable review FR-35, FR-45)."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"


def _legitimate_redefinition(node: ast.AST) -> bool:
    """Property setters/deleters, overloads, and registered singledispatch variants are meant to repeat a name."""
    for decorator in getattr(node, "decorator_list", []):
        text = ast.unparse(decorator)
        if text.endswith((".setter", ".deleter", ".register")) or text in {"overload", "typing.overload"}:
            return True
    return False


def duplicates(source: str, label: str = "<test>") -> list[str]:
    tree = ast.parse(source, filename=label)
    found: list[str] = []
    scopes = [("<module>", tree.body)] + [(node.name, node.body) for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]
    for scope, body in scopes:
        seen: dict[str, int] = {}
        for node in body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or _legitimate_redefinition(node):
                continue
            if node.name in seen:
                found.append(f"{label}: {scope}.{node.name} at lines {seen[node.name]} and {node.lineno}")
            seen[node.name] = node.lineno
    return found


class DuplicateDefinitionTests(unittest.TestCase):
    def test_no_class_or_module_defines_the_same_function_twice(self) -> None:
        offenders: list[str] = []
        for path in sorted(SOURCE.rglob("*.py")):
            offenders += duplicates(path.read_text(encoding="utf-8"), str(path.relative_to(SOURCE.parent.parent)))
        self.assertEqual([], offenders, "a later definition silently shadows the earlier one; delete the dead copy")

    def test_the_guard_detects_duplicates_and_allows_property_setters(self) -> None:
        self.assertEqual(1, len(duplicates("class A:\n    def f(self): ...\n    def f(self): ...\n")))
        self.assertEqual(1, len(duplicates("def g(): ...\ndef g(): ...\n")))
        self.assertEqual([], duplicates("class A:\n    @property\n    def x(self): ...\n    @x.setter\n    def x(self, v): ...\n"))


if __name__ == "__main__":
    unittest.main()
