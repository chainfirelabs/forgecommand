"""Guard for ECO-D-277: a CLI write records the bound local principal as its actor, never a typed or environment name.

The guard finds the write paths from the code itself, so a new command or a new write site is covered without editing a list:

* ``SourceScanTests`` parses every module of the package.  A recorded actor is the value of an ``actor=`` keyword, an
  ``"actor"`` key in a dict or subscript, an ``actor`` parameter given by position, or the default of an ``actor``
  parameter.  The value must not come from the login name (``getpass``, ``os.getlogin``, ``os.environ`` and any function
  that returns one of them, such as ``operator_commands.os_actor``), from the typed ``args.actor_label``, or from a raw
  ``args.actor`` read anywhere a command outside ``cli._DIRECT_AUTHORITY_COMMANDS`` can reach it.  Which commands reach a
  line is worked out from the ``args.command`` checks on the way from ``cli._main``.
* ``ParserTreeTests`` walks ``cli.build_parser()`` and holds every ``--actor`` flag to that model.
* ``RecordedRowTests`` runs one command for each way of reaching the principal against a scratch root, with ``USER`` and
  ``LOGNAME`` set to another name, and reads the recorded actor back.
"""
import tests  # noqa: F401  (private home and runtime folders for the suite)
import ast
import argparse
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from unittest import mock

from forgecommand import cli
from tests import fast_fixtures

PRINCIPAL = f"local-uid-{os.geteuid()}"
SPOOFED_ENV = {"USER": "mallory", "LOGNAME": "mallory"}
PACKAGE_DIR = Path(cli.__file__).resolve().parent
PACKAGE = "forgecommand"
ACTOR_FIELDS = {"actor": "raw", "actor_label": "label"}
LOGIN_CALLS = {"getuser", "getlogin"}
LOGIN_VARIABLES = {"USER", "LOGNAME", "LNAME", "USERNAME"}
MODULE_SCOPE = "<module>"

# Sites the scan cannot prove harmless by structure, each with the reason it records nothing.  Key: (module, function, callee).
LABEL_TEXT_SITES = {
    ("forgecommand.diagnose", "_shareable", "_scrub"): "the login only becomes a pattern that replaces the name with a placeholder in a shared bundle",
}


def _narrow(context: frozenset | None, commands: frozenset | None) -> frozenset | None:
    if commands is None:
        return context
    return commands if context is None else context & commands


def _join(first: frozenset | None, second: frozenset | None) -> frozenset | None:
    return None if first is None or second is None else first | second


@dataclass
class Site:
    """One recorded actor: where it is, the commands that can reach it (None for any) and the expression."""
    module: str
    function: str
    line: int
    callee: str
    context: frozenset | None
    value: ast.AST
    targets: tuple = ()  # the package functions the value is handed to; empty when it is stored directly or the callee is unknown


@dataclass
class Function:
    module: str
    name: str
    node: ast.AST
    namespaces: frozenset
    assigns: list
    sites: list
    calls: list          # (callee keys, local narrowing, passes the namespace)
    returns: list
    dispatched: set      # the commands named in an `args.command` check inside this function


class Package:
    """The parsed package and what the guard knows about each function."""

    def __init__(self) -> None:
        self.modules: dict[str, ast.Module] = {}
        self.imports: dict[str, dict[str, tuple[str, str | None]]] = {}
        self.constants: dict[str, dict[str, frozenset]] = {}
        self.functions: dict[tuple[str, str], Function] = {}
        self.actor_positions: dict[str, set[int]] = {}
        self.referenced: set[tuple[str, str]] = set()
        self.aliases: dict[str, dict[str, str]] = {}
        for path in sorted(PACKAGE_DIR.rglob("*.py")):
            parts = path.relative_to(PACKAGE_DIR.parent).with_suffix("").parts
            name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
            self.modules[name] = ast.parse(path.read_text(encoding="utf-8"), str(path))
        for name, tree in self.modules.items():
            self._index(name, tree)
        for function in self.functions.values():
            self._collect(function)

    # -- indexing --------------------------------------------------------------------------------------------------
    def _index(self, module: str, tree: ast.Module) -> None:
        parts = module.split(".") if (PACKAGE_DIR.parent / module.replace(".", "/") / "__init__.py").exists() else module.split(".")[:-1]
        imports, constants = {}, {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    base = ".".join([*parts[: len(parts) - node.level + 1], *([base] if base else [])])
                for alias in node.names:
                    target = f"{base}.{alias.name}"
                    imports[alias.asname or alias.name] = (target, None) if target in self.modules else (base, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imports[alias.asname or alias.name.split(".")[0]] = (alias.name if alias.asname else alias.name.split(".")[0], None)
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                names = _string_set(node.value)
                if names is not None:
                    constants[node.targets[0].id] = names
        self.imports[module], self.constants[module] = imports, constants
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._add(module, node.name, node, method=False)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._add(module, f"{node.name}.{item.name}", item, method=True)
        # `public_name = _function` at module level is another name for the same function, not a hand-off to unknown callers.
        aliases = [node for node in tree.body if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                   and isinstance(node.value, ast.Name) and (module, node.value.id) in self.functions]
        self.aliases[module] = {node.targets[0].id: node.value.id for node in aliases}
        # The other statements at module level form one more scope, whose names every function in the module can read.
        top = ast.Module(body=[node for node in tree.body if node not in aliases and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))],
                         type_ignores=[])
        self.functions[(module, MODULE_SCOPE)] = Function(module, MODULE_SCOPE, top, frozenset({"args"}), [], [], [], [], set())

    def _add(self, module: str, name: str, node: ast.AST, *, method: bool) -> None:
        positional = [arg.arg for arg in (*node.args.posonlyargs, *node.args.args)]
        if method and positional and positional[0] in {"self", "cls"}:
            positional = positional[1:]
        if "actor" in positional:
            self.actor_positions.setdefault(node.name, set()).add(positional.index("actor"))
        namespaces = {"args"} | {arg.arg for arg in (*node.args.args, *node.args.kwonlyargs)
                                 if arg.annotation is not None and "Namespace" in ast.unparse(arg.annotation)}
        self.functions[(module, name)] = Function(module, name, node, frozenset(namespaces), [], [], [], [], set())

    # -- resolution ------------------------------------------------------------------------------------------------
    def _function(self, module: str, name: str) -> list[tuple[str, str]]:
        name = self.aliases.get(module, {}).get(name, name)
        return [(module, name)] if (module, name) in self.functions and name != MODULE_SCOPE else []

    def resolve(self, module: str, func: ast.AST) -> list[tuple[str, str]]:
        if isinstance(func, ast.Name):
            target = self.imports[module].get(func.id)
            if found := self._function(module, func.id):
                return found
            if target and target[1]:
                return self._function(target[0], target[1])
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            target = self.imports[module].get(func.value.id)
            if target and target[1] is None and (found := self._function(target[0], func.attr)):
                return found
            if func.value.id in {"self", "cls"}:
                return [key for key in self.functions if key[0] == module and key[1].endswith(f".{func.attr}")]
        return []

    def _commands(self, module: str, test: ast.AST, namespaces: frozenset) -> frozenset | None:
        """The commands an `if` test limits its body to, or None when it does not limit them."""
        if isinstance(test, ast.BoolOp):
            parts = [self._commands(module, value, namespaces) for value in test.values]
            if isinstance(test.op, ast.And):
                limited = None
                for part in parts:
                    limited = _narrow(limited, part)
                return limited
            return None if any(part is None for part in parts) else frozenset().union(*parts)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and _is_command(test.left, namespaces):
            right = test.comparators[0]
            if isinstance(test.ops[0], ast.Eq) and isinstance(right, ast.Constant) and isinstance(right.value, str):
                return frozenset({right.value})
            if isinstance(test.ops[0], ast.In):
                if isinstance(right, ast.Name):
                    return self.constants[module].get(right.id)
                return _string_set(right)
        return None

    # -- one pass over each function -------------------------------------------------------------------------------
    def _collect(self, function: Function) -> None:
        package = self
        # A namespace this function builds itself is not the parsed command line: its actor= keyword is checked where it is built,
        # and handing it on carries no command context.
        built = {target.id for node in ast.walk(function.node) if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                 and ast.unparse(node.value.func).endswith("Namespace") for target in node.targets if isinstance(target, ast.Name)}
        parsed = function.namespaces - built

        class Visitor(ast.NodeVisitor):
            def __init__(self) -> None:
                self.context: frozenset | None = None

            def visit_If(self, node: ast.If) -> None:
                self.visit(node.test)
                limited = package._commands(function.module, node.test, function.namespaces)
                if limited is not None:
                    function.dispatched.update(limited)
                outer = self.context
                self.context = _narrow(outer, limited)
                for statement in node.body:
                    self.visit(statement)
                self.context = outer
                for statement in node.orelse:
                    self.visit(statement)

            def _site(self, line: int, callee: str, value: ast.AST, targets: list | tuple = ()) -> None:
                function.sites.append(Site(function.module, function.name, line, callee, self.context, value, tuple(targets)))

            def visit_Call(self, node: ast.Call) -> None:
                keys = package.resolve(function.module, node.func)
                callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "?")
                passes = any(isinstance(value, ast.Name) and value.id in parsed
                             for value in (*node.args, *(keyword.value for keyword in node.keywords)))
                function.calls.append((keys, self.context, passes))
                for keyword in node.keywords:
                    if keyword.arg == "actor":
                        self._site(node.lineno, callee, keyword.value, keys)
                positions = set()
                for key in keys:
                    target = package.functions[key].node
                    names = [arg.arg for arg in (*target.args.posonlyargs, *target.args.args)]
                    if "." in key[1] and names and names[0] in {"self", "cls"}:
                        names = names[1:]
                    if "actor" in names:
                        positions.add(names.index("actor"))
                if not keys and isinstance(node.func, ast.Attribute):
                    positions = package.actor_positions.get(node.func.attr, set())
                for index in positions:
                    if index < len(node.args) and not isinstance(node.args[index], ast.Starred):
                        self._site(node.lineno, callee, node.args[index], keys)
                if isinstance(node.func, ast.Attribute):
                    self.visit(node.func.value)                # the called name itself is a call, not a reference
                elif not isinstance(node.func, ast.Name):
                    self.visit(node.func)
                for child in (*node.args, *node.keywords):
                    self.visit(child)

            def visit_Dict(self, node: ast.Dict) -> None:
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == "actor":
                        self._site(node.lineno, "dict", value)
                self.generic_visit(node)

            def visit_Assign(self, node: ast.Assign) -> None:
                for target in node.targets:
                    for name in ast.walk(target):
                        if isinstance(name, ast.Name):
                            function.assigns.append((name.id, node.value, self.context))
                    if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and target.slice.value == "actor":
                        self._site(node.lineno, "subscript", node.value)
                self.generic_visit(node)

            def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
                if node.value is not None and isinstance(node.target, ast.Name):
                    function.assigns.append((node.target.id, node.value, self.context))
                self.generic_visit(node)

            def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
                function.assigns.append((node.target.id, node.value, self.context))
                self.generic_visit(node)

            def visit_Return(self, node: ast.Return) -> None:
                if node.value is not None:
                    function.returns.append((node.value, self.context))
                self.generic_visit(node)

            def visit_Name(self, node: ast.Name) -> None:
                if isinstance(node.ctx, ast.Load):
                    package.referenced.update(package.resolve(function.module, node))

            def visit_Attribute(self, node: ast.Attribute) -> None:
                if isinstance(node.ctx, ast.Load):
                    package.referenced.update(package.resolve(function.module, node))
                self.generic_visit(node)

        visitor = Visitor()
        node = function.node
        if isinstance(node, ast.Module):
            for statement in node.body:
                visitor.visit(statement)
            return
        defaults = [*zip(reversed([*node.args.posonlyargs, *node.args.args]), reversed(node.args.defaults)),
                    *((arg, value) for arg, value in zip(node.args.kwonlyargs, node.args.kw_defaults) if value is not None)]
        for arg, value in defaults:
            if arg.arg == "actor":
                function.sites.append(Site(function.module, function.name, value.lineno, "default", None, value))
        for statement in node.body:
            visitor.visit(statement)


def _string_set(node: ast.AST) -> frozenset | None:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"frozenset", "set"} and len(node.args) == 1:
        node = node.args[0]
    if isinstance(node, (ast.Set, ast.Tuple, ast.List)) and node.elts and all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in node.elts):
        return frozenset(item.value for item in node.elts)
    return None


def _is_environ(node: ast.AST) -> bool:
    return (isinstance(node, ast.Name) and node.id == "environ") or (isinstance(node, ast.Attribute) and node.attr == "environ")


def _reads_login(node: ast.AST) -> bool:
    """A call or lookup that gives the login name: getpass.getuser(), os.getlogin(), or the environment's user variables."""
    if isinstance(node, ast.Subscript):
        return _is_environ(node.value) and isinstance(node.slice, ast.Constant) and node.slice.value in LOGIN_VARIABLES
    if not isinstance(node, ast.Call):
        return False
    callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
    if callee in LOGIN_CALLS:
        return True
    reads_variable = callee == "getenv" or (callee == "get" and isinstance(node.func, ast.Attribute) and _is_environ(node.func.value))
    return reads_variable and bool(node.args) and isinstance(node.args[0], ast.Constant) and node.args[0].value in LOGIN_VARIABLES


def _is_command(node: ast.AST, namespaces: frozenset) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr == "command" and isinstance(node.value, ast.Name) and node.value.id in namespaces
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name) and node.args[0].id in namespaces and isinstance(node.args[1], ast.Constant) and node.args[1].value == "command")


class Analysis:
    """Which commands reach each function, and where each tainted value comes from (a fixed point over the package)."""

    def __init__(self, package: Package) -> None:
        self.package = package
        self.entry: dict[tuple[str, str], frozenset | None] = {}
        self.returns: dict[tuple[str, str], frozenset] = {}
        self.locals: dict[tuple[str, str], dict[str, frozenset]] = {}
        self.cache: dict[int, tuple] = {}
        # A function passed around by reference may run for any command, so no `args.command` check narrows it.
        self.escaping = frozenset(package.referenced)
        for _ in range(30):
            if not self._step():
                break
        else:
            raise AssertionError("the actor guard's analysis did not settle; simplify the new call chain or extend the guard")
        self.records = self._recording()

    # -- does a function store the actor it is given, or only show it in text? -------------------------------------
    def _recording(self) -> dict[tuple[str, str], bool]:
        records = {key: False for key, function in self.package.functions.items()
                   if key[1] != MODULE_SCOPE and "actor" in {arg.arg for arg in ast.walk(function.node.args) if isinstance(arg, ast.arg)}}
        changed = True
        while changed:
            changed = False
            for key in records:
                if not records[key] and self._stores_actor_parameter(key, records):
                    records[key] = changed = True
        return records

    def _stores_actor_parameter(self, key: tuple[str, str], records: dict) -> bool:
        """True unless every use of the ``actor`` parameter ends in text, a comparison, or a callee that does not store it."""
        function = self.package.functions[key]
        parents = {id(child): node for node in ast.walk(function.node) for child in ast.iter_child_nodes(node)}
        sites = {id(site.value): site for site in function.sites}
        derived, pending = {}, [("actor", False)]
        while pending:
            name, text = pending.pop()
            if derived.get(name) is False or (name in derived and text):
                continue
            derived[name] = text
            for node in ast.walk(function.node):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id == name:
                    outcome = self._climb(node, text, parents, sites, records)
                    if outcome is True:
                        return True
                    if outcome:
                        pending += outcome
        return False

    @staticmethod
    def _climb(node: ast.AST, text: bool, parents: dict, sites: dict, records: dict) -> bool | list:
        current = node
        while True:
            site = sites.get(id(current))
            if site is not None:
                return not site.targets or any(records.get(target, True) for target in site.targets)
            parent = parents.get(id(current))
            if parent is None or isinstance(parent, ast.Compare) or (isinstance(parent, ast.IfExp) and current is parent.test):
                return False
            text = text or isinstance(parent, ast.JoinedStr)
            if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and current is parent.value:
                targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
                return [(name.id, text) for target in targets for name in ast.walk(target) if isinstance(name, ast.Name)] or (not text)
            if isinstance(parent, ast.stmt):
                if isinstance(parent, (ast.If, ast.While, ast.Assert)) and current is parent.test:
                    return False
                return not text
            current = parent

    def _step(self) -> bool:
        callers: dict[tuple[str, str], frozenset | None] = {}
        for key, function in self.package.functions.items():
            entry = self.entry.get(key)
            for keys, limited, passes in function.calls:
                if passes:
                    for callee in keys:
                        here = _narrow(entry, limited)
                        callers[callee] = _join(callers[callee], here) if callee in callers else here
        changed = False
        for key in self.package.functions:
            # A function nobody calls with the parsed arguments may run for any command.
            entry = None if key not in callers or key in self.escaping else callers[key]
            if self.entry.get(key, ()) != entry:
                self.entry[key], changed = entry, True
        for key, function in self.package.functions.items():
            # A parameter named actor_label holds the typed name wherever it is passed on.
            names: dict[str, frozenset] = {"actor_label": frozenset({("label", "the actor_label parameter")})} if (
                "actor_label" in {arg.arg for arg in ast.walk(getattr(function.node, "args", ast.Module(body=[], type_ignores=[]))) if isinstance(arg, ast.arg)}) else {}
            for _ in range(10):
                before = dict(names)
                for name, value, limited in function.assigns:
                    names[name] = names.get(name, frozenset()) | self.taint(key, value, limited, names)
                if names == before:
                    break
            self.locals[key] = names
            returned = frozenset().union(*(self.taint(key, value, limited, names) for value, limited in function.returns))
            if self.returns.get(key) != returned:
                self.returns[key], changed = returned, True
        return changed

    def taint(self, key: tuple[str, str], value: ast.AST, limited: frozenset | None, names: dict | None = None) -> frozenset:
        """Tags for one expression: ("login", how), ("label", how) or ("raw", how, commands)."""
        names = self.locals.get(key, {}) if names is None else names
        context = _narrow(self.entry.get(key), limited)
        tags: set = set()
        for kind, item in self._atoms(key, value):
            if kind == "tag":
                tags.add(("raw", item[1], context) if item[0] == "raw" else item)
            elif kind == "name":
                tags |= names.get(item, self.locals.get((key[0], MODULE_SCOPE), {}).get(item, frozenset()))
            else:
                for tag in self.returns.get(item, frozenset()):
                    tags.add((tag[0], f"{item[1]}() -> {tag[1].rsplit(' -> ', 1)[-1]}", *tag[2:]))
        return frozenset(tags)

    def _atoms(self, key: tuple[str, str], value: ast.AST) -> tuple:
        """What an expression's value can be made of: actor and login reads, local names, and calls into the package."""
        cached = self.cache.get(id(value))
        if cached is not None:
            return cached
        function = self.package.functions[key]
        atoms: list = []
        stack = [value]
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.Compare, ast.Lambda)):
                continue                                   # a comparison gives a bool, a lambda runs elsewhere
            if isinstance(node, ast.IfExp):
                stack += [node.body, node.orelse]
                continue
            field = None
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in function.namespaces:
                field = node.attr
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2
                  and isinstance(node.args[0], ast.Name) and node.args[0].id in function.namespaces and isinstance(node.args[1], ast.Constant)):
                field = node.args[1].value
            if field in ACTOR_FIELDS:
                atoms.append(("tag", (ACTOR_FIELDS[field], f"args.{field}")))
                continue
            if _reads_login(node):
                atoms.append(("tag", ("login", ast.unparse(node)[:60])))
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                atoms.append(("name", node.id))
            elif isinstance(node, ast.Call):
                atoms += [("call", target) for target in self.package.resolve(function.module, node.func)]
            stack.extend(ast.iter_child_nodes(node))
        self.cache[id(value)] = result = tuple(atoms)
        return result

    def findings(self, bound: frozenset) -> list[str]:
        problems = []
        for key, function in self.package.functions.items():
            for site in function.sites:
                if site.targets and not any(self.records.get(target, True) for target in site.targets):
                    continue                               # every callee only shows this actor in text
                for tag in self.taint(key, site.value, site.context):
                    if tag[0] == "raw" and tag[2] is not None and tag[2] <= bound:
                        continue
                    if tag[0] != "raw" and (site.module, site.function, site.callee) in LABEL_TEXT_SITES:
                        continue
                    problems.append(_explain(site, tag, function))
        return sorted(set(problems))


def _explain(site: Site, tag: tuple, function: Function) -> str:
    where = f"src/{site.module.replace('.', '/')}.py:{site.line} ({site.function}, {site.callee})"
    if tag[0] == "login":
        return (f"{where} records an actor taken from the login name ({tag[1]}), which USER or LOGNAME can set. "
                "Record intents.recorded_local_actor(<state folder>) or cli._controller_actor(controller) instead.")
    if tag[0] == "label":
        return (f"{where} records the typed label ({tag[1]}) as the actor. Keep the label as detail and record the bound "
                "args.actor or intents.recorded_local_actor(<state folder>); plan or suggestion text belongs in LABEL_TEXT_SITES with its reason.")
    reached = "any command" if tag[2] is None else ", ".join(sorted(tag[2] - _bound()))
    return (f"{where} records a raw {tag[1]} that {reached} can reach, and only commands in cli._DIRECT_AUTHORITY_COMMANDS "
            "have it replaced by the principal. Record intents.recorded_local_actor(<state folder>) and keep the typed name as a label, "
            "add the command to cli._DIRECT_AUTHORITY_COMMANDS, or dispatch this code under an explicit `args.command` check.")


def _bound() -> frozenset:
    return frozenset(cli._DIRECT_AUTHORITY_COMMANDS)  # noqa: SLF001


@cache
def _analysis() -> Analysis:
    return Analysis(Package())


def _defaulting_writers(package: Package) -> dict[tuple[str, str], tuple[int | None, str]]:
    """Package functions whose ``actor`` parameter defaults to a fixed name, read from each signature: key -> (position or None, default)."""
    writers = {}
    for key, function in package.functions.items():
        if key[1] == MODULE_SCOPE:
            continue
        arguments = function.node.args
        positional = [*arguments.posonlyargs, *arguments.args]
        pairs = [*zip(reversed(positional), reversed(arguments.defaults)), *zip(arguments.kwonlyargs, arguments.kw_defaults)]
        default = next((value for arg, value in pairs if arg.arg == "actor"), None)
        if isinstance(default, ast.Constant) and isinstance(default.value, str):
            names = [arg.arg for arg in positional]
            if "." in key[1] and names and names[0] in {"self", "cls"}:
                names = names[1:]
            writers[key] = (names.index("actor") if "actor" in names else None, default.value)
    return writers


def _defaulted_writer_calls(package: Package) -> list[str]:
    """Calls from a command handler to a defaulting writer that give no actor, so the writer's fixed default is recorded."""
    writers = _defaulting_writers(package)
    problems = []
    for (module, name), function in package.functions.items():
        handler = module == f"{PACKAGE}.cli" or bool(function.namespaces - {"args"}) or (
            name != MODULE_SCOPE and "args" in {arg.arg for arg in function.node.args.args})
        if not handler:
            continue
        for node in ast.walk(function.node):
            if not isinstance(node, ast.Call) or any(keyword.arg in {"actor", None} for keyword in node.keywords):
                continue
            if any(isinstance(value, ast.Starred) for value in node.args):
                continue
            for target in package.resolve(module, node.func):
                if target in writers and (writers[target][0] is None or writers[target][0] >= len(node.args)):
                    problems.append(f"src/{module.replace('.', '/')}.py:{node.lineno} ({name}) calls {target[0]}.{target[1]} without actor=, so it records "
                                    f"the fixed default {writers[target][1]!r}. Pass actor=intents.recorded_local_actor(<state folder>).")
    return sorted(set(problems))


class SourceScanTests(unittest.TestCase):
    def test_no_recorded_actor_comes_from_the_login_name_or_a_raw_typed_name(self) -> None:
        problems = _analysis().findings(_bound())
        self.assertEqual([], problems, "\n" + "\n".join(problems))

    def test_the_scan_sees_the_known_write_sites(self) -> None:
        """The scan is only as good as what it finds: these sites must be among its recorded actors, with their routes."""
        analysis = _analysis()
        sites = {(site.module, site.function, site.callee) for function in analysis.package.functions.values() for site in function.sites}
        for expected in (("forgecommand.setup_endpoint_tls", "run", "apply"), ("forgecommand.restore_use_folder", "_audit", "audit"),
                         ("forgecommand.cli", "_run_adapter_conformance", "run_plan"), ("forgecommand.cli", "_main", "add_task_from_brief")):
            with self.subTest(site=expected):
                self.assertIn(expected, sites)
        self.assertIn("login", {tag[0] for tag in analysis.returns[("forgecommand.operator_commands", "os_actor")]})

    def test_no_command_handler_leaves_a_fixed_default_actor_to_the_writer(self) -> None:
        """ECO-D-296 D: a writer whose ``actor`` parameter defaults to a fixed name records that name for any caller that leaves it out.
        A command handler (a function in cli, or one that takes the parsed arguments) must pass the bound principal instead."""
        problems = _defaulted_writer_calls(_analysis().package)
        self.assertEqual([], problems, "\n" + "\n".join(problems))

    def test_the_defaulted_writer_scan_sees_the_operations_writers(self) -> None:
        import inspect

        from forgecommand import backups, retention, upgrade
        writers = _defaulting_writers(_analysis().package)
        for function in (backups.create_backup, backups.restore_apply, upgrade.apply_upgrade, retention.apply_gc):
            with self.subTest(writer=function.__name__):
                key = (function.__module__, function.__name__)
                self.assertIn(key, writers)
                self.assertEqual(inspect.signature(function).parameters["actor"].default, writers[key][1])

    def test_the_label_text_sites_still_exist(self) -> None:
        analysis = _analysis()
        sites = {(site.module, site.function, site.callee) for function in analysis.package.functions.values() for site in function.sites}
        for exempt, reason in LABEL_TEXT_SITES.items():
            with self.subTest(site=exempt, reason=reason):
                self.assertIn(exempt, sites, "this exemption matches no site any more; remove it from LABEL_TEXT_SITES")


def _actor_commands(parser: argparse.ArgumentParser, path: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], argparse.Action]]:
    found = []
    for action in parser._actions:  # noqa: SLF001
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            for name, child in action.choices.items():
                found += _actor_commands(child, (*path, name))
        elif any("actor" in option for option in action.option_strings) or action.dest == "actor":
            found.append((path, action))
    return found


class ParserTreeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.commands = _actor_commands(cli.build_parser())

    def test_every_actor_flag_lands_in_args_actor(self) -> None:
        self.assertTrue(self.commands)
        for path, action in self.commands:
            with self.subTest(command=" ".join(path), flag=action.option_strings):
                self.assertEqual("actor", action.dest, "the guard follows args.actor; a flag stored under another name escapes it")

    def test_every_actor_command_is_bound_or_dispatched_where_the_scan_can_follow_it(self) -> None:
        analysis = _analysis()
        dispatched = set().union(*(function.dispatched for function in analysis.package.functions.values()))
        for path, _action in self.commands:
            if path[0] in _bound():
                continue
            with self.subTest(command=" ".join(path)):
                self.assertIn(path[0], dispatched, (
                    f"`{' '.join(path)}` takes --actor, is not in cli._DIRECT_AUTHORITY_COMMANDS, and no `args.command` check names it, "
                    "so the scan cannot tell what its handler records. Add it to cli._DIRECT_AUTHORITY_COMMANDS, or dispatch its handler "
                    f"under `if args.command == \"{path[0]}\"` and record intents.recorded_local_actor(<state folder>)."))

    def test_the_binding_replaces_a_typed_actor_for_every_bound_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "root"
            fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            seen = set()
            for path, _action in self.commands:
                if path[0] not in _bound() or path[0] in seen:
                    continue
                seen.add(path[0])
                with self.subTest(command=path[0]):
                    args = argparse.Namespace(command=path[0], root=str(root), actor="mallory")
                    self.assertIsNotNone(cli._bind_operator_identity(args))  # noqa: SLF001
                    self.assertEqual((PRINCIPAL, "mallory"), (args.actor, args.actor_label))


class RecordedRowTests(unittest.TestCase):
    """One real command per route to the principal, with USER and LOGNAME set to another name."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        patcher = mock.patch.dict(os.environ, SPOOFED_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cli(self, *words: str) -> tuple[int, dict]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = cli.main(["--root", str(self.root), "--json", *words])
        text = out.getvalue().strip()
        return status, (json.loads(text) if text.startswith("{") else {"output": text + err.getvalue()})

    def database(self):
        from forgecommand.config import Settings
        from forgecommand.database import Database
        return Database(Settings.from_root(self.root).database)

    def test_a_bound_command_records_the_principal_for_a_typed_name(self) -> None:
        from forgecommand.environment_contracts import payload_sha256
        payload = {"kind": "EndpointManifest", "manifest_id": "example-set",
                   "endpoints": [{"endpoint_id": "example", "target": "http://127.0.0.1:9/v1", "adapter": "openai-compatible-v1"}]}
        manifest = Path(self.temp.name) / "endpoint.json"
        manifest.write_text(json.dumps({"schema_version": "1.0", "object_id": "example-set", "payload": payload, "payload_sha256": payload_sha256(payload)}))
        status, result = self.run_cli("endpoint", "import", "--manifest", str(manifest), "--actor", "mallory", "--reason", "example")
        self.assertEqual(0, status, result)
        self.assertEqual([PRINCIPAL], [row["imported_by"] for row in self.database().query("SELECT imported_by FROM endpoint_manifest_imports")])

    def test_a_controller_write_records_the_principal(self) -> None:
        from datetime import UTC, datetime

        from forgecommand.contracts import TaskBrief
        brief = TaskBrief.legacy(task_id="guard-brief", repository_id="example/forgecommand", objective="record who asked", write_scope=["src/**"],
                                 checks=[], created_at=datetime(2026, 9, 19, tzinfo=UTC).isoformat())
        path = Path(self.temp.name) / "brief.json"
        path.write_text(json.dumps(brief.to_object()))
        status, result = self.run_cli("task", "add", "--brief", str(path))
        self.assertEqual(0, status, result)
        rows = self.database().query("SELECT actor FROM audit_events WHERE event_type='TASK_CREATED'")
        self.assertEqual([PRINCIPAL], [row["actor"] for row in rows])

    def test_a_setup_write_records_the_principal(self) -> None:
        status, plan = self.run_cli("setup", "setting", "worker_limit", "--set", "3")
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, status, plan)
        status, done = self.run_cli("setup", "setting", "worker_limit", "--set", "3", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(PRINCIPAL, json.loads(Path(done["record"]).read_text())["actor"])


if __name__ == "__main__":
    unittest.main()
