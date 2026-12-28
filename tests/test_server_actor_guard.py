"""Guard for R26-SERVER-ACTORS and R27-FIXED-ACTORS: a socket or web write records the authenticated principal, or a system word.

Every socket and web request reaches the package through an intent handler that holds an authenticated ``Principal``.  The guard
finds those handlers from the code: any function with a ``principal`` parameter, or with a nested function or lambda that has one
(the ``_x_*`` factories on ``IntentService`` return such a function).  From there it follows every call it can resolve, plus
functions handed on by reference, and checks each function it reaches:

* No actor handed to a call can be a fixed word outside ``accounts.SYSTEM_ACTORS`` and ``accounts.FIXED_IDENTITY_ACTORS``.  An actor is an argument for a *carrier*:
  a parameter that a SQL statement writes (``Database.audit``'s ``actor``, a ledger's insert) or that its function hands on to
  another carrier, whatever its name (``DirectoryGrants.request`` once took the person's name as ``who`` and recorded it).  An
  ``actor=`` keyword to a call the guard cannot resolve, or to a defaulting writer, counts too.  A parameter only shown in words
  (a label, a guide's command line) is not a carrier, and neither are provenance columns such as ``created_by``.  A fixed word
  is a string literal or a module constant.  The value is followed through conditional expressions, ``or``, string slices,
  ``str()``, local names, module constants and package functions that return it.  A subscript lookup, an attribute of an
  object and an f-string with a value in it are derived, not fixed.
* No ``"actor"`` key or ``["actor"] =`` store can be a word a defaulting writer falls back to (display words are free).
* No call to a defaulting writer leaves out ``actor``.  A defaulting writer is found from its signature: it has an ``actor``
  parameter whose default is a fixed word outside ``SYSTEM_ACTORS``, or whose default is ``None`` and whose body records such a
  word or hands the parameter on to another defaulting writer.  ``submit_objective``, ``persist_objective``, ``add_task`` and
  ``cancel_task`` are among them.  ``RunService.commit``, ``commit_group``, ``commit_member_replan``, ``run``,
  ``pause_repository`` and ``Database.audit`` take a required ``actor``, so for them only the value is checked.

A call ``x.name(...)`` whose receiver the parser cannot type is followed to every package method called ``name`` when there are at
most ``FALLBACK_LIMIT`` of them; an argument given by position is matched to an actor parameter only when the call names one
function.  A call to a defaulting writer is always matched by name, however many methods share it.
"""
import ast
import secrets
import tempfile
import unittest
from collections import deque
from functools import cache
from pathlib import Path
from typing import Iterator
from unittest import mock

from forgecommand.accounts import FIXED_IDENTITY_ACTORS, SYSTEM_ACTORS
from tests import test_cli_actor_guard as cli_actor_guard
from tests.test_cli_actor_guard import MODULE_SCOPE, Package

# The system acting on its own (cleanup, reconcile, a throwaway qualification controller).  task_holds treats it as never a person,
# and cancel_task leaves it off the Status log for the same reason.  accounts.SYSTEM_ACTORS lists it first.
SYSTEM_ACTOR = SYSTEM_ACTORS[0]
FALLBACK_LIMIT = 4
# cancel_task(..., interrupt=True) skips the CANCEL_REQUESTED move that records the default actor; the task ends STALLED instead.
INTERRUPT_KEYWORD = "interrupt"

# Calls to a defaulting writer without an actor that cannot record the default.  Key: (module, function, callee).
DEFAULT_ACTOR_EXEMPT = {
    ("forgecommand.acp_runtime_controller", "AcpRuntimeMixin.declare_run_ended", "cancel_task"):
        "called only after the task is read back in CANCEL_REQUESTED, so no move is recorded",
    ("forgecommand.request_flow", "RequestFlow._cancel_replaced", "cancel_task"):
        "the empty mapping is for a call without `acting`; both callers of note_confirmed pass one (the intent's principal, a job's principal)",
}
# Calls that hand a fixed word to a recorded-actor parameter but never record it.  Key: (module, function, callee).
FIXED_ACTOR_EXEMPT = {
    ("forgecommand.intents", "IntentService._time_limits_preview", "plan"):
        "fleet_time_limits.plan writes nothing: its ledger_actor only fills carried records built in memory, counted for the preview and dropped",
}
# Fixed words a server path may record: the system acting, or a fixed identity that has no other principal (the emergency administrator).
ALLOWED_ACTORS = (*SYSTEM_ACTORS, *FIXED_IDENTITY_ACTORS)


def _where(module: str, line: int) -> str:
    return f"src/{module.replace('.', '/')}.py:{line}"


def _is_principal_arg(arg: ast.arg) -> bool:
    return arg.arg == "principal" or (arg.annotation is not None and "Principal" in ast.unparse(arg.annotation))


def _all_args(node: ast.AST) -> list[ast.arg]:
    args = node.args
    return [*args.posonlyargs, *args.args, *args.kwonlyargs]


class Guard:
    """The package, its handlers, what they reach and the defaulting writers."""

    def __init__(self, package: Package | None = None) -> None:
        self.package = package or Package()
        functions = self.package.functions
        self.methods: dict[str, list[tuple[str, str]]] = {}
        for key in functions:
            if "." in key[1]:
                self.methods.setdefault(key[1].rsplit(".", 1)[1], []).append(key)
        self.calls = {key: [node for node in ast.walk(function.node) if isinstance(node, ast.Call)] for key, function in functions.items()}
        self.classes = {(module, node.name): node for module, tree in self.package.modules.items() for node in tree.body if isinstance(node, ast.ClassDef)}
        self.fields = {key: self._fields(key) for key in self.classes}
        self.writers: set[tuple[str, str]] = set()
        self._find_writers()
        # The fixed words the defaulting writers fall back to (found from their code, never listed here).
        self.fallbacks = {word for key in self.writers for site in functions[key].sites for word in self.foreign(self.literals(key, site.value))}
        self.carriers: dict[tuple[str, str], set[str]] = {}
        self._find_carriers()
        self.entries = sorted(key for key, function in functions.items() if key[1] != MODULE_SCOPE and any(
            _is_principal_arg(arg) for node in ast.walk(function.node) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            for arg in _all_args(node)))
        self.parent = self._reach()

    # -- call resolution ---------------------------------------------------------------------------------------------
    def _class_named(self, module: str, node: ast.AST | None) -> tuple[str, str] | None:
        """The package class an annotation or a constructor names (``X``, ``mod.X``, ``"X"``, ``X | None``, ``Optional[X]``)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return None
        if isinstance(node, ast.BinOp):
            return self._class_named(module, node.left) or self._class_named(module, node.right)
        if isinstance(node, ast.Subscript):
            return self._class_named(module, node.slice)
        if isinstance(node, ast.Name):
            if (module, node.id) in self.classes:
                return (module, node.id)
            target = self.package.imports[module].get(node.id)
            return target if target and target[1] and target in self.classes else None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            target = self.package.imports[module].get(node.value.id)
            return (target[0], node.attr) if target and target[1] is None and (target[0], node.attr) in self.classes else None
        return None

    def _fields(self, cls: tuple[str, str]) -> dict[str, tuple[str, str]]:
        """What each ``self.<field>`` of a class holds, where an assignment or annotation names a package class."""
        module, found = cls[0], {}
        for item in self.classes[cls].body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and (named := self._class_named(module, item.annotation)):
                found[item.target.id] = named
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            annotated = {arg.arg: arg.annotation for arg in _all_args(item)}
            for node in ast.walk(item):
                if isinstance(node, ast.AnnAssign):
                    targets, value, annotation = [node.target], node.value, node.annotation
                elif isinstance(node, ast.Assign):
                    targets, value, annotation = node.targets, node.value, None
                else:
                    continue
                for target in targets:
                    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                        named = self._class_named(module, annotation)
                        if named is None and isinstance(value, ast.Call):      # Cls(...) or a factory such as Cls.from_root(...)
                            named = self._class_named(module, value.func) or (isinstance(value.func, ast.Attribute) and self._class_named(module, value.func.value)) or None
                        if named is None and isinstance(value, ast.Name):
                            named = self._class_named(module, annotated.get(value.id))
                        if named is not None:
                            found.setdefault(target.attr, named)
        return found

    def _lineage(self, cls: tuple[str, str]) -> list[tuple[str, str]]:
        order, queue = [], [cls]
        while queue:
            current = queue.pop(0)
            if current in order:
                continue
            order.append(current)
            queue += [base for node in self.classes[current].bases if (base := self._class_named(current[0], node))]
        return order

    def _method(self, cls: tuple[str, str], name: str) -> tuple[str, str] | None:
        for current in self._lineage(cls):
            if (current[0], f"{current[1]}.{name}") in self.package.functions:
                return (current[0], f"{current[1]}.{name}")
        return None

    def _receiver(self, key: tuple[str, str], node: ast.AST, depth: int = 0) -> tuple[str, str] | None:
        """The package class of the object a method is called on, when the code says it (self, a typed field, a typed parameter, a typed return)."""
        own = (key[0], key[1].split(".")[0]) if "." in key[1] and (key[0], key[1].split(".")[0]) in self.classes else None
        function = self.package.functions[key]
        if depth > 3:
            return None
        if isinstance(node, ast.Name):
            if node.id in {"self", "cls"}:
                return own
            for arg in _all_args(function.node) if not isinstance(function.node, ast.Module) else []:
                if arg.arg == node.id:
                    return self._class_named(key[0], arg.annotation)
            for name, value, _limited in function.assigns:
                if name == node.id and (named := self._receiver(key, value, depth + 1) if not isinstance(value, ast.Call) or isinstance(value.func, ast.Attribute)
                                        else self._class_named(key[0], value.func)):
                    return named
            return None
        if isinstance(node, ast.Attribute) and own is not None and isinstance(node.value, ast.Name) and node.value.id == "self":
            for current in self._lineage(own):
                if node.attr in self.fields[current]:
                    return self.fields[current][node.attr]
            method = self._method(own, node.attr)      # a property
            return self._returned(method, depth) if method else None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            holder = self._receiver(key, node.func.value, depth + 1)
            method = holder and self._method(holder, node.func.attr)
            return self._returned(method, depth) if method else None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            named = self._class_named(key[0], node.func)
            if named:
                return named
            for target in self.package.resolve(key[0], node.func):
                return self._class_named(target[0], self.package.functions[target].node.returns)
        return None

    def _returned(self, method: tuple[str, str], depth: int) -> tuple[str, str] | None:
        """The class a method returns: its annotation, or else what its return statements hand back (a provider typed ``Any``)."""
        node = self.package.functions[method].node
        named = self._class_named(method[0], node.returns)
        if named is None:
            for returned, _limited in self.package.functions[method].returns:
                if (named := self._receiver(method, returned, depth + 1)) is not None:
                    break
        return named

    def callees(self, key: tuple[str, str], call: ast.Call, *, writers_only: bool = False) -> list[tuple[str, str]]:
        if isinstance(call.func, ast.Attribute):
            holder = self._receiver(key, call.func.value)
            method = holder and self._method(holder, call.func.attr)
            if method:
                return ([method] if method in self.writers else []) if writers_only else [method]
        found = self.package.resolve(key[0], call.func)
        if found or not isinstance(call.func, ast.Attribute):
            return [item for item in found if item in self.writers] if writers_only else found
        named = self.methods.get(call.func.attr, [])
        if writers_only:
            return [item for item in named if item in self.writers]
        return named if len(named) <= FALLBACK_LIMIT else []

    def _references(self, key: tuple[str, str]) -> list[tuple[str, str]]:
        found = []
        for node in ast.walk(self.package.functions[key].node):
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                found += self.package.resolve(key[0], node)
        return found

    # -- defaulting writers --------------------------------------------------------------------------------------------
    @staticmethod
    def _actor_default(node: ast.AST) -> tuple[bool, ast.AST | None]:
        args = node.args
        positional = [*args.posonlyargs, *args.args]
        pairs = [*zip(reversed(positional), reversed(args.defaults)), *zip(args.kwonlyargs, args.kw_defaults)]
        defaults = {arg.arg: value for arg, value in pairs}
        names = {arg.arg for arg in _all_args(node)}
        return "actor" in names, defaults.get("actor")

    def _find_writers(self) -> None:
        writers, candidates = self.writers, {}
        for key, function in self.package.functions.items():
            if key[1] == MODULE_SCOPE:
                continue
            has, default = self._actor_default(function.node)
            if not has or default is None:
                continue
            if isinstance(default, ast.Constant) and isinstance(default.value, str) and default.value not in ALLOWED_ACTORS:
                writers.add(key)
            elif isinstance(default, ast.Constant) and default.value is None:
                if any(site.callee != "default" and self.foreign(self.literals(key, site.value)) for site in function.sites):
                    writers.add(key)
                else:
                    candidates[key] = function
        changed = True
        while changed:
            changed = False
            for key, function in candidates.items():
                if key in writers:
                    continue
                for call in self.calls[key]:
                    hands_on = any(keyword.arg == "actor" and isinstance(keyword.value, ast.Name) and keyword.value.id == "actor" for keyword in call.keywords)
                    if hands_on and set(self.callees(key, call, writers_only=True)) & writers:
                        writers.add(key)
                        changed = True
                        break

    # -- reachability from the handlers --------------------------------------------------------------------------------
    def _reach(self) -> dict[tuple[str, str], tuple[str, str] | None]:
        parent: dict = {entry: None for entry in self.entries}
        queue = deque(self.entries)
        while queue:
            key = queue.popleft()
            nexts = [callee for call in self.calls[key] for callee in self.callees(key, call)] + self._references(key)
            for callee in nexts:
                if callee not in parent and callee[1] != MODULE_SCOPE:
                    parent[callee] = key
                    queue.append(callee)
        return parent

    def path(self, key: tuple[str, str]) -> str:
        chain = []
        while key is not None:
            chain.append(key[1] if key[1] != MODULE_SCOPE else key[0])
            key = self.parent[key]
        return " <- ".join(chain)

    # -- the checks --------------------------------------------------------------------------------------------------
    # -- what an actor value can be ---------------------------------------------------------------------------------
    def _parameters(self, key: tuple[str, str]) -> set[str]:
        node = self.package.functions[key].node
        return set() if isinstance(node, ast.Module) else {arg.arg for arg in _all_args(node)} - {"self", "cls"}

    def _module_value(self, module: str, name: str) -> list[ast.AST]:
        """The values a module-level name is given (a module constant), following one ``from x import NAME``."""
        if (module, MODULE_SCOPE) not in self.package.functions:
            return []
        found = [value for assigned, value, _limited in self.package.functions[(module, MODULE_SCOPE)].assigns if assigned == name]
        target = self.package.imports.get(module, {}).get(name)
        if not found and target and target[1] and (target[0], MODULE_SCOPE) in self.package.functions:
            found = [value for assigned, value, _limited in self.package.functions[(target[0], MODULE_SCOPE)].assigns if assigned == target[1]]
        return found

    def _leaves(self, key: tuple[str, str], value: ast.AST, seen: frozenset = frozenset()) -> Iterator[tuple[str, str, tuple[str, str]]]:
        """What an actor value can be: ``("literal", word, key)`` for a fixed word, ``("parameter", name, key)`` for a parameter of ``key``.  Anything else is derived."""
        function = self.package.functions[key]
        stack = [value]
        while stack:
            node = stack.pop()
            if isinstance(node, ast.IfExp):
                stack += [node.body, node.orelse]
            elif isinstance(node, ast.BoolOp):
                stack += node.values
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                yield ("literal", node.value, key)
            elif isinstance(node, ast.JoinedStr) and not any(isinstance(part, ast.FormattedValue) for part in node.values):
                yield ("literal", "".join(str(part.value) for part in node.values), key)
            elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
                stack.append(node.value)                                   # word[:128] is still the word; row["actor"] is a lookup, so derived
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and (key, node.id) not in seen:
                inner = seen | {(key, node.id)}
                if node.id in self._parameters(key):
                    yield ("parameter", node.id, key)
                assigned = [value for name, value, _limited in function.assigns if name == node.id]
                for item in assigned:
                    yield from self._leaves(key, item, inner)
                if not assigned and node.id not in self._parameters(key):
                    for item in self._module_value(key[0], node.id):
                        yield from self._leaves((key[0], MODULE_SCOPE), item, inner)
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and (key, node.attr) not in seen:
                target = self.package.imports.get(key[0], {}).get(node.value.id)
                if target and target[1] is None and target[0] in self.package.modules:      # module.CONSTANT
                    for item in self._module_value(target[0], node.attr):
                        yield from self._leaves((target[0], MODULE_SCOPE), item, seen | {(key, node.attr)})
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "str" and len(node.args) == 1:
                    stack.append(node.args[0])
                    continue
                for target in self.package.resolve(key[0], node.func):
                    if (target, "<return>") not in seen:
                        for returned, _limited in self.package.functions[target].returns:
                            yield from (leaf for leaf in self._leaves(target, returned, seen | {(target, "<return>")}) if leaf[0] == "literal")

    def literals(self, key: tuple[str, str], value: ast.AST) -> set[str]:
        return {word for kind, word, _where_from in self._leaves(key, value) if kind == "literal"}

    @staticmethod
    def foreign(words: set[str]) -> list[str]:
        return sorted(word for word in words if word not in ALLOWED_ACTORS)

    # -- the actor arguments of a call ------------------------------------------------------------------------------
    def bindings(self, key: tuple[str, str], call: ast.Call) -> list[tuple[ast.AST, str]]:
        """The argument nodes of ``call`` that become a recorded actor, with the parameter each one lands on."""
        keywords = {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg}
        targets = self.callees(key, call)
        found = {id(keywords["actor"]): (keywords["actor"], "actor")} if "actor" in keywords and (not targets or set(targets) & self.writers) else {}
        for target in targets:
            node = self.package.functions[target].node
            names = [arg.arg for arg in (*node.args.posonlyargs, *node.args.args)]
            if "." in target[1] and names and names[0] in {"self", "cls"}:
                names = names[1:]
            for parameter in self.carriers.get(target, set()):
                if parameter in keywords:
                    found.setdefault(id(keywords[parameter]), (keywords[parameter], parameter))
                if len(targets) == 1 and parameter in names and names.index(parameter) < len(call.args) and not isinstance(call.args[names.index(parameter)], ast.Starred):
                    value = call.args[names.index(parameter)]
                    found.setdefault(id(value), (value, parameter))
        return list(found.values())

    def _flows(self, key: tuple[str, str], node: ast.AST, seen: frozenset = frozenset()) -> set[str]:
        """Every parameter of ``key`` that any part of ``node`` can come from (generous: all names, through local assignments)."""
        found, parameters = set(), self._parameters(key)
        for name in (item for item in ast.walk(node) if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)):
            if name.id in seen:
                continue
            if name.id in parameters:
                found.add(name.id)
            for assigned, value, _limited in self.package.functions[key].assigns:
                if assigned == name.id:
                    found |= self._flows(key, value, seen | {name.id})
        return found

    def _find_carriers(self) -> None:
        """Parameters that are recorded inside their function, whatever their name: written by a SQL statement (``Database.audit``, a ledger's insert), or handed on to such a
        parameter of another function (``who`` handed on as ``actor=who``).  A parameter only shown in words (a label, a guide's command line) is not recorded."""
        for key, function in self.package.functions.items():
            if key[1] == MODULE_SCOPE:
                continue
            for call in self.calls[key]:
                if isinstance(call.func, ast.Attribute) and call.func.attr in {"execute", "executemany"} and call.args[1:]:
                    written = {name for name in self._flows(key, call.args[1]) if name.endswith("actor")}      # (who-did-it columns such as created_by are provenance, not actors)
                    if written:
                        self.carriers.setdefault(key, set()).update(written)
        changed = True
        while changed:
            changed = False
            for key in self.package.functions:
                if key[1] == MODULE_SCOPE:
                    continue
                for call in self.calls[key]:
                    for value, _parameter in self.bindings(key, call):
                        for kind, name, owner in self._leaves(key, value):
                            if kind == "parameter" and owner == key and name not in self.carriers.setdefault(key, set()):
                                self.carriers[key].add(name)
                                changed = True

    def findings(self) -> list[str]:
        problems = []
        for key in self.parent:
            function = self.package.functions[key]
            if key not in self.writers:      # a defaulting writer's own fixed word is its fallback; its callers are held to passing an actor
                for call in self.calls[key]:
                    callee = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "?")
                    if (key[0], key[1], callee) in FIXED_ACTOR_EXEMPT:
                        continue
                    for value, parameter in self.bindings(key, call):
                        for word in self.foreign(self.literals(key, value)):
                            problems.append(self._fixed(_where(key[0], getattr(value, "lineno", call.lineno)), key, f"{callee}, {parameter}", word))
                for site in function.sites:
                    if site.callee in {"dict", "subscript"}:      # (a row or a view; only a writer's own fallback word is held against it, as display words are free)
                        for word in sorted(self.literals(key, site.value) & self.fallbacks):
                            problems.append(self._fixed(_where(site.module, site.line), key, site.callee, word))
            for call in self.calls[key]:
                problem = self._missing_actor(key, call)
                if problem:
                    problems.append(problem)
        return sorted(set(problems))

    def _fixed(self, where: str, key: tuple[str, str], what: str, word: str) -> str:
        return (f"{where} ({key[1]}, {what}) records the fixed actor {word!r} on a path a socket or web request reaches: {self.path(key)}. "
                f"Record the handler's principal (self._actor or self._ledger_actor, or ledger_actor(principal_id) below the intent layer), "
                f"or a word from accounts.SYSTEM_ACTORS when the system itself acted.")

    def _missing_actor(self, key: tuple[str, str], call: ast.Call) -> str | None:
        targets = self.callees(key, call, writers_only=True)
        if not targets:
            return None
        callee = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "?")
        if any(keyword.arg == "actor" for keyword in call.keywords):
            return None
        if any(keyword.arg == INTERRUPT_KEYWORD and isinstance(keyword.value, ast.Constant) and keyword.value.value is True for keyword in call.keywords):
            return None
        for target in targets:
            node = self.package.functions[target].node
            names = [arg.arg for arg in (*node.args.posonlyargs, *node.args.args)]
            if "." in target[1] and names and names[0] in {"self", "cls"}:
                names = names[1:]
            if "actor" in names and names.index("actor") < len(call.args):
                return None
        splats = [keyword.value for keyword in call.keywords if keyword.arg is None]
        if splats and not any(self._may_lack_actor(key, splat) for splat in splats):
            return None
        if (key[0], key[1], callee) in DEFAULT_ACTOR_EXEMPT:
            return None
        return (f"{_where(key[0], call.lineno)} ({key[1]}, {callee}) calls {callee} without actor=, so its fixed default is recorded on a path a "
                f"socket or web request reaches: {self.path(key)}. Pass the handler's principal, or \"{SYSTEM_ACTOR}\" for the controller's own work; "
                "a call that cannot record the default belongs in DEFAULT_ACTOR_EXEMPT with its reason.")

    def _may_lack_actor(self, key: tuple[str, str], splat: ast.AST) -> bool:
        """True when a ``**mapping`` handed to a writer can be a dict literal without an "actor" key."""
        if isinstance(splat, ast.Dict):
            return not any(isinstance(item, ast.Constant) and item.value == "actor" for item in splat.keys)
        if isinstance(splat, ast.IfExp):
            return self._may_lack_actor(key, splat.body) or self._may_lack_actor(key, splat.orelse)
        if isinstance(splat, ast.Name):
            return any(name == splat.id and self._may_lack_actor(key, value) for name, value, _limited in self.package.functions[key].assigns)
        return False


@cache
def _guard() -> Guard:
    return Guard()


def _planted_guard(module: str, source: str) -> Guard:
    """A guard over one made-up module only (a scratch package folder in place of the real one), for the self-test."""
    with tempfile.TemporaryDirectory() as folder:
        package_dir = Path(folder) / module.split(".")[0]
        package_dir.mkdir()
        (package_dir / f"{module.split('.')[-1]}.py").write_text(source, encoding="utf-8")
        with mock.patch.object(cli_actor_guard, "PACKAGE_DIR", package_dir):
            return Guard(Package())


PLANTED = '''
class Ledger:
    def audit(self, connection, *, actor, event_type):
        connection.execute("INSERT INTO audit_events(actor,event_type) VALUES(?,?)", (actor, event_type))

    def note(self, connection, *, actor, text):
        return f"{{actor}}: {{text}}"


class Service:
    ledger: Ledger

    def ask(self, principal, target):
        who = "{word}" if target else "{system}"
        return self.record(target, who)                                     # planted: carrier

    def own(self, principal):
        self.ledger.audit(None, actor=WORD, event_type="OWN")              # planted: constant

    def fine(self, principal):
        self.ledger.audit(None, actor="{system}", event_type="SYSTEM")
        self.ledger.note(None, actor="{word}", text="only words")

    def record(self, target, who):
        self.ledger.audit(None, actor=who, event_type="REQUESTED")


WORD = "{word}"
'''


class ServerActorGuardTests(unittest.TestCase):
    def test_no_server_path_records_a_fixed_or_default_actor(self) -> None:
        problems = _guard().findings()
        self.assertEqual([], problems, "\n" + "\n".join(problems))

    def test_the_guard_flags_a_made_up_fixed_actor_by_literal_constant_and_carrier(self) -> None:
        """A made-up word (random, so the guard never spells a name it forbids) recorded directly, through a module constant and through a parameter that becomes the actor."""
        word, module = f"w{secrets.token_hex(6)}", f"forgecommand.planted_{secrets.token_hex(4)}"
        source = PLANTED.format(word=word, system=SYSTEM_ACTOR)
        lines = source.splitlines()
        carrier, constant = (_where(module, next(number for number, line in enumerate(lines, 1) if f"# planted: {tag}" in line)) for tag in ("carrier", "constant"))
        guard = _planted_guard(module, source)
        self.assertEqual({"who"}, guard.carriers[(module, "Service.record")])
        self.assertNotIn((module, "Ledger.note"), guard.carriers, "a parameter shown only in words is not a recorded actor")
        problems = guard.findings()
        self.assertEqual(2, len(problems), "\n".join(problems))
        self.assertTrue(problems[0].startswith(f"{carrier} (Service.ask, record, who) records the fixed actor {word!r}"), problems[0])
        self.assertIn("Service.ask", problems[0].split("reaches: ", 1)[1])
        self.assertTrue(problems[1].startswith(f"{constant} (Service.own, audit, actor) records the fixed actor {word!r}"), problems[1])
        for allowed in (SYSTEM_ACTORS[-1], FIXED_IDENTITY_ACTORS[0]):
            self.assertEqual([], _planted_guard(module, PLANTED.format(word=allowed, system=SYSTEM_ACTOR)).findings(), "a system word or a fixed identity passes")

    def test_the_guard_finds_the_handlers_and_the_writers(self) -> None:
        """The guard is only as good as what it finds: these handlers, writers and paths must be among its results."""
        guard = _guard()
        for handler in ("IntentService._x_objective_submit", "IntentService._x_objective_run", "IntentService._x_work_confirm",
                        "IntentService._x_repository", "IntentService.skill_adapt"):
            with self.subTest(handler=handler):
                self.assertIn(("forgecommand.intents", handler), guard.entries)
        for writer in (("forgecommand.controller", "Controller.submit_objective"), ("forgecommand.controller", "Controller.persist_objective"),
                       ("forgecommand.controller", "Controller.add_task"), ("forgecommand.lifecycle_ops", "LifecycleOpsMixin.cancel_task")):
            with self.subTest(writer=writer):
                self.assertIn(writer, guard.writers)
        for reached in (("forgecommand.lifecycle_ops", "LifecycleOpsMixin.pause_repository"), ("forgecommand.run", "RunService.commit"),
                        ("forgecommand.run", "RunService.commit_group"), ("forgecommand.run", "RunService.commit_member_replan"),
                        ("forgecommand.work_plans", "WorkPlans.confirm"), ("forgecommand.work_plans", "WorkPlans.confirm_for_job"),
                        ("forgecommand.request_flow", "RequestFlow._cancel_replaced"), ("forgecommand.external_jobs", "ExternalJobs.cancel"),
                        ("forgecommand.worker_machines", "WorkerMachineMixin.revoke_machine")):
            with self.subTest(reached=reached):
                self.assertTrue(reached in guard.parent, "no handler reaches this writer path any more, so the guard no longer checks it; "
                                                         "teach the call resolution the new call shape")
        for carrier, parameter in ((("forgecommand.database", "Database.audit"), "actor"), (("forgecommand.directory_grants", "DirectoryGrants.request"), "actor"),
                                   (("forgecommand.task_holds", "append"), "actor")):
            with self.subTest(carrier=carrier):
                self.assertIn(parameter, guard.carriers.get(carrier, set()), "the guard no longer sees this parameter recorded as an actor")
                self.assertIn(carrier, guard.parent)

    def test_the_exemptions_still_match_a_call(self) -> None:
        guard = _guard()
        for (module, function, callee), reason in DEFAULT_ACTOR_EXEMPT.items():
            with self.subTest(function=function, reason=reason):
                key = (module, function)
                self.assertIn(key, guard.package.functions, "this exemption names no function any more; remove it from DEFAULT_ACTOR_EXEMPT")
                calls = [call for call in guard.calls[key] if guard.callees(key, call, writers_only=True)
                         and (call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")) == callee]
                self.assertTrue(calls, "this exemption matches no writer call any more; remove it from DEFAULT_ACTOR_EXEMPT")
                self.assertTrue(key in guard.parent, "no socket or web handler reaches this function any more; remove it from DEFAULT_ACTOR_EXEMPT")
        for (module, function, callee), reason in FIXED_ACTOR_EXEMPT.items():
            with self.subTest(function=function, reason=reason):
                key = (module, function)
                self.assertIn(key, guard.package.functions, "this exemption names no function any more; remove it from FIXED_ACTOR_EXEMPT")
                fixed = [word for call in guard.calls[key] if (call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")) == callee
                         for value, _parameter in guard.bindings(key, call) for word in guard.foreign(guard.literals(key, value))]
                self.assertTrue(fixed, "this exemption matches no call that hands on a fixed actor any more; remove it from FIXED_ACTOR_EXEMPT")
                self.assertTrue(key in guard.parent, "no socket or web handler reaches this function any more; remove it from FIXED_ACTOR_EXEMPT")


if __name__ == "__main__":
    unittest.main()
