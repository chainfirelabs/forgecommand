"""Neutrality scan: no provider, model, endpoint, or executable literals in runtime paths.

The scan walks every module of the shipped package.  A string literal that
names a provider, model family, runtime, or capability tier is allowed only
(a) inside a module classified as an adapter implementation or a data/contract
module, or (b) when an explicit classification entry names the module, the
literal pattern, and why the value is legacy persisted data.  Unused
classifications fail, so the list cannot rot.
"""
from __future__ import annotations

import ast
import functools
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"
DIGEST_RECORD = json.loads(Path(__file__).with_name("neutral_name_digests.json").read_text(encoding="utf-8"))


@functools.lru_cache(maxsize=None)
def _digest(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


# A rule is a set of sha256 digests of lowercase word runs, so that no guard spells a name.  A word is a run of letters (a capital starts a new word inside a
# camel-case name) or a run of digits; a run is up to six neighbouring words of one compound, separators as written.  The rule flags a line when any compound
# on it holds a listed run: the name alone, inside a longer compound, or as part of a camel-case or digit-suffixed name.
RULE_COMPOUND = re.compile(r"[A-Za-z0-9]+(?:[-._][A-Za-z0-9]+)*")
RULE_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
RULE_RUN_LIMIT = 6


def word_runs(compound: str):
    """The lowercase word runs of one compound: every contiguous run of up to RULE_RUN_LIMIT words."""
    lowered = compound.lower()
    spans = [match.span() for match in RULE_WORD.finditer(compound)]
    for first, (start, _end) in enumerate(spans):
        for _start, end in spans[first:first + RULE_RUN_LIMIT]:
            yield lowered[start:end]


class DigestRule:
    """Flags text that holds a listed word run.  ``search`` answers yes or no and ``compounds`` the compounds that hold one; neither names the list."""

    def __init__(self, digests) -> None:
        self.digests = frozenset(digests)
        self._seen: dict[str, bool] = {}

    def holds(self, compound: str) -> bool:
        if compound not in self._seen:
            self._seen[compound] = any(_digest(run) in self.digests for run in word_runs(compound))
        return self._seen[compound]

    def compounds(self, text: str) -> list[str]:
        return [compound for compound in RULE_COMPOUND.findall(text) if self.holds(compound)]

    def search(self, text: str) -> bool:
        return any(self.holds(compound) for compound in RULE_COMPOUND.findall(text))


BANNED = DigestRule(DIGEST_RECORD["banned_runs"])

# Whole modules that legitimately own these names.
EXEMPT_MODULES = {
    "adapter_builtins.py": "ADAPTER_IMPLEMENTATION: shipped built-in descriptors, kind rules, reference fakes",
    "assistant_process_supervisor.py": "ADAPTER_IMPLEMENTATION: the shipped external-CLI process supervisors",
    "hosted_api.py": "ADAPTER_IMPLEMENTATION: the request and response mappings of the shipped hosted API kinds (the table of which APIs exist is in adapter_builtins.py; routing lives in agent_routing.py and job_routes.py, which are scanned)",
    "agent_tools.py": "ADAPTER_IMPLEMENTATION: the command lines, environment names and reply envelopes of the shipped agent command-line tool kinds (routing lives in agent_routing.py and job_routes.py, which are scanned)",
    "structured_agents.py": "ADAPTER_IMPLEMENTATION: the shipped planner/review adapters and their wire formats (route selection lives in agent_routing.py, which is scanned)",
    "runtime/acp.py": "ADAPTER_IMPLEMENTATION: the shipped local worker runtime",
    "runtime/omp.py": "ADAPTER_IMPLEMENTATION: the shipped local worker runtime",
    "runtime/omp_natives.py": "ADAPTER_IMPLEMENTATION: the shipped local worker runtime's native-module cache",
    "legacy_translation.py": "DATA: the legacy translator holding today's routing values",
    "benchmarks.py": "DATA: benchmark endpoint-family and wire-protocol vocabulary",
    "endpoints.py": "DATA: endpoint-catalog wire protocol persisted by migration 024",
}

# (module, literal regex, class, reason)
CLASSIFIED = [
    ("capabilities.py", r"^(luna|sol|terra)$", "LEGACY_PERSISTED", "the one legacy-alias table: old tier names read as basic, standard and advanced (D-026)"),
    ("beta_execution_policy.py", r"^(codex-|qwen-|local_qwen$|external_codex$)", "LEGACY_PERSISTED", "execution profile IDs and executors persisted in policy data and capability IDs"),
    ("beta_bridges.py", r"^external_codex$", "LEGACY_PERSISTED", "execution class persisted in policy data"),
    ("assistant_cancellation.py", r"^CODEX_HOME$", "LEGACY_PERSISTED", "process environment name inside the recorded environment-names digest"),
    ("database.py", r"DEFAULT 'terra'", "LEGACY_PERSISTED", "migration 015 column default, replaced by migration 044 on every database"),
    ("database.py", r"^(luna|sol|terra)$", "LEGACY_PERSISTED", "migration 044 rewrites old tier names in the capability registry"),
    ("database.py", r"IN \('luna','sol','terra'\)", "LEGACY_PERSISTED", "migration 044 verifier: no old tier name may remain after the rewrite"),
    ("database.py", r"check\(capability_tierin\(", "LEGACY_PERSISTED", "migration 044 CHECK accepts both tier spellings"),
    ("database.py", r"openai-compatible-v1", "LEGACY_PERSISTED", "migration 024 CHECK value verified on open"),
]
CLASSIFIED += [
    ("environment_contracts.py", r"^openai-compatible-v1$", "LEGACY_PERSISTED", "endpoint wire protocol persisted by migration 024"),
    ("environment_contracts.py", r"(?i)codex|gpt-5\.6-sol|^openai$", "SHIPPED_REVIEWER_DEFAULT", "the Fleet-manifest contract for the one shipped external reviewer endpoint (frozen contract values)"),
    ("workstation_setup.py", r"codex|gpt-5\.6-sol", "SHIPPED_REVIEWER_DEFAULT", "the workstation deployment profile enables the one shipped external reviewer endpoint by its frozen ID"),
]
CLASSES = {"LEGACY_PERSISTED", "LEGACY_API", "SHIPPED_REVIEWER_DEFAULT"}

# Identifiers (functions, classes, attributes, parameters, keywords, imported names) that carry a banned name, per module.
IDENTIFIER_CLASSIFIED = [
    ("assistant_lifecycle.py", r"^Codex(Environment|Planner)", "LEGACY_IMPLEMENTATION", "named process-supervisor classes for the shipped reviewer and planner CLI; renamed with the lifecycle decomposition (FR-43)"),
    ("config.py", r"^qwen_(main|utility)_url$", "LEGACY_API", "read-only property names kept for older callers"),
    ("network_probe.py", r"^SOL_SOCKET$", "STDLIB_CONSTANT", "socket.SOL_SOCKET"),
    ("runtime/inference_relay.py", r"^SOL_SOCKET$", "STDLIB_CONSTANT", "socket.SOL_SOCKET"),
    ("service.py", r"^SOL_SOCKET$", "STDLIB_CONSTANT", "socket.SOL_SOCKET"),
    ("worker_listener.py", r"^SOL_SOCKET$", "STDLIB_CONSTANT", "socket.SOL_SOCKET"),
    ("worker/client.py", r"^SOL_SOCKET$", "STDLIB_CONSTANT", "socket.SOL_SOCKET"),
    ("worker/tls_front.py", r"^SOL_SOCKET$", "STDLIB_CONSTANT", "socket.SOL_SOCKET"),
]
IDENTIFIER_CLASSES = {"LEGACY_API", "LEGACY_IMPLEMENTATION", "STDLIB_CONSTANT"}

# Contract schemas shipped in the package: provider names are allowed only as persisted vocabularies or the frozen reviewer contract.
SCHEMAS = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "schemas"
SCHEMA_CLASSIFIED = [
    (r".*", r"^(luna|sol|terra)$", "LEGACY_PERSISTED", "capability tier vocabulary persisted in rows and manifests"),
    (r"(fleet-manifest|qualification-record)-v1\.schema\.json", r"codex|gpt-5\.6-sol|^openai$", "SHIPPED_REVIEWER_DEFAULT", "the frozen contract of the shipped reviewer endpoint inside Fleet manifests and qualification records"),
    (r"endpoint-manifest-v1\.schema\.json", r"^openai-compatible-v1$", "LEGACY_PERSISTED", "endpoint wire protocol persisted by migration 024"),
    (r"operating-profile-v1\.schema\.json", r"^(require_codex_review|codex_high_review|codex_can_push)$", "LEGACY_API", "policy flag names persisted in policy files"),
    (r"workstation-deployment-profile-v1\.schema\.json", r"codex|gpt-5\.6-sol", "SHIPPED_REVIEWER_DEFAULT", "the workstation profile pins the one shipped reviewer endpoint"),
]

# Runtime names (the shipped worker runtime and sandbox) are not banned outright yet: the shipped runtime is part of the product today.  The
# count of literals naming them is a ratchet instead: it may fall, never rise, and a module with none may not gain one.  Moving a literal
# behind configuration or an adapter lowers a number here; adding one fails the test.
RUNTIME_NAMES = re.compile(r"(?<![a-z0-9])omp(?![a-z])|bubblewrap|github", re.I)
RUNTIME_LITERAL_BASELINE = {
    "acp_runtime_controller.py": 17,
    "adapter_contracts.py": 5,
    "adapter_ledger.py": 1,
    "cli.py": 4,
    "config.py": 18,
    "contract_ledger.py": 1,
    "controller.py": 5,
    "database.py": 1,
    "dispatch.py": 11,
    "doctor.py": 4,
    # FC-41.1, FC-41.2a: the sandbox prerequisite names the tool it installs; the wizard passes the existing setup
    # command's --omp-* options and answer keys; the end check reads the existing capability prefixes.
    "doctor_prerequisites.py": 5,
    "environment_eligibility.py": 0,
    "environment_saga.py": 5,
    "intents.py": 1,
    "lifecycle_ops.py": 4,
    "operator_state.py": 0,
    "policy.py": 1,
    "providers/__init__.py": 1,
    "remote_dispatch.py": 3,
    "repositories.py": 3,
    "repository_context.py": 1,
    "result_transfer_controller.py": 1,
    "results.py": 2,
    "retention.py": 1,
    "rework_text.py": 2,
    "runtime/acp_supervisor.py": 4,
    "runtime/herdr.py": 1,
    "security.py": 3,
    # FC-44e: re-passes the earlier setup's existing agent-tool inputs to inspect() unchanged (the unit-input key names).
    # 22a agent-tool setting: `setup setting` names the existing controller keys omp_executable and omp_configuration_root (two key names, one help line).
    "setup_setting.py": 3,
    "setup_worker_listener.py": 1,
    "setup_wizard_steps.py": 4,
    "verification.py": 4,
    "workstation_setup.py": 21,
}


def literals(source: str, banned: DigestRule = BANNED) -> list[tuple[int, str]]:
    """Banned-name string literals in ``source``, excluding docstrings."""
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docstrings.add(id(first.value))
    return sorted((node.lineno, node.value) for node in ast.walk(tree)
                  if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings and banned.search(node.value))


def identifiers(source: str, banned: DigestRule = BANNED) -> list[tuple[int, str]]:
    """Banned-name identifiers in ``source``: definitions, names, attributes, parameters, keywords, and imported names."""
    found = []
    for node in ast.walk(ast.parse(source)):
        names: list[str] = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif isinstance(node, ast.arg):
            names.append(node.arg)
        elif isinstance(node, ast.keyword) and node.arg:
            names.append(node.arg)
        elif isinstance(node, ast.alias):
            names.append(node.name.split(".")[-1])
        found.extend((getattr(node, "lineno", 0), name) for name in names if banned.search(name))
    return sorted(set(found))


def runtime_literals(source: str) -> int:
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docstrings.add(id(first.value))
    return sum(1 for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings and RUNTIME_NAMES.search(node.value))


# The values of one particular workstation's line-up.  They may live in that workstation's deployment repository and in the shipped legacy translator and frozen contracts above,
# but a fresh install must not default to them: Stage 17b.1 (D-038) starts with no connection and no job entry, and the job modules name no model at all.
# They are held as sha256 digests of the lowercased spelling, like the name list further down, so this file never spells one.
LINE_UP_DIGESTS = frozenset({
    "419255f2bb4c6801939e868fe2cdbbdc34d51742400939d1842d262a1fec749c",
    "d81bcbcbe896129b603efb2ffd35ad254ae194000a929e1b12814d63b3362c1d",
    "bb5e926e404fab431449972edde71a54b717e3c806fa10931e26a50f209283fa",
    "ffce763db3e949f45e546efab86464968493d9941b2e3a78b913b575e1898b04",
    "3b4b72eead418dc8ed5b698b6b110600e0c8378c335c294484bba8bd9fc8ab28",
    "8d083161b2ece79b7ec774fb01d59d57db18cc85bbf11e3333e62a4b9a8a8a88",
})
JOB_MODULES = ("connections.py", "job_routes.py", "jobs_cli.py", "job_qualification.py", "agent_routing.py", "approval_advice.py", "approval_advice_service.py", "agent_tools.py", "hosted_api.py",
               "key_store.py", "key_rules.py", "key_service.py", "key_cli.py", "openbao.py", "https_client.py")


def line_up_mentions(text: str, digests: frozenset[str] = LINE_UP_DIGESTS) -> list[str]:
    """The digests of the held names that text mentions, as a name or inside a longer compound; never the text that matched."""
    found = set()
    for compound in NAME_COMPOUND.findall(text.lower()):
        found.update(digest for digest in map(_digest, name_candidates(compound)) if digest in digests)
    return sorted(found)


# The roadmap speaks of models by role (a hosted model, a local model).  A model family that BANNED does not list is held as a digest, so that it is not spelled here.
ROADMAP_NAME_DIGESTS = frozenset({"09cf980b5ff304ac11b7f6d2c5c263da2a867425798ef5cc5d2ebcf55c4fcd23"})


def model_names(text: str, digests: frozenset[str] = BANNED.digests | ROADMAP_NAME_DIGESTS) -> list[str]:
    """The digests of the model and vendor names in text: every word run whose sha256 is in digests.  Never the text that matched."""
    return sorted({_digest(run) for compound in RULE_COMPOUND.findall(text) for run in word_runs(compound) if _digest(run) in digests})


def json_strings(value, key_path: str = ""):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from json_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from json_strings(item)


class NeutralityScanTests(unittest.TestCase):
    def modules(self) -> list[str]:
        return sorted(str(path.relative_to(PACKAGE)) for path in PACKAGE.rglob("*.py"))

    def test_scanner_finds_literals_and_ignores_docstrings(self) -> None:
        stand_in = DigestRule(frozenset({_digest("examplename"), _digest("alpha"), _digest("beta")}))
        source = '"""A examplename-5 docstring is ignored."""\nx = "examplename-5.6-alpha"\ny = ["beta", "neutral"]\ndef f():\n    """examplename docstring"""\n    return "my-examplename-thing"\n'
        self.assertEqual([text for _line, text in literals(source, stand_in)], ["examplename-5.6-alpha", "beta", "my-examplename-thing"])

    def test_no_unclassified_provider_or_model_literals_outside_implementation_and_data_modules(self) -> None:
        modules = set(self.modules())
        self.assertTrue(set(EXEMPT_MODULES) <= modules, "an exempt module no longer exists; remove it from EXEMPT_MODULES")
        self.assertFalse({module for module, *_rest in CLASSIFIED} & set(EXEMPT_MODULES), "classify a literal or exempt the module, not both")
        self.assertTrue(all(entry[2] in CLASSES for entry in CLASSIFIED))
        used = set()
        unclassified = []
        for module in sorted(modules - set(EXEMPT_MODULES)):
            for line, text in literals((PACKAGE / module).read_text(encoding="utf-8")):
                match = next((index for index, (name, pattern, *_rest) in enumerate(CLASSIFIED) if name == module and re.search(pattern, text)), None)
                if match is None:
                    unclassified.append(f"{module}:{line}: {text[:80]!r}")
                else:
                    used.add(match)
        self.assertEqual([], unclassified, "provider/model literals belong in configuration, the legacy translator, or an adapter implementation module")
        self.assertEqual(set(range(len(CLASSIFIED))), used, "a classification entry matched nothing; remove it")

    def test_controller_run_policy_review_routing_modules_are_scanned_not_exempt(self) -> None:
        for name in ("controller.py", "run.py", "policy.py", "config.py", "scheduler.py", "capacity.py", "capacity_controller.py", "adapter_contracts.py",
                     "adapter_conformance.py", "adapter_ledger.py", "adapter_allowlist.py", "adapter_lifecycle.py", "beta_execution_policy.py", "service.py", "queries.py"):
            self.assertIn(name, self.modules())
            self.assertNotIn(name, EXEMPT_MODULES)

    def test_banned_identifiers_are_classified_not_ignored(self) -> None:
        """FR-44: the literal scan alone let a provider name live in a function, class, or attribute name."""
        used, unclassified = set(), []
        for module in sorted(set(self.modules()) - set(EXEMPT_MODULES)):
            for line, name in identifiers((PACKAGE / module).read_text(encoding="utf-8")):
                match = next((index for index, (owner, pattern, *_rest) in enumerate(IDENTIFIER_CLASSIFIED) if owner == module and re.search(pattern, name)), None)
                if match is None:
                    unclassified.append(f"{module}:{line}: {name}")
                else:
                    used.add(match)
        self.assertEqual([], unclassified, "name things by role (primary, fallback, reviewer), not by provider")
        self.assertEqual(set(range(len(IDENTIFIER_CLASSIFIED))), used, "an identifier classification matched nothing; remove it")
        self.assertTrue(all(entry[2] in IDENTIFIER_CLASSES for entry in IDENTIFIER_CLASSIFIED))

    def test_identifier_scan_finds_names(self) -> None:
        stand_in = DigestRule(frozenset({_digest("examplename"), _digest("alpha"), _digest("beta")}))
        source = "class ExamplenameThing:\n    def f(self, examplename_url):\n        return self.local_alpha\nALPHA_SOCKET = 1\nplain = 2\n"
        self.assertEqual(["ALPHA_SOCKET", "ExamplenameThing", "examplename_url", "local_alpha"], sorted(name for _line, name in identifiers(source, stand_in)))

    def test_contract_schemas_name_providers_only_as_classified_legacy_or_shipped_values(self) -> None:
        used, unclassified = set(), []
        for path in sorted(SCHEMAS.glob("*.json")):
            for text in json_strings(json.loads(path.read_text(encoding="utf-8"))):
                if not BANNED.search(text):
                    continue
                match = next((index for index, (file_pattern, pattern, *_rest) in enumerate(SCHEMA_CLASSIFIED)
                              if re.fullmatch(file_pattern, path.name) and re.search(pattern, text)), None)
                if match is None:
                    unclassified.append(f"{path.name}: {text[:80]!r}")
                else:
                    used.add(match)
        self.assertEqual([], unclassified, "a contract schema must not hard-code a provider or model")
        self.assertEqual(set(range(len(SCHEMA_CLASSIFIED))), used, "a schema classification matched nothing; remove it")

    def test_runtime_name_literals_may_only_fall(self) -> None:
        """The runtime and sandbox names are product vocabulary today; the count per module is a ratchet toward adapters and configuration."""
        actual = {}
        for module in sorted(set(self.modules()) - set(EXEMPT_MODULES)):
            count = runtime_literals((PACKAGE / module).read_text(encoding="utf-8"))
            if count:
                actual[module] = count
        grew = {module: (RUNTIME_LITERAL_BASELINE.get(module, 0), count) for module, count in actual.items() if count > RUNTIME_LITERAL_BASELINE.get(module, 0)}
        self.assertEqual({}, grew, "new runtime-name literals: read them from configuration or an adapter module instead (module: (allowed, found))")
        fell = {module: (allowed, actual.get(module, 0)) for module, allowed in RUNTIME_LITERAL_BASELINE.items() if actual.get(module, 0) < allowed}
        self.assertEqual({}, fell, "good: fewer runtime-name literals; lower RUNTIME_LITERAL_BASELINE to lock it in (module: (allowed, found))")

    def test_the_line_up_check_would_catch_a_workstation_default(self) -> None:
        held = frozenset({_digest("examplemodel-one"), _digest("examplemodel-two")})
        fixture = 'DEFAULT_REVIEWER = "' + "ExampleModel".upper() + "-One" + '"\nDEFAULT_ANSWERER = "' + "examplemodel" + "-two" + '-fast"'
        self.assertEqual(sorted(held), line_up_mentions(fixture, held))
        self.assertEqual([], line_up_mentions("a local model and an agent command-line tool", held))
        self.assertEqual([], line_up_mentions("a local model and an agent command-line tool"))

    def test_the_line_up_digests_are_sha256_hex_and_a_word_that_merely_contains_one_is_not_a_hit(self) -> None:
        self.assertEqual(6, len(LINE_UP_DIGESTS))
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in LINE_UP_DIGESTS))
        held = frozenset({_digest("examplemodel")})
        self.assertEqual([], line_up_mentions("examplemodels and myexamplemodel", held))

    def test_a_fresh_install_has_no_connection_no_job_entry_and_no_workstation_line_up_default(self) -> None:
        from forgecommand import settings_store
        defaults = settings_store.defaults()
        self.assertEqual(([], {}), (defaults[settings_store.MODELS_CONNECTIONS], defaults[settings_store.JOBS_ASSIGNMENTS]))
        self.assertEqual([], line_up_mentions(json.dumps(defaults)))
        self.assertEqual([], line_up_mentions(json.dumps(settings_store.DEFAULTS)))

    def test_the_job_modules_name_no_workstation_line_up_value_anywhere_not_even_in_comments(self) -> None:
        self.assertTrue(set(JOB_MODULES) <= set(self.modules()))
        found = {module: line_up_mentions((PACKAGE / module).read_text(encoding="utf-8")) for module in JOB_MODULES}
        self.assertEqual({}, {module: names for module, names in found.items() if names}, "the job modules are neutral: examples use example.test, a local model, an agent command-line tool")

    def test_the_digest_list_finds_a_word_it_holds_and_only_that_word(self) -> None:
        held = frozenset({_digest("examplename")})
        self.assertEqual([_digest("examplename")], model_names("An ExampleName-REVIEW, not examplenames", held))
        self.assertEqual([], model_names("a hosted model and a local model"))

    def test_the_roadmap_names_models_by_role_only(self) -> None:
        for name in ("CHANGELOG.md", "ROADMAP.md"):
            text = (PACKAGE.parents[1] / name).read_text(encoding="utf-8")
            self.assertEqual([], model_names(text), "say a hosted model or a local model")

    def test_routing_and_new_modules_are_scanned_not_exempt(self) -> None:
        for name in ("agent_routing.py", "environment_contracts.py", "workstation_setup.py", "rework_text.py", "network_probe.py"):
            self.assertIn(name, self.modules())
            self.assertNotIn(name, EXEMPT_MODULES)


# ---------------------------------------------------------------------------------------------------------------------------------------------
# F-068: one particular workstation's own choices (its model names, server names, addresses, ports, host names, accounts, paths and fleet ids)
# are not defaults, examples or assumptions anywhere in the product.  They live in that workstation's deployment repository.  This scan walks the
# product's code, shipped configuration, schemas, deployment files and current documentation and fails on any of them.  What it deliberately
# leaves out is history: the state records (docs/state), the per-stage implementation records, the development workflow notes, the
# fallback reference specifications and the validation evidence.
REPOSITORY = Path(__file__).resolve().parents[1]
# The values are held as digests of lowercase word runs (model families, server and host names, accounts, ports, address prefixes, fleet ids and repository
# folders), like BANNED.  A finding is the whole compound that holds one, so an exception must name the exact value it allows (a model id with a version
# suffix is not excused by an exception for a key name that shares its first word).
WORKSTATION_VALUES = DigestRule(DIGEST_RECORD["workstation_runs"])
SCANNED_ROOTS = ("src", "config", "deploy", "docs", "schemas", "skills", "systemd", "bin", "examples", "benchmarks", "scripts")
SCANNED_FILES = ("README.md", "Dockerfile", "pyproject.toml")
# Development-only material is excluded here and listed for the delivery decision: the legacy-brand scanner and its classification file (they name the old product names on purpose).
HISTORY = (r"^docs/state/", r"^docs/implementation/", r"^docs/development/", r"^docs/reference/", r"^docs/validation\.md$",
           r"^docs/herdr-api-[^/]*\.json$", r"^scripts/legacy_brand_", r"(?:^|/)__pycache__/", r"\.(?:pyc|png|svg|ico|gif|jpg|woff2?|zip|gz|sqlite3?)$")
TEXT_SUFFIXES = {".py", ".json", ".md", ".txt", ".toml", ".yaml", ".yml", ".sh", ".in", ".service", ".cfg", ".tpl", ".html", ".js", ".css", ""}

# (path regex, whole-token regex, class, why it stays).  Each names the exact values it allows; an unused entry fails so the list cannot rot.
WORKSTATION_VALUE_EXCEPTIONS: list[tuple[str, str, str, str]] = [
    (r"^src/forgecommand/legacy_translation\.py$", r"(?i)^qwen_(?:main_(?:model_identity|model_roles|context_capacity|url)|utility_url)$", "LEGACY_PERSISTED",
     "the configuration key names that older controller.json files still use (read, never written)"),
    (r"^src/forgecommand/legacy_translation\.py$", r"(?i)^gpt-5\.6-sol$", "LEGACY_PERSISTED", "the frozen reviewer contract value of the one external reviewer form older Fleet manifests and qualification records name; accepted when read"),
    (r"^src/forgecommand/config\.py$", r"(?i)^qwen_(?:main|utility)_url$", "LEGACY_API", "read-only property names kept for older callers"),
    (r"^src/forgecommand/beta_execution_policy\.py$", r"(?i)^(?:qwen-(?:routine-change|investigation|tests|documentation|bounded-repair)|local_qwen)$", "LEGACY_PERSISTED",
     "the Beta 2.0 execution profile identifiers and executor persisted in policy data"),
    (r"^(?:src/forgecommand/(?:environment_contracts|workstation_setup)\.py|src/forgecommand/schemas/(?:fleet-manifest-v1|qualification-record-v1|workstation-deployment-profile-v1)\.schema\.json|"
     r"schemas/(?:fleet-manifest-v1|qualification-record-v1)\.schema\.json)$", r"(?i)^gpt-5\.6-sol$", "LEGACY_PERSISTED",
     "the frozen contract value of the one external reviewer form (read: Fleet manifests, qualification records and a profile stored in profile version 1.0)"),
    (r"^(?:examples/config/deployment-profiles/beta-2\.0-local\.json|src/forgecommand/data/beta-2\.0-execution-policy\.json)$", r"(?i)^qwen-(?:routine-change|investigation|tests|documentation|bounded-repair)$|^local_qwen$",
     "LEGACY_PERSISTED", "the Beta 2.0 execution-profile identifiers: the legacy Beta 2.0 contract that the Beta bridge still reads"),
    (r"^examples/config/deployment-profiles/beta-2\.0-local\.json$", r"(?i)^gpt-5\.6-(?:sol|terra|luna)$",
     "LEGACY_PERSISTED", "the Beta 2.0 external role models: the legacy Beta 2.0 contract that the Beta bridge still reads"),
    (r"^src/forgecommand/contracts/v1/machine-vocabularies\.json$", r"(?i)^qwen$", "VOCABULARY", "the list of model family names a machine may report; it names families, not a choice"),
]


def workstation_value_findings(relative: str, text: str, rule: DigestRule = WORKSTATION_VALUES) -> list[tuple[str, int, str]]:
    """(path, line, compound) for every compound in ``text`` that holds a workstation value.  The compound is for exception matching; messages use path and line only."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        found.extend((relative, number, compound) for compound in rule.compounds(line))
    return found


def workstation_unexplained(relative: str, text: str, rule: DigestRule, exceptions) -> list[str]:
    """path:line for every workstation value in text that no exception excuses.  Never the value."""
    return [f"{path}:{line}" for path, line, token in workstation_value_findings(relative, text, rule)
            if not any(re.search(pattern, path) and re.search(token_pattern, token) for pattern, token_pattern, *_rest in exceptions)]


def scanned_product_files() -> list[Path]:
    paths = [REPOSITORY / name for name in SCANNED_FILES if (REPOSITORY / name).is_file()]
    for root in SCANNED_ROOTS:
        base = REPOSITORY / root
        if base.is_dir():
            paths.extend(path for path in sorted(base.rglob("*")) if path.is_file())
    ignored = _ignored_by_git(paths)
    return [path for path in paths
            if path not in ignored
            and not any(re.search(pattern, path.relative_to(REPOSITORY).as_posix()) for pattern in HISTORY) and path.suffix.lower() in TEXT_SUFFIXES]


def _ignored_by_git(paths: list[Path]) -> set[Path]:
    """Files git ignores (local build output such as *.egg-info/) are not part of the product: a stale local build must not fail the scan."""
    import subprocess
    if not paths or not (REPOSITORY / ".git").exists():
        return set()
    names = "\0".join(path.relative_to(REPOSITORY).as_posix() for path in paths) + "\0"
    done = subprocess.run(["git", "-C", str(REPOSITORY), "check-ignore", "-z", "--stdin"], input=names.encode(), capture_output=True, timeout=60)
    return {REPOSITORY / name for name in done.stdout.decode().split("\0") if name}


class WorkstationValueScanTests(unittest.TestCase):
    def test_the_scan_finds_each_kind_of_workstation_value_and_leaves_neutral_text_alone(self) -> None:
        # The positive kinds (a name inside a compound, a host, a bare port, an address prefix, an enumerated id) are proved with stand-in digests in DigestRuleTests.
        for sample in ("a local model", "http://127.0.0.1:8001", "example-provider/example-model", "controller.example.test", "192.0.2.10", "/home/example-user", "port 18731",
                       "inference-primary.service", "workstation setup", "forgecommand-workstation.service"):
            with self.subTest(sample):
                self.assertEqual([], workstation_value_findings("x.md", sample), sample)

    def test_an_exception_excuses_only_the_exact_values_it_names(self) -> None:
        """S-F1: a legacy file may read its old key name and name the frozen value; another model there, or another role model, still fails.  Stand-in words stand for the real values."""
        word = "examplename"
        rule = DigestRule(frozenset({_digest(word)}))
        legacy, contract, profile, doc = "src/pkg/legacy.py", "src/pkg/contracts.py", "examples/profile.json", "docs/operations/README.md"
        exceptions = [
            (r"^src/pkg/legacy\.py$", "(?i)^" + word + r"_main_url$", "LEGACY_PERSISTED", "stand-in key name"),
            (r"^src/pkg/legacy\.py$", "(?i)^" + word + r"-5\.6-sol$", "LEGACY_PERSISTED", "stand-in frozen value"),
            (r"^src/pkg/contracts\.py$", "(?i)^" + word + r"-5\.6-sol$", "LEGACY_PERSISTED", "stand-in frozen value"),
            (r"^examples/profile\.json$", "(?i)^" + word + r"-5\.6-(?:sol|terra)$", "LEGACY_PERSISTED", "stand-in role models"),
        ]

        def unexplained(relative: str, text: str) -> list[str]:
            return workstation_unexplained(relative, text, rule, exceptions)
        self.assertEqual([], unexplained(legacy, f'"{word}_main_url" and "{word}-5.6-sol"'))
        self.assertEqual([f"{legacy}:1"], unexplained(legacy, f'"model_identity": "llama-main/{word}3.8-27b"'))
        self.assertEqual([f"{legacy}:1"], unexplained(legacy, f"{word}3.5-9b"))
        self.assertEqual([f"{contract}:1"], unexplained(contract, f"{word}-5.7-sol"))
        self.assertEqual([f"{profile}:1"], unexplained(profile, f"{word}-5.6-nova"))
        self.assertEqual([], unexplained(profile, f"{word}-5.6-terra and {word}-5.6-sol"))
        self.assertEqual([f"{doc}:1"], unexplained(doc, f"{word}-5.6-sol"), "a doc may not name it")

    def test_a_planted_stand_in_still_fails_unless_an_exception_names_exactly_it(self) -> None:
        """Coverage proof: a word registered through the digest mechanism is found by the scan, and only an exception for exactly that compound excuses it."""
        planted, sibling = "plantedword", "plantedword-2"
        rule = DigestRule(frozenset({_digest(planted)}))
        text = f"clean\nuse {planted}-2 here\n"
        self.assertEqual(["x/a.py:2"], workstation_unexplained("x/a.py", text, rule, []))
        exact = [(r"^x/a\.py$", "^" + re.escape(sibling) + "$", "LEGACY_PERSISTED", "stand-in")]
        self.assertEqual([], workstation_unexplained("x/a.py", text, rule, exact))
        for loose in ((r"^x/a\.py$", "^" + re.escape(planted) + "$"), (r"^x/b\.py$", "^" + re.escape(sibling) + "$"), (r"^x/a\.py$", "^" + re.escape(planted) + "-3$")):
            with self.subTest(loose):
                self.assertEqual(["x/a.py:2"], workstation_unexplained("x/a.py", text, rule, [(*loose, "LEGACY_PERSISTED", "stand-in")]))

    def test_the_scan_covers_the_product_and_skips_only_history(self) -> None:
        names = {path.relative_to(REPOSITORY).as_posix() for path in scanned_product_files()}
        for expected in ("README.md", "config/controller.json", "src/forgecommand/config.py", "docs/guides/administer-from-the-cli.md", "docs/operations/README.md", "schemas/deployment-profile.schema.json",
                         "examples/config/controller.json", "examples/beta-2.0/plan-spec-no-change.json", "scripts/benchmark.py", "benchmarks/run.py"):
            self.assertIn(expected, names)
        for skipped in ("docs/state/", "docs/validation.md", "docs/implementation/", "scripts/legacy_brand_"):
            self.assertFalse([name for name in names if name.startswith(skipped)], skipped)
        self.assertGreater(len(names), 300)

    def test_no_workstation_model_endpoint_port_host_account_or_fleet_value_is_in_the_product(self) -> None:
        used, unexplained = set(), []
        for path in scanned_product_files():
            relative = path.relative_to(REPOSITORY).as_posix()
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for _path, line, token in workstation_value_findings(relative, text):
                index = next((i for i, (pattern, token_pattern, *_rest) in enumerate(WORKSTATION_VALUE_EXCEPTIONS)
                              if re.search(pattern, relative) and re.search(token_pattern, token)), None)
                if index is None:
                    unexplained.append(f"{relative}:{line}")
                else:
                    used.add(index)
        self.assertEqual([], unexplained, "the workstation's own values belong in its deployment repository; use a neutral example (example.test, a local model, example-model) or an option with a neutral default")
        self.assertEqual(set(range(len(WORKSTATION_VALUE_EXCEPTIONS))), used, "an exception matched nothing; remove it")


# ---------------------------------------------------------------------------------------------------------------------------------------------
# Forbidden names in every tree of the repository.  The names are held only as sha256 digests of their lowercased spelling, so that this test
# and its data file never spell one.  A finding is a path and a line number and nothing else: no function here returns or prints the text that
# matched.  known_hits records how many lines of each file already had a hit when the scan was added; that number may not rise, and when it
# falls the record is lowered to match.
NAME_DIGEST_FILE = "tests/neutral_name_digests.json"


NAME_COMPOUND = re.compile(r"[a-z0-9]+(?:[-._][a-z0-9]+)*")
NAME_PART = re.compile(r"[a-z0-9]+")
NAME_RUN_LIMIT = 6


def name_candidates(compound: str):
    """The compound itself and every contiguous run of up to NAME_RUN_LIMIT of its parts, separators as written."""
    yield compound
    spans = [match.span() for match in NAME_PART.finditer(compound)]
    for first, (start, _end) in enumerate(spans):
        for _start, end in spans[first:first + NAME_RUN_LIMIT]:
            yield compound[start:end]


def repository_name_hits(root: Path, digests: frozenset[str]) -> list[tuple[str, int]]:
    """(path, line) for every line holding a listed name, in every file git tracks or would add under root.  Line 0 is the path itself.

    A file that is not UTF-8 text has only its path checked.  A symbolic link is read as the target it records, not followed.
    """
    listing = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"], check=True, capture_output=True, timeout=60)
    hashed: dict[str, bool] = {}
    compounds: dict[str, bool] = {}

    def listed(candidate: str) -> bool:
        if candidate not in hashed:
            hashed[candidate] = _digest(candidate) in digests
        return hashed[candidate]

    def hit(line: str) -> bool:
        for compound in NAME_COMPOUND.findall(line.lower()):
            if compound not in compounds:
                compounds[compound] = any(listed(candidate) for candidate in name_candidates(compound))
            if compounds[compound]:
                return True
        return False

    found = []
    for relative in sorted({os.fsdecode(name) for name in listing.stdout.split(b"\0") if name}):
        path = root / relative
        if path.is_symlink():
            content = os.fsencode(os.readlink(path))
        elif path.is_file():
            content = path.read_bytes()
        else:
            continue  # deleted in the working tree, or a nested repository
        if hit(relative):
            found.append((relative, 0))
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            continue
        found.extend((relative, number) for number, line in enumerate(text.splitlines(), 1) if hit(line))
    return found


def name_hit_report(found: list[tuple[str, int]], known: dict[str, int]) -> str:
    """Empty when every file has exactly its known number of lines with a hit; otherwise what rose (as path:line) and what fell."""
    lines: dict[str, list[int]] = {}
    for path, number in found:
        lines.setdefault(path, []).append(number)
    report = []
    for path in sorted(set(lines) | set(known)):
        numbers, allowed = lines.get(path, []), known.get(path, 0)
        if len(numbers) > allowed:
            report.append(f"{path}: known_hits allows {allowed}, found {len(numbers)}; remove the new forbidden name")
            report.extend(f"{path}:{number}" for number in numbers)
        elif len(numbers) < allowed:
            report.append(f"{path}: known_hits says {allowed}, found {len(numbers)}; lower the number in {NAME_DIGEST_FILE}")
    return "\n".join(report)


def history_scope_files(root: Path) -> list[Path]:
    """The text files the product scan skips on purpose (docs history) plus CHANGELOG.md.  Binary and cache entries of HISTORY are not text and stay out."""
    history = HISTORY[:5]
    paths = [path for path in sorted((root / "docs").rglob("*")) if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES
             and any(re.search(pattern, path.relative_to(root).as_posix()) for pattern in history)]
    changelog = root / "CHANGELOG.md"
    return paths + [changelog] if changelog.is_file() else paths


def history_value_hits(root: Path, rule: DigestRule = WORKSTATION_VALUES) -> dict[str, list[int]]:
    """path to the line numbers holding a workstation value, for the history scope.  Paths and numbers only."""
    found: dict[str, list[int]] = {}
    for path in history_scope_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        relative = path.relative_to(root).as_posix()
        numbers = sorted({line for _path, line, _token in workstation_value_findings(relative, text, rule)})
        if numbers:
            found[relative] = numbers
    return found


def history_value_report(found: dict[str, list[int]], pins: dict[str, int]) -> str:
    """Empty when every file has exactly its pinned number of flagged lines; otherwise what rose (as path:line) and what fell.  Never the matched text."""
    report = name_hit_report([(path, number) for path, numbers in found.items() for number in numbers], pins)
    return report.replace("known_hits", "history_value_hits")


class HistoryValueScanTests(unittest.TestCase):
    """Docs history, CHANGELOG.md and examples are checked by the same digest rules as the product.  Every stand-in is built from invented words at run time."""
    FAMILY = "zorblat"
    SERVER = "quillserve"
    ADDRESS = "198.51.100"
    FLEET = "unit-007"

    def rule(self) -> DigestRule:
        return DigestRule(frozenset(_digest(value) for value in (self.FAMILY, self.SERVER, self.ADDRESS, self.FLEET)))

    def lines(self) -> list[str]:
        return ["a neutral line about a local model", f"the {self.FAMILY.title()} family", f"served by {self.FAMILY}3.8-27b today", f"also {self.FAMILY}-3-8-27b here",
                f"run under {self.SERVER} locally", f"at http://{self.ADDRESS}.32:9/", f"fleet {self.FLEET} reports"]

    def tree(self) -> Path:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        content = "\n".join(self.lines()) + "\n"
        for name in ("docs/state/CURRENT.md", "docs/implementation/STAGE-1.md", "docs/validation.md", "docs/reference/SPEC.md", "docs/development/NOTES.md", "CHANGELOG.md",
                     "examples/config/a.json", "docs/guide.md", "docs/state/shot.png"):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return root

    def test_each_kind_of_stand_in_is_flagged_by_path_and_line_in_history_changelog_and_examples(self) -> None:
        root, rule = self.tree(), self.rule()
        expected_lines = [2, 3, 4, 5, 6, 7]
        found = history_value_hits(root, rule)
        for name in ("docs/state/CURRENT.md", "docs/implementation/STAGE-1.md", "docs/validation.md", "docs/reference/SPEC.md", "docs/development/NOTES.md", "CHANGELOG.md"):
            with self.subTest(name):
                self.assertEqual(expected_lines, found[name])
        self.assertNotIn("docs/guide.md", found, "a current doc is covered by the product scan, not this one")
        self.assertNotIn("docs/state/shot.png", found)
        text = (root / "examples/config/a.json").read_text(encoding="utf-8")
        self.assertEqual([f"examples/config/a.json:{number}" for number in expected_lines], sorted(set(workstation_unexplained("examples/config/a.json", text, rule, [])),
                                                                                                    key=lambda item: int(item.rsplit(":", 1)[1])))

    def test_a_neutral_file_is_not_flagged(self) -> None:
        root = self.tree()
        (root / "CHANGELOG.md").write_text("a local model\nthe primary model at <private address>\n", encoding="utf-8")
        self.assertNotIn("CHANGELOG.md", history_value_hits(root, self.rule()))

    def test_the_failure_message_gives_path_and_line_and_never_the_matched_text(self) -> None:
        root, rule = self.tree(), self.rule()
        found = history_value_hits(root, rule)
        message = history_value_report(found, {})
        self.assertIn("CHANGELOG.md:3", message)
        self.assertIn("docs/state/CURRENT.md:7", message)
        for secret in (self.FAMILY, self.SERVER, self.ADDRESS, self.FLEET):
            self.assertNotIn(secret, message.lower())
        self.assertEqual("", history_value_report(found, {name: len(numbers) for name, numbers in found.items()}))
        self.assertIn("lower the number", history_value_report({}, {"CHANGELOG.md": 1}))

    def test_the_history_scope_lists_the_history_text_files_and_the_changelog(self) -> None:
        names = {path.relative_to(REPOSITORY).as_posix() for path in history_scope_files(REPOSITORY)}
        self.assertIn("CHANGELOG.md", names)
        self.assertIn("docs/validation.md", names)
        self.assertTrue([name for name in names if name.startswith("docs/state/")])
        self.assertFalse([name for name in names if name.endswith(".png")])

    @unittest.skipUnless((REPOSITORY / ".git").exists(), "the file list comes from git")
    def test_docs_history_and_changelog_may_not_gain_a_workstation_value(self) -> None:
        pins = json.loads((REPOSITORY / NAME_DIGEST_FILE).read_text(encoding="utf-8"))["history_value_hits"]
        message = history_value_report(history_value_hits(REPOSITORY, WORKSTATION_VALUES), pins)
        if message:
            self.fail(message)


class DigestRuleTests(unittest.TestCase):
    """The provider and workstation rules hold digests of lowercase word runs.  These fixtures hash invented words at run time."""
    WORD = "examplename"
    HOST = "ctl-one.example.test"
    PORT = "7777"
    ADDRESS = "198.51.100"
    UNIT = "unit-0"

    def digests(self) -> frozenset[str]:
        units = {f"{self.UNIT}{number:02d}" for number in range(100)}
        return frozenset(_digest(value) for value in {self.WORD, self.HOST, self.PORT, self.ADDRESS} | units)

    def test_a_line_holding_a_listed_word_run_is_flagged_in_every_shape_the_old_rules_covered(self) -> None:
        rule = DigestRule(self.digests())
        for sample in (f"model: {self.WORD.title()}-Flash", f"{self.WORD}3.8-27b", f"my_{self.WORD}_url", f"{self.WORD.title()}Thing", f"XYZ{self.WORD.title()}",
                       f"http://{self.HOST}/x", f"port {self.PORT}", f"127.0.0.1:{self.PORT}", f"http://{self.ADDRESS}.32/", f"/{self.UNIT}13/", f"{self.UNIT}13.service"):
            with self.subTest(sample):
                self.assertTrue(rule.search(sample), sample)

    def test_a_longer_unrelated_word_is_not_flagged(self) -> None:
        rule = DigestRule(self.digests())
        for sample in (f"{self.WORD}s", f"my{self.WORD}", "a local model", f"port 1{self.PORT}", f"{self.HOST}ing", "192.0.2.10", f"{self.UNIT}130", "unit setup"):
            with self.subTest(sample):
                self.assertFalse(rule.search(sample), sample)

    def test_the_scanners_accept_a_digest_rule_in_place_of_a_pattern(self) -> None:
        rule = DigestRule(frozenset({_digest(self.WORD), _digest("alpha"), _digest("beta")}))
        source = f'"""A {self.WORD}-5 docstring is ignored."""\nx = "{self.WORD}-5.6-alpha"\ny = ["beta", "neutral"]\ndef f():\n    """{self.WORD} docstring"""\n    return "my-{self.WORD}-thing"\n'
        self.assertEqual([f"{self.WORD}-5.6-alpha", "beta", f"my-{self.WORD}-thing"], [text for _line, text in literals(source, rule)])
        names = f"class {self.WORD.title()}Thing:\n    def f(self, {self.WORD}_url):\n        return self.local_alpha\nALPHA_SOCKET = 1\nplain = 2\n"
        self.assertEqual(["ALPHA_SOCKET", f"{self.WORD.title()}Thing", f"{self.WORD}_url", "local_alpha"], sorted(name for _line, name in identifiers(names, rule)))

    def test_the_workstation_failure_message_gives_path_and_line_and_never_the_word(self) -> None:
        rule = DigestRule(self.digests())
        text = f"clean\nthe {self.WORD} at {self.HOST}\n"
        message = "\n".join(workstation_unexplained("docs/x.md", text, rule, []))
        self.assertEqual("docs/x.md:2\ndocs/x.md:2", message)
        for secret in (self.WORD, self.HOST):
            self.assertNotIn(secret, message.lower())
        excused = [("^docs/x\\.md$", "^" + re.escape(self.WORD) + "$", "LEGACY_PERSISTED", "stand-in")]
        self.assertEqual(["docs/x.md:2"], workstation_unexplained("docs/x.md", text, rule, excused))

    def test_the_model_names_helper_returns_digests_not_names(self) -> None:
        held = frozenset({_digest(self.WORD)})
        self.assertEqual([_digest(self.WORD)], model_names(f"An {self.WORD.title()}-REVIEW, not {self.WORD}s", held))
        self.assertEqual([], model_names("a hosted model and a local model"))

    def test_the_rule_digests_are_sha256_hex_and_the_old_rules_expansion_is_complete(self) -> None:
        for key, size in (("banned_runs", 17), ("workstation_runs", 124)):
            values = DIGEST_RECORD[key]
            self.assertEqual(size, len(values), key)
            self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}", value) for value in values), key)


class RepositoryNameDigestTests(unittest.TestCase):
    # Both names are invented for these fixtures.
    WORD = "zorblat"
    LONGER = "vorn-quib.7"

    def tree(self, files: dict[str, bytes]) -> Path:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True, timeout=60)
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        return root

    def digests(self) -> frozenset[str]:
        return frozenset({_digest(self.WORD), _digest(self.LONGER)})

    def planted(self) -> Path:
        content = f"a clean line\nuse the {self.WORD.title()} here\nrun my_{self.WORD}_url now\nsee a.b.c.d.e.f.g_{self.LONGER}_tail\n"
        return self.tree({"notes/a.txt": content.encode(), f"pkg/{self.WORD}.cfg": b"nothing\n", "blob.bin": b"\xff\xfe " + self.WORD.encode(),
                          ".gitignore": b"build/\n", "build/out.txt": self.WORD.encode()})

    def test_a_listed_name_is_found_by_path_and_line_even_inside_a_longer_compound_or_a_file_name(self) -> None:
        self.assertEqual([("notes/a.txt", 2), ("notes/a.txt", 3), ("notes/a.txt", 4), (f"pkg/{self.WORD}.cfg", 0)],
                         repository_name_hits(self.planted(), self.digests()))

    def test_the_failure_message_gives_path_and_line_and_never_the_name(self) -> None:
        root = self.tree({"notes/a.txt": f"one\nthe {self.WORD} and the {self.LONGER}\n".encode()})
        message = name_hit_report(repository_name_hits(root, self.digests()), {})
        self.assertIn("notes/a.txt:2", message)
        self.assertNotIn(self.WORD, message.lower())
        self.assertNotIn(self.LONGER, message.lower())

    def test_a_clean_tree_gives_nothing(self) -> None:
        root = self.tree({"notes/a.txt": b"a local model\nzorbla and vorn-quib\n", "docs/b.md": b"neutral\n"})
        found = repository_name_hits(root, self.digests())
        self.assertEqual([], found)
        self.assertEqual("", name_hit_report(found, {}))

    def test_a_rise_and_a_fall_against_the_known_counts_are_both_reported(self) -> None:
        found = [("notes/a.txt", 2), ("notes/a.txt", 5), ("same.txt", 1)]
        message = name_hit_report(found, {"notes/a.txt": 1, "same.txt": 1, "gone.txt": 2})
        self.assertIn("notes/a.txt:2", message)
        self.assertIn("notes/a.txt:5", message)
        self.assertIn("gone.txt: known_hits says 2, found 0; lower the number", message)
        self.assertNotIn("same.txt", message)
        self.assertIn("new.txt:3", name_hit_report([("new.txt", 3)], {}))
        self.assertIn("lower the number", name_hit_report([("a", 1)], {"a": 2}))
        self.assertEqual("", name_hit_report(found, {"notes/a.txt": 2, "same.txt": 1}))

    def record(self) -> dict:
        return json.loads((REPOSITORY / NAME_DIGEST_FILE).read_text(encoding="utf-8"))

    def test_the_digest_list_is_not_empty_and_holds_only_sha256_hex(self) -> None:
        digests = self.record()["digests"]
        self.assertTrue(digests)
        self.assertEqual([], [index for index, value in enumerate(digests) if not re.fullmatch(r"[0-9a-f]{64}", value)])

    @unittest.skipUnless((REPOSITORY / ".git").exists(), "the file list comes from git")
    def test_no_file_in_the_repository_gains_a_forbidden_name(self) -> None:
        record = self.record()
        found = repository_name_hits(REPOSITORY, frozenset(record["digests"]))
        self.assertNotIn(NAME_DIGEST_FILE, {path for path, _line in found})
        self.assertEqual([], [path for path in record["known_hits"] if path.startswith("docs/archive")])
        message = name_hit_report(found, record["known_hits"])
        if message:
            self.fail(message)
