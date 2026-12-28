"""POSTM2-P12-07: ``adapter allow`` computes the module digest and writes one allowlist entry (plan, then confirm).

A temporary root and a tiny module in a temporary directory on ``sys.path``; nothing is run from the module by the command, no network, no live controller.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import adapter_allow
from forgecommand.adapter_allowlist import MACHINE_OPERATIONS, ConfigurationError, LoadedAdapters, load_from_root, parse_allowlist, _verify_module  # noqa: PLC2701
from forgecommand.adapter_lifecycle import AdapterLifecycle

from tests.test_setup_endpoint import World

MACHINE_SOURCE = "\n".join(["class Machine:"] + [f"    def {name}(self, *a, **k): return None" for name in MACHINE_OPERATIONS]) + "\n\nADAPTER = Machine\n"
SHIPPED = "forgecommand.errors"


class AllowWorld(World):
    def setUp(self) -> None:
        super().setUp()
        self.modules = Path(tempfile.mkdtemp(prefix="allow-modules-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.modules, ignore_errors=True))
        sys.path.insert(0, str(self.modules))
        self.addCleanup(lambda: sys.path.remove(str(self.modules)))
        self.name = "example_adapters_reviewer"
        self.file = self.modules / f"{self.name}.py"
        self.file.write_text(MACHINE_SOURCE)
        self.allowlist = self.root / "config" / "adapters.json"

    def allow(self, *words: str, module: str | None = None, **overrides: str) -> tuple[int, dict]:
        fields = {"--id": "example-reviewer", "--module": module or self.name, "--attribute": "ADAPTER", "--type": "machine", "--kind": "example-kind", **overrides}
        flags = [item for pair in fields.items() for item in pair]
        return self.run_cli("adapter", "allow", *flags, *words)

    def plan_then_confirm(self, *words: str, **overrides: str) -> tuple[int, dict]:      # type: ignore[override]
        status, plan = self.allow(*words, "--plan", **overrides)
        self.assertEqual(4, status, plan)
        return self.allow(*words, "--confirm", plan["digest"], "--actor", "alice", **overrides)

    def digest(self) -> str:
        return hashlib.sha256(self.file.read_bytes()).hexdigest()

    def entries(self) -> list[dict]:
        return json.loads(self.allowlist.read_text())["implementations"]

    def refusal(self, code: str, *words: str, **overrides: str) -> dict:
        before = self.allowlist.read_bytes() if self.allowlist.exists() else None
        status, result = self.allow(*words, "--plan", **overrides)
        self.assertEqual(1, status, result)
        self.assertEqual(f"ADAPTER_ALLOW_{code}", result["error"]["code"], result)
        for word in ("Nothing was changed.", "Next:"):
            self.assertIn(word, result["error"]["message"])
        self.assertEqual(before, self.allowlist.read_bytes() if self.allowlist.exists() else None)
        return result


class RoundTrip(AllowWorld):
    def test_plan_shows_everything_writes_nothing_and_confirm_writes_a_loadable_entry(self) -> None:
        status, plan = self.allow("--plan", "--reason", "reviewed")
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        self.assertFalse(self.allowlist.exists())                                  # a plan changes nothing
        self.assertEqual(self.digest(), plan["module_sha256"])                      # the digest is hashlib's of the bytes
        self.assertEqual(self.digest(), plan["entry"]["module_sha256"])
        self.assertEqual(str(self.file.resolve()), plan["module_file"])
        self.assertIsNone(plan["before_sha256"])
        self.assertIn(f"Nothing from this module was run; review the file at {self.file.resolve()} before you confirm.", plan["nothing_was_run"])
        self.assertEqual(list(MACHINE_OPERATIONS), plan["entry"]["operations"])
        self.assertEqual("machine-adapter-v1", plan["entry"]["protocol"])
        text = " ".join(plan["next"])
        self.assertIn("No restart is needed", text)
        self.assertIn("machine readiness", text)
        status, done = self.allow("--confirm", plan["digest"], "--reason", "reviewed", "--actor", "alice")
        self.assertEqual(0, status, done)
        self.assertEqual("ALLOWED", done["status"])
        self.assertEqual(plan["entry"], self.entries()[0])
        self.assertEqual(plan["after_sha256"], hashlib.sha256(self.allowlist.read_bytes()).hexdigest())      # the plan's after-digest is the file that was written
        self.assertEqual(0o600, stat.S_IMODE(self.allowlist.stat().st_mode))        # a new file is owner only
        record = json.loads(Path(done["record"]).read_text())
        self.assertEqual(("adapter allow", f"local-uid-{os.getuid()}", plan["digest"]), (record["action"], record["actor"], record["plan_digest"]))      # the label becomes the local principal, as for every adapter verb
        self.assertIsNone(done["backup"])                                           # nothing existed to back up
        self.assertIn("adapter-allow", done["record"])

    def test_the_existing_loader_accepts_the_written_entry_for_a_real_external_module(self) -> None:
        status, done = self.plan_then_confirm()
        self.assertEqual(0, status, done)
        loaded = load_from_root(self.root)
        self.assertEqual(1, len(loaded.machine_adapters))
        record = loaded.machine_adapters[0]
        self.assertEqual(self.digest(), record.module_sha256)
        self.assertFalse(record.shipped)

    def test_the_module_is_never_imported_and_a_module_that_raises_on_import_still_plans(self) -> None:
        self.file.write_text("raise RuntimeError('imported')\n")
        before = set(sys.modules)
        status, plan = self.allow("--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(self.digest(), plan["module_sha256"])
        status, done = self.allow("--confirm", plan["digest"], "--actor", "alice")
        self.assertEqual(0, status, done)
        self.assertEqual(before, set(sys.modules))
        self.assertNotIn(self.name, sys.modules)

    def test_a_shipped_module_gets_a_null_pin_and_the_loader_verifies_the_shipped_file(self) -> None:
        status, plan = self.allow("--plan", module=SHIPPED, **{"--attribute": "ConductorError", "--type": "machine"})
        self.assertEqual(4, status, plan)
        self.assertFalse(plan["pinned"])
        self.assertIsNone(plan["entry"]["module_sha256"])
        self.assertTrue(plan["module_sha256"])                                       # still shown, so the person can read the file
        status, done = self.allow("--confirm", plan["digest"], "--actor", "alice", module=SHIPPED, **{"--attribute": "ConductorError", "--type": "machine"})
        self.assertEqual(0, status, done)
        entry = parse_allowlist(json.loads(self.allowlist.read_text()))[0]
        self.assertIsNone(entry.module_sha256)
        self.assertTrue(_verify_module(entry, Path(adapter_allow.__file__).resolve().parent).shipped)

    def test_local_and_the_other_types_take_their_contract(self) -> None:
        status, plan = self.allow("--plan", "--local", **{"--type": "assistant", "--id": "example-assistant"})
        self.assertEqual(4, status, plan)
        self.assertIs(True, plan["entry"]["local"])
        self.assertEqual(["complete", "cancel", "telemetry"], plan["entry"]["operations"])
        self.assertIn("adapter register PROFILE.json --type assistant", " ".join(plan["next"]))

    def test_an_existing_allowlist_keeps_its_other_entries_and_a_backup_is_made(self) -> None:
        status, done = self.plan_then_confirm(**{"--id": "first"})
        self.assertEqual(0, status, done)
        before = self.allowlist.read_bytes()
        os.chmod(self.allowlist, 0o640)
        status, done = self.plan_then_confirm(**{"--id": "second"})
        self.assertEqual(0, status, done)
        self.assertEqual(["first", "second"], [item["implementation_id"] for item in self.entries()])
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        self.assertEqual(0o640, stat.S_IMODE(self.allowlist.stat().st_mode))        # the mode is kept


class Replace(AllowWorld):
    def test_replace_is_required_for_an_existing_id_and_shows_old_and_new_for_each_changed_field(self) -> None:
        self.assertEqual(0, self.plan_then_confirm()[0])
        old = self.digest()
        self.file.write_text(MACHINE_SOURCE + "# reviewed change\n")
        before = self.allowlist.read_bytes()
        result = self.refusal("EXISTS")
        self.assertIn("--replace", result["error"]["message"])
        status, plan = self.allow("--plan", "--replace")
        self.assertEqual(4, status, plan)
        self.assertEqual({"module_sha256": {"before": old, "after": self.digest()}}, plan["changes"])
        self.assertEqual(old, plan["replaces"]["module_sha256"])
        self.assertEqual(before, self.allowlist.read_bytes())
        status, done = self.allow("--confirm", plan["digest"], "--replace", "--actor", "alice")
        self.assertEqual(0, status, done)
        self.assertEqual([self.digest()], [item["module_sha256"] for item in self.entries()])
        self.assertEqual(before, Path(done["backup"]).read_bytes())
        self.assertEqual(1, len(load_from_root(self.root).machine_adapters))        # the loader accepts the re-pinned module

    def test_a_no_op_is_refused_with_or_without_replace(self) -> None:
        self.assertEqual(0, self.plan_then_confirm()[0])
        self.refusal("UNCHANGED")
        self.refusal("UNCHANGED", "--replace")

    def test_replace_can_change_the_kind_and_local_flag(self) -> None:
        self.assertEqual(0, self.plan_then_confirm()[0])
        status, plan = self.allow("--plan", "--replace", "--local", **{"--kind": "other-kind"})
        self.assertEqual(4, status, plan)
        self.assertEqual({"adapter_kind": {"before": "example-kind", "after": "other-kind"}, "local": {"before": None, "after": True}}, plan["changes"])


class Changed(AllowWorld):
    def test_a_changed_allowlist_between_plan_and_confirm_writes_nothing(self) -> None:
        status, plan = self.allow("--plan")
        self.allowlist.write_text(json.dumps({"schema_version": "1.0", "implementations": []}))
        status, result = self.allow("--confirm", plan["digest"], "--actor", "alice")
        self.assertEqual(1, status, result)
        self.assertEqual("ADAPTER_ALLOW_CHANGED", result["error"]["code"])
        self.assertEqual([], self.entries())

    def test_changed_module_bytes_between_plan_and_confirm_write_nothing(self) -> None:
        status, plan = self.allow("--plan")
        self.file.write_text(MACHINE_SOURCE + "# swapped after the review\n")
        status, result = self.allow("--confirm", plan["digest"], "--actor", "alice")
        self.assertEqual(1, status, result)
        self.assertEqual("ADAPTER_ALLOW_CHANGED", result["error"]["code"])
        self.assertFalse(self.allowlist.exists())

    def test_module_bytes_changing_after_the_digest_check_are_caught_in_apply(self) -> None:
        status, plan = self.allow("--plan")
        from forgecommand.config import Settings
        built = adapter_allow.build(Settings.from_root(self.root), implementation_id="example-reviewer", module=self.name, attribute="ADAPTER", profile_type="machine", adapter_kind="example-kind")
        self.assertEqual(plan["digest"], built["digest"])
        self.file.write_text(MACHINE_SOURCE + "# swapped\n")
        with self.assertRaises(adapter_allow.mc.ModelChangeRefusal) as caught:
            adapter_allow.apply(Settings.from_root(self.root), built, actor="alice")
        self.assertEqual("ADAPTER_ALLOW_CHANGED", caught.exception.code)
        self.assertFalse(self.allowlist.exists())

    def test_a_wrong_digest_and_a_missing_actor_are_refused(self) -> None:
        status, plan = self.allow("--plan")
        status, result = self.allow("--confirm", "0" * 64, "--actor", "alice")
        self.assertEqual("ADAPTER_ALLOW_CHANGED", result["error"]["code"])
        status, result = self.allow("--confirm", plan["digest"])
        self.assertEqual("ADAPTER_ALLOW_ACTOR", result["error"]["code"])
        status, result = self.allow("--confirm", "abc", "--actor", "alice")
        self.assertEqual("ADAPTER_ALLOW_DIGEST", result["error"]["code"])
        self.assertFalse(self.allowlist.exists())

    def test_a_failed_read_back_puts_the_previous_file_back(self) -> None:
        self.assertEqual(0, self.plan_then_confirm(**{"--id": "first"})[0])
        before = self.allowlist.read_bytes()
        status, plan = self.allow("--plan", **{"--id": "second"})
        with patch.object(adapter_allow, "read_allowlist", side_effect=ConfigurationError("simulated load failure")):
            status, result = self.allow("--confirm", plan["digest"], "--actor", "alice", **{"--id": "second"})
        self.assertEqual(1, status, result)
        self.assertEqual("ADAPTER_ALLOW_WRITE_CHECK", result["error"]["code"])
        self.assertIn("previous file was put back", result["error"]["message"])
        self.assertEqual(before, self.allowlist.read_bytes())

    def test_a_failed_read_back_of_a_new_file_removes_it(self) -> None:
        status, plan = self.allow("--plan")
        with patch.object(adapter_allow, "read_allowlist", side_effect=ConfigurationError("simulated load failure")):
            status, result = self.allow("--confirm", plan["digest"], "--actor", "alice")
        self.assertEqual("ADAPTER_ALLOW_WRITE_CHECK", result["error"]["code"])
        self.assertFalse(self.allowlist.exists())


class Refused(AllowWorld):
    def test_a_missing_module_is_refused(self) -> None:
        result = self.refusal("MODULE", module="example_adapters_missing")
        self.assertIn("not found on the import path", result["error"]["message"])

    def test_an_ambiguous_module_is_refused(self) -> None:
        other = Path(tempfile.mkdtemp(prefix="allow-modules-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(other, ignore_errors=True))
        (other / f"{self.name}.py").write_text(MACHINE_SOURCE)
        sys.path.insert(0, str(other))
        self.addCleanup(lambda: sys.path.remove(str(other)))
        result = self.refusal("MODULE")
        self.assertIn("more than one file", result["error"]["message"])

    def test_a_shipped_name_that_is_not_a_shipped_file_is_refused(self) -> None:
        self.refusal("MODULE", module="forgecommand.no_such_module")
        self.refusal("MODULE", module="forgecommand")

    def test_bad_names_and_a_damaged_allowlist_are_refused_and_left_alone(self) -> None:
        self.refusal("INVALID", **{"--id": "bad id!"})
        self.refusal("INVALID", **{"--attribute": "not-a-name"})
        self.allowlist.write_text("{not json")
        self.refusal("UNREADABLE")
        self.assertEqual("{not json", self.allowlist.read_text())

    def test_an_allowlist_that_is_a_link_is_refused(self) -> None:
        target = self.root / "elsewhere.json"
        target.write_text(json.dumps({"schema_version": "1.0", "implementations": []}))
        self.allowlist.symlink_to(target)
        self.refusal("UNREADABLE")

    def test_the_sixty_fifth_entry_is_refused(self) -> None:
        entries = [adapter_allow.entry_object(implementation_id=f"id-{n}", module=SHIPPED, attribute="ConductorError", profile_type="machine", adapter_kind="k", module_sha256=None, local=False) for n in range(64)]
        self.allowlist.write_text(json.dumps({"schema_version": "1.0", "implementations": entries}))
        self.refusal("INVALID")


class RefusalTexts(unittest.TestCase):
    def test_register_refusal_names_the_command(self) -> None:
        text = _register_refusal_text()
        self.assertIn("forgecommand adapter allow --id IMPLEMENTATION_ID --module MODULE --attribute ATTRIBUTE --type assistant --kind", text)
        self.assertIn("--plan", text)
        self.assertNotIn("Add the implementation to config/adapters.json", text)

    def test_loader_refusals_name_the_exact_command(self) -> None:
        from forgecommand.adapter_allowlist import AllowlistEntry, allow_command
        entry = AllowlistEntry("example-reviewer", "example_adapters_reviewer", "ADAPTER", None, "runtime", "example-kind", "p", ("a",), True)
        self.assertEqual("forgecommand adapter allow --id example-reviewer --module example_adapters_reviewer --attribute ADAPTER --type runtime --kind example-kind --local --replace --plan", allow_command(entry))
        directory = Path(tempfile.mkdtemp(prefix="allow-modules-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, ignore_errors=True))
        (directory / "example_adapters_reviewer.py").write_text("X = 1\n")
        sys.path.insert(0, str(directory))
        self.addCleanup(lambda: sys.path.remove(str(directory)))
        for pin, expect in ((None, "has no module_sha256"), ("0" * 64, "allowlist pins")):
            with self.assertRaises(ConfigurationError) as caught:
                _verify_module(AllowlistEntry("example-reviewer", "example_adapters_reviewer", "ADAPTER", pin, "machine", "example-kind", "machine-adapter-v1", MACHINE_OPERATIONS), directory)
            message = str(caught.exception)
            self.assertIn(expect, message)
            self.assertIn("forgecommand adapter allow --id example-reviewer --module example_adapters_reviewer --attribute ADAPTER --type machine --kind example-kind --replace --plan", message)
            self.assertNotIn("compute its SHA-256", message)
        shipped = AllowlistEntry("x", SHIPPED, "ConductorError", "0" * 64, "machine", "k", "machine-adapter-v1", MACHINE_OPERATIONS)
        with self.assertRaises(ConfigurationError) as caught:
            _verify_module(shipped, Path(adapter_allow.__file__).resolve().parent)
        self.assertIn(f"forgecommand adapter allow --id x --module {SHIPPED} --attribute ConductorError --type machine --kind k --replace --plan", str(caught.exception))

    def test_an_unlisted_implementation_names_the_command(self) -> None:
        with self.assertRaises(ConfigurationError) as caught:
            LoadedAdapters(None, {}, ()).get("example-reviewer")  # type: ignore[arg-type]
        self.assertIn("forgecommand adapter allow --id example-reviewer --module MODULE --attribute ATTRIBUTE --type assistant|runtime|machine --kind KIND --plan", str(caught.exception))


def _register_refusal_text() -> str:
    from forgecommand.adapter_contracts import builtin_registry
    from forgecommand.adapter_allowlist import load_adapters
    lifecycle = AdapterLifecycle.__new__(AdapterLifecycle)
    lifecycle.registry = builtin_registry()
    lifecycle.loaded = load_adapters(())

    class _Profile:
        envelope = type("E", (), {"payload": {"adapter_kind": "example-kind"}})()

    def fail(profile: object, profile_type: str) -> None:
        raise ConfigurationError("no implementation")

    lifecycle._loaded_for = fail  # type: ignore[method-assign]  # noqa: SLF001 - the test replaces the lifecycle loader to force the refusal path
    from forgecommand import adapter_lifecycle
    with patch.object(adapter_lifecycle.AssistantAdapterProfile, "from_object", return_value=_Profile()):
        try:
            lifecycle.register({}, profile_type="assistant", actor="a", reason="r")
        except ConfigurationError as exc:
            return str(exc)
    raise AssertionError("register did not refuse")


if __name__ == "__main__":
    unittest.main()
