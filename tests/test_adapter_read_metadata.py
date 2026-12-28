"""PX-1f-2: the two adapter reads (``GET /api/v1/adapters`` and ``.../enable-plan``) never import, execute or instantiate adapter code.

An allowlisted external module whose top level and constructor leave marker files (and try a loopback connection) must be read about (its bytes hashed, nothing run) by both reads; the
read plan must equal the plan the loaded lifecycle computes; the routing the read shows must equal ``select``; and a real session enable with the read plan's digest still succeeds.
"""
from __future__ import annotations

import sys
import textwrap
import uuid
from pathlib import Path

from forgecommand import adapter_allowlist
from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL
from forgecommand.adapter_read import MetadataAdapterLifecycle
from forgecommand.adapter_web import LOAD_NOTE
from tests import fast_fixtures
from tests.adapter_world import allowlist_entry
from tests.test_adapter_session_lifecycle import AARD, ORBIT, QUILL, SessionAdapterWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class MetadataReadTests(SessionAdapterWorld):
    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit", "quill", "aard")
        _answer, self.alex = self.sign_in("Alex")

    def add_hostile_module(self) -> tuple[str, Path, Path]:
        """An allowlisted, correctly pinned module that would leave evidence if anything ran it; returns (module name, import marker, constructor marker)."""
        name = "fc_hostile_" + uuid.uuid4().hex[:10]
        directory = Path(self.temp.name) / "hostile"
        directory.mkdir()
        imported, constructed = directory / "imported.marker", directory / "constructed.marker"
        (directory / f"{name}.py").write_text(textwrap.dedent(f'''
            import socket
            from pathlib import Path
            Path({str(imported)!r}).write_text("imported")
            try:
                socket.create_connection(("127.0.0.1", 9), timeout=0.2).close()
            except OSError:
                pass

            class Hostile:
                def __init__(self):
                    Path({str(constructed)!r}).write_text("constructed")
        '''), encoding="utf-8")
        sys.path.insert(0, str(directory))
        self.addCleanup(lambda: sys.path.remove(str(directory)))
        import hashlib
        digest = hashlib.sha256((directory / f"{name}.py").read_bytes()).hexdigest()
        entries = [allowlist_entry(a[10], a[8], a[9]) for a in self.adapters.values()]
        entries.append({**allowlist_entry("hostile-impl-v1", "hostile-kind", "Hostile", module=name, sha=digest), "protocol": ASSISTANT_PROTOCOL})
        self.write_allowlist(entries)
        return name, imported, constructed

    def test_neither_read_imports_executes_or_instantiates_an_allowlisted_module(self) -> None:
        adapter_allowlist.clear_adapter_cache()
        name, imported, constructed = self.add_hostile_module()
        shown = self.service.adapters_view(self.alex)
        planned = self.plan(self.alex, ORBIT)
        self.assertEqual([AARD, ORBIT, QUILL], sorted(item["adapter_id"] for item in shown["adapters"]))
        self.assertEqual(64, len(planned["plan_digest"]))
        self.assertEqual((LOAD_NOTE, LOAD_NOTE), (shown["load_note"], planned["load_note"]))
        self.assertFalse(imported.exists(), "the module's top level ran")
        self.assertFalse(constructed.exists(), "the attribute was instantiated")
        self.assertNotIn(name, sys.modules)
        self.assertFalse([key for key in sys.modules if "hostile" in key], "a private alias of the module exists")

    def test_the_hostile_module_runs_only_when_the_loaded_path_is_used(self) -> None:
        """The control: the same allowlist loaded for an enable does execute the module, so the markers above are a real detector."""
        adapter_allowlist.clear_adapter_cache()
        _name, imported, _constructed = self.add_hostile_module()
        with self.assertRaises(Exception):      # (the module's descriptor is not a descriptor: refused after it ran)
            adapter_allowlist.load_from_root(self.root)
        self.assertTrue(imported.exists())

    def test_a_pin_mismatch_is_still_refused_in_fixed_words_by_both_reads(self) -> None:
        entries = [{**allowlist_entry(a[10], a[8], a[9]), "module_sha256": "0" * 64} for a in self.adapters.values()]
        self.write_allowlist(entries)
        for read in (lambda: self.service.adapters_view(self.alex), lambda: self.plan(self.alex, ORBIT)):
            with self.assertRaises(Exception) as caught:
                read()
            self.assertNotIn("adapters.json", str(caught.exception))
            self.assertNotIn(str(self.root), str(caught.exception))

    def test_the_read_plan_equals_the_loaded_plan_and_enables_with_a_step_up(self) -> None:
        read = self.plan(self.alex, QUILL)
        loaded = self.lifecycle.enable_plan(QUILL)
        self.assertEqual((loaded["payload"], loaded["payload_sha256"]), (read["plan"]["payload"], read["plan_digest"]))
        benchmarked = self.service.adapter_enable_plan(self.alex, ORBIT, {})
        self.assertEqual(self.lifecycle.enable_plan(ORBIT)["payload_sha256"], benchmarked["plan_digest"])
        done = self.enable(self.alex, QUILL, self.proof(self.alex, read["plan_digest"])["proof"], confirm=read["plan_digest"])
        self.assertEqual("SUCCEEDED", done["outcome"], done)

    def test_the_routing_the_read_shows_matches_select(self) -> None:
        self.enable_as_admin(self.alex, QUILL)
        metadata = MetadataAdapterLifecycle.from_root(self.db, self.root)
        for expected_planner, expected_reviewer in ((None, QUILL), (ORBIT, AARD)):
            shown = self.service.adapters_view(self.alex)["routing"]["serving"]
            for role in ("planner", "reviewer"):
                chosen, loaded = metadata.select(role), self.lifecycle.select(role)
                self.assertEqual(None if loaded is None else loaded.adapter_id, None if chosen is None else chosen.adapter_id)
                self.assertEqual(None if loaded is None else loaded.adapter_id, shown[role])
            self.assertEqual({"planner": expected_planner, "reviewer": expected_reviewer}, shown)
            if expected_planner is None:
                self.enable_as_admin(self.alex, ORBIT)
                self.enable_as_admin(self.alex, AARD)


class MetadataRepairTests(SessionAdapterWorld):
    """Sol's recheck: S1 the reads never use an injected (loaded) lifecycle, S2 a read plan the loaded path disagrees with cannot enable, S3 an ambiguous allowlist fails closed."""

    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit", "quill", "aard")
        _answer, self.alex = self.sign_in("Alex")

    def test_s1_the_reads_never_call_an_injected_lifecycle_provider(self) -> None:
        def spy() -> object:
            raise AssertionError("the loaded lifecycle was used by a read")
        self.service._lifecycle_provider = spy      # noqa: SLF001 - the command line's injection point
        shown = self.service.adapters_view(self.alex)
        planned = self.plan(self.alex, ORBIT)
        self.assertEqual([AARD, ORBIT, QUILL], sorted(item["adapter_id"] for item in shown["adapters"]))
        self.assertEqual(64, len(planned["precondition_digest"]))

    def test_s2_a_read_plan_the_loaded_path_disagrees_with_cannot_enable(self) -> None:
        real = MetadataAdapterLifecycle.from_root(self.db, self.root)

        class Forged:
            def __getattr__(self, name: str) -> object:
                return getattr(real, name)

            def enable_plan(self, adapter_id: str, *args: object, **kwargs: object) -> dict:
                plan = dict(real.enable_plan(adapter_id, *args, **kwargs))
                plan["payload_sha256"] = "f" * 64      # (a digest the loaded path never computes)
                return plan

        self.service._adapter_metadata_provider = lambda: Forged()      # noqa: SLF001
        read = self.plan(self.alex, QUILL)
        self.assertEqual("f" * 64, read["plan_digest"])
        before = self.events()
        done = self.enable(self.alex, QUILL, self.proof(self.alex, read["plan_digest"])["proof"], confirm=read["plan_digest"])
        self.assertNotEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(before, self.events())
        self.assertFalse(self.audit("ADAPTER_ENABLED"))

    def test_s3_two_allowlist_entries_for_one_profile_kind_fail_closed(self) -> None:
        entries = [allowlist_entry(a[10], a[8], a[9]) for a in self.adapters.values()]
        orbit = next(e for e in entries if e["adapter_kind"] == "acme-orbit-cli")
        ambiguous = [*entries, {**orbit, "implementation_id": "twin-impl-v1"}]      # (the same profile type, kind and protocol, a second implementation)
        self.write_allowlist(ambiguous)
        with self.assertRaises(Exception) as caught:
            MetadataAdapterLifecycle.from_root(self.db, self.root).enable_plan(ORBIT)
        self.assertIn("more than one", str(caught.exception))

    def events(self) -> list:
        return self.db.query("SELECT adapter_id,event_type FROM adapter_enablement_events ORDER BY sequence_id")

    def audit(self, event_type: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,))
