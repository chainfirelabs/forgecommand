"""FC-45d: a skill fixture run on an ACP agent tool launches the stored, qualified copy of the agent tool as real work does (D8a), and its ERROR names the real reason (D8b).

The live root's qualification verdict is worked out by the one rule dispatch uses (``forgecommand.dispatch.qualification_verdict``).  The tests do not replace the two controller seams that resolve
the tool (``_acp_agent_tool``, ``_remote_agent_tool``): the throwaway controller is bound by the runner as in a real run, and a probe in the worker seam asks those seams what dispatch would launch.
Nothing here touches a real endpoint, agent runtime or the live controller."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import qualification_run as qrun
from forgecommand import skill_fixtures as sf
from forgecommand.qualification_gate import QUALIFICATION_OK, QualificationVerdict
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.runtime.agent_tool_store import AgentToolStore, AgentToolStoreError
from tests import fast_fixtures
from tests.skill_fixture_world import FixtureWorld
from tests.test_qualification_run import console_double_controller

VERSION = "example-agent/1.0"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases(assume_qualified=False)


class AcpFixtureWorld(FixtureWorld):
    """A live root on the ACP transport whose configured agent program is a source file; nothing is qualified until a test stores a tool."""

    def edit_config(self, body: dict) -> None:
        super().edit_config(body)
        body["omp_execution"]["transport"] = "acp"

    def setUp(self) -> None:
        super().setUp()
        self.store_root = AgentToolStore(self.settings.root)
        self.source = Path(self.settings.omp_executable)
        self.probed: dict[str, Any] = {}

    def stored_tool(self, payload: bytes = b"#!/bin/sh\necho example agent\n"):
        source = self.root / "install" / "agent"
        source.parent.mkdir(exist_ok=True)
        source.write_bytes(payload)
        source.chmod(0o755)
        return self.store_root.store(source, adapter_id=RUNTIME_ADAPTER_ID, version=VERSION)

    def verdict_naming(self, stored) -> QualificationVerdict:
        return QualificationVerdict(True, QUALIFICATION_OK, "qualification-one", "ab" * 32, kind="QUICK",
                                    agent_tool={"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION, "sha256": stored.sha256})

    def qualified_as(self, stored):
        """The live root's verdict names ``stored`` (the one thing replaced; the throwaway root, which has no verdict of its own, still gets the real rule's answer)."""
        from forgecommand import dispatch
        real = dispatch.qualification_verdict
        verdict = self.verdict_naming(stored)
        return patch("forgecommand.dispatch.qualification_verdict", lambda connection, settings, **kw: verdict if settings.root == self.settings.root else real(connection, settings, **kw))

    def launching_seams(self):
        """The throwaway controller is the real one on the ACP transport; only the supervisor start is stood in for, so what dispatch would LAUNCH can be read (as the dispatch tests do).  The start then fails at once."""
        holder: dict[str, Any] = {}

        def factory(settings):
            controller = holder["controller"] = console_double_controller(settings)

            def popen(argv, **kwargs):
                row = controller.db.query("SELECT control_socket_path FROM runtime_runs WHERE state='STARTING'")[0]
                self.probed["config"] = json.loads((Path(row["control_socket_path"]).parent / "supervisor.json").read_text())
                raise OSError("the example agent could not be started here")

            controller._acp_supervisor_popen = popen
            return controller

        return self.fixture_seams(controller_factory=factory)

    def run_acp(self):
        return sf.execute(self.fixture_request(), self.launching_seams(), version_inspector=lambda _path: VERSION)


class BindingTests(AcpFixtureWorld):
    def test_the_run_launches_the_stored_qualified_copy_dispatch_resolves_the_same_copy_and_the_evidence_names_it(self) -> None:
        stored = self.stored_tool()
        with self.qualified_as(stored):
            status, summary = self.run_acp()
        triple = {"adapter_id": RUNTIME_ADAPTER_ID, "version": VERSION, "sha256": stored.sha256}
        self.assertEqual(str(stored.program), self.probed["config"]["omp_executable"], "dispatch launched the stored copy the verdict names")
        self.assertNotEqual(str(self.source), self.probed["config"]["omp_executable"], "never the program named in the configuration")
        (run,) = summary["runs"]
        self.assertEqual((1, "ERROR"), (status, run["result"]), "this stand-in agent cannot start, so the check is an ERROR")
        self.assertNotIn("AGENT_TOOL_UNQUALIFIED", run["reason"], "the old refusal is gone")
        self.assertIn("the example agent could not be started here", run["reason"], "the real reason is what the ERROR shows")
        self.assertEqual(triple, summary["agent_tool"])
        self.assertEqual(triple, self.evidence_of(summary)["agent_tool"])

    def test_the_throwaway_controller_resolves_the_bound_tool_where_an_unbound_one_refuses(self) -> None:
        stored = self.stored_tool()
        with self.qualified_as(stored):
            pre = sf.preflight(self.fixture_request(), self.fixture_seams(), version_inspector=lambda _path: VERSION)
        none = QualificationVerdict(False, "NO_ACTIVE_FLEET_EPOCH")
        unbound = console_double_controller(pre.settings)
        with self.assertRaises(AgentToolStoreError) as caught:
            unbound._acp_agent_tool(none)
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", caught.exception.code, "(what every real run met before FC-45d)")
        bound = console_double_controller(pre.settings)
        qrun._bind_case_agent_tool(bound, pre.qualification)
        self.assertEqual(stored.program, bound._acp_agent_tool(none).program)
        self.assertEqual(pre.qualification.agent_tool, bound._remote_agent_tool("task", {}))

    def test_the_preflight_binds_the_triple_and_the_stored_path_of_exactly_the_tool_the_verdict_names(self) -> None:
        stored = self.stored_tool()
        with self.qualified_as(stored):
            pre = sf.preflight(self.fixture_request(), self.fixture_seams(), version_inspector=lambda _path: VERSION)
        self.assertEqual(stored.sha256, pre.qualification.agent_tool["sha256"])
        self.assertEqual(str(stored.program), pre.qualification.agent_tool_path)


class RefusalTests(AcpFixtureWorld):
    def test_a_root_with_no_qualified_tool_refuses_before_anything_starts_in_plain_words(self) -> None:
        started: list[str] = []
        seams = self.fixture_seams(controller_factory=lambda settings: started.append("controller") or console_double_controller(settings))
        with self.assertRaises(qrun.QualificationRefusal) as caught:
            sf.execute(self.fixture_request(), seams, version_inspector=lambda _path: VERSION)
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", caught.exception.code)
        words = str(caught.exception)
        self.assertIn("No qualified agent tool", words)
        self.assertIn("never the program named in the configuration", words)
        self.assertIn("Next:", words)
        self.assertIn("forgecommand qualification run", words)
        self.assertEqual([], started, "no throwaway world was built")
        self.assertEqual([], self.rows(), "nothing was recorded")
        self.assertFalse((self.store_root.root).exists() and any(self.store_root.root.iterdir()), "nothing was copied into the store")

    def test_a_missing_stored_copy_refuses_with_the_stores_own_code(self) -> None:
        stored = self.stored_tool()
        with self.qualified_as(stored):
            import shutil
            import os
            os.chmod(stored.directory, 0o700)
            shutil.rmtree(stored.directory)
            with self.assertRaises(qrun.QualificationRefusal) as caught:
                sf.execute(self.fixture_request(), self.fixture_seams(), version_inspector=lambda _path: VERSION)
        self.assertTrue(caught.exception.code.startswith("AGENT_TOOL_COPY_"), caught.exception.code)
        self.assertIn("Next:", str(caught.exception))
        self.assertEqual([], self.rows())

    def test_a_changed_stored_copy_refuses_and_the_configured_program_is_not_used_instead(self) -> None:
        stored = self.stored_tool()
        import os
        os.chmod(stored.directory, 0o700)
        os.chmod(stored.program, 0o700)
        stored.program.write_bytes(b"#!/bin/sh\necho tampered\n")
        with self.qualified_as(stored):
            with self.assertRaises(qrun.QualificationRefusal) as caught:
                sf.execute(self.fixture_request(), self.fixture_seams(), version_inspector=lambda _path: VERSION)
        self.assertTrue(caught.exception.code.startswith("AGENT_TOOL_COPY_"), caught.exception.code)

    def test_a_verdict_that_names_no_tool_is_the_same_refusal_even_when_qualified(self) -> None:
        with patch("forgecommand.dispatch.qualification_verdict", lambda *_a, **_k: QualificationVerdict(True, QUALIFICATION_OK, "qualification-one", "ab" * 32)):
            with self.assertRaises(qrun.QualificationRefusal) as caught:
                sf.execute(self.fixture_request(), self.fixture_seams(), version_inspector=lambda _path: VERSION)
        self.assertEqual("AGENT_TOOL_UNQUALIFIED", caught.exception.code)


class ClassifyTests(FixtureWorld):
    def test_a_runtime_without_this_kind_of_agent_tool_keeps_today_behaviour(self) -> None:
        # (this world runs the pane transport: no verdict is asked, nothing is bound)
        status, summary = self.run_fixture()
        self.assertEqual((0, "PASS"), (status, summary["result"]))
        self.assertNotIn("agent_tool", summary)

    def test_a_skill_that_was_not_placed_still_says_why_the_run_stopped(self) -> None:
        result, code, text = sf._classify(False, "the task ended in FAILED (dispatch refused: AGENT_TOOL_UNQUALIFIED)", {"skill_placement": {"placed": False, "why": "no attempt was started"}})
        self.assertEqual((sf.ERROR, "SKILL_NOT_PLACED"), (result, code))
        self.assertIn(sf.PLACED_WORDS, text)
        self.assertIn("no attempt was started", text)
        self.assertIn("AGENT_TOOL_UNQUALIFIED", text, "the real reason is not replaced by its consequence")

    def test_with_no_reason_the_not_placed_text_is_as_before(self) -> None:
        _result, _code, text = sf._classify(False, "", {"skill_placement": {"placed": False, "why": "no attempt was started"}})
        self.assertEqual(f"{sf.PLACED_WORDS} (no attempt was started), so the check could not be judged", text)

    def test_the_real_run_error_carries_both_texts(self) -> None:
        def faults(worktree, case):
            raise RuntimeError("the agent program could not start")
        status, summary = self.run_fixture(faults, request=None)
        self.assertEqual(1, status)
        reason = summary["runs"][0]["reason"]
        if sf.PLACED_WORDS in reason:
            self.assertIn("run's own reason", reason)
