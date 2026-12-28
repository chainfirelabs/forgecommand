"""FC-48d2a: a worker reports its agent tool identity in its facts; the self-test has no version pin; the controller reads the reported identity with one validated reader."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import worker_protocol
from forgecommand.enrollment import reported_agent_tool
from forgecommand.runtime.acp import RUNTIME_ADAPTER_ID
from forgecommand.worker import selftest
from forgecommand.worker.config import WorkerConfig

SHA = hashlib.sha256(b"x").hexdigest()
TOOL = {"adapter_id": RUNTIME_ADAPTER_ID, "version": "example-agent/1.0", "sha256": SHA}


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.program = self.root / "agent"
        self.program.write_bytes(b"#!/bin/sh\necho example-agent/1.0\n")
        self.program.chmod(0o755)
        selftest._IDENTITY_CACHE.clear()

    def config(self, executable: object = "default") -> WorkerConfig:
        return WorkerConfig(root=self.root, agent_executable=str(self.program) if executable == "default" else executable)


class FactsTest(Base):
    def test_facts_carry_the_triple(self) -> None:
        with patch.object(selftest, "agent_tool_identity", return_value=("example-agent/1.0", SHA)):
            facts = selftest.facts(None, self.config())
        self.assertEqual(TOOL, facts["agent_tool"])

    def test_real_program(self) -> None:
        facts = selftest.facts(None, self.config())
        self.assertEqual("example-agent/1.0", facts["agent_tool"]["version"])
        self.assertEqual(hashlib.sha256(self.program.read_bytes()).hexdigest(), facts["agent_tool"]["sha256"])

    def test_omitted_without_executable_or_when_unreadable(self) -> None:
        self.assertNotIn("agent_tool", selftest.facts(None))
        self.assertNotIn("agent_tool", selftest.facts(None, self.config(None)))
        self.assertNotIn("agent_tool", selftest.facts(None, self.config("relative/agent")))
        self.assertNotIn("agent_tool", selftest.facts(None, self.config(str(self.root / "missing"))))
        self.assertNotIn("agent_tool", selftest.facts(None, self.config(str(self.root))))
        with patch.object(selftest, "agent_tool_identity", side_effect=OSError("no")):
            self.assertNotIn("agent_tool", selftest.facts(None, self.config()))

    def test_cache_hit_and_change(self) -> None:
        with patch.object(selftest, "agent_tool_identity", return_value=("example-agent/1.0", SHA)) as read:
            selftest.facts(None, self.config())
            selftest.facts(None, self.config())
            self.assertEqual(1, read.call_count)
            self.program.write_bytes(b"#!/bin/sh\necho example-agent/2.0\n")
            os.utime(self.program, ns=(1, 1))
            selftest.facts(None, self.config())
            self.assertEqual(2, read.call_count)

    def test_build_report_passes_config(self) -> None:
        with patch.object(selftest, "agent_tool_identity", return_value=("example-agent/1.0", SHA)), patch.object(selftest, "endpoint_reports", return_value=[]):
            report = selftest.build_report(self.config(), self_test={}, quick=True)
        self.assertEqual(TOOL, report["facts"]["agent_tool"])


class AgentCheckTest(Base):
    def test_any_readable_version_passes(self) -> None:
        for version in ("example-agent/1.0", "other/99.9"):
            selftest._IDENTITY_CACHE.clear()
            with patch.object(selftest, "agent_tool_identity", return_value=(version, SHA)):
                result = selftest.agent_check(self.config())
            self.assertTrue(result["ok"])
            self.assertEqual(f"the agent program is {version} (sha256 {SHA[:12]})", result["detail"])
        self.assertNotIn("qualified", selftest.CHECK_WORDS["model_runtime"])

    def test_unreadable_fails_plainly(self) -> None:
        with patch.object(selftest, "agent_tool_identity", side_effect=RuntimeError("could not read the version")):
            result = selftest.agent_check(self.config())
        self.assertEqual({"ok": False, "detail": "could not read the version"}, result)
        self.assertFalse(selftest.agent_check(self.config(None))["ok"])


class SchemaTest(Base):
    def report(self, **tool: object) -> dict:
        facts = selftest.facts(None)
        if tool:
            facts["agent_tool"] = tool
        report = {"facts": facts, "self_test": {n: {"ok": True, "detail": "x"} for n in ("sandbox", "network", "read_only_root", "git", "model_runtime")}, "endpoints": []}
        return report

    def test_validation(self) -> None:
        worker_protocol.validate("report", self.report())
        worker_protocol.validate("report", self.report(**TOOL))
        for bad in ({**TOOL, "extra": "1"}, {**TOOL, "sha256": "A" * 64}, {**TOOL, "sha256": "ab"}, {"adapter_id": "a", "version": "b"}):
            with self.assertRaises(worker_protocol.ProtocolError):
                worker_protocol.validate("report", self.report(**bad))


class ReaderTest(unittest.TestCase):
    def test_reader(self) -> None:
        self.assertEqual(TOOL, reported_agent_tool(json.dumps({"os": "linux", "agent_tool": TOOL})))
        for bad in (None, "", "{not json", "[]", "{}", json.dumps({"agent_tool": None}), json.dumps({"agent_tool": "x"}), json.dumps({"agent_tool": {**TOOL, "extra": 1}}),
                    json.dumps({"agent_tool": {**TOOL, "sha256": "AB" * 32}}), json.dumps({"agent_tool": {**TOOL, "sha256": "ab"}}),
                    json.dumps({"agent_tool": {**TOOL, "version": 3}}), json.dumps({"agent_tool": {**TOOL, "version": ""}}),
                    json.dumps({"agent_tool": {"adapter_id": "a", "version": "b"}})):
            self.assertIsNone(reported_agent_tool(bad), bad)


if __name__ == "__main__":
    unittest.main()
