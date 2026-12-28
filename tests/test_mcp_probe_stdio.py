"""FC-20.4b4b: the probe of a started (``managed-stdio``) tool connection, shown against a real sandbox and one-file fake tool programs (skipped, in words, where no sandbox can start).

The probe starts the program through the one launcher, lists its tools and always stops it; every failure is an outcome with fixed words; a key is refused before anything starts.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any

from forgecommand import mcp_probe
from forgecommand.skill_store import SkillEntryInvalid, canonical_connection
from tests.test_acp_supervisor_process import SANDBOX_PROBLEM
from tests.test_tool_program import FAKE_PROGRAM, processes_with, wait_until

# A tiny server whose behaviour in ``tools/list`` is picked by its second argument.
ODD_PROGRAM = '''#!/usr/bin/python3
import json, sys, time
mode = sys.argv[2]
def send(message):
    sys.stdout.write(json.dumps(message) + "\\n")
    sys.stdout.flush()
for raw in sys.stdin.buffer:
    message = json.loads(raw)
    method, ident = message.get("method"), message.get("id")
    if method == "initialize":
        if mode == "exit_at_start":
            sys.exit(2)
        if mode == "garbage_at_start":
            sys.stdout.write("not json\\n"); sys.stdout.flush(); time.sleep(600)
        send({"jsonrpc": "2.0", "id": ident, "result": {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}}})
    elif method == "tools/list":
        if mode == "hang":
            time.sleep(600)
        if mode == "error":
            send({"jsonrpc": "2.0", "id": ident, "error": {"code": -1, "message": "SECRET-SERVER-TEXT"}})
        elif mode == "huge_line":
            sys.stdout.write("x" * (2 * 1024 * 1024) + "\\n"); sys.stdout.flush(); time.sleep(600)
        elif mode == "names":
            send({"jsonrpc": "2.0", "id": ident, "result": {"tools": [{"name": "b_tool"}, {"name": "a_tool", "description": "d", "inputSchema": {}}, {"name": "has space"}, {"name": "a_tool"}, "junk"]}})
        else:
            sys.stdout.write("garbage\\n"); sys.stdout.flush(); time.sleep(600)
'''


class StartedProbeBase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="fc-probestdio-", dir="/tmp")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.marker = "marker-" + uuid.uuid4().hex

    def program(self, text: str, name: str = "tool-program") -> Path:
        path = self.root / name
        path.write_text(text)
        path.chmod(0o755)
        return path

    def entry(self, command: list[str], **over: Any) -> dict[str, Any]:
        entry = {"id": "started", "name": "Started", "scope": "deployment", "kind": "managed-stdio", "command": command, "url": None, "auth_key": None, "declared_tools": []}
        entry.update(over)
        return entry

    def probe(self, entry: dict[str, Any], *, seconds: float = 10.0, start: bool = True) -> mcp_probe.ProbeResult:
        return mcp_probe.McpProber(None, None, start_programs=start, program_seconds=seconds).probe(entry)

    def assert_nothing_left(self) -> None:
        self.assertTrue(wait_until(lambda: not processes_with(self.marker)), f"processes left: {processes_with(self.marker)}")


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real-sandbox check needs a working sandbox: {SANDBOX_PROBLEM}")
class StartedProbeTests(StartedProbeBase):
    def test_it_lists_the_tools_of_a_started_program_and_leaves_no_process(self) -> None:
        command = [str(self.program(FAKE_PROGRAM)), self.marker]
        result = self.probe(self.entry(command))
        self.assertEqual(mcp_probe.OK, result.outcome, result.words)
        self.assertIn("echo", result.tool_names)
        self.assertEqual(13, result.tool_count)
        self.assertEqual(mcp_probe.tools_digest(result.tool_names), result.tools_digest)
        self.assertEqual(mcp_probe.command_digest(command), result.url_digest)
        self.assertEqual(13, result.with_schema)
        self.assert_nothing_left()

    def test_names_are_kept_sorted_plain_and_once(self) -> None:
        result = self.probe(self.entry([str(self.program(ODD_PROGRAM)), self.marker, "names"]))
        self.assertEqual((mcp_probe.OK, ("a_tool", "b_tool"), 4), (result.outcome, result.tool_names, result.tool_count), result.words)
        self.assertIn("2 names were not kept", result.words)
        self.assert_nothing_left()

    def test_a_program_the_launcher_refuses_is_refused_in_words_and_nothing_starts(self) -> None:
        for command, word in ((["relative-tool"], "full path"), ([str(self.root / "missing")], "does not exist"), ([str(self.root)], "not a regular file")):
            with self.subTest(command=command):
                result = self.probe(self.entry(command))
                self.assertEqual(mcp_probe.UNREACHABLE, result.outcome)
                self.assertIn(word, result.words)
                self.assertIn("Nothing was started", result.words)
                self.assertEqual(0, result.requests_sent)

    def test_a_key_is_refused_before_anything_starts(self) -> None:
        program = self.program(FAKE_PROGRAM)
        result = self.probe(self.entry([str(program), self.marker], auth_key="some-key"))
        self.assertEqual(mcp_probe.KEY_UNUSABLE, result.outcome)
        self.assertEqual(mcp_probe.STARTED_KEY_WORDS, result.words)
        self.assertIn("keys for started tool programs are not delivered yet; remove the key or use an address-reached server", result.words)
        self.assertEqual(0, result.requests_sent)
        self.assertEqual([], processes_with(self.marker))

    def test_a_program_that_exits_maps_to_unreachable_and_leaves_no_process(self) -> None:
        result = self.probe(self.entry([str(self.program(ODD_PROGRAM)), self.marker, "exit_at_start"]))
        self.assertEqual(mcp_probe.UNREACHABLE, result.outcome, result.words)
        self.assertIn("ended before it answered", result.words)
        self.assert_nothing_left()

    def test_a_program_that_does_not_answer_in_time_maps_to_timed_out_and_is_stopped(self) -> None:
        result = self.probe(self.entry([str(self.program(ODD_PROGRAM)), self.marker, "hang"]), seconds=2.0)
        self.assertEqual(mcp_probe.TIMED_OUT, result.outcome, result.words)
        self.assertIn("stopped", result.words)
        self.assert_nothing_left()

    def test_a_program_that_writes_garbage_or_an_error_is_not_a_tool_server_and_its_words_are_never_shown(self) -> None:
        for mode in ("garbage", "garbage_at_start", "error"):
            with self.subTest(mode=mode):
                result = self.probe(self.entry([str(self.program(ODD_PROGRAM)), self.marker, mode]))
                self.assertEqual(mcp_probe.NOT_A_TOOL_SERVER, result.outcome, result.words)
                self.assertNotIn("SECRET-SERVER-TEXT", result.words)
                self.assert_nothing_left()

    def test_a_line_that_is_too_long_maps_to_too_large(self) -> None:
        result = self.probe(self.entry([str(self.program(ODD_PROGRAM)), self.marker, "huge_line"]))
        self.assertEqual(mcp_probe.TOO_LARGE, result.outcome, result.words)
        self.assert_nothing_left()

    def test_without_the_setting_a_started_connection_is_still_not_probed_and_nothing_starts(self) -> None:
        with self.assertRaisesRegex(mcp_probe.NotProbeable, "this check does not start tool programs"):
            self.probe(self.entry([str(self.program(FAKE_PROGRAM)), self.marker]), start=False)
        self.assertEqual([], processes_with(self.marker))

    def test_the_user_facing_words_name_no_sandbox_product(self) -> None:
        words = " ".join([mcp_probe.STARTED_KEY_WORDS, self.probe(self.entry(["relative-tool"])).words, self.probe(self.entry([str(self.program(ODD_PROGRAM)), self.marker, "garbage"])).words]).lower()
        for name in ("bwrap", "bubblewrap", "prlimit"):
            self.assertNotIn(name, words)


class CanonicalConnectionTests(unittest.TestCase):
    def raw(self, **over: Any) -> dict[str, Any]:
        entry = {"id": "files", "name": "Files", "owner": "alice", "scope": "deployment", "kind": "managed-stdio", "command": ["/usr/bin/true"], "url": None, "auth_key": None,
                 "declared_tools": [], "health": None, "status": "registered"}
        entry.update(over)
        return entry

    def test_a_started_connection_may_declare_tools(self) -> None:
        self.assertEqual(["read_file"], canonical_connection(self.raw(declared_tools=["read_file"]))["declared_tools"])

    def test_the_other_checks_are_unchanged(self) -> None:
        for over in ({"declared_tools": ["a", "a"]}, {"declared_tools": ["has space"]}, {"declared_tools": [f"t{n}" for n in range(501)]}, {"url": "https://x.example.test/m"},
                     {"command": None}, {"health": {"ok": True}}, {"read_only_tools": ["not_declared"]}):
            with self.subTest(over=over), self.assertRaises(SkillEntryInvalid):
                canonical_connection(self.raw(**over))


if __name__ == "__main__":
    unittest.main()
