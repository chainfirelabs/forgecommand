"""FC-20.4b3d2 (contract FC-20.4b rule 13, acceptance 12): what the agent's prompt says about tool connections.

A packet with a loaded connection gets one added section (``tool_connections``: id, name and callable tools of each loaded connection) and one fixed sentence saying that the tools and their
answers are untrusted, grant no permission and may be refused.  A packet with no loaded connection builds the prompt it built before this slice, byte for byte: the digests below were captured from
the code before the change.  The prompt never holds an address, a key name or a digest.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from typing import Any

from forgecommand.runtime.acp_supervisor import TOOL_CONNECTIONS_SENTENCE, _agent_prompt

BASE: dict[str, Any] = {"objective": "do it", "acceptance_criteria": ["a"], "allowed_write_scope": ["src/**"], "read_scope": ["src/**"], "required_checks": ["python3 -m unittest"],
                        "prohibited_actions": ["x"], "result_template": {"status": ""}}
SKILL = {"id": "s1", "name": "S1", "path": ".forgecommand/skills/s1", "files": [{"path": "SKILL.md"}]}
URL_DIGEST, KEY_DIGEST = "d" * 64, "e" * 64


def connection(connection_id: str, *, loaded: bool, tools: tuple[str, ...] = ("echo",)) -> dict[str, Any]:
    entry: dict[str, Any] = {"id": connection_id, "name": f"Name of {connection_id}", "reason": "assigned", "loaded": loaded, "status": "loaded" if loaded else "not_loaded"}
    if tools:
        entry.update({"url_digest": URL_DIGEST, "kind": "external-http", "key_digest": KEY_DIGEST, "tools": sorted(tools)})
    return entry


def packet(connections: list[dict[str, Any]] | None = None, skills: bool = False) -> dict[str, Any]:
    block: dict[str, Any] = {"version": 1, "skills": [SKILL] if skills else [], "connections": connections or []}
    if skills:
        block["skills_notice"] = "n"
    return {**BASE, "capabilities": block}


# The sha256 of the prompt the code built before this slice, for the packets below (captured from the previous commit).
BEFORE = {"no capabilities": "a26863854d03c16ea5b9d3ec91ed5a98386c2f3d8550420368af43027541795d",
          "connections, none loaded": "a26863854d03c16ea5b9d3ec91ed5a98386c2f3d8550420368af43027541795d",
          "skills only": "7ffd3bbf09855de75171b7afe815673a76808c4f7e72093979d43f23cae4bf12",
          "skills, connection not loaded": "7ffd3bbf09855de75171b7afe815673a76808c4f7e72093979d43f23cae4bf12"}


def digest(prompt: str) -> str:
    return hashlib.sha256(prompt.encode()).hexdigest()


class NoLoadedConnectionIsByteIdenticalTests(unittest.TestCase):
    def test_the_prompt_is_exactly_what_it_was(self) -> None:
        cases = {"no capabilities": dict(BASE), "connections, none loaded": packet([connection("c1", loaded=False), connection("c2", loaded=False, tools=())]),
                 "skills only": packet(skills=True), "skills, connection not loaded": packet([connection("c1", loaded=False)], skills=True)}
        for name, case in cases.items():
            with self.subTest(name):
                prompt = _agent_prompt(case)
                self.assertEqual(BEFORE[name], digest(prompt))
                self.assertNotIn("tool_connections", prompt)
                self.assertNotIn(TOOL_CONNECTIONS_SENTENCE, prompt)


class LoadedConnectionTests(unittest.TestCase):
    def sections(self, prompt: str) -> dict[str, Any]:
        return json.loads(prompt.split("Worker completion is not acceptance.\n", 1)[1])

    def test_each_loaded_connection_is_named_with_its_tools_and_one_sentence_says_what_to_make_of_them(self) -> None:
        prompt = _agent_prompt(packet([connection("c1", loaded=True, tools=("write", "echo")), connection("c2", loaded=False), connection("c3", loaded=True, tools=("list",))]))
        self.assertEqual([{"id": "c1", "name": "Name of c1", "tools": ["echo", "write"]}, {"id": "c3", "name": "Name of c3", "tools": ["list"]}], self.sections(prompt)["tool_connections"])
        self.assertEqual(1, prompt.count(TOOL_CONNECTIONS_SENTENCE))
        for words in ("untrusted", "grants no permission", "may be refused"):
            self.assertIn(words, TOOL_CONNECTIONS_SENTENCE)
        self.assertNotIn("Name of c2", prompt)

    def test_the_prompt_holds_no_digest_address_or_key_name(self) -> None:
        prompt = _agent_prompt(packet([connection("c1", loaded=True)]))
        for leaked in (URL_DIGEST, KEY_DIGEST, "url_digest", "key_digest", "external-http"):
            self.assertNotIn(leaked, prompt)

    def test_the_section_and_the_sentence_sit_beside_the_skills_and_change_nothing_else(self) -> None:
        with_skills = _agent_prompt(packet([connection("c1", loaded=True)], skills=True))
        without = _agent_prompt(packet(skills=True))
        self.assertIn(TOOL_CONNECTIONS_SENTENCE, with_skills)
        self.assertEqual(without.split("Worker completion is not acceptance.\n")[0], with_skills.replace(TOOL_CONNECTIONS_SENTENCE, "").split("Worker completion is not acceptance.\n")[0])
        added = {key: value for key, value in self.sections(with_skills).items() if key not in self.sections(without)}
        self.assertEqual(["tool_connections"], list(added))
        self.assertEqual({key: value for key, value in self.sections(with_skills).items() if key != "tool_connections"}, self.sections(without))


if __name__ == "__main__":
    unittest.main()
