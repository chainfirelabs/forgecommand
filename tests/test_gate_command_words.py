"""Every command a person is told to run in the qualification gate's words must exist in the real parser and name its required flags.

The commands are built from the gate's own words (the generic fallbacks, ``next_step`` and ``short_reason``) and read with ``forgecommand.cli.build_parser()``.
"""
from __future__ import annotations

import re
import unittest

from forgecommand import qualification_gate as gate
from forgecommand.qualification_gate import QualificationVerdict
from tests.test_environment_command_words import _missing

COMMAND = re.compile(r"(forgecommand(?: [a-z][a-z-]*)+(?: --[a-z-]+(?: [A-Za-z0-9_.][A-Za-z0-9_.-]*)?)*)")

# Commands whose required flags the sentence does not name. Each one is a known gap, reported to the planner.
KNOWN_GAPS: dict[str, set[str]] = {
    # The generic fallbacks name the flags in prose after the command (the pinned prose-only rule).
    "forgecommand qualification run --activate": {"--endpoint", "--actor", "--reason"},
    "forgecommand model change": {"--actor", "--reason"},
}

REASONS = ("RUNTIME_IDENTITY_MISMATCH", "NO_FRESH_EXACT_QUALIFICATION")


def _texts() -> list[tuple[str, str]]:
    found = [("generic run", gate._GENERIC_RUN_COMMAND.split(",", 1)[0]),   # noqa: SLF001
             ("generic model change", gate._GENERIC_MODEL_CHANGE_COMMAND.split(",", 1)[0])]   # noqa: SLF001
    for reason in REASONS:
        verdict = QualificationVerdict(False, reason)
        for capability in ("omp-acp:model-a", "plain-capability"):
            refusal = gate.QualifiedDispatchRefusal(capability, verdict)
            found.append((f"short_reason({capability}, {reason})", refusal.short_reason()))
            found.append((f"next_step generic({capability}, {reason})", gate.next_step(reason).split(": ")[-1].split(",", 1)[0]))
            found.append((f"refusal text({capability}, {reason})", str(refusal)))
        real = "forgecommand qualification run --endpoint model-a --actor example-user --reason 'requalify the model server' --activate"
        found.append((f"next_step with command({reason})", gate.next_step(reason, command=real)))
    return found


def _commands() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for where, text in _texts():
        for match in COMMAND.finditer(text):
            out.setdefault(match.group(1).strip(), set()).add(where)
    return out


class GateCommandWordsTests(unittest.TestCase):
    def test_the_words_hold_commands(self) -> None:
        commands = _commands()
        self.assertTrue(any(c.startswith("forgecommand qualification run") for c in commands))
        self.assertTrue(any(c.startswith("forgecommand model change") for c in commands))

    def test_every_command_exists_in_the_parser(self) -> None:
        for command, where in _commands().items():
            unknown, _missing_flags = _missing(command)
            self.assertEqual(unknown, [], f"`{command}` names a flag or subcommand the parser does not have ({sorted(where)})")

    def test_every_required_flag_is_named_or_listed_as_a_known_gap(self) -> None:
        gaps = {command: missing for command in _commands() if (missing := _missing(command)[1])}
        self.assertEqual(gaps, KNOWN_GAPS, "a command in the gate's words does not name what the parser requires (or KNOWN_GAPS lists one that is now complete)")

    def test_the_short_reason_stays_bounded(self) -> None:
        for where, text in _texts():
            if where.startswith("short_reason"):
                self.assertLessEqual(len(text), 300, where)


if __name__ == "__main__":
    unittest.main()
