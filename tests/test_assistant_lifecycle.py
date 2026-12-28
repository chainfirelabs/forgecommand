"""Focused pure lifecycle boundary regressions; no provider or process use."""
from __future__ import annotations

import hashlib
import io
import unittest
from unittest.mock import patch

from forgecommand.assistant_lifecycle import (
    AssistantCancellationCommand, AssistantLifecycleCancelResult,
    RestartIdentityRead, RestartProcessIdentity,
    read_restart_process_identity,
)
from forgecommand.errors import ConfigurationError


class AssistantLifecycleValueTests(unittest.TestCase):
    def test_exact_public_command_and_result_shapes_are_closed(self) -> None:
        command = AssistantCancellationCommand("1.0", "cancel-one", "root-one", "invoke-one", "a" * 64, "session-one", "instance-one", "OPERATOR", 1)
        self.assertEqual(AssistantCancellationCommand.from_object(command.to_object()), command)
        with self.assertRaises(ConfigurationError):
            AssistantCancellationCommand.from_object({**command.to_object(), "extra": True})
        with self.assertRaises(ConfigurationError):
            AssistantCancellationCommand("1.0", "cancel-one", "root-one", "invoke-one", "A" * 64, "session-one", "instance-one", "OPERATOR", True)
        pending = AssistantLifecycleCancelResult("invoke-one", "cancel-one", "IN_PROGRESS", None, False)
        self.assertEqual(pending.state, "IN_PROGRESS")
        with self.assertRaises(ConfigurationError):
            AssistantLifecycleCancelResult("invoke-one", "cancel-one", "TERMINAL", None, False)

    def test_restart_identity_state_is_closed(self) -> None:
        identity = RestartProcessIdentity(7, "00000000-0000-0000-0000-000000000000", "1", 7, "/opt/codex", "a" * 64)
        self.assertEqual(identity.process_group_id, identity.pid)
        self.assertEqual(RestartIdentityRead("ABSENT").state, "ABSENT")
        self.assertEqual(RestartIdentityRead("MATCH", identity).identity, identity)
        with self.assertRaises(ConfigurationError): RestartIdentityRead("present")

    def test_restart_reader_rejects_torn_process_identity(self) -> None:
        expected = RestartProcessIdentity(
            91, "00000000-0000-0000-0000-000000000000", "1", 91,
            "/qualified/codex", hashlib.sha256(b"fake executable").hexdigest(),
        )
        ticks, samples = ["1"], []

        def opened(path, *args, **kwargs):
            if path.endswith("/boot_id"):
                return io.StringIO(expected.boot_id)
            if path.endswith("/stat"):
                samples.append(ticks[0])
                return io.StringIO("91 (codex) " + " ".join(["S"] + ["0"] * 18 + [ticks[0]]))
            if path.endswith("/exe"):
                return io.BytesIO(b"fake executable")
            raise AssertionError(path)

        def group(_pid):
            ticks[0] = "2"
            return 91

        with patch("forgecommand.assistant_lifecycle.os.stat", return_value=object()), \
             patch("forgecommand.assistant_lifecycle.os.path.realpath", return_value=expected.executable_path), \
             patch("forgecommand.assistant_lifecycle.os.getpgid", side_effect=group), \
             patch("builtins.open", side_effect=opened):
            result = read_restart_process_identity(expected)
        self.assertEqual("UNREADABLE", result.state)
        self.assertEqual(["1", "2"], samples)


if __name__ == "__main__": unittest.main()
