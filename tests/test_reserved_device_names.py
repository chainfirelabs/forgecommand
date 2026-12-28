"""R27-FIXED-ACTORS (ECO-D-296 review): a device cannot take a name the audit trail uses for the system or a writer default.

A new device name is refused, in any case, when it is one of the system's fixed actor words, the emergency administrator's word, a writer default, or starts with the
ledger form of a reserved prefix.  A device that already has such a name keeps working, and the Admin page lists it with the commands that replace it.  A cancel by such a
device is a person's cancel: it writes its ``TASK_CANCEL_REQUESTED`` row, and the controller's own cleanup still writes none.

The words come from the product constants; this file spells none of them out."""
from __future__ import annotations

import shlex
import unittest
from contextlib import redirect_stderr
from io import StringIO
from unittest.mock import patch

from forgecommand import accounts as acc
from forgecommand import credentials
from forgecommand.cli import build_parser
from forgecommand.errors import ConductorError
from forgecommand.intents import LOCAL_PRINCIPAL_PREFIX, ledger_actor
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.intent_world import REPOSITORY, IntentWorld

SYSTEM_WORD = acc.SYSTEM_ACTORS[0]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def mixed(word: str) -> str:
    """The word with its letters in alternating case."""
    return "".join(letter.upper() if index % 2 else letter.lower() for index, letter in enumerate(word))


def reserved_names() -> list[tuple[str, str]]:
    """One name of each reserved class, as (class, name)."""
    names = [("system word", word) for word in acc.SYSTEM_ACTORS]
    names += [("fixed identity", word) for word in acc.FIXED_IDENTITY_ACTORS]
    names += [("writer default", word) for word in acc.WRITER_DEFAULT_ACTORS]
    names += [("ledger prefix", prefix + "1000") for prefix in (ledger_actor(LOCAL_PRINCIPAL_PREFIX), ledger_actor(credentials.SESSION_PREFIX))]
    names += [("machine prefix", prefix + "example-1") for prefix in (acc.MACHINE_ACTOR_PREFIX, ledger_actor(acc.MACHINE_ACTOR_PREFIX))]
    return names


def machine_named() -> str:
    """An existing device named like an enrolled machine in the audit trail (R24-TASK-LINKS)."""
    return acc.MACHINE_ACTOR_PREFIX + "example-1"


def legacy():
    """A device named before the reservation existed: the new-name check is off while it is issued."""
    return patch.object(acc, "system_like_device_name", lambda _name: False)


class NewNameTests(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])

    def test_the_ledger_prefixes_are_the_ledger_forms_of_the_reserved_prefixes(self) -> None:
        self.assertEqual({ledger_actor(LOCAL_PRINCIPAL_PREFIX), ledger_actor(credentials.SESSION_PREFIX)}, set(acc.RESERVED_LEDGER_PREFIXES))

    def test_the_machine_prefixes_are_the_recorded_machine_prefix_and_its_ledger_form(self) -> None:
        self.assertEqual({acc.MACHINE_ACTOR_PREFIX, ledger_actor(acc.MACHINE_ACTOR_PREFIX)}, set(acc.MACHINE_ACTOR_PREFIXES))
        self.assertNotEqual(acc.MACHINE_ACTOR_PREFIX, ledger_actor(acc.MACHINE_ACTOR_PREFIX))      # (the ledger form turns the colon into a hyphen)
        self.assertFalse(acc.reserved_device_name(machine_named()))                                # (only a new device is refused; an existing one still resolves)

    def test_every_reserved_name_is_refused_in_any_case_by_the_command_line_and_the_admin_page(self) -> None:
        for kind, word in reserved_names():
            for name in (word, word.upper(), mixed(word)):
                with self.subTest(kind=kind, name=name):
                    with self.assertRaises(ConductorError) as raised:
                        self.tokens.issue(principal_id=name, kind="human", scopes=["read"], expires_in_seconds=3600, actor="test-admin")
                    if " " not in name:      # a name with a space fails the shape check first
                        self.assertIn(acc.RESERVED_NEW_DEVICE_WORDS, str(raised.exception))
                    status, body = self.preview("alex-phone", "admin.token.issue", name, {"preset": "read-only", "days": 30})
                    self.assertEqual(400, status, body)
                    self.assertEqual([], self.db.query("SELECT 1 FROM operator_principals WHERE principal_id=?", (name,)))

    def test_a_name_that_only_contains_a_reserved_word_is_still_allowed(self) -> None:
        name = SYSTEM_WORD + "-phone"
        self.tokens.issue(principal_id=name, kind="human", scopes=["read"], expires_in_seconds=3600, actor="test-admin")
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM operator_principals WHERE principal_id=?", (name,))))


class ExistingDeviceTests(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])
        with legacy():
            self.token, _ = self.token_principal(SYSTEM_WORD, "human", "read", "task:cancel")

    def entry(self) -> dict:
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        return next(item for item in body["devices"] if item["device"] == SYSTEM_WORD)

    def test_it_still_signs_in_and_can_be_attached_and_made_read_only(self) -> None:
        self.assertEqual(SYSTEM_WORD, self.tokens.authenticate("Bearer " + self.token).principal_id)
        self.assertEqual(SYSTEM_WORD, self.accounts.resolve_device(SYSTEM_WORD)["principal_id"])
        status, body = self.change("alex-phone", "admin.device.attach", SYSTEM_WORD, {"account": "team-reviewer"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        status, body = self.change("alex-phone", "admin.device.set_access", SYSTEM_WORD, {"mode": "read-only"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_the_admin_listing_says_how_to_replace_it_and_every_command_parses(self) -> None:
        self.accounts.attach(SYSTEM_WORD, "team-reviewer", actor="test")
        note = self.entry()["replace_note"]
        self.assertIn(SYSTEM_WORD, note["words"])
        commands = note["commands"]
        self.assertEqual(3, len(commands), commands)
        self.assertIn("--principal NEW-NAME", commands[0])
        self.assertIn(shlex.quote("team-reviewer"), commands[1])
        self.assertIn(self.token_id(SYSTEM_WORD), commands[2])
        for line in commands:
            with self.subTest(line=line):
                words = shlex.split(line)
                self.assertEqual("forgecommand", words[0])
                with redirect_stderr(StringIO()) as errors:
                    try:
                        build_parser().parse_args(words[1:])
                    except SystemExit:
                        self.fail(f"{line!r} does not parse: {errors.getvalue()}")

    def test_an_ordinary_device_has_no_replace_note(self) -> None:
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        self.assertEqual([SYSTEM_WORD], [item["device"] for item in body["devices"] if item.get("replace_note")])


class ExistingMachineNamedDeviceTests(AdminWorld):
    """R24-TASK-LINKS: a device named like an enrolled machine before the reservation keeps working, and the Admin page says how to replace it."""

    def setUp(self) -> None:
        super().setUp()
        self.assertEqual(200, self.start_session()[0])
        with legacy():
            self.token, _ = self.token_principal(machine_named(), "human", "read", "task:cancel")

    def test_it_still_signs_in_and_can_be_attached_and_made_read_only(self) -> None:
        self.assertEqual(machine_named(), self.tokens.authenticate("Bearer " + self.token).principal_id)
        self.assertEqual(machine_named(), self.accounts.resolve_device(machine_named())["principal_id"])
        status, body = self.change("alex-phone", "admin.device.attach", machine_named(), {"account": "team-reviewer"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        status, body = self.change("alex-phone", "admin.device.set_access", machine_named(), {"mode": "read-only"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)

    def test_the_admin_listing_says_how_to_replace_it(self) -> None:
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        entry = next(item for item in body["devices"] if item["device"] == machine_named())
        self.assertIn(machine_named(), entry["replace_note"]["words"])
        self.assertIn("enrolled machine", entry["replace_note"]["words"])
        self.assertIn(self.token_id(machine_named()), entry["replace_note"]["commands"][-1])


class CancelTests(IntentWorld):
    def test_a_cancel_by_a_device_named_like_the_system_writes_its_cancel_requested_row(self) -> None:
        with legacy():
            _token, device = self.token_principal(SYSTEM_WORD, "human", "read", "task:cancel")
        self.controller.add_task(task_id="named-step", repository_id=REPOSITORY, objective="tidy the example docs", risk_class="LOW", actor="example-admin")
        outcome = self.service.submit(device, self.service.new_envelope("task.cancel", "named-step", {"reason": "not needed"}))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        rows = self.db.query("SELECT actor FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED' AND task_id=?", ("named-step",))
        self.assertEqual([ledger_actor(SYSTEM_WORD)], [str(row["actor"]) for row in rows])

    def test_the_controllers_own_cleanup_still_writes_no_cancel_requested_row(self) -> None:
        self.controller.add_task(task_id="own-step", repository_id=REPOSITORY, objective="tidy the example docs", risk_class="LOW", actor="example-admin")
        self.controller.cancel_task("own-step", actor=SYSTEM_WORD, system=True)
        self.assertEqual([], self.db.query("SELECT 1 FROM audit_events WHERE event_type='TASK_CANCEL_REQUESTED' AND task_id=?", ("own-step",)))


if __name__ == "__main__":
    unittest.main()
