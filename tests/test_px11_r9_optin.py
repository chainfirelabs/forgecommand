"""PX-R9 B1, S1 (ECO-D-148): the process-group opt-in as the worker keeps and judges it, fail closed (contract: results/px11-r9-contract.md, S1.1 and S1.2)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from forgecommand.worker.ledger import LEDGER_VERSION, WorkerLedger
from forgecommand.worker.optin import (ISSUED_AHEAD_SECONDS, OPTIN_AUDIT_NAME, OPTIN_NAME, OPTIN_VALID_SECONDS, ProcessGroupOptIn, own_key_fingerprint, read_state)

MACHINE = "m-2f9"
KEY = "sha256:" + "9a" * 32
NOW = 1_795_610_000


def optin(revision: int = 7, state: str = "granted", **changes: Any) -> dict[str, Any]:
    body = {"version": 1, "machine_id": MACHINE, "key_fingerprint": KEY, "revision": revision, "state": state, "issued_at": NOW, "by": "operator@admin"}
    body.update(changes)
    return body


class OptInWorld(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.mono = [1000.0]
        self.wall = [float(NOW)]
        self.key = [KEY]

    def make(self) -> ProcessGroupOptIn:
        return ProcessGroupOptIn(self.root, machine_id=lambda: MACHINE, fingerprint=lambda: self.key[0], monotonic=lambda: self.mono[0], wall=lambda: self.wall[0])

    def answer(self, value: Any) -> dict[str, Any]:
        return {"commands": [], "process_group_optin": value}

    def audit(self) -> list[dict[str, Any]]:
        path = self.root / OPTIN_AUDIT_NAME
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


class GrantedTests(OptInWorld):
    def test_a_granted_current_opt_in_for_this_worker_is_active_and_never_qualified(self) -> None:
        state = self.make()
        state.observe(self.answer(optin()))
        self.assertEqual(7, state.decide())
        self.assertEqual({"state": "active", "revision": 7, "qualified": False}, state.report())
        self.assertIs(False, state.report()["qualified"])
        record = json.loads((self.root / OPTIN_NAME).read_text())
        self.assertEqual({"revision": 7, "state": "granted", "issued_at": NOW}, {key: record[key] for key in ("revision", "state", "issued_at")})
        self.assertIn("accepted_boot_id", record)
        self.assertEqual([], list(self.root.glob(f".{OPTIN_NAME}.*")), "no temporary file is left")

    def test_missing_member_null_and_malformed_are_not_opted_in(self) -> None:
        for answer in ({"commands": []}, self.answer(None), self.answer("granted"), self.answer(optin(version=2)), self.answer(optin(revision=0)),
                       self.answer(optin(state="maybe")), self.answer(optin(issued_at="soon")), self.answer(optin(by="x" * 121)), self.answer(optin(revision=True))):
            state = self.make()
            state.observe(answer)
            self.assertIsNone(state.decide(), answer)
            self.assertEqual("none", state.report()["state"], answer)
            self.assertFalse((self.root / OPTIN_NAME).exists(), answer)

    def test_null_never_ends_and_never_refreshes_so_the_window_runs_out(self) -> None:
        state = self.make()
        state.observe(self.answer(optin()))
        self.mono[0] += OPTIN_VALID_SECONDS - 10
        state.observe(self.answer(None))
        state.observe({"commands": []})
        self.assertEqual(7, state.decide(), "a null does not end it")
        self.mono[0] += 20
        self.assertIsNone(state.decide(), "nor refresh it: the window ran out")
        self.assertEqual({"state": "expired", "revision": 7, "qualified": False}, state.report())

    def test_the_same_granted_revision_refreshes_the_window(self) -> None:
        state = self.make()
        state.observe(self.answer(optin()))
        self.mono[0] += OPTIN_VALID_SECONDS - 10
        state.observe(self.answer(optin()))
        self.mono[0] += OPTIN_VALID_SECONDS - 10
        self.assertEqual(7, state.decide())
        self.mono[0] += 20
        self.assertIsNone(state.decide(), "the window expired")
        self.assertEqual("expired", state.report()["state"])

    def test_an_explicit_revoked_revision_ends_it_at_once(self) -> None:
        state = self.make()
        state.observe(self.answer(optin()))
        state.observe(self.answer(optin(revision=8, state="revoked")))
        self.assertIsNone(state.decide())
        self.assertEqual({"state": "none", "revision": 8, "qualified": False}, state.report())
        state.observe(self.answer(optin(revision=7)))
        self.assertIsNone(state.decide(), "the earlier grant is stale now")
        self.assertEqual(["optin-granted", "optin-revoked"], [line["action"] for line in self.audit()])

    def test_a_restart_starts_closed_until_an_answer_carries_the_grant_again(self) -> None:
        self.make().observe(self.answer(optin()))
        again = self.make()
        self.assertIsNone(again.decide(), "the window lives on the monotonic clock of the process that heard the answer")
        self.assertEqual("expired", again.report()["state"])
        again.observe(self.answer(optin()))
        self.assertEqual(7, again.decide())


class FailClosedTests(OptInWorld):
    def test_a_stale_revision_is_ignored_and_the_stored_one_stays(self) -> None:
        state = self.make()
        state.observe(self.answer(optin(revision=9, state="revoked")))
        state.observe(self.answer(optin(revision=8)))
        self.assertIsNone(state.decide())
        self.assertEqual(9, json.loads((self.root / OPTIN_NAME).read_text())["revision"], "the stored revision is never lowered")

    def test_the_same_revision_with_other_content_is_ambiguous_until_a_higher_revision(self) -> None:
        state = self.make()
        state.observe(self.answer(optin()))
        state.observe(self.answer(optin(issued_at=NOW + 5)))
        self.assertIsNone(state.decide())
        self.assertEqual({"state": "ambiguous", "revision": 7, "qualified": False}, state.report())
        state.observe(self.answer(optin()))
        self.assertIsNone(state.decide(), "the first content again does not end the ambiguity")
        self.assertEqual("ambiguous", self.make().report()["state"], "the ambiguity is durable")
        self.assertIn("optin-ambiguous", [line["action"] for line in self.audit()])
        state.observe(self.answer(optin(revision=8)))
        self.assertEqual(8, state.decide())

    def test_another_machine_is_refused_audited_and_not_stored(self) -> None:
        state = self.make()
        state.observe(self.answer(optin(machine_id="m-other")))
        self.assertIsNone(state.decide())
        self.assertEqual({"state": "mismatch", "revision": 7, "qualified": False}, state.report())
        self.assertFalse((self.root / OPTIN_NAME).exists())
        self.assertEqual(["optin-mismatch"], [line["action"] for line in self.audit()])
        self.assertIn("machine id", self.audit()[0]["detail"])

    def test_another_key_is_refused_audited_and_not_stored(self) -> None:
        state = self.make()
        state.observe(self.answer(optin()))
        state.observe(self.answer(optin(revision=8, key_fingerprint="sha256:" + "00" * 32)))
        self.assertIsNone(state.decide(), "the latest word names another key: not opted in")
        self.assertEqual("mismatch", state.report()["state"])
        self.assertEqual(7, json.loads((self.root / OPTIN_NAME).read_text())["revision"])
        self.assertIn("key fingerprint", self.audit()[-1]["detail"])

    def test_a_worker_whose_own_key_cannot_be_read_never_matches(self) -> None:
        self.key[0] = None
        state = self.make()
        state.observe(self.answer(optin()))
        self.assertIsNone(state.decide())
        self.assertEqual("mismatch", state.report()["state"])

    def test_an_opt_in_issued_more_than_300_s_ahead_is_not_used(self) -> None:
        state = self.make()
        state.observe(self.answer(optin(issued_at=NOW + ISSUED_AHEAD_SECONDS + 1)))
        self.assertIsNone(state.decide())
        self.assertFalse((self.root / OPTIN_NAME).exists())
        state.observe(self.answer(optin(issued_at=NOW + ISSUED_AHEAD_SECONDS)))
        self.assertEqual(7, state.decide(), "exactly 300 s ahead is still within the bound")

    def test_the_window_expires_after_900_s_without_a_fresh_answer(self) -> None:
        state = self.make()
        state.observe(self.answer(optin()))
        self.mono[0] += OPTIN_VALID_SECONDS
        self.assertIsNone(state.decide())
        self.assertEqual({"state": "expired", "revision": 7, "qualified": False}, state.report())

    def test_an_unreadable_record_is_moved_aside_and_the_worker_is_not_opted_in(self) -> None:
        (self.root / OPTIN_NAME).write_text("{not json")
        state = self.make()
        self.assertIsNone(state.decide())
        self.assertEqual({"state": "ambiguous", "revision": None, "qualified": False}, state.report())
        kept = sorted(self.root.glob(OPTIN_NAME + ".unreadable-*"))
        self.assertEqual(1, len(kept), "kept as evidence, nobody has to remove it")
        self.assertEqual("{not json", kept[0].read_text())
        self.assertFalse((self.root / OPTIN_NAME).exists())
        self.assertEqual(["optin-unreadable"], [line["action"] for line in self.audit()])
        self.assertIn("Admin page", state.unreadable_words() or "")
        state.observe(self.answer(optin(revision=3, issued_at=NOW - 3600)))      # (an old answer is not fresh)
        self.assertIsNone(state.decide())
        self.assertIsNone(read_state(self.root))

    def test_an_unreadable_record_takes_a_fresh_granted_revision_whatever_its_number_and_then_compares_again(self) -> None:
        (self.root / OPTIN_NAME).write_text("\x00\x01")
        state = self.make()
        state.observe(self.answer(optin(revision=2, issued_at=NOW - ISSUED_AHEAD_SECONDS)))      # (within 300 s of this clock: taken, a low number included)
        self.assertEqual(2, state.decide())
        self.assertEqual({"state": "active", "revision": 2, "qualified": False}, state.report())
        self.assertEqual(2, (read_state(self.root) or {})["revision"])
        self.assertIsNone(state.unreadable_words())
        state.observe(self.answer(optin(revision=1)))      # (the stored-revision comparison is back: stale)
        self.assertEqual(2, state.decide())
        self.assertEqual(2, self.make().__class__(self.root, machine_id=lambda: MACHINE, fingerprint=lambda: KEY, wall=lambda: float(NOW)).report()["revision"])

    def test_a_record_that_cannot_be_written_is_not_used(self) -> None:
        state = self.make()
        (self.root / f".{OPTIN_NAME}.{os.getpid()}.tmp").mkdir()      # (the temporary file cannot be made)
        state.observe(self.answer(optin()))
        self.assertIsNone(state.decide())
        self.assertFalse((self.root / OPTIN_NAME).exists())


class KeyFingerprintTests(unittest.TestCase):
    def test_the_fingerprint_is_the_sha256_of_the_spki_der_of_the_machine_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "machine.key"
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)], check=True, capture_output=True)
            pem = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout"], check=True, capture_output=True).stdout.decode()
            der = base64.b64decode("".join(line for line in pem.splitlines() if not line.startswith("-----")))
            self.assertEqual("sha256:" + hashlib.sha256(der).hexdigest(), own_key_fingerprint(key))
            self.assertRegex(own_key_fingerprint(key) or "", r"^sha256:[0-9a-f]{64}$")
            self.assertIsNone(own_key_fingerprint(Path(directory) / "missing.key"))


class LedgerColumnTests(unittest.TestCase):
    def test_a_version_2_ledger_gains_the_opt_in_column(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.sqlite3"
            WorkerLedger(path).migrate()
            with sqlite3.connect(path) as connection:
                connection.execute("ALTER TABLE jobs DROP COLUMN process_group_optin_revision")
                connection.execute("PRAGMA user_version=2")
            WorkerLedger(path).migrate()
            with sqlite3.connect(path) as connection:
                self.assertEqual(3, LEDGER_VERSION)
                self.assertEqual(LEDGER_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
                self.assertIn("process_group_optin_revision", [row[1] for row in connection.execute("PRAGMA table_info(jobs)")])


if __name__ == "__main__":
    unittest.main()
