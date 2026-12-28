"""ECO-D-236: an administrator withdraws a start request (environment.withdraw) before the controller takes it.

The stored request is removed and audited in one transaction; "already taken" once the controller took it; a plain answer when nothing waits.
The withdraw and the controller's take delete the same exact row, so only one of them can win.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from unittest import mock

from forgecommand import cli, environment_requests
from forgecommand.controller import Controller
from forgecommand.intents import IntentForbidden, IntentInvalid, Principal
from tests import fast_fixtures
from tests.test_px9_environment_draft import SCOPES
from tests.test_px9_environment_confirm import ConfirmWorld

WITHDRAW = "environment.withdraw"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class WithdrawWorld(ConfirmWorld):
    def withdraw(self, execution_id: str, *, principal=None) -> dict:
        return self.send(principal or self.admin, WITHDRAW, execution_id, {"execution_id": execution_id, "reason": "not now"})

    def result(self, answer: dict) -> dict:
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        return answer["result"]


class WithdrawTests(WithdrawWorld):
    def test_withdraw_removes_the_stored_request_and_audits_it(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        self.assertEqual(1, len(self.marks()))
        result = self.result(self.withdraw(execution_id))
        self.assertEqual("WITHDRAWN", result["status"])
        self.assertEqual(environment_requests.WITHDRAWN, result["words"])
        self.assertIn("nothing was started", result["words"])
        self.assertEqual([], self.marks())
        rows = self.audit("ENVIRONMENT_ADVANCE_WITHDRAWN")
        self.assertEqual(1, len(rows))
        self.assertEqual({"execution_id": execution_id, "result": "WITHDRAWN"}, {key: rows[0][key] for key in ("execution_id", "result")})
        self.assertNotIn("not now", json.dumps(rows))
        done, advance = self.perform()
        self.assertEqual(([], 0), (done, advance.call_count), "a withdrawn request is never performed")
        self.assertEqual("WITHDRAWN", environment_requests.request_note(self.controller, execution_id)["state"])

    def test_already_taken_after_the_controller_took_it(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        self.perform()
        result = self.result(self.withdraw(execution_id))
        self.assertEqual("ALREADY_TAKEN", result["status"])
        self.assertIn("already took", result["words"])
        self.assertEqual([], self.audit("ENVIRONMENT_ADVANCE_WITHDRAWN"))

    def test_no_pending_request(self) -> None:
        execution_id = self.queued()
        result = self.result(self.withdraw(execution_id))
        self.assertEqual(("NO_REQUEST", environment_requests.NO_REQUEST), (result["status"], result["words"]))
        self.assertEqual([], self.audit("ENVIRONMENT_ADVANCE_WITHDRAWN"))
        self.advance(execution_id)
        self.result(self.withdraw(execution_id))
        self.assertEqual("NO_REQUEST", self.result(self.withdraw(execution_id))["status"], "a second withdraw finds nothing waiting")

    def test_the_controller_loses_the_race_when_the_withdraw_lands_between_its_read_and_its_take(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        real = self.controller.contract_ledger.environment_execution_status
        answers: list[dict] = []

        def status_then_withdraw(identifier: str) -> dict:
            answers.append(self.result(self.withdraw(execution_id)))
            return real(identifier)

        with mock.patch.object(self.controller.contract_ledger, "environment_execution_status", side_effect=status_then_withdraw):
            done, advance = self.perform()
        self.assertEqual(["WITHDRAWN"], [answer["status"] for answer in answers])
        self.assertEqual(([], 0), (done, advance.call_count))
        self.assertEqual([], self.audit("ENVIRONMENT_ADVANCE_TAKEN"))

    def test_the_withdraw_loses_the_race_when_the_controller_took_it_first(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        answers: list[dict] = []

        def advance_then_withdraw(*_args: object, **_kwargs: object) -> list:
            answers.append(self.result(self.withdraw(execution_id)))
            return []

        with mock.patch.object(self.controller, "environment_advance", side_effect=advance_then_withdraw):
            self.assertEqual([execution_id], self.controller.perform_environment_advance_requests())
        self.assertEqual(["ALREADY_TAKEN"], [answer["status"] for answer in answers])
        self.assertEqual([], self.audit("ENVIRONMENT_ADVANCE_WITHDRAWN"))

    def test_a_non_admin_is_refused_and_the_request_stays(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        for principal in (self.operator, self.reader, self.robot):
            with self.subTest(principal=principal.principal_id), self.assertRaises(IntentForbidden):
                self.withdraw(execution_id, principal=principal)
        self.assertEqual(1, len(self.marks()))
        for method in ("local", "socket"):
            with self.subTest(method=method), self.assertRaises(IntentForbidden):
                self.withdraw(execution_id, principal=Principal("local:uid:1000", "human", frozenset(SCOPES), method, None))
        self.assertEqual(1, len(self.marks()))

    def test_a_malformed_execution_id_is_refused(self) -> None:
        with self.assertRaises(IntentInvalid):
            self.send(self.admin, WITHDRAW, "bad", {"execution_id": "bad", "reason": "r"})

    def test_the_command_line_withdraws(self) -> None:
        execution_id = self.queued()
        self.advance(execution_id)
        out = io.StringIO()
        with mock.patch.object(Controller, "from_root", return_value=self.controller), contextlib.redirect_stdout(out):
            code = cli.main(["--root", str(self.controller_root), "environment", "withdraw", execution_id, "--actor", "an-operator", "--reason", "not now"])
        self.assertEqual(0, code, out.getvalue())
        self.assertEqual("WITHDRAWN", json.loads(out.getvalue())["status"])
        self.assertEqual([], self.marks())
        self.assertEqual(1, len(self.audit("ENVIRONMENT_ADVANCE_WITHDRAWN")))

    def test_the_command_line_records_the_bound_actor_and_keeps_the_typed_name_as_a_label(self) -> None:
        """ECO-D-294 (a): the recorded actor is the local principal that owns the state; --actor is a label only."""
        execution_id = self.queued()
        self.advance(execution_id)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(Controller, "from_root", return_value=self.controller), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.controller_root), "environment", "withdraw", execution_id, "--actor", "a-different-label", "--reason", "not now"])
        self.assertEqual(0, code, out.getvalue() + err.getvalue())
        recorded = f"local-uid-{os.geteuid()}"
        (row,) = self.controller.db.query("SELECT actor FROM audit_events WHERE event_type='ENVIRONMENT_ADVANCE_WITHDRAWN'")
        self.assertEqual(recorded, row["actor"])
        (label,) = self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='OPERATOR_LABEL_RECORDED'")
        self.assertEqual({"actor_label": "a-different-label", "recorded_actor": recorded, "command": "environment", "subcommand": "withdraw"}, json.loads(label["details_json"]))
        withdrawn = json.dumps([dict(item) for item in self.controller.db.query("SELECT * FROM audit_events WHERE event_type='ENVIRONMENT_ADVANCE_WITHDRAWN'")])
        self.assertNotIn("a-different-label", withdrawn)
