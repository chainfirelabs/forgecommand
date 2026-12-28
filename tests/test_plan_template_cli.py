"""FC-21.1 (D-059): ``forgecommand plan-template ...`` at the workstation command line, and ``token issue`` for the scope ``job:submit``.

Every change is one intent through the one write door.  ``set`` and ``revoke`` ask y/N at a terminal, show a plan with ``--plan``, apply a plan with ``--confirm DIGEST`` while it still holds, and
without a terminal and without a digest are refused with nothing changed.  The output is plain English (the JSON is what is logged); every command a message recommends is runnable.
"""
from __future__ import annotations

import json
import unittest
from datetime import timedelta

from forgecommand import operator_commands as oc
from forgecommand.render import render, render_error
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_settings_cli import SettingsCliWorld

DIGEST = "ab12cd34" * 8
CHECK = "python3 -m unittest discover -s tests"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class TemplateCliWorld(SettingsCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.tokens.issue(principal_id="example-automation", kind="automation", scopes=["job:submit"], expires_in_seconds=86_400 * 30, actor="test")

    def expires(self, days: int = 30) -> str:
        return (self.clock() + timedelta(days=days)).strftime("%Y-%m-%d")

    def set_args(self, *extra: str, repository: str = REPOSITORY, **over: str) -> tuple[str, ...]:
        values = {"--principal": "example-automation", "--risk-ceiling": "MEDIUM", "--max-tier": "standard", "--max-tasks": "4", "--expires-at": self.expires(),
                  "--description": "Keep the documentation in step."}
        values.update(over)
        flat = [item for pair in values.items() for item in pair]
        return ("plan-template", "set", "--repository", repository, "--write-scope", "docs/**", "--check", CHECK, *flat, *extra)

    def plan(self, *args: str) -> str:
        code, out, err = self.cli(*args, "--plan")
        self.assertEqual(4, code, out + err)
        result = json.loads(out)
        self.assertEqual("PLAN", result["status"], out)
        return result["precondition_digest"]

    def confirmed(self) -> dict:
        args = self.set_args()
        digest = self.plan(*args)
        code, out, err = self.cli(*args, "--confirm", digest)
        self.assertEqual(0, code, out + err)
        return json.loads(out)

    def rows(self) -> list:
        return self.db.query("SELECT * FROM plan_templates ORDER BY template_id,version")


class ReadingTests(TemplateCliWorld):
    def test_a_fresh_install_has_no_templates_and_says_how_to_make_one_with_a_runnable_command(self) -> None:
        code, out, err = self.cli("plan-template", "list", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("No plan templates are confirmed yet", out)
        self.assertIn("no automation principal can submit work", out)
        self.assertIn("What to do next:", out)
        (line,) = [line for line in out.splitlines() if "forgecommand plan-template set" in line]
        self.assertEqual([], oc.placeholder_tokens(line.split(": ", 1)[1]))

    def test_list_and_show_report_where_a_template_stands_and_read_changes_nothing(self) -> None:
        done = self.confirmed()
        before = (len(self.rows()), len(self.db.query("SELECT 1 FROM controller_intents")))
        code, out, _err = self.cli("plan-template", "list")
        (item,) = json.loads(out)["templates"]
        self.assertEqual((done["template_id"], 1, "IN_FORCE", True), (item["template_id"], item["version"], item["standing"], item["principal_has_token"]))
        plain = self.cli("plan-template", "list", json_output=False)[1]
        self.assertIn(f"{done['template_id']} version 1: example-automation in {REPOSITORY}, up to MEDIUM risk", plain)
        self.assertIn("usable", plain)
        code, out, _err = self.cli("plan-template", "show", done["template_id"])
        shown = json.loads(out)["template"]
        self.assertEqual((["docs/**"], [CHECK], "standard", 4), (shown["write_scope"], shown["required_checks"], shown["max_tier"], shown["max_tasks"]))
        text = self.cli("plan-template", "show", done["template_id"], json_output=False)[1]
        for words in ("Up to MEDIUM risk, at most 4 tasks", "It may change only: docs/**", f"`{CHECK}`", "has an active access token with job:submit", "checked again every time", "What to do next:"):
            self.assertIn(words, text)
        self.assertEqual(before, (len(self.rows()), len(self.db.query("SELECT 1 FROM controller_intents"))))

    def test_an_unknown_or_malformed_id_is_refused_with_the_command_that_lists_them(self) -> None:
        for argument, words in (("pt-ffffffffffffffff", "There is no plan template"), ("nope", "is not a template id")):
            code, out, _err = self.cli("plan-template", "show", argument, json_output=False)
            self.assertEqual(1, code)
            self.assertIn(words, out)
            self.assertIn("forgecommand plan-template list", out)


class ChangingTests(TemplateCliWorld):
    def test_plan_shows_the_bounds_and_the_digest_and_changes_nothing(self) -> None:
        code, out, err = self.cli(*self.set_args(), "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        for words in ("Plan: Confirm a plan template for example-automation", "example-automation may then submit work without a person confirming each plan, but only:", f"where: {REPOSITORY}",
                      "up to this risk: MEDIUM", "This is a plan only. Nothing was changed.", "Plan digest:", "What to do next:", "--confirm "):
            self.assertIn(words, out)
        self.assertEqual([], self.rows())
        self.assertEqual([], self.db.query("SELECT 1 FROM controller_intents"))

    def test_a_plan_for_one_task_says_one_task(self) -> None:
        code, out, err = self.cli(*self.set_args(**{"--max-tasks": "1"}), "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertIn("with at most 1 task\n", out)
        self.assertNotIn("1 tasks", out)

    def test_a_plan_is_applied_with_its_digest_and_audited_with_the_spec_digest(self) -> None:
        done = self.confirmed()
        self.assertEqual(("CONFIRMED", 1), (done["status"], done["version"]))
        (row,) = self.rows()
        self.assertRegex(row["confirmed_by"], r"^local:uid:\d+$")
        self.assertIsNone(row["confirmed_by_account"])                                    # the workstation has no account
        (event,) = self.audit("PLAN_TEMPLATE_CONFIRMED")
        self.assertEqual(row["spec_sha256"], json.loads(event["details_json"])["spec_sha256"])

    def test_the_next_version_is_a_new_confirmation_that_shows_what_changed(self) -> None:
        first = self.confirmed()
        args = self.set_args("--template", first["template_id"], **{"--max-tasks": "6"})
        code, out, _err = self.cli(*args, "--plan", json_output=False)
        self.assertIn("Max tasks: 4 -> 6", out)
        self.assertIn(f"Confirm version 2 of plan template {first['template_id']}", out)
        digest = self.plan(*args)
        code, out, err = self.cli(*args, "--confirm", digest)
        self.assertEqual(0, code, out + err)
        self.assertEqual((first["template_id"], 2), (json.loads(out)["template_id"], json.loads(out)["version"]))
        self.assertEqual([1, 2], [row["version"] for row in self.rows()])

    def test_without_a_terminal_and_without_a_digest_nothing_changes(self) -> None:
        code, out, _err = self.cli(*self.set_args(), json_output=False)
        self.assertEqual(1, code)
        self.assertIn("(PLAN_TEMPLATE_NEEDS_TERMINAL)", out)
        self.assertIn("Nothing was changed.", out)
        self.assertIn("--confirm", out)
        self.assertEqual([], self.rows())
        first = self.confirmed()
        code, out, _err = self.cli("plan-template", "revoke", first["template_id"], "--reason", "done", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("PLAN_TEMPLATE_NEEDS_TERMINAL", out)
        self.assertEqual([], self.db.query("SELECT 1 FROM plan_template_events"))

    def test_at_a_terminal_it_asks_and_a_no_changes_nothing(self) -> None:
        code, out, err = self.cli(*self.set_args(), answers=["n"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertIn("up to this risk: MEDIUM", err)
        self.assertEqual(["Make this change? [y/N]"], self.asked)
        self.assertEqual([], self.rows())
        code, out, err = self.cli(*self.set_args(), answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(1, len(self.rows()))

    def test_a_stale_or_malformed_digest_is_refused(self) -> None:
        code, out, _err = self.cli(*self.set_args(), "--confirm", "not-a-digest", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("PLAN_TEMPLATE_BAD_DIGEST", out)
        digest = self.plan(*self.set_args())
        code, out, _err = self.cli(*self.set_args(**{"--max-tasks": "5"}), "--confirm", digest, json_output=False)      # a different command than the plan described
        self.assertEqual(1, code)
        self.assertIn("(PLAN_TEMPLATE_PLAN_STALE)", out)
        self.assertIn("Make a new plan", out)
        self.assertEqual([], self.rows())

    def test_a_digest_goes_stale_when_the_state_it_judged_changes(self) -> None:
        first = self.confirmed()
        args = self.set_args("--template", first["template_id"], **{"--max-tasks": "2"})
        digest = self.plan(*args)
        again = self.set_args("--template", first["template_id"], **{"--max-tasks": "3"})
        self.cli(*again, "--confirm", self.plan(*again))                                  # the template moved to version 2 meanwhile
        code, out, _err = self.cli(*args, "--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("PLAN_TEMPLATE_PLAN_STALE", out)
        self.assertEqual([1, 2], [row["version"] for row in self.rows()])

    def test_refusals_are_plain_and_change_nothing(self) -> None:
        cases = (("--principal", "no-such-principal", "There is no principal called 'no-such-principal'"), ("--max-tier", "godlike", "max_tier must be one of"),
                 ("--max-tasks", "99", "max_tasks must be a whole number from 1 to 32"), ("--expires-at", "2020-01-01", "is not in the future"), ("--expires-at", "next week", "ISO 8601"),
                 ("--description", "-----BEGIN PRIVATE KEY-----", "looks like it holds a secret"))
        for flag, value, words in cases:
            with self.subTest(flag=flag, value=value[:12]):
                code, out, _err = self.cli(*self.set_args(**{flag: value}), "--plan", json_output=False)
                self.assertNotEqual(0, code)
                if words is not None:
                    self.assertIn(words, out)
                self.assertNotIn("PRIVATE KEY", out)
        code, out, _err = self.cli(*self.set_args(repository="not-registered"), "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("'not-registered' is not registered", out)
        code, out, _err = self.cli("plan-template", "set", "--template", "pt-short", *self.set_args()[2:], "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("is not a template id", out)
        self.assertEqual([], self.rows())

    def test_a_check_the_sandbox_cannot_run_is_refused_with_the_fix(self) -> None:
        args = ("plan-template", "set", "--repository", REPOSITORY, "--write-scope", "docs/**", "--check", "python -m py_compile docs/a.py", "--principal", "example-automation",
                "--risk-ceiling", "LOW", "--max-tier", "basic", "--max-tasks", "2", "--expires-at", self.expires(), "--description", "Docs.")
        code, out, _err = self.cli(*args, "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("Write it as `python3 -m py_compile docs/a.py`", out)

    def test_revoke_plans_applies_and_a_second_one_says_nothing_changed(self) -> None:
        template_id = self.confirmed()["template_id"]
        args = ("plan-template", "revoke", template_id, "--reason", "the automation moved")
        code, out, _err = self.cli(*args, "--plan", json_output=False)
        self.assertEqual(4, code)
        self.assertIn("stops being usable at once", out)
        digest = self.plan(*args)
        code, out, err = self.cli(*args, "--confirm", digest)
        self.assertEqual(0, code, out + err)
        self.assertEqual(("REVOKED", 1), (json.loads(out)["status"], json.loads(out)["version"]))
        text = self.cli("plan-template", "show", template_id, json_output=False)[1]
        self.assertIn("revoked: it can no longer be used", text)
        self.assertIn("Revoked", text)
        code, out, _err = self.cli(*args, "--plan", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Nothing would change; nothing was done.", out)
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM plan_template_events")))
        code, out, _err = self.cli("plan-template", "revoke", "pt-ffffffffffffffff", "--reason", "x", "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no plan template", out)

    def test_the_command_run_as_the_launcher_does_prints_plain_english_with_the_json_logged(self) -> None:
        code, out, err = self.cli(*self.set_args(), "--plan", json_output=False)
        self.assertEqual(4, code, out + err)
        self.assertNotIn('"status"', out)
        self.assertNotIn("Result of", out)


class TokenCommandTests(TemplateCliWorld):
    def test_issue_job_submit_to_an_automation_principal_works_and_to_a_person_is_refused(self) -> None:
        code, out, err = self.cli("token", "issue", "--principal", "second-automation", "--kind", "automation", "--scope", "job:submit", "--expires-in", "30d", "--no-qr")
        self.assertEqual(0, code, out + err)
        self.assertEqual(["job:submit"], json.loads(out)["scopes"])
        code, out, _err = self.cli("token", "issue", "--principal", "pat-phone", "--kind", "human", "--scope", "job:submit", "--expires-in", "30d", "--no-qr", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("for an automation principal only", out)
        self.assertIn("Nothing was issued.", out)
        self.assertEqual([], self.db.query("SELECT 1 FROM operator_principals WHERE principal_id='pat-phone'"))
        code, out, _err = self.cli("token", "issue", "--principal", "pat-phone", "--kind", "human", "--preset", "dashboard-actions", "--scope", "job:submit", "--expires-in", "30d", "--no-qr", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("for an automation principal only", out)

    def test_a_scope_cannot_be_granted_to_a_person_afterwards(self) -> None:
        issued = self.tokens.issue(principal_id="pat-phone", kind="human", scopes=["read"], expires_in_seconds=3600, actor="test")
        code, out, _err = self.cli("token", "grant", issued["token_id"], "--scope", "job:submit", "--reason", "try", "--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("for an automation principal only", out)
        self.assertIn("Nothing was granted.", out)


# ============================================================================================================== the words, table-driven
def result(status: str, action: str, **over: object) -> dict:
    base = {"action": action, "template": "pt-0123456789abcdef", "title": f"{action.title()} a plan template", "lines": ["example-automation may then submit work without a person confirming each plan, but only:"],
            "notes": ["Confirming this is the one time a person decides."]}
    if status == "PLAN":
        base["precondition_digest"] = DIGEST
    elif status == "CONFIRMED":
        base.update(template_id="pt-0123456789abcdef", version=1, expires_at="2026-12-01T00:00:00+00:00", message="Plan template pt-0123456789abcdef version 1 is confirmed for example-automation.")
    elif status == "REVOKED":
        base.update(template_id="pt-0123456789abcdef", version=1, message="Template pt-0123456789abcdef (version 1) was revoked.")
    elif status == "UNCHANGED":
        base = {"action": action, "template": "pt-0123456789abcdef", "notes": ["Template pt-0123456789abcdef is already revoked."], "lines": []}
    elif status == "DECLINED":
        base = {"message": "You did not answer yes, so nothing was changed."}
    return {"status": status, **base, **over}


ITEM = {"template_id": "pt-0123456789abcdef", "version": 2, "principal_id": "example-automation", "target_kind": "group", "target_id": "example-group", "members": ["example-one", "example-two"],
        "risk_ceiling": "LOW", "write_scope": ["docs/**"], "required_checks": [CHECK], "max_tier": "basic", "max_tasks": 3, "expires_at": "2026-12-01T00:00:00+00:00",
        "description": "Docs.", "confirmed_at": "2026-10-19T09:00:00+00:00", "confirmed_by": "local:uid:1000", "spec_sha256": DIGEST, "principal_has_token": False,
        "history": [{"version": 1}, {"version": 2}], "revocations": []}


def next_steps(text: str) -> list[str]:
    return [line.split(". ", 1)[1] for line in text.split("What to do next:", 1)[1].splitlines() if line.strip()[:2].rstrip(".").isdigit()]


class RenderTableTests(unittest.TestCase):
    def assert_plain(self, command: tuple[str, ...], value: dict, expected: tuple[str, ...] = ()) -> str:
        text = render(command, value)
        self.assertNotIn("Result of", text)                                  # never the generic field dump
        self.assertNotIn("{", text)
        self.assertIn("What to do next:", text, text)
        self.assertNotIn("Nothing needs your attention.", text)
        for line in next_steps(text):
            self.assertEqual([], oc.placeholder_tokens(line), line)
        for words in expected:
            self.assertIn(words, text)
        return text

    def test_every_changing_command_and_outcome_is_plain_english_with_next_steps(self) -> None:
        for action, statuses in (("set", ("PLAN", "CONFIRMED", "DECLINED")), ("revoke", ("PLAN", "REVOKED", "UNCHANGED", "DECLINED"))):
            for status in statuses:
                expected = {"PLAN": ("This is a plan only. Nothing was changed.", f"Plan digest: {DIGEST}", f"--confirm {DIGEST}"), "CONFIRMED": ("is confirmed for example-automation",),
                            "REVOKED": ("was revoked", "next submission under it is refused"), "UNCHANGED": ("Nothing would change; nothing was done.",),
                            "DECLINED": ("Nothing was changed: you did not answer yes.",)}[status]
                with self.subTest(action=action, status=status):
                    self.assert_plain(("plan-template", action), result(status, action), expected)

    def test_a_plan_names_the_digest_in_full_and_the_apply_command_has_no_placeholder(self) -> None:
        text = render(("plan-template", "set"), result("PLAN", "set"))
        (apply,) = [line for line in next_steps(text) if "--confirm" in line]
        self.assertIn(DIGEST, apply)

    def test_list_and_show_in_every_standing(self) -> None:
        for standing in ("IN_FORCE", "REVOKED", "SUPERSEDED", "EXPIRED", "CONFIRMER_LOST", "MEMBERS_CHANGED", "UNREADABLE"):
            with self.subTest(standing=standing):
                item = {**ITEM, "standing": standing}
                listed = self.assert_plain(("plan-template", "list"), {"templates": [item]}, ("1 plan template", "example-automation in the group example-group", "up to LOW risk"))
                self.assertNotIn("not usable: not usable", listed)
                shown = self.assert_plain(("plan-template", "show"), {"template": item}, ("Plan template pt-0123456789abcdef, version 2", "Up to LOW risk, at most 3 tasks", "example-one, example-two",
                                                                                               "Versions: 1, 2", "no active access token with job:submit"))
                if standing == "REVOKED":
                    self.assertNotIn("Stop it at once", shown)
                else:
                    self.assertIn("Stop it at once", shown)
        self.assert_plain(("plan-template", "list"), {"templates": []}, ("No plan templates are confirmed yet",))
        many = {"templates": [{**ITEM, "standing": "IN_FORCE", "template_id": f"pt-{n:016x}"} for n in range(40)]}
        self.assertIn("and 10 more; full list in the log", render(("plan-template", "list"), many))

    def test_one_task_is_singular_in_show(self) -> None:
        text = render(("plan-template", "show"), {"template": {**ITEM, "standing": "IN_FORCE", "max_tasks": 1}})
        self.assertIn("at most 1 task,", text)
        self.assertNotIn("1 tasks", text)

    def test_list_and_show_give_times_in_words_not_raw_iso(self) -> None:
        item = {**ITEM, "standing": "REVOKED", "revocations": [{"occurred_at": "2026-11-02T10:30:00+00:00", "actor": "local:uid:1000", "reason": "Done."}]}
        listed = render(("plan-template", "list"), {"templates": [item]})
        shown = render(("plan-template", "show"), {"template": item})
        for text in (listed, shown):
            self.assertNotIn("+00:00", text)
            self.assertNotIn("T00:00:00", text)
        self.assertIn("Revoked ", shown)
        self.assertNotIn("T10:30:00", shown)
        self.assertRegex(shown, r"Until \d{4}-\d\d-\d\d \d{1,2}:\d\d [AP]M \w+\. Confirmed \d{4}-\d\d-\d\d \d{1,2}:\d\d [AP]M \w+ by")

    def test_a_template_in_force_without_a_token_says_it_cannot_submit_and_names_the_command(self) -> None:
        for has_token in (False, True):
            item = {**ITEM, "standing": "IN_FORCE", "principal_has_token": has_token}
            for command, value in ((("plan-template", "list"), {"templates": [item]}), (("plan-template", "show"), {"template": item})):
                with self.subTest(has_token=has_token, command=command[1]):
                    text = render(command, value)
                    first = text.splitlines()[1] if command[1] == "list" else text.splitlines()[0]
                    if has_token:
                        self.assertNotIn("cannot submit until", first)
                    else:
                        self.assertIn("usable, but cannot submit until its principal has an active access token", first)
                        self.assertIn("forgecommand token issue", first)
        rooted = render(("plan-template", "list"), {"templates": [{**ITEM, "standing": "IN_FORCE", "principal_has_token": False}]}, root="/srv/example root")
        self.assertIn("forgecommand --root '/srv/example root' token issue", rooted)
        other = render(("plan-template", "list"), {"templates": [{**ITEM, "standing": "REVOKED", "principal_has_token": False}]})
        self.assertNotIn("cannot submit until", other)

    def test_every_error_code_has_its_hint(self) -> None:
        for code in ("NEEDS_TERMINAL", "BAD_DIGEST", "PLAN_STALE", "UNKNOWN", "REFUSED"):
            text = render_error(f"PLAN_TEMPLATE_{code}", "Something plain.")
            self.assertIn("What to do next:", text, code)
            for line in next_steps(text):
                self.assertEqual([], oc.placeholder_tokens(line), line)


if __name__ == "__main__":
    unittest.main()
