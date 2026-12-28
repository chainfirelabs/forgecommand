"""FC-22.6 (D-069): the server side of the Agent Map follow-ups.

* F1: the task node of a "capability unavailable" stop carries ``cause_subject`` (the skill or connection, with its name from the registry as it is now); a removed registry entry gives ``name: null``; a
  hidden task and every other cause carry none; the map's words agree with the stopped-work card.
* F2: ``GET /api/v1/agent-map`` lists ``projects``: the registered projects the reader may read, with or without work in view, capped, with ``projects_truncated``.
* F4: ``task hold``, ``task release-hold``, ``requests direction`` and ``changeset stop`` reach their intents through the real ``forgecommand`` entry point, refuse in plain words, and have help text.
"""
from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from forgecommand import agent_map, stopped_work
from forgecommand.cli import INTERNAL_COMMANDS, OLD_FORMS, build_parser, main
from forgecommand.intents import local_principal
from forgecommand.settings_store import SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests import test_agent_map_acceptance as acceptance
from tests import test_agent_map_route as route
from tests.account_world import SECOND
from tests.group_world import GroupWorld
from tests.intent_world import REPOSITORY
from tests.test_registry_rights import SKILL_MD
from tests.test_cli_surface import undescribed_subcommands
from tests.test_steering import DIRECTION

OWNER = "ac-0123456789abcdef"
GRANT = "dg-cccccccccccccccc"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def skill(digest: str, entry_id: str = "example-skill", name: str = "Example skill") -> dict:
    return {"id": entry_id, "name": name, "version": "", "digest": digest, "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
            "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}


class F1TheUnavailableSkillIsNamed(acceptance.AcceptanceWorld):
    def register(self, *entries: str) -> None:
        """Make the registry hold exactly these skills (by name); a real package is stored for them."""
        skills = SkillStore(self.controller.settings.runtime_dir)
        digest = skills.add_package({"SKILL.md": SKILL_MD})
        store = SettingsStore(self.db, skills=skills)
        entries = [skill(digest, name=name) for name in entries]
        store.change({SKILLS_REGISTRY: list(entries)}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)

    def blocked_for_a_skill(self, task_id: str, capability_type: str = "skill", capability_id: str = "example-skill") -> None:
        self.stop(task_id, "none", state="BLOCKED", attempts=1)
        self.event(task_id, "CAPABILITY_UNAVAILABLE", reason="assigned capability unavailable: " + capability_id, kind="package",
                   capability={"type": capability_type, "id": capability_id, "digest": "a" * 64}, detail="its stored package is missing or damaged")

    def test_the_node_names_the_skill_the_registry_knows_and_the_words_agree_with_the_stopped_work_card(self) -> None:
        self.register("Example skill")
        _request, task_id, _view = self.confirmed()
        self.blocked_for_a_skill(task_id)
        node = self.task_node(self.read_map(), task_id)
        self.assertEqual({"kind": "skill", "id": "example-skill", "name": "Example skill"}, node["cause_subject"])
        self.assertEqual(stopped_work.CAUSE_LABELS[stopped_work.CAPABILITY_UNAVAILABLE], node["cause_label"])
        card = self.describe(task_id)
        self.assertIn(node["cause_subject"]["id"], card["what"])                              # (the card names the same skill the map names)
        self.assertIn("assigned capability unavailable: example-skill", card["what"])
        text = json.dumps(node)
        for forbidden in ("a" * 64, "digest", "package", "path"):
            self.assertNotIn(forbidden, text.replace(node["cause_label"], ""))                 # (never a digest, a path or package content)
        seen = acceptance.page(self, self.read_map(), "boot(ROUTES());await sleep(60);const c=nodeWith('Task: '+%s);down(c,5,5);up(5,5);out.flags=ids['map-panel-flags'].textContent;" % json.dumps(node["label"]))
        self.assertIn("Skill Example skill (example-skill) is unavailable", seen["flags"])    # (the page says what the card says, by the id the card names)

    def test_a_registry_entry_removed_after_the_stop_gives_a_null_name_and_keeps_the_id(self) -> None:
        self.register("Example skill")
        _request, task_id, _view = self.confirmed()
        self.blocked_for_a_skill(task_id)
        self.assertEqual("Example skill", self.task_node(self.read_map(), task_id)["cause_subject"]["name"])
        self.register()
        self.assertEqual({"kind": "skill", "id": "example-skill", "name": None}, self.task_node(self.read_map(), task_id)["cause_subject"])
        self.register("Renamed skill")
        self.assertEqual("Renamed skill", self.task_node(self.read_map(), task_id)["cause_subject"]["name"])      # (the name is the registry's now, not the one at the time of the stop)

    def test_a_tool_connection_is_named_when_the_stop_records_one(self) -> None:
        _request, task_id, _view = self.confirmed()
        self.blocked_for_a_skill(task_id, capability_type="connection")
        self.assertEqual({"kind": "connection", "id": "example-skill", "name": None}, self.task_node(self.read_map(), task_id)["cause_subject"])
        self.assertEqual({"kind": "connection", "id": "tools-one"}, stopped_work.unavailable_subject({"capability_type": "connection", "capability_id": "tools-one"}))
        self.assertEqual({"kind": "skill", "id": "tools-one"}, stopped_work.unavailable_subject({"capability_id": "tools-one"}))
        self.assertIsNone(stopped_work.unavailable_subject({}))

    def grant(self, name: str | None, revoked: bool = False) -> None:
        """A folder grant with example-skill as its id (written as an answered decision would have), with this name."""
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO work_projects(work_project_id,name,owner_id,state,created_at,last_activity_at) VALUES('pj-bbbbbbbbbbbbbbbb','Docs','alice','ACTIVE','2026-10-28T00:00:00+00:00','2026-10-28T00:00:00+00:00')")
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES('dc-aaaaaaaaaaaaaaaa','pj-bbbbbbbbbbbbbbbb','directory_access','pj-bbbbbbbbbbbbbbbb:a','[]','p',0,'2026-10-28T00:00:00+00:00')")
            for state in ("PENDING", "ANSWERED", "APPLIED"):
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES('dc-aaaaaaaaaaaaaaaa',?,?,'alice','2026-10-28T00:00:00+00:00')", (state, "recommended" if state != "PENDING" else None))
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,name) VALUES(?,'pj-bbbbbbbbbbbbbbbb','/data/x','/data','dc-aaaaaaaaaaaaaaaa','alice','2026-10-28T00:00:00+00:00',?)", (GRANT, name))
            if revoked:
                connection.execute("UPDATE project_path_grants SET revoked_at='2026-10-29T00:00:00+00:00',revoked_by='alice',revoke_reason='' WHERE grant_id=?", (GRANT,))

    def folder_subject(self) -> dict:
        _request, task_id, _view = self.confirmed()
        self.blocked_for_a_skill(task_id, capability_type="directory_grant", capability_id=GRANT)
        return self.task_node(self.read_map(), task_id)["cause_subject"]

    def test_a_shared_folder_that_could_not_be_provided_is_a_folder_subject_with_no_name_when_the_grant_has_none(self) -> None:
        self.register("Example skill")                                                         # (a skill with the same id would be found if the folder were looked up as one)
        self.assertEqual({"kind": "folder", "id": GRANT, "name": None}, self.folder_subject())
        self.assertEqual({"kind": "folder", "id": "grant-one"}, stopped_work.unavailable_subject({"capability_type": "directory_grant", "capability_id": "grant-one", "path": "/data/x"}))

    def test_a_shared_folder_subject_carries_the_name_of_the_grant(self) -> None:
        self.register("Example skill")
        self.grant("Project notes")
        self.assertEqual({"kind": "folder", "id": GRANT, "name": "Project notes"}, self.folder_subject())

    def test_a_shared_folder_name_of_sixty_characters_is_given_whole(self) -> None:      # (the table refuses a longer name, so the cut at 60 is only a bound)
        self.grant("n" * 60)
        self.assertEqual("n" * 60, self.folder_subject()["name"])

    def test_a_revoked_grant_still_gives_its_name(self) -> None:
        self.grant("Project notes", revoked=True)
        self.assertEqual("Project notes", self.folder_subject()["name"])

    def test_no_other_cause_has_a_subject_and_a_task_the_reader_may_not_read_is_a_shape_with_none(self) -> None:
        self.register("Example skill")
        _request, plan_task, _view = self.confirmed()
        self.stop(plan_task, "plan", attempts=1)
        worker_task = self.fresh("C-worker")
        self.stop(worker_task, "worker", attempts=1)
        skill_task = self.fresh("C-skill")
        self.blocked_for_a_skill(skill_task)
        answer = self.read_map(self.history())
        for task_id in (plan_task, worker_task):
            self.assertNotIn("cause_subject", self.task_node(answer, task_id))
        self.assertIn("cause_subject", self.task_node(answer, skill_task))
        reader = acceptance.A8AnUnavailableDependencyIsNamed.hidden_reader(self)
        hidden = self.read_map(self.history(), token=reader)
        text = json.dumps(hidden)
        self.assertNotIn("cause_subject", text)
        self.assertNotIn("example-skill", text)
        self.assertNotIn("Example skill", text)


class F2TheProjectList(route.MapWorld):
    def test_a_project_the_reader_may_read_is_listed_with_no_work_in_view_and_one_they_may_not_is_not(self) -> None:
        nothing = f"?project={REPOSITORY}&filter=completed&since={(datetime.now(UTC) - timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}"
        status, body = self.ask("team-phone", nothing)
        self.assertEqual(200, status)
        self.assertEqual([], [node for node in body["nodes"] if node["kind"] == "task"])      # (no work of the project is in view)
        self.assertEqual([REPOSITORY], body["projects"])                                      # (and it is listed)
        self.assertFalse(body["projects_truncated"])
        self.assertNoRealIds(body, SECOND)                                                    # (the second project is not named, not even among the shapes)
        status, everything = self.ask("team-phone")
        self.assertEqual([REPOSITORY], everything["projects"])
        self.assertNoRealIds(everything, SECOND)

    def test_an_administrator_sees_every_registered_project_sorted_and_a_reader_of_nothing_sees_none(self) -> None:
        status, body = self.ask("alex-phone", f"?project={SECOND}&filter=completed&since={(datetime.now(UTC) - timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}")
        self.assertEqual(200, status)
        registered = sorted(str(row["repository_id"]) for row in self.db.query("SELECT repository_id FROM repositories"))
        self.assertIn(REPOSITORY, registered)
        self.assertEqual(registered, body["projects"])
        self.assertEqual(body["projects"], sorted(body["projects"]))
        status, stray = self.ask("stray-phone")
        self.assertEqual((200, []), (status, stray["projects"]))
        self.assertNoRealIds(stray, REPOSITORY, SECOND)

    def test_the_list_is_capped_and_says_so(self) -> None:
        with patch.object(agent_map, "MAX_PROJECTS", 1):
            status, body = self.ask("alex-phone")
        self.assertEqual(200, status)
        self.assertEqual(1, len(body["projects"]))
        self.assertTrue(body["projects_truncated"])
        self.assertEqual(500, agent_map.MAX_PROJECTS)


class CommandLine(acceptance.AcceptanceWorld):
    def run_main(self, *argv: str, terminal: bool = False, answer: str = "") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}))
            stack.enter_context(patch("forgecommand.qualification_run.interactive_terminal", return_value=terminal))
            stack.enter_context(patch("forgecommand.qualification_run._default_ask", return_value=answer))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            status = main(["--root", str(self.root), *argv])
        return status, out.getvalue(), err.getvalue()

    def test_hold_reaches_its_intent_with_the_mode_and_the_attempt_and_release_ends_it(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        status, out, err = self.run_main("task", "hold", task_id, "--interrupt", "--attempt", self.current(task_id))
        self.assertEqual(0, status, out + err)
        held = [row for row in self.audit("TASK_HELD") if row["task_id"] == task_id]
        self.assertEqual(1, len(held))
        self.assertEqual("INTERRUPT", json.loads(held[0]["details_json"])["mode"])
        status, out, err = self.run_main("task", "release-hold", task_id)
        self.assertEqual(0, status, out + err)
        self.assertEqual(1, len([row for row in self.audit("TASK_HOLD_RELEASED") if row["task_id"] == task_id]))

    def test_a_hold_with_the_default_mode_lets_the_running_step_finish(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        self.assertEqual(0, self.run_main("task", "hold", task_id)[0])
        held = [row for row in self.audit("TASK_HELD") if row["task_id"] == task_id]
        self.assertEqual("FINISH_STEP", json.loads(held[0]["details_json"])["mode"])

    def test_a_stale_attempt_is_refused_in_plain_words_and_nothing_is_held(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        status, out, err = self.run_main("task", "hold", task_id, "--attempt", "att-not-this-one")
        self.assertEqual(1, status)
        envelope = json.loads(out)
        self.assertIn("error", envelope)
        self.assertRegex(envelope["error"]["message"], r"(?i)moved on|no longer|attempt")
        self.assertEqual([], [row for row in self.audit("TASK_HELD") if row["task_id"] == task_id])

    def test_a_principal_that_is_not_a_person_is_refused_in_plain_words(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        self.assertEqual(0, self.run_main("task", "hold", task_id)[0])
        real = local_principal

        def automation(state_dir):
            return dataclasses.replace(real(state_dir), kind="automation")
        with patch("forgecommand.intents.local_principal", automation):
            status, out, _err = self.run_main("task", "release-hold", task_id)
        self.assertEqual(1, status)
        self.assertRegex(json.loads(out)["error"]["message"], r"(?i)person")
        self.assertEqual([], [row for row in self.audit("TASK_HOLD_RELEASED") if row["task_id"] == task_id])

    def test_a_direction_reaches_its_intent_and_an_unknown_request_is_refused_in_plain_words(self) -> None:
        request_id, task_id = self.running_request("Tidy the docs", real=True)
        with patch("forgecommand.request_flow.RequestFlow._spawn", staticmethod(lambda work: work())):
            status, out, err = self.run_main("requests", "direction", request_id, "--text", DIRECTION, "--attempt", self.current(task_id))
        self.assertEqual(0, status, out + err)
        self.assertIn("decision", json.loads(out))
        self.assertEqual(1, len([row for row in self.audit("REQUEST_DIRECTION_ADDED") if json.loads(row["details_json"])["request_id"] == request_id]))
        status, out, _err = self.run_main("requests", "direction", "rq-ffffffffffffffff", "--text", DIRECTION)
        self.assertEqual(1, status)
        self.assertIn("error", json.loads(out))
        status, out, _err = self.run_main("requests", "direction", request_id, "--text", "")
        self.assertEqual(1, status)                                                           # (a direction needs words)


class ChangesetStop(GroupWorld):
    def run_main(self, *argv: str, terminal: bool = False, answer: str | list[str] = "") -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}))
            stack.enter_context(patch("forgecommand.qualification_run.interactive_terminal", return_value=terminal))
            stack.enter_context(patch("forgecommand.qualification_run._default_ask", **({"side_effect": answer} if isinstance(answer, list) else {"return_value": answer})))
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            status = main(["--root", str(self.root), *argv])
        return status, out.getvalue(), err.getvalue()

    def a_set(self) -> str:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone", "Rename the shared field in both services")
            return self.confirm_group("dana-phone", asked)["set_id"]

    def stopped_events(self) -> int:
        return len(self.audit("CHANGESET_STOPPED"))

    def test_plan_lists_the_steps_the_map_dialog_lists_and_changes_nothing(self) -> None:
        set_id = self.a_set()
        status, out, err = self.run_main("changeset", "stop", set_id, "--plan")
        self.assertEqual(4, status, out + err)
        plan = json.loads(out)
        shown = self.service.precondition("changeset.stop", set_id, {})["facts"]
        self.assertEqual([(step["task_id"], step["repository_id"], step["state"]) for step in shown["steps"]], [(step["task_id"], step["repository_id"], step["state"]) for step in plan["steps"]])
        self.assertRegex(plan["precondition_digest"], r"^[0-9a-f]{64}$")
        self.assertIn(f"--confirm {plan['precondition_digest']}", plan["next"])
        self.assertEqual(0, self.stopped_events())

    def test_without_a_terminal_and_without_a_digest_nothing_is_stopped(self) -> None:
        set_id = self.a_set()
        status, out, _err = self.run_main("changeset", "stop", set_id)
        self.assertEqual(1, status)
        self.assertIn("--plan", json.loads(out)["error"]["message"])
        self.assertIn("Nothing was stopped", json.loads(out)["error"]["message"])
        self.assertEqual(0, self.stopped_events())

    def test_confirm_without_a_reason_and_without_a_terminal_is_refused(self) -> None:
        set_id = self.a_set()
        digest = json.loads(self.run_main("changeset", "stop", set_id, "--plan")[1])["precondition_digest"]
        status, out, _err = self.run_main("changeset", "stop", set_id, "--confirm", digest)
        error = json.loads(out)["error"]
        self.assertEqual((1, "CHANGESET_REASON_REQUIRED"), (status, error["code"]))
        self.assertIn('--reason "..."', error["message"])
        self.assertIn("Nothing was stopped", error["message"])
        self.assertEqual(0, self.stopped_events())

    def test_a_terminal_that_gives_no_reason_stops_nothing(self) -> None:
        set_id = self.a_set()
        status, out, _err = self.run_main("changeset", "stop", set_id, terminal=True, answer=["y", ""])
        self.assertEqual(0, status, out)
        self.assertEqual([], json.loads(out)["stopped"])
        self.assertIn("no reason", json.loads(out)["message"])
        self.assertEqual(0, self.stopped_events())

    def test_a_terminal_is_shown_the_steps_and_asked_and_only_yes_stops_them(self) -> None:
        set_id = self.a_set()
        status, out, err = self.run_main("changeset", "stop", set_id, terminal=True, answer="n")
        self.assertEqual(0, status, out)
        self.assertEqual([], json.loads(out)["stopped"])
        self.assertIn("nothing was stopped", json.loads(out)["message"])
        self.assertIn("unfinished steps", err)
        self.assertEqual(0, self.stopped_events())
        status, out, err = self.run_main("changeset", "stop", set_id, terminal=True, answer="y")
        self.assertEqual(0, status, out + err)
        self.assertTrue(json.loads(out)["stopped"])
        self.assertEqual(1, self.stopped_events())

    def test_confirm_stops_exactly_the_planned_steps_and_a_stale_or_malformed_digest_is_refused(self) -> None:
        set_id = self.a_set()
        digest = json.loads(self.run_main("changeset", "stop", set_id, "--plan")[1])["precondition_digest"]
        status, out, _err = self.run_main("changeset", "stop", set_id, "--confirm", "not-a-digest")
        self.assertEqual(1, status)
        self.assertIn("64 letters and digits", json.loads(out)["error"]["message"])
        status, out, _err = self.run_main("changeset", "stop", set_id, "--confirm", "0" * 64, "--reason", "the plan was wrong")
        self.assertEqual(1, status)
        self.assertIn("moved on or ended", json.loads(out)["error"]["message"])
        self.assertEqual(0, self.stopped_events())
        status, out, err = self.run_main("changeset", "stop", set_id, "--confirm", digest, "--reason", "the plan was wrong")
        self.assertEqual(0, status, out + err)
        self.assertEqual(1, self.stopped_events())
        status, out, _err = self.run_main("changeset", "stop", set_id, "--plan")      # (nothing is left to stop)
        self.assertEqual(0, status)
        self.assertIn("nothing to stop", json.loads(out)["message"])

    def test_a_set_that_cannot_be_read_is_not_reported_as_having_nothing_to_stop(self) -> None:
        set_id = self.a_set()
        unreadable = {"set_id": set_id, "state": None, "steps": []}
        with patch("forgecommand.change_sets.ChangeSets.stop_facts", return_value=unreadable):
            status, out, _err = self.run_main("changeset", "stop", set_id, "--plan")
        self.assertEqual(1, status)
        message = json.loads(out)["error"]["message"]
        self.assertIn("could not be read", message)
        self.assertNotIn("nothing to stop", message)
        self.assertEqual(0, self.stopped_events())

    def test_a_set_that_is_not_known_is_refused_in_plain_words(self) -> None:
        status, out, _err = self.run_main("changeset", "stop", "set-ffffffffffffffff", "--plan")
        self.assertEqual(1, status)
        self.assertIn("error", json.loads(out))


class HelpText(unittest.TestCase):
    def test_every_new_command_has_help(self) -> None:
        hidden = {"forgecommand " + " ".join(old) for old in OLD_FORMS if old != ("workers",)}     # FC-37.8a2: only the old forms are hidden from help
        hidden |= {"forgecommand " + name for name in INTERNAL_COMMANDS}   # exactly cli.INTERNAL_COMMANDS (no help= on purpose), as test_cli_surface does
        self.assertEqual(sorted(hidden), sorted(undescribed_subcommands(build_parser())))
        parser = build_parser()
        for argv, words in ((["task", "hold", "--help"], "--interrupt"), (["task", "release-hold", "--help"], "task_id"), (["requests", "direction", "--help"], "--text"),
                            (["changeset", "stop", "--help"], "--confirm")):
            with self.subTest(argv=argv), contextlib.redirect_stdout(io.StringIO()) as shown, self.assertRaises(SystemExit):
                parser.parse_args(argv)
            self.assertIn(words, shown.getvalue())


if __name__ == "__main__":
    unittest.main()
