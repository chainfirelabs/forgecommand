"""R22-ADMIN-TRUTH: Admin page and command line sentences, each held against the code that decides what it claims."""
from __future__ import annotations

import contextlib
import io
import json
import re
import shlex
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import capability_views, cli, intents, policy_cli, project_add, render, repo_register, settings_store, setup_setting, timeline, uploads, writable_folders
from forgecommand.admin_agent_setup import AdminAgentSetupSections
from forgecommand.admin_maintenance import AdminMaintenanceSections
from forgecommand.admin_policies import AdminPolicySections
from forgecommand.ssh_machines import SshMachineError, SshStore
from forgecommand.project_cache import ProjectCache
from tests import fast_fixtures
from tests.composed_pages import page_text
from tests.test_agent_configurations import AgentWorld
from tests.test_cloud_request_pages import run_node


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "src" / "forgecommand" / "templates"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def admin_js() -> str:
    return page_text("admin.js")


class AdminSessionAndCloudWords(unittest.TestCase):
    def test_an_admin_session_says_that_some_changes_ask_again(self) -> None:
        self.assertLessEqual({"settings.import", "adapter.enable"}, intents.STEP_UP_INTENTS)
        page = admin_js()
        self.assertNotIn("you are not asked for them again", page)
        self.assertIn("Some sensitive ones do, such as importing a settings file or turning an adapter on.", page)

    def test_the_new_project_card_says_when_keep_local_is_selected(self) -> None:
        seen = run_node(self, r"""
(async()=>{
  start(route(SESSION(CLOUD({new_projects_default:'local',local_planner:true}))));await sleep(150);
  const look=()=>[!!ids['cloud-choice-cloud'].checked,!!ids['cloud-choice-local'].checked];
  const out={hiddenUnnamed:ids['cloud-choice'].hidden};      /* issue 203: with no project named the choice is not offered */
  await changeRepository('acme/second');out.first=look();
  await changeRepository('');await changeRepository('acme/second');out.changed=look();
  await submitForm();out.post=lastSubmit();out.sent=look();
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual([False, True], seen["first"])      # (R22-WORK-TRUTH: one of the two is always selected)
        self.assertEqual([False, True], seen["changed"])
        self.assertEqual([False, True], seen["sent"])
        self.assertNotIn("allow_cloud", seen["post"]["params"])
        page = admin_js()
        self.assertNotIn("Nothing is pre-selected", page)
        self.assertNotIn("neither choice selected", page)
        self.assertIn('The form shows "Keep this project local" selected from the start.', page)

    def test_the_folders_card_covers_a_workstation_only_entry(self) -> None:
        entry = writable_folders.WritableFolder("/srv/example/drop", None)
        person = SimpleNamespace(is_local=False, account={"account_id": "account-one", "state": "active"})
        workstation = SimpleNamespace(is_local=True, account=None)
        self.assertIsNone(writable_folders.listed_for("/srv/example/drop", [entry], person))
        self.assertEqual(entry, writable_folders.listed_for("/srv/example/drop", [entry], workstation))
        page = admin_js()
        self.assertNotIn("Each folder is for one person.", page)
        self.assertIn("Each folder is set for one account or for the workstation only.", page)


class SettingsCardWords(unittest.TestCase):
    def test_unattended_renewal_does_not_promise_that_it_renews(self) -> None:
        # The refusals themselves are held in test_qf6d2_unattended_activation and test_qf6e2_unattended_trigger.
        on = settings_store.value_words(settings_store.UNATTENDED_RENEWAL, "on")
        self.assertNotIn("renews an expiring model qualification by itself", on)
        self.assertIn("it may leave activating the result to a person", on)
        page = admin_js()
        self.assertNotIn("the controller renews it by itself", page)
        for words in ("no model needs requalifying for another reason", "It tries once for the same expiring qualifications.", "unless every role of every model passes",
                      "the settings changed after it started, the Fleet has assistant endpoints, or activating needs a confirmation at the workstation"):
            self.assertIn(words, page)

    def test_the_project_cache_card_names_who_is_offered_the_cache(self) -> None:
        machine = {"transport": "tls", "kind": "WORKER", "job_id": None, "state": "APPROVED"}
        self.assertTrue(ProjectCache.offers(machine))
        for change in ({"transport": None}, {"transport": "ssh"}, {"state": "PENDING"}, {"job_id": "job-one"}):
            self.assertFalse(ProjectCache.offers({**machine, **change}), change)
        self.assertIn("Only approved worker machines that connect with a machine certificate are offered the cache.", admin_js())

    def test_settings_set_help_names_unattended_renewal(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["settings", "set", "--help"])
        self.assertIn("qualification.unattended_renewal", "".join(out.getvalue().split()))
        parsed = cli.build_parser().parse_args(["settings", "set", settings_store.UNATTENDED_RENEWAL, "on"])
        self.assertEqual("on", settings_store.parse_value(parsed.key, parsed.value))


class AgentSetupCardWords(AgentWorld):
    def text_file(self, text: str) -> str:
        path = Path(self.temp.name) / "instructions.txt"
        path.write_text(text, encoding="utf-8")
        return str(path)

    def too_long_command(self) -> list[str]:
        line = next(line for line in admin_js().splitlines() if line.startswith("const AGENT_TOO_LONG="))
        shown = re.search(r"command line: (forgecommand agent-config register .*?FILE)\b", line)
        self.assertIsNotNone(shown, line)
        return shlex.split(shown.group(1))[1:]

    def test_the_too_long_message_shows_a_command_that_registers_a_new_setup(self) -> None:
        words = self.too_long_command()
        parsed = cli.build_parser().parse_args(words)
        self.assertEqual("ADAPTER", parsed.adapter)
        self.assertIn("ADAPTER is worker, or planner-reviewer for the planner and the reviewer", admin_js())
        for number, adapter in enumerate(("worker", "planner-reviewer")):
            filled = {"ID": f"long-words-{number}", "ADAPTER": adapter, "FILE": self.text_file("Keep changes small.")}
            code, out, err = self.cli(*[filled.get(word, word) for word in words], "--yes")
            self.assertEqual(0, code, out + err)

    def test_skills_and_limits_are_said_to_be_for_workers(self) -> None:
        message = self.error_of("agent-config", "register", "--id", "careful-planner", "--adapter", "planner-reviewer", "--skill", "example-skill", "--yes")
        self.assertIn("`skills` is not a setting the adapter", message)
        page = admin_js()
        self.assertIn("Skills it may use (workers only; names, separated by commas)", page)
        self.assertIn("extra instructions or one model. For a worker it can also allow fewer skills or set lower limits.", page)

    def test_the_why_column_says_agent_setup(self) -> None:
        store = self.store()
        rows = AdminAgentSetupSections._agent_in_effect(store, store.current(), ["example/project"], {"bindings": []})  # noqa: SLF001 - the rows of the What applies now table, without a whole signed-in page
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual("no agent setup is chosen for this work, so it runs as it does without one", row["reason"])


class SkillAndCapacityWords(unittest.TestCase):
    def test_the_skills_card_says_what_the_add_a_skill_button_adds(self) -> None:
        self.assertIn('<button id="add-open" type="button">Add a skill</button>', (TEMPLATES / "skills.html").read_text(encoding="utf-8"))
        self.assertEqual(256 * 1024, uploads.purpose_named("skills.add").limit)
        words = capability_views.SKILL_ADD_WORDS
        self.assertIn("To add a skill that is one SKILL.md file (at most 256 KiB), use \"Add a skill\" on the Skills and Tools page.", words)
        self.assertIn("the whole installation or one project you may edit", words)
        self.assertIn("added from its folder at the workstation command line", words)
        self.assertNotIn("not from this page", words)
        guide = (ROOT / "docs" / "guides" / "skills.md").read_text(encoding="utf-8")
        self.assertNotIn("The dashboard does not add skills", guide)

    def test_no_pools_does_not_mean_only_model_slots_limit_the_work(self) -> None:
        page = admin_js()
        self.assertNotIn("only each model\\'s own slots", page)
        self.assertNotIn("beyond each model\\'s own slots", page)
        self.assertIn("There are no pools. The worker limit, each machine\\'s concurrency and each model server\\'s own slots still limit how much runs at once.", page)
        shown = "\n".join(render._limits_show({"pools": [], "version": 1, "changed_at": "2026-01-01T00:00:00Z", "changed_by": "operator"})[0])  # noqa: SLF001 - the words of `limits show`
        self.assertIn("There are no capacity pools. The worker limit, each machine's concurrency and each model server's own slots still limit how much runs at once.", shown)

    def test_the_page_says_how_model_server_slots_are_changed_and_it_can_change_them(self) -> None:
        for key in ("worker_limit", "inference_slots"):
            self.assertFalse(setup_setting.KEYS[key].terminal_only, key)       # (so the Settings card offers Change for it)
        title = setup_setting.KEYS["inference_slots"].title
        overview = AdminPolicySections.limits_overview(SimpleNamespace(limits_info=None, groups=SimpleNamespace(state=dict), _projects=list, db=None),
                                                      view={"readable": True, "capacity": {"version": 1, "changed_at": "", "changed_by": "", "pools": []}})
        how = overview["read_only"]["how_to_change"]
        self.assertIn(f"Settings card (Projects and cloud tab) under {title}", how["inference_slots"])
        self.assertIn(f"under {setup_setting.KEYS['worker_limit'].title}", how["worker_limit"])
        self.assertIn("forgecommand setup setting inference_slots --set VALUE", how["inference_slots"])
        self.assertIn("keeps that count", how["inference_slots"])
        parsed = cli.build_parser().parse_args(["setup", "setting", "inference_slots", "--set", "2"])
        self.assertEqual("inference_slots", parsed.key)
        page = admin_js()
        self.assertIn("(info.how_to_change||{}).inference_slots", page)
        self.assertNotIn("card('Limits changed elsewhere','set at the workstation')", page)
        source = Path(policy_cli.__file__).read_text(encoding="utf-8")
        self.assertIn('"inference_slots": "Run: forgecommand setup setting inference_slots --set VALUE', source)


class MachineAndMaintenanceWords(unittest.TestCase):
    def test_the_adds_card_does_not_promise_a_notice_for_every_add_that_stops(self) -> None:
        journal = SimpleNamespace(folder="/srv/example/project")
        self.assertIsNone(project_add.Journal._notice(journal, "the registry write failed (OSError); nothing was registered"))  # noqa: SLF001 - an ordinary stop leaves no notice
        self.assertIsNotNone(project_add.Journal._notice(journal, repo_register.FOLDER_CHANGED_AFTER + "the registry write failed"))  # noqa: SLF001
        page = admin_js()
        self.assertNotIn("When one stops before it finishes, a notice appears", page)
        self.assertIn("No project add notices are waiting. Most adds that fail leave none: the person who confirmed the add is told why.", page)
        for words in ("the controller starts and finds an add that was cut off", "an added project missing from its list of projects", "a folder was moved or replaced during an add",
                      "a .git folder that ForgeCommand made could not be removed"):
            self.assertIn(words, page)

    def test_a_refused_or_revoked_ssh_machine_is_not_given_commands_that_are_refused(self) -> None:
        for state in ("REFUSED", "REVOKED"):
            store = SimpleNamespace(identity=lambda _id, state=state: {"state": state, "approval_json": None}, current=lambda _id: SimpleNamespace(version=1, digest="d" * 64),
                                    latest=lambda *_a: None, db=SimpleNamespace(query=lambda *_a: []))
            standing = SshStore.standing(store, "example-machine")
            self.assertFalse(standing["ready"])
            self.assertEqual(1, len(standing["reasons"]), standing["reasons"])
            self.assertIn(f"the machine is {state.lower()}. It cannot be approved, checked or changed again", standing["reasons"][0])
            self.assertIn("add it under a new ID (forgecommand ssh-machine add)", standing["reasons"][0])
            self.assertNotIn("ssh-machine check", standing["reasons"][0])
            with self.assertRaises(SshMachineError) as caught:      # (the refusal the old reason would have led to is unchanged)
                SshStore.change(store, "example-machine", actor="admin", reason="x")
            self.assertIn("Add the machine again under a new ID", str(caught.exception))

    def test_the_group_links_preview_agrees_in_number(self) -> None:
        for count, words, skipped in ((1, "1 project would have its links to the group's repositories marked as the group's own, so it follows its group from now on.", "Link it by hand if needed."),
                                      (2, "2 projects would have their links to their group's repositories marked as the group's own, so they follow their groups from now on.", "Link them by hand if needed.")):
            result = {"totals": {"would_mark": count, "skipped": count}, "projects": [{"work_project_id": f"project-{n}", "mark": ["example/project"]} for n in range(count)]}
            admin = SimpleNamespace(_backfill=lambda result=result, **_k: (result, None))
            shown = AdminMaintenanceSections._p_backfill(admin, "work_projects", {}, None)  # noqa: SLF001 - the preview's words, without a whole controller
            self.assertIn(words, shown["changes"][0])
            self.assertIn(skipped, shown["warnings"][0])


class SettingsEventsAndJobCard(unittest.TestCase):
    def sentence(self, *keys: str, padding: int = 0) -> str:
        details = {"version": 2, "changes": {key: {"was": "x" * padding, "now": "y"} for key in keys}}
        return timeline.describe({"audit_id": 1, "event_type": "CLOUD_SETTINGS_CHANGED", "details_json": json.dumps(details)})["sentence"]

    def test_a_settings_event_names_what_its_record_says_changed(self) -> None:
        models, jobs = settings_store.MODELS_CONNECTIONS, settings_store.JOBS_ASSIGNMENTS
        self.assertEqual("The model connections were changed.", self.sentence(models, padding=settings_store.connections_module.MAX_ENCODED_BYTES))
        self.assertEqual("The job lists were changed.", self.sentence(jobs))
        self.assertEqual("The model connections and the job lists were changed.", self.sentence(models, jobs))
        self.assertEqual("The settings were changed (cloud connections, the air-gapped lock, the new-project default or sign-in with an identity provider).",
                         self.sentence(settings_store.CONNECTIONS, settings_store.LOCK))
        for keys in ((settings_store.SKILLS_REGISTRY,), (models, settings_store.CONNECTIONS), ()):
            self.assertEqual("The settings were changed.", self.sentence(*keys), keys)

    def test_the_slow_job_step_names_the_status_card_by_its_title(self) -> None:
        title = "Jobs and their model lists"
        self.assertIn(f'<span id="jobs-heading" class="card-title">{title}</span>', (TEMPLATES / "status.html").read_text(encoding="utf-8"))
        page = admin_js()
        self.assertNotIn("Jobs panel", page)
        self.assertIn(f"Look at the {title} card on the Status page;", page)


if __name__ == "__main__":
    unittest.main()
