"""A repair task that no model server can take because of its capability tier (issues row 69).

The Work page, Status and a failed qualification each say why and give the command that raises the tier.  At a terminal the command names the controller
root and runs as printed.  A page is never sent a path of the controller's machine: it gets the command without ``--root`` and says when to add it.
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import shlex
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgecommand import attention, cli, operator_commands as oc, queries, queue_reason, render, visibility
from forgecommand import dispatch as dispatch_module
from forgecommand import qualification_run as run
from forgecommand.capabilities import CapabilityRequirement, WorkerCapability
from forgecommand.config import Settings
from forgecommand.contracts import TaskBrief
from forgecommand.operator_state import operator_view, refused_ready_tasks
from forgecommand.orchestration import PlanSpec
from forgecommand.setup_endpoint_add_roles import ROOT_NOTE
from tests import fast_fixtures
from tests.test_dispatch_head_of_line import REPO_X, HeadOfLineWorld
from tests.test_docs_eye_status_views import STATUS_VIEWS, run_node
from tests.test_fleet_requalify import RequalifyWorld
from tests.test_qualification_run import ENDPOINT, RunWorld

GUIDE = "/docs#administer-from-the-cli/when-no-model-server-can-take-a-task"
GUIDE_TEXT = "Open the guide: When no model server can take a task"
COMMANDS = ["forgecommand setup setting capability_tier --endpoint model-server-1 --set advanced", "forgecommand task cancel T-FIX"]
TIER_COMMAND = re.compile(r"forgecommand (?:--root \S+ )?setup setting capability_tier --endpoint \S+ --set (?:basic|standard|advanced)")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def as_printed(command: str) -> tuple[int, dict]:
    """Run a printed command with nothing added but ``--json``."""
    words = shlex.split(command)
    assert words[0] == "forgecommand", command
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        status = cli.main([*words[1:], "--json"])
    return status, json.loads(out.getvalue())


class RepairWorld(HeadOfLineWorld):
    """Every model server here has capability tier ``standard``; repair work needs ``advanced``."""

    def setUp(self) -> None:
        super().setUp()
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        for endpoint in body["inference_endpoints"]["endpoints"]:
            endpoint.update(capability_tier="standard", model_roles=["implementation"])
        body["inference_primary_model_roles"] = ["implementation"]
        body["omp_execution"]["transport"] = "herdr-tui"
        path.write_text(json.dumps(body))
        self.controller.settings = replace(Settings.from_root(self.root), worker_limit=1)      # (the file and the running controller agree, so a reload changes only what a command changed)

    def stuck_repair(self) -> str:
        brief = TaskBrief.legacy(task_id="objective-repair", repository_id=REPO_X, objective="repair one test", write_scope=["**"],
                                 checks=["python -m unittest"], created_at="2026-09-18T00:00:00+00:00")
        node = {"node_id": "fix", "task_type": "bounded-repair", "title": "fix", "objective": "Repair the failing test", "dependencies": [],
                "read_scope": ["**"], "write_scope": ["fix/**"], "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation",
                "minimum_context": 32768, "slots": 1, "checks": ["python -m unittest"], "required_inputs": ["brief", "repository_context"],
                "outputs": [{"artifact_id": "fix-candidate", "media_type": "application/vnd.git.commit", "description": "candidate commit"}]}
        spec = PlanSpec.from_object({"schema_version": "1.0", "planner_identity": "test-planner", "brief_digest": brief.digest, "repository_id": REPO_X, "nodes": [node]})
        summary = self.controller.submit_objective(brief, risk_class="LOW", plan_spec=spec)
        task = summary["tasks"][0]
        self.assertEqual("WAITING_CAPABILITY", task["node_status"])
        self.controller.refresh_ready()
        self.tick(self.controller.dispatch_ready)
        self.assertEqual("READY", self.state(task["task_id"]))
        return task["task_id"]

    def command(self, endpoint: str = "local-large") -> str:
        return f"forgecommand --root {shlex.quote(str(self.root.resolve()))} setup setting capability_tier --endpoint {endpoint} --set advanced"

    def page_command(self, endpoint: str = "local-large") -> str:
        return f"forgecommand setup setting capability_tier --endpoint {endpoint} --set advanced"

    def waiting(self, task: str) -> dict:
        with self.controller.db.transaction(immediate=False) as connection:
            return queue_reason.for_task(connection, task, state="READY", settings=self.controller.settings)

    def snapshot(self, reading=None) -> list[dict]:
        service = queries.QueryService(self.controller.db.path, settings_provider=lambda: self.controller.settings)
        return service.project("dashboard", reading=reading)["data"]["active_tasks"]


class WaitingRepairTask(RepairWorld):
    def setUp(self) -> None:
        super().setUp()
        self.task = self.stuck_repair()

    def test_at_a_terminal_every_surface_says_why_and_gives_the_command_for_this_controller(self) -> None:
        words = self.waiting(self.task)["words"]
        self.assertIn("local-large, local-primary and local-small have capability tier standard (this task needs advanced)", words)
        self.assertIn(f"`{self.command()}`", words)
        self.assertLessEqual(len(words), 900)
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = operator_view(connection, settings=self.controller.settings)
            blocked = refused_ready_tasks(connection)
        self.assertIn(self.command(), next(item for item in items if item["subject"] == f"task:{self.task}")["reason"])      # forgecommand status
        self.assertIn(self.command(), blocked[self.task])                                                                  # forgecommand blockers
        self.assertIn(self.command(), dict(attention.list_items(self.controller)[0].facts)["What this means"])

    def test_a_page_gets_the_command_without_a_path_of_the_controllers_machine(self) -> None:
        with oc.suggestion_actor_placeholder():      # the controller enters this for every HTTP request
            waiting = self.waiting(self.task)
            facts = attention.list_items(self.controller)[0].facts
            rows = self.snapshot()
        for text in (waiting["words"], dict(facts)["What this means"], rows[0]["why"]):
            self.assertIn("will not start by waiting: local-large, local-primary and local-small have capability tier standard (this task needs advanced). ", text)
            self.assertIn(f"`{self.page_command()}`", text)
            self.assertNotIn(ROOT_NOTE, text)
            self.assertIn(f'`forgecommand task cancel {self.task} --reason "no model can take it"`', text)
        self.assertNotIn(str(self.root.resolve()), json.dumps([waiting, facts, rows]))
        self.assertTrue(rows[0]["cannot_start"])

    def test_a_reader_who_may_not_read_the_task_is_not_told_why(self) -> None:
        service = queries.QueryService(self.controller.db.path, settings_provider=lambda: self.controller.settings)
        data = visibility.anonymise("dashboard", service.project("dashboard", reading=visibility.NOBODY)["data"], visibility.NOBODY)
        self.assertNotIn("capability_tier", json.dumps(data["active_tasks"]))

    def test_the_pages_are_told_that_these_words_have_a_guide(self) -> None:
        with oc.suggestion_actor_placeholder():
            waiting = self.waiting(self.task)
            item = attention.list_items(self.controller)[0].to_object()
            rows = self.snapshot()
        self.assertEqual([GUIDE, GUIDE, GUIDE], [waiting.get("guide"), item.get("guide"), rows[0].get("guide")])
        service = queries.QueryService(self.controller.db.path, settings_provider=lambda: self.controller.settings)
        hidden = visibility.anonymise("dashboard", service.project("dashboard", reading=visibility.NOBODY)["data"], visibility.NOBODY)
        self.assertNotIn("no-server-for-a-task", json.dumps(hidden))

    def test_the_first_sentence_is_the_words_up_to_the_first_command(self) -> None:
        words = self.waiting(self.task)["words"]
        first = dispatch_module.no_capability_first_sentence(words)
        self.assertTrue(first.startswith("No model here can take this task, so it will not start by waiting: "))
        self.assertTrue(first.endswith("(this task needs advanced)."))
        self.assertNotIn("`", first)
        self.assertTrue(words.startswith(first))
        self.assertEqual("Plain words with no stop", dispatch_module.no_capability_first_sentence("Plain words with no stop"))

    def test_the_request_summary_shows_only_the_first_sentence_and_the_step_keeps_the_rest(self) -> None:
        from forgecommand.request_flow import RequestFlow
        waiting = self.waiting(self.task)
        task = {"task_id": self.task, "title": "fix", "state": "READY", "step": 1, "step_count": 1, "waiting": waiting}
        detail = RequestFlow._headline("WORKING", [task])["detail"]  # noqa: SLF001
        self.assertEqual(dispatch_module.no_capability_first_sentence(waiting["words"]), detail)
        self.assertNotIn("`", detail)
        self.assertIn("task cancel", waiting["words"])
        self.assertEqual(GUIDE, waiting["guide"])
        other = {**task, "waiting": {"code": "NEXT_SCHEDULING_PASS", "words": "Starts on the next pass. Second sentence."}}
        self.assertEqual("Starts on the next pass. Second sentence.", RequestFlow._headline("WORKING", [other])["detail"])  # noqa: SLF001

    def status_text_for_the_task(self) -> str:
        with self.controller.db.transaction(immediate=False) as connection:
            items, _ = operator_view(connection, settings=self.controller.settings)
        mine = [item for item in items if item["subject"] == f"task:{self.task}"]
        result = {"operator": {"state": "NEEDS_OPERATOR_ACTION", "counts": {}, "items": mine}, "controller_version": "1", "rollout_mode": "SHADOW",
                  "database_schema_version": 1, "database_integrity": "ok", "paused": False, "workers_drain": False, "emergency_stop": False,
                  "active_worker_count": 0, "configured_worker_limit": 1, "tasks": {"READY": 1}}
        return render.render(("status",), result)

    def test_status_does_not_end_on_the_cancel_command_or_say_the_words_twice(self) -> None:
        text = self.status_text_for_the_task()
        self.assertEqual(1, text.count("will not start by waiting"), text)
        self.assertNotIn("task cancel", text.rstrip().splitlines()[-1], text)
        self.assertIn("in its line above", text.rstrip().splitlines()[-1], text)

    def test_the_attention_state_does_not_say_ready_above_words_that_say_it_cannot_start(self) -> None:
        item = next(item for item in attention.list_items(self.controller) if item.task == self.task)
        self.assertEqual("ready, but it cannot start", dict(item.facts)["State"])

    def test_the_attention_item_says_the_words_once(self) -> None:
        item = attention.list_items(self.controller)[0].to_object()
        words = self.waiting(self.task)["words"].split("`")[0]
        self.assertEqual(["What this means"], [fact["label"] for fact in item["facts"] if fact["value"].startswith(words)])
        self.assertNotIn("What", [fact["label"] for fact in item["facts"]])
        self.assertEqual(1, "\n".join(render.attention_item_lines(item)).count("will not start by waiting"))

    def test_the_printed_command_runs_as_printed_and_the_task_then_starts(self) -> None:
        command = TIER_COMMAND.search(self.waiting(self.task)["words"]).group(0)
        status, plan = as_printed(command)
        self.assertEqual((4, "PLAN"), (status, plan["status"]), plan)
        status, changed = as_printed(plan["next"][0].split("run: ", 1)[1])
        self.assertEqual((0, "SETTING_CHANGED"), (status, changed["status"]), changed)
        with patch_health(), patch.object(self.controller, "_dispatch_task", side_effect=self.fake_start(occupy=True)), \
                patch.object(self.controller, "pane_runtime_healthy", return_value=True):
            receipts = self.controller.dispatch_ready()      # the cycle itself reads the new tier
        self.assertEqual([self.task], self.started, receipts)


def patch_health():
    return patch("forgecommand.controller.endpoint_healthy", return_value=True)


ACTIVE_PAGE = STATUS_VIEWS.split("(async()=>{")[0] + r"""
(async()=>{
  const why='No model here can take this task. <b>Raise</b> the tier: `forgecommand setup setting capability_tier --endpoint model-server-1 --set advanced`. Or cancel it with `forgecommand task cancel T-FIX`.';
  const guide='/docs#administer-from-the-cli/when-no-model-server-can-take-a-task';
  ACTIVE.splice(0,ACTIVE.length,{task_id:'T-FIX',display_name:'Item FIX',repository_id:'example/one',state:'READY',current_attempt:0,attempt_limit:3,cannot_start:true,why:why,guide:guide},
    {task_id:'T-NEXT',display_name:'Item NEXT',repository_id:'example/one',state:'READY',current_attempt:0,attempt_limit:3},{anonymous:true,state:'READY',updated_at:'t',cannot_start:true,why:'must not show',guide:guide});
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':eventsFor,'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/dashboard':{data:{local_integration:[],publications:[],work_counts:{READY:3},active_tasks:ACTIVE},meta:{collected_at:'t',audit_high_watermark:1}}});
  await sleep(150);
  win.ForgeCards.get('active').set(true);await sleep(80);
  const rows=all(ids.active,n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='td'));
  console.log(JSON.stringify({summary:win.ForgeCards.get('active').summaryNode.textContent,rows:rows.map(r=>r.kids.filter(k=>k.tag==='td').map(c=>c.textContent)),
    labels:rows.map(r=>r.kids.filter(k=>k.tag==='td').map(c=>c.dataset.label||'')),bold:all(ids.active,n=>n.tag==='b').length,
    code:all(ids.active,n=>n.tag==='code').map(n=>n.textContent),guides:all(ids.active,n=>n.tag==='a'&&String(n.getAttribute('href')).startsWith('/docs#')).map(n=>[n.textContent,n.getAttribute('href')])}));process.exit(0);
})();
"""


class StatusPage(unittest.TestCase):
    def test_a_ready_task_that_cannot_start_has_a_line_under_it_saying_why(self) -> None:
        seen = run_node(self, ACTIVE_PAGE)
        self.assertEqual(4, len(seen["rows"]), seen["rows"])
        self.assertEqual(["Why"], seen["labels"][1])
        self.assertIn("--set advanced", seen["rows"][1][0])
        self.assertNotIn("must not show", json.dumps(seen["rows"]))
        self.assertEqual(0, seen["bold"])      # the words are text, never markup
        self.assertIn("3 tasks, none from a request you can open · 1 cannot start", seen["summary"])
        self.assertEqual(COMMANDS, seen["code"])
        self.assertNotIn("`", json.dumps(seen["rows"]))
        self.assertEqual([[GUIDE_TEXT, GUIDE]], seen["guides"])      # one link: none for the other item or the hidden row


    def test_a_row_that_cannot_start_is_not_labelled_ready_to_start(self) -> None:
        seen = run_node(self, ACTIVE_PAGE)
        self.assertEqual("Cannot start yet", seen["rows"][0][2], seen["rows"])      # ECO-D-324: the state cell words from R27-ADMIN-WORDING
        self.assertEqual("Ready to start", seen["rows"][2][2], seen["rows"])      # a ready item that can start keeps the plain label

    def test_a_filtered_view_says_the_reason_once(self) -> None:
        # Today's two filters never hold a ready item, so the row here is given the filtered state to draw the case.
        scenario = ACTIVE_PAGE.replace("state:'READY',current_attempt:0,attempt_limit:3,cannot_start:true", "state:'REWORK',current_attempt:0,attempt_limit:3,cannot_start:true") \
            .replace("win.ForgeCards.get('active').set(true);await sleep(80);",
                     "win.ForgeCards.get('counts').set(true);await sleep(80);linkOf('REWORK').click();await sleep(80);")
        seen = run_node(self, scenario.replace("work_counts:{READY:3}", "work_counts:{REWORK:1}"))
        self.assertEqual(1, json.dumps(seen["rows"]).count("--set advanced"), seen["rows"])
        self.assertEqual(1, len(seen["rows"]), seen["rows"])
        self.assertEqual(["Task", "Repository", "Controller state", "Retry position", "Why"], seen["labels"][0])
        self.assertEqual(COMMANDS, seen["code"])
        self.assertEqual([[GUIDE_TEXT, GUIDE]], seen["guides"])


def server(name: str,*, tier: str = "standard", roles: tuple[str, ...] = ("implementation",), context: int = 65536, max_risk: str = "HIGH") -> WorkerCapability:
    return WorkerCapability(capability_id=f"omp-acp:{name}", runtime_adapter="omp-acp", model_identity="example/model", model_roles=roles, availability="AVAILABLE",
                            dispatchable=True, slot_count=1, context_capacity=context, tool_permissions=("read",), repository_access=("*",), max_risk=max_risk, current_load=0,
                            cost_rank=1, reliability_successes=0, reliability_failures=0, observed_at="2026-09-18T00:00:00+00:00", stale_after="2999-01-01T00:00:00+00:00",
                            evidence={"inference_endpoint_id": name}, capability_tier=tier)


class WhichServerAndWhichSteps(unittest.TestCase):
    requirement = CapabilityRequirement(repository_id=REPO_X, model_role="implementation", required_tools=("read",), minimum_context=32768, risk_class="HIGH",
                                        slots=1, minimum_tier="advanced")

    def words(self, servers: list[WorkerCapability], exclusions: dict[str, tuple[str, ...]], root: str | None = "/srv/example-controller") -> str:
        return dispatch_module.no_capability_words("task-1", self.requirement, servers, {f"omp-acp:{key}": value for key, value in exclusions.items()},
                                                   configured=frozenset(item.evidence["inference_endpoint_id"] for item in servers), root=root)

    def test_the_server_named_is_the_one_the_tier_alone_holds_back(self) -> None:
        words = self.words([server("a-other-role", roles=("answer",)), server("b-small", context=1), server("c-only-tier")],
                           {"a-other-role": ("model_role_mismatch", "tier_below_required"), "b-small": ("context_too_small_or_unknown", "tier_below_required"),
                            "c-only-tier": ("tier_below_required",)})
        self.assertEqual(["c-only-tier"], re.findall(r"capability_tier --endpoint (\S+)", words))
        self.assertNotIn("add-roles", words)      # adding a role to a server below the tier would not let it take the task

    def test_when_the_role_is_missing_too_both_steps_name_the_same_server(self) -> None:
        words = self.words([server("a-other-role", roles=("answer",))], {"a-other-role": ("model_role_mismatch", "tier_below_required")})
        self.assertIn("If a-other-role can do this work, do both of these in order: raise its tier with "
                      "`forgecommand --root /srv/example-controller setup setting capability_tier --endpoint a-other-role --set advanced`, then give it the role "
                      "'implementation' with `forgecommand --root /srv/example-controller setup endpoint add-roles a-other-role --role implementation --plan`. Or cancel it", words)
        self.assertLess(words.index("capability_tier"), words.index("add-roles"))
        self.assertEqual(1, words.count("add-roles"))

    def test_when_the_max_risk_is_too_low_too_both_steps_name_the_same_server(self) -> None:
        words = self.words([server("a-low-risk", max_risk="LOW")], {"a-low-risk": ("tier_below_required", "risk_exceeds_capability")})
        self.assertIn("do both of these in order: raise its tier with ", words)
        self.assertIn(", then raise its max risk with `forgecommand --root /srv/example-controller setup setting max_risk --endpoint a-low-risk --set HIGH`.", words)
        self.assertNotIn("risk or lower", words)

    def test_the_max_risk_step_alone_carries_the_root(self) -> None:
        words = self.words([server("a-low-risk", max_risk="LOW", tier="advanced")], {"a-low-risk": ("risk_exceeds_capability",)})
        self.assertIn("Raise the max risk of a-low-risk: `forgecommand --root /srv/example-controller setup setting max_risk --endpoint a-low-risk --set HIGH`.", words)

    def test_the_role_step_alone_carries_the_root(self) -> None:
        words = self.words([server("a-other-role", roles=("answer",), tier="advanced")], {"a-other-role": ("model_role_mismatch",)})
        self.assertIn("Give a model server the role 'implementation': "
                      "`forgecommand --root /srv/example-controller setup endpoint add-roles a-other-role --role implementation --plan`.", words)

    def test_the_cancel_step_carries_the_root(self) -> None:
        words = self.words([server("a", tier="advanced")], {"a": ("unknown_required_risk",)})
        self.assertIn('Cancel it with `forgecommand --root /srv/example-controller task cancel task-1 --reason "no model can take it"`', words)

    def test_a_root_that_needs_quoting_is_quoted_in_every_standalone_step(self) -> None:
        words = self.words([server("a-low", max_risk="LOW", tier="advanced"), server("b-role", roles=("answer",), tier="advanced")],
                           {"a-low": ("risk_exceeds_capability",), "b-role": ("model_role_mismatch",)}, root="/srv/example root")
        self.assertEqual(3, words.count("forgecommand --root '/srv/example root' "), words)
        self.assertEqual(3, words.count("forgecommand "), words)

    def test_a_page_gets_no_path_in_any_step(self) -> None:
        words = self.words([server("a-low", max_risk="LOW", tier="advanced"), server("b-role", roles=("answer",), tier="advanced")],
                           {"a-low": ("risk_exceeds_capability",), "b-role": ("model_role_mismatch",)}, root=None)
        self.assertNotIn("--root", words)
        self.assertEqual(3, words.count("forgecommand "), words)

    def test_no_tier_command_where_a_higher_tier_would_not_help(self) -> None:
        words = self.words([server("b-small", context=1)], {"b-small": ("context_too_small_or_unknown", "tier_below_required")})
        self.assertNotIn("capability_tier", words)
        self.assertIn("b-small has too small a context for this task (it needs 32768 tokens) and has capability tier standard (this task needs advanced)", words)

    def test_servers_with_the_same_reasons_share_one_clause_and_the_reason_comes_before_the_commands(self) -> None:
        names = ["local-large", "local-primary", "local-small"]
        words = self.words([server(name) for name in names], {name: ("tier_below_required",) for name in names}, root=None)
        self.assertEqual("No model here can take this task, so it will not start by waiting: local-large, local-primary and local-small have capability tier "
                         "standard (this task needs advanced). If local-large can do this work, raise its tier: "
                         "`forgecommand setup setting capability_tier --endpoint local-large --set advanced`. Or cancel it with "
                         '`forgecommand task cancel task-1 --reason "no model can take it"` and ask for that part of the work again.', words)
        self.assertLess(words.index("this task needs advanced"), words.index("`forgecommand"))
        self.assertNotIn(ROOT_NOTE, words)
        self.assertNotIn("other ready tasks", words)

    def test_different_reasons_keep_their_own_clauses_and_every_way_on(self) -> None:
        words = self.words([server("a-one", roles=("answer",), tier="advanced"), server("b-two", roles=("answer",), tier="advanced"),
                            server("c-low", max_risk="LOW", tier="advanced")],
                           {"a-one": ("model_role_mismatch",), "b-two": ("model_role_mismatch",), "c-low": ("risk_exceeds_capability",)}, root=None)
        self.assertEqual("No model here can take this task, so it will not start by waiting: a-one and b-two offer answer, not 'implementation'; "
                         "c-low takes work up to LOW risk, and this task is HIGH. Raise the max risk of c-low: "
                         "`forgecommand setup setting max_risk --endpoint c-low --set HIGH`. Or give a model server the role 'implementation': "
                         "`forgecommand setup endpoint add-roles a-one --role implementation --plan`. Or cancel it with "
                         '`forgecommand task cancel task-1 --reason "no model can take it"` and ask for that part of the work again at LOW risk or lower.', words)

    def test_a_reason_without_the_needed_value_gets_it(self) -> None:
        words = self.words([server("a", context=1, tier="advanced"), server("b", context=1, tier="advanced")],
                           {"a": ("context_too_small_or_unknown",), "b": ("context_too_small_or_unknown",)})
        self.assertIn("a and b have too small a context for this task (it needs 32768 tokens). Cancel it with `forgecommand --root /srv/example-controller task cancel task-1 ", words)
        words = self.words([server("a", tier="advanced")], {"a": ("unknown_required_risk",)})
        self.assertIn("a cannot judge this task's stated risk (HIGH).", words)

    def test_with_no_model_server_the_sentence_still_reads(self) -> None:
        self.assertTrue(self.words([], {}, root=None).startswith(
            "No model here can take this task, so it will not start by waiting: no model server is registered. Cancel it with `forgecommand task cancel task-1 "))

    def test_a_command_too_long_for_the_limit_is_left_out_whole(self) -> None:
        root = "/srv/" + "example-folder/" * 70
        words = self.words([server("a")], {"a": ("tier_below_required",)}, root=root)
        self.assertLessEqual(len(words), 900)
        self.assertEqual(0, words.count("`") % 2, words)
        self.assertNotIn("capability_tier", words)
        self.assertNotIn("task cancel", words)      # no command fits with this root, so none is given, and none is cut

    def test_the_length_limit_never_cuts_a_command(self) -> None:
        root = "/srv/" + "example-folder/" * 8
        names = [f"model-server-with-a-long-name-{index}" for index in range(6)]
        words = self.words([server(name) for name in names], {name: ("tier_below_required",) for name in names}, root=root)
        self.assertLessEqual(len(words), 900)
        self.assertIn(f"`forgecommand --root {root} setup setting capability_tier --endpoint {names[0]} --set advanced`", words)
        self.assertIn(f'`forgecommand --root {root} task cancel task-1 --reason "no model can take it"`', words)
        self.assertEqual(4, words.count("`"), words)
        self.assertTrue(words.endswith("."), words[-60:])


class LongRootFallback(unittest.TestCase):
    """When the length limit leaves a command out of the terminal words, they end with one sentence that says what to do and where the guide is."""
    requirement = WhichServerAndWhichSteps.requirement
    GUIDE_NAME = '"When no model server can take a task"'

    def words(self, root: str | None, port: int | None = None, name: str = "a") -> str:
        servers = [server(name)]
        return dispatch_module.no_capability_words("task-1", self.requirement, servers, {f"omp-acp:{name}": ("tier_below_required",)},
                                                   configured=frozenset(item.evidence["inference_endpoint_id"] for item in servers), root=root, port=port)

    def test_a_root_of_about_300_characters_names_the_guide_with_its_address_and_keeps_the_tier_command(self) -> None:
        root = "/srv/" + "example-folder/" * 20
        words = self.words(root, 8123)
        self.assertLessEqual(len(words), 900)
        self.assertIn(f"`forgecommand --root {root} setup setting capability_tier --endpoint a --set advanced`", words)
        self.assertNotIn("task cancel", words)
        self.assertTrue(words.endswith(
            f"Add --root and this controller's folder to each command. The guide is {self.GUIDE_NAME}: http://127.0.0.1:8123{GUIDE}"), words[-200:])
        self.assertIn("The full commands are too long to show with this controller's folder.", words)

    def test_a_root_of_about_700_characters_gives_no_command_and_still_ends_with_the_sentence(self) -> None:
        root = "/srv/" + "example-folder/" * 47
        words = self.words(root, 8123)
        self.assertLessEqual(len(words), 900)
        self.assertEqual(0, words.count("`"), words)
        self.assertTrue(words.endswith(f"The guide is {self.GUIDE_NAME}: http://127.0.0.1:8123{GUIDE}"), words[-200:])
        self.assertTrue(words.startswith("No model here can take this task, so it will not start by waiting: "))

    def test_with_no_known_port_the_guide_is_named_without_an_address(self) -> None:
        for count in (20, 47):
            words = self.words("/srv/" + "example-folder/" * count, None)
            self.assertLessEqual(len(words), 900)
            self.assertNotIn("127.0.0.1", words)
            self.assertNotIn(GUIDE, words)
            self.assertTrue(words.endswith(f"Add --root and this controller's folder to each command. The guide is {self.GUIDE_NAME}."), words[-200:])

    def test_a_long_server_name_never_pushes_the_words_over_the_limit_or_cuts_the_sentence(self) -> None:
        for count in (20, 47, 60):
            words = self.words("/srv/" + "example-folder/" * count, 8123, name="model-server-" + "x" * 150)
            self.assertLessEqual(len(words), 900)
            self.assertTrue(words.endswith(f"{self.GUIDE_NAME}: http://127.0.0.1:8123{GUIDE}"), words[-200:])
            self.assertEqual(0, words.count("`") % 2)

    def test_no_command_is_cut_whatever_the_root_length(self) -> None:
        for count in range(0, 75, 3):
            root = "/srv/" + "example-folder/" * count
            words = self.words(root, 8123)
            self.assertLessEqual(len(words), 900, count)
            self.assertEqual(0, words.count("`") % 2, count)
            for command in re.findall(r"`([^`]*)`", words):
                self.assertTrue(command.startswith(f"forgecommand --root {root} "), command)
                self.assertTrue(command.endswith(("--set advanced", '"no model can take it"')), command)

    def test_words_with_every_command_unchanged_when_the_commands_fit_or_there_is_no_root(self) -> None:
        short = self.words("/srv/example-folder", 8123)
        self.assertIn("task cancel", short)
        self.assertNotIn("too long", short)
        self.assertNotIn("127.0.0.1", short)
        self.assertEqual(short, self.words("/srv/example-folder", None))
        page = self.words(None, 8123)
        self.assertEqual(page, self.words(None, None))
        self.assertNotIn("too long", page)
        self.assertNotIn("127.0.0.1", page)


class RequalifyJobWords(RequalifyWorld):
    def test_a_requalification_job_asks_for_words_that_name_no_root(self) -> None:
        clock = self.active_expiring_soon()
        self.requalifier(clock=clock).start("local:uid:1000")
        self.assertEqual([False], [request.commands_name_root for request in self.run.requests])


class FailedQualification(RunWorld):
    roles = ["bounded_repair", "implementation"]

    def edit_config(self, body: dict) -> None:
        super().edit_config(body)
        for endpoint in body["inference_endpoints"]["endpoints"]:
            endpoint["capability_tier"] = "standard"

    def command(self) -> str:
        return f"forgecommand --root {shlex.quote(str(self.root.resolve()))} setup setting capability_tier --endpoint {ENDPOINT} --set advanced"

    def test_the_failure_says_why_first_and_gives_the_command_that_runs_as_printed(self) -> None:
        self.import_fleet()
        progress: list[str] = []
        _status, summary = self.run_quick(on_progress=run.terminal_progress(progress.append))
        reason = summary["roles"]["failed"]["bounded_repair"]
        self.assertTrue(reason.startswith("The server's capability tier (standard) is below the advanced tier this role needs"), reason)
        self.assertIn(self.command(), reason)
        line = next(line for line in progress if line.startswith("bounded_repair: failed"))
        self.assertIn("capability tier (standard) is below the advanced tier", line)
        self.assertEqual(0, line.count("`") % 2, line)      # a short line never ends inside a command
        status, plan = as_printed(TIER_COMMAND.search(reason).group(0))
        self.assertEqual((4, "PLAN"), (status, plan["status"]), plan)

    def test_a_run_whose_words_a_page_shows_names_no_root(self) -> None:
        self.import_fleet()
        _status, summary = self.run_quick(request={"commands_name_root": False})
        reason = summary["roles"]["failed"]["bounded_repair"]
        self.assertIn(f"forgecommand setup setting capability_tier --endpoint {ENDPOINT} --set advanced", reason)
        self.assertIn(ROOT_NOTE, reason)
        self.assertNotIn(str(self.root.resolve()), reason)


if __name__ == "__main__":
    unittest.main()
