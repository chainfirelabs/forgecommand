"""FC-24 repair cycle 1 (D-073): ``skill adapt`` through the running controller.

A deployment always runs ``serve``, so the work of adapting a skill is asked of the running controller through its control socket (the route ``sign-in oidc test`` and the key operations use): only a
person at this machine may use it, and it has two steps.  ``prepare`` plans the work and returns the plan, the write scope and a digest (nothing is created or started); ``commit`` with that digest starts
exactly that plan, once.  It is refused for the wrong principal, for a digest that is not held or that went stale, and for a plan that could write outside the variant folder.  With no controller running the
command keeps its direct path (``tests.test_skill_variants_adopt.AdaptTests``).  The planner is replaced by a recorder: no model is ever called.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import skill_adapt, work_plans
from forgecommand import settings_store as settings_module
from forgecommand import skill_variants as V
from forgecommand.intents import IntentForbidden, IntentInvalid, IntentService
from forgecommand.service import BackgroundServer, build_control_socket_server, write_control_socket_record
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_skill_variants_adopt import Candidates, KIND, SKILL
from tests.test_skill_cli import SkillWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Recorder:
    """The planner front door as the controller holds it: ``prepare`` returns a prepared plan (or none), ``commit`` starts it."""

    def __init__(self, status: str = "PLANNED") -> None:
        self.prepared, self.committed, self.actors, self.status, self.nothing = [], [], [], status, False

    def prepare(self, prompt, **kwargs):
        self.prepared.append((prompt, kwargs))
        item = SimpleNamespace(name=f"plan-{len(self.prepared)}")
        return SimpleNamespace(prepared=None if self.nothing else item, body={"status": "NEEDS_CLARIFICATION", "questions": ["Which tool?"]}, status="NEEDS_CLARIFICATION")

    def commit(self, item, *, actor):
        self.committed.append(item)
        self.actors.append(actor)
        return SimpleNamespace(status=self.status, body={"status": self.status, "plan_id": "plan-abc", "dispatches": [], "secret_detail": "never forwarded"})


class RouteWorld(Candidates, SkillWorld):
    def setUp(self) -> None:
        super().setUp()
        self.source = self.register()
        store = self.registry()
        store.change({settings_module.SKILL_ASSIGNMENTS: [{"subject": "skill:" + SKILL, "target": f"project:{REPOSITORY}", "effect": "allow"}]}, based_on=store.current().version, actor="test",
                     reason="assign", may_remove_lock=False)
        self.recorder = Recorder()
        self.writes = [V.write_scope(SKILL, KIND)]
        self.view_calls = []
        def view(*args, **kwargs):
            return {"goal": "Adapt the skill", "tasks": [{"title": "Write the variant", "writes": list(self.writes)}], "write_scope": list(self.writes), "dispatch": "Confirming starts one step."}
        patcher = patch.object(work_plans, "plan_view", view)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.controller_service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, run_service_provider=lambda: self.recorder, clock=self.clock)

    def ask(self, action: str, principal=None, **over):
        body = {"action": action, "skill": SKILL, "kind": KIND, "project": REPOSITORY, **over}
        return self.controller_service.skill_adapt(principal or self.local, body)

    def start_listener(self) -> None:
        socket_dir = Path(tempfile.mkdtemp(prefix="fc-sock-"))
        self.addCleanup(shutil.rmtree, socket_dir, True)
        os.chmod(socket_dir, 0o700)
        server = build_control_socket_server(socket_dir / "c.sock", database_path=str(self.db.path), safe_settings={}, intents=self.controller_service, state_dir=Path(self.db.path).parent)
        self.addCleanup(BackgroundServer(server, "test-control-socket").start().stop)
        write_control_socket_record(Path(self.db.path).parent, str(socket_dir / "c.sock"))


class ControllerStepsTests(RouteWorld):
    def test_prepare_returns_the_plan_the_write_scope_and_a_digest_and_creates_nothing(self) -> None:
        answer = self.ask("prepare", note="Keep the headings.")
        self.assertEqual("PLAN", answer["status"])
        self.assertRegex(answer["digest"], r"^[0-9a-f]{64}$")
        self.assertEqual([V.write_scope(SKILL, KIND)], answer["write_scope"])
        self.assertEqual("Adapt the skill", answer["plan"]["goal"])
        (prompt, kwargs), = self.recorder.prepared
        self.assertEqual(V.objective(SKILL, KIND, self.source["digest"]) + " Extra instruction from the person who asked: Keep the headings.", prompt)
        self.assertEqual(([V.write_scope(SKILL, KIND)], REPOSITORY, "MEDIUM", True), (kwargs["scopes"], kwargs["repository"], kwargs["risk"], kwargs["check_gate"]))
        self.assertEqual([], self.recorder.committed)                       # (nothing was started)
        self.assertEqual([], self.variants())

    def test_commit_with_the_digest_starts_exactly_the_held_plan_once(self) -> None:
        held = self.ask("prepare")
        started = self.ask("commit", digest=held["digest"])
        self.assertEqual(("PLANNED", "plan-abc", SKILL, KIND, REPOSITORY), (started["status"], started["plan_id"], started["skill"], started["kind"], started["project"]))
        self.assertEqual(1, len(self.recorder.committed))
        self.assertEqual("plan-1", self.recorder.committed[0].name)
        self.assertEqual([f"local-uid-{os.geteuid()}"], self.recorder.actors, "the new tasks record the socket peer in ledger form")
        self.assertNotIn("secret_detail", started)                         # (only the plan's own named fields are forwarded)
        with self.assertRaisesRegex(IntentInvalid, "No plan is held for that digest"):
            self.ask("commit", digest=held["digest"])                       # (a plan is started once)
        self.assertEqual(1, len(self.recorder.committed))

    def test_a_digest_that_is_not_held_or_names_another_skill_kind_or_project_starts_nothing(self) -> None:
        held = self.ask("prepare")
        with self.assertRaisesRegex(IntentInvalid, "No plan is held for that digest"):
            self.ask("commit", digest="0" * 64)
        with self.assertRaisesRegex(IntentInvalid, "different skill, agent tool or project"):
            self.ask("commit", digest=held["digest"], kind="another-kind")
        self.assertEqual([], self.recorder.committed)
        with self.assertRaisesRegex(IntentInvalid, "No plan is held"):
            self.ask("commit", digest=held["digest"])                       # (a refusal that named the held plan used it up: plan again)

    def test_a_plan_that_went_stale_is_refused_and_starts_nothing(self) -> None:
        store = self.registry()
        held = self.ask("prepare")
        store.change({settings_module.SKILL_ASSIGNMENTS: []}, based_on=store.current().version, actor="test", reason="unassign", may_remove_lock=False)
        with self.assertRaisesRegex(IntentInvalid, "is not allowed for the project.*no longer the one that was shown"):
            self.ask("commit", digest=held["digest"])
        store.change({settings_module.SKILL_ASSIGNMENTS: [{"subject": "skill:" + SKILL, "target": "deployment", "effect": "allow"}]}, based_on=store.current().version, actor="test", reason="assign",
                     may_remove_lock=False)
        held = self.ask("prepare")
        replacement = self.skill_store().add_package({"SKILL.md": "# A newer package\n"})
        for change in ({"status": "disabled"}, {"digest": replacement}, {"status": "enabled"}):
            store.change({settings_module.SKILLS_REGISTRY: [{**item, **change} for item in store.current().skills]}, based_on=store.current().version, actor="test", reason="swap", may_remove_lock=False)
        with self.assertRaisesRegex(IntentInvalid, "no longer the one that was shown"):
            self.ask("commit", digest=held["digest"])
        self.assertEqual([], self.recorder.committed)

    def test_a_plan_that_could_write_outside_the_folder_is_not_held_and_never_started(self) -> None:
        self.writes = [V.write_scope(SKILL, KIND), "docs/**"]
        with self.assertRaisesRegex(IntentInvalid, "write outside skill-variants/adapt-me/omp-acp/ \\(docs/\\*\\*\\)"):
            self.ask("prepare")
        self.writes = [f"{V.folder(SKILL, KIND)}/../../**"]
        with self.assertRaisesRegex(IntentInvalid, "write outside"):
            self.ask("prepare")
        self.assertEqual([], self.recorder.committed)
        # a held plan whose scope is checked again at commit: the held record is what is judged
        self.writes = [V.write_scope(SKILL, KIND)]
        held = self.ask("prepare")
        (entry,) = self.controller_service._adaptation_cache._held.values()
        entry["write_scope"] = ["docs/**"]
        with self.assertRaisesRegex(IntentInvalid, "write outside"):
            self.ask("commit", digest=held["digest"])
        self.assertEqual([], self.recorder.committed)

    def test_a_planner_that_plans_nothing_holds_nothing(self) -> None:
        self.recorder.nothing = True
        answer = self.ask("prepare")
        self.assertEqual(("NOT_PLANNED", ["Which tool?"]), (answer["status"], answer["outcome"]["questions"]))
        self.assertEqual({}, self.controller_service._adaptation_cache._held)

    def test_only_a_person_at_this_machine_may_use_it(self) -> None:
        _token, human_device = self.token_principal("alex-phone", "human", "read", "work:submit")
        _token, robot = self.token_principal("robot", "automation", "read", "work:submit")
        for who in (human_device, robot):
            with self.subTest(who=who.principal_id), self.assertRaisesRegex(IntentForbidden, "Only a person at this machine's own command line"):
                self.ask("prepare", principal=who)
        self.assertEqual([], self.recorder.prepared)                        # (the planner was never asked)
        from forgecommand.intents import local_principal
        self.assertEqual("PLAN", self.ask("prepare", principal=local_principal(self.state_dir, auth_method="socket"))["status"])
        self.assertEqual("PLAN", self.ask("prepare")["status"])

    def test_every_refusal_of_the_request_is_in_plain_words_and_plans_nothing(self) -> None:
        for over, words in (({"skill": "nope"}, "There is no skill called 'nope'"), ({"kind": "unknown-kind"}, "No format adapter is registered"), ({"kind": "BAD KIND"}, "is not a kind of agent tool"),
                            ({"project": "not a repo"}, "is not a repository id"), ({"note": "x" * 201}, "at most 200")):
            with self.subTest(over=over), self.assertRaisesRegex(IntentInvalid, words):
                self.ask("prepare", **over)
        for body, words in (({"action": "go"}, "neither prepare nor commit"), ({"action": "prepare", "extra": 1}, "unsupported field"), ({"action": "prepare", "checks": "x"}, "list of at most"),
                            ({"action": "commit", "digest": "short"}, "64-character digest"), ("text", "set of named values"), ({"action": "prepare", "note": 5}, "note is text")):
            with self.subTest(body=body), self.assertRaisesRegex(IntentInvalid, words):
                self.controller_service.skill_adapt(self.local, body if isinstance(body, str) else {"skill": SKILL, "kind": KIND, "project": REPOSITORY, **body})
        self.assertEqual([], self.recorder.prepared)

    def test_at_most_eight_plans_are_held_and_the_oldest_makes_room(self) -> None:
        digests = [self.ask("prepare")["digest"] for _ in range(skill_adapt.MAX_HELD + 2)]
        self.assertEqual(skill_adapt.MAX_HELD, len(self.controller_service._adaptation_cache._held))
        with self.assertRaisesRegex(IntentInvalid, "No plan is held"):
            self.ask("commit", digest=digests[0])
        self.assertEqual("PLANNED", self.ask("commit", digest=digests[-1])["status"])

    def test_a_held_plan_expires(self) -> None:
        now = [0.0]
        adaptation = skill_adapt.Adaptation(self.db, lambda: self.controller, lambda: self.recorder, clock=lambda: now[0])
        held = adaptation.run({"action": "prepare", "skill": SKILL, "kind": KIND, "project": REPOSITORY}, actor="example-operator")
        now[0] = skill_adapt.HOLD_SECONDS + 1
        with self.assertRaisesRegex(skill_adapt.AdaptRefused, "expired"):
            adaptation.run({"action": "commit", "skill": SKILL, "kind": KIND, "project": REPOSITORY, "digest": held["digest"]}, actor="example-operator")

    def test_the_route_is_served_only_on_the_local_control_socket(self) -> None:
        from forgecommand import routes      # (FC-37.5a3: dispatch reads the route table, and a row for one shape is served only for the boundary it names)
        rows = [row for row in routes.ROUTES if row.method == "POST" and row.pattern == "/api/v1/skills/adapt"]
        self.assertEqual([frozenset({"socket"})], [row.shapes for row in rows])
        source = (Path(skill_adapt.__file__).parent / "service.py").read_text()
        self.assertNotIn("SKILL_ADAPT_PATH and", source)


class CommandThroughTheControllerTests(RouteWorld):
    def adapt(self, *extra: str, **kwargs):
        return self.cli("skill", "adapt", SKILL, "--kind", KIND, "--project", REPOSITORY, *extra, **kwargs)

    def test_plan_prints_the_plan_and_a_digest_and_confirm_starts_exactly_that_plan(self) -> None:
        self.start_listener()
        code, out, err = self.adapt("--plan")
        self.assertEqual(4, code, out + err)
        planned = json.loads(out)
        self.assertEqual(("PLAN", V.write_scope(SKILL, KIND)), (planned["status"], planned["write_scope"][0]))
        self.assertIn("Plan to adapt the skill adapt-me for omp-acp", err)
        self.assertIn("Nothing is a variant until the task is approved", err)
        self.assertEqual([], self.recorder.committed)
        digest = planned["precondition_digest"]
        self.assertIn(f"--confirm {digest}", planned["next"])
        code, out, err = self.adapt("--confirm", digest)
        self.assertEqual(0, code, out + err)
        started = json.loads(out)
        self.assertEqual(("PLANNED", "plan-abc"), (started["status"], started["plan_id"]))
        self.assertIn("forgecommand skill adopt-variant adapt-me --kind omp-acp --task", started["next"][0])
        self.assertEqual(1, len(self.recorder.committed))
        code, out, err = self.adapt("--confirm", digest, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("No plan is held for that digest", out)
        self.assertEqual(1, len(self.recorder.committed))

    def test_in_a_terminal_it_shows_the_plan_and_asks_and_a_no_starts_nothing(self) -> None:
        self.start_listener()
        code, out, err = self.adapt(answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(("PLANNED", ["Start this plan? [y/N]"]), (json.loads(out)["status"], self.asked))
        self.assertEqual(1, len(self.recorder.committed))
        code, out, err = self.adapt(answers=[""], terminal=True)
        self.assertEqual(0, code)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual(1, len(self.recorder.committed))
        self.assertEqual(2, len(self.recorder.prepared))                   # (the second plan was made and held, then never started)

    def test_without_a_terminal_a_digest_or_plan_nothing_is_planned(self) -> None:
        self.start_listener()
        code, out, err = self.adapt(json_output=False)
        self.assertEqual(1, code)
        self.assertIn("a decision for a person at a terminal", out)
        self.assertIn("--plan", out)
        self.assertEqual([], self.recorder.prepared)

    def test_a_plan_that_could_write_outside_the_folder_is_refused_by_the_controller_and_the_command_says_so(self) -> None:
        self.start_listener()
        self.writes = ["docs/**"]
        code, out, err = self.adapt("--plan", json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("write outside skill-variants/adapt-me/omp-acp/", out)
        self.assertEqual([], self.recorder.committed)

    def test_a_stale_digest_is_refused_through_the_command(self) -> None:
        self.start_listener()
        digest = json.loads(self.adapt("--plan")[1])["precondition_digest"]
        store = self.registry()
        store.change({settings_module.SKILL_ASSIGNMENTS: []}, based_on=store.current().version, actor="test", reason="unassign", may_remove_lock=False)
        code, out, err = self.adapt("--confirm", digest, json_output=False)
        self.assertEqual(1, code, out + err)
        self.assertIn("is not allowed for the project", out)               # (the command judges the request first; the controller judges a held plan again: ``test_a_plan_that_went_stale``)
        self.assertEqual([], self.recorder.committed)

    def test_a_bad_digest_is_refused_before_anything_is_asked_of_the_controller(self) -> None:
        self.start_listener()
        code, out, err = self.adapt("--confirm", "nope", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("64 letters and digits", out)
        self.assertEqual([], self.recorder.prepared)

    def test_without_a_running_controller_plan_and_confirm_refuse_in_plain_words(self) -> None:
        code, out, _err = self.adapt("--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("No controller is running, and a plan is held only by a running controller", out)
        code, out, _err = self.adapt("--confirm", "a" * 64, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("a plan is held only by the controller that made it", out)

    def test_the_request_is_refused_by_the_command_before_the_controller_is_asked(self) -> None:
        self.start_listener()
        code, out, _err = self.cli("skill", "adapt", "nope", "--kind", KIND, "--project", REPOSITORY, "--plan", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("There is no skill called 'nope'", out)
        self.assertEqual([], self.recorder.prepared)


if __name__ == "__main__":
    unittest.main()
