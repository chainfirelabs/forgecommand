"""FC-37.13f1 (D-148): the review page shows a folder step's write state and offers ``folder.write`` and ``folder.restore``.

* Who: the person the folder belongs to is offered the choices; another person, an administrator, a reader without the review level and a missing viewer are not (and are told why); a local reader of a folder
  with no account gets them.  The page read opens nothing in the folder except the report of a cut-short write, and only for its owner.
* The choices: each carries the digest the pipeline accepts (a restore's is bound to ``write_id``), a stale one is refused, the sentence ``why_not`` is the first that holds.
* The page: a folder's step has no publication commands and the next steps say that approving wrote nothing; a step of an ordinary repository is unchanged.
* Failure: a stopped write is shown in the controller's own words (the real status and body of the pipeline), never "Nothing was done".
Everything runs in a throwaway tree with a real database, real Git and the real pipeline; Node plays the page with a fake DOM.  No port, no network, no model.
"""
from __future__ import annotations

import dataclasses
import json
import shutil
import subprocess
from typing import Any
from unittest import mock

from forgecommand import folder_review
from forgecommand import folder_swap as fs
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentError
from forgecommand.request_flow import RequestFlow
from tests import fast_fixtures
from tests.test_folder_swap import SwapWorld
from tests.test_folder_write_intents import IntentFolderWorld
from tests.test_folder_write_plan import FOLDER
from tests.test_request_pages import FAKE_DOM, TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SUMMARY_KEYS = ("goal", "repository_id", "branch", "risk", "attempt", "attempts_allowed", "base_sha", "candidate_sha", "verified", "files", "files_total", "files_truncated", "lines_available", "lines_added",
                "lines_removed", "checks", "checks_total", "review", "worker_claim", "rollout_mode", "notes", "execution")


class PageMixin:
    """``page(task, who)``: the real ``RequestFlow.review`` for one step, with the request records stood in for (they are not what is tested)."""

    def page(self, task: str, who: str | None = "ana-phone", *, files: int = 2, local: bool = False) -> dict[str, Any]:
        flow = self.service._requests()      # type: ignore[attr-defined]
        summary = {key: None for key in SUMMARY_KEYS}
        summary.update(goal="Change the folder", repository_id=FOLDER, branch=f"agent/{task}/1", risk="LOW", attempt=1, attempts_allowed=3, base_sha="b" * 40, candidate_sha="c" * 40, verified=True,
                       files=[], files_total=files, files_truncated=False, lines_available=False, checks=[], checks_total=0, notes=[])
        title = self.db.query("SELECT objective FROM tasks WHERE task_id=?", (task,))[0][0]      # type: ignore[attr-defined]
        shown = {"task_id": task, "repository_id": FOLDER, "title": title, "state": "ACCEPTED", "state_label": "Done", "approved": True, "can_cancel": False, "waiting": None, "liveness": None,
                 "attempt": 1}
        view = {"request_id": "rq-0123456789abcdef", "text": "Change my folder", "created_at": "2026-11-05T10:00:00+00:00", "age_seconds": 5, "state": "APPROVED", "state_label": "Approved",
                "state_attention": False, "risk": "LOW", "repository_id": FOLDER, "new_project": None, "server_time": "2026-11-05T10:00:05+00:00", "tasks": [shown], "result": None,
                "next_steps": ["Approved. ForgeCommand never pushes or publishes: the approved change stays on its branch until you publish it yourself. The commands are under the step, From a terminal."]}
        record = {"request_id": "rq-0123456789abcdef", "objective_plan_id": "wp-x", "principal_id": "ana-phone", "repository_id": FOLDER}
        principal = self.local if local else self.principals[who] if who else None      # type: ignore[attr-defined]
        viewer = None if principal is None else self.service.viewer(principal)      # type: ignore[attr-defined]
        with mock.patch.object(RequestFlow, "_load_readable", return_value=record), mock.patch.object(RequestFlow, "_sync", side_effect=lambda value: value), \
                mock.patch.object(RequestFlow, "_view", return_value=view), mock.patch.object(RequestFlow, "_summary_for", return_value=summary), \
                mock.patch("forgecommand.work_plans.project_of", return_value=FOLDER):
            return flow.review("rq-0123456789abcdef", service=self.service, viewer=viewer, principal=principal)      # type: ignore[attr-defined]

    def block(self, task: str, who: str | None = "ana-phone", **kwargs: Any) -> dict[str, Any]:
        return self.page(task, who, **kwargs)["tasks"][0]["folder"]

    def keys(self, block: dict[str, Any]) -> list[str]:
        return [choice["intent"] for choice in block["choices"]]

    def cut_short(self, task: str) -> str:
        with mock.patch.object(fs._Run, "execute", side_effect=KeyboardInterrupt):
            try:
                self.write(task)      # type: ignore[attr-defined]
            except KeyboardInterrupt:
                pass
        return str(self.db.query("SELECT write_id FROM folder_writes ORDER BY rowid DESC LIMIT 1")[0][0])      # type: ignore[attr-defined]


class WhoTests(PageMixin, IntentFolderWorld):
    def test_the_owner_is_offered_the_write_and_everyone_else_is_told_why_not(self) -> None:
        task = self.one()
        mine = self.block(task)
        self.assertEqual((True, ["folder.write"], None), (mine["mine"], self.keys(mine), mine["why_not"]))
        self.assertEqual(["Write to my folder"], [choice["label"] for choice in mine["choices"]])
        self.assertEqual(str(self.folder), mine["path"])
        for who in ("bob-phone", "root-phone", None):
            with self.subTest(who=who):
                other = self.block(task, who)
                self.assertEqual((False, []), (other["mine"], other["choices"]))
                self.assertEqual("Only the person this folder belongs to can write to it.", other["why_not"])

    def test_a_reader_without_the_review_level_is_not_offered_it(self) -> None:
        task = self.one()
        with mock.patch.object(type(self.service.viewer(self.principals["ana-phone"])), "can", return_value=False):
            self.assertEqual((False, []), (self.block(task)["mine"], self.block(task)["choices"]))

    def test_a_step_of_an_ordinary_repository_has_no_folder_block(self) -> None:
        task = self.one()
        with mock.patch("forgecommand.folder_import.binding_of", return_value=None):
            self.assertIsNone(self.page(task)["tasks"][0]["folder"])


class LocalReaderTests(PageMixin, SwapWorld):
    def test_a_local_reader_of_a_folder_with_no_account_gets_the_choices(self) -> None:
        self.service.accounts.create("Ana", "operator", actor="test")
        self.principals = {}
        base = self.lay_out({"a.txt": b"old\n"})
        self.plan_of(base, {"a.txt": ("100644", b"new\n")})
        with mock.patch.object(self.service, "_writable_folders", side_effect=lambda: self.folders):
            block = self.block(self.task, local=True)
        self.assertEqual((True, ["folder.write"]), (block["mine"], self.keys(block)))


class StateTests(PageMixin, IntentFolderWorld):
    def test_after_a_write_the_page_says_so_and_offers_only_the_restore_whose_digest_the_pipeline_takes(self) -> None:
        task = self.one()
        before = self.contents()
        write_id = self.written(task)
        block = self.block(task)
        self.assertEqual(("DONE", write_id, False), (block["write"]["state"], block["write"]["write_id"], block["write"]["running"] is True))
        self.assertIn("already written", block["why_not"])
        self.assertEqual(["Put the folder back"], [choice["label"] for choice in block["choices"]])
        restore = block["choices"][0]
        self.assertEqual({"write_id": write_id}, restore["params"])
        outcome = self.service.submit(self.principals["ana-phone"], self.envelope("folder.restore", task, restore["params"], precondition_digest=restore["precondition_digest"]))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(before, self.contents())
        after = self.block(task)
        self.assertEqual(("RESTORE_DONE", ["folder.write"]), (after["write"]["state"], self.keys(after)))      # (not offered a restore again; the write can be made again)
        with self.assertRaises(IntentError):      # the digest read before the restore is stale now
            self.service.submit(self.principals["ana-phone"], self.envelope("folder.restore", task, restore["params"], precondition_digest=restore["precondition_digest"], idempotency_key="again-0001"))

    def test_the_digest_of_a_restore_is_bound_to_the_write(self) -> None:
        task = self.one()
        write_id = self.written(task)
        choice = self.block(task)["choices"][0]
        other = "write-" + "0" * 32
        self.assertNotEqual(choice["precondition_digest"], self.service.precondition("folder.restore", task, {"write_id": other})["precondition_digest"])
        self.assertEqual(write_id, choice["params"]["write_id"])

    def test_not_approved_empty_and_unreadable_and_stopped_and_not_shadow_each_say_why(self) -> None:
        task = self.one()
        self.assertEqual("Only the person this folder belongs to can write to it.", self.block(task, "bob-phone")["why_not"])
        self.assertIn("no files", self.block(task, files=0)["why_not"])
        with mock.patch.object(self.service, "_writable_folders", side_effect=RuntimeError("boom")):
            block = self.block(task)
            self.assertEqual((False, []), (block["mine"], block["choices"]))
        self.emergency_stop()
        stopped = self.block(task)
        self.assertEqual([], stopped["choices"])
        self.assertIn("emergency stop is on", stopped["why_not"])
        self.controller.settings = dataclasses.replace(self.controller.settings, rollout_mode="BRANCH_PUSH")
        self.assertIn("SHADOW", self.block(task)["why_not"])

    def test_a_step_that_was_not_approved_is_not_offered_the_write(self) -> None:
        task = self.one()
        with mock.patch("forgecommand.dependency_state.approval_binding", return_value=None):
            block = self.block(task)
        self.assertEqual(([], "When this step is approved you can write it to this folder. Approving writes nothing."), (block["choices"], block["why_not"]))

    def test_dependencies_not_written_refuse_the_offer_and_an_exception_does_too(self) -> None:
        task = self.one()
        with mock.patch("forgecommand.folder_write.unwritten_dependencies", return_value=[("F0", "it was never written to the folder")]):
            block = self.block(task)
        self.assertEqual([], block["choices"])
        self.assertIn("F0 (it was never written to the folder)", block["why_not"])
        with mock.patch("forgecommand.folder_write.unwritten_dependencies", side_effect=RuntimeError("git")):
            self.assertEqual([], self.block(task)["choices"])

    def test_a_choice_without_a_digest_is_dropped_and_the_page_says_to_refresh(self) -> None:
        task = self.one()
        with mock.patch.object(self.service, "precondition", side_effect=ConductorError("no")):
            block = self.block(task)
        self.assertEqual(([], True), (block["choices"], "Refresh" in block["why_not"]))

    def test_a_folder_step_has_no_publication_commands_and_approving_says_nothing_was_written(self) -> None:
        task = self.one()
        page = self.page(task)
        self.assertIsNone(page["tasks"][0]["publication"])
        said = " ".join(page["next_steps"])
        self.assertNotIn("until you publish it yourself", said)
        self.assertNotIn("From a terminal", said)
        self.assertIn("wrote nothing", said)
        self.assertIn("not written to the folder yet", said)


class UnfinishedTests(PageMixin, IntentFolderWorld):
    def test_a_cut_short_write_shows_its_report_to_its_owner_only_and_offers_the_restore(self) -> None:
        task = self.one()
        write_id = self.cut_short(task)
        block = self.block(task)
        self.assertEqual(("STARTED", False), (block["write"]["state"], block["write"]["running"]))
        self.assertIn("Files (", block["write"]["text"])
        self.assertEqual(["folder.restore"], self.keys(block))
        self.assertIn("did not finish", block["why_not"] or "An earlier write to this folder did not finish")
        with mock.patch.object(fs, "report_write", side_effect=AssertionError("another reader's page must not read the folder")):
            other = self.block(task, "bob-phone")
        self.assertEqual((None, []), (other["write"]["text"], other["choices"]))
        self.assertIs(False, other["write"]["running"])
        outcome = self.service.submit(self.principals["ana-phone"], self.envelope("folder.restore", task, block["choices"][0]["params"], precondition_digest=block["choices"][0]["precondition_digest"]))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertEqual(write_id, block["choices"][0]["params"]["write_id"])

    def test_a_write_running_now_offers_nothing_and_a_report_that_cannot_be_made_gets_a_fixed_sentence(self) -> None:
        task = self.one()
        self.cut_short(task)
        with fs._locked(self.service._folder_copies_root(), FOLDER):
            block = self.block(task)
        self.assertEqual(([], True), (block["choices"], block["write"]["running"]))
        self.assertIn("running now", block["why_not"])
        with mock.patch.object(fs, "report_write", side_effect=RuntimeError("x")):
            self.assertEqual(folder_review.NO_REPORT, self.block(task)["write"]["text"])

    def test_the_folders_unfinished_write_on_another_step_blocks_and_is_restored_there_with_its_own_digest(self) -> None:
        first = self.one()
        write_id = self.cut_short(first)
        second = self.after({"a.txt": ("100644", b"alpha new\n"), "c.txt": ("100644", b"charlie\n"), "b.txt": ("100644", b"bravo\n")}, {"d.txt": ("100644", b"delta\n")})
        block = self.block(second)
        self.assertEqual((write_id, first, "STARTED", False), (block["blocking"]["write_id"], block["blocking"]["task_id"], block["blocking"]["state"], block["blocking"]["running"]))
        self.assertIn("Put it back first", block["why_not"])
        choice = block["choices"][0]
        self.assertEqual(("folder.restore", first, {"write_id": write_id}), (choice["intent"], choice["target"], choice["params"]))
        outcome = self.service.submit(self.principals["ana-phone"], self.envelope("folder.restore", first, choice["params"], precondition_digest=choice["precondition_digest"]))
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertIsNone(self.block(second)["blocking"])


class RepairTests(PageMixin, IntentFolderWorld):
    """FC-37.13f1 repair: what is unfinished in the folder decides the restore; an unknown 'running' is said; the write's effect is true for both routes."""

    def two_steps(self) -> tuple[str, str]:
        first = self.one({"a.txt": ("100644", b"alpha new\n")})
        self.base = self.db.query("SELECT result_commit_sha FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (first,))[0][0]
        self.written(first)
        second = self.after({"a.txt": ("100644", b"alpha new\n"), "b.txt": ("100644", b"bravo\n")}, {"b.txt": ("100644", b"bravo new\n")})
        return first, second

    def test_a_cut_short_write_on_another_step_decides_the_restore_over_this_steps_own_finished_write(self) -> None:
        first, second = self.two_steps()
        write_id = self.cut_short(second)
        block = self.block(first)
        self.assertEqual("DONE", block["write"]["state"])
        self.assertEqual([("folder.restore", second, {"write_id": write_id})], [(c["intent"], c["target"], c["params"]) for c in block["choices"]])
        self.assertTrue(block["choices"][0]["target_title"])

    def test_a_write_running_on_another_step_offers_no_restore_even_with_this_steps_own_finished_write(self) -> None:
        first, second = self.two_steps()
        self.cut_short(second)
        with fs._locked(self.service._folder_copies_root(), FOLDER):
            block = self.block(first)
        self.assertEqual(("DONE", True, []), (block["write"]["state"], block["blocking"]["running"], block["choices"]))
        self.assertIn("running now", block["why_not"])

    def test_with_nothing_unfinished_the_finished_write_is_offered_its_restore(self) -> None:
        first, _second = self.two_steps()
        block = self.block(first)
        self.assertEqual((None, [("folder.restore", first)]), (block["blocking"], [(c["intent"], c["target"]) for c in block["choices"]]))

    def test_an_unknown_running_answer_says_so_and_offers_nothing_for_an_own_write_and_for_another_steps(self) -> None:
        first, second = self.two_steps()
        self.cut_short(second)
        with mock.patch.object(fs, "write_running", return_value=None):
            other = self.block(first)
            with mock.patch.object(fs, "report_write", side_effect=RuntimeError("x")):
                own = self.block(second)
        for block in (other, own):
            self.assertEqual(([], folder_review.UNKNOWN_RUNNING), (block["choices"], block["why_not"]))
            self.assertIn("could not be told", block["why_not"])
            self.assertNotIn("Put it back first", block["why_not"])

    def test_the_write_effect_is_one_text_true_for_both_routes_and_no_effect_overstates_the_hold_up(self) -> None:
        task = self.one()
        offered = self.block(task)["choices"][0]
        self.assertEqual("folder.write", offered["intent"])
        for words in ("without Git", "bundle", "no working file of yours moves", "while it runs"):
            self.assertIn(words, offered["effect"])
        self.assertNotIn("file by file", offered["effect"])
        self.assertFalse(hasattr(folder_review, "FILES_EFFECT") or hasattr(folder_review, "BUNDLE_EFFECT"))
        for effect in (offered["effect"], folder_review.RESTORE_EFFECT, folder_review.REMOVE_EFFECT):
            self.assertNotIn("on this folder", effect)
            self.assertIn("holds up other work while it runs", effect)

    def test_next_steps_promise_a_button_only_when_the_write_is_offered(self) -> None:
        task = self.one()
        offered = self.page(task)["next_steps"]
        self.assertTrue(any("not written to the folder yet" in line for line in offered))
        self.assertIn("Approved. Approving wrote nothing to the folder. ForgeCommand never pushes or publishes.", offered)
        for who in ("bob-phone", None):
            said = " ".join(self.page(task, who)["next_steps"])
            self.assertNotIn("not written to the folder yet", said)
        self.assertIsNone(folder_review.next_step({"task_id": "T", "folder": {"approved": True, "write": None, "choices": []}}))

    def test_a_bundle_already_handed_over_says_it_is_not_merged_and_the_button_removes_it(self) -> None:
        task = self.one()
        self.written(task)
        real = folder_review._newest
        with mock.patch.object(folder_review, "_newest", side_effect=lambda db, task_id: {**dict(real(db, task_id)), "route": "BUNDLE"}):
            block = self.block(task)
        self.assertIn("not merged", block["why_not"])
        self.assertIn("remove the bundle", block["why_not"])


class BundleTests(PageMixin, IntentFolderWorld):
    def test_a_bundle_hand_over_shows_its_recorded_commands_and_branch_and_the_remove_label(self) -> None:
        task = self.one()
        self.written(task)
        detail = json.dumps({"report": "Handed over.", "commands": ["git -C /example fetch x", "git -C /example merge y"], "branch": "forgecommand/example", "left": [], "left_more": 0})
        real = folder_review._newest

        def bundle(db: Any, task_id: str) -> Any:      # (the record as a hand-over would have left it: the route and the event's detail)
            found = dict(real(db, task_id))
            found.update(route="BUNDLE", detail=detail)
            return found

        with mock.patch.object(folder_review, "_newest", side_effect=bundle):
            block = self.block(task)
        self.assertEqual((["git -C /example fetch x", "git -C /example merge y"], "forgecommand/example"), (block["write"]["commands"], block["write"]["branch"]))
        self.assertEqual(["Remove the bundle"], [choice["label"] for choice in block["choices"]])


FAILURE_SCENARIO = FAKE_DOM + r"""
const RID='rq-0123456789abcdef';
(async()=>{
  const out={};
  const input=JSON.parse(process.env.CASE);
  const w=win('/review/'+RID);
  w.ForgeShell={techDetails:(key,rows)=>{const d=doc.createElement('details');d.className='tech';rows.forEach(r=>{const line=doc.createElement('div');line.append(doc.createElement('span'),doc.createElement('strong'));line.children[0].textContent=r[0];line.children[1].textContent=r[1];d.append(line);});return d;}};      /* (FC-31.6f4: no shell, no details; a minimal stand-in draws the ids) */
  const sent=[];let reads=0;
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){sent.push(JSON.parse(options.body));return response(input.status,input.body);}
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'phone',scopes:['read'],actions:['folder.write','folder.restore','task.approve']});
    if(url.indexOf('/review')>0){reads+=1;return response(200,input.page);}
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(80);
  const section=all(ids.tasks,n=>n.className==='panel review-task')[0];
  const folder=section?all(section,n=>/folder-write/.test(n.className))[0]:null;
  out.hasBlock=!!folder;
  out.text=folder?folder.textContent:null;
  out.buttons=folder?buttons(folder).map(b=>b.textContent):[];
  out.techText=section?section.textContent:'';
  if(input.click&&(folder||input.scope==='section')){
    labelled(input.scope==='section'?section:folder,input.click).click();await sleep(80);
    out.sheetTitle=doc.getElementById('sheet-title').textContent;out.sheetFacts=doc.getElementById('sheet-body').textContent;out.sheetIntro=doc.getElementById('sheet-intro').textContent;out.confirmDisabled=doc.getElementById('sheet-confirm').disabled;
    doc.getElementById('sheet-confirm').click();await sleep(120);
    out.sent=sent.map(e=>[e.intent_type,e.target,e.params,e.precondition_digest]);
    out.status=doc.getElementById('action-status').textContent;out.sheetHidden=doc.getElementById('action-sheet').hidden;out.sheetError=doc.getElementById('sheet-error').textContent;out.reads=reads;
  }
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def node(case: Any, scenario: dict[str, Any]) -> dict[str, Any]:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    import os
    done = subprocess.run([binary, "-e", FAILURE_SCENARIO, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120, env={**os.environ, "CASE": json.dumps(scenario)})
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


HELD_SCENARIO = FAKE_DOM + r"""
Node_.prototype.focus=function(){doc.activeElement=this;};
const RID='rq-0123456789abcdef';
(async()=>{
  const input=JSON.parse(process.env.CASE);
  const w=win('/review/'+RID);
  const answers=input.answers.slice();
  const fetchImpl=async(url,options)=>{
    if(options&&options.method==='POST'){const next=answers.shift();return response(next.status,next.body);}
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'phone',scopes:['read'],actions:['folder.write','folder.restore','task.approve']});
    if(url.indexOf('/review')>0)return response(200,input.page);
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(80);
  const block=()=>{const section=all(ids.tasks,n=>n.className==='panel review-task')[0];return {section,folder:all(section,n=>/folder-write/.test(n.className))[0]};};
  const alerts=()=>all(block().folder,n=>n.attrs.role==='alert');
  const act=async()=>{labelled(block().folder,'Write to my folder').click();await sleep(60);ids['sheet-confirm'].click();await sleep(150);};
  const out={};
  await act();
  const first=alerts();
  out.afterRefusal={count:first.length,text:first.map(n=>n.textContent),tag:first.map(n=>n.tag),focused:first.length===1&&doc.activeElement===first[0],status:ids['action-status'].textContent,
    order:block().folder.kids.map(k=>k.tag+':'+k.className).join(','),folderText:block().folder.textContent};
  ids.refresh.click();await sleep(150);
  out.afterReread={text:alerts().map(n=>n.textContent)};
  await act();
  out.afterNextAct={count:alerts().length,status:ids['action-status'].textContent};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def held(case: Any, scenario: dict[str, Any]) -> dict[str, Any]:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    import os
    done = subprocess.run([binary, "-e", HELD_SCENARIO, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120, env={**os.environ, "CASE": json.dumps(scenario)})
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


def page_of(folder: dict[str, Any] | None, **task: Any) -> dict[str, Any]:
    entry = {"task_id": "T-1", "title": "Change my folder", "state": "ACCEPTED", "state_label": "Done", "approved": True, "repository_id": "local/folder-0123456789abcdef", "can_cancel": False, "waiting": None,
             "summary": None, "choices": [], "publication": None, "stopped": None, "folder": folder}
    entry.update(task)
    request = {"request_id": "rq-0123456789abcdef", "text": "Change my folder", "state": "APPROVED", "state_label": "Approved", "state_attention": False, "risk": "LOW", "repository_id": entry["repository_id"], "new_project": None}
    return {"request": request, "result": None, "tasks": [entry], "next_steps": []}


def folder_of(**over: Any) -> dict[str, Any]:
    base = {"path": "/srv/example/ana", "mine": True, "why_not": None, "write": None, "blocking": None, "approved": True,
            "choices": [{"key": "F", "label": "Write to my folder", "effect": "Writes the approved result.", "intent": "folder.write", "action": None, "target": "T-1", "params": {}, "human_only": True,
                         "needs_reason": False, "default_reason": "", "confirm": None, "precondition_digest": "d" * 64}]}
    base.update(over)
    return base


class PageScenarioTests(PageMixin, IntentFolderWorld):
    def test_a_refusal_is_held_in_the_steps_block_with_focus_survives_a_reread_and_the_next_act_clears_it(self) -> None:      # FC-37.13f3c
        words = "The folder is not as it was when the work started, so the result was not written. Nothing was written to the folder."
        refused = {"status": 422, "body": {"outcome": "FAILED", "error": {"message": words}}}
        done = {"status": 200, "body": {"outcome": "SUCCEEDED", "result": {}}}
        seen = held(self, {"page": page_of(folder_of()), "answers": [refused, done]})
        first = seen["afterRefusal"]
        self.assertEqual(([words], ["p"], 1), (first["text"], first["tag"], first["count"]))
        self.assertTrue(first["focused"])
        self.assertEqual(words, first["status"])      # (still said at the top of the page as well)
        kinds = first["order"].split(",")
        self.assertLess(kinds.index("p:"), [i for i, k in enumerate(kinds) if k == "p:warning"][0])      # (under the state sentence)
        self.assertEqual([words], seen["afterReread"]["text"])
        self.assertEqual(0, seen["afterNextAct"]["count"])
        self.assertIn("The write finished", seen["afterNextAct"]["status"])

    def test_the_block_shows_the_folder_the_state_and_a_button_that_sends_the_digest_it_was_given(self) -> None:
        seen = node(self, {"page": page_of(folder_of()), "status": 200, "body": {"outcome": "SUCCEEDED", "result": {}}, "click": "Write to my folder"})
        self.assertTrue(seen["hasBlock"])
        self.assertIn("/srv/example/ana", seen["text"])
        self.assertIn("Nothing has been written to this folder for this step.", seen["text"])
        self.assertEqual(["Write to my folder"], seen["buttons"])
        self.assertEqual([["folder.write", "T-1", {}, "d" * 64]], seen["sent"])
        self.assertIn("Write to my folder", seen["sheetTitle"])
        self.assertIn("The write finished", seen["status"])
        self.assertEqual(2, seen["reads"])

    def test_a_bundle_shows_its_commands_for_the_person_to_run_and_a_plain_step_has_no_block(self) -> None:
        write = {"write_id": "write-" + "a" * 32, "route": "BUNDLE", "state": "DONE", "at": "2026-11-05T10:00:00Z", "running": None, "text": "Handed over.", "text_cut": False, "left": [], "left_more": 0,
                 "commands": ["git -C /example fetch x"], "branch": "forgecommand/example", "candidate_sha": "c" * 40}
        seen = node(self, {"page": page_of(folder_of(write=write, choices=[])), "status": 200, "body": {}})
        self.assertIn("git -C /example fetch x", seen["text"])
        self.assertIn("this page does not run them", seen["text"])
        self.assertIn("forgecommand/example", seen["text"])
        self.assertIn(write["write_id"], seen["techText"])
        plain = node(self, {"page": page_of(None), "status": 200, "body": {}})
        self.assertFalse(plain["hasBlock"])

    def test_a_bundles_commands_are_in_the_page_once_and_the_report_loses_nothing_else(self) -> None:      # FC-37.13f3c
        commands = ["cd -- /example", "git fetch .git/forgecommand/x.bundle refs/heads/a:refs/heads/a", "git merge a"]
        report = ("The result was handed over to /example as a Git bundle: one file. Run these in your own terminal:\n" + "\n".join("  " + c for c in commands)
                  + "\nThe fetch makes the branch a. Done here means handed over, not merged: the merge is yours.")
        write = {"write_id": "write-" + "a" * 32, "route": "BUNDLE", "state": "DONE", "at": "t", "running": None, "text": folder_review._without_commands(report, commands), "text_cut": False, "left": [], "left_more": 0,
                 "commands": commands, "branch": "a", "candidate_sha": "c" * 40}
        seen = node(self, {"page": page_of(folder_of(write=write, choices=[])), "status": 200, "body": {}})
        text = seen["text"]
        for command in commands:
            self.assertEqual(1, text.count(command), command)
        for kept in ("The result was handed over to /example as a Git bundle: one file.", "Run these in your own terminal:", "The fetch makes the branch a."):
            self.assertEqual(1, text.count(kept), kept)
        self.assertEqual(1, text.count("Done here means handed over, not merged"))      # (the state line says it; the report no longer repeats it)

    def test_a_restore_on_another_step_names_that_step_and_the_write_in_its_sheet(self) -> None:
        restore = folder_of()["choices"][0] | {"key": "U", "label": "Put the folder back", "intent": "folder.restore", "target": "T-9", "params": {"write_id": "write-" + "b" * 32}, "target_title": "The other step"}
        seen = node(self, {"page": page_of(folder_of(choices=[restore])), "status": 200, "body": {}, "click": "Put the folder back"})
        self.assertIn("The other step", seen["sheetTitle"])
        self.assertNotIn("Change my folder", seen["sheetTitle"])
        self.assertIn("The other step", seen["sheetFacts"])
        self.assertNotIn("Change my folder", seen["sheetFacts"])
        self.assertIn("write-" + "b" * 32, seen["sheetFacts"])

    def test_approving_a_folders_step_says_nothing_was_written_and_another_step_keeps_its_words(self) -> None:
        approve = {"key": "A", "label": "Approve", "effect": "Approves.", "intent": "task.approve", "target": "T-1", "params": {}, "human_only": True, "needs_reason": False, "default_reason": "",
                   "precondition_digest": "e" * 64}
        folder = node(self, {"page": page_of(folder_of(), choices=[approve], state="HUMAN_APPROVAL_REQUIRED"), "status": 200, "body": {"outcome": "SUCCEEDED", "result": {}}, "click": "Approve", "scope": "section"})
        self.assertIn("Nothing was written to your folder yet", folder["status"])
        self.assertNotIn("publishing stays", folder["status"])
        plain = node(self, {"page": page_of(None, choices=[approve], state="HUMAN_APPROVAL_REQUIRED"), "status": 200, "body": {"outcome": "SUCCEEDED", "result": {}}, "click": "Approve", "scope": "section"})
        self.assertIn("publishing stays a manual step", plain["status"])

    def test_a_200_that_did_not_succeed_is_not_said_to_have_done_nothing(self) -> None:
        body = {"outcome": "FAILED", "error": {"message": "The folder changed under the write."}}
        seen = node(self, {"page": page_of(folder_of()), "status": 200, "body": body, "click": "Write to my folder"})
        self.assertEqual("The folder changed under the write.", seen["status"])
        self.assertNotIn("Nothing was done", seen["status"] + seen["sheetError"])
        self.assertEqual(2, seen["reads"])

    def test_a_stopped_or_refused_write_is_said_in_the_controllers_words_from_the_real_status_and_body(self) -> None:
        task = self.one()
        with mock.patch.object(fs, "_fsync_file", side_effect=OSError(5, "disk")):
            stopped = self.write(task)
        self.assertEqual("FAILED", stopped["outcome"])
        self.emergency_stop()
        refused = self.write(task)
        self.assertEqual("FAILED", refused["outcome"])
        for label, outcome in (("stopped", stopped), ("refused", refused)):
            with self.subTest(label):
                words = outcome["error"]["message"]
                seen = node(self, {"page": page_of(folder_of()), "status": 422, "body": outcome, "click": "Write to my folder"})
                self.assertEqual(words, seen["status"])
                self.assertNotIn("Nothing was done", seen["status"] + seen["sheetError"])
                self.assertTrue(seen["sheetHidden"])
                self.assertEqual(2, seen["reads"])
