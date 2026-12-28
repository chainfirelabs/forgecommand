"""FC-M2P2-PX1h-2c: adding a project from the app.  The read ``GET /api/v1/projects/add-plan`` (service level), the admin intent that acknowledges a project-add notice, and the page's wiring.

Temporary roots and folders only; no network, no live controller, no port other than the test listener of ``AdminWorld``.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from forgecommand import project_add as pa
from forgecommand import project_adds
from forgecommand.intents import IntentError, IntentForbidden, IntentRateLimited, Principal
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_project_add import AddWorld, local_checkout

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
NOTICE = "admin.project_adds.acknowledge_notice"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AddPlanRead(AddWorld):
    def read(self, query: dict[str, str], principal: Principal | None = None) -> dict:
        return self.service.project_add_plan(principal or self.ana["principal"], query)

    def test_the_read_returns_the_plan_project_add_checks_and_the_same_digest(self) -> None:
        shown = self.read({"path": str(self.alpha), "project_id": "example/alpha"})["plan"]
        self.assertEqual({"repository_id", "entry", "local_only", "digest", "path"}, set(shown))
        self.assertEqual("example/alpha", shown["repository_id"])
        self.assertEqual(self.plan(self.alpha)["digest"], shown["digest"])
        facts = self.service.precondition("project.add", "example/alpha", {"path": str(self.alpha), "plan_digest": "0" * 64}, principal=self.ana["principal"])["facts"]
        self.assertEqual(shown["digest"], facts["digest"])
        before = self.durable()
        self.assertEqual(before, self.durable(), "the read writes nothing")
        result = self.send({"path": str(self.alpha), "plan_digest": shown["digest"]})
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)

    def test_without_an_id_the_default_is_owner_and_name_and_local_only_is_local_slash_folder(self) -> None:
        self.assertEqual("example/alpha", self.read({"path": str(self.alpha)})["plan"]["repository_id"])
        loose = local_checkout(self.projects, "loose")
        shown = self.read({"path": str(loose)})["plan"]
        self.assertEqual(("local/loose", True), (shown["repository_id"], shown["local_only"]))
        self.assertEqual(self.plan(loose, "local/loose")["digest"], shown["digest"])

    def test_who_may_not_ask_is_refused_in_words(self) -> None:
        for label, principal in (("automation", Principal("bot", "automation", frozenset({"read", "work:submit"}), "token", via="session")),
                                 ("device token", Principal("ps-ana", "human", frozenset({"read", "work:submit"}), "token", token_id="ps-ana", via="token")),
                                 ("read only", Principal("session:ana", "human", frozenset({"read"}), "token", token_id="ps-ana", via="session")),
                                 ("no account", Principal("session:nobody", "human", frozenset({"read", "work:submit"}), "token", token_id="ps-x", via="session"))):
            with self.subTest(label), self.assertRaises(IntentForbidden) as caught:
                self.read({"path": str(self.alpha)}, principal)
            self.assertIn("Nothing was changed.", str(caught.exception))

    def test_a_missing_path_and_an_unknown_option_are_refused(self) -> None:
        for query in ({}, {"path": str(self.alpha), "x": "1"}):
            with self.subTest(query), self.assertRaises(IntentError):
                self.read(query)

    def test_a_refusal_is_plain_words_and_a_folder_outside_the_location_leaks_nothing(self) -> None:
        outside = Path(self.temp.name).resolve() / "elsewhere"
        outside.mkdir()
        with self.assertRaises(IntentError) as caught:
            self.read({"path": str(outside)})
        text = str(caught.exception)
        self.assertEqual(400, caught.exception.status)
        self.assertIn("not inside a folder that has been approved", text)
        self.assertNotIn(str(self.projects), text)

    def test_a_folder_that_is_another_projects_does_not_name_that_project(self) -> None:
        self.assertEqual("SUCCEEDED", self.send()["outcome"])
        with self.assertRaises(IntentError) as caught:
            self.read({"path": str(self.alpha), "project_id": "example/second"})
        self.assertIn("PATH_OVERLAP", str(caught.exception))
        self.assertIn("is, or overlaps, a project that is already registered here", str(caught.exception))
        self.assertNotIn("example/alpha", str(caught.exception))

    def test_the_sixty_first_plan_in_an_hour_is_a_429(self) -> None:
        for _ in range(pa.MAX_PLANS_PER_HOUR):
            self.read({"path": str(self.alpha)})
        with self.assertRaises(IntentRateLimited) as caught:
            self.read({"path": str(self.alpha)})
        self.assertEqual((429, "rate_limited"), (caught.exception.status, caught.exception.code))
        self.assertIn("Wait a while", str(caught.exception))


class PreconditionQuery(unittest.TestCase):
    def test_the_precondition_query_carries_the_path_and_profile_for_project_add_only(self) -> None:
        from forgecommand.service import precondition_params
        query = {"type": ["project.add"], "target": ["example/x"], "path": ["/srv/projects/x"], "credential_profile": ["work"]}
        self.assertEqual({"path": "/srv/projects/x", "credential_profile": "work"}, precondition_params(query))
        self.assertEqual({}, precondition_params({**query, "type": ["task.cancel"]}))


class AcknowledgeNotice(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        owner = self.account_id("Alex")
        self.add_id = project_adds.start(self.db, account_id=owner, plan_digest="a" * 64, source_kind="folder", repository_id="example/notes", path="/srv/projects/notes")
        project_adds.abandoned(self.db, self.add_id, reason="stopped", notice="A project add stopped; check /srv/projects/notes.")

    def waiting(self) -> list[str]:
        return [item["add_id"] for item in project_adds.waiting_notices(self.db)]

    def test_a_non_admin_or_one_with_no_session_is_refused_and_nothing_changes(self) -> None:
        self.assertEqual(403, self.preview("team-phone", NOTICE, self.add_id)[0])
        for device in ("team-phone", "alex-phone"):      # an operator, and an admin with no session
            envelope = self.service.new_envelope(NOTICE, self.add_id, {}, idempotency_key="no-" + device)
            self.assertEqual(403, self.post(envelope, self.people[device])[0], device)
        self.assertEqual([self.add_id], self.waiting())

    def test_the_target_must_be_an_add_id_and_no_params_are_taken(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        self.assertEqual(400, self.preview("alex-phone", NOTICE, "somewhere")[0])
        self.assertEqual(400, self.preview("alex-phone", NOTICE, self.add_id, {"path": "/etc"})[0])

    def test_an_admin_acknowledges_it_once_it_is_audited_and_a_replay_does_nothing_new(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        status, shown = self.preview("alex-phone", NOTICE, self.add_id)
        self.assertEqual(200, status, shown)
        self.assertIn("example/notes", " ".join(shown["preview"]["changes"]))
        envelope = self.service.new_envelope(NOTICE, self.add_id, {}, idempotency_key="ack-1", precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.waiting())
        rows = self.db.query("SELECT details_json FROM audit_events WHERE event_type='PROJECT_ADD_NOTICE_ACKNOWLEDGED'")
        self.assertEqual(1, len(rows))
        self.assertIn(self.add_id, rows[0][0])
        self.assertNotIn("/srv/projects", rows[0][0], "the notice text is not copied into the audit")
        status, _headers, again = self.post(envelope, self.people["alex-phone"])      # the same request again
        self.assertEqual(200, status)
        self.assertTrue(again.get("idempotent_replay"), again)
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='PROJECT_ADD_NOTICE_ACKNOWLEDGED'")))
        status, other = self.change("alex-phone", NOTICE, self.add_id, key="ack-2")      # a different request: nothing is waiting any more
        self.assertNotEqual("SUCCEEDED", other.get("outcome"), other)

    def test_the_overview_lists_only_unacknowledged_notices(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        status, view = self.overview("alex-phone")
        self.assertEqual([self.add_id], [item["add_id"] for item in view["project_add_notices"]])
        self.assertEqual(200, self.change("alex-phone", NOTICE, self.add_id, key="ack-3")[0])
        self.assertEqual([], self.overview("alex-phone")[1]["project_add_notices"])


class PreconditionInit(AddWorld):
    def test_init_true_reads_the_plan_submit_computes_and_other_values_are_refused(self) -> None:
        from forgecommand.intents import IntentInvalid
        from forgecommand.service import precondition_params
        folder = self.projects / "fresh"
        folder.mkdir()
        (folder / "a.txt").write_text("alpha\n")
        (folder / ".env").write_text("TOKEN=abc\n")
        query = {"type": ["project.add"], "target": ["local/fresh"], "path": [str(folder)], "init": ["true"]}
        params = precondition_params(query)
        self.assertIs(True, params["init"])
        shown = self.service.project_add_plan(self.ana["principal"], {"path": str(folder)})
        self.assertIn("init_offer", shown)
        facts = self.service.precondition("project.add", "local/fresh", params, principal=self.ana["principal"])["facts"]
        self.assertNotIn("problem", facts)
        self.assertEqual(shown["plan"]["digest"], facts["digest"])
        without = self.service.precondition("project.add", "local/fresh", {"path": str(folder)}, principal=self.ana["principal"])["facts"]
        self.assertIn("problem", without, "without init a folder with no Git has no plan")
        sent = {"path": str(folder), "init": True, "include_secret": [{"name": ".env", "secret_checked": True}], "plan_digest": shown["plan"]["digest"]}
        again = self.service.precondition("project.add", "local/fresh", {**params, "plan_digest": shown["plan"]["digest"]}, principal=self.ana["principal"])["facts"]
        self.assertEqual(shown["plan"]["digest"], again["digest"])
        result = self.send(sent, "local/fresh")
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        for bad in ("True", "1", "false", "yes", ""):
            with self.assertRaises(IntentInvalid, msg=bad):
                precondition_params({**query, "init": [bad]})


class PreconditionRoute(unittest.TestCase):
    def test_the_precondition_route_lets_init_through(self) -> None:
        from forgecommand import routes
        rows = [row for row in routes.ROUTES if "intents/precondition" in row.pattern and row.method == "GET"]
        self.assertTrue(rows)
        for row in rows:
            self.assertIn("init", row.options)


class PageWiring(unittest.TestCase):
    def test_the_sheet_offers_both_options_for_a_folder_with_no_git(self) -> None:
        html, js = (TEMPLATES / "dashboard.html").read_text(), (TEMPLATES / "dashboard.js").read_text()
        for text in ("body.init_offer", "Option A: ", "Option B: ", "Check again", "I have checked this file holds no secret", "left_out_more", "secret_candidates", "params.init=true", "readWith.init='true'",
                     "include_secret", "secret_checked:true", "MiB", "KiB"):
            self.assertIn(text, js, text)
        self.assertNotIn("innerHTML", js[js.index("function renderInitOffer"):js.index("async function showAddPlan")])
        self.assertIn("no Git yet", html)
        self.assertNotIn("already a Git checkout, inside", html)

    def test_the_start_view_offers_the_sheet_only_where_folders_are_approved_and_keeps_the_note(self) -> None:
        html, js = (TEMPLATES / "dashboard.html").read_text(), (TEMPLATES / "dashboard.js").read_text()
        for identifier in ("add-project-open", "add-project-sheet", "add-project-path", "add-project-profile", "add-project-show", "add-project-confirm", "add-project-plan", "add-project-error"):
            self.assertEqual(1, len(re.findall(f'id="{identifier}"', html)), identifier)
        self.assertIn('aria-controls="add-project-help"', html)
        self.assertIn('id="start-add-project"', html, "the ask-an-administrator note stays")
        self.assertIn("add.folders===true", js)
        self.assertIn("/api/v1/projects/add-plan?path=", js)
        self.assertIn("intent:'project.add'", js)
        self.assertIn("plan_digest:plan.digest", js)
        self.assertIn("response.status===429", js)
        self.assertIn("'project.add':", js, "the done words")

    def test_the_ask_an_administrator_box_is_a_short_line_with_its_sentence_behind_an_icon(self) -> None:
        js = (TEMPLATES / "dashboard.js").read_text()
        body = js[js.index("function drawAddProject"):js.index("function drawStart")]
        self.assertIn("infoToggle('adding a project from the app','Adding a project from the app needs an approved location or Git host", body)
        self.assertNotIn("note.append('Adding a project", body, "the sentence is not permanent text")
        self.assertIn("No place to add a project from here yet", body)
        self.assertIn("info.text.append(link)", body, "the Admin link sits inside the opened text")

    def test_the_admin_page_sends_the_acknowledge_intent_for_each_notice(self) -> None:
        js, html = (TEMPLATES / "admin.js").read_text(), (TEMPLATES / "admin.html").read_text()
        self.assertIn("intent:'admin.project_adds.acknowledge_notice',target:String(notice.add_id)", js)
        self.assertIn('data-card="maint-adds"', html)
        self.assertIn("'maint-adds'", js)

    def test_the_sheet_is_small_screen_safe(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn(".sheet", css)
        html = (TEMPLATES / "dashboard.html").read_text()
        block = html[html.index('id="add-project-sheet"'):html.index('id="direction-sheet"')]
        self.assertNotIn("style=", block)
        self.assertNotRegex(block, r'width="[0-9]{3,}')


if __name__ == "__main__":
    unittest.main()
