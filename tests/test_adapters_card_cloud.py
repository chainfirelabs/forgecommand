"""R22-ADAPTERS item 4: the "Adapters" card and the Turn on sheet say when the adapter selected for reviews is not given one.

Each case runs a real review through the controller first and then asks the page, so the words are held to what the review path did.  The adapters here
need a cloud connection (their profiles name a program and require a provider network).
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from forgecommand import adapter_web, user_docs
from forgecommand.adapter_read import MetadataAdapterLifecycle
from forgecommand.cloud_access import CloudAccess
from forgecommand.review_pipeline import ReviewPipelineMixin
from forgecommand.review_selector import ReviewerSelector
from forgecommand.structured_agents import StructuredReview
from tests import fast_fixtures
from tests.adapter_world import REPO
from tests.job_world import LegacyReviewRouter
from tests.review_world import ReviewWorld
from tests.test_adapters_card_selection import PAGE
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_cloud_enforcement import REPOSITORY, CloudStates
from tests.test_docs_eye_status_views import run_node as run_docs_node
from tests.test_request_pages import FAKE_DOM

PEER = "peer-reviewer-v1"
BEFORE_PEER = "down-reviewer-v1"      # a lower id: it would be selected in place of PEER
AFTER_PEER = "rework-reviewer-v1"     # a higher id: it would stand by
STOPS = {"off": "cloud connections are off", "locked": "the air-gapped lock is on", "unreadable": "the cloud settings could not be read"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CardCloudWorld(ReviewWorld):
    def setUp(self) -> None:
        super().setUp()
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL")])
        self.enable_reviewer("peer")

    def metadata(self) -> MetadataAdapterLifecycle:
        return MetadataAdapterLifecycle.from_root(self.db, self.root)

    def view(self) -> dict:
        return {"schema_version": "1.0", **adapter_web.adapters_view(self.db, self.metadata())}

    def page(self) -> dict:
        return run_node(self, ADMIN_NODE + PAGE.replace("__VIEW__", json.dumps(self.view())), "admin.js")

    def sheet(self, adapter_id: str) -> str:
        """The words the Turn on sheet prints for the reviewer role, as the controller sends them."""
        return adapter_web.plan_view(self.metadata(), adapter_id, None)["effect"]["roles"][0]["words"]

    def review(self, task_id: str, **kwargs) -> tuple[str | None, dict, LegacyReviewRouter]:
        router = LegacyReviewRouter()
        router.legacy.return_value = (StructuredReview("PASS", "reviewed by the job list", (), ()), "LOCAL_ONLY", "other-model")
        self.controller.review_router = router
        receipt = self.candidate_attempt(task_id)
        outcome = self.controller.run_automated_review(receipt["attempt_id"], **kwargs)
        row = self.decision_row(receipt["attempt_id"])
        return (None if row is None else row["reviewer_adapter_id"]), outcome, router

    def invocations(self) -> int:
        return len(self.db.query("SELECT 1 FROM assistant_invocation_intents"))


class CloudCardTests(CardCloudWorld):
    def test_a_repository_without_cloud_access_is_not_reviewed_by_the_selected_adapter_and_the_card_says_when(self) -> None:
        CloudStates.put(self.db, "ungranted")
        reviewer, outcome, router = self.review("review-ungranted")
        self.assertEqual(("PASS", 0), (outcome["outcome"], self.invocations()))      # the adapter was never started
        self.assertNotEqual(PEER, reviewer)
        self.assertTrue(router.legacy.call_args.kwargs["local_only"])
        self.assertEqual(PEER, self.view()["routing"]["serving"]["reviewer"])
        seen = self.page()["text"]
        routed = [line for line in seen if PEER in line or "selected for reviews" in line or "reviewer work" in line]
        self.assertTrue(any("only when that work allows cloud use" in line for line in seen),
                        f"the adapter did not review this repository's change and the card does not say when that happens: {routed}")
        self.assertFalse([line for line in seen if line.startswith("Reviews are served by")], seen)

    def test_with_cloud_use_stopped_for_everything_the_card_says_the_adapter_is_given_no_review(self) -> None:
        for state in ("off", "locked", "unreadable"):      # unreadable last: the stored settings cannot be changed after it
            with self.subTest(state):
                CloudStates.put(self.db, state)
                reviewer, _outcome, _router = self.review(f"review-{state}")
                self.assertEqual(0, self.invocations())
                self.assertNotEqual(PEER, reviewer)
                warnings = self.page()["warnings"]
                self.assertEqual(1, len(warnings), f"{state}: {warnings}")
                self.assertIn(f"{STOPS[state]}, so it is given no review now", warnings[0])

    def test_where_cloud_use_is_allowed_the_adapter_reviews_and_the_card_still_states_the_condition(self) -> None:
        CloudStates.put(self.db, "granted")
        reviewer, outcome, router = self.review("review-granted")
        self.assertEqual(("PASS", PEER), (outcome["outcome"], reviewer))
        router.legacy.assert_not_called()
        seen = self.page()
        self.assertEqual([], seen["warnings"])
        self.assertIn(f"For a review that goes to a model, the adapter selected now is {PEER} (the lowest id among the turned-on adapters that can be selected).", seen["text"])
        self.assertTrue(any("only when that work allows cloud use" in line and "can still go to a person" in line for line in seen["text"]), seen["text"])
        # the same granted repository, in a run asked to use local models only
        reviewer, _outcome, _router = self.review("review-local-run", local_only=True)
        self.assertNotEqual(PEER, reviewer)

    def test_a_local_adapter_is_used_with_cloud_off_and_gets_no_cloud_words(self) -> None:
        CloudStates.put(self.db, "off")
        with patch("forgecommand.review_pipeline.adapter_is_cloud", return_value=False):     # a profile bound to a local endpoint is not a cloud route
            reviewer, outcome, _router = self.review("review-local-adapter")
        self.assertEqual(("PASS", PEER), (outcome["outcome"], reviewer))
        with patch("forgecommand.adapter_web.adapter_is_cloud", return_value=False):
            limit = self.view()["routing"]["review_limit"]
        self.assertEqual({"words": adapter_web.PERSON_WORDS, "blocked": False}, limit)
        self.assertNotIn("cloud", limit["words"])

    def test_no_selected_adapter_has_no_limit(self) -> None:
        self.lifecycle.disable(PEER, actor="operator-one", reason="fixture")
        self.assertIsNone(self.view()["routing"]["review_limit"])


LINKS_PAGE = PAGE.replace("commands:of(", "links:all(box,n=>n.tag==='a').map(n=>[n.textContent,n.href]),commands:of(")
SECTION_LINK = "/docs#adapters/when-a-cloud-adapter-is-given-a-review"

# The Docs page is opened at the card link's own hash, over the guide as the controller parses it.
DOCS_AT_LINK = FAKE_DOM + r"""
const GUIDE=__DOC__;
const scrolled=[];Node_.prototype.scrollIntoView=function(){scrolled.push([this.id,this.textContent]);};
const w={location:{hash:__HASH__},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){},scrollBy(){},getComputedStyle(){return {position:'static'};}};
doc.documentElement={tag:'html'};doc.querySelectorAll=()=>[];
const any=doc.getElementById.bind(doc);      /* a section or heading id is found only if the page drew it, as in a browser */
doc.getElementById=id=>/^(section|anchor)-/.test(id)?(all(any('docs-article'),n=>n.id===id)[0]||null):any(id);
const fetchImpl=async(url)=>url==='/api/v1/docs'?response(200,{source:'checkout',note:'n',documents:[{id:'start',title:'Start',path:'docs/start.md',origin:'shipped',author:null,lint:'clean',findings:0},{id:GUIDE.id,title:GUIDE.title,path:'docs/guides/adapters.md',origin:'shipped',author:null,lint:'clean',findings:0}]}):url==='/api/v1/docs/adapters'?response(200,GUIDE):response(404,{});
new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
(async()=>{await sleep(40);console.log(JSON.stringify({scrolled:scrolled}));process.exit(0);})();
"""


class ShortCardTests(CardCloudWorld):
    """The card says the cloud condition in two sentences; the guide section it links to holds all of them."""

    def guide(self) -> dict:
        path = "docs/guides/adapters.md"
        parsed, _findings = user_docs.parse_text(path, (REPO / path).read_text(encoding="utf-8"))
        return parsed

    def test_the_card_is_short_and_links_to_the_conditions(self) -> None:
        CloudStates.put(self.db, "granted")
        seen = run_node(self, ADMIN_NODE + LINKS_PAGE.replace("__VIEW__", json.dumps(self.view())), "admin.js")
        link = "Open the guide: When a cloud adapter is given a review"
        self.assertIn("It needs a cloud connection, so it is given a review only when that work allows cloud use. Even then, a review can still go to a person. " + link, seen["text"])
        self.assertIn([link, SECTION_LINK], seen["links"])
        for state in ("off",):      # the blocked warning is as it was, with no link
            CloudStates.put(self.db, state)
            seen = run_node(self, ADMIN_NODE + LINKS_PAGE.replace("__VIEW__", json.dumps(self.view())), "admin.js")
            self.assertNotIn(SECTION_LINK, [href for _text, href in seen["links"]])

    def test_the_link_opens_the_guide_section(self) -> None:
        scenario = DOCS_AT_LINK.replace("__DOC__", json.dumps(self.guide())).replace("__HASH__", json.dumps("#" + SECTION_LINK.split("#", 1)[1]))
        self.assertEqual([["anchor-adapters-when-a-cloud-adapter-is-given-a-review", "When a cloud adapter is given a review"]], run_docs_node(self, scenario, raw=True)["scrolled"])

    def test_the_guide_section_holds_every_condition(self) -> None:
        text = (REPO / "docs" / "guides" / "adapters.md").read_text(encoding="utf-8")
        section = text.split("### When a cloud adapter is given a review\n", 1)[1].split("\n## ", 1)[0]
        for condition in ("only when the work allows cloud use", "follows the cloud choice made on that request", "follows the repository's cloud access", "local models only",
                          "reviewer job list that needs no cloud connection", "or to a person", "No other adapter takes it", "A review can still go to a person",
                          "operating policy", "tier", "independence check"):
            self.assertIn(condition, section)


class OtherLimitTests(CardCloudWorld):
    """Cloud use allowed, the adapter selected, and the review still goes to a person without the job list being asked (the card's last sentence)."""

    def left_to_a_person(self, task_id: str, why: str) -> None:
        _reviewer, outcome, router = self.review(task_id)
        self.assertEqual("HUMAN_REVIEW_REQUIRED", outcome["outcome"])
        self.assertIn(why, outcome["reason"])
        self.assertEqual(0, self.invocations())
        router.legacy.assert_not_called()

    def test_a_required_tier_above_the_adapters(self) -> None:
        self.set_policy([self.rule("policy-rule", "CROSS_MODEL", min_tier="advanced")])
        CloudStates.put(self.db, "granted")
        with patch.object(ReviewerSelector, "_fleet_endpoint", return_value={"tier": "basic"}):      # the adapter's Fleet endpoint, two tiers down
            self.left_to_a_person("review-tier", "below the required tier")
        self.assertEqual(PEER, self.view()["routing"]["serving"]["reviewer"])

    def test_an_operating_policy_that_does_not_allow_the_adapter(self) -> None:
        CloudStates.put(self.db, "granted")
        with patch.object(ReviewPipelineMixin, "_reviewer_allowlist_refusal", return_value="the provider is not allowed"):
            self.left_to_a_person("review-policy", "not allowed by the operating policy")


class TurnOnSheetTests(CardCloudWorld):
    def setUp(self) -> None:
        super().setUp()
        self.prove("down")
        self.prove("rework")

    def test_with_cloud_off_neither_a_takeover_nor_a_stand_by_claims_reviews(self) -> None:
        CloudStates.put(self.db, "off")
        takes, stands = self.sheet(BEFORE_PEER), self.sheet(AFTER_PEER)
        self.assertTrue(takes.startswith(f"This adapter would be selected for reviews in place of {PEER}"), takes)
        self.assertIn("This adapter needs a cloud connection and cloud connections are off, so it is given no review now.", takes)
        self.assertTrue(stands.startswith(f"{PEER} stays selected for reviews"), stands)
        self.assertIn(f"{PEER} needs a cloud connection and cloud connections are off, so it is given no review now.", stands)
        self.assertIn("no other adapter takes them", stands)
        # and that is what happens once the stand-by one is on, even when it is a local adapter
        self.enable("rework")
        with patch("forgecommand.review_pipeline.adapter_is_cloud", side_effect=lambda payload: payload["adapter_id"] == PEER):
            reviewer, _outcome, _router = self.review("review-stand-by")
        self.assertEqual(0, self.invocations())
        self.assertNotIn(reviewer, (PEER, AFTER_PEER))

    def test_with_cloud_on_the_sheet_states_the_condition_for_the_adapter_that_would_be_selected(self) -> None:
        CloudStates.put(self.db, "granted")
        self.assertIn("This adapter needs a cloud connection, so it is given a review only when that work allows cloud use", self.sheet(BEFORE_PEER))
        self.assertIn(f"{PEER} needs a cloud connection, so it is given a review only when that work allows cloud use", self.sheet(AFTER_PEER))
        self.lifecycle.disable(PEER, actor="operator-one", reason="fixture")
        none = self.sheet(AFTER_PEER)
        self.assertTrue(none.startswith("No adapter serves reviews now, so reviews follow the reviewer job list. This adapter would be selected for reviews instead."), none)
        self.assertIn("This adapter needs a cloud connection", none)

    def test_a_work_requests_own_choice_decides_whatever_the_repository_grant_says(self) -> None:
        """Why the card states a condition and does not list repositories: the permission belongs to the piece of work."""
        CloudStates.put(self.db, "ungranted")
        request = "rq-0123456789abcdef"
        CloudAccess(self.db).set_request_choice(request, REPOSITORY, allow=True, actor="local:operator", is_local=True, human=True)
        self.assertEqual((False, True), (CloudAccess(self.db).decision(REPOSITORY).allowed, CloudAccess(self.db).decision(REPOSITORY, request_id=request).allowed))


class DocumentedFieldTests(CardCloudWorld):
    def test_the_example_in_the_adapters_document_is_the_controllers_answer(self) -> None:
        CloudStates.put(self.db, "off")
        text = (REPO / "docs" / "adapters.md").read_text(encoding="utf-8")
        example = text.split('```json\n"review_limit": ', 1)[1].split("\n```", 1)[0]
        self.assertEqual(self.view()["routing"]["review_limit"], json.loads(example))


if __name__ == "__main__":
    unittest.main()
