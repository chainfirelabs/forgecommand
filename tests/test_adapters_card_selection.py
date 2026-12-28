"""R22-ADAPTERS item 1: the Admin page's "Adapters" card says when an adapter is turned on but passed over by selection, why, and what a person does about it.

The card's field comes from the same checks ``AdapterLifecycle.select`` runs, so each case here asks the selector first and the card second, then follows the card's own advice.
"""
from __future__ import annotations

import contextlib
import io
import json
import shlex
import sys
import textwrap
import unittest
import uuid
from pathlib import Path
from unittest import mock

from forgecommand import cli
from forgecommand.adapter_read import MetadataAdapterLifecycle
from forgecommand.adapter_web import NOT_SELECTED_LEAD, not_selected
from forgecommand.errors import ConfigurationError
from forgecommand.review_selector import ReviewerSelector
from tests import fast_fixtures
from tests.adapter_world import FLEET_TIME, MOCK_FILE, REPO, allowlist_entry, module_sha256
from tests.cloud_fixtures import allow_cloud
from tests.test_adapter_session_lifecycle import AARD, QUILL, SessionAdapterWorld
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CardSelectionWorld(SessionAdapterWorld):
    def setUp(self) -> None:
        super().setUp()
        self.ready("orbit", "quill", "aard")
        _answer, self.alex = self.sign_in("Alex")

    def card(self, adapter: str) -> dict:
        return next(item for item in self.service.adapters_view(self.alex)["adapters"] if item["adapter_id"] == adapter)

    def served(self) -> str | None:
        """What the review selector itself would offer, through the loaded lifecycle."""
        candidate = ReviewerSelector(self.db, self.settings).enabled_adapter()
        return None if candidate is None else candidate.adapter_id

    def restart_as_the_card_says(self) -> None:
        """The card's Restart button: the restart plan, a confirmation bound to it, then the restart, after which the adapter is selected."""
        digest = self.service.adapter_restart_plan(self.alex, QUILL, {})["plan_digest"]
        params = {"confirm": digest, "reason": "Use the newer check", "step_up": self.proof(self.alex, digest)["proof"]}
        envelope = self.service.new_envelope("adapter.restart", QUILL, params, idempotency_key=f"ui-{len(self.db.query('SELECT 1 FROM controller_intents'))}-restart",
                                             precondition_digest=self.service.precondition_digest("adapter.restart", QUILL, {}, self.alex))
        done = self.service.submit(self.alex, envelope)
        self.assertEqual("SUCCEEDED", done["outcome"], done)
        self.assertEqual(QUILL, self.served())
        self.assertIsNone(self.card(QUILL)["not_selected"])

    def assert_says_restart(self, words: str) -> None:
        self.assertIn("select Restart.", words)
        self.assertNotIn("Turn off", words)


class NewConformanceRunTests(CardSelectionWorld):
    def test_a_newer_passing_result_stops_selection_and_the_card_says_so(self) -> None:
        self.enable_as_admin(self.alex, QUILL)
        self.assertEqual(QUILL, self.served())
        self.assertIsNone(self.card(QUILL).get("not_selected"))
        self.fresh_conformance("quill", "conformance-quill-again")

        self.assertIsNone(self.served())
        shown = self.card(QUILL)
        self.assertEqual(("ENABLED", "CONFORMANT"), (shown["state"], shown["registry_conformance"]))
        # of the selector's conditions, only the identity of the conformance event has moved
        last = self.db.query("SELECT adapter_digest,conformance_event_id FROM adapter_enablement_events WHERE adapter_id=? ORDER BY sequence_id DESC LIMIT 1", (QUILL,))[0]
        newest = self.db.query("SELECT e.event_id,e.event_type FROM adapter_conformance_events e JOIN adapter_conformance_intents i ON i.conformance_id=e.conformance_id "
                               "WHERE i.assistant_adapter_id=? ORDER BY e.sequence_id DESC LIMIT 1", (QUILL,))[0]
        self.assertEqual((shown["digest"], "CONFORMANT"), (last["adapter_digest"], newest["event_type"]))
        self.assertNotEqual(last["conformance_event_id"], newest["event_id"])
        self.assertTrue(self.lifecycle.probe(QUILL)["fleet_binding"]["ok"])
        self.assertIsNotNone(shown.get("not_selected"), "the card shows turned on and passed and says nothing about selection")
        self.assert_says_restart(shown["not_selected"]["words"])
        self.assertIsNone(shown["not_selected"]["command"])
        self.restart_as_the_card_says()

        self.assertEqual("SUCCEEDED", self.disable(self.alex, QUILL)["outcome"])
        self.assertIsNone(self.card(QUILL)["not_selected"])      # turned off: nothing to say


class OtherReasonTests(CardSelectionWorld):
    """The other checks ``select`` fails an enabled adapter on, each reported through the same field in fixed words."""

    def turned_on(self) -> None:
        self.enable_as_admin(self.alex, QUILL)
        self.assertEqual(QUILL, self.served())

    def words(self, why: str, adapter: str = QUILL) -> dict:
        self.assertEqual({adapter: why}, self.load_lifecycle().passed_over())      # (loaded afresh, as the review selector loads it)
        shown = self.card(adapter)["not_selected"]
        self.assertEqual(not_selected(why, adapter), shown)
        self.assertTrue(shown["words"].startswith(NOT_SELECTED_LEAD))
        return shown

    def run_as_printed(self, command: str) -> tuple[int, str]:
        program, *argv = shlex.split(command)
        self.assertEqual("forgecommand", program)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--root", str(self.root), *argv])
        return code, out.getvalue()

    def check_again(self, conformance_id: str) -> str:
        lifecycle = self.load_lifecycle()
        plan = lifecycle.conformance_plan(QUILL, conformance_id=conformance_id, mode="registry")
        return lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")["status"]

    def another_build(self, extra: str) -> None:
        """Pin a copy of the mock module, with ``extra`` appended, as the quill implementation."""
        name = "fc_changed_mock_" + uuid.uuid4().hex[:10]
        directory = Path(self.temp.name) / name
        directory.mkdir()
        (directory / f"{name}.py").write_bytes(MOCK_FILE.read_bytes() + extra.encode("utf-8"))
        sys.path.insert(0, str(directory))
        self.addCleanup(lambda: sys.path.remove(str(directory)))
        entries = [allowlist_entry(a[10], a[8], a[9], module=name, sha=module_sha256(directory / f"{name}.py")) if a[10] == "zeta-quill-v1"
                   else allowlist_entry(a[10], a[8], a[9]) for a in self.adapters.values()]
        self.write_allowlist(entries)

    def test_a_newer_result_that_did_not_pass(self) -> None:
        switch = Path(self.temp.name) / "quill-is-broken"
        self.another_build(textwrap.dedent(f'''
            from pathlib import Path as _Path
            _sound = QuillAdapter.complete
            QuillAdapter.complete = lambda self, request: (FakeAdapterObservation("COMPLETED", {{"kind": "always-fine"}})
                                                           if _Path({str(switch)!r}).exists() else _sound(self, request))
        '''))
        self.assertEqual("CONFORMANT", self.check_again("conformance-quill-first"))
        self.turned_on()
        switch.write_text("on")
        self.assertEqual("NONCONFORMANT", self.check_again("conformance-quill-bad"))
        self.assertIsNone(self.served())
        words = self.words("not_passed")["words"]
        self.assertIn("did not pass", words)
        self.assert_says_restart(words)
        switch.unlink()
        self.assertEqual("CONFORMANT", self.check_again("conformance-quill-good"))      # the advice: run it again until it passes ...
        self.assert_says_restart(self.words("newer_result")["words"])
        self.restart_as_the_card_says()                                                # ... then restart

    def test_a_fleet_that_was_deactivated_and_activated_again_names_a_rebind_that_runs_as_printed(self) -> None:
        self.turned_on()
        self.deactivate_and_activate_fleet("activation-two")
        self.assertIsNone(self.served())
        command = self.words("rebind")["command"]
        self.assertEqual(f"forgecommand adapter rebind {QUILL} --plan", command)
        code, printed = self.run_as_printed(command)
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, code, printed)
        self.assertIn(QUILL + "-r2", printed)

    def test_a_deactivated_fleet_names_a_probe_that_runs_as_printed(self) -> None:
        self.turned_on()
        self.fleet.deactivate(event_id="deactivated-now", fleet_id="fleet-one", actor="operator-one", reason="fixture", now=FLEET_TIME)
        self.assertIsNone(self.served())
        command = self.words("binding")["command"]
        self.assertEqual(f"forgecommand adapter probe {QUILL}", command)
        code, printed = self.run_as_printed(command)
        self.assertEqual(0, code, printed)
        self.assertIn("fleet_binding", printed)
        self.assertIn("not the current ACTIVE epoch", printed)

    def test_a_different_module_on_the_allowlist(self) -> None:
        self.turned_on()
        self.another_build("\n# a newer build of the same adapter\n")
        self.assertIsNone(self.served())
        self.assert_says_restart(self.words("module")["words"])
        self.assertEqual("CONFORMANT", self.check_again("conformance-quill-new-build"))
        self.words("module")                      # still passed over until the restart records the new implementation
        self.restart_as_the_card_says()

    def test_an_implementation_taken_off_the_allowlist(self) -> None:
        self.turned_on()
        everything = [allowlist_entry(a[10], a[8], a[9]) for a in self.adapters.values()]
        self.write_allowlist([entry for entry in everything if entry["implementation_id"] != "zeta-quill-v1"])
        self.assertIsNone(self.served())
        self.assertEqual({QUILL: "implementation"}, MetadataAdapterLifecycle.from_root(self.db, self.root).passed_over())
        self.assertEqual(not_selected("implementation", QUILL), self.card(QUILL)["not_selected"])
        self.write_allowlist(everything)
        self.assertEqual(QUILL, self.served())
        self.assertIsNone(self.card(QUILL)["not_selected"])

    def test_the_text_of_a_failure_never_reaches_the_page(self) -> None:
        self.turned_on()
        with mock.patch.object(MetadataAdapterLifecycle, "_stored_profile", side_effect=ConfigurationError("/srv/example/secret-detail")):
            shown = self.service.adapters_view(self.alex)
        item = next(item for item in shown["adapters"] if item["adapter_id"] == QUILL)
        self.assertEqual(not_selected("profile", QUILL), item["not_selected"])
        self.assertNotIn("secret-detail", json.dumps(shown))

    def test_an_adapter_that_only_stands_by_is_not_called_passed_over(self) -> None:
        self.turned_on()
        self.enable_as_admin(self.alex, AARD)
        self.assertEqual(AARD, self.served())
        self.assertEqual((None, None), (self.card(AARD)["not_selected"], self.card(QUILL)["not_selected"]))
        self.fresh_conformance("aard", "conformance-aard-again")
        self.assertEqual(QUILL, self.served())
        self.assertEqual(QUILL, self.service.adapters_view(self.alex)["routing"]["serving"]["reviewer"])
        self.assertIsNone(self.card(QUILL)["not_selected"])
        self.words("newer_result", AARD)


class DocumentedFieldTests(unittest.TestCase):
    def test_the_example_in_the_adapters_document_is_the_controllers_answer(self) -> None:
        text = (REPO / "docs" / "adapters.md").read_text(encoding="utf-8")
        example = text.split('```json\n"not_selected": ', 1)[1].split("\n```", 1)[0]
        self.assertEqual(not_selected("rebind", "orbit-planner"), json.loads(example))


PAGE = r"""
(async()=>{
  boot({'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,'/api/v1/adapters':__VIEW__});
  await new Promise(done=>setImmediate(()=>setImmediate(done)));
  for(let i=0;i<40;i++)await new Promise(done=>setImmediate(done));
  const box=E('adapters');
  const of=(tag,cls)=>all(box,n=>n.tag===tag&&n.className===cls).map(n=>n.textContent);
  console.log(JSON.stringify({text:all(box,n=>n.tag==='p').map(n=>n.textContent),warnings:of('p','warning'),commands:of('pre','commands')}));
  process.exit(0);
})();
"""


class PageTests(CardSelectionWorld):
    def shown(self) -> dict:
        return run_node(self, ADMIN_NODE + PAGE.replace("__VIEW__", json.dumps(self.service.adapters_view(self.alex))), "admin.js")

    def test_the_card_shows_the_controllers_words_and_command(self) -> None:
        allow_cloud(self.db)      # these adapters need a cloud connection; with cloud use stopped the card has a warning of its own (tests/test_adapters_card_cloud.py)
        self.enable_as_admin(self.alex, QUILL)
        seen = self.shown()
        self.assertIn("Adapter · turned on", seen["text"])
        self.assertEqual(([], []), (seen["warnings"], seen["commands"]))
        self.deactivate_and_activate_fleet("activation-two")
        seen = self.shown()
        self.assertIn("Adapter · turned on, not being selected", seen["text"])
        self.assertEqual([not_selected("rebind", QUILL)["words"]], seen["warnings"])
        self.assertEqual([f"forgecommand adapter rebind {QUILL} --plan"], seen["commands"])


if __name__ == "__main__":
    unittest.main()
