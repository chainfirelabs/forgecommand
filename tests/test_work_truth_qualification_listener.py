"""Row 127: what a pass on the Fleet card proves, and a listener example a default setup accepts.

* The ``freshness`` of the fleet feed is made from the result, the expiry time and the revoked or replaced events of a record.  It reads AVAILABLE for a pass that work no longer
  accepts after a controller update, so the card may not call it current.
* The advice to start the signed-in listener names an example address.  The example is read out of each shipped text and given to the real bind-time check (``build_api_server``
  with nobody able to sign in: it checks the address and the TLS rule and then returns without binding anything).
"""
from __future__ import annotations

import re
import unittest
from types import SimpleNamespace

from forgecommand import fleet_requalify as fr
from forgecommand import service, visibility
from forgecommand.queries import QueryService
from tests.test_fleet_requalify import RequalifyWorld, setUpModule  # noqa: F401

NOBODY_CAN_SIGN_IN = SimpleNamespace(sign_in_available=lambda: SimpleNamespace(any=False))
REFUSED_BEFORE = "192.0.2.10:8443"      # the example the three texts carried (a documentation address)
EXAMPLE = re.compile(r"--api-listen HOST:PORT.*?for example (?:<code>)?([0-9\[][0-9a-f.:\]]*:[0-9]+)", re.DOTALL)


def default_check(listen: str, **options) -> None:
    """The check ``serve --api-listen`` makes before it binds, with a default setup unless ``options`` says otherwise; nothing is bound."""
    started = service.build_api_server(listen, database_path="unused", safe_settings=None, intents=None, tokens=NOBODY_CAN_SIGN_IN, wait_for_token=True, **options)
    assert started is None


def shipped_texts() -> dict[str, str]:
    return {"the loopback refusal": visibility.LOOPBACK_ADMIN_ONLY_WORDS}


class ListenerExampleTests(unittest.TestCase):
    def test_the_example_in_each_shipped_text_passes_the_check_of_a_default_setup(self) -> None:
        for name, text in shipped_texts().items():
            with self.subTest(name):
                found = EXAMPLE.search(text)
                self.assertIsNotNone(found, text)
                default_check(found.group(1))

    def test_the_example_the_texts_carried_before_is_refused_by_a_default_setup(self) -> None:
        with self.assertRaises(service.ListenerPolicyError):
            default_check(REFUSED_BEFORE)

    def test_what_each_text_says_another_private_address_needs_is_what_the_check_accepts(self) -> None:
        for name, text in shipped_texts().items():
            with self.subTest(name):
                for words in ("private network address", "web_tls", "--api-allow-plain-http"):
                    self.assertIn(words, text)
        default_check(REFUSED_BEFORE, allow_plain_http=True)
        self.assertIsNone(service.listener_policy_refusal(REFUSED_BEFORE, tls=True, allow_plain_http=False, require_tls=False, allow_unspecified=False))


class ListenerAdviceWordsTests(unittest.TestCase):
    def test_the_page_advice_is_short_and_keeps_the_flag_on_one_line(self) -> None:
        page = service._STATEMENT_HOW_UNKNOWN  # noqa: SLF001
        self.assertIn('<code class="nowrap">forgecommand setup api-listener --plan</code>', page)
        self.assertIn(".nowrap{white-space:nowrap}", service._DASHBOARD_ASSETS["css"].decode())  # noqa: SLF001
        self.assertLess(len(page), 400)
        self.assertNotIn("a proxy that provides https", page)
        self.assertNotIn("a proxy that provides https", visibility.START_SIGNED_IN_WORDS)
        for words in ("<code>web_tls</code>", "<code>own</code>", "--api-listen", "--api-allow-plain-http"):      # the page names the guided command, not the settings it writes
            self.assertNotIn(words, page)
            self.assertNotIn(words, service.PROJECTS_NEED_SIGN_IN_PAGE)

    def test_the_start_words_name_the_guided_command(self) -> None:
        self.assertIn("`forgecommand setup api-listener --plan`", visibility.START_SIGNED_IN_WORDS)
        self.assertNotIn("set web_tls to own", visibility.START_SIGNED_IN_WORDS)


class FleetFeedFreshnessTests(RequalifyWorld):
    def test_a_pass_from_another_controller_build_still_reads_available_while_work_needs_a_new_one(self) -> None:
        self.active_other_build()
        self.assertEqual(fr.BUILD_MISMATCH, self.assessment()["code"])
        feed = QueryService(self.controller.db.path).project("fleet", limit=50, offset=0)["data"]
        mine = [row for row in feed["qualifications"] if row["manifest_digest"] == feed["activation_head"]["manifest_digest"]]
        self.assertEqual([("PASS", "AVAILABLE")], [(row["result"], row["freshness"]) for row in mine])


if __name__ == "__main__":
    unittest.main()
