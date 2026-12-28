"""FC-41.3d12: the wizard's inference-policy refusals name the guided command, never an edit to controller.json (operator rule 2026-11-11).

The words are the same as FC-NOFILE NF1a's on phase4/fc-49r4, so the two branches merge cleanly."""
from __future__ import annotations

import unittest

from tests import test_setup_wizard_fleet as fleet

GUIDED = "forgecommand setup endpoint add ENDPOINT_ID --url ADDRESS --private-target ADDRESS"


class WizardPolicyNextTests(unittest.TestCase):
    pick = fleet.QualificationChoiceTests.pick                     # the fleet tests' helpers, without running that class's tests again here
    run_qualification = fleet.QualificationChoiceTests.run_qualification

    def assert_guided(self, text: str) -> None:
        """The Next line names the guided command; the cause before it may name the setting (FC-NOFILE F2), the Next never a file."""
        nxt = text.split("Next:", 1)[1].splitlines()[0]
        self.assertIn(GUIDED, nxt)
        self.assertNotIn("controller.json", nxt)
        self.assertNotIn("inference_network_policy", nxt)

    def test_every_server_refused_names_endpoint_add(self) -> None:
        chosen, _text = self.pick(fleet.ChoiceRunner(servers=("refused-1", "alias-1"), aliases=("alias-1",)), [])
        self.assertIn("None of the 2 model servers is allowed by the inference policy.", chosen)
        self.assert_guided(chosen)

    def test_the_only_server_refused_names_endpoint_add_once(self) -> None:
        code, text = self.run_qualification(fleet.ChoiceRunner(servers=("refused-1",)), "refused-1")
        self.assertNotEqual(0, code)
        self.assertEqual(1, text.count("Next:"), text)
        self.assert_guided(text)


if __name__ == "__main__":
    unittest.main()
