import unittest

from forgecommand.policy import PolicyEngine, classify_risk


BODY = {
    "schema_version": "1.0",
    "version": "test",
    "profiles": {
        "public": {
            "workers_can_push": False, "codex_can_push": False,
            "controller_can_push": True, "require_publication_review": True,
        },
        "core": {"controller_can_push": False, "human_approval_high": True},
    },
}


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine(BODY)

    def test_workers_never_push(self):
        decision = self.engine.evaluate("public", operation="worker_push", risk="LOW", visibility="public")
        self.assertFalse(decision.allowed)

    def test_publication_review(self):
        decision = self.engine.evaluate("public", operation="publish", risk="MEDIUM", visibility="public")
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.publication_review_required)

    def test_critical_always_needs_human(self):
        decision = self.engine.evaluate("public", operation="push", risk="CRITICAL", visibility="private")
        self.assertTrue(decision.human_approval_required)

    def test_risk_classifier(self):
        self.assertEqual(classify_risk(["docs/help.md"], "fix text"), "LOW")
        self.assertEqual(classify_risk(["src/auth.py"], "change login"), "HIGH")
        self.assertEqual(classify_risk(["ops/keys.py"], "credential rotation"), "CRITICAL")


if __name__ == "__main__":
    unittest.main()

