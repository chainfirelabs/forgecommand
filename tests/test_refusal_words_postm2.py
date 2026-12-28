"""Refusals name the exact command (capacity pools, doctor remediations)."""
import inspect
import unittest

from forgecommand import capacity, doctor, inference_policy


class RefusalWordsTests(unittest.TestCase):
    def test_capacity_refusals_name_the_pool_commands(self) -> None:
        source = inspect.getsource(capacity)
        for text in ("forgecommand limits remove-pool", "forgecommand limits set-pool", "forgecommand policy export --document capacity capacity.json",
                     "forgecommand policy import capacity.json"):
            self.assertIn(text, source)
        self.assertNotIn("Re-activate a valid policy.", source)
        self.assertNotIn("set on_unknown to match.", source)

    def test_doctor_remediations_name_the_commands(self) -> None:
        source = inspect.getsource(doctor)
        for text in ("forgecommand diagnose bundle --out", "forgecommand upgrade plan", "`forgecommand upgrade apply` takes it with --confirm",
                     "forgecommand restore plan --from BACKUP_PATH --into NEW_ROOT"):
            self.assertIn(text, source)
        self.assertNotIn("see the operations guide", source)
        self.assertNotIn("Inspect controller logs", source)

    def test_doctor_internal_error_names_the_bundle_command(self) -> None:
        def boom():
            raise TypeError("x")
        found = doctor._check("x.y", boom)   # noqa: SLF001 - the internal-error wording lives in this private check wrapper
        self.assertIn("forgecommand diagnose bundle --out", found.remediation or "")

    def test_grant_refusal_separates_causes_and_names_the_command(self) -> None:
        texts = {cause: inference_policy._grant_refusal("host-1", "192.0.2.10:8443", cause) for cause in ("none", "expired", "unreadable", "mismatch")}   # noqa: SLF001 - the refusal wording is built by this private helper
        self.assertEqual(4, len(set(texts.values())))
        for text in texts.values():
            self.assertIn("forgecommand machine telemetry-grant --machine-id host-1` with --endpoint set to", text)
            self.assertIn("fetches a new one", text)
        self.assertIn("forgecommand doctor", texts["unreadable"])


if __name__ == "__main__":
    unittest.main()
