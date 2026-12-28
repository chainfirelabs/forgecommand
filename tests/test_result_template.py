import unittest

from forgecommand.packets import RESULT_REQUIRED, TASK_REQUIRED, build_result_template


class ResultTemplateTests(unittest.TestCase):
    def test_controller_fields_are_prefilled_without_fabricated_outcome(self):
        task = {name: "x" for name in TASK_REQUIRED}
        task["schema_version"] = "1.0"
        for name in (
            "dependencies", "allowed_write_scope", "prohibited_actions",
            "acceptance_criteria", "required_checks",
        ):
            task[name] = []

        template = build_result_template(
            task,
            started_at="2026-09-14T00:00:00+00:00",
            worker_identity="worker-1",
            model_identity="model-1",
            worker_configuration={"network_policy": "none"},
        )

        self.assertEqual(set(template), RESULT_REQUIRED)
        self.assertEqual(template["task_id"], task["task_id"])
        self.assertEqual(template["status"], "")
        self.assertEqual(template["completed_at"], "")
        self.assertEqual(template["worker_identity"], "worker-1")


if __name__ == "__main__":
    unittest.main()
