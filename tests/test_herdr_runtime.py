import unittest
from unittest.mock import patch

from forgecommand.runtime.herdr import HerdrRuntime


class HerdrRuntimeTests(unittest.TestCase):
    def test_not_running_is_unhealthy_even_with_zero_exit(self):
        runtime = HerdrRuntime("dev-agents")
        with patch.object(runtime, "_run", return_value="status: not running\nsocket: /tmp/herdr.sock"):
            result = runtime.health()
        self.assertFalse(result["healthy"])

    def test_running_is_healthy(self):
        runtime = HerdrRuntime("dev-agents")
        with patch.object(runtime, "_run", return_value="status: running\npid: 123"):
            result = runtime.health()
        self.assertTrue(result["healthy"])

    def test_unknown_status_fails_closed(self):
        runtime = HerdrRuntime("dev-agents")
        with patch.object(runtime, "_run", return_value="status: maybe"):
            result = runtime.health()
        self.assertFalse(result["healthy"])

    def test_start_omp_uses_installed_v090_contract(self):
        runtime = HerdrRuntime("dev-agents")
        with patch.object(runtime, "_run", return_value='{"result": {}}') as run:
            runtime.start_omp("w1:p1", name="worker-1", arguments=["--thinking", "medium"])
        self.assertEqual(
            run.call_args.args[:9],
            ("agent", "start", "worker-1", "--kind", "omp", "--pane", "w1:p1", "--timeout", "30000"),
        )

    def test_workspace_environment_order_is_deterministic(self):
        runtime = HerdrRuntime("dev-agents")
        with patch.object(runtime, "_run", return_value='{"result": {}}') as run:
            runtime.create_workspace(cwd="/work", label="task", environment={"Z": "2", "A": "1"})
        self.assertEqual(run.call_args.args[-4:], ("--env", "A=1", "--env", "Z=2"))

    def test_close_workspace_uses_installed_contract(self):
        runtime = HerdrRuntime("dev-agents")
        with patch.object(runtime, "_run", return_value='{"result": {}}') as run:
            runtime.close_workspace("w7")
        self.assertEqual(run.call_args.args, ("workspace", "close", "w7"))
        self.assertEqual(run.call_args.kwargs, {"timeout": 30})


if __name__ == "__main__":
    unittest.main()
