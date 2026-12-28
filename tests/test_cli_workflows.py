import tests  # noqa: F401  (defaults FORGECOMMAND_OUTPUT=json: these tests parse CLI stdout)
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand.cli import main
from tests import fast_fixtures
from forgecommand.contracts import TaskBrief
from forgecommand.orchestration import PlanSpec
from forgecommand.runtime.herdr import HerdrSnapshot


class CLIWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1]
        fast_fixtures.copy_config(source / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "README.md").write_text("test\n")
        subprocess.run(["git", "-C", self.repo, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        brief = TaskBrief.legacy(
            task_id="cli-brief", repository_id="example/forgecommand",
            objective="exercise the structured CLI", write_scope=["src/**"], checks=[],
            created_at=datetime(2026, 9, 19, tzinfo=UTC).isoformat(),
        )
        self.brief_path = Path(self.temp.name) / "brief.json"
        self.brief_path.write_text(json.dumps(brief.to_object()))
        def node(node_id, scope):
            return {
                    "node_id": node_id, "task_type": "implementation", "title": node_id,
                    "objective": f"Implement {node_id}", "dependencies": [],
                    "read_scope": ["**"], "write_scope": [scope],
                    "required_tools": ["read", "edit", "write", "bash"],
                    "model_role": "implementation", "minimum_context": 32768, "slots": 1,
                    "checks": [], "required_inputs": ["brief", "repository_context"],
                    "outputs": [{
                        "artifact_id": f"{node_id}-candidate",
                        "media_type": "application/vnd.git.commit", "description": node_id,
                    }],
                }
        plan = PlanSpec.from_object({
            "schema_version": "1.0", "planner_identity": "cli-test",
            "brief_digest": brief.digest, "repository_id": brief.repository_id,
            "nodes": [node("a", "src/a/**"), node("b", "src/b/**")],
        })
        self.plan_path = Path(self.temp.name) / "plan.json"
        self.plan_path.write_text(json.dumps(plan.to_object()))

    def tearDown(self):
        self.temp.cleanup()

    @patch("forgecommand.doctor._agent_tool_check", new=lambda controller, problem: __import__("forgecommand.doctor", fromlist=["Diagnostic"]).Diagnostic("agent_tool.candidate", "HEALTHY", "stubbed: this test is about other checks"))
    @patch("forgecommand.verification.probe_check_sandbox", return_value=(True, "bubblewrap sandbox starts"))
    @patch("forgecommand.doctor.shutil.which", return_value="/usr/bin/omp")
    @patch("forgecommand.doctor.endpoint_healthy", return_value=True)
    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    @patch("forgecommand.runtime.herdr.HerdrRuntime.health", return_value={"healthy": True})
    @patch(
        "forgecommand.runtime.herdr.HerdrRuntime.snapshot",
        return_value=HerdrSnapshot("0.9.0", 22, (), (), ()),
    )
    def test_brief_doctor_status_and_metrics_paths(
        self, _snapshot, _health, _controller_endpoint, _doctor_endpoint, _which, _sandbox,
    ):
        output = io.StringIO()
        root_args = ["--root", str(self.root)]
        with redirect_stdout(output):
            added = main(root_args + ["task", "add", "--brief", str(self.brief_path)])
            status = main(root_args + ["status"])
            metrics = main(root_args + ["metrics"])
            doctor = main(root_args + ["doctor", "--json"])

        rendered = output.getvalue()
        self.assertEqual((added, status, metrics, doctor), (0, 0, 0, 0))
        self.assertIn('"created": "brief-cli-brief"', rendered)
        self.assertIn('"database_integrity": "ok"', rendered)
        self.assertIn('"schema_version": "1.0"', rendered)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    @patch("forgecommand.runtime.herdr.HerdrRuntime.health", return_value={"healthy": True})
    @patch(
        "forgecommand.runtime.herdr.HerdrRuntime.snapshot",
        return_value=HerdrSnapshot("0.9.0", 22, (), (), ()),
    )
    def test_multi_node_objective_submit_and_list(self, _snapshot, _health, _endpoint):
        output = io.StringIO()
        root_args = ["--root", str(self.root)]
        with redirect_stdout(output):
            submitted = main(root_args + [
                "objective", "submit", "--brief", str(self.brief_path),
                "--plan", str(self.plan_path),
            ])
            listed = main(root_args + ["objective", "list"])

        rendered = output.getvalue()
        self.assertEqual((submitted, listed), (0, 0))
        self.assertIn('"planner_identity": "cli-test"', rendered)
        self.assertIn('"node_id": "a"', rendered)
        self.assertIn('"node_id": "b"', rendered)

    @patch("forgecommand.controller.endpoint_healthy", return_value=False)
    def test_operator_switches_can_be_set_and_audited_clear_paths_exist(self, _endpoint):
        output = io.StringIO()
        root_args = ["--root", str(self.root)]
        with redirect_stdout(output):
            drained = main(root_args + ["workers-drain"])
            reopened = main(root_args + ["workers-resume"])
            stopped = main(root_args + ["emergency-stop"])
            cleared = main(root_args + [
                "clear-emergency-stop", "--reason", "recovery verified",
            ])
            status = main(root_args + ["status"])

        self.assertEqual((drained, reopened, stopped, cleared, status), (0, 0, 0, 0, 0))
        rendered = output.getvalue()
        self.assertIn('"workers_drain": false', rendered)
        self.assertIn('"emergency_stop": false', rendered)
        self.assertIn('"reason": "recovery verified"', rendered)


if __name__ == "__main__":
    unittest.main()
