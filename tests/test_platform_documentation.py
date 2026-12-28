import hashlib
import json
import re
import subprocess
import unittest
from pathlib import Path

from jsonschema import validate

from forgecommand.benchmarks import BenchmarkTarget


ROOT = Path(__file__).resolve().parents[1]


class PlatformDocumentationTests(unittest.TestCase):
    def test_endpoint_guide_states_portable_fail_closed_boundary(self):
        guide = (ROOT / "docs" / "platform-endpoints.md").read_text(encoding="utf-8")
        for phrase in (
            "UNQUALIFIED",
            "never scans",
            "does not replace\nthe active Fleet",
            "Health answers only",
            "credential references",
            "unauthenticated endpoint profiles only",
            "not implemented in v1",
            "future adapter work",
            "literal IP addresses",
            "GET",
            "redirects and ambient proxy use disabled",
            "endpoint validate",
            "endpoint import",
            "endpoint probe",
            "observed-only evidence",
            "--actor operator",
            "--reason \"observe optional local catalog\"",
        ):
            self.assertIn(phrase, guide)
        self.assertNotRegex(guide, r"/home/example-user|controller\.example\.test|budget\.example\.test|example-mux")

    def test_benchmark_contract_matches_implemented_workflow_and_is_portable(self):
        contract = (ROOT / "docs" / "platform-benchmark-qualification.md").read_text(encoding="utf-8")
        for phrase in (
            "implemented pack",
            "Observed",
            "Benchmarked",
            "Recommended",
            "Qualified",
            "Active",
            "platform-quick-v1",
            "protocol smoke",
            "15 minutes",
            "capacity: 1",
            "Every generated role recommendation is therefore",
            "PROTOCOL_SMOKE_ONLY",
            "controller-owned isolated session evidence",
            "future work",
            "unauthenticated OpenAI-compatible endpoint",
            "Recommendations never activate",
            "benchmark packs",
            "benchmark target validate",
            "benchmark target import",
            "benchmark plan",
            "benchmark run",
            "benchmark status",
            "benchmark show",
            "benchmark recommend",
            "cannot be imported as-is",
        ):
            self.assertIn(phrase, contract)
        self.assertNotRegex(contract, r"/home/example-user|controller\.example\.test|budget\.example\.test|example-mux|example-budget")

    def test_benchmark_target_template_is_structurally_valid_but_unbound(self):
        path = ROOT / "examples" / "v1" / "benchmark-target-template.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        target = BenchmarkTarget.from_object(document)
        self.assertEqual(target.body["object_id"], "target-template")
        self.assertEqual(target.body["payload"]["target_id"], "target-template")
        self.assertEqual(target.body["payload"]["manifest_id"], "manifest-to-replace")
        self.assertEqual(target.body["payload"]["catalog_observation_id"], "observation-to-replace")
        self.assertEqual(target.body["payload"]["isolation"], "process-isolated-v1")
        self.assertIn("cannot be imported as-is", (ROOT / "docs" / "platform-benchmark-qualification.md").read_text(encoding="utf-8"))
        self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?i)(api[_-]?key|password|bearer|secret)\s*[:=]")

    def test_copyable_endpoint_example_matches_schema_and_digest(self):
        path = ROOT / "examples" / "v1" / "endpoint-manifest-mixed.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        schema = json.loads((ROOT / "src" / "forgecommand" / "schemas" / "endpoint-manifest-v1.schema.json").read_text(encoding="utf-8"))
        validate(document, schema)
        self.assertEqual(document["object_id"], document["payload"]["manifest_id"])
        self.assertEqual(len(document["payload"]["endpoints"]), 3)
        targets = [entry["target"] for entry in document["payload"]["endpoints"]]
        self.assertTrue(any(target.startswith("http://127.0.0.1:") for target in targets))
        self.assertTrue(any(target.startswith("https://10.33.") for target in targets))
        self.assertTrue(any(target.startswith("https://10.8.") for target in targets))
        canonical = json.dumps(document["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertEqual(document["payload_sha256"], hashlib.sha256(canonical).hexdigest())
        self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?i)(api[_-]?key|password|bearer|secret)\s*[:=]")

    def test_operator_local_launcher_is_not_described_in_the_repository(self):
        # The operator's private workstation launcher is not part of the product.
        # Its names must not appear in any tracked file.
        banned = re.compile(r"tmux-config|example-tmux|example-mux|switch-inference-profile|tmux-integration", re.IGNORECASE)
        listing = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=False)
        if listing.returncode == 0 and listing.stdout:
            names = [name for name in listing.stdout.decode("utf-8").split("\0") if name]
        else:
            names = [str(path.relative_to(ROOT)) for path in ROOT.rglob("*") if path.is_file() and ".git" not in path.relative_to(ROOT).parts]
        self_name = Path(__file__).resolve().relative_to(ROOT).as_posix()
        offenders = []
        for name in names:
            if name == self_name:
                continue
            path = ROOT / name
            if banned.search(name):
                offenders.append(name)
                continue
            if not path.is_file() or path.is_symlink():
                continue
            match = banned.search(path.read_bytes().decode("utf-8", errors="ignore"))
            if match:
                offenders.append(f"{name}: {match.group(0)}")
        self.assertEqual(offenders, [], "Remove the operator's local launcher details from these tracked files.")


if __name__ == "__main__":
    unittest.main()
