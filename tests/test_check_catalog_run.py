"""P8-04 b1a-1b: catalog checks run structured and are inspected immediately before each spawn (inline and attempt check job); the 15.3 owner rule; the upgrade path."""
from __future__ import annotations

import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import check_program_rules, verification
from forgecommand.check_runs import CheckRunService, checks_digest, encode_checks
from forgecommand.errors import PolicyBlocked
from forgecommand.verification import CatalogCheck, command_of, run_checks
from forgecommand.verification_flow import VerificationFlowMixin
from tests import check_program_fake

ARGV = ("/usr/bin/example-tool", "--strict")
FULL = SimpleNamespace(minimum_verification="FULL")


def echo_factory(command: str, worktree: Path) -> list[str]:
    return ["/usr/bin/printf", "%s", command]       # nothing is run for real: the output is the shell text the sandbox would have been given


class Seam(unittest.TestCase):
    def setUp(self) -> None:
        self.fs = check_program_fake.normal()
        real = check_program_rules.resolve_and_inspect
        patcher = mock.patch("forgecommand.verification.check_program_rules.resolve_and_inspect", lambda path, *, fs=self.fs: real(path, fs=fs))
        patcher.start()
        self.addCleanup(patcher.stop)


class InlineTests(Seam):
    def test_catalog_check_runs_resolved_paths_and_records_the_joined_argv(self) -> None:
        [result] = run_checks(Path("."), [CatalogCheck("o/r/lint", ARGV)], argv_factory=echo_factory)
        self.assertEqual(shlex.join(ARGV), result.command)
        self.assertTrue(result.passed)
        self.assertEqual("exec -a /usr/bin/example-tool /usr/bin/example-tool --strict", result.output)

    def test_group_writable_after_creation_is_unavailable_and_stops(self) -> None:
        check = CatalogCheck("o/r/lint", ARGV)
        self.fs.nodes["/usr/bin/example-tool"].st_mode |= 0o020
        results = run_checks(Path("."), [check, "echo later"], argv_factory=echo_factory)
        self.assertEqual(1, len(results), "a refused check ends the run like any unavailable check")
        self.assertFalse(results[0].passed)
        self.assertEqual(126, results[0].returncode)
        self.assertIn("writable by its group", results[0].output)
        self.assertIn("forgecommand policy set check o/r/lint -- PROGRAM", results[0].output)
        self.assertEqual(shlex.join(ARGV), results[0].command)

    def test_task_strings_keep_todays_behaviour(self) -> None:
        [result] = run_checks(Path("."), ["python3 -m x"], argv_factory=echo_factory)
        self.assertEqual("python3 -m x", result.output)

    def test_command_of(self) -> None:
        self.assertEqual("a b", command_of("a b"))
        self.assertEqual(shlex.join(ARGV), command_of(CatalogCheck("i", list(ARGV))))     # type: ignore[arg-type]


class AttemptJobTests(Seam):
    def run_job(self, checks: list) -> dict:
        written: list[dict] = []
        service = CheckRunService(lambda: None, start_thread=lambda work: work())
        service._write = lambda target, target_id, job_id, record: written.append(record) or True      # type: ignore[method-assign]  # noqa: SLF001 - the test captures the job record the service would write
        job = service.new_job(head_sha="h", commands=checks, target="attempt", target_id="a1")
        self.fs.nodes["/usr/bin/example-tool"].st_mode |= 0o020          # after the job was created, before its process starts
        with mock.patch("forgecommand.check_runs.run_checks", lambda worktree, commands, stop=None: run_checks(worktree, commands, argv_factory=echo_factory)):
            service.submit("a1", job, Path("."), checks)
        self.assertTrue(written)
        return {"service": service, "job": job, "record": written[0]}

    def test_program_made_group_writable_after_job_creation_is_unavailable(self) -> None:
        checks = [CatalogCheck("o/r/lint", ARGV)]
        out = self.run_job(checks)
        [result] = out["record"]["results"]
        self.assertFalse(result["passed"])
        self.assertIn("writable by its group", result["output"])
        job = {**out["job"], **out["record"]}
        action, results = out["service"].decide(job, head_sha="h", commands=checks, target="attempt", target_id="a1")
        self.assertEqual("collect", action)
        self.assertFalse(all(item.passed for item in results), "FULL fails closed: the stored result is a failure, never a pass")

    def test_job_stores_strings_and_objects_and_an_argv_edit_starts_a_new_job(self) -> None:
        service = CheckRunService(lambda: None, start_thread=lambda work: None)
        checks = ["task check", CatalogCheck("o/r/lint", ARGV)]
        job = service.new_job(head_sha="h", commands=checks, target="attempt", target_id="a1")
        self.assertEqual(["task check", {"check_id": "o/r/lint", "argv": list(ARGV)}], job["commands"])
        self.assertEqual(checks_digest(checks), job["checks_digest"])
        edited = ["task check", CatalogCheck("o/r/lint", ("/usr/bin/example-tool", "--lax"))]
        self.assertNotEqual(checks_digest(checks), checks_digest(edited))
        self.assertNotEqual(checks_digest(checks), checks_digest(["task check", CatalogCheck("o/r/other", ARGV)]))
        done = {**job, "state": "DONE", "results": [{"command": command_of(c), "passed": True, "returncode": 0, "output": "", "timed_out": False} for c in checks]}
        self.assertEqual("collect", service.decide(done, head_sha="h", commands=checks, target="attempt", target_id="a1")[0])
        self.assertEqual(("start", "the required checks changed"), service.decide(done, head_sha="h", commands=edited, target="attempt", target_id="a1"))

    def test_o13_a_job_written_before_the_upgrade_is_discarded(self) -> None:
        import hashlib
        import json
        service = CheckRunService(lambda: None, start_thread=lambda work: None)
        old_digest = hashlib.sha256(json.dumps(["x"], separators=(",", ":")).encode()).hexdigest()
        old = {"id": "j", "state": "DONE", "head_sha": "h", "checks_digest": old_digest, "commands": ["x"], "target": "attempt", "target_id": "a1",
               "results": [{"command": "x", "passed": True, "returncode": 0, "output": "", "timed_out": False}]}
        self.assertEqual(("start", "the required checks changed"), service.decide(old, head_sha="h", commands=["x"], target="attempt", target_id="a1"))
        self.assertEqual([], encode_checks([]))

    def test_s2_a_checks_v2_done_record_stored_before_the_in_pod_inspection_is_not_collected(self) -> None:
        """Sol repair S2: the old Kubernetes fallback stored a DONE record with no attestation under the checks-v2 digest; it matched head, digest and commands, so it would have been collected."""
        import hashlib
        import json
        service = CheckRunService(lambda: None, start_thread=lambda work: None)
        checks = ["task check", CatalogCheck("o/r/lint", ARGV)]
        old_digest = hashlib.sha256(b"checks-v2:" + json.dumps(encode_checks(checks), separators=(",", ":"), sort_keys=True).encode()).hexdigest()
        old = {"id": "j", "state": "DONE", "head_sha": "h", "checks_digest": old_digest, "commands": encode_checks(checks), "target": "attempt", "target_id": "a1",
               "results": [{"command": command_of(c), "passed": True, "returncode": 0, "output": "", "timed_out": False} for c in checks]}
        self.assertNotEqual(old_digest, checks_digest(checks))
        self.assertEqual(("start", "the required checks changed"), service.decide(old, head_sha="h", commands=checks, target="attempt", target_id="a1"))
        current = {**old, "checks_digest": checks_digest(checks)}
        self.assertEqual("collect", service.decide(current, head_sha="h", commands=checks, target="attempt", target_id="a1")[0], "a record written under the current digest is still collected")


class OwnerRuleTests(unittest.TestCase):
    def flow(self, checks: dict) -> SimpleNamespace:
        return SimpleNamespace(policy_body={"check_catalog": {"schema_version": "1.0", "checks": checks}})

    def depth(self, checks: dict, repository: str, required: list | None = None) -> list:
        return VerificationFlowMixin._checks_for_depth(self.flow(checks), FULL, repository, required or [], environment_task=False)      # type: ignore[arg-type]  # noqa: SLF001 - the test drives the check-set rule directly

    def test_unbound_full_owner_binds_exactly_that_owner(self) -> None:
        checks = {"org/service/lint": {"argv": ["/usr/bin/x"]}}
        self.assertEqual([CatalogCheck("org/service/lint", ("/usr/bin/x",))], self.depth(checks, "org/service"))
        with self.assertRaises(PolicyBlocked):
            self.depth(checks, "org/other")

    def test_unbound_single_segment_owner_blocks_with_the_rename(self) -> None:
        checks = {"service/lint": {"argv": ["/usr/bin/x"]}}
        for repository in ("org-a/service", "service"):
            with self.subTest(repository=repository), self.assertRaises(PolicyBlocked) as caught:
                self.depth(checks, repository)
            words = str(caught.exception)
            self.assertIn(f"forgecommand policy set check {repository}/lint -- PROGRAM", words)
            self.assertIn("On the Admin page: Policies > Checks, choose Add a check for " + repository + " named lint", words)
            if repository == "service":      # the new id is the old id, so there is nothing to remove afterwards
                self.assertNotIn("--remove", words)
            else:
                self.assertIn("forgecommand policy set check service/lint --remove", words)
        with self.assertRaises(PolicyBlocked) as unrelated:       # a repository the short name does not match gets the ordinary empty-set refusal
            self.depth(checks, "org/billing")
        self.assertIn("FULL verification is required", str(unrelated.exception))
        self.assertIn("Policies > Checks > Add a check", str(unrelated.exception))

    def test_bound_entry_binds_only_its_repository(self) -> None:
        checks = {"org/service/lint": {"argv": ["/usr/bin/x"], "repository": "org/service"}}
        self.assertEqual(1, len(self.depth(checks, "org/service")))
        with self.assertRaises(PolicyBlocked):
            self.depth(checks, "other/service")

    def test_o9_catalog_check_replaces_an_equal_task_string_never_the_reverse(self) -> None:
        checks = {"org/service/lint": {"argv": ["/usr/bin/x", "-q"]}}
        merged = self.depth(checks, "org/service", ["/usr/bin/x -q", "other"])
        self.assertEqual(["other", CatalogCheck("org/service/lint", ("/usr/bin/x", "-q"))], merged)


class LiteralArgumentTests(unittest.TestCase):
    def test_hostile_argument_reaches_the_program_literally_through_bash_without_a_sandbox(self) -> None:
        """Sol repair S5: no bubblewrap here; the exact shell text exec_command builds runs through bash against an argument-capturing helper."""
        hostile = "a'b$(id);*\"c"
        with tempfile.TemporaryDirectory() as base:
            helper = Path(base) / "capture"
            helper.write_text('#!/bin/sh\nfor argument in "$@"; do printf \'%s\\n\' "$argument"; done\n', encoding="utf-8")
            helper.chmod(0o755)
            resolved = check_program_rules.Resolved(str(helper), str(helper), None, None, "tool")
            text = check_program_rules.exec_command(resolved, [str(helper), "plain", hostile, "$HOME", "x y"])
            completed = subprocess.run(["bash", "-c", text], capture_output=True, text=True, timeout=30, cwd=base, env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}, check=False)
        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual(["plain", hostile, "$HOME", "x y"], completed.stdout.split("\n")[:-1])
        self.assertEqual("", completed.stderr)

    def test_hostile_argument_reaches_the_program_literally(self) -> None:
        if not Path(verification.BWRAP_EXECUTABLE).is_file():
            self.skipTest("bubblewrap is not installed")
        hostile = "a'b$(id);*\"c"
        with tempfile.TemporaryDirectory() as base:
            repo, work = Path(base) / "repo", Path(base) / "wt"
            for command in (["git", "init", "-q", "-b", "main", str(repo)], ["git", "-C", str(repo), "-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "b"],
                            ["git", "-C", str(repo), "worktree", "add", "-q", "-b", "cand", str(work)]):
                subprocess.run(command, check=True, capture_output=True)
            check = CatalogCheck("o/r/echo", ("/usr/bin/printf", "%s", hostile))
            try:
                [result] = run_checks(work, [check], timeout=60)
            except Exception as exc:  # noqa: BLE001
                self.skipTest(f"sandbox not usable here: {exc}")
        if result.returncode == 126 or "bwrap:" in result.output:
            self.skipTest("sandbox not usable here")
        self.assertTrue(result.passed, result.output)
        self.assertEqual(hostile, result.output)


class UpgradeTests(Seam):
    BODY = {"check_catalog": {"schema_version": "1.0", "checks": {"org/svc/lint": {"argv": ["/opt/x", "--strict"]}, "org/svc/ok": {"argv": ["/usr/bin/example-tool"]}}}}

    def test_an_existing_check_outside_usr_is_named_with_the_fix_by_doctor_and_by_the_run(self) -> None:
        self.fs.file("/opt/x")
        problems = check_program_rules.catalog_problems(self.BODY, fs=self.fs)
        self.assertEqual(["org/svc/lint"], [check_id for check_id, _ in problems])
        words = problems[0][1]
        self.assertIn("/opt/x is outside /usr", words)
        self.assertIn("forgecommand policy set check org/svc/lint -- PROGRAM [ARG ...]", words)
        self.assertIn("forgecommand policy set check org/svc/lint --remove", words)
        self.assertIn("On the Admin page: Policies > Checks, find org/svc/lint, then choose Change", words)
        [result] = run_checks(Path("."), [CatalogCheck("org/svc/lint", ("/opt/x", "--strict"))], argv_factory=echo_factory)
        self.assertFalse(result.passed)
        self.assertIn(words, result.output, "the run-time refusal uses the same words as doctor")

    def test_doctor_diagnostic_is_degraded_and_lists_each_check(self) -> None:
        from forgecommand import doctor
        body = {"check_catalog": {"schema_version": "1.0", "checks": {"a/b/one": {"argv": ["/opt/x"]}, "a/b/two": {"argv": ["/srv/y"]}, "a/b/fine": {"argv": ["/usr/bin/example-tool"]}}}}
        real = check_program_rules.resolve_and_inspect
        with mock.patch("forgecommand.check_program_rules.resolve_and_inspect", lambda path, *, fs=None: real(path, fs=self.fs)):
            diagnostic = doctor.catalog_programs_diagnostic(body)
            healthy = doctor.catalog_programs_diagnostic({"check_catalog": {"schema_version": "1.0", "checks": {}}})
        self.assertEqual("DEGRADED", diagnostic.status)
        self.assertEqual(["a/b/one", "a/b/two"], diagnostic.evidence["refused"])
        for needle in ("a/b/one", "a/b/two", "--remove"):
            self.assertIn(needle, diagnostic.reason)
        self.assertEqual("HEALTHY", healthy.status)
        for text in (diagnostic.reason, healthy.reason):        # Sol repair S6: the words say whose programs were inspected
            self.assertIn("this controller host", text)
            self.assertIn("Kubernetes or on an environment node", text)
            self.assertIn("not cover them", text)


if __name__ == "__main__":
    unittest.main()
