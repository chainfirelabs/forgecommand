"""P8-04 b1a-1c: an environment node check binds to the node's own repository and its program is inspected before it runs.

A spec check ``<member_id>/<name>`` is the catalog check ``<member's repository id>/<name>`` (contract 14.6 as amended by R7-3); the 15.3 owner rule decides
whether the entry binds.  The rule is enforced at the preview, at creation, at dispatch and at run.  Fakes only: the Slice-6 environment fixture (ACP launch
faked).  No port is opened.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import check_catalog
from forgecommand.check_catalog import resolve_node_checks
from forgecommand.environment_preview import authority_export, inspect, preview
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.verification import CatalogCheck
from tests import fast_fixtures
from tests.check_sandbox_double import passthrough_check_argv  # noqa: F401  (the fixture installs it)
from tests.environment_advance_fixture import EnvironmentAdvanceFixture

CHECK = "example/forgecommand/controller"
TRUE = ["/usr/bin/python3", "-m", "compileall", "src"]      # a program the real inspection accepts and the ACP command policy allows


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def catalog(**checks: dict) -> dict:
    return {"check_catalog": {"schema_version": "1.0", "checks": checks}}


class OwnerRuleTests(unittest.TestCase):
    PAIRING = {"service": "org/service"}

    def test_bound_entry_for_the_members_repository_resolves_the_spec_id(self) -> None:
        policy = catalog(**{"org/service/controller": {"argv": TRUE, "repository": "org/service"}})
        digest, resolved = resolve_node_checks(policy, ["service/controller"], self.PAIRING)
        self.assertEqual(check_catalog.resolve(policy, [])[0], digest)
        self.assertEqual([{"check_id": "service/controller", "argv": TRUE, "command_digest": check_catalog.argv_sha256(TRUE)}], resolved)

    def test_unbound_entry_whose_owner_is_the_full_repository_id_is_accepted(self) -> None:
        policy = catalog(**{"org/service/controller": {"argv": TRUE}})
        self.assertEqual(["service/controller"], [item["check_id"] for item in resolve_node_checks(policy, ["service/controller"], self.PAIRING)[1]])

    def test_a_legacy_member_named_entry_is_not_the_check(self) -> None:
        policy = catalog(**{"service/controller": {"argv": TRUE}})
        with self.assertRaises(ConfigurationError) as caught:
            resolve_node_checks(policy, ["service/controller"], self.PAIRING)
        self.assertIn("forgecommand policy set check org/service/controller -- PROGRAM", str(caught.exception))

    def test_another_repositorys_check_is_refused(self) -> None:
        policy = catalog(**{"other/service/controller": {"argv": TRUE, "repository": "other/service"}})
        with self.assertRaises(ConfigurationError) as caught:
            resolve_node_checks(policy, ["service/controller"], self.PAIRING)
        self.assertIn("org/service/controller", str(caught.exception))

    def test_unbound_single_segment_owner_is_blocked_with_the_rename_words(self) -> None:
        policy = catalog(**{"service/controller": {"argv": TRUE}})
        with self.assertRaises(ConfigurationError) as caught:       # the repository's full id is the single segment `service`
            resolve_node_checks(policy, ["svc/controller"], {"svc": "service"})
        words = str(caught.exception)
        self.assertIn("cannot tell which repository", words)
        self.assertIn("forgecommand policy set check service/controller -- PROGRAM [ARG ...]", words)
        self.assertNotIn("herdr", words.lower())

    def test_a_spec_check_of_another_member_or_with_a_further_slash_is_refused(self) -> None:
        policy = catalog(**{"org/service/a/b": {"argv": TRUE}, "org/service/controller": {"argv": TRUE, "repository": "org/service"}})
        for spec in ("service/a/b", "other/controller", "controller"):
            with self.subTest(spec=spec), self.assertRaises(ConfigurationError):
                resolve_node_checks(policy, [spec], self.PAIRING)


class EnvironmentBindingTests(EnvironmentAdvanceFixture):
    def setUp(self) -> None:
        super().setUp()

    def _policy_files(self, mutate) -> tuple[Path, Path]:
        mutate(self.controller.policy_body["check_catalog"]["checks"])      # the authority export is derived from the controller's own catalog
        authority = self.controller.environment_authority_export()
        authority_path, policy_path = Path(self.temp.name) / "binding-authority.json", Path(self.temp.name) / "binding-policy.json"
        authority_path.write_text(json.dumps(authority))
        _entries, policy, _digest = authority_export(authority)
        policy_path.write_text(json.dumps(policy))
        return authority_path, policy_path

    def _changed_result(self) -> str:
        execution_id, packet, result_path = self._bound_result_attempt(reviewer=True)
        base = self.controller.db.query("SELECT base_sha FROM attempts")[0]["base_sha"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        (worktree / "src" / "fixture.py").write_text("value = 2\n")
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(self._complete_result(packet, status="SUCCESS", base_sha=base, changed_files=["src/fixture.py"])))
        self.controller.environment_review_runner = lambda request: {"decision": "PASS", "summary": "approved", "findings": [], "rework_instructions": []}
        return execution_id

    def test_preview_refuses_another_repositorys_shared_check_before_confirmation(self) -> None:
        def another(checks: dict) -> None:
            checks.clear()
            checks["other/forgecommand/controller"] = {"argv": list(TRUE), "repository": "other/forgecommand"}
        authority_path, policy_path = self._policy_files(another)
        with self.assertRaises(ConfigurationError) as caught:
            preview(inspect([self.repo], registry_path=authority_path, policy_path=policy_path), policy_path=policy_path)
        self.assertIn(f"forgecommand policy set check {CHECK} -- PROGRAM", str(caught.exception))
        self.assertEqual(0, len(self.controller.db.query("SELECT 1 FROM environment_sagas")))

    def test_preview_accepts_an_unbound_entry_whose_owner_is_the_full_repository_id(self) -> None:
        authority_path, policy_path = self._policy_files(lambda checks: checks.__setitem__(CHECK, {"argv": list(TRUE)}))      # (unbound: its owner is the full repository id)
        prepared = preview(inspect([self.repo], registry_path=authority_path, policy_path=policy_path), policy_path=policy_path)
        self.assertEqual(["forgecommand/controller"], prepared.envelope["payload"]["environment_spec"]["payload"]["repositories"][0]["checks"])

    def test_creation_through_node_verification_inspects_the_program_before_it_runs(self) -> None:
        execution_id = self._changed_result()
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        self.assertEqual([CatalogCheck(CHECK, tuple(TRUE))], self.controller._environment_immutable_required_checks(attempt_id, worktree))  # noqa: SLF001 - the run-time check resolution under test is private to the saga mixin
        from forgecommand import check_program_rules
        real = check_program_rules.resolve_and_inspect
        seen: list[str] = []
        with patch("forgecommand.verification.check_program_rules.resolve_and_inspect", side_effect=lambda path, **kw: seen.append(path) or real(path, **kw)):
            nodes = self.controller.environment_advance(execution_id)
        self.assertTrue(seen and set(seen) == {TRUE[0]}, f"the program is inspected before each spawn (node verification and integration): {seen}")
        self.assertNotIn("blocked", nodes[0])
        self.assertNotIn(self.controller.db.query("SELECT state FROM tasks")[0]["state"], {"VERIFYING_CODE", "REWORK"})
        self.assertIn("NODE_VERIFIED_CHANGED", [row["event_type"] for row in self.controller.db.query("SELECT event_type FROM environment_execution_events")])

    def test_the_run_refuses_an_entry_that_stopped_binding_or_changed_its_program(self) -> None:
        self._bound_result_attempt(reviewer=True)
        attempt_id = self.controller.db.query("SELECT attempt_id FROM attempts")[0]["attempt_id"]
        worktree = Path(self.controller.db.query("SELECT worktree_path FROM worktrees")[0]["worktree_path"])
        checks = self.controller.policy_body["check_catalog"]["checks"]
        entry = dict(checks[CHECK])
        checks[CHECK] = {**entry, "argv": ["/usr/bin/python3", "-m", "compileall", "tests"]}
        with self.assertRaisesRegex(ConductorError, "changed since this environment was confirmed"):
            self.controller._environment_immutable_required_checks(attempt_id, worktree)  # noqa: SLF001 - the run-time check resolution under test is private to the saga mixin
        del checks[CHECK]
        with self.assertRaisesRegex(ConductorError, "refused before it runs"):
            self.controller._environment_immutable_required_checks(attempt_id, worktree)  # noqa: SLF001 - the run-time check resolution under test is private to the saga mixin

    def test_registry_mutated_after_creation_stops_the_next_dispatch_and_runs_nothing(self) -> None:
        execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["other/forgecommand"] = registry["repositories"].pop("example/forgecommand")
        registry_path.write_text(json.dumps(registry))
        self.controller = type(self.controller).from_root(self.controller_root)
        started, ran = Mock(side_effect=AssertionError("nothing may launch")), Mock(side_effect=AssertionError("no check may run"))
        self.controller._start_acp_runtime = started  # noqa: SLF001 - stub the agent-tool start so dispatch stops before any process
        with patch("forgecommand.controller.run_checks", ran), patch("forgecommand.verification.run_checks", ran):
            try:
                result = self.controller.environment_advance(execution_id)
            except Exception:       # noqa: BLE001  (a refusal may also be raised; either way nothing was claimed)
                result = None
        if result is not None:
            self.assertTrue(result[0].get("blocked"), result)
        started.assert_not_called()
        ran.assert_not_called()
        self._zero_ownership()

    def test_a_legacy_snapshot_is_refused_at_its_next_dispatch(self) -> None:
        """An execution created before the upgrade named the check by the member (``forgecommand/controller``, bound to nothing)."""
        checks = self.controller.policy_body["check_catalog"]["checks"]
        del checks[CHECK]
        checks["forgecommand/controller"] = {"argv": list(TRUE)}

        def legacy(policy, spec_checks, pairing):
            return check_catalog.resolve(policy, spec_checks)

        with patch("forgecommand.check_catalog.resolve_node_checks", legacy), patch("forgecommand.contract_ledger.resolve_node_checks", legacy):
            execution_id = self._queued_execution()
        self._activate_eligible_fleet()
        started, ran = Mock(side_effect=AssertionError("nothing may launch")), Mock(side_effect=AssertionError("no check may run"))
        self.controller._start_acp_runtime = started  # noqa: SLF001 - stub the agent-tool start so dispatch stops before any process
        with patch("forgecommand.controller.run_checks", ran):
            result = self.controller.environment_advance(execution_id)
        self.assertEqual(["CHECK_OWNER_MISMATCH"], result[0]["blocked"])
        started.assert_not_called()
        ran.assert_not_called()
        self._zero_ownership()


if __name__ == "__main__":
    unittest.main()
