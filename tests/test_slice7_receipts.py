"""Deterministic Slice-7 receipt tests; observer is always injected."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

from forgecommand.errors import ConfigurationError, ConductorError
from forgecommand.queries import QueryService
from tests.environment_advance_fixture import ReceiptFixture
from tests.environment_advance_fixture import reload_controller
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SliceSevenReceiptTests(ReceiptFixture):
    def test_real_observer_verifies_only_registered_local_bare_authority(self) -> None:
        bare = self._registered_local_bare_authority()
        _execution, intent = self._approved(remote_url=str(bare))
        row = self.controller.db.query(
            "SELECT integration_jobs.integration_sha,worktree_path FROM environment_publication_intents "
            "JOIN integration_jobs USING(integration_job_id) WHERE intent_id=?", (intent,),
        )[0]
        # This is a disposable test fixture's operator-side local setup, not a
        # controller publication operation.  It makes the exact approved SHA
        # observable at the bare authority without invoking git push.
        subprocess.run(["git", "-C", str(bare), "fetch", "--no-tags", str(row["worktree_path"]), row["integration_sha"]], check=True)
        subprocess.run(["git", "-C", str(bare), "update-ref", "refs/heads/manual-release", row["integration_sha"]], check=True)
        verified = self.controller.verify_environment_publication(
            intent, idempotency_key="real-local-bare", actor="operator", reason="independent local observation",
        )
        self.assertEqual("VERIFIED", verified["receipt_state"])
        self.assertEqual([], self.controller.db.query("SELECT * FROM remote_operations"))

    def test_local_file_protocol_is_denied_without_exact_registered_authority(self) -> None:
        bare = Path(self.temp.name) / "unregistered-authority.git"
        subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "remote", "add", "origin", str(bare)], check=True)
        repo = self.controller.registry.get("example/forgecommand")
        self.assertIsNone(self.controller._registered_local_bare_publication_authority(
            repo, remote="origin", configured_url=str(bare),
        ))
        result = self.controller._publication_exact_ref_observer(
            checkout=str(self.repo), remote="origin", ref="refs/heads/manual-release",
        )
        self.assertEqual("UNKNOWN", result["outcome"])

    def test_registered_local_authority_rejects_relative_nonbare_and_wrong_remote(self) -> None:
        bare = self._registered_local_bare_authority()
        repo = self.controller.registry.get("example/forgecommand")
        self.assertEqual(str(bare), self.controller._registered_local_bare_publication_authority(
            repo, remote="origin", configured_url=str(bare),
        ))
        self.assertIsNone(self.controller._registered_local_bare_publication_authority(
            repo, remote="other", configured_url=str(bare),
        ))
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["remote_url"] = "."
        registry_path.write_text(json.dumps(registry))
        relative = reload_controller(self.controller_root).registry.get("example/forgecommand")
        self.assertIsNone(self.controller._registered_local_bare_publication_authority(
            relative, remote="origin", configured_url=".",
        ))

    def test_registered_normal_checkout_git_dir_is_not_a_bare_authority(self) -> None:
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["remote_url"] = str(self.repo / ".git")
        registry_path.write_text(json.dumps(registry))
        self.controller = reload_controller(self.controller_root)
        repo = self.controller.registry.get("example/forgecommand")
        self.assertIsNone(self.controller._registered_local_bare_publication_authority(
            repo, remote="origin", configured_url=str(self.repo / ".git"),
        ))
        _execution, intent = self._approved(remote_url=str(self.repo / ".git"))
        observer = Mock(return_value={"outcome":"OBSERVED", "sha":"f" * 40})
        self.controller._publication_exact_ref_observer = observer
        result = self.controller.verify_environment_publication(
            intent, idempotency_key="nonbare-git-dir", actor="operator", reason="must not probe checkout metadata",
        )
        self.assertEqual("UNKNOWN", result["receipt_state"])
        observer.assert_not_called()
        self.controller.contract_ledger_replay()

    def test_alias_swap_after_authority_check_keeps_real_observer_pinned(self) -> None:
        authority = self._registered_local_bare_authority()
        decoy = Path(self.temp.name) / "decoy-authority.git"
        subprocess.run(["git", "init", "-q", "--bare", str(decoy)], check=True)
        _execution, intent = self._approved(remote_url=str(authority))
        row = self.controller.db.query(
            "SELECT integration_jobs.integration_sha,worktree_path FROM environment_publication_intents "
            "JOIN integration_jobs USING(integration_job_id) WHERE intent_id=?", (intent,),
        )[0]
        subprocess.run(["git", "-C", str(authority), "fetch", "--no-tags", str(row["worktree_path"]), row["integration_sha"]], check=True)
        subprocess.run(["git", "-C", str(authority), "update-ref", "refs/heads/manual-release", row["integration_sha"]], check=True)
        observer = self.controller._publication_exact_ref_observer

        def swap_alias_then_observe(**kwargs):
            subprocess.run(["git", "-C", str(self.repo), "remote", "set-url", "origin", str(decoy)], check=True)
            return observer(**kwargs)

        self.controller._publication_exact_ref_observer = swap_alias_then_observe
        result = self.controller.verify_environment_publication(
            intent, idempotency_key="alias-swap", actor="operator", reason="pinned observation",
        )
        self.assertEqual("VERIFIED", result["receipt_state"])
        observation = self.controller.db.query(
            "SELECT probe_argv_digest FROM environment_publication_observations WHERE intent_id=?", (intent,),
        )[0]
        expected = self.controller._publication_probe_argv(
            checkout=str(self.repo), remote=str(authority), ref="refs/heads/manual-release",
        )
        from forgecommand.publication import digest
        self.assertEqual(digest(expected), observation["probe_argv_digest"])
        self.assertEqual(["ls-remote", "--refs", "--", str(authority), "refs/heads/manual-release"], expected[-5:], "EXEC-05: the remote follows --")
        self.assertIn("core.fsmonitor=false", expected, "EXEC-05: the probe runs under the hardened Git settings")
        self.controller.contract_ledger_replay()

    def test_attestation_is_recorded_only_and_exact_retry(self) -> None:
        _execution, intent = self._approved()
        record = self.controller.attest_environment_publication(intent, idempotency_key="attest-1", attestation="operator pushed it", actor="operator", reason="receipt")
        self.assertEqual("RECORDED", record["receipt_state"])
        self.assertEqual("RECORDED", self.controller.environment_publication_status(intent)["receipt_state"])
        self.assertTrue(self.controller.attest_environment_publication(intent, idempotency_key="attest-1", attestation="operator pushed it", actor="operator", reason="receipt")["idempotent_replay"])
        with self.assertRaises(ConductorError):
            self.controller.attest_environment_publication(intent, idempotency_key="attest-1", attestation="different", actor="operator", reason="receipt")
        sha = self.controller.db.query("SELECT integration_sha FROM environment_publication_intents WHERE intent_id=?", (intent,))[0]["integration_sha"]
        self.controller._publication_exact_ref_observer = Mock(return_value={"outcome":"OBSERVED", "sha":sha})
        verified = self.controller.verify_environment_publication(intent, idempotency_key="verify-after-attest", actor="operator", reason="verify")
        self.assertEqual("VERIFIED", verified["receipt_state"])
        self.controller.contract_ledger_replay()
        chain = self.controller.db.query("SELECT publication_id,predecessor_publication_id FROM manual_publication_records ORDER BY sequence_id")
        self.assertEqual(chain[-2]["publication_id"], chain[-1]["predecessor_publication_id"])

    def test_read_only_publication_detail_paginates_successor_receipts(self) -> None:
        _execution, intent = self._approved()
        self.controller.attest_environment_publication(
            intent, idempotency_key="attest-dashboard", attestation="operator pushed it",
            actor="operator", reason="receipt",
        )
        query = QueryService(self.controller.db.path)
        first = query.project("publication", identifier=intent, limit=1, offset=0)["data"]
        second = query.project("publication", identifier=intent, limit=1, offset=1)["data"]
        self.assertTrue(first["receipts_has_more"])
        self.assertEqual(first["receipts_next_offset"], 1)
        self.assertNotEqual(first["receipts"][0]["publication_id"], second["receipts"][0]["publication_id"])
        self.assertFalse(second["receipts_has_more"])

    def test_fake_observer_match_is_verified_without_push(self) -> None:
        _execution, intent = self._approved()
        sha = self.controller.db.query("SELECT integration_sha FROM environment_publication_intents WHERE intent_id=?", (intent,))[0]["integration_sha"]
        self.controller._publication_exact_ref_observer = Mock(return_value={"outcome":"OBSERVED", "sha":sha})
        result = self.controller.verify_environment_publication(intent, idempotency_key="verify-1", actor="operator", reason="verify")
        self.assertEqual("VERIFIED", result["receipt_state"])
        self.assertEqual(0, len(self.controller.db.query("SELECT * FROM remote_operations")))
        self.assertTrue(self.controller.verify_environment_publication(intent, idempotency_key="verify-2", actor="operator", reason="again")["idempotent_replay"])

    def test_replay_rejects_forged_observation_operational_audit_body(self) -> None:
        _execution, intent = self._approved()
        sha = self.controller.db.query("SELECT integration_sha FROM environment_publication_intents WHERE intent_id=?", (intent,))[0]["integration_sha"]
        self.controller._publication_exact_ref_observer = Mock(return_value={"outcome":"OBSERVED", "sha":sha})
        self.controller.verify_environment_publication(intent, idempotency_key="verify-audit", actor="operator", reason="verify")
        with self.controller.db.transaction() as connection:
            # Simulated tampering: the physical trigger that now forbids this is lifted and restored around the forgery.
            connection.execute("DROP TRIGGER audit_events_immutable_update")
            connection.execute("UPDATE audit_events SET details_json=? WHERE event_type='ENVIRONMENT_PUBLICATION_OBSERVED'", (json.dumps({"intent_id":intent,"publication_id":self.controller.db.query("SELECT publication_id FROM environment_publication_observations")[0]["publication_id"],"request_digest":self.controller.db.query("SELECT request_digest FROM environment_publication_observations")[0]["request_digest"],"evidence_digest":"0"*64,"forged_extra":True}),))
            connection.execute("CREATE TRIGGER audit_events_immutable_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
        with self.assertRaises(ConfigurationError): self.controller.contract_ledger_replay()

    def test_recored_attestation_then_matching_probe_becomes_verified(self) -> None:
        _execution, intent = self._approved()
        recorded = self.controller.attest_environment_publication(intent, idempotency_key="attest-before-verify", attestation="operator ran the displayed command", actor="operator", reason="record")
        self.assertEqual("RECORDED", recorded["receipt_state"])
        sha = self.controller.db.query("SELECT integration_sha FROM environment_publication_intents WHERE intent_id=?", (intent,))[0]["integration_sha"]
        self.controller._publication_exact_ref_observer = Mock(return_value={"outcome": "OBSERVED", "sha": sha})
        verified = self.controller.verify_environment_publication(intent, idempotency_key="verify-after-attest", actor="operator", reason="independent check")
        self.assertEqual("VERIFIED", verified["receipt_state"])
        self.assertEqual(2, len(self.controller.db.query("SELECT * FROM environment_publication_observations WHERE intent_id=?", (intent,))))

    def test_observer_diverged_and_unknown_outcomes_are_preserved_without_raw_output(self) -> None:
        unknowns = (
            {"outcome": "UNKNOWN", "failure_class": "ABSENT"},
            {"outcome": "UNKNOWN", "failure_class": "MALFORMED", "stdout": "secret-output", "stderr": "credential=hidden"},
            {"outcome": "UNKNOWN", "failure_class": "TIMEOUT"},
            {"outcome": "UNKNOWN", "failure_class": "AUTHENTICATION_UNAVAILABLE"},
            {"outcome": "UNKNOWN", "failure_class": "NETWORK_UNAVAILABLE"},
        )
        for index, observed in enumerate(unknowns):
            with self.subTest(failure_class=observed["failure_class"]):
                if index:
                    self.tearDown(); self.setUp()
                _execution, intent = self._approved()
                self.controller._publication_exact_ref_observer = Mock(return_value=observed)
                result = self.controller.verify_environment_publication(intent, idempotency_key="unknown-" + str(index), actor="operator", reason="probe")
                self.assertEqual("UNKNOWN", result["receipt_state"])
                row = self.controller.db.query("SELECT payload_json FROM environment_publication_observations WHERE intent_id=?", (intent,))[0]
                payload = json.loads(row["payload_json"])
                self.assertNotIn("stdout", payload); self.assertNotIn("stderr", payload); self.assertNotIn("secret-output", row["payload_json"])
            if index:
                self.tearDown()

    def test_observer_different_sha_is_diverged_and_terminal_head_does_not_append(self) -> None:
        _execution, intent = self._approved()
        self.controller._publication_exact_ref_observer = Mock(return_value={"outcome": "OBSERVED", "sha": "f" * 40})
        result = self.controller.verify_environment_publication(intent, idempotency_key="diverged-1", actor="operator", reason="probe")
        self.assertEqual("DIVERGED", result["receipt_state"])
        count = len(self.controller.db.query("SELECT * FROM environment_publication_observations WHERE intent_id=?", (intent,)))
        replay = self.controller.verify_environment_publication(intent, idempotency_key="diverged-2", actor="operator", reason="second probe")
        self.assertEqual("DIVERGED", replay["receipt_state"])
        self.assertEqual(count, len(self.controller.db.query("SELECT * FROM environment_publication_observations WHERE intent_id=?", (intent,))))

    def test_exact_retry_before_probe_is_idempotent_and_does_not_probe_twice(self) -> None:
        _execution, intent = self._approved()
        sha = self.controller.db.query("SELECT integration_sha FROM environment_publication_intents WHERE intent_id=?", (intent,))[0]["integration_sha"]
        observer = Mock(return_value={"outcome": "OBSERVED", "sha": sha})
        self.controller._publication_exact_ref_observer = observer
        first = self.controller.verify_environment_publication(intent, idempotency_key="same-key", actor="operator", reason="probe")
        second = self.controller.verify_environment_publication(intent, idempotency_key="same-key", actor="operator", reason="probe")
        self.assertFalse(first["idempotent_replay"]); self.assertTrue(second["idempotent_replay"])
        self.assertEqual(1, observer.call_count)
        with self.assertRaises(ConductorError):
            self.controller.verify_environment_publication(intent, idempotency_key="same-key", actor="operator", reason="changed request")
