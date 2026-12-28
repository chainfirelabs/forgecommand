import tests  # noqa: F401  (defaults FORGECOMMAND_OUTPUT=json: these tests parse CLI stdout)
import json
import copy
import io
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout
from jsonschema import Draft202012Validator

from forgecommand import __version__
from forgecommand.contract_ledger import ContractLedger, EnvironmentPlanRecorded
from forgecommand.database import Database
from forgecommand.environment_preview import _editable, _schema, edit, inspect, preview, reinspect
from forgecommand.errors import ConfigurationError


def digest(value):
    import hashlib
    from forgecommand.environment_contracts import canonical_json_bytes
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


class EnvironmentPreviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name)
        self.paths = []
        for name in ("one", "two"):
            path = self.root / name; path.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True)
            subprocess.run(["git", "-C", str(path), "config", "user.name", "test"], check=True)
            subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.invalid"], check=True)
            (path / "README").write_text(name)
            subprocess.run(["git", "-C", str(path), "add", "README"], check=True)
            subprocess.run(["git", "-C", str(path), "commit", "-qm", "initial"], check=True)
            self.paths.append(path)
        entries = []
        for name, path in zip(("one", "two"), self.paths):
            sha = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True, text=True, capture_output=True).stdout.strip()
            entries.append({"repository_id": "owner/" + name, "member_id": name, "checkout": str(path), "ref": "refs/heads/main", "base_sha": sha, "scopes": [name + "/src/**"], "checks": [name + "/unit"], "context_digest": "a" * 64})
        self.registry = self.root / "registry.json"; self.registry.write_text(json.dumps({"repositories": entries}))
        self.policy = self.root / "policy.json"; self.policy.write_text(json.dumps({"policy_id": "local-policy", "policy_digest": "b" * 64, "qualification_requirements": ["qualified"], "acceptance_criteria": ["passes"]}))
        self.entries = entries

    def _with_check_catalog(self):
        """Give the policy the check catalog a confirmation needs (R49 item 1): each spec check <member>/unit is the catalog check owner/<member>/unit."""
        policy = json.loads(self.policy.read_text())
        policy["check_catalog"] = {"schema_version": "1.0", "checks": {f"owner/{name}/unit": {"argv": ["/bin/true"], "repository": f"owner/{name}"} for name in ("one", "two")}}
        self.policy.write_text(json.dumps(policy))

    def _register_extra_checkout(self, name="three"):
        path = self.root / name; path.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True)
        subprocess.run(["git", "-C", str(path), "config", "user.name", "test"], check=True)
        subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.invalid"], check=True)
        (path / "README").write_text(name)
        subprocess.run(["git", "-C", str(path), "add", "README"], check=True)
        subprocess.run(["git", "-C", str(path), "commit", "-qm", "initial"], check=True)
        sha = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True, text=True, capture_output=True).stdout.strip()
        self.entries.append({"repository_id": "owner/" + name, "member_id": name, "checkout": str(path), "ref": "refs/heads/main", "base_sha": sha, "scopes": [name + "/src/**"], "checks": [name + "/unit"], "context_digest": "a" * 64})
        self.registry.write_text(json.dumps({"repositories": self.entries}))
        self.paths.append(path)
        return path

    def tearDown(self): self.tmp.cleanup()

    def test_two_checkout_preview_is_deterministic_and_edit_is_scoped(self):
        first = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        second = inspect([str(path) for path in reversed(self.paths)], registry_path=self.registry, policy_path=self.policy)
        self.assertEqual(first.digest, second.digest)
        prepared = preview(first, policy_path=self.policy)
        self.assertEqual(prepared.envelope["payload"]["presentation"]["candidate_state"], "NOT_CREATED")
        changed = edit(prepared, {"risk": "HIGH"}, policy_path=self.policy)
        self.assertNotEqual(changed.digest, prepared.digest)
        self.assertEqual(changed.envelope["payload"]["environment_spec"]["payload"]["repositories"], prepared.envelope["payload"]["environment_spec"]["payload"]["repositories"])
        with self.assertRaises(ConfigurationError):
            edit(prepared, {"environment_id": "replacement"}, policy_path=self.policy)

        chained = edit(prepared, {"risk": "HIGH"}, policy_path=self.policy)
        chained_again = edit(chained, {"risk": "CRITICAL"}, policy_path=self.policy)
        # Each desired-state edit has a new immutable EnvironmentSpec identity;
        # the host inspection identity remains anchored to the same facts.
        self.assertNotEqual(chained_again.envelope["payload"]["environment_spec"]["object_id"], prepared.envelope["payload"]["environment_spec"]["object_id"])
        self.assertEqual(chained_again.envelope["payload"]["inspection"]["object_id"], prepared.envelope["payload"]["inspection"]["object_id"])

    def test_one_and_three_checkout_fixtures_are_schema_valid_and_keep_not_created_truth(self):
        one = preview(inspect([str(self.paths[0])], registry_path=self.registry, policy_path=self.policy), policy_path=self.policy)
        self.assertEqual(len(one.envelope["payload"]["environment_spec"]["payload"]["repositories"]), 1)
        self.assertEqual(one.envelope["payload"]["presentation"], {"candidate_sha": None, "candidate_state": "NOT_CREATED", "integration_sha": None, "integration_state": "NOT_CREATED"})
        three_path = self._register_extra_checkout()
        three = preview(inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy), policy_path=self.policy)
        self.assertEqual(len(three.envelope["payload"]["environment_spec"]["payload"]["repositories"]), 3)
        edited = edit(three, {"risk": "HIGH", "acceptance_criteria": ["passes", "reviewed"]}, policy_path=self.policy)
        self.assertEqual(edited.envelope["payload"]["environment_spec"]["payload"]["risk"], "HIGH")
        self.assertEqual(edited.envelope["payload"]["presentation"]["candidate_state"], "NOT_CREATED")
        self.assertEqual(three_path.name, "three")

    def test_changed_policy_or_registry_facts_require_reinspection(self):
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        policy = json.loads(self.policy.read_text()); policy["acceptance_criteria"] = ["changed"]; policy["policy_digest"] = "c" * 64
        self.policy.write_text(json.dumps(policy))
        with self.assertRaisesRegex(ConfigurationError, "policy facts changed"):
            preview(inspected, policy_path=self.policy)
        # Restore policy and change a registered immutable base fact.  The
        # confirmation path must reject the stale inspection before a ledger
        # transaction can allocate any state.
        policy["acceptance_criteria"] = ["passes"]; policy["policy_digest"] = "b" * 64; self.policy.write_text(json.dumps(policy))
        registry = json.loads(self.registry.read_text()); registry["repositories"][0]["base_sha"] = "f" * 40
        self.registry.write_text(json.dumps(registry))
        with self.assertRaisesRegex(ConfigurationError, "base or cleanliness"):
            reinspect(inspected, registry_path=self.registry, policy_path=self.policy)

    def test_registry_is_authoritative_and_duplicate_entries_fail_closed(self):
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        registry = json.loads(self.registry.read_text())
        registry["repositories"].append(dict(registry["repositories"][0]))
        self.registry.write_text(json.dumps(registry))
        with self.assertRaisesRegex(ConfigurationError, "ambiguous"):
            inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        registry["repositories"].pop()
        registry["repositories"][0]["checkout"] = str(self.root / "not-selected")
        self.registry.write_text(json.dumps(registry))
        with self.assertRaisesRegex(ConfigurationError, "uniquely registered"):
            inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        self.assertTrue(inspected.digest)

    def test_preview_and_edit_do_not_create_controller_runtime_state(self):
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        edit(prepared, {"risk": "LOW"}, policy_path=self.policy)
        database = Database(self.root / "state.sqlite3"); database.migrate()
        runtime_tables = ("tasks", "objective_plans", "run_intents", "attempts", "capability_claims", "leases", "worktrees", "branches", "candidate_finalizations", "integration_jobs", "manual_publication_records", "environment_sagas", "saga_members")
        for table in runtime_tables:
            with self.subTest(table=table):
                self.assertEqual(database.query(f"SELECT * FROM {table}"), [], table)

    def test_dirty_or_registry_base_change_invalidates_inspection(self):
        (self.paths[0] / "untracked").write_text("x")
        with self.assertRaisesRegex(ConfigurationError, "base or cleanliness"):
            inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)

    def test_confirm_is_atomic_idempotent_and_replays(self):
        self._with_check_catalog()
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        database = Database(self.root / "state.sqlite3"); database.migrate()
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        first = ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="operator", reason="prepare")
        again = ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="operator", reason="prepare")
        self.assertFalse(first["idempotent"]); self.assertTrue(again["idempotent"])
        replay = ledger.replay_contract_ledger()
        self.assertEqual(len(replay["environment_sagas"]), 1); self.assertEqual(len(replay["saga_members"]), 2)
        with self.assertRaisesRegex(ConfigurationError, "collision"):
            ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="other", reason="prepare")

    def test_missing_or_wrong_confirmation_is_rejected_before_any_write(self):
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        database = Database(self.root / "confirmation.sqlite3"); database.migrate()
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        for confirmation in (None, "0" * 64):
            with self.subTest(confirmation=confirmation), self.assertRaisesRegex((ConfigurationError, TypeError), "confirmation"):
                kwargs = {} if confirmation is None else {"confirmation": confirmation}
                ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), actor="operator", reason="prepare", **kwargs)
            for table in ("environment_specs", "environment_host_bindings", "environment_sagas", "saga_members"):
                self.assertEqual(database.query(f"SELECT * FROM {table}"), [], table)

    def test_confirm_without_check_catalog_is_refused_and_writes_nothing(self):
        """R49 item 1: a saga with no confirmed check catalog digest could never be queued, so confirm refuses it in plain words and writes no row."""
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        database = Database(self.root / "no-catalog.sqlite3")
        database.migrate()
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        with self.assertRaises(ConfigurationError) as refused:
            ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="operator", reason="prepare")
        self.assertIn("The environment was not confirmed because the controller has no check catalog", str(refused.exception))
        self.assertIn("forgecommand policy set check", str(refused.exception))
        self.assertIn("Policies > Checks > Add a check", str(refused.exception))
        for table in ("environment_specs", "environment_host_bindings", "environment_sagas", "saga_members"):
            self.assertEqual(database.query(f"SELECT * FROM {table}"), [], table)
        self.assertEqual(database.query("SELECT * FROM audit_events WHERE event_type='ENVIRONMENT_SAGA_PREPARED'"), [])

    def test_a_draft_made_after_a_check_is_added_is_a_new_environment_that_confirms(self):
        """R49 item 2b: the catalog digest is folded into the plan's policy digest, so the same repositories drafted once a check exists give a
        new environment id (and saga id) and never meet a saga that an older release recorded without a catalog."""
        without = preview(inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy), policy_path=self.policy)
        self._with_check_catalog()
        prepared = preview(inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy), policy_path=self.policy)
        self.assertNotEqual(without.envelope["payload"]["environment_spec"]["object_id"], prepared.envelope["payload"]["environment_spec"]["object_id"])
        self.assertNotEqual(without.envelope["object_id"], prepared.envelope["object_id"])
        database = Database(self.root / "after-catalog.sqlite3")
        database.migrate()
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        done = ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="operator", reason="prepare")
        self.assertEqual("PREPARED", done["status"])

    def test_the_same_plan_from_another_draft_is_refused_as_recorded_not_as_a_database_error(self):
        """R49 item 2c: one confirmation per plan; a second preview of the same plan (another description) names the recorded one."""
        self._with_check_catalog()
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        first, second = preview(inspected, policy_path=self.policy, prompt="first words"), preview(inspected, policy_path=self.policy, prompt="other words")
        database = Database(self.root / "other-draft.sqlite3")
        database.migrate()
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        done = ledger.prepare_environment_saga(first, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=first.digest, actor="operator", reason="prepare")
        counts = [len(database.query(f"SELECT * FROM {table}")) for table in ("environment_specs", "environment_host_bindings", "environment_sagas", "saga_members", "audit_events")]
        with self.assertRaises(EnvironmentPlanRecorded) as refused:
            ledger.prepare_environment_saga(second, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=second.digest, actor="operator", reason="prepare")
        self.assertEqual((done["saga_id"], None, True, True), (refused.exception.saga_id, refused.exception.execution_id, refused.exception.matches, refused.exception.other_draft))
        self.assertEqual(counts, [len(database.query(f"SELECT * FROM {table}")) for table in ("environment_specs", "environment_host_bindings", "environment_sagas", "saga_members", "audit_events")])

    def test_unknown_edit_grant_and_symlink_fail_without_state(self):
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        with self.assertRaisesRegex(ConfigurationError, "clarification"):
            edit(prepared, {"scopes": {"one": ["one/private/**"]}}, policy_path=self.policy)
        link = self.root / "linked"; link.symlink_to(self.paths[0], target_is_directory=True)
        with self.assertRaisesRegex(ConfigurationError, "symlink"):
            inspect([str(link), str(self.paths[1])], registry_path=self.registry, policy_path=self.policy)

    def test_preview_schema_and_runtime_share_editable_mutation_vectors(self):
        """Duplicate/key mutations are rejected before either boundary trusts them."""
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        schema = Draft202012Validator(_schema("environment-preview"))
        members = {item["member_id"] for item in inspected.envelope["payload"]["members"]}
        base_node = copy.deepcopy(prepared.envelope["payload"]["environment_spec"]["payload"]["nodes"][0])
        base_node["inputs"] = ["brief", "brief"]
        vectors = (
            {"scopes": {"BAD": ["one/src/**"]}},
            {"checks": {"BAD": ["one/unit"]}},
            {"edges": {"BAD": []}},
            {"acceptance_criteria": ["passes", "passes"]},
            {"nodes": [copy.deepcopy(base_node), copy.deepcopy(base_node)]},
            {"nodes": [base_node]},
            {"artifacts": ["output-one", "output-one"]},
            {"service_nodes": ["svc", "svc"]},
            {"resource_nodes": ["res", "res"]},
            {"qualification_requirements": ["qualified", "qualified"]},
        )
        for changes in vectors:
            with self.subTest(changes=changes):
                body = copy.deepcopy(prepared.envelope)
                body["payload"]["editable"] = changes
                self.assertTrue(list(schema.iter_errors(body)), "schema accepted mutation")
                with self.assertRaises(ConfigurationError):
                    _editable(changes, members=members)

    def test_run_multidirectory_needs_clarification_without_authoritative_proposal(self):
        """The actual run CLI must not silently turn missing planning into {}."""
        from forgecommand.cli import main
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(["run", "prepare selected repositories", "--directory", str(self.paths[0]), "--directory", str(self.paths[1]), "--registry", str(self.registry), "--policy", str(self.policy)])
        result = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "NEEDS_CLARIFICATION")
        self.assertIn("questions", result)

    def test_run_multidirectory_refuses_a_long_or_unusual_description_in_plain_words(self):
        """R23-ENV-POLISH item 1 (ECO-D-302 D3): the terminal gives the limit, the length and what to do, and never repeats the text."""
        from forgecommand.cli import main
        cases = (
            ("zebra" * 401, "The description is too long: it has 2005 characters, and the limit is 2000 characters. Shorten it and put the detail under Acceptance criteria."),
            ("zebra" * 1000, "The description is too long: it has 5000 characters, and the limit is 2000 characters. Shorten it and put the detail under Acceptance criteria."),
            ("zebra\x07crossing", "The description has a control character, and the only ones allowed are line breaks and tabs. Delete that character and try again. Pasted text often carries one."),
            ("zebra" * 397 + " password=ab", "The description is too long after secrets are replaced. Replacing what looks like a password, key or token made it longer, 2005 characters, "
                                             "and the limit is 2000 characters. Shorten it and put the detail under Acceptance criteria."),
        )
        for text, words in cases:
            output = io.StringIO()
            with redirect_stdout(output):
                code = main(["run", text, "--directory", str(self.paths[0]), "--directory", str(self.paths[1]), "--registry", str(self.registry), "--policy", str(self.policy)])
            result = json.loads(output.getvalue())
            self.assertEqual(code, 1)
            self.assertEqual({"status": "NEEDS_CLARIFICATION", "message": words}, result)
            self.assertNotIn("zebra", output.getvalue())

    def test_preexisting_legal_binding_has_the_same_first_and_retry_equivalence(self):
        self._with_check_catalog()
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        database = Database(self.root / "preexisting-binding.sqlite3"); database.migrate()
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        from forgecommand.environment_contracts import EnvironmentSpec, canonical_json_bytes
        spec = EnvironmentSpec.from_object(prepared.envelope["payload"]["environment_spec"])
        ledger.append_environment(spec, actor="binding-operator", reason="append")
        for member in inspected.envelope["payload"]["members"]:
            import hashlib
            binding_id = "binding-" + hashlib.sha256(canonical_json_bytes({"environment_id": spec.envelope.object_id, "member_id": member["member_id"], "path": member["path"], "device": member["device"], "inode": member["inode"], "base_sha": member["base_sha"], "ref": member["ref"]})).hexdigest()[:40]
            ledger.append_environment_host_binding(binding_id=binding_id, environment_id=spec.envelope.object_id, member_id=member["member_id"], host_path=member["path"], actor="binding-operator", reason="bind")
        first = ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="saga-operator", reason="prepare")
        again = ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="saga-operator", reason="prepare")
        self.assertFalse(first["idempotent"]); self.assertTrue(again["idempotent"])

    def test_audit_failure_rolls_back_all_composite_rows_before_retry(self):
        self._with_check_catalog()
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        database = Database(self.root / "rollback.sqlite3"); database.migrate()
        def fail_audit(*_args, **_kwargs): raise RuntimeError("injected audit failure")
        failing = ContractLedger(database, audit=fail_audit, controller_version=__version__, policy_version="test")
        with self.assertRaisesRegex(RuntimeError, "injected"):
            failing.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="operator", reason="prepare")
        for table in ("environment_specs", "environment_host_bindings", "environment_sagas", "saga_members"):
            self.assertEqual(database.query(f"SELECT * FROM {table}"), [], table)
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="operator", reason="prepare")
        self.assertEqual(len(database.query("SELECT * FROM environment_sagas")), 1)

    def test_saga_audit_loss_is_detected_by_replay(self):
        self._with_check_catalog()
        inspected = inspect([str(path) for path in self.paths], registry_path=self.registry, policy_path=self.policy)
        prepared = preview(inspected, policy_path=self.policy)
        database = Database(self.root / "audit-loss.sqlite3"); database.migrate()
        ledger = ContractLedger(database, audit=database.audit, controller_version=__version__, policy_version="test")
        ledger.prepare_environment_saga(prepared, registry_path=str(self.registry), policy_path=str(self.policy), confirmation=prepared.digest, actor="operator", reason="prepare")
        with database.transaction() as connection:
            # Simulated tampering: lift the physical delete trigger around the forgery, then restore it.
            connection.execute("DROP TRIGGER audit_events_immutable_delete")
            connection.execute("DELETE FROM audit_events WHERE event_type='ENVIRONMENT_SAGA_PREPARED'")
            connection.execute("CREATE TRIGGER audit_events_immutable_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")
        with self.assertRaisesRegex(ConfigurationError, "audit"):
            ledger.replay_contract_ledger()
