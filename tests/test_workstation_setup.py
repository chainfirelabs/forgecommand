from __future__ import annotations

import hashlib
import builtins
import json
import os
import shlex
import stat
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from jsonschema import Draft202012Validator

from forgecommand.errors import ConfigurationError
from forgecommand.workstation_setup import (
    deployment_profile, inspect, plan, render_user_unit, rollback,
    apply, default_controller_root, validate_envelope, xdg_paths,
    payload_sha256,
)


_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


class WorkstationSetupTests(unittest.TestCase):
    def _inspection(self, base: Path, profile: dict | None = None) -> dict[str, object]:
        return inspect(profile or deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
            launcher_path=base / "bin" / "forgecommand-workstation", unit_path=base / ".config" / "systemd/user" / "forgecommand-workstation.service",
            env={"HOME": str(base)})

    def test_future_major_is_rejected_before_use(self) -> None:
        with self.assertRaises(ConfigurationError):
            validate_envelope({"schema_version": "2.0", "object_id": "x", "payload": {},
                               "payload_sha256": hashlib.sha256(b"{}").hexdigest()}, "WorkstationSetupPlan")

    def test_plan_is_deterministic_and_unit_is_hardened(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            inspection = self._inspection(Path(temporary))
            first = plan(inspection, mode="CLEAN")
            second = plan(inspection, mode="CLEAN")
            self.assertEqual(first["payload_sha256"], second["payload_sha256"])
            unit = render_user_unit(inspection["payload"]["profile"], inspection["payload"]["inputs"])
            self.assertIn("--host 127.0.0.1", unit)
            self.assertIn("NoNewPrivileges=yes", unit)
            for directive in ("PrivateTmp=", "ProtectSystem=", "ProtectHome=", "ReadWritePaths="):
                self.assertNotIn(directive, unit)
            self.assertNotIn("/home/example-user/dev", unit)

    LEGACY_REVIEWER = {
        "schema_version": "1.1", "enabled": True, "transport": "codex_cli", "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
        "executable": "codex", "model": "gpt-5.6-sol", "reasoning_effort": "high", "timeout_seconds": 120,
    }

    @classmethod
    def legacy_profile(cls) -> dict:
        """The profile as profile version 1.0 stored it (the form an installation made before this change has on disk)."""
        value = json.loads(json.dumps(deployment_profile()))
        value["payload"]["compatibility"]["profile_version"] = "1.0"
        value["payload"]["environment_review_adapter"] = dict(cls.LEGACY_REVIEWER)
        value["payload_sha256"] = payload_sha256(value["payload"])
        return value

    def test_a_fresh_setup_names_no_reviewer_model_or_tool_and_turns_the_adapter_off(self) -> None:
        """B-F1: a fresh setup assumes no reviewer; an administrator configures one explicitly."""
        profile = deployment_profile()
        self.assertEqual({"schema_version": "1.0", "enabled": False}, profile["payload"]["environment_review_adapter"])
        self.assertEqual("1.1", profile["payload"]["compatibility"]["profile_version"])
        self.assertNotIn("gpt-5", json.dumps(profile))
        self.assertNotIn("codex", json.dumps(profile))
        with tempfile.TemporaryDirectory() as temporary:
            planned = plan(self._inspection(Path(temporary)), mode="CLEAN")
            controller = next(item for item in planned["payload"]["mutations"] if item["path"].endswith("/config/controller.json"))
            body = json.loads(controller["content"])
            self.assertEqual({"schema_version": "1.0", "enabled": False}, body["environment_review_adapter"])
            self.assertNotIn("gpt-5", controller["content"])
            self.assertNotIn("codex", controller["content"])

    def test_a_profile_stored_in_the_earlier_form_still_validates_and_reproduces_its_reviewer_exactly(self) -> None:
        """B-F1: legacy persisted data is accepted when read, so an existing installation keeps validating and `setup inspect --profile <that file>` is unchanged."""
        legacy = self.legacy_profile()
        with tempfile.TemporaryDirectory() as temporary:
            planned = plan(self._inspection(Path(temporary), profile=legacy), mode="CLEAN")
            controller = next(item for item in planned["payload"]["mutations"] if item["path"].endswith("/config/controller.json"))
            self.assertEqual(self.LEGACY_REVIEWER, json.loads(controller["content"])["environment_review_adapter"])
        validator = Draft202012Validator(json.loads((Path(__file__).resolve().parents[1] / "src/forgecommand/schemas/workstation-deployment-profile-v1.schema.json").read_text()))
        self.assertEqual([], list(validator.iter_errors(legacy)))
        self.assertEqual([], list(validator.iter_errors(deployment_profile())))

    def test_a_profile_that_mixes_the_versions_or_names_another_reviewer_is_refused(self) -> None:
        for mutate in (lambda v: v["payload"]["compatibility"].update(profile_version="1.0"),                       # the new adapter under the old version
                       lambda v: v["payload"].update(environment_review_adapter=dict(self.LEGACY_REVIEWER)),        # the old adapter under the new version
                       lambda v: v["payload"]["environment_review_adapter"].update(enabled=True),
                       lambda v: v["payload"]["compatibility"].update(profile_version="1.2")):
            value = json.loads(json.dumps(deployment_profile())); mutate(value)
            value["payload_sha256"] = payload_sha256(value["payload"])
            with self.assertRaises(ConfigurationError):
                inspect(value)

    def test_workstation_profile_schema_requires_exact_reviewer_adapter(self) -> None:
        schema_path = Path(__file__).resolve().parents[1] / "src/forgecommand/schemas/workstation-deployment-profile-v1.schema.json"
        validator = Draft202012Validator(json.loads(schema_path.read_text()))
        profile = deployment_profile()
        self.assertEqual([], list(validator.iter_errors(profile)))
        missing = json.loads(json.dumps(profile)); del missing["payload"]["environment_review_adapter"]
        invalid = json.loads(json.dumps(profile)); invalid["payload"]["environment_review_adapter"]["model"] = "forged"
        for value in (missing, invalid):
            with self.subTest(value=value["payload"].get("environment_review_adapter")):
                self.assertTrue(list(validator.iter_errors(value)))

    def test_failure_rolls_back_only_declared_files_and_reapply_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            value = self._inspection(Path(temporary)); planned = plan(value, mode="CLEAN")
            with self.assertRaises(ConfigurationError):
                apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"], fail_after=2)
            self.assertFalse((Path(temporary) / "config" / "controller.json").exists())
            completed = apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            self.assertEqual(completed["status"], "APPLIED")
            self.assertEqual(apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["status"], "ALREADY_APPLIED")
            record = completed["record"]
            self.assertEqual(rollback(planned, record, confirmation=record["payload_sha256"])["status"], "ROLLED_BACK")

    def test_process_death_recovers_before_and_after_each_mutation_journal_boundary(self) -> None:
        """First-operation and later intent/applied death windows are resumable."""
        import forgecommand.workstation_setup as setup
        class SimulatedProcessDeath(BaseException): pass
        for event in ("MUTATION_INTENT", "MUTATION_APPLIED"):
            for occurrence in range(1, 8):
                for after in (False, True):
                    with self.subTest(event=event, occurrence=occurrence, after=after), tempfile.TemporaryDirectory() as temporary:
                        base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
                        original = setup._journal_event; seen = 0
                        def die_at_boundary(*args, **kwargs):
                            nonlocal seen
                            if args[4] == event:
                                seen += 1
                                if seen == occurrence:
                                    if after: original(*args, **kwargs)
                                    raise SimulatedProcessDeath()
                            return original(*args, **kwargs)
                        with mock.patch("forgecommand.workstation_setup._journal_event", side_effect=die_at_boundary):
                            with self.assertRaises(SimulatedProcessDeath):
                                apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
                        resumed = apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
                        self.assertEqual(resumed["status"], "APPLIED")
                        self.assertEqual(apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["status"], "ALREADY_APPLIED")

    def test_process_death_recovers_before_and_after_apply_started_without_record_parent(self) -> None:
        """The first durable event has no apply-record directory yet."""
        import forgecommand.workstation_setup as setup
        class SimulatedProcessDeath(BaseException): pass
        for after in (False, True):
            with self.subTest(after=after), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
                original = setup._journal_event
                def die_at_apply_started(*args, **kwargs):
                    if args[4] == "APPLY_STARTED":
                        if after: original(*args, **kwargs)
                        raise SimulatedProcessDeath()
                    return original(*args, **kwargs)
                with mock.patch("forgecommand.workstation_setup._journal_event", side_effect=die_at_apply_started):
                    with self.assertRaises(SimulatedProcessDeath):
                        apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
                self.assertFalse((base / "state" / "setup" / "applies").exists())
                self.assertEqual(apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["status"], "APPLIED")

    def test_process_death_recovers_before_and_after_each_rollback_journal_boundary(self) -> None:
        """Rollback accepts only its logged applied/before mixed state and resumes it."""
        import forgecommand.workstation_setup as setup
        class SimulatedProcessDeath(BaseException): pass
        for event in ("ROLLBACK_INTENT", "ROLLBACK_APPLIED"):
            for occurrence in range(1, 8):
                for after in (False, True):
                    with self.subTest(event=event, occurrence=occurrence, after=after), tempfile.TemporaryDirectory() as temporary:
                        base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
                        record = apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["record"]
                        original = setup._journal_event; seen = 0
                        def die_at_boundary(*args, **kwargs):
                            nonlocal seen
                            if args[4] == event:
                                seen += 1
                                if seen == occurrence:
                                    if after: original(*args, **kwargs)
                                    raise SimulatedProcessDeath()
                            return original(*args, **kwargs)
                        with mock.patch("forgecommand.workstation_setup._journal_event", side_effect=die_at_boundary):
                            with self.assertRaises(SimulatedProcessDeath):
                                rollback(planned, record, confirmation=record["payload_sha256"])
                        self.assertEqual(rollback(planned, record, confirmation=record["payload_sha256"])["status"], "ROLLED_BACK")
                        self.assertEqual(rollback(planned, record, confirmation=record["payload_sha256"])["status"], "ALREADY_ROLLED_BACK")

    def test_recovery_rejects_tampered_journal_or_ambiguous_leaf(self) -> None:
        import forgecommand.workstation_setup as setup
        class SimulatedProcessDeath(BaseException): pass
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
            original = setup._journal_event
            def die_after_first_intent(*args, **kwargs):
                result = original(*args, **kwargs)
                if args[4] == "MUTATION_INTENT": raise SimulatedProcessDeath()
                return result
            with mock.patch("forgecommand.workstation_setup._journal_event", side_effect=die_after_first_intent):
                with self.assertRaises(SimulatedProcessDeath):
                    apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            first = Path(planned["payload"]["mutations"][0]["path"]); first.parent.mkdir(parents=True, exist_ok=True); first.write_text("tamper\n")
            with self.assertRaises(ConfigurationError):
                apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
            def die_after_first_intent(*args, **kwargs):
                result = original(*args, **kwargs)
                if args[4] == "MUTATION_INTENT": raise SimulatedProcessDeath()
                return result
            with mock.patch("forgecommand.workstation_setup._journal_event", side_effect=die_after_first_intent):
                with self.assertRaises(SimulatedProcessDeath):
                    apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            event = next(next((base / "state" / "setup" / "journal").glob("*_" + planned["payload_sha256"][:12])).glob("*.json"))
            event.write_text("{}")
            with self.assertRaises(ConfigurationError):
                apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])

    def test_symlink_endpoint_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); real = base / "real.toml"; real.write_text("name = 'x'\n")
            link = base / "endpoint.toml"; os.symlink(real, link)
            profile = deployment_profile()
            with self.assertRaises(ConfigurationError):
                inspect(profile, endpoint_file=link, config_root=base / "config", state_root=base / "state", launcher_path=base / "bin" / "h", unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)})

    def test_endpoint_component_swap_cannot_retarget_retained_read(self) -> None:
        """A rename-and-symlink after traversal still reads the opened tree."""
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            selected_parent = base / "selected" / "nested"; selected_parent.mkdir(parents=True)
            endpoint = selected_parent / "endpoint.toml"; endpoint.write_text("name = 'selected'\n")
            outside = base / "outside"; outside.mkdir(); (outside / "endpoint.toml").write_text("name = 'attacker'\n")
            moved = base / "moved"
            import forgecommand.workstation_setup as setup
            original_read_at = setup._read_at
            swapped = False
            def swap_after_parent_open(parent_fd, name, label):
                nonlocal swapped
                if label == "endpoint TOML" and not swapped:
                    swapped = True
                    os.rename(selected_parent, moved)
                    os.symlink(outside, selected_parent)
                return original_read_at(parent_fd, name, label)
            with mock.patch("forgecommand.workstation_setup._read_at", side_effect=swap_after_parent_open):
                result = inspect(deployment_profile(), endpoint_file=endpoint,
                    config_root=base / "config", state_root=base / "state", launcher_path=base / "bin/h",
                    unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)})
            self.assertEqual(result["payload"]["endpoint"]["sha256"], hashlib.sha256(b"name = 'selected'\n").hexdigest())

    def test_inspection_rejects_explicit_root_escape_without_writes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); before = base.stat().st_mtime_ns
            with self.assertRaises(ConfigurationError):
                inspect(deployment_profile(), config_root=base / "config", state_root=base / "state",
                    launcher_path=base.parent / "escaped-launcher", unit_path=base / ".config/systemd/user/h",
                    env={"HOME": str(base)})
            self.assertEqual(base.stat().st_mtime_ns, before)
            self.assertFalse((base / "config").exists())
            self.assertFalse((base / "state").exists())

    def test_inspection_observation_leaves_no_mtime_or_cache_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); endpoint = base / "endpoint.toml"; endpoint.write_text("name = 'x'\n")
            before_names = sorted(item.name for item in base.iterdir())
            before_mtime = base.stat().st_mtime_ns
            inspect(deployment_profile(), endpoint_file=endpoint, config_root=base / "config",
                state_root=base / "state", launcher_path=base / "bin/h",
                unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)})
            self.assertEqual(sorted(item.name for item in base.iterdir()), before_names)
            self.assertEqual(base.stat().st_mtime_ns, before_mtime)
            self.assertFalse((base / "__pycache__").exists())

    def test_default_roots_are_forgecommand_state_roots_and_relative_values_fail(self) -> None:
        home = "/tmp/fc-home"
        self.assertEqual(tuple(map(str, xdg_paths({"HOME": home}))),
                         (home + "/.local/state/forgecommand/config", home + "/.local/state/forgecommand-setup"))
        self.assertEqual(home + "/.local/state/forgecommand", str(default_controller_root({"HOME": home})))
        # An absolute XDG_STATE_HOME moves both roots; a relative one is ignored (XDG specification).
        self.assertEqual(tuple(map(str, xdg_paths({"HOME": home, "XDG_STATE_HOME": "/srv/state"}))),
                         ("/srv/state/forgecommand/config", "/srv/state/forgecommand-setup"))
        self.assertEqual(home + "/.local/state/forgecommand", str(default_controller_root({"HOME": home, "XDG_STATE_HOME": "relative"})))
        # FORGECOMMAND_ROOT chooses the controller root, and therefore the configuration directory the controller reads.
        self.assertEqual("/srv/fc/config", str(xdg_paths({"HOME": home, "FORGECOMMAND_ROOT": "/srv/fc"})[0]))
        with self.assertRaises(ConfigurationError):
            xdg_paths({"HOME": home, "FORGECOMMAND_ROOT": "relative"})
        with self.assertRaises(ConfigurationError):
            xdg_paths({"HOME": "relative"})

    def test_special_oversize_and_path_escape_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            fifo = base / "fifo"
            os.mkfifo(fifo)
            profile = deployment_profile()
            with self.assertRaises(ConfigurationError): inspect(profile, endpoint_file=fifo, config_root=base / "config", state_root=base / "state", launcher_path=base / "bin" / "h", unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)})
            endpoint = base / "large.toml"
            endpoint.write_bytes(b"x = '" + b"a" * 262_144 + b"'\n")
            with self.assertRaises(ConfigurationError): inspect(profile, endpoint_file=endpoint, config_root=base / "config", state_root=base / "state", launcher_path=base / "bin" / "h", unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)})
            inspection = self._inspection(base)
            bad = plan(inspection, mode="CLEAN")
            bad["payload"]["mutations"][0]["path"] = str(base.parent / "escape")
            bad["payload_sha256"] = "0" * 64
            with self.assertRaises(ConfigurationError): apply(bad, confirmation="0" * 64)

    def test_inspect_does_not_import_runtime_or_touch_external_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            profile = deployment_profile()
            real_import = builtins.__import__
            forbidden = {"sqlite3", "socket", "urllib", "requests", "systemd", "docker", "tmux"}
            def guarded(name, *args, **kwargs):
                if name.split(".", 1)[0] in forbidden:
                    raise AssertionError("forbidden import: " + name)
                return real_import(name, *args, **kwargs)
            with mock.patch.object(builtins, "__import__", side_effect=guarded), \
                 mock.patch("forgecommand.workstation_setup.subprocess.run", side_effect=AssertionError("unexpected subprocess")):
                result = inspect(profile, config_root=base / "config", state_root=base / "state", launcher_path=base / "bin" / "h", unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)})
            self.assertFalse((base / "state").exists())
            self.assertEqual(result["payload"]["endpoint"]["activation"], "DEFERRED")

    def test_apply_rechecks_target_owner_and_bytes_before_backup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); inspection = self._inspection(base); planned = plan(inspection, mode="CLEAN")
            target = base / "config" / "deployment-profiles" / "forgecommand-workstation.json"
            target.parent.mkdir(parents=True); target.write_text("user-edit\n")
            before = target.read_bytes()
            with self.assertRaises(ConfigurationError): apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            self.assertEqual(target.read_bytes(), before)
            self.assertFalse((base / "state").exists())

    def test_target_uid_binding_invalidates_before_backup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            profile = deployment_profile()
            inspection = inspect(profile, **_OMP, config_root=base / "config", state_root=base / "state", launcher_path=base / "bin" / "h", unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)})
            path = str(base / "config" / "controller.json")
            inspection["payload"]["targets"][path]["uid"] = 424242
            inspection["payload_sha256"] = payload_sha256(inspection["payload"])
            planned = plan(inspection, mode="CLEAN")
            with self.assertRaises(ConfigurationError): apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            self.assertFalse((base / "state").exists())

    def test_all_modes_are_deterministic_and_unit_has_no_activation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            value = self._inspection(Path(temporary))
            self.assertEqual(plan(value, mode="CLEAN")["payload_sha256"], plan(value, mode="CLEAN")["payload_sha256"])
            with self.assertRaises(ConfigurationError): plan(value, mode="IMPORT")
            with self.assertRaises(ConfigurationError): plan(value, mode="REPAIR")
            unit = render_user_unit(value["payload"]["profile"], value["payload"]["inputs"])
            self.assertNotIn("systemctl", unit); self.assertNotIn("tmux", unit)
            self.assertIn("127.0.0.1", unit); self.assertIn("NoNewPrivileges=yes", unit)

    def test_rollback_rejects_user_edit_and_failure_has_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
            completed = apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            record = completed["record"]
            target = Path(record["payload"]["artifacts"][0]["path"])
            target.write_text("edited\n")
            with self.assertRaises(ConfigurationError): rollback(planned, record, confirmation=record["payload_sha256"])

    def test_rollback_is_persisted_idempotent_and_reapply_works(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
            completed = apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            record = completed["record"]
            self.assertEqual(rollback(planned, record, confirmation=record["payload_sha256"])["status"], "ROLLED_BACK")
            self.assertEqual(rollback(planned, record, confirmation=record["payload_sha256"])["status"], "ALREADY_ROLLED_BACK")
            self.assertEqual(apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["status"], "APPLIED")

    def test_forged_complete_record_is_not_rollback_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
            record = apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["record"]
            forged = json.loads(json.dumps(record)); forged["payload"]["actor"] = "forged"
            forged["payload_sha256"] = payload_sha256(forged["payload"])
            with self.assertRaises(ConfigurationError):
                rollback(planned, forged, confirmation=forged["payload_sha256"])

    def test_launcher_is_executable_and_uses_the_running_python(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
            apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            launcher = base / "bin" / "forgecommand-workstation"
            self.assertEqual(stat.S_IMODE(launcher.stat().st_mode), 0o755)
            self.assertIn(" -B -P -m forgecommand.cli ", launcher.read_text())

    def test_generated_configuration_is_accepted_by_core_loaders(self) -> None:
        from forgecommand.config import Settings
        from forgecommand.failures import RetryPolicy
        from forgecommand.policy import PolicyEngine
        from forgecommand.repositories import RepositoryRegistry
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); planned = plan(self._inspection(base), mode="CLEAN")
            apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            # G1: the generated controller.json now carries the OMP paths supplied at inspection, so it loads as generated.
            settings = Settings.from_root(base)
            self.assertEqual(settings.root, base)
            self.assertEqual(_OMP["omp_executable"], settings.omp_executable)
            RepositoryRegistry(base / "config" / "repositories.json")
            PolicyEngine(json.loads((base / "config" / "policies.json").read_text()))
            RetryPolicy(json.loads((base / "config" / "retry-policy.json").read_text()))

    def test_a_fresh_setup_lets_repo_add_find_the_default_policy_profile(self) -> None:
        import contextlib
        import io
        from forgecommand import cli
        from forgecommand.config import Settings
        from tests.test_repo_add_confirm import make_checkout
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary) / "root"
            base.mkdir()
            planned = plan(self._inspection(base), mode="CLEAN")
            apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            written = json.loads((base / "config" / "policies.json").read_text())
            self.assertEqual({"personal_private"}, set(written["profiles"]))
            shipped = json.loads((Path(__file__).resolve().parents[1] / "config" / "policies.json").read_text())["profiles"]["personal_private"]
            self.assertEqual(shipped, written["profiles"]["personal_private"])
            self.assertEqual("personal_private", Settings.from_root(base).workspace_policy_profile)
            beside = Path(temporary) / "checkouts"       # P12-05: a checkout that holds the controller root is refused in every mode
            beside.mkdir()
            checkout = make_checkout(beside, "alpha")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = cli.main(["--root", str(base), "--json", "repo", "add", str(checkout), "--plan", "--visibility", "private"])
            body = json.loads(out.getvalue() or err.getvalue())
            self.assertEqual(4, status, body)
            self.assertEqual("personal_private", body["entry"]["policy_profile"])
            self.assertFalse((base / "config" / "repositories.json").read_text().count("alpha"))

    def test_import_accepts_the_old_empty_profiles_form_and_refuses_any_other(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            clean = plan(self._inspection(base), mode="CLEAN")
            apply(clean, confirmation=clean["payload_sha256"], confirmation_ids=clean["payload"]["confirmations"])
            policies = base / "config" / "policies.json"
            policies.write_text(json.dumps({"schema_version": "1.0", "version": "workstation-v1", "profiles": {}}) + "\n")
            self.assertEqual([], plan(self._inspection(base), mode="IMPORT")["payload"]["mutations"])
            default = json.loads((Path(__file__).resolve().parents[1] / "src/forgecommand/data/default-policy-profiles.json").read_text())
            for profiles in ({"other": default["personal_private"]}, {"personal_private": {**default["personal_private"], "workers_can_push": True}},
                             {"personal_private": default["personal_private"], "extra": {}}):
                with self.subTest(profiles=sorted(profiles)):
                    policies.write_text(json.dumps({"schema_version": "1.0", "version": "workstation-v1", "profiles": profiles}) + "\n")
                    with self.assertRaisesRegex(ConfigurationError, "IMPORT target semantics"):
                        plan(self._inspection(base), mode="IMPORT")

    def _fake_git(self, base: Path, directory: str = "gitbin") -> Path:
        git = base / directory / "git"
        git.parent.mkdir(parents=True, exist_ok=True)
        git.write_text("#!/bin/sh\n")
        git.chmod(0o755)
        return git

    def test_unit_sets_its_own_path_from_the_resolved_programs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            git = self._fake_git(base)
            inputs = inspect(deployment_profile(), **_OMP, git_executable=git, config_root=base / "config", state_root=base / "state",
                             repository_roots=[], env={"HOME": str(base)})["payload"]["inputs"]
            self.assertEqual(str(git), inputs["git_executable"])
            unit = render_user_unit(deployment_profile(), inputs)
            line = [item for item in unit.splitlines() if item.startswith("Environment=PATH=")]
            self.assertEqual(1, len(line), unit)
            directories = line[0].split("=", 2)[2].split(":")
            self.assertEqual(str(git.parent), directories[0])
            self.assertIn("/opt/omp/bin", directories)
            self.assertIn(str(Path(sys.executable).parent), directories)
            self.assertEqual(["/usr/bin", "/bin"], directories[-2:])
            self.assertEqual(len(directories), len(set(directories)))

    def test_setup_refuses_when_git_resolves_to_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            with self.assertRaisesRegex(ConfigurationError, "Install Git, or put it on PATH, then choose retry"):
                inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                        env={"HOME": str(base), "PATH": str(base / "empty")})

    def test_a_git_that_is_relative_or_not_executable_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            plain = base / "plain"
            plain.write_text("x")
            for value in ("git", str(plain), str(base / "missing")):
                with self.subTest(value=value), self.assertRaises(ConfigurationError):
                    inspect(deployment_profile(), **_OMP, git_executable=value, config_root=base / "config", state_root=base / "state",
                            repository_roots=[], env={"HOME": str(base)})
            good = inspect(deployment_profile(), **_OMP, git_executable=self._fake_git(base), config_root=base / "config",
                           state_root=base / "state", repository_roots=[], env={"HOME": str(base)})
            good["payload"]["inputs"]["git_executable"] = str(plain)
            good["payload_sha256"] = payload_sha256(good["payload"])
            with self.assertRaises(ConfigurationError):
                plan(good, mode="CLEAN")

    def test_a_colon_in_a_program_directory_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            git = self._fake_git(base, "odd:dir")
            inputs = inspect(deployment_profile(), **_OMP, git_executable=git, config_root=base / "config", state_root=base / "state",
                             repository_roots=[], env={"HOME": str(base)})["payload"]["inputs"]
            with self.assertRaisesRegex(ConfigurationError, "':'"):
                render_user_unit(deployment_profile(), inputs)

    def test_import_accepts_a_unit_written_before_the_service_path_was_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            clean = plan(self._inspection(base), mode="CLEAN")
            apply(clean, confirmation=clean["payload_sha256"], confirmation_ids=clean["payload"]["confirmations"])
            unit = base / ".config" / "systemd/user" / "forgecommand-workstation.service"
            text = unit.read_text()
            self.assertIn("Environment=PATH=", text)
            unit.write_text("".join(line for line in text.splitlines(True) if not line.startswith("Environment=PATH=")))
            self.assertEqual([], plan(self._inspection(base), mode="IMPORT")["payload"]["mutations"])

    def test_import_semantically_validates_all_seven_targets_without_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            clean = plan(self._inspection(base), mode="CLEAN")
            apply(clean, confirmation=clean["payload_sha256"], confirmation_ids=clean["payload"]["confirmations"])
            imported = self._inspection(base)
            result = plan(imported, mode="IMPORT")
            self.assertEqual([], result["payload"]["mutations"])
            self.assertTrue(all(item["semantic_sha256"] for item in imported["payload"]["targets"].values()))
            launcher = base / "bin" / "forgecommand-workstation"
            before = launcher.read_bytes()
            launcher.write_text("#!/bin/sh\nexec unsafe\n")
            invalid = self._inspection(base)
            with self.assertRaisesRegex(ConfigurationError, "IMPORT target semantics"):
                plan(invalid, mode="IMPORT")
            self.assertEqual(b"#!/bin/sh\nexec unsafe\n", launcher.read_bytes())
            self.assertNotEqual(before, launcher.read_bytes())

    def _default_inspection(self, base: Path) -> dict[str, object]:
        return inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                       env={"HOME": str(base)})

    def test_fresh_workstation_uses_forgecommand_artifact_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            inputs = self._default_inspection(Path(temporary))["payload"]["inputs"]
            self.assertEqual(temporary + "/.local/bin/forgecommand", inputs["launcher_path"])
            self.assertEqual(temporary + "/.config/systemd/user/forgecommand-workstation.service", inputs["unit_path"])
            unit = render_user_unit(deployment_profile(), inputs)
            self.assertIn("Description=ForgeCommand (loopback)", unit)
            self.assertNotIn("herdr", unit.lower())

    def test_default_setup_roots_and_service_root_match_the_zero_setup_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            value = inspect(deployment_profile(), **_OMP, repository_roots=[], env={"HOME": str(base)})
            inputs = value["payload"]["inputs"]
            self.assertEqual(str(base / ".local/state/forgecommand/config"), inputs["config_root"])
            self.assertEqual(str(base / ".local/state/forgecommand-setup"), inputs["state_root"])
            unit = render_user_unit(deployment_profile(), inputs)
            # The service starts the same command with an explicit controller root that the command finds on its own.
            self.assertIn(f"ExecStart={base}/.local/bin/forgecommand --root {base}/.local/state/forgecommand serve ", unit)
            self.assertIn(f"--desktop-state-root {base}/.local/state/forgecommand-setup", unit)
            # FC-REPO-ADD-LIVE b7: the control socket sits in the controller state directory, where `repo add` looks for it.
            self.assertIn(f"--control-socket {base}/.local/state/forgecommand/.runtime/state/control.sock", unit)

    def test_unit_control_socket_path_matches_the_controller_state_directory(self) -> None:
        from forgecommand import config as controller_config
        from forgecommand import workstation_setup as ws
        self.assertEqual(controller_config.DEFAULT_RUNTIME_DIR, ws._RUNTIME_DIR)
        with tempfile.TemporaryDirectory() as temporary:
            inputs = inspect(deployment_profile(), **_OMP, repository_roots=[], env={"HOME": temporary})["payload"]["inputs"]
            unit = render_user_unit(deployment_profile(), inputs)
            settings_root = Path(inputs["config_root"]).parent
            self.assertEqual(settings_root / ".runtime" / "state", Path(f"{settings_root}/.runtime/state/control.sock").parent)
            self.assertIn(f" --control-socket {settings_root}/.runtime/state/control.sock", unit)

    def _long_root_inputs(self, temporary: str) -> tuple[dict, Path]:
        inputs = dict(inspect(deployment_profile(), **_OMP, repository_roots=[], env={"HOME": temporary})["payload"]["inputs"])
        long_root = Path(temporary) / ("a" * 90) / "forgecommand"
        inputs["config_root"] = str(long_root / "config")
        return inputs, long_root

    def _runtime_dir(self, temporary: str) -> Path:
        runtime = Path(temporary) / "run"
        runtime.mkdir(mode=0o700)
        runtime.chmod(0o700)
        return runtime

    def test_long_root_uses_the_user_runtime_directory_specifier_unescaped(self) -> None:
        import hashlib
        from unittest import mock
        with tempfile.TemporaryDirectory() as temporary:
            inputs, long_root = self._long_root_inputs(temporary)
            runtime = self._runtime_dir(temporary)
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime)}):
                unit = render_user_unit(deployment_profile(), inputs)
            name = "forgecommand-" + hashlib.sha256(str(long_root).encode()).hexdigest()[:16] + ".sock"
            self.assertIn(f" --control-socket %t/{name}\n", unit + "\n")
            self.assertNotIn("%%t", unit)
            self.assertNotIn("control.sock", unit)

    def test_short_root_unit_is_unchanged_whatever_the_runtime_directory(self) -> None:
        from unittest import mock
        with tempfile.TemporaryDirectory() as temporary:
            inputs = inspect(deployment_profile(), **_OMP, repository_roots=[], env={"HOME": temporary})["payload"]["inputs"]
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(Path(temporary) / "missing")}):
                unit = render_user_unit(deployment_profile(), inputs)
            self.assertIn(f" --control-socket {Path(inputs['config_root']).parent}/.runtime/state/control.sock", unit)
            self.assertNotIn("%t", unit)

    def test_long_root_refuses_in_plain_words_when_no_short_location_exists(self) -> None:
        from unittest import mock
        with tempfile.TemporaryDirectory() as temporary:
            inputs, _long_root = self._long_root_inputs(temporary)
            loose = Path(temporary) / "loose"
            loose.mkdir()
            loose.chmod(0o777)
            plain_file = Path(temporary) / "file"
            plain_file.write_text("")
            for runtime in (Path(temporary) / "missing", loose, plain_file, Path(temporary) / ("b" * 90)):
                with self.subTest(runtime=runtime.name), mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(runtime)}):
                    (Path(temporary) / ("b" * 90)).mkdir(mode=0o700, exist_ok=True)
                    with self.assertRaises(Exception) as raised:
                        render_user_unit(deployment_profile(), inputs)
                    message = str(raised.exception)
                    self.assertIn("control socket", message)
                    self.assertIn("signed-in session", message)
                    self.assertIn("loginctl enable-linger", message)
                    self.assertIn("shorter controller root", message)
                    self.assertIn("Nothing was written", message)

    def test_legacy_named_artifacts_are_not_recognized(self) -> None:
        """No legacy launcher/unit name is adopted: a host holding them is migrated by the maintenance runbook."""
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            for relative in (".local/bin/herdr-conductor-workstation", ".config/systemd/user/herdr-conductor-workstation.service"):
                path = base / relative; path.parent.mkdir(parents=True, exist_ok=True); path.write_text("legacy\n")
            inputs = self._default_inspection(base)["payload"]["inputs"]
            self.assertEqual(str(base / ".local/bin/forgecommand"), inputs["launcher_path"])
            self.assertEqual(str(base / ".config/systemd/user/forgecommand-workstation.service"), inputs["unit_path"])
            self.assertEqual("legacy\n", (base / ".local/bin/herdr-conductor-workstation").read_text())

    def test_packaged_templates_are_attested_and_describe_the_rendered_artifacts(self) -> None:
        import hashlib
        import forgecommand.workstation_setup as setup
        root = Path(setup.__file__).parent / "templates"
        names = sorted(item.name for item in root.glob("*.in"))
        self.assertEqual(["forgecommand-workstation.launcher.in", "forgecommand-workstation.service.in"], names)
        payload = deployment_profile()["payload"]
        self.assertEqual({"launcher": "forgecommand-user-launcher-v1", "unit": "forgecommand-user-unit-v1"}, payload["template_ids"])
        self.assertEqual(payload["template_ids"], payload["resource_ids"])
        self.assertEqual({"launcher": hashlib.sha256((root / names[0]).read_bytes()).hexdigest(),
                          "unit": hashlib.sha256((root / names[1]).read_bytes()).hexdigest()}, payload["template_sha256"])
        self.assertEqual(payload["template_sha256"], payload["resource_sha256"])
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            inputs = self._default_inspection(base)["payload"]["inputs"]
            launcher_template = (root / names[0]).read_text().replace("@PYTHON@", shlex.quote(sys.executable))
            self.assertEqual(launcher_template, setup.launcher_script())
            unit_template = "".join(line for line in (root / names[1]).read_text().splitlines(keepends=True) if not line.startswith("#"))
            unit_template = unit_template.replace("@LAUNCHER@", inputs["launcher_path"]).replace("@CONTROLLER_ROOT@", str(Path(inputs["config_root"]).parent)).replace("@STATE_ROOT@", inputs["state_root"])
            # The service PATH is rendered from the resolved programs, not from the attested template.
            rendered = "".join(line for line in render_user_unit(deployment_profile(), inputs).splitlines(keepends=True) if not line.startswith("Environment=PATH="))
            self.assertEqual(unit_template, rendered)
        # The comment that forbids user-unit sandbox directives stays with the resource and the renderer.
        text = (root / names[1]).read_text()
        for directive in ("PrivateTmp", "ProtectSystem", "ProtectHome", "ReadWritePaths"):
            self.assertNotRegex(text, rf"(?m)^{directive}=")
            self.assertIn(directive, text)
        self.assertRegex(text, r"(?m)^NoNewPrivileges=yes$")

    def test_shipped_profile_templates_equal_the_generated_profile(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        expected = (json.dumps(deployment_profile(), sort_keys=True, separators=(",", ":")) + "\n").encode()
        for relative in ("config/deployment-profiles/workstation-v1.template.json", "src/forgecommand/contracts/workstation-profile-v1.template.json"):
            self.assertEqual(expected, (repository / relative).read_bytes(), relative)
        self.assertEqual("forgecommand-workstation", json.loads(expected)["object_id"])

    def test_old_profile_id_and_template_ids_are_refused(self) -> None:
        for mutate in (lambda v: v.update(object_id="example-deployment"),
                       lambda v: v["payload"].update(profile_id="example-deployment"),
                       lambda v: v["payload"]["template_ids"].update(unit="herdr-conductor-user-unit-v1")):
            value = json.loads(json.dumps(deployment_profile())); mutate(value)
            value["payload_sha256"] = payload_sha256(value["payload"])
            with self.assertRaises(ConfigurationError):
                inspect(value, config_root="/tmp/x/config", state_root="/tmp/x/state", env={"HOME": "/tmp/x"})

    def test_apply_refusals_say_what_to_run_next(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            planned = plan(inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", launcher_path=base / "bin" / "h", unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)}), mode="CLEAN")
            with self.assertRaises(ConfigurationError) as caught:
                apply(planned, confirmation="not-the-digest", confirmation_ids=planned["payload"]["confirmations"])
            self.assertIn("forgecommand setup apply", str(caught.exception))
            self.assertTrue(str(caught.exception).startswith("setup: "))
            with mock.patch("forgecommand.workstation_setup.os.getuid", return_value=planned["payload"]["preconditions"]["uid"] + 1):
                with self.assertRaises(ConfigurationError) as caught:
                    apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            self.assertIn("forgecommand setup wizard --resume", str(caught.exception))

    def test_rollback_incomplete_is_recorded_in_journal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            target = base / "config" / "controller.json"
            target.parent.mkdir(parents=True); target.write_text("old\n")
            for path in (base / "config" / "repositories.json", base / "config" / "policies.json", base / "config" / "retry-policy.json", base / "config" / "deployment-profiles" / "forgecommand-workstation.json", base / "bin" / "h", base / ".config" / "systemd/user" / "h"):
                path.parent.mkdir(parents=True, exist_ok=True); path.write_text("old\n")
            profile = deployment_profile()
            planned = plan(inspect(profile, **_OMP, config_root=base / "config", state_root=base / "state", launcher_path=base / "bin" / "h", unit_path=base / ".config/systemd/user/h", env={"HOME": str(base)}), mode="REPAIR")
            real_replace = __import__("forgecommand.workstation_setup", fromlist=["_replace_checked"])._replace_checked
            target_path = str(target)
            def fail_restore(parent, name, data, expected, expected_info, **kwargs):
                # The retained-FD implementation deliberately has no
                # pathname atomic-write hook.  Fail only the old-byte restore.
                if name == target.name and data == b"old\n":
                    raise OSError("injected rollback failure")
                return real_replace(parent, name, data, expected, expected_info, **kwargs)
            with mock.patch("forgecommand.workstation_setup._replace_checked", side_effect=fail_restore):
                with self.assertRaisesRegex(ConfigurationError, "rollback incomplete"):
                    apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"], fail_after=3)
            journals = list((base / "state" / "setup" / "journal").glob("*.json"))
            self.assertTrue(journals)
            evidence = json.loads(journals[0].read_text())
            self.assertEqual(evidence["status"], "ROLLBACK_INCOMPLETE")
            self.assertTrue(evidence["rollback_errors"])

    def test_git_inspection_disables_fsmonitor_and_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary); seen = []
            class Result:
                def __init__(self, out, code=0): self.stdout, self.returncode = out, code
            def fake_run(command, **kwargs):
                seen.append(kwargs["env"])
                if command[-2:] == ["rev-parse", "HEAD"]: return Result("a" * 40 + "\n")
                if command[-3:] == ["symbolic-ref", "--quiet", "HEAD"]: return Result("refs/heads/main\n")
                return Result("")
            with mock.patch("forgecommand.workstation_setup.shutil.which", return_value="/usr/bin/git"), \
                 mock.patch("forgecommand.workstation_setup.subprocess.run", side_effect=fake_run):
                from forgecommand.workstation_setup import checkout_git_state as _git
                _git(base)
            self.assertTrue(seen)
            self.assertEqual(seen[0]["GIT_CONFIG_KEY_0"], "core.fsmonitor")
            self.assertEqual(seen[0]["GIT_CONFIG_VALUE_0"], "false")

    def test_plan_requires_omp_paths_and_names_both_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            for given in ({}, {"omp_executable": "/opt/omp/bin/omp"}, {"omp_configuration_root": "/opt/omp/config"}):
                with self.subTest(given=sorted(given)):
                    inspection = inspect(deployment_profile(), config_root=base / "config", state_root=base / "state",
                                         repository_roots=[], env={"HOME": str(base)}, **given)
                    for mode in ("CLEAN", "IMPORT", "REPAIR"):
                        with self.assertRaises(ConfigurationError) as caught:
                            plan(inspection, mode=mode)
                        message = str(caught.exception)
                        # Mode preconditions may fire first; only the CLEAN message is under test here.
                        if mode == "CLEAN":
                            self.assertIn("omp_executable", message)
                            self.assertIn("omp_configuration_root", message)
        with self.assertRaises(ConfigurationError):
            inspect(deployment_profile(), omp_executable="relative/omp", env={"HOME": "/tmp/x"})

    def test_generated_controller_json_carries_omp_paths_and_loads(self) -> None:
        from forgecommand.config import Settings
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            planned = plan(self._inspection(base), mode="CLEAN")
            apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
            body = json.loads((base / "config" / "controller.json").read_text())
            self.assertEqual(_OMP["omp_executable"], body["omp_executable"])
            self.assertEqual(_OMP["omp_configuration_root"], body["omp_configuration_root"])
            settings = Settings.from_root(base)
            self.assertEqual(Path(_OMP["omp_configuration_root"]), settings.omp_configuration_root)

    def test_unit_escapes_specifiers_and_dollars_and_launcher_quotes_interpreter(self) -> None:
        from forgecommand.workstation_setup import launcher_script as _launcher
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            inspection = self._inspection(base)
            inputs = dict(inspection["payload"]["inputs"])
            inputs["state_root"] = "/home/u/st%ate/$HOME x"
            inputs["launcher_path"] = "/home/u/b%n/launch$er"
            unit = render_user_unit(inspection["payload"]["profile"], inputs)
            exec_line = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
            self.assertIn("st%%ate/$$HOME x", exec_line)
            self.assertIn("b%%n/launch$$er", exec_line)
            self.assertNotIn("%n", exec_line.replace("%%", ""))
            self.assertNotIn("$HOME", exec_line.replace("$$", ""))
        for hostile in ("/opt/py thon/bin/python", "/opt/py$(id)/python", "/opt/p'y;rm/python"):
            with self.subTest(interpreter=hostile), mock.patch("forgecommand.workstation_setup.sys.executable", hostile):
                script = _launcher()
                words = __import__("shlex").split(script.splitlines()[1])
                self.assertEqual(["exec", hostile, "-B", "-P", "-m", "forgecommand.cli", "$@"], words)
