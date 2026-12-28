"""FC-PX-9 W1: an administrator drafts and edits an environment from registered repository ids, and the reads that explain it.

Real controller, database and Git; the intent pipeline is driven in process (the real signed-in request over HTTP is recorded in the package's result file).  No port, no network, no model.
* draft/edit: admin level with a live admin session; read-only devices, operators, automation, the emergency administrator and the workstation are refused;
* no directory, path, registry or policy key is accepted; an unknown or unregistered id is refused; the controller's own export is the registry and policy;
* the preview returns once (never stored or audited); the record holds its id, digest and member count; no environment row is written;
* a preview is untrusted: tampered bodies, plans the controller would not have built, and paths that are not the registered checkout are refused;
* an unrelated repository off its branch, and a broken checkout, are named by repository id with a fixed cause; no checkout path reaches an answer, a stored result or an audit row;
* the reads (confirmed-not-queued sagas, why a node waits, repositories with their checkout state) hold no host path.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
import uuid
from pathlib import Path
from unittest import mock

from forgecommand import accounts as acc
from forgecommand import admin as admin_module
from forgecommand import environment_app, environment_preview
from forgecommand.environment_preview import (
    EnvironmentPreview, EnvironmentRepositoryRefused, _stable, _wrap, authority_export, inspect, preview, reinspect_registered,  # noqa: PLC2701 - the test pins the preview's stable wrapping helpers directly
)
from forgecommand.errors import ConfigurationError
from forgecommand.intents import LARGE_BODY_INTENTS, IntentForbidden, IntentInvalid, IntentService, Principal
from forgecommand.queries import QueryService
from tests import fast_fixtures, policy_helpers
from tests.environment_advance_fixture import EnvironmentAdvanceFixture, reload_controller

ID = "example/forgecommand"
SECOND = "example/forgecommand-successor"
SCOPES = ["read", "task:review", "control:switch"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class DraftWorld(EnvironmentAdvanceFixture):
    """One controller with two registered repositories (the second is the unrelated one in the N3 tests) and an administrator with a live admin session."""

    def setUp(self) -> None:
        super().setUp()
        self.successor = Path(self.temp.name) / "successor-repo"
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.successor)], check=True)
        for item in (("user.name", "Test"), ("user.email", "test@example.invalid")):
            subprocess.run(["git", "-C", str(self.successor), "config", *item], check=True)
        for repository, value in ((self.repo, "root"), (self.successor, "successor")):
            (repository / "src").mkdir(exist_ok=True)
            (repository / "src" / "fixture.py").write_text(f"value = {value!r}\n")
            subprocess.run(["git", "-C", str(repository), "add", "src/fixture.py"], check=True)
            subprocess.run(["git", "-C", str(repository), "commit", "-qm", f"{value} fixture"], check=True)
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        second = json.loads(json.dumps(registry["repositories"][ID]))
        second.update({"local_checkout": str(self.successor), "default_branch": "main"})
        second["environment"] = {"member_id": "forgecommand-successor", "scopes": ["forgecommand-successor/src/**"], "checks": ["forgecommand-successor/controller"]}
        registry["repositories"][ID]["environment"] = {"member_id": "forgecommand", "scopes": ["forgecommand/src/**"], "checks": ["forgecommand/controller"]}
        registry["repositories"][SECOND] = second
        registry_path.write_text(json.dumps(registry))
        policy_helpers.change_policies(self.controller.db, lambda policies: policies["check_catalog"]["checks"].__setitem__(
            "example/forgecommand-successor/controller", {"argv": ["/usr/bin/python3", "-m", "compileall", "src"], "repository": "example/forgecommand-successor"}))
        self.controller = reload_controller(self.controller_root)
        self.service = IntentService(self.controller.db, root=self.controller_root, controller_provider=lambda: self.controller, password_scrypt_n=16, emergency_scrypt_n=16)
        self.service.accounts.create("Alex", "admin", actor="test")
        self.service.accounts.create("Bob", "operator", actor="test")
        self.admin = self.device("alex-phone", "Alex", SCOPES)
        self.reader = self.device("alex-reader", "Alex", ["read"])
        self.operator = self.device("bob-phone", "Bob", SCOPES)
        issued = self.service.token_store.issue(principal_id="robot", kind="automation", scopes=SCOPES, expires_in_seconds=3600, actor="test")
        self.robot = self.service.token_store.authenticate("Bearer " + issued["token"])
        for principal, name in ((self.admin, "Alex"), (self.operator, "Bob")):
            self.service.admin_sessions.start(token_id=principal.token_id, device=principal.principal_id, account=acc.account_of_principal(self.controller.db, principal.principal_id))

    # ---- people
    def device(self, name: str, person: str, scopes: list[str]) -> Principal:
        issued = self.service.token_store.issue(principal_id=name, kind="human", scopes=scopes, expires_in_seconds=3600, actor="test")
        self.service.accounts.attach(name, person, actor="test")
        return self.service.token_store.authenticate("Bearer " + issued["token"])

    # ---- the pipeline
    def send(self, principal: Principal, intent: str, target: str, params: dict, *, key: str | None = None) -> dict:
        digest = self.service.precondition(intent, target, params)["precondition_digest"]
        envelope = self.service.new_envelope(intent, target, params, idempotency_key=key or "t-" + uuid.uuid4().hex, precondition_digest=digest)
        return self.service.submit(principal, envelope)

    def draft(self, ids: list[str] | None = None, *, principal: Principal | None = None, **extra: object) -> dict:
        return self.send(principal or self.admin, "environment.draft", "new", {"repository_ids": ids or [ID], **extra})

    def drafted(self, ids: list[str] | None = None) -> dict:
        answer = self.draft(ids)
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        return answer["once"]["preview"]

    def edit(self, envelope: dict, changes: dict, *, principal: Principal | None = None) -> dict:
        return self.send(principal or self.admin, "environment.edit", envelope["object_id"], {"preview": envelope, "changes": changes})

    # ---- what was written
    def state_rows(self) -> tuple:
        db = self.controller.db
        return tuple(db.query(f"SELECT COUNT(*) FROM {table}")[0][0] for table in ("environment_sagas", "environment_specs", "environment_executions", "environment_host_bindings", "saga_members"))

    def recorded(self) -> str:
        db = self.controller.db
        parts = [json.dumps([dict(row) for row in db.query(f"SELECT * FROM {table}")], default=str) for table in ("controller_intents", "audit_events")]
        return "\n".join(parts)

    def assert_no_path(self, text: str) -> None:
        for path in (str(self.repo), str(self.successor), self.temp.name, str(self.controller_root)):
            self.assertNotIn(path, text)

    def failed(self, answer: dict) -> str:
        self.assertEqual("FAILED", answer["outcome"], answer)
        self.assertNotIn("once", answer)
        return json.dumps(answer)


class DraftTests(DraftWorld):
    def test_draft_returns_the_preview_once_and_the_record_holds_ids_and_digests_only(self) -> None:
        before = self.state_rows()
        answer = self.draft()
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        prepared = EnvironmentPreview.from_object(answer["once"]["preview"])
        result = answer["result"]
        self.assertEqual((prepared.envelope["object_id"], prepared.digest, 1), (result["preview_id"], result["preview_digest"], result["member_count"]))
        self.assertNotIn("preview", result)
        self.assertEqual(before, self.state_rows(), "drafting writes no environment state")
        recorded = self.recorded()
        self.assertNotIn("environment_spec", recorded)
        self.assertNotIn("inspection", recorded)
        self.assert_no_path(recorded)
        self.assertNotIn("once", json.dumps([dict(row) for row in self.controller.db.query("SELECT result_json FROM controller_intents WHERE intent_type='environment.draft'")]))
        replay = self.send(self.admin, "environment.draft", "new", {"repository_ids": [ID]}, key="same-key")
        again = self.send(self.admin, "environment.draft", "new", {"repository_ids": [ID]}, key="same-key")
        self.assertNotIn("once", again, "a replay carries no preview: draft again")
        self.assertEqual(replay["result"]["preview_digest"], again["result"]["preview_digest"])

    def test_the_draft_is_the_command_lines_preview_with_the_same_digests(self) -> None:
        authority = self.controller.environment_authority_export()
        authority_path, policy_path = Path(self.temp.name) / "authority.json", Path(self.temp.name) / "policy.json"
        authority_path.write_text(json.dumps(authority))
        policy_path.write_text(json.dumps(authority_export(authority)[1]))
        by_cli = preview(inspect([self.repo, self.successor], registry_path=authority_path, policy_path=policy_path), policy_path=policy_path)
        by_app = self.draft([ID, SECOND])["once"]["preview"]
        self.assertEqual(by_cli.digest, by_app["payload_sha256"])

    def test_a_two_repository_draft_binds_both_members(self) -> None:
        prepared = EnvironmentPreview.from_object(self.drafted([SECOND, ID]))
        self.assertEqual(["forgecommand", "forgecommand-successor"], [m["member_id"] for m in prepared.envelope["payload"]["inspection"]["payload"]["members"]])

    def test_the_large_body_limit_covers_draft_and_edit_and_a_600_kib_body_is_refused_before_parsing(self) -> None:
        self.assertLessEqual({"environment.draft", "environment.edit"}, LARGE_BODY_INTENTS)
        params = {"repository_ids": [ID], "prompt": "a" * (600 * 1024)}
        envelope = self.service.new_envelope("environment.draft", "new", params)
        with mock.patch.object(environment_app, "validate_draft") as parsed, self.assertRaisesRegex(IntentInvalid, "larger than"):
            self.service.submit(self.admin, envelope)
        parsed.assert_not_called()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM controller_intents WHERE intent_type='environment.draft'"))

    def test_a_long_prompt_is_refused_plainly(self) -> None:
        with self.assertRaisesRegex(IntentInvalid, "it has 2001 characters, and the limit is 2000 characters"):
            self.draft(prompt="a" * 2001)
        self.assertEqual("SUCCEEDED", self.draft(prompt="Rename the helper across both repositories")["outcome"])


class WhoMayTests(DraftWorld):
    def refused(self, principal: Principal | None, intent: str = "environment.draft") -> str:
        params = {"repository_ids": [ID]} if intent == "environment.draft" else {"preview": {"object_id": "preview-x"}, "changes": {"risk": "HIGH"}}
        target = "new" if intent == "environment.draft" else "preview-x"
        digest = self.service.precondition(intent, target, params)["precondition_digest"]
        envelope = self.service.new_envelope(intent, target, params, idempotency_key="w-" + uuid.uuid4().hex, precondition_digest=digest)
        with self.assertRaises(IntentForbidden) as caught:
            self.service.submit(principal, envelope)
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM controller_intents WHERE intent_type=? AND outcome='SUCCEEDED'", (intent,)))
        return str(caught.exception)

    def test_read_only_operator_automation_and_a_missing_session_are_refused_on_both_intents(self) -> None:
        for intent in ("environment.draft", "environment.edit"):
            with self.subTest(intent=intent):
                self.assertIn("read-only", self.refused(self.reader, intent))
                self.assertIn("administrator", self.refused(self.operator, intent))
                self.assertIn("human principal", self.refused(self.robot, intent))
        self.service.admin_sessions.end(self.admin.token_id, "test")
        self.assertIn("Start an admin session", self.refused(self.admin))

    def test_the_emergency_administrator_and_the_workstation_are_refused(self) -> None:
        emergency = Principal(admin_module.EMERGENCY_ACTOR, "human", frozenset({"read"}), "emergency", "emergency-key")
        with mock.patch.object(self.service.emergency, "touch_key", return_value=True):
            for intent in ("environment.draft", "environment.edit"):
                self.assertIn("so the emergency administrator, an automation token", self.refused(emergency, intent))
        for method in ("local", "socket"):
            self.refused(Principal("local:uid:1000", "human", frozenset(SCOPES), method, None))

    def test_the_reads_are_an_administrators(self) -> None:
        self.assertIn("repositories", self.service.environment_repositories(self.admin))
        for principal in (self.operator, self.robot):
            with self.assertRaises(IntentForbidden):
                self.service.environment_repositories(principal)


class InputTests(DraftWorld):
    def test_a_directory_path_registry_or_policy_key_is_refused_before_anything_runs(self) -> None:
        for key in ("directory", "directories", "path", "registry", "policy", "checkout"):
            with self.subTest(key=key), mock.patch.object(environment_app, "draft") as ran, self.assertRaisesRegex(IntentInvalid, "never accepted"):
                self.draft(**{key: str(self.repo)})
            ran.assert_not_called()
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM controller_intents WHERE intent_type='environment.draft'"))

    def test_an_unknown_or_unregistered_repository_id_is_refused_naming_the_id_and_no_path(self) -> None:
        before = self.state_rows()
        for ids in (["example/nothing"], [ID, "example/nothing"]):
            text = self.failed(self.draft(ids))
            self.assertIn("example/nothing", text)
            self.assertIn("not registered", text)
            self.assertIn("not_registered", text)
            self.assert_no_path(text)
        for bad in ([], "example/forgecommand", [ID, ID], [3], ["../etc/passwd"], [str(self.repo)]):
            with self.subTest(ids=bad), self.assertRaises(IntentInvalid):
                self.send(self.admin, "environment.draft", "new", {"repository_ids": bad})
        self.assertEqual(before, self.state_rows())

    def test_a_non_editable_field_is_refused_naming_the_field(self) -> None:
        held = self.drafted()
        for field in ("environment_id", "policy", "repositories", "base_sha", "path"):
            with self.subTest(field=field), self.assertRaisesRegex(IntentInvalid, field):
                self.edit(held, {field: "x"})
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM controller_intents WHERE intent_type='environment.edit'"))

    def test_the_edit_target_is_the_preview_being_edited(self) -> None:
        held = self.drafted()
        with self.assertRaisesRegex(IntentInvalid, "target"):
            self.send(self.admin, "environment.edit", "preview-someone-else", {"preview": held, "changes": {"risk": "HIGH"}})


class EditTests(DraftWorld):
    def test_edit_applies_the_ten_editable_fields_returns_once_and_writes_nothing(self) -> None:
        held = self.drafted([ID, SECOND])
        before = self.state_rows()
        answer = self.edit(held, {"risk": "HIGH", "scopes": {"forgecommand": ["forgecommand/src/**"]}})
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        edited = EnvironmentPreview.from_object(answer["once"]["preview"])
        self.assertEqual("HIGH", edited.envelope["payload"]["environment_spec"]["payload"]["risk"])
        self.assertNotEqual(held["payload_sha256"], edited.digest)
        self.assertEqual((edited.envelope["object_id"], edited.digest, 2), (answer["result"]["preview_id"], answer["result"]["preview_digest"], answer["result"]["member_count"]))
        self.assertEqual(before, self.state_rows())
        recorded = self.recorded()
        self.assertNotIn("environment_spec", recorded)
        self.assert_no_path(recorded)
        again = self.edit(answer["once"]["preview"], {"acceptance_criteria": edited.envelope["payload"]["environment_spec"]["payload"]["acceptance_criteria"] + ["example/extra"]})
        self.assertEqual("SUCCEEDED", again["outcome"], again)

    def test_an_edit_rebuilds_the_graph_fields_from_the_one_validated_shape(self) -> None:
        held = self.drafted([ID, SECOND])
        nodes = json.loads(json.dumps(held["payload"]["environment_spec"]["payload"]["nodes"]))
        root = next(node for node in nodes if node["member_id"] == "forgecommand")
        successor = next(node for node in nodes if node["member_id"] == "forgecommand-successor")
        successor["depends_on"] = [root["node_id"]]
        successor["order"] = max(int(node["order"]) for node in nodes) + 1
        answer = self.edit(held, {"nodes": nodes})
        self.assertEqual("SUCCEEDED", answer["outcome"], answer)
        bad = self.edit(held, {"nodes": [{"node_id": "x"}]})
        self.assertIn("could not be edited", self.failed(bad))

    def test_a_body_changed_with_its_digest_kept_is_refused_and_not_echoed(self) -> None:
        held = self.drafted()
        tampered = json.loads(json.dumps(held))
        tampered["payload"]["editable"]["risk"] = "LOW"
        text = self.failed(self.edit(tampered, {"risk": "HIGH"}))
        self.assertIn("not a valid environment preview", text)
        self.assertNotIn(tampered["payload_sha256"], text)
        self.assert_no_path(text)

    def test_a_plan_the_controller_would_not_have_built_is_refused_at_edit_and_at_confirm(self) -> None:
        held = self.drafted()
        payload = json.loads(json.dumps(held["payload"]))
        payload["editable"] = {"risk": "CRITICAL"}       # the plan (spec) still says MEDIUM: consistent digests, a plan the controller did not build
        object_id = _stable("preview", {"inspection": payload["inspection"]["payload_sha256"], "spec": payload["environment_spec"]["payload_sha256"], "editable": payload["editable"],
                                        "planner": payload["planner"], "last_edit_digest": payload["last_edit_digest"]})
        forged = _wrap(object_id, payload)
        EnvironmentPreview.from_object(forged)       # it parses: the digests agree, which is the whole point
        text = self.failed(self.edit(forged, {"risk": "HIGH"}))
        self.assertIn("not made by the controller", text)
        authority = self.controller.environment_authority_export()
        authority_path, policy_path = Path(self.temp.name) / "authority.json", Path(self.temp.name) / "policy.json"
        authority_path.write_text(json.dumps(authority))
        policy_path.write_text(json.dumps(authority_export(authority)[1]))
        before = self.state_rows()
        with self.assertRaisesRegex(ConfigurationError, "not made by the controller"):
            self.controller.prepare_environment_saga(forged, registry_path=str(authority_path), policy_path=str(policy_path), confirmation=forged["payload_sha256"], actor="operator", reason="confirm")
        self.assertEqual(before, self.state_rows())

    def test_a_recorded_path_that_is_not_the_registered_checkout_is_never_opened(self) -> None:
        held = self.drafted()
        payload = json.loads(json.dumps(held["payload"]["inspection"]["payload"]))
        payload["members"][0]["path"] = "/nonexistent/evil/checkout"
        moved = environment_preview.EnvironmentInspection.from_object(_wrap(_stable("inspection", payload), payload))
        with mock.patch.object(environment_preview, "_checkout_git") as opened, self.assertRaisesRegex(ConfigurationError, "facts changed"):
            reinspect_registered(moved, self.controller.environment_authority_export())
        opened.assert_not_called()
        # and through the intent: the held preview names a checkout the registry no longer has
        registry_path = self.controller_root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][ID]["local_checkout"] = str(self.successor)
        registry["repositories"][SECOND]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = reload_controller(self.controller_root)
        text = self.failed(self.edit(held, {"risk": "HIGH"}))
        self.assertIn("changed since", text)
        self.assert_no_path(text)

    def test_the_repositories_changing_after_the_draft_refuses_the_edit_plainly(self) -> None:
        held = self.drafted()
        (self.repo / "src" / "fixture.py").write_text("value = 'changed'\n")
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qam", "moved"], check=True)
        self.controller = reload_controller(self.controller_root)
        text = self.failed(self.edit(held, {"risk": "HIGH"}))
        self.assertIn("Draft the environment again", text)
        self.assert_no_path(text)


class BlockingRepositoryTests(DraftWorld):
    def test_an_unrelated_repository_off_its_branch_makes_draft_refuse_naming_it_with_no_path(self) -> None:
        subprocess.run(["git", "-C", str(self.successor), "checkout", "-q", "-b", "stray"], check=True)
        before = self.state_rows()
        answer = self.draft([ID])
        text = self.failed(answer)
        self.assertIn(SECOND, text)
        self.assertIn("is not on its registered branch main", text)
        self.assertIn("checkout is on branch stray", text)
        self.assertIn("Switch that checkout back, or remove the repository from the registry, then draft again.", text)
        self.assertEqual("off_branch", answer["result"]["error"]["code"] if "result" in answer else answer["error"]["code"])
        self.assert_no_path(text)
        self.assert_no_path(self.recorded())
        self.assertEqual(before, self.state_rows())

    def test_a_detached_checkout_says_so(self) -> None:
        subprocess.run(["git", "-C", str(self.successor), "checkout", "-q", "--detach"], check=True)
        self.assertIn("a detached commit", self.failed(self.draft([ID])))

    def test_a_broken_checkout_names_the_repository_and_never_its_path(self) -> None:
        shutil.rmtree(self.successor / ".git")
        for ids in ([ID], [SECOND]):
            answer = self.draft(ids)
            text = self.failed(answer)
            self.assertIn(SECOND, text)
            self.assertRegex(text, "no_head|checkout_unreadable|status_unreadable")
            self.assert_no_path(text)
        self.assert_no_path(self.recorded())

    def test_a_missing_checkout_directory_names_the_repository_and_never_its_path(self) -> None:
        shutil.rmtree(self.successor)
        text = self.failed(self.draft([ID]))
        self.assertIn(SECOND, text)
        self.assertIn("checkout_unreadable", text)
        self.assert_no_path(text)
        self.assert_no_path(self.recorded())

    def test_the_export_error_is_typed_with_a_fixed_cause_and_no_inner_message(self) -> None:
        shutil.rmtree(self.successor / ".git")
        with self.assertRaises(EnvironmentRepositoryRefused) as caught:
            self.controller.environment_authority_export()
        self.assertEqual(SECOND, caught.exception.repository_id)
        self.assertIn(caught.exception.detail_code, {"no_head", "status_unreadable", "checkout_unreadable"})
        self.assertNotIn(str(self.successor), str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_a_confirm_is_not_refused_by_a_repository_it_does_not_name_beyond_the_whole_registry_rule(self) -> None:
        """N3: the whole-registry check stays (fails closed); an unrelated repository that is in order never blocks a draft of another."""
        self.assertEqual("SUCCEEDED", self.draft([ID])["outcome"])
        self.assertEqual("SUCCEEDED", self.draft([SECOND])["outcome"])


class ReadTests(DraftWorld):
    def queries(self) -> QueryService:
        return QueryService(self.controller.db.path)

    def confirm(self, *repositories: Path) -> str:
        authority = self.controller.environment_authority_export()
        authority_path, policy_path = Path(self.temp.name) / "authority.json", Path(self.temp.name) / "policy.json"
        authority_path.write_text(json.dumps(authority))
        policy_path.write_text(json.dumps(authority_export(authority)[1]))
        prepared = preview(inspect(list(repositories) or [self.repo, self.successor], registry_path=authority_path, policy_path=policy_path), policy_path=policy_path)
        return self.controller.prepare_environment_saga(prepared, registry_path=str(authority_path), policy_path=str(policy_path), confirmation=prepared.digest, actor="operator", reason="confirm")["saga_id"]

    def test_a_confirmed_saga_not_yet_executed_is_listed_and_then_becomes_an_execution(self) -> None:
        saga_id = self.confirm()
        listed = self.queries().project("environments")["data"]
        self.assertEqual([(None, saga_id)], [(row["execution_id"], row["saga_id"]) for row in listed])
        executed = self.controller.execute_environment_saga(saga_id, actor="operator", reason="queue")["execution_id"]
        listed = self.queries().project("environments")["data"]
        self.assertEqual([(executed, saga_id)], [(row["execution_id"], row["saga_id"]) for row in listed])
        self.assertEqual(1, len(self.queries().project("environments", limit=1)["data"]))
        self.assert_no_path(json.dumps(listed))

    def test_queued_ones_come_before_newer_confirmed_ones_and_the_limit_never_cuts_a_confirmed_one(self) -> None:
        older = self.confirm()
        self.controller.execute_environment_saga(older, actor="operator", reason="queue")
        newer = self.confirm(self.repo)
        self.assertNotEqual(older, newer)
        self.assertEqual([older, newer], [row["saga_id"] for row in self.queries().project("environments")["data"]])
        cut = self.queries().project("environments", limit=1)      # ECO-D-240: the limit pages the queued ones only
        self.assertEqual(([older, newer], False), ([row["saga_id"] for row in cut["data"]], cut["meta"]["has_more"]))

    def test_each_queued_node_says_why_it_waits_live_and_no_host_path_leaves(self) -> None:
        execution_id = self.controller.execute_environment_saga(self.confirm(), actor="operator", reason="queue")["execution_id"]
        notes = environment_app.waiting_notes(self.controller, execution_id)
        self.assertEqual({"repo-forgecommand", "repo-forgecommand-successor"}, set(notes))
        for note in notes.values():
            self.assertTrue(note["waiting"])
            self.assertIn("Fleet", note["why"])
        text = json.dumps(notes)
        self.assert_no_path(text)
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT OR REPLACE INTO controller_metadata(key,value,updated_at) VALUES('paused','true','2026-01-01T00:00:00+00:00')")
        paused = environment_app.waiting_notes(self.controller, execution_id)
        self.assertTrue(all(note["codes"] == ["CONTROLLER_SWITCH"] and "paused" in note["why"] for note in paused.values()), paused)
        record = self.queries().project("environment", identifier=execution_id)["data"]
        self.assertNotIn("why", record["nodes"][0], "the stored view alone holds no live reason; the route adds it")
        self.assert_no_path(json.dumps(record))

    def test_the_repository_choices_name_ids_and_branches_and_the_reason_a_checkout_is_not_available(self) -> None:
        choices = environment_app.repository_choices(self.controller)
        self.assertEqual([(ID, True, None), (SECOND, True, None)], [(item["repository_id"], item["available"], item["reason"]) for item in choices["repositories"]])
        self.assertEqual({"repository_id", "member_id", "default_branch", "available", "reason"}, set(choices["repositories"][0]))
        (self.successor / "src" / "fixture.py").write_text("dirty\n")
        shutil.rmtree(self.repo / ".git")
        choices = environment_app.repository_choices(self.controller)
        by_id = {item["repository_id"]: item for item in choices["repositories"]}
        self.assertFalse(by_id[SECOND]["available"])
        self.assertIn("uncommitted", by_id[SECOND]["reason"])
        self.assertFalse(by_id[ID]["available"])
        self.assertIn("could not be read", by_id[ID]["reason"])
        self.assert_no_path(json.dumps(choices))
        self.assert_no_path(json.dumps(self.service.environment_repositories(self.admin)))


class ScrubTests(unittest.TestCase):
    def test_every_path_shaped_word_and_every_registered_checkout_is_dropped_from_a_message(self) -> None:
        message = environment_app._scrub("cannot read /home/dev/work/secret-repo and /srv/x/y", ["/home/dev/work/secret-repo"])  # noqa: SLF001 - the scrubber is the unit under test
        self.assertNotIn("/home", message)
        self.assertNotIn("/srv", message)

    def test_the_typed_refusal_ignores_an_unknown_code_and_never_carries_the_reader_text(self) -> None:
        refusal = EnvironmentRepositoryRefused.from_reader("example/x", ConfigurationError("repository has no exact HEAD: /secret/path/here"))
        self.assertEqual("no_head", refusal.detail_code)
        self.assertNotIn("/secret", str(refusal))
        self.assertEqual("checkout_unreadable", EnvironmentRepositoryRefused("example/x", "made-up").detail_code)


if __name__ == "__main__":
    unittest.main()
