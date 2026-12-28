"""R21-MODEL-RESTORE-GUIDE: after a failed guided model change, numbered restore steps built from what was recorded for that endpoint.

The same throwaway world as ``test_model_change`` (loopback fake model server, fake container engine, identity files in a temporary
directory).  The steps are text: building them runs nothing and writes nothing.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, model_change as mc, operator_commands as oc, render
from tests import test_model_change as world
from tests.test_qualification_run import ACTOR, ENDPOINT, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

NEXT_CONTAINER = "inference-test-next"
PROGRAM_V1, PROGRAM_V2 = b"model server program 1\n", b"model server program 2\n"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def forbidden(*_: object, **__: object):
    raise AssertionError("building restore steps must not run, fetch or open anything on the model server")


class StepHelpers:
    """Shared reading of a list of steps."""

    def rollback_command(self, actor: str) -> str:
        return f"forgecommand --root {self.root} model rollback --endpoint {ENDPOINT} --actor {actor} --reason '{oc.REASONS['model_rollback']}'"

    def observe_text(self, steps: list[str]) -> str:
        return next(step for step in steps if step.startswith("Check what the server shows now"))

    def failed_change(self, **server: str) -> tuple[dict, dict]:
        self.change_server(**server)
        plan, _ = self.plan()
        self.server.reply = "not the expected token"
        status, result = self.run_change(plan, self.mcs("y", "y"))
        self.assertEqual((1, "APPLIED_NOT_QUALIFIED"), (status, result["status"]), result)
        return plan, result

    def guide(self) -> list[str]:
        return mc.restore_guide(self.fresh(), ENDPOINT)["restore_steps"]


class RestoreStepTests(StepHelpers, world.ModelWorld):
    def test_a_failed_requalification_prints_steps_from_what_was_recorded(self) -> None:
        plan, result = self.failed_change()
        steps = result["restore_steps"]
        self.assertEqual(5, len(steps), steps)
        files, program, model, observe, undo = steps
        for path in self.config_files:
            self.assertIn(path, files)
        self.assertIn(plan["recorded"]["config_digest"], files)
        self.assertIn(plan["observed"]["config_digest"], files)
        self.assertIn("cannot say which file changed", files)
        self.assertIn("your own backup", files)
        for path in self.config_files:
            self.assertNotIn(sha(Path(path).read_bytes()), " ".join(steps), "no digest of a single file is stored, so none is shown")
        self.assertIn(f"docker container {world.CONTAINER}", program)
        self.assertIn(world.IMAGE_ONE, program)
        self.assertIn(world.REF_ONE, program)
        self.assertIn(f"'{world.SERVED}'", model)
        self.assertIn(f"forgecommand --root {self.root} model observe --endpoint {ENDPOINT}`", observe)
        for value in (world.SERVED, world.REF_ONE, world.IMAGE_ONE, plan["recorded"]["config_digest"], plan["recorded"]["catalog_digest"]):
            self.assertIn(value, observe)
        self.assertIn("reports differences", observe)
        self.assertIn("after the rollback", observe)
        self.assertIn(f"`{self.rollback_command(ACTOR)}`", undo)
        self.assertNotIn(world.SECRET, json.dumps(result))
        text = render.render(("model", "change"), result)
        for number, step in enumerate(steps, 1):
            self.assertIn(f"  {number}. {step}", text)
        self.assertIn("ForgeCommand changes nothing on the model server", text)

    def test_every_result_that_says_to_revert_first_carries_the_same_steps(self) -> None:
        plan, _status, declined = self.full_change("y", "n")
        self.assertEqual("APPLIED_NOT_ACTIVATED", declined["status"])
        expected = mc.restore_steps(self.fresh(), plan, actor=ACTOR)
        self.assertEqual(expected, declined["restore_steps"])
        status, refused = self.rollback("y")
        self.assertEqual((1, "REVERT_SERVER_FIRST"), (status, refused["status"]))
        self.assertEqual(expected, refused["restore_steps"])
        self.assertIn(f"  1. {expected[0]}", render.render(("model", "rollback"), refused))

    def test_a_refused_requalification_carries_the_steps(self) -> None:
        self.change_server()
        plan, _ = self.plan()

        def refuse(*_: object, **__: object):
            raise mc.qrun.QualificationRefusal("PREFLIGHT", "not now")

        with patch.object(mc.qrun, "execute", refuse):
            status, result = self.run_change(plan, self.mcs("y"))
        self.assertEqual((1, "APPLIED_NOT_QUALIFIED"), (status, result["status"]))
        self.assertEqual(mc.restore_steps(self.fresh(), plan, actor=ACTOR), result["restore_steps"])

    def test_an_activated_change_prints_no_steps(self) -> None:
        _plan, status, result = self.full_change()
        self.assertEqual((0, "ACTIVATED"), (status, result["status"]))
        self.assertNotIn("restore_steps", result)

    def test_unchanged_configuration_and_program_are_not_listed(self) -> None:
        self.failed_change(files="v1")
        steps = " ".join(self.guide())
        self.assertNotIn("configuration files of the model server back", steps)
        self.assertNotIn("cannot say which file changed", steps)
        self.assertIn(f"docker container {world.CONTAINER}", steps)

    def test_a_changed_configuration_alone_lists_no_program_or_model_step(self) -> None:
        self.failed_change(model=world.SERVED, image=world.IMAGE_ONE, ref=world.REF_ONE)
        steps = self.guide()
        self.assertEqual(3, len(steps), steps)
        self.assertIn("cannot say which file changed", steps[0])

    def test_the_steps_match_what_rollback_then_accepts(self) -> None:
        self.failed_change()
        self.revert_server()
        self.server.reply = world.base.suite.COMPLETION_TOKEN
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        status, observed = mc.observe_command(self.fresh(), ENDPOINT, self.mcs())
        self.assertEqual((0, "UNCHANGED"), (status, observed["status"]))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.guide()
        self.assertEqual("NOTHING_TO_ROLL_BACK", caught.exception.code)

    def test_building_the_steps_runs_nothing_and_writes_nothing(self) -> None:
        plan, _result = self.failed_change()

        def snapshot() -> dict:
            found = [path for top in (mc.model_change_root(self.fresh()), self.root / "config") for path in sorted(top.rglob("*")) if path.is_file()]
            return {str(path): (path.read_bytes(), path.stat().st_mtime_ns) for path in found}

        before, audits = snapshot(), self.count("SELECT COUNT(*) FROM audit_events")
        settings = self.fresh()
        with patch.object(subprocess, "run", forbidden), patch.object(subprocess, "Popen", forbidden), patch.object(mc, "observe", forbidden):
            steps = mc.restore_guide(settings, ENDPOINT)["restore_steps"]
            pending = mc.pending_restore_guides(settings)
        self.assertEqual(steps, pending[ENDPOINT])
        self.assertEqual(mc.restore_steps(settings, plan, actor=oc.suggested_actor()), steps)
        self.assertEqual(before, snapshot())
        self.assertEqual(audits, self.count("SELECT COUNT(*) FROM audit_events"))
        self.assertNotIn(world.SECRET, json.dumps(pending))

    def test_a_damaged_backup_gives_no_guess_about_the_old_sources(self) -> None:
        plan, _result = self.failed_change()
        (self.plan_dir(plan) / "controller.json.before").write_text("{}")
        steps = " ".join(self.guide())
        self.assertIn("backup of the configuration", steps)
        self.assertNotIn(world.CONTAINER, steps)
        for path in self.config_files:
            self.assertNotIn(path, steps)

    def test_pending_guides_cover_only_changes_not_activated_and_not_rolled_back(self) -> None:
        self.assertEqual({}, mc.pending_restore_guides(self.fresh()))
        plan, _status, _declined = self.full_change("y", "n")
        self.assertEqual([ENDPOINT], list(mc.pending_restore_guides(self.fresh())))
        path = self.plan_dir(plan) / "plan.json"
        original = path.read_bytes()
        path.write_bytes(original.replace(b"the model changed", b"someone edited it"))
        self.assertEqual({}, mc.pending_restore_guides(self.fresh()))
        path.unlink()
        self.assertEqual({}, mc.pending_restore_guides(self.fresh()))
        path.write_bytes(original)
        path.chmod(0o600)
        status, result = self.run_change(plan, self.mcs("y"))
        self.assertEqual((0, "ACTIVATED"), (status, result["status"]))
        self.assertEqual({}, mc.pending_restore_guides(self.fresh()))
        self.assertTrue(self.guide(), "an activated change can still be rolled back, so the command still answers")

    def test_a_pending_guide_goes_away_after_the_rollback(self) -> None:
        self.full_change("y", "n")
        self.revert_server()
        self.assertEqual("ROLLED_BACK", self.rollback("y")[1]["status"])
        self.assertEqual({}, mc.pending_restore_guides(self.fresh()))

    def test_an_endpoint_that_declared_no_sources_gets_no_program_or_configuration_step(self) -> None:
        body = json.loads(self.config_path.read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            entry.pop("identity_sources", None)
        self.config_path.write_text(json.dumps(body))
        self.change_server()
        plan, _ = self.plan(flagged=mc.sources_from_flags(harness_container=world.CONTAINER, engine="docker", config_files=self.config_files))
        self.run_change(plan, self.mcs("y", "n"))
        steps = self.guide()
        self.assertEqual(3, len(steps), steps)
        text = " ".join(steps)
        self.assertNotIn(f"container {world.CONTAINER}", text)
        for path in self.config_files:
            self.assertNotIn(path, text)
        observe = self.observe_text(steps)
        self.assertIn("declared no program source", observe)
        self.assertIn("declared no configuration source", observe)
        self.assertNotIn("It reports a match", observe)


class ReplacedSourceTests(StepHelpers, world.ModelWorld):
    def replaced(self, flagged: dict) -> dict:
        plan, _ = self.plan(flagged=flagged, replace_sources=True)
        _status, result = self.run_change(plan, self.mcs("y", "n"))
        self.assertEqual("APPLIED_NOT_ACTIVATED", result["status"], result)
        return plan

    def test_a_replaced_container_names_old_and_new_and_rollback_matches_through_the_old_one(self) -> None:
        self.server.models = [world.NEW_SERVED]
        self.write_engine(world.IMAGE_TWO, world.REF_TWO, name=NEXT_CONTAINER)
        self.replaced(mc.sources_from_flags(harness_container=NEXT_CONTAINER, engine="docker"))
        program = self.guide()[0]
        self.assertIn(f"docker container {world.CONTAINER}", program)
        self.assertIn(f"docker container {NEXT_CONTAINER}", program)
        self.assertIn(world.IMAGE_ONE, program)
        self.assertIn("Rollback checks docker container " + world.CONTAINER, program)
        self.server.models = [world.SERVED]
        self.write_engine(world.IMAGE_ONE, world.REF_ONE)
        self.write_engine(world.IMAGE_ONE, world.REF_ONE, name=NEXT_CONTAINER)
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)

    def test_a_replaced_container_is_checked_through_the_previous_one_by_rollback_and_by_the_check_step(self) -> None:
        self.server.models = [world.NEW_SERVED]
        self.write_engine(world.IMAGE_TWO, world.REF_TWO)
        self.write_engine(world.IMAGE_TWO, world.REF_TWO, name=NEXT_CONTAINER)
        self.replaced(mc.sources_from_flags(harness_container=NEXT_CONTAINER, engine="docker"))
        steps = self.guide()
        self.assertIn("unless you name the previous one", steps[0])
        observe = self.observe_text(steps)
        self.assertIn(f"--replace-sources --harness-container {world.CONTAINER} --engine docker`", observe)
        self.assertIn("run it without --replace-sources", observe)
        # only the new container shows the previous image: the check must not get weaker, so rollback still refuses
        self.server.models = [world.SERVED]
        self.write_engine(world.IMAGE_ONE, world.REF_ONE, name=NEXT_CONTAINER)
        digest = self.config_digest()
        status, result = self.rollback("y")
        self.assertEqual((1, "REVERT_SERVER_FIRST"), (status, result["status"]))
        self.assertEqual({"harness_digest", "build"}, {item["field"] for item in result["differences"]})
        self.assertEqual(digest, self.config_digest())
        self.assertEqual(0, self.audit_count(mc.EVENT_ROLLBACK))
        self.write_engine(world.IMAGE_ONE, world.REF_ONE)
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)

    def test_replaced_configuration_files_match_once_the_previous_files_are_back(self) -> None:
        moved = [path + ".next" for path in self.config_files]
        self.change_server()
        for old, new in zip(self.config_files, moved):
            Path(new).write_bytes(Path(old).read_bytes())
        plan = self.replaced(mc.sources_from_flags(config_files=moved))
        steps = self.guide()
        files = steps[0]
        for path in self.config_files:
            self.assertIn(path, files)
        self.assertNotIn("includes the file paths", files)
        self.assertIn("ForgeCommand cannot tell which files the server reads", files)
        self.assertIn("no longer depends on " + ", ".join(sorted(moved)), files)
        self.assertIn("--replace-sources " + " ".join(f"--config-file {path}" for path in sorted(self.config_files)), self.observe_text(steps))
        self.assertIn("When the observed values equal the previous ones", steps[-1])
        self.revert_server()      # the previous files are back; the new list still holds the changed bytes
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        self.assertEqual(plan["controller_config_digest_before"], self.config_digest())

    def test_a_container_source_swapped_for_a_file_matches_once_the_container_is_back(self) -> None:
        program = Path(self.model_dir.name) / "server-program"
        program.write_bytes(PROGRAM_V2)
        self.server.models = [world.NEW_SERVED]
        self.write_engine(world.IMAGE_TWO, world.REF_TWO)
        plan, _ = self.plan(flagged=mc.sources_from_flags(harness_file=str(program)), replace_sources=True, build="program-2")
        _status, result = self.run_change(plan, self.mcs("y", "n"))
        self.assertEqual("APPLIED_NOT_ACTIVATED", result["status"], result)
        steps = self.guide()
        self.assertNotIn("different things", " ".join(steps))
        self.assertIn("When the observed values equal the previous ones", steps[-1])
        self.server.models = [world.SERVED]
        self.write_engine(world.IMAGE_ONE, world.REF_ONE)
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)

    def test_an_interrupted_rollback_of_a_replaced_source_continues(self) -> None:
        self.server.models = [world.NEW_SERVED]
        self.write_engine(world.IMAGE_TWO, world.REF_TWO)
        self.write_engine(world.IMAGE_TWO, world.REF_TWO, name=NEXT_CONTAINER)
        plan, _ = self.plan(flagged=mc.sources_from_flags(harness_container=NEXT_CONTAINER, engine="docker"), replace_sources=True)
        self.assertEqual("ACTIVATED", self.run_change(plan, self.mcs("y", "y"))[1]["status"])
        self.server.models = [world.SERVED]
        self.write_engine(world.IMAGE_ONE, world.REF_ONE)
        with patch.object(mc, "_reactivate_previous", side_effect=world.Interrupt("died before the re-activation")):
            with self.assertRaises(world.Interrupt):
                self.rollback("y")
        self.assertEqual(plan["controller_config_digest_before"], self.config_digest())
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)


class RollbackBackupTests(StepHelpers, world.ModelWorld):
    """Rollback reads the previous identity sources from the change's verified backup and refuses plainly, changing nothing, when it cannot."""

    def assert_refused_unchanged(self, code: str, plan: dict | None = None) -> None:
        digest = self.config_digest()
        if plan is None:
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                self.rollback("y")
        else:
            details = {"plan_dir": str(self.plan_dir(plan))}      # what rollback reads from the audit details
            with patch.object(mc, "_find_change", return_value=(details, plan)), self.assertRaises(mc.ModelChangeRefusal) as caught:
                self.rollback("y")
        self.assertEqual(code, caught.exception.code, str(caught.exception))
        self.assertIn("nothing was changed", str(caught.exception))
        self.assertEqual(digest, self.config_digest())
        self.assertEqual(0, self.audit_count(mc.EVENT_ROLLBACK))
        self.assertEqual([], self.answers.questions)

    def forged(self, plan: dict, body: dict) -> dict:
        """The plan as if its backup had held ``body`` (the backup's digest matches, so only its content is wrong)."""
        data = json.dumps(body).encode()
        (self.plan_dir(plan) / "controller.json.before").write_bytes(data)
        return {**plan, "controller_config_digest_before": sha(data)}

    def test_a_missing_backup_refuses(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        (self.plan_dir(plan) / "controller.json.before").unlink()
        self.assert_refused_unchanged("BACKUP_UNVERIFIED")

    def test_a_backup_with_the_wrong_digest_refuses(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        backup = self.plan_dir(plan) / "controller.json.before"
        backup.write_bytes(backup.read_bytes() + b" ")
        self.assert_refused_unchanged("BACKUP_UNVERIFIED")

    def test_a_backup_without_the_endpoint_refuses(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        body = json.loads((self.plan_dir(plan) / "controller.json.before").read_text())
        body["inference_endpoints"]["endpoints"] = [item for item in body["inference_endpoints"]["endpoints"] if item["endpoint_id"] != ENDPOINT]
        self.assert_refused_unchanged("BACKUP_SOURCES_UNREADABLE", self.forged(plan, body))

    def test_a_backup_with_invalid_sources_refuses(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        body = json.loads((self.plan_dir(plan) / "controller.json.before").read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            if entry["endpoint_id"] == ENDPOINT:
                entry["identity_sources"]["harness"] = {"kind": "container-image", "engine": "docker", "container": "not a plain name"}
        self.assert_refused_unchanged("BACKUP_SOURCES_UNREADABLE", self.forged(plan, body))

    def test_a_server_that_is_not_reverted_is_still_refused_and_nothing_changes(self) -> None:
        plan, _status, _ = self.full_change()
        digest = self.config_digest()
        status, result = self.rollback("y")
        self.assertEqual((1, "REVERT_SERVER_FIRST"), (status, result["status"]))
        self.assertEqual(digest, self.config_digest())
        self.assertEqual(plan["fleet"]["next"]["fleet_id"], self.active_fleet())

    def test_a_source_not_declared_before_is_checked_through_the_changes_source(self) -> None:
        body = json.loads(self.config_path.read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            if entry["endpoint_id"] == ENDPOINT:
                entry["identity_sources"].pop("harness")
        self.config_path.write_text(json.dumps(body))
        self.change_server()
        plan, _ = self.plan(flagged=mc.sources_from_flags(harness_container=world.CONTAINER, engine="docker"))
        self.run_change(plan, self.mcs("y", "n"))
        observe = self.observe_text(self.guide())
        self.assertIn("declared no program source", observe)
        self.assertIn("Rollback checks it through the source this change added", observe)
        self.revert_server()
        self.write_engine(world.IMAGE_TWO, world.REF_TWO)      # the change's source still shows the changed image
        status, result = self.rollback("y")
        self.assertEqual((1, "REVERT_SERVER_FIRST"), (status, result["status"]))
        self.write_engine(world.IMAGE_ONE, world.REF_ONE)
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)


class PerFileDigestTests(StepHelpers, world.ModelWorld):
    """The plan keeps a sha256 per configuration file (path and digest, never content); the previous list only when its hash proves it."""

    def file_list(self, paths: list[str]) -> list[dict]:
        return [{"path": path, "sha256": sha(Path(path).read_bytes())} for path in sorted(paths)]

    def second_change(self, **options) -> dict:
        """After an activated first change (the files at v2), change the first file alone and fail the requalification."""
        first, _status, _ = self.full_change()
        Path(self.config_files[0]).write_text("MODEL_FLAGS=v3\n")
        plan, _ = self.plan(**options)
        self.server.reply = "not the expected token"
        _status, result = self.run_change(plan, self.mcs("y", "y"))
        self.assertEqual("APPLIED_NOT_QUALIFIED", result["status"], result)
        return first, plan

    def test_the_plan_records_each_files_digest_and_no_content(self) -> None:
        plan, _result = self.failed_change()
        lists = plan["config_file_digests"]
        self.assertEqual(self.file_list(self.config_files), lists["new"])
        self.assertEqual(plan["observed"]["config_digest"], sha(mc.canonical_json_bytes(lists["new"])))
        self.assertIsNone(lists["previous"], "no list proves the recorded digest, so none is recorded")
        self.assertNotIn(world.SECRET, (self.plan_dir(plan) / "plan.json").read_text())
        self.assertIn("cannot say which file changed", self.guide()[0])

    def test_an_unchanged_configuration_proves_the_previous_list_from_this_change(self) -> None:
        plan, _result = self.failed_change(files="v1")
        self.assertEqual(plan["config_file_digests"]["new"], plan["config_file_digests"]["previous"])

    def test_an_earlier_plan_proves_the_previous_list_and_only_changed_files_are_named(self) -> None:
        first, plan = self.second_change()
        self.assertEqual(first["config_file_digests"]["new"], plan["config_file_digests"]["previous"])
        files = self.guide()[0]
        previous = {item["path"]: item["sha256"] for item in plan["config_file_digests"]["previous"]}
        self.assertIn(self.config_files[0], files)
        self.assertIn(previous[self.config_files[0]], files)
        self.assertIn(sha(Path(self.config_files[0]).read_bytes()), files)
        self.assertNotIn(self.config_files[1], files, "an unchanged file is not listed")
        self.assertNotIn(previous[self.config_files[1]], files)
        self.assertNotIn("cannot say which file changed", files)
        self.revert_server()
        self.server.models, self.server.reply = [world.NEW_SERVED], world.base.suite.COMPLETION_TOKEN
        self.write_engine(world.IMAGE_TWO, world.REF_TWO)
        self.set_files("v2")
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)

    def test_an_unreadable_earlier_plan_is_skipped(self) -> None:
        first, _status, _ = self.full_change()
        path = self.plan_dir(first) / "plan.json"
        path.write_bytes(path.read_bytes().replace(b"the model changed", b"someone edited it"))
        Path(self.config_files[0]).write_text("MODEL_FLAGS=v3\n")
        self.assertEqual(first["config_file_digests"]["new"], self.fresh().endpoint(ENDPOINT).config_files, "the endpoint entry stores the list")
        body = json.loads(self.config_path.read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            entry.pop("config_files", None)     # as an entry written by an earlier release
        self.config_path.write_text(json.dumps(body, indent=2))
        plan, _ = self.plan()
        self.assertIsNone(plan["config_file_digests"]["previous"])

    def test_a_previous_file_the_new_list_does_not_read_is_named_with_its_digest(self) -> None:
        first, _status, _ = self.full_change()
        moved = [path + ".next" for path in self.config_files]
        for old, new in zip(self.config_files, moved):
            Path(new).write_bytes(Path(old).read_bytes())
        plan, _ = self.plan(flagged=mc.sources_from_flags(config_files=moved), replace_sources=True)
        self.assertEqual(first["config_file_digests"]["new"], plan["config_file_digests"]["previous"])
        self.run_change(plan, self.mcs("y", "n"))
        files = self.guide()[0]
        for item in plan["config_file_digests"]["previous"]:
            self.assertIn(f"{item['path']} (sha256 {item['sha256']}", files)
        self.assertIn("cannot tell whether they changed", files)
        for path in moved:
            self.assertNotIn(f"{path} (sha256", files, "a file only in the new list needs no restore")

    def test_an_added_file_alone_still_gets_a_configuration_step(self) -> None:
        self.full_change()
        added = self.config_files[0] + ".added"
        Path(added).write_text("extra=1\n")
        plan, _ = self.plan(flagged=mc.sources_from_flags(config_files=[*self.config_files, added]), replace_sources=True)
        self.assertIsNotNone(plan["config_file_digests"]["previous"])
        self.run_change(plan, self.mcs("y", "n"))
        steps = self.guide()
        files = next((step for step in steps if "configuration files" in step and "cannot tell which files the server reads" in step), None)
        self.assertIsNotNone(files, steps)
        for path in self.config_files:
            self.assertIn(path, files)
        self.assertIn(f"no longer depends on {added}", files)
        self.assertNotIn("(sha256", files, "every previous file is unchanged, so none is listed with a digest")

    def test_the_new_field_is_covered_by_the_plan_digest(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        path = self.plan_dir(plan) / "plan.json"
        body = json.loads(path.read_text())
        body["config_file_digests"]["new"][0]["sha256"] = "0" * 64
        path.write_text(json.dumps(body))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.load_plan(self.fresh(), path)
        self.assertEqual("PLAN_TAMPERED", caught.exception.code)

    def test_a_plan_without_the_field_still_loads_restores_and_rolls_back(self) -> None:
        self.change_server()
        made, _ = self.plan()
        path = self.plan_dir(made) / "plan.json"
        older = {key: value for key, value in made.items() if key not in ("config_file_digests", "plan_digest")}
        older["plan_digest"] = sha(json.dumps(older, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())     # how a plan's digest is made
        path.write_text(json.dumps(older, indent=2, sort_keys=True))
        plan = mc.load_plan(self.fresh(), path)
        self.assertNotIn("config_file_digests", plan)
        self.server.reply = "not the expected token"
        _status, result = self.run_change(plan, self.mcs("y", "y"))
        self.assertEqual("APPLIED_NOT_QUALIFIED", result["status"], result)
        self.assertIn("cannot say which file changed", result["restore_steps"][0])
        self.revert_server()
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)


def file_list(paths: list[str]) -> list[dict]:
    return [{"path": path, "sha256": sha(Path(path).read_bytes())} for path in sorted(paths)]


class ListWorld(StepHelpers, world.ModelWorld):
    """R21-ENDPOINT-FILE-DIGESTS: the endpoint entry keeps the per-file list behind its recorded configuration digest."""

    stored: str | None = None      # "proven" puts the list that explains the recorded digest in the entry; "wrong" puts a well-formed one that does not

    def edit_config(self, body: dict) -> None:
        super().edit_config(body)
        if self.stored is None:
            return
        for entry in body["inference_endpoints"]["endpoints"]:
            if entry["endpoint_id"] == ENDPOINT:
                files = file_list(self.config_files)
                if self.stored == "wrong":
                    files[0]["sha256"] = "0" * 64
                entry["config_files"] = files

    def entry(self) -> dict:
        body = json.loads(self.config_path.read_text())
        return next(item for item in body["inference_endpoints"]["endpoints"] if item["endpoint_id"] == ENDPOINT)


class StoredFileListTests(ListWorld):
    def test_a_change_stores_the_observed_list_with_the_digest_it_explains(self) -> None:
        plan, status, result = self.full_change()
        self.assertEqual(0, status, result)
        entry = self.entry()
        self.assertEqual(plan["config_file_digests"]["new"], entry["config_files"])
        self.assertEqual(entry["config_digest"], sha(mc.canonical_json_bytes(entry["config_files"])))
        self.assertNotIn(world.SECRET, self.config_path.read_text())
        endpoint = self.fresh().endpoint(ENDPOINT)
        self.assertEqual(entry["config_files"], endpoint.config_files)
        self.assertNotIn("config_files", endpoint.environment_identity(), "the list is never part of the qualified identity")

    def test_a_stored_list_is_used_when_no_earlier_plan_exists(self) -> None:
        self.full_change()
        for directory in mc.model_change_root(self.fresh()).iterdir():
            (directory / "plan.json").write_text("{}")      # no earlier plan can prove anything now
        Path(self.config_files[0]).write_text("MODEL_FLAGS=v3\n")
        plan, _ = self.plan()
        self.assertEqual(self.fresh().endpoint(ENDPOINT).config_files, plan["config_file_digests"]["previous"])


class FirstChangeTests(ListWorld):
    """An endpoint whose list was recorded with its digest: the very first change names only the changed files."""

    stored = "proven"

    def test_the_first_change_names_only_the_changed_file(self) -> None:
        recorded = self.entry()["config_files"]
        self.assertFalse(mc.model_change_root(self.fresh()).exists(), "no earlier plan exists")
        self.change_server()
        Path(self.config_files[1]).write_text("setting=v1\n")      # only the first file changes
        plan, _ = self.plan()
        self.assertEqual(recorded, plan["config_file_digests"]["previous"])
        self.server.reply = "not the expected token"
        _status, result = self.run_change(plan, self.mcs("y", "y"))
        self.assertEqual("APPLIED_NOT_QUALIFIED", result["status"], result)
        files = self.guide()[0]
        self.assertIn(self.config_files[0], files)
        self.assertNotIn(self.config_files[1], files, "an unchanged file is not listed")
        self.assertNotIn("cannot say which file changed", files)

    def test_rollback_puts_the_earlier_list_back_with_the_earlier_digest(self) -> None:
        before = self.entry()
        self.full_change("y", "n")
        self.assertNotEqual(before["config_files"], self.entry()["config_files"])
        self.revert_server()
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        self.assertEqual((before["config_digest"], before["config_files"]), (self.entry()["config_digest"], self.entry()["config_files"]))


class UnprovenListTests(ListWorld):
    """A well-formed list that does not hash to the recorded digest never stops the controller: it is ignored and replaced at the next change."""

    stored = "wrong"

    def test_it_loads_is_ignored_and_the_change_replaces_it(self) -> None:
        self.assertIsNone(self.fresh().endpoint(ENDPOINT).config_files)
        plan, status, result = self.full_change()
        self.assertEqual(0, status, result)
        self.assertIsNone(plan["config_file_digests"]["previous"])
        self.assertEqual(plan["config_file_digests"]["new"], self.entry()["config_files"])


class FileListShapeTests(ListWorld):
    stored = "proven"

    def test_a_wrong_shape_is_refused_in_one_sentence_naming_the_field(self) -> None:
        body = json.loads(self.config_path.read_text())
        for label, value in {"not a list": "files", "missing sha256": [{"path": "/etc/a"}], "extra key": [{"path": "/etc/a", "sha256": "0" * 64, "text": "x"}],
                             "relative path": [{"path": "etc/a", "sha256": "0" * 64}], "short digest": [{"path": "/etc/a", "sha256": "abc"}],
                             "empty": [], "repeated path": [{"path": "/etc/a", "sha256": "0" * 64}, {"path": "/etc/a", "sha256": "1" * 64}]}.items():
            with self.subTest(label):
                candidate = json.loads(json.dumps(body))
                next(item for item in candidate["inference_endpoints"]["endpoints"] if item["endpoint_id"] == ENDPOINT)["config_files"] = value
                with self.assertRaisesRegex(world.ConfigurationError, "config_files") as caught:
                    world.Settings.from_body(self.root, candidate)
                self.assertEqual(1, str(caught.exception).count(". ") + 1)

    def test_a_config_without_the_field_loads_unchanged(self) -> None:
        body = json.loads(self.config_path.read_text())
        for item in body["inference_endpoints"]["endpoints"]:
            item.pop("config_files", None)
        endpoint = world.Settings.from_body(self.root, body).endpoint(ENDPOINT)
        self.assertIsNone(endpoint.config_files)
        self.assertEqual(self.fresh().endpoint(ENDPOINT).environment_identity(), endpoint.environment_identity())


class FileProgramTests(StepHelpers, world.ModelWorld):
    @property
    def program(self) -> Path:
        return Path(self.model_dir.name) / "server-program"

    def edit_config(self, body: dict) -> None:
        self.program.write_bytes(PROGRAM_V1)
        super().edit_config(body)
        for entry in body["inference_endpoints"]["endpoints"]:
            if entry["endpoint_id"] == ENDPOINT:
                entry.update(build="program-1", harness_digest=sha(PROGRAM_V1))
                entry["identity_sources"]["harness"] = {"kind": "file", "path": str(self.program)}

    def test_a_file_program_step_names_the_path_the_previous_digest_and_the_build(self) -> None:
        self.server.models = [world.NEW_SERVED]
        self.program.write_bytes(PROGRAM_V2)
        plan, _ = self.plan(build="program-2")
        self.run_change(plan, self.mcs("y", "n"))
        steps = self.guide()
        program = steps[0]
        for value in (str(self.program), sha(PROGRAM_V1), "program-1", sha(PROGRAM_V2), "program-2"):
            self.assertIn(value, program)
        observe = self.observe_text(steps)
        self.assertIn(sha(PROGRAM_V1), observe)
        self.assertNotIn("Build program-1", observe, "observe cannot read a build from a file, so none is expected")


class RestoreGuideCliTests(StepHelpers, world.CliWorld):
    def test_the_command_prints_the_same_steps_in_json_and_text(self) -> None:
        self.failed_change()
        status, out, _ = self.invoke(self.argv("model", "restore-guide", "--endpoint", ENDPOINT))
        self.assertEqual(0, status, out)
        body = self.body(out)
        self.assertEqual(("RESTORE_GUIDE", ENDPOINT), (body["status"], body["endpoint_id"]))
        self.assertEqual(self.guide(), body["restore_steps"])
        self.assertIn(f"`{self.rollback_command(oc.os_actor())}`", body["restore_steps"][-1])
        status, out, _ = self.invoke(self.argv("model", "restore-guide", "--endpoint", ENDPOINT), json_output=False)
        self.assertEqual(0, status, out)
        for number, step in enumerate(body["restore_steps"], 1):
            self.assertIn(f"  {number}. {step}", out)
        self.assertNotIn(world.SECRET, out)

    def test_the_command_refuses_when_no_applied_change_exists(self) -> None:
        status, out, _ = self.invoke(self.argv("model", "restore-guide", "--endpoint", ENDPOINT))
        self.assertEqual(cli.EXIT_REFUSED, status, out)
        self.assertIn("NOTHING_TO_ROLL_BACK", out)
        status, out, _ = self.invoke(self.argv("model", "restore-guide", "--endpoint", "no-such-endpoint"))
        self.assertIn("ENDPOINT_NOT_CONFIGURED", out)


if __name__ == "__main__":
    unittest.main()
