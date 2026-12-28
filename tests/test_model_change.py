"""Stage 13 (D-018): ``model observe | change | apply | rollback | history``.

Nothing here touches a live root, service, container or model server.  The model server is a loopback fake HTTP server, the container
engine is a fake executable found on PATH, the identity sources are files in a throwaway directory, and the qualification suite runs through
the same deterministic seams as ``test_qualification_run`` (fake telemetry, fake worker).  Interruptions are injected through the journal
seam, so every step boundary can be crossed and resumed.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli, endpoints, model_change as mc, render
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from tests import test_qualification_run as base
from tests.test_qualification_activate import ActivateWorld, Answers, Tty
from tests.test_qualification_run import ACTOR, ENDPOINT, FLEET, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

SERVED = "example-model"
NEW_SERVED = "next-generation-model"
CONTAINER = "inference-test-primary"
IMAGE_ONE, IMAGE_TWO = "1" * 64, "2" * 64
REF_ONE, REF_TWO = "registry.example/model-server:1.0", "registry.example/model-server:2.0"
UNIT = "model-server.service"
SECRET = "SECRET-VALUE-NEVER-STORED"
ENGINE_SCRIPT = """#!/bin/sh
echo "$@" >> "$FAKE_ENGINE_STATE/.calls"
if [ "$1" != "inspect" ] || [ "$2" != "--format" ]; then echo "unsupported" >&2; exit 2; fi
f="$FAKE_ENGINE_STATE/$4"
if [ ! -f "$f" ]; then echo "Error: No such object: $4" >&2; exit 1; fi
cat "$f"
"""


def derive_catalog(ids: list[str]) -> str:
    return hashlib.sha256(json.dumps({"model_ids": sorted(ids)}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def derive_config(paths: list[str]) -> str:
    entries = [{"path": path, "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()} for path in sorted(paths)]
    return hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Interrupt(Exception):
    """Raised by the journal seam: the process 'died' right after journaling this step."""


def interrupt_after(step: str):
    state = {"armed": True}

    def hook(name: str) -> None:
        if name == step and state["armed"]:
            state["armed"] = False
            raise Interrupt(step)
    return hook


class ModelWorld(ActivateWorld):
    """The activated Fleet over a fake model server whose identity sources are a fake container and two files."""

    roles = ["implementation"]

    def setUp(self) -> None:
        self.model_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.model_dir.cleanup)
        area = Path(self.model_dir.name)
        self.state, bin_dir = area / "engine-state", area / "bin"
        self.state.mkdir()
        bin_dir.mkdir()
        for name in ("docker", "podman"):
            (bin_dir / name).write_text(ENGINE_SCRIPT)
            (bin_dir / name).chmod(0o755)
        self.config_files = [str(area / "server.env"), str(area / "extra.conf")]
        self.set_files("v1")
        self.write_engine(IMAGE_ONE, REF_ONE)
        environment = patch.dict(os.environ, {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "FAKE_ENGINE_STATE": str(self.state)})
        environment.start()
        self.addCleanup(environment.stop)
        super().setUp()
        os.chmod(self.config_path, 0o640)
        self.import_fleet()
        summary, request, seams = self.passed()
        result = self.offer(summary, request, seams, "y")[0]
        self.assertEqual("ACTIVATED", result["status"], result)
        self.first_fleet = FLEET

    # ------------------------------------------------------------------ the fake server and its sources
    @property
    def config_path(self) -> Path:
        return self.root / "config" / "controller.json"

    def set_files(self, version: str) -> None:
        Path(self.config_files[0]).write_text(f"MODEL_FLAGS={version}\nTOKEN={SECRET}\n")
        Path(self.config_files[1]).write_text(f"setting={version}\n")

    def write_engine(self, image: str, ref: str, *, running: bool = True, name: str = CONTAINER) -> None:
        (self.state / name).write_text(f"{'true' if running else 'false'} sha256:{image} {ref}\n")

    def edit_config(self, body: dict) -> None:
        super().edit_config(body)
        pool = body["inference_endpoints"]
        pool["schema_version"] = "1.3"
        for entry in pool["endpoints"]:
            if entry["endpoint_id"] == ENDPOINT:
                entry.update(build=REF_ONE, catalog_digest=derive_catalog([SERVED]), harness_digest=IMAGE_ONE, config_digest=derive_config(self.config_files),
                             identity_sources={"harness": {"kind": "container-image", "engine": "docker", "container": CONTAINER},
                                               "configuration": {"kind": "files", "paths": sorted(self.config_files)}})

    def change_server(self, model: str = NEW_SERVED, image: str = IMAGE_TWO, ref: str = REF_TWO, files: str = "v2") -> None:
        self.server.models = [model]
        self.write_engine(image, ref)
        self.set_files(files)

    def revert_server(self) -> None:
        self.server.models = [SERVED]
        self.write_engine(IMAGE_ONE, REF_ONE)
        self.set_files("v1")

    # ------------------------------------------------------------------ the command pipeline
    def fresh(self) -> Settings:
        return Settings.from_root(self.root)

    def mcs(self, *answers: str, **overrides) -> mc.Seams:
        self.answers, self.said = Answers(*answers), []
        values = dict(fetch=endpoints._fetch_catalog, controller_factory=lambda settings: self.controller, qualification=self.seams(), ask=self.answers, say=self.said.append)
        values.update(overrides)
        return mc.Seams(**values)

    def plan(self, seams: mc.Seams | None = None, **options) -> tuple[dict | None, dict]:
        values = dict(actor=ACTOR, reason="the model changed", flagged={}, model=None, build=None, fleet_id=None, service_unit=UNIT, system_service=False)
        values.update(options)
        return mc.build_plan(self.fresh(), ENDPOINT, seams=seams or self.mcs(), **values)

    def run_change(self, plan: dict, seams: mc.Seams, **options) -> tuple[int, dict]:
        values = dict(actor=ACTOR, actor_label=None, reason="the model changed", service_unit=UNIT, system_service=False)
        values.update(options)
        return mc.run_change(self.fresh(), plan, seams=seams, **values)

    def full_change(self, *answers: str) -> tuple[dict, int, dict]:
        self.change_server()
        plan, _facts = self.plan()
        status, result = self.run_change(plan, self.mcs(*(answers or ("y", "y"))))
        return plan, status, result

    def rollback(self, *answers: str, **options) -> tuple[int, dict]:
        values = dict(actor=ACTOR, actor_label=None, reason="roll it back", service_unit=None, system_service=False)
        values.update(options)
        return mc.rollback(self.fresh(), ENDPOINT, seams=self.mcs(*answers), **values)

    def config_digest(self) -> str:
        return hashlib.sha256(self.config_path.read_bytes()).hexdigest()

    def count(self, sql: str, *args: object) -> int:
        return int(self.controller.db.query(sql, args)[0][0])

    def audit_count(self, event: str) -> int:
        return self.count("SELECT COUNT(*) FROM audit_events WHERE event_type=?", event)

    def plan_dir(self, plan: dict) -> Path:
        return mc.model_change_root(self.fresh()) / plan["plan_id"]

    def active_fleet(self) -> str | None:
        return self.controller.active_fleet_id()


# ------------------------------------------------------------------------------------------ configuration
class IdentitySourceConfigTests(ModelWorld):
    def test_schema_13_entries_carry_validated_identity_sources_and_12_entries_still_load(self) -> None:
        endpoint = self.fresh().endpoint(ENDPOINT)
        self.assertEqual("1.3", endpoint.schema_version)
        self.assertTrue(endpoint.environment_eligible)
        self.assertEqual("container-image", endpoint.identity_sources["harness"]["kind"])
        self.assertEqual(sorted(self.config_files), endpoint.identity_sources["configuration"]["paths"])
        hash(endpoint)  # a frozen, hashable value like every other endpoint
        body = json.loads(self.config_path.read_text())
        body["inference_endpoints"]["schema_version"] = "1.2"
        for entry in body["inference_endpoints"]["endpoints"]:
            entry.pop("identity_sources", None)
        legacy = Settings.from_body(self.root, body).endpoint(ENDPOINT)
        self.assertTrue(legacy.environment_eligible)
        self.assertIsNone(legacy.identity_sources)

    def test_identity_sources_are_refused_in_schema_12_and_bad_shapes_are_refused(self) -> None:
        body = json.loads(self.config_path.read_text())

        def endpoint_entry(candidate: dict) -> dict:
            return next(item for item in candidate["inference_endpoints"]["endpoints"] if item["endpoint_id"] == ENDPOINT)

        old = json.loads(json.dumps(body))
        old["inference_endpoints"]["schema_version"] = "1.2"
        with self.assertRaisesRegex(ConfigurationError, "fields are invalid"):
            Settings.from_body(self.root, old)
        for label, mutate in {
            "unknown engine": lambda e: e["identity_sources"]["harness"].update(engine="lxc"),
            "bad container name": lambda e: e["identity_sources"]["harness"].update(container="a b;rm"),
            "relative path": lambda e: e["identity_sources"]["configuration"].update(paths=["relative/file"]),
            "too many files": lambda e: e["identity_sources"]["configuration"].update(paths=[f"/etc/f{n}" for n in range(17)]),
            "no files": lambda e: e["identity_sources"]["configuration"].update(paths=[]),
            "unknown part": lambda e: e["identity_sources"].update(extra={}),
            "file harness with engine": lambda e: e["identity_sources"].update(harness={"kind": "file", "path": "/bin/x", "engine": "docker"}),
        }.items():
            with self.subTest(label):
                candidate = json.loads(json.dumps(body))
                mutate(endpoint_entry(candidate))
                with self.assertRaises(ConfigurationError):
                    Settings.from_body(self.root, candidate)


# ------------------------------------------------------------------------------------------------ observe
class ObserveTests(ModelWorld):
    def observe(self, **options) -> tuple[int, dict]:
        return mc.observe_command(self.fresh(), ENDPOINT, self.mcs(), **options)

    def test_identical_identity_exits_zero_says_nothing_changed_and_matches_the_contract_derivations(self) -> None:
        status, result = self.observe()
        self.assertEqual((0, "UNCHANGED", []), (status, result["status"], result["differences"]))
        self.assertEqual(result["recorded"], result["observed"])
        self.assertEqual(derive_catalog([SERVED]), result["observed"]["catalog_digest"])
        self.assertEqual(derive_config(self.config_files), result["observed"]["config_digest"])
        self.assertEqual(IMAGE_ONE, result["observed"]["harness_digest"])
        self.assertEqual(REF_ONE, result["observed"]["build"])
        self.assertEqual(f"example-provider/{SERVED}", result["observed"]["model_identity"])

    def test_a_changed_server_shows_each_difference_in_words(self) -> None:
        self.change_server()
        status, result = self.observe()
        self.assertEqual((1, "CHANGED"), (status, result["status"]))
        self.assertEqual({"served_model_id", "catalog_digest", "harness_digest", "config_digest", "build"}, {item["field"] for item in result["differences"]})
        text = " ".join(item["summary"] for item in result["differences"])
        self.assertIn(f"'{SERVED}' to '{NEW_SERVED}'", text)
        self.assertIn("model server's program", text)
        self.assertTrue(any("model change" in line for line in result["next"]))

    def test_one_changed_part_is_reported_alone(self) -> None:
        self.set_files("v2")
        _status, result = self.observe()
        self.assertEqual(["config_digest"], [item["field"] for item in result["differences"]])

    def test_each_unreadable_source_is_named_and_the_identity_is_unknown(self) -> None:
        cases = {
            "catalog": lambda: setattr(self.server, "status", 500),
            "harness": lambda: (self.state / CONTAINER).unlink(),
            "configuration": lambda: Path(self.config_files[1]).unlink(),
        }
        for source, break_it in cases.items():
            with self.subTest(source):
                self.revert_server()
                self.server.status = 200
                break_it()
                status, result = self.observe()
                self.assertEqual((1, "UNOBSERVABLE", None), (status, result["status"], result["observed"]))
                self.assertEqual([source], [item["source"] for item in result["problems"]])
                self.assertTrue(result["problems"][0]["reason"])
                self.write_engine(IMAGE_ONE, REF_ONE)
                self.set_files("v1")

    def test_a_stopped_container_and_an_odd_engine_answer_fail_closed(self) -> None:
        self.write_engine(IMAGE_ONE, REF_ONE, running=False)
        _status, result = self.observe()
        self.assertIn("not running", result["problems"][0]["reason"])
        (self.state / CONTAINER).write_text("true not-an-image-id ref\n")
        _status, result = self.observe()
        self.assertEqual("harness", result["problems"][0]["source"])
        (self.state / CONTAINER).write_text("one two\n")
        _status, result = self.observe()
        self.assertIn("unexpected form", result["problems"][0]["reason"])

    def test_a_catalog_listing_several_models_needs_model_and_lists_them(self) -> None:
        self.server.models = [SERVED, "another-model"]
        status, result = self.observe()
        self.assertEqual(1, status)
        self.assertIn("another-model", result["problems"][0]["reason"])
        self.assertIn("--model", result["problems"][0]["reason"])
        status, result = self.observe(model=SERVED)
        self.assertEqual(SERVED, result["observed"]["served_model_id"])
        status, result = self.observe(model="missing")
        self.assertEqual("UNOBSERVABLE", result["status"])

    def test_one_subprocess_per_source_argv_only_and_no_secret_in_the_result(self) -> None:
        status, result = self.observe()
        calls = (self.state / ".calls").read_text().strip().splitlines()
        self.assertEqual([f"inspect --format {{{{.State.Running}}}} {{{{.Image}}}} {{{{.Config.Image}}}} {CONTAINER}"], calls[-1:])
        self.assertEqual(1, sum(1 for _ in calls[-1:]))
        self.assertNotIn(SECRET, json.dumps(result))

    def test_a_file_harness_hashes_the_file_and_needs_a_build_name(self) -> None:
        harness = Path(self.model_dir.name) / "server-bin"
        harness.write_bytes(b"\x7fELF-fake")
        digest = hashlib.sha256(b"\x7fELF-fake").hexdigest()
        endpoint = self.fresh().endpoint(ENDPOINT)
        sources = {**endpoint.identity_sources, "harness": {"kind": "file", "path": str(harness)}}
        seams = self.mcs()
        observation = mc.observe(endpoint, sources, seams)
        self.assertEqual(digest, observation.identity["harness_digest"])
        self.assertFalse(observation.build_observed)
        self.assertNotIn("build", observation.identity)
        observation = mc.observe(endpoint, sources, seams, build="2.1.0")
        self.assertEqual("2.1.0", observation.identity["build"])

    def test_the_real_catalog_fetch_with_its_deadline_works_against_the_fake_server(self) -> None:
        seams = self.mcs(fetch=endpoints._fetch_catalog_with_deadline)
        status, result = mc.observe_command(self.fresh(), ENDPOINT, seams)
        self.assertEqual((0, "UNCHANGED"), (status, result["status"]))

    def test_an_endpoint_without_identity_sources_reports_that_and_a_non_loopback_url_is_refused(self) -> None:
        body = json.loads(self.config_path.read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            entry.pop("identity_sources", None)
        self.config_path.write_text(json.dumps(body))
        status, result = self.observe()
        self.assertEqual((1, "UNOBSERVABLE"), (status, result["status"]))
        self.assertEqual({"harness", "configuration"}, {item["source"] for item in result["problems"] if "declares no" in item["reason"]})
        self.assertTrue(any("--harness-container" in line for line in result["next"]))

    def test_observe_takes_sources_from_flags_for_an_endpoint_that_declares_none_and_records_nothing(self) -> None:
        body = json.loads(self.config_path.read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            entry.pop("identity_sources", None)
        self.config_path.write_text(json.dumps(body))
        before = self.config_path.read_bytes()
        flagged = mc.sources_from_flags(harness_container=CONTAINER, engine="docker", config_files=self.config_files)
        status, result = self.observe(flagged=flagged)
        self.assertEqual((0, "UNCHANGED"), (status, result["status"]), result)
        self.assertFalse(any("declares no identity sources" in line for line in result["next"]))
        self.change_server()
        status, result = self.observe(flagged=flagged)
        self.assertEqual((1, "CHANGED"), (status, result["status"]))
        self.assertEqual(before, self.config_path.read_bytes())
        self.assertFalse(mc.model_change_root(self.fresh()).exists())

    def test_unknown_endpoints_and_legacy_entries_are_refused_plainly(self) -> None:
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.observe_command(self.fresh(), "nope", self.mcs())
        self.assertEqual("ENDPOINT_NOT_CONFIGURED", caught.exception.code)
        self.assertIn(ENDPOINT, str(caught.exception))
        body = json.loads(self.config_path.read_text())
        pool = body["inference_endpoints"]
        pool["schema_version"] = "1.1"
        for entry in pool["endpoints"]:
            for key in ("provider", "build", "catalog_digest", "config_digest", "harness_digest", "resource_profile", "identity_sources"):
                entry.pop(key, None)
        self.config_path.write_text(json.dumps(body))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.observe_command(self.fresh(), ENDPOINT, self.mcs())
        self.assertEqual("ENDPOINT_IDENTITY_INCOMPLETE", caught.exception.code)


# ------------------------------------------------------------------------------------------------- change
class ChangeTests(ModelWorld):
    def test_the_whole_flow_plans_applies_requalifies_activates_and_is_recorded(self) -> None:
        before = self.config_path.read_bytes()
        before_mode = stat.S_IMODE(self.config_path.stat().st_mode)
        plan, status, result = self.full_change()
        self.assertEqual((0, "ACTIVATED"), (status, result["status"]), result)
        self.assertEqual(["Update the controller's endpoint configuration and import the next Fleet version? [y/N]", f"Activate Fleet {plan['fleet']['next']['fleet_id']} now? [y/N]"],
                         self.answers.questions)
        endpoint = self.fresh().endpoint(ENDPOINT)
        self.assertEqual((NEW_SERVED, f"example-provider/{NEW_SERVED}", REF_TWO), (endpoint.served_model_id, endpoint.model_identity, endpoint.build))
        self.assertEqual((derive_catalog([NEW_SERVED]), IMAGE_TWO, derive_config(self.config_files)), (endpoint.catalog_digest, endpoint.harness_digest, endpoint.config_digest))
        self.assertEqual("1.3", endpoint.schema_version)
        self.assertEqual(f"example-provider/{NEW_SERVED}", self.fresh().inference_primary_model_identity)  # the primary alias follows
        directory = self.plan_dir(plan)
        self.assertEqual(before, (directory / "controller.json.before").read_bytes())
        self.assertEqual(before_mode, stat.S_IMODE(self.config_path.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(directory.stat().st_mode))
        for name in ("plan.json", "journal.jsonl", "controller.json.before"):
            self.assertEqual(0o600, stat.S_IMODE((directory / name).stat().st_mode), name)
        self.assertEqual(list(mc.STEPS), list(mc.journal_read(directory)))
        self.assertEqual(plan["fleet"]["next"]["fleet_id"], self.active_fleet())
        self.assertTrue(self.gate("implementation").qualified)
        self.assertEqual(1, self.audit_count(mc.EVENT_APPLIED))
        entries = mc.history(self.fresh(), ENDPOINT)["changes"]
        self.assertEqual(["change"], [item["event"] for item in entries])
        self.assertEqual((SERVED, NEW_SERVED, FLEET, plan["fleet"]["next"]["fleet_id"]), (entries[0]["from_model"], entries[0]["to_model"], entries[0]["previous_fleet_id"], entries[0]["next_fleet_id"]))
        self.assertNotIn(SECRET, "".join(path.read_text(errors="ignore") for path in directory.iterdir()), "configuration contents are never stored")
        self.assertNotIn(SECRET, json.dumps(plan))

    def test_status_shows_the_new_identity_and_qualification_after_activation(self) -> None:
        plan, status, _result = self.full_change()
        self.assertEqual(0, status)
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}), patch("sys.stdout", out), patch("sys.stderr", err):
            code = cli.main(["--root", str(self.root), "status"])
        self.assertEqual(0, code, out.getvalue())
        body = json.loads(out.getvalue()[out.getvalue().index("{"):out.getvalue().rindex("}") + 1])
        self.assertEqual(plan["fleet"]["next"]["fleet_id"], body["summary"]["fleet"]["fleet_id"])
        self.assertTrue(body["summary"]["qualifications"], body["summary"])
        self.assertEqual(NEW_SERVED, self.controller.contract_ledger.get_fleet(plan["fleet"]["next"]["fleet_id"]).envelope.payload["endpoints"][0]["model"])

    def test_an_unchanged_server_records_nothing_and_creates_no_plan(self) -> None:
        before = self.config_path.read_bytes()
        plan, facts = self.plan()
        self.assertIsNone(plan)
        self.assertEqual([], facts["differences"])
        self.assertEqual(before, self.config_path.read_bytes())
        self.assertFalse(mc.model_change_root(self.fresh()).exists())

    def test_declining_the_first_question_changes_nothing_and_keeps_the_plan(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        before = self.config_path.read_bytes()
        status, result = self.run_change(plan, self.mcs("n"))
        self.assertEqual((0, "DECLINED"), (status, result["status"]))
        self.assertEqual(before, self.config_path.read_bytes())
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM fleet_manifests WHERE fleet_id=?", FLEET))
        self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))
        self.assertTrue((self.plan_dir(plan) / "plan.json").exists())
        self.assertIn("--resume", " ".join(result["next"]))
        text = "\n".join(self.said)
        self.assertIn(NEW_SERVED, text)
        self.assertIn("NOT activated", text)

    def test_declining_activation_leaves_the_old_fleet_active_and_dispatch_refused_until_then(self) -> None:
        plan, status, result = self.full_change("y", "n")
        self.assertEqual((0, "APPLIED_NOT_ACTIVATED"), (status, result["status"]))
        self.assertEqual(FLEET, self.active_fleet())
        verdict = self.gate("implementation")
        self.assertFalse(verdict.qualified)
        self.assertEqual("RUNTIME_IDENTITY_MISMATCH", verdict.reason_code)
        self.assertTrue(any("model rollback" in line for line in result["next"]))
        self.assertTrue(any("--resume" in line for line in result["next"]))
        status, result = self.run_change(plan, self.mcs("y"))   # resume: only the activation question is asked again
        self.assertEqual((0, "ACTIVATED"), (status, result["status"]))
        self.assertEqual(["Activate Fleet " + plan["fleet"]["next"]["fleet_id"] + " now? [y/N]"], self.answers.questions)
        self.assertTrue(self.gate("implementation").qualified)

    def test_a_failed_requalification_activates_nothing_and_prints_resume_and_rollback(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        self.server.reply = "not the expected token"
        status, result = self.run_change(plan, self.mcs("y", "y"))
        self.assertEqual((1, "APPLIED_NOT_QUALIFIED"), (status, result["status"]))
        self.assertEqual(FLEET, self.active_fleet())
        text = " ".join(result["next"])
        self.assertIn("--resume", text)
        self.assertIn("model rollback", text)
        self.assertNotIn("qualified", mc.journal_read(self.plan_dir(plan)))
        self.server.reply = base.suite.COMPLETION_TOKEN
        status, result = self.run_change(plan, self.mcs("y"))
        self.assertEqual((0, "ACTIVATED"), (status, result["status"]), result)

    def test_endpoint_sources_come_from_the_flags_when_the_entry_declares_none_and_are_recorded(self) -> None:
        body = json.loads(self.config_path.read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            entry.pop("identity_sources", None)
        self.config_path.write_text(json.dumps(body))
        self.change_server()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan()
        self.assertEqual("NO_IDENTITY_SOURCES", caught.exception.code)
        flagged = mc.sources_from_flags(harness_container=CONTAINER, engine="docker", config_files=self.config_files)
        plan, _ = self.plan(flagged=flagged)
        self.assertEqual(flagged, plan["new_endpoint_entry"]["identity_sources"])
        status, result = self.run_change(plan, self.mcs("y", "y"))
        self.assertEqual("ACTIVATED", result["status"], result)
        self.assertEqual(flagged["harness"], self.fresh().endpoint(ENDPOINT).identity_sources["harness"])

    def test_a_flag_never_overrides_a_declared_source_and_bad_flag_combinations_are_refused(self) -> None:
        self.change_server()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan(flagged=mc.sources_from_flags(harness_container="other", engine="podman"))
        self.assertEqual("SOURCE_ALREADY_DECLARED", caught.exception.code)
        for kwargs in ({"harness_container": "x"}, {"engine": "docker"}, {"harness_container": "x", "engine": "docker", "harness_file": "/bin/x"}, {"config_files": ["relative"]}):
            with self.subTest(kwargs):
                with self.assertRaises(mc.ModelChangeRefusal):
                    mc.sources_from_flags(**kwargs) if "config_files" not in kwargs else mc.sources_from_flags(config_files=["/ok", "/ok"])

    def test_a_file_harness_needs_build_and_a_container_harness_refuses_it(self) -> None:
        harness = Path(self.model_dir.name) / "server-bin"
        harness.write_bytes(b"binary-one")
        body = json.loads(self.config_path.read_text())
        for entry in body["inference_endpoints"]["endpoints"]:
            if entry["endpoint_id"] == ENDPOINT:
                entry["identity_sources"]["harness"] = {"kind": "file", "path": str(harness)}
                entry["harness_digest"] = hashlib.sha256(b"binary-one").hexdigest()
        self.config_path.write_text(json.dumps(body))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan()
        self.assertEqual("BUILD_REQUIRED", caught.exception.code)
        harness.write_bytes(b"binary-two")
        plan, _ = self.plan(build="2.0.0")
        self.assertEqual("2.0.0", plan["new_endpoint_entry"]["build"])
        self.assertEqual(hashlib.sha256(b"binary-two").hexdigest(), plan["new_endpoint_entry"]["harness_digest"])

    def test_unobservable_sources_refuse_naming_each_reason_and_write_no_plan(self) -> None:
        self.change_server()
        (self.state / CONTAINER).unlink()
        Path(self.config_files[0]).unlink()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan()
        self.assertEqual("SOURCE_UNREADABLE", caught.exception.code)
        self.assertIn("harness", str(caught.exception))
        self.assertIn("configuration", str(caught.exception))
        self.assertFalse(mc.model_change_root(self.fresh()).exists())

    def test_the_next_fleet_id_is_suggested_and_a_taken_or_invalid_id_is_refused(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        self.assertEqual(f"{FLEET}-001", plan["fleet"]["next"]["fleet_id"])
        for bad, code in (("Bad_Id", "FLEET_ID_INVALID"), (FLEET, "FLEET_ID_TAKEN")):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                self.plan(fleet_id=bad)
            self.assertEqual(code, caught.exception.code)
        plan, _ = self.plan(fleet_id="chosen-next")
        self.assertEqual("chosen-next", plan["fleet"]["next"]["fleet_id"])

    def test_the_next_manifest_keeps_profile_roles_and_health_and_changes_only_the_identity(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        old = self.controller.contract_ledger.get_fleet(FLEET).envelope.payload
        new = plan["fleet"]["next"]["manifest"]["payload"]
        for key in ("deployment_profile_id", "network", "tls", "auth", "activation_policy"):
            self.assertEqual(old[key], new[key], key)
        old_entry, new_entry = old["endpoints"][0], new["endpoints"][0]
        changed = {key for key in old_entry if old_entry[key] != new_entry[key]}
        self.assertEqual({"model", "build", "catalog_digest", "config_digest", "harness_digest"}, changed)
        self.assertEqual(old_entry["roles"], new_entry["roles"])
        self.assertEqual(NEW_SERVED, new_entry["model"])

    def test_a_multi_endpoint_fleet_names_the_other_endpoints_that_will_need_requalification(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        self.assertEqual([], plan["other_endpoints"])
        self.assertNotIn("also contains", "\n".join(mc.plan_lines(plan)))
        words = "\n".join(mc.plan_lines({**plan, "other_endpoints": ["second-endpoint"]}))
        self.assertIn("also contains endpoint(s) second-endpoint", words)
        self.assertIn("qualification run", words)

    def test_an_active_lease_refuses_with_pause_and_drain_advice(self) -> None:
        self.change_server()
        columns = [row["name"] for row in self.controller.db.query("PRAGMA table_info(leases)") if row["notnull"] and row["dflt_value"] is None]
        values = {"lease_id": "lease-x", "task_id": "t", "attempt_id": "a", "state": "ACTIVE", "worker_id": "w", "worktree_id": "wt",
                  "lease_started": "2026-01-01T00:00:00+00:00", "lease_expires": "2999-01-01T00:00:00+00:00", "last_heartbeat": "2026-01-01T00:00:00+00:00"}
        raw = sqlite3.connect(self.controller.settings.database)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute(f"INSERT INTO leases({','.join(columns)}) VALUES({','.join('?' for _ in columns)})", [values[name] for name in columns])
        raw.commit()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan()
        self.assertEqual("WORK_IN_PROGRESS", caught.exception.code)
        self.assertIn("pause", str(caught.exception))
        self.assertIn("drain", str(caught.exception))

    def test_no_active_fleet_and_an_endpoint_outside_the_active_fleet_are_refused(self) -> None:
        self.change_server()
        self.controller.deactivate_fleet(event_id="deactivate-it", fleet_id=FLEET, actor=ACTOR, reason="test")
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan()
        self.assertEqual("NO_ACTIVE_FLEET", caught.exception.code)


# ------------------------------------------------------------------------------------------- resume
class ResumeTests(ModelWorld):
    def assert_completed_once(self, plan: dict) -> None:
        next_fleet = plan["fleet"]["next"]["fleet_id"]
        self.assertEqual(next_fleet, self.active_fleet())
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM fleet_manifests WHERE fleet_id=?", next_fleet))
        self.assertEqual(1, self.audit_count(mc.EVENT_APPLIED))
        self.assertEqual(2, self.count("SELECT COUNT(*) FROM fleet_activation_events"))
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM qualification_records WHERE manifest_digest=? AND result='PASS'", plan["fleet"]["next"]["manifest_digest"]))
        self.assertEqual(self.config_digest(), plan["controller_config_digest_after"])
        steps = [json.loads(line)["step"] for line in (self.plan_dir(plan) / "journal.jsonl").read_text().splitlines()]
        self.assertEqual(sorted(mc.STEPS), sorted(steps), "every step is journaled exactly once")
        self.assertTrue(self.gate("implementation").qualified)

    def test_an_interruption_after_every_step_resumes_and_completes_exactly_once(self) -> None:
        for step in mc.STEPS:
            with self.subTest(step=step):
                if step != mc.STEPS[0]:
                    self.setUp()  # a fresh world per interruption point (the first iteration uses the one built by the test runner)
                self.change_server()
                interrupted = self.mcs("y", "y", after_step=interrupt_after(step))
                if step == "planned":
                    with self.assertRaises(Interrupt):
                        self.plan(interrupted)
                    plans = sorted(mc.model_change_root(self.fresh()).iterdir())
                    self.assertEqual(1, len(plans))
                    plan = mc.load_plan(self.fresh(), plans[0] / "plan.json")
                else:
                    plan, _ = self.plan(interrupted)
                    with self.assertRaises(Interrupt):
                        self.run_change(plan, interrupted)
                self.assertEqual(FLEET if step != "activated" else plan["fleet"]["next"]["fleet_id"], self.active_fleet())
                plan = mc.load_plan(self.fresh(), self.plan_dir(plan) / "plan.json")
                status, result = self.run_change(plan, self.mcs("y", "y"))
                self.assertEqual((0, "ACTIVATED"), (status, result["status"]), (step, result))
                self.assert_completed_once(plan)
                # a third run changes nothing at all
                status, result = self.run_change(plan, self.mcs())
                self.assertEqual((0, "ACTIVATED", []), (status, result["status"], self.answers.questions))
                self.assert_completed_once(plan)

    def test_a_torn_last_journal_line_is_ignored_but_other_damage_refuses(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        directory = self.plan_dir(plan)
        with (directory / "journal.jsonl").open("a") as handle:
            handle.write('{"step": "backup_wri')
        self.assertEqual(["planned"], list(mc.journal_read(directory)))
        (directory / "journal.jsonl").write_text('garbage\n{"step":"planned","at":"x","data":{}}\n{"step":"planned","at":"x","data":{}}\n')
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.journal_read(directory)
        self.assertEqual("JOURNAL_DAMAGED", caught.exception.code)

    def test_a_tampered_plan_is_refused_before_anything_changes(self) -> None:
        self.change_server()
        plan, facts = self.plan()
        path = Path(facts["plan_path"])
        edited = json.loads(path.read_text())
        edited["actor"] = "somebody-else"
        path.write_text(json.dumps(edited))
        before = self.config_digest()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.load_plan(self.fresh(), path)
        self.assertEqual("PLAN_TAMPERED", caught.exception.code)
        self.assertEqual(before, self.config_digest())
        path.write_text(json.dumps(plan))
        os.chmod(path, 0o644)
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.load_plan(self.fresh(), path)
        self.assertEqual("PLAN_NOT_PRIVATE", caught.exception.code)

    def test_a_plan_outside_this_controllers_directory_is_not_applied(self) -> None:
        self.change_server()
        plan, facts = self.plan()
        elsewhere = Path(self.model_dir.name) / "copy"
        elsewhere.mkdir(mode=0o700)
        copy = elsewhere / "plan.json"
        copy.write_text(Path(facts["plan_path"]).read_text())
        os.chmod(copy, 0o600)
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.load_plan(self.fresh(), copy)
        self.assertEqual("PLAN_NOT_OURS", caught.exception.code)

    def test_a_symlinked_controller_json_is_refused_and_the_link_target_is_untouched(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        target = self.config_path.with_name("controller.real.json")
        os.replace(self.config_path, target)
        os.symlink(target.name, self.config_path)
        before = target.read_bytes()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.run_change(plan, self.mcs("y"))
        self.assertEqual("CONFIG_NOT_REGULAR", caught.exception.code)
        self.assertTrue(self.config_path.is_symlink())
        self.assertEqual(before, target.read_bytes())
        self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))

    def test_a_changed_controller_json_refuses_the_apply_and_leaves_no_backup_or_record(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        body = json.loads(self.config_path.read_text())
        body["worker_limit"] = 3
        self.config_path.write_text(json.dumps(body))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.run_change(plan, self.mcs("y"))
        self.assertEqual("CONFIG_CHANGED", caught.exception.code)
        self.assertIn("changed after this plan was made", str(caught.exception))
        self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))
        self.assertFalse((self.plan_dir(plan) / "controller.json.before").exists())

    def test_a_changed_fleet_head_refuses_the_apply(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        self.controller.deactivate_fleet(event_id="deactivate-other", fleet_id=FLEET, actor=ACTOR, reason="somebody deactivated the Fleet")
        before = self.config_digest()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.run_change(plan, self.mcs("y"))
        self.assertEqual("FLEET_HEAD_CHANGED", caught.exception.code)
        self.assertEqual(before, self.config_digest())
        self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))

    def test_an_active_lease_refuses_the_apply_and_the_server_changing_again_refuses_too(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        self.server.models = ["a-third-model"]
        before = self.config_digest()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.run_change(plan, self.mcs("y"))
        self.assertEqual("SERVER_CHANGED_AGAIN", caught.exception.code)
        self.assertEqual(before, self.config_digest())
        self.server.models = [NEW_SERVED]
        with patch.object(mc, "_active_leases", return_value=2):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                self.run_change(plan, self.mcs("y"))
        self.assertEqual("WORK_IN_PROGRESS", caught.exception.code)
        self.assertEqual(before, self.config_digest())

    def test_a_replaced_controller_json_after_apply_refuses_a_resume(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        interrupted = self.mcs("y", after_step=interrupt_after("config_replaced"))
        with self.assertRaises(Interrupt):
            self.run_change(plan, interrupted)
        body = json.loads(self.config_path.read_text())
        body["worker_limit"] = 3
        self.config_path.write_text(json.dumps(body))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.run_change(plan, self.mcs("y", "y"))
        self.assertEqual("CONFIG_CHANGED", caught.exception.code)
        self.assertEqual(0, self.count("SELECT COUNT(*) FROM fleet_manifests WHERE fleet_id=?", plan["fleet"]["next"]["fleet_id"]))


# --------------------------------------------------------------------------------------------- CLI
class TimeLimitCarryTests(ModelWorld):
    """FC-QT-b T3.3: a model change keeps the active Fleet's case time limits."""

    LIMITS = {"completion_seconds": 300, "answer_case_seconds": 310, "job_case_seconds": 320, "worker_case_seconds": 330}

    def draft(self, fleet_id: str = FLEET, **options) -> dict:
        return super().draft(fleet_id, **{**options, "time_limits": self.LIMITS})

    def test_the_next_manifest_keeps_the_active_time_limits(self) -> None:
        old = self.controller.contract_ledger.get_fleet(FLEET).envelope.payload
        self.assertEqual(self.LIMITS, old["activation_policy"]["health_policy"]["time_limits"])
        self.change_server()
        plan, _ = self.plan()
        new = plan["fleet"]["next"]["manifest"]["payload"]
        self.assertEqual(self.LIMITS, new["activation_policy"]["health_policy"]["time_limits"])
        self.assertEqual(old["activation_policy"], new["activation_policy"])


class CliWorld(ModelWorld):
    def argv(self, *extra: str) -> list[str]:
        return ["--root", str(self.root), *extra]

    def invoke(self, argv: list[str], *, tty: bool = False, answers: tuple[str, ...] = (), json_output: bool = True) -> tuple[int, str, str]:
        out, err = (Tty() if tty else io.StringIO()), io.StringIO()
        seams = self.mcs(*answers, say=lambda line: print(line, file=err))
        environment = {"FORGECOMMAND_OUTPUT": "json"} if json_output else {"FORGECOMMAND_OUTPUT": ""}
        with patch.dict(os.environ, environment), patch("sys.stdout", out), patch("sys.stderr", err), patch("sys.stdin", Tty() if tty else io.StringIO()), \
                patch.object(mc, "default_seams", lambda: seams):
            status = cli.main(argv)
        return status, out.getvalue(), err.getvalue()

    @staticmethod
    def body(text: str) -> dict:
        return json.loads(text[text.index("{"):text.rindex("}") + 1])


class ObserveCliTests(CliWorld):
    def test_observe_exit_codes_and_plain_words(self) -> None:
        status, out, _ = self.invoke(self.argv("model", "observe", "--endpoint", ENDPOINT))
        self.assertEqual((0, "UNCHANGED"), (status, self.body(out)["status"]))
        self.change_server()
        status, out, _ = self.invoke(self.argv("model", "observe", "--endpoint", ENDPOINT), json_output=False)
        self.assertEqual(1, status)
        self.assertIn("the running server differs from the recorded identity", out)
        self.assertIn("The model the server serves changed from", out)
        self.assertNotIn("{", out.split("(Full result logged")[0])
        status, out, _ = self.invoke(self.argv("model", "observe", "--endpoint", ENDPOINT, "--json"), json_output=False)
        self.assertEqual("CHANGED", self.body(out)["status"])
        (self.state / CONTAINER).unlink()
        status, out, _ = self.invoke(self.argv("model", "observe", "--endpoint", ENDPOINT), json_output=False)
        self.assertEqual(1, status)
        self.assertIn("Sources that could not be read:", out)
        self.assertIn("- harness:", out)

    def test_observe_changes_nothing(self) -> None:
        self.change_server()
        before = (self.config_digest(), self.count("SELECT COUNT(*) FROM audit_events"))
        self.invoke(self.argv("model", "observe", "--endpoint", ENDPOINT))
        self.assertEqual(before, (self.config_digest(), self.count("SELECT COUNT(*) FROM audit_events")))
        self.assertFalse(mc.model_change_root(self.fresh()).exists())


class ChangeCliTests(CliWorld):
    def test_without_a_terminal_change_refuses_up_front_before_observing_anything(self) -> None:
        self.change_server()
        with patch.object(mc, "observe", side_effect=AssertionError("must not observe")):
            status, out, err = self.invoke(self.argv("model", "change", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r", "--service-unit", UNIT))
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertIn("MODEL_CHANGE_NEEDS_TERMINAL", out)
        self.assertIn("--plan-only", out)
        self.assertIn("model apply", out)
        self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))

    def test_plan_only_then_apply_never_activates_and_prints_the_follow_up(self) -> None:
        self.change_server()
        status, out, _ = self.invoke(self.argv("model", "change", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r", "--service-unit", UNIT, "--plan-only"))
        self.assertEqual(cli.EXIT_CONFIRMATION_REQUIRED, status)
        written = self.body(out)
        self.assertEqual("PLAN_WRITTEN", written["status"])
        self.assertIn("model apply --plan", written["next"][0])
        self.assertIn(written["plan_digest"], written["next"][0])
        before = self.config_digest()
        self.assertEqual(before, self.config_digest(), "plan-only changes nothing")
        status, out, _ = self.invoke(self.argv("model", "apply", "--plan", written["plan_path"], "--confirm", "0" * 64, "--actor", ACTOR, "--reason", "r"))
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertIn("MODEL_CHANGE_CONFIRMATION_MISMATCH", out)
        self.assertEqual(before, self.config_digest())
        status, out, _ = self.invoke(self.argv("model", "apply", "--plan", written["plan_path"], "--confirm", written["plan_digest"], "--actor", ACTOR, "--reason", "applying it"))
        self.assertEqual(0, status, out)
        applied = self.body(out)
        self.assertEqual("APPLIED", applied["status"])
        self.assertEqual(FLEET, self.active_fleet(), "apply never activates")
        self.assertNotEqual(before, self.config_digest())
        self.assertEqual(1, self.audit_count(mc.EVENT_APPLIED))
        self.assertTrue(any("qualification run --endpoint" in line and "--fleet-id " + applied["fleet_id"] in line and "--activate" in line for line in applied["next"]), applied["next"])
        self.assertFalse(self.gate("implementation").qualified, "dispatch is refused until the new version is qualified")
        status, out, _ = self.invoke(self.argv("model", "apply", "--plan", written["plan_path"], "--confirm", written["plan_digest"], "--actor", ACTOR, "--reason", "again"))
        self.assertEqual(0, status)
        self.assertTrue(self.body(out)["already_applied"])
        self.assertEqual(1, self.audit_count(mc.EVENT_APPLIED))
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM fleet_manifests WHERE fleet_id=?", applied["fleet_id"]))

    def test_the_interactive_command_runs_the_whole_flow_and_reports_it(self) -> None:
        self.change_server()
        status, out, err = self.invoke(self.argv("model", "change", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r", "--service-unit", UNIT), tty=True, answers=("y", "y"))
        self.assertEqual(0, status, (out, err))
        result = self.body(out)
        self.assertEqual("ACTIVATED", result["status"])
        self.assertEqual(result["plan_id"], mc.history(self.fresh(), ENDPOINT)["changes"][0]["plan_id"])
        self.assertIn("NOT activated", err)
        self.assertTrue(self.gate("implementation").qualified)

    def test_unchanged_says_so_in_words_and_exits_zero(self) -> None:
        status, out, _ = self.invoke(self.argv("model", "change", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r", "--service-unit", UNIT), tty=True, json_output=False)
        self.assertEqual(0, status)
        self.assertIn("Nothing changed", out)

    def test_resume_by_plan_id_and_the_usage_refusals(self) -> None:
        self.change_server()
        plan, _ = self.plan()
        status, out, _ = self.invoke(self.argv("model", "change", "--resume", plan["plan_id"], "--actor", ACTOR, "--reason", "r", "--service-unit", UNIT), tty=True, answers=("y", "y"))
        self.assertEqual((0, "ACTIVATED"), (status, self.body(out)["status"]))
        status, out, _ = self.invoke(self.argv("model", "change", "--resume", plan["plan_id"], "--endpoint", "other", "--actor", ACTOR, "--reason", "r"), tty=True)
        self.assertIn("MODEL_CHANGE_ENDPOINT_MISMATCH", out)
        status, out, _ = self.invoke(self.argv("model", "change", "--actor", ACTOR, "--reason", "r", "--service-unit", UNIT), tty=True)
        self.assertIn("MODEL_CHANGE_ENDPOINT_REQUIRED", out)
        status, out, _ = self.invoke(self.argv("model", "change", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r"), tty=True)
        self.assertIn("SERVICE_UNIT_REQUIRED", out)

    def test_history_lists_the_change_in_words(self) -> None:
        self.full_change()
        status, out, _ = self.invoke(self.argv("model", "history"), json_output=False)
        self.assertEqual(0, status)
        self.assertIn("Model changes recorded: 1", out)
        self.assertIn(f"{SERVED} -> {NEW_SERVED}", out)
        status, out, _ = self.invoke(self.argv("model", "history", "--endpoint", "elsewhere"))
        self.assertEqual(0, self.body(out)["count"])


# ------------------------------------------------------------------------------------------ rollback
class RollbackTests(ModelWorld):
    def test_after_reverting_the_server_rollback_restores_the_entry_and_the_previous_fleet(self) -> None:
        before = self.config_path.read_bytes()
        plan, status, _ = self.full_change()
        self.assertEqual(0, status)
        self.revert_server()
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        self.assertEqual(["Restore the previous endpoint configuration and Fleet version? [y/N]"], self.answers.questions)
        self.assertEqual(before, self.config_path.read_bytes())
        self.assertEqual(FLEET, self.active_fleet())
        self.assertTrue(self.gate("implementation").qualified)
        self.assertEqual(SERVED, self.fresh().endpoint(ENDPOINT).served_model_id)
        self.assertEqual(1, self.audit_count(mc.EVENT_ROLLBACK))
        self.assertEqual(["rollback", "change"], [item["event"] for item in mc.history(self.fresh(), ENDPOINT)["changes"]])
        self.assertEqual(3, self.count("SELECT COUNT(*) FROM fleet_activation_events"))
        # one step back only: the same change cannot be rolled back twice
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.rollback("y")
        self.assertEqual("NOTHING_TO_ROLL_BACK", caught.exception.code)
        self.assertEqual(1, self.audit_count(mc.EVENT_ROLLBACK))

    def test_activate_and_rollback_name_a_resume_command_only_for_a_switch_that_is_on(self) -> None:
        for key in ("paused", "workers_drain"):
            self.controller.set_switch(key, False, actor=ACTOR, reason="test setup")
        _plan, _status, result = self.full_change()
        self.assertEqual("ACTIVATED", result["status"], result)
        self.assertEqual([], result["next"])
        self.assertIn("there is nothing to resume", render.render(("model", "change"), result))
        self.revert_server()
        self.controller.set_switch("paused", True, actor=ACTOR, reason="test setup")
        _status, result = self.rollback("y")
        self.assertEqual("ROLLED_BACK", result["status"], result)
        self.assertEqual(1, len(result["next"]), result["next"])
        self.assertIn(" resume`", result["next"][0])
        self.assertNotIn("workers resume", result["next"][0])
        text = render.render(("model", "rollback"), result)
        self.assertIn("The controller is paused; its workers are not drained.", text)
        self.assertNotIn("stays paused", text)

    def test_rollback_without_reverting_the_server_refuses_with_the_difference(self) -> None:
        plan, _status, _ = self.full_change()
        digest = self.config_digest()
        status, result = self.rollback("y")
        self.assertEqual((1, "REVERT_SERVER_FIRST"), (status, result["status"]))
        self.assertIn("served_model_id", {item["field"] for item in result["differences"]})
        self.assertIn(f"'{SERVED}'", " ".join(item["summary"] for item in result["differences"]))
        self.assertEqual([], self.answers.questions, "nothing was asked")
        self.assertEqual(digest, self.config_digest())
        self.assertEqual(plan["fleet"]["next"]["fleet_id"], self.active_fleet())
        self.assertEqual(0, self.audit_count(mc.EVENT_ROLLBACK))

    def test_a_partly_reverted_server_is_still_refused(self) -> None:
        self.full_change()
        self.revert_server()
        self.set_files("v2")
        status, result = self.rollback("y")
        self.assertEqual("REVERT_SERVER_FIRST", result["status"])
        self.assertEqual(["config_digest"], [item["field"] for item in result["differences"]])

    def test_a_previous_qualification_that_is_not_valid_for_this_build_says_so_and_changes_nothing_unless_you_agree(self) -> None:
        self.change_server()
        plan, _ = self.plan(service_unit=None)
        status, _result = self.run_change(plan, self.mcs("y", "y"), service_unit=UNIT)
        self.assertEqual(0, status)
        self.revert_server()
        with patch.object(mc, "controller_build", return_value="f" * 64):
            status, result = self.rollback("y")   # no service unit anywhere: it can only say what to do
            self.assertEqual((1, "NEEDS_REQUALIFICATION"), (status, result["status"]))
            self.assertTrue(any("QUALIFICATION_CONTROLLER_BUILD_MISMATCH" in item for item in result["previous_qualification_problems"]))
            self.assertTrue(any("--service-unit" in line for line in result["next"]))
            self.assertEqual([], self.answers.questions)
            self.assertEqual(plan["fleet"]["next"]["fleet_id"], self.active_fleet())
            self.assertEqual(0, self.audit_count(mc.EVENT_ROLLBACK))
            status, result = self.rollback("n", service_unit=UNIT)
            self.assertEqual((0, "DECLINED"), (status, result["status"]))
            self.assertIn("requalify", self.answers.questions[0])
        self.assertEqual(plan["controller_config_digest_after"], self.config_digest(), "declining changes nothing")

    def test_a_previous_qualification_that_needs_redoing_can_be_requalified_in_the_same_command(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        with patch.object(mc, "controller_build", return_value="f" * 64):
            status, result = self.rollback("y", "y", service_unit=UNIT)
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        self.assertEqual(FLEET, self.active_fleet())
        self.assertEqual(plan["controller_config_digest_before"], self.config_digest())
        self.assertEqual(1, self.audit_count(mc.EVENT_ROLLBACK))
        self.assertTrue(self.gate("implementation").qualified)

    def test_rollback_after_a_declined_activation_restores_the_configuration_only(self) -> None:
        plan, status, result = self.full_change("y", "n")
        self.assertEqual("APPLIED_NOT_ACTIVATED", result["status"])
        self.revert_server()
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK", "keep"), (status, result["status"], result["mode"]), result)
        self.assertEqual(plan["controller_config_digest_before"], self.config_digest())
        self.assertEqual(FLEET, self.active_fleet())
        self.assertEqual(1, self.count("SELECT COUNT(*) FROM fleet_activation_events WHERE fleet_id=?", FLEET))
        self.assertTrue(self.gate("implementation").qualified)

    def test_an_interrupted_rollback_continues_without_repeating_anything(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        with patch.object(mc, "_reactivate_previous", side_effect=Interrupt("died before the re-activation")):
            with self.assertRaises(Interrupt):
                self.rollback("y")
        self.assertEqual(plan["controller_config_digest_before"], self.config_digest(), "the configuration was already restored")
        self.assertEqual(plan["fleet"]["next"]["fleet_id"], self.active_fleet())
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        self.assertEqual(FLEET, self.active_fleet())
        self.assertEqual(1, self.audit_count(mc.EVENT_ROLLBACK))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.rollback("y")
        self.assertEqual("NOTHING_TO_ROLL_BACK", caught.exception.code, "a finished rollback is not repeated")

    def test_later_edits_to_controller_json_and_a_damaged_backup_refuse(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        edited = json.loads(self.config_path.read_text())
        edited["worker_limit"] = 4
        self.config_path.write_text(json.dumps(edited))
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.rollback("y")
        self.assertEqual("CONFIG_CHANGED", caught.exception.code)
        self.assertEqual(0, self.audit_count(mc.EVENT_ROLLBACK))

    def test_a_damaged_backup_is_never_restored(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        (self.plan_dir(plan) / "controller.json.before").write_text("{}")
        digest = self.config_digest()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.rollback("y")
        self.assertEqual("BACKUP_UNVERIFIED", caught.exception.code)
        self.assertEqual(digest, self.config_digest())

    def test_there_is_nothing_to_roll_back_before_any_change(self) -> None:
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.rollback("y")
        self.assertEqual("NOTHING_TO_ROLL_BACK", caught.exception.code)

    def test_a_later_activation_of_another_fleet_refuses_the_rollback(self) -> None:
        plan, _status, _ = self.full_change()
        self.revert_server()
        self.controller.deactivate_fleet(event_id="deactivate-after", fleet_id=plan["fleet"]["next"]["fleet_id"], actor=ACTOR, reason="test")
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.rollback("y")
        self.assertEqual("FLEET_HEAD_CHANGED", caught.exception.code)


class RollbackCliTests(CliWorld):
    def test_rollback_needs_a_terminal_and_the_cli_reports_it_in_words(self) -> None:
        self.full_change()
        self.revert_server()
        status, out, _ = self.invoke(self.argv("model", "rollback", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r"))
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertIn("MODEL_CHANGE_NEEDS_TERMINAL", out)
        status, out, _ = self.invoke(self.argv("model", "rollback", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r"), tty=True, answers=("y",), json_output=False)
        self.assertEqual(0, status, out)
        self.assertIn("The previous endpoint configuration and Fleet version are restored.", out)
        self.assertEqual(FLEET, self.active_fleet())

    def test_a_refused_rollback_explains_what_to_do(self) -> None:
        self.full_change()
        status, out, _ = self.invoke(self.argv("model", "rollback", "--endpoint", ENDPOINT, "--actor", ACTOR, "--reason", "r"), tty=True, answers=("y",), json_output=False)
        self.assertEqual(1, status)
        self.assertIn("Revert the model server first", out)
        self.assertIn("What to do next:", out)


# ------------------------------------------------------------------------------------------ rendering
# ------------------------------------------------------------------------------------------ deployment profiles (F-036)
class DeploymentProfileTests(ModelWorld):
    """A deployment profile that pins the endpoint's model identity follows a model change and is restored by its rollback."""

    @property
    def profile_path(self) -> Path:
        return self.root / "config" / "deployment-profiles" / "beta-2.0-local.json"

    def profile(self) -> dict:
        return json.loads(self.profile_path.read_text())

    def test_the_shipped_profile_pins_the_endpoint_and_is_planned_for_the_change(self) -> None:
        before = self.profile()
        self.assertEqual((ENDPOINT, "example-provider/" + SERVED), (before["local_inference"]["endpoint_id"], before["local_inference"]["model_identity"]))
        self.change_server()
        plan, _facts = self.plan()
        self.assertEqual(["beta-2.0-local.json"], [item["name"] for item in plan["deployment_profiles"]])
        self.assertIn("beta-2.0-local.json", "\n".join(mc.plan_lines(plan)))
        self.assertEqual(hashlib.sha256(self.profile_path.read_bytes()).hexdigest(), plan["deployment_profiles"][0]["digest_before"])

    def test_the_profile_follows_the_change_and_rollback_restores_it_exactly(self) -> None:
        original = self.profile_path.read_bytes()
        controller_before = self.config_path.read_bytes()
        plan, status, _result = self.full_change()
        self.assertEqual(0, status)
        after = self.profile()
        identity = f"example-provider/{NEW_SERVED}"
        self.assertEqual((NEW_SERVED, identity), (after["local_inference"]["served_model_id"], after["local_inference"]["model_identity"]))
        pinned = next(item for item in after["endpoint_pool"]["endpoints"] if item["endpoint_id"] == ENDPOINT)
        self.assertEqual((NEW_SERVED, identity), (pinned["served_model_id"], pinned["model_identity"]))
        others = [item for item in after["endpoint_pool"]["endpoints"] if item["endpoint_id"] != ENDPOINT]
        self.assertTrue(others)
        self.assertEqual([item for item in json.loads(original)["endpoint_pool"]["endpoints"] if item["endpoint_id"] != ENDPOINT], others, "other endpoints are untouched")
        local_roles = [role["model"] for role in after["roles"].values() if role["execution_class"] == "local_worker"]
        self.assertEqual({identity}, set(local_roles), "the local worker roles follow the endpoint's identity")
        external = [role["model"] for role in after["roles"].values() if role["execution_class"] != "local_worker"]
        self.assertEqual([role["model"] for role in json.loads(original)["roles"].values() if role["execution_class"] != "local_worker"], external)
        self.assertEqual(self.fresh().inference_primary_model_identity, after["local_inference"]["model_identity"], "profile and controller agree again")
        directory = self.plan_dir(plan)
        self.assertEqual(original, (directory / "profile-beta-2.0-local.json.before").read_bytes())
        self.assertEqual(0o600, stat.S_IMODE((directory / "profile-beta-2.0-local.json.before").stat().st_mode))
        self.assertIn("profiles_replaced", mc.journal_read(directory))
        self.revert_server()
        status, result = self.rollback("y")
        self.assertEqual((0, "ROLLED_BACK"), (status, result["status"]), result)
        self.assertEqual(controller_before, self.config_path.read_bytes())
        self.assertEqual(original, self.profile_path.read_bytes())
        self.assertTrue(any("beta-2.0-local.json is restored" in line for line in self.said))

    def test_only_the_pinned_values_change_and_the_operators_own_formatting_is_kept(self) -> None:
        """S-F2: a two-field identity change is a small diff, not a rewritten file."""
        original = self.profile_path.read_text()
        self.change_server()
        plan, _facts = self.plan()
        mc.apply_plan(self.fresh(), plan, actor=ACTOR, reason="the model changed", seams=self.mcs())
        changed = self.profile_path.read_text()
        before, after = original.splitlines(), changed.splitlines()
        self.assertEqual(len(before), len(after))
        differing = [(old, new) for old, new in zip(before, after) if old != new]
        self.assertLessEqual(len(differing), 14, "only identity lines changed (local_inference, the pool entry, the local worker roles)")
        for old, new in differing:
            self.assertRegex(old + new, r"model_identity|served_model_id|\"model\"")
        self.assertIn('"model_roles": ["implementation", "refactor", "bounded_repair"]', changed, "inline lists keep the operator's layout")
        self.assertEqual(json.loads(changed)["local_inference"]["served_model_id"], NEW_SERVED)

    def test_a_profile_that_already_says_what_the_plan_records_is_not_rewritten(self) -> None:
        self.change_server()
        plan, _facts = self.plan()
        self.assertEqual(["beta-2.0-local.json"], [item["name"] for item in plan["deployment_profiles"]])
        applied_text = mc.new_profile_bytes(self.profile_path.read_bytes(), plan)
        self.profile_path.write_bytes(applied_text)             # (someone already made this edit by hand)
        again, _facts = self.plan()
        self.assertEqual([], again["deployment_profiles"], "nothing to change, so the file is not part of the plan")
        self.assertIsNone(mc.new_profile_bytes(applied_text, plan))

    def test_a_profile_file_that_cannot_be_looked_at_is_named_in_the_plan_not_skipped_silently(self) -> None:
        directory = self.root / "config" / "deployment-profiles"
        (directory / "linked.json").symlink_to(self.profile_path)
        unreadable = directory / "locked.json"
        unreadable.write_text("{}")
        unreadable.chmod(0)
        self.addCleanup(unreadable.chmod, 0o600)
        self.change_server()
        plan, _facts = self.plan()
        self.assertEqual(["linked.json", "locked.json"], sorted(item["name"] for item in plan["deployment_profiles_skipped"]))
        text = "\n".join(mc.plan_lines(plan))
        self.assertIn("linked.json (it is a link, so it is not touched)", text)
        self.assertIn("locked.json (it could not be read)", text)

    def test_the_rollback_says_which_profiles_it_restores(self) -> None:
        self.full_change()
        self.revert_server()
        status, _result = self.rollback("y")
        self.assertEqual(0, status)
        self.assertTrue(any("restore the deployment profile beta-2.0-local.json from its verified backup" in line for line in self.said), self.said)

    def test_a_profile_edited_after_the_plan_refuses_before_anything_is_written(self) -> None:
        self.change_server()
        plan, _facts = self.plan()
        self.profile_path.write_text(self.profile_path.read_text().replace("SHADOW", "SHADOW "))
        edited, controller_before = self.profile_path.read_bytes(), self.config_path.read_bytes()
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.apply_plan(self.fresh(), plan, actor=ACTOR, reason="the model changed", seams=self.mcs())
        self.assertEqual("PROFILE_CHANGED", caught.exception.code)
        self.assertEqual((controller_before, edited), (self.config_path.read_bytes(), self.profile_path.read_bytes()))
        self.assertEqual(0, self.audit_count(mc.EVENT_APPLIED))

    def test_an_interrupted_apply_between_the_configuration_and_the_profile_resumes(self) -> None:
        self.change_server()
        plan, _facts = self.plan()
        seams = self.mcs(after_step=interrupt_after("config_replaced"))
        with self.assertRaises(Interrupt):
            mc.apply_plan(self.fresh(), plan, actor=ACTOR, reason="the model changed", seams=seams)
        self.assertEqual(f"example-provider/{SERVED}", self.profile()["local_inference"]["model_identity"], "the profile was not written yet")
        result = mc.apply_plan(self.fresh(), plan, actor=ACTOR, reason="the model changed", seams=self.mcs())
        self.assertFalse(result["already_applied"])
        self.assertEqual(f"example-provider/{NEW_SERVED}", self.profile()["local_inference"]["model_identity"])
        self.assertIn("profiles_replaced", mc.journal_read(self.plan_dir(plan)))

    def test_profiles_that_do_not_name_the_endpoint_are_never_touched(self) -> None:
        directory = self.root / "config" / "deployment-profiles"
        other = json.loads(self.profile_path.read_text())
        other["local_inference"]["endpoint_id"] = "some-other-endpoint"
        other["endpoint_pool"]["endpoints"] = [item for item in other["endpoint_pool"]["endpoints"] if item["endpoint_id"] != ENDPOINT]
        (directory / "other.json").write_text(json.dumps(other, indent=2) + "\n")
        (directory / "not-a-profile.json").write_text('{"profile_id": "x", "payload": {}}\n')
        (directory / "broken.json").write_text("{not json")
        snapshot = {name: (directory / name).read_bytes() for name in ("other.json", "not-a-profile.json", "broken.json")}
        _plan, status, _result = self.full_change()
        self.assertEqual(0, status)
        self.assertEqual(snapshot, {name: (directory / name).read_bytes() for name in snapshot})

    def test_a_root_without_profiles_changes_exactly_as_before(self) -> None:
        shutil.rmtree(self.root / "config" / "deployment-profiles")
        self.change_server()
        plan, _facts = self.plan()
        self.assertEqual([], plan["deployment_profiles"])
        self.assertNotIn("Deployment profile", "\n".join(mc.plan_lines(plan)))
        result = mc.apply_plan(self.fresh(), plan, actor=ACTOR, reason="the model changed", seams=self.mcs())
        self.assertFalse(result["already_applied"])
        self.assertNotIn("profiles_replaced", mc.journal_read(self.plan_dir(plan)))


class RenderTests(unittest.TestCase):
    def test_every_status_has_plain_words_and_no_raw_json(self) -> None:
        for status in render._MODEL_STATUS:
            with self.subTest(status):
                text = render.render(("model", "change"), {"status": status, "endpoint_id": "e", "plan_id": "p", "differences": [], "next": ["do the next thing"]})
                self.assertIn(render._MODEL_STATUS[status], text)
                self.assertIn("What to do next:", text)
                self.assertNotIn("{", text)

    def test_a_result_that_cannot_be_read_falls_back_instead_of_failing(self) -> None:
        self.assertIn("model apply", render.render(("model", "apply"), {"unexpected": True}))
        self.assertIn("model observe", render.render(("model", "observe"), {"unexpected": True}))
        self.assertIn("model history", render.render(("model", "history"), []))


class ReplaceSourcesTests(CliWorld):
    """FC-IDSRC: --replace-sources changes a DECLARED identity source without editing controller.json."""
    RENAMED = "inference-test-renamed"

    def flags(self) -> dict:
        return mc.sources_from_flags(harness_container=self.RENAMED, engine="docker")

    def sources_argv(self, command: str, *extra: str) -> list[str]:
        more = ["--actor", ACTOR, "--reason", "r"] if command == "change" else []
        return self.argv("model", command, "--endpoint", ENDPOINT, "--harness-container", self.RENAMED, "--engine", "docker", *more, *extra)

    def test_the_refusal_names_the_flag_and_not_the_file(self) -> None:
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            mc.effective_sources(self.fresh().endpoint(ENDPOINT), self.flags())
        self.assertEqual("SOURCE_ALREADY_DECLARED", caught.exception.code)
        self.assertIn("--replace-sources", str(caught.exception))
        self.assertNotIn("controller.json", str(caught.exception))

    def test_replace_with_nothing_to_replace_is_refused(self) -> None:
        endpoint = self.fresh().endpoint(ENDPOINT)
        for flagged in ({}, mc.sources_from_flags(harness_container=CONTAINER, engine="docker")):
            with self.assertRaises(mc.ModelChangeRefusal) as caught:
                mc.effective_sources(endpoint, flagged, True)
            self.assertEqual("NOTHING_TO_REPLACE", caught.exception.code)
            self.assertIn("Next:", str(caught.exception))

    def test_observe_with_replace_reads_the_new_sources_and_writes_nothing(self) -> None:
        self.write_engine(IMAGE_ONE, REF_ONE, name=self.RENAMED)
        before = (self.config_digest(), self.count("SELECT COUNT(*) FROM audit_events"))
        status, result = mc.observe_command(self.fresh(), ENDPOINT, self.mcs(), flagged=self.flags(), replace_sources=True)
        self.assertEqual((0, "UNCHANGED"), (status, result["status"]))
        self.assertEqual([{"part": "harness", "old": self.fresh().endpoint(ENDPOINT).identity_sources["harness"], "new": self.flags()["harness"]}], result["source_changes"])
        status, out, _ = self.invoke(self.sources_argv("observe", "--replace-sources"), json_output=False)
        self.assertEqual(0, status)
        self.assertIn(f"harness source: docker container {CONTAINER} -> docker container {self.RENAMED}", out)
        self.assertEqual(before, (self.config_digest(), self.count("SELECT COUNT(*) FROM audit_events")))
        self.assertFalse(mc.model_change_root(self.fresh()).exists())

    def test_replace_on_a_changed_server_puts_the_source_change_in_the_plan_and_its_digest(self) -> None:
        self.change_server()
        self.write_engine(IMAGE_TWO, REF_TWO, name=self.RENAMED)
        plan, _ = self.plan(flagged=self.flags(), replace_sources=True)
        self.assertEqual(["harness"], [item["part"] for item in plan["source_changes"]])
        self.assertEqual(self.flags()["harness"], plan["new_endpoint_entry"]["identity_sources"]["harness"])
        self.assertIn(f"harness source: docker container {CONTAINER} -> docker container {self.RENAMED}", mc.plan_lines(plan))
        tampered = {key: value for key, value in plan.items() if key != "source_changes"}
        self.assertNotEqual(plan["plan_digest"], mc._plan_digest(tampered))  # noqa: SLF001 - the private plan digest is checked directly

    def test_replace_on_an_unchanged_server_writes_only_identity_sources_without_a_fleet_change(self) -> None:
        self.write_engine(IMAGE_ONE, REF_ONE, name=self.RENAMED)
        before_body = json.loads(self.config_path.read_text())
        status, out, _ = self.invoke(self.sources_argv("change", "--replace-sources", "--plan-only"))
        self.assertEqual((cli.EXIT_CONFIRMATION_REQUIRED, "SOURCES_PLAN"), (status, self.body(out)["status"]))
        self.assertEqual(before_body, json.loads(self.config_path.read_text()))
        self.assertFalse(mc.model_change_root(self.fresh()).exists())
        status, out, _ = self.invoke(self.sources_argv("change", "--replace-sources"), tty=True, answers=("n",))
        self.assertEqual("DECLINED", self.body(out)["status"])
        self.assertEqual(before_body, json.loads(self.config_path.read_text()))
        status, out, _ = self.invoke(self.sources_argv("change", "--replace-sources"), tty=True, answers=("y",))
        result = self.body(out)
        self.assertEqual((0, "SOURCES_CHANGED"), (status, result["status"]), result)
        self.assertTrue(Path(result["backup"]).is_file())
        after_body = json.loads(self.config_path.read_text())
        expected = json.loads(json.dumps(before_body))
        for entry in expected["inference_endpoints"]["endpoints"]:
            if entry["endpoint_id"] == ENDPOINT:
                entry["identity_sources"]["harness"] = self.flags()["harness"]
                # the per-file list behind the unchanged configuration digest is kept with it (path and sha256, never contents)
                entry["config_files"] = [{"path": path, "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest()} for path in sorted(self.config_files)]
        self.assertEqual(expected, after_body)
        self.assertEqual(self.flags()["harness"], self.fresh().endpoint(ENDPOINT).identity_sources["harness"])
        self.assertEqual(FLEET, self.active_fleet())
        self.assertFalse(mc.model_change_root(self.fresh()).exists())
        self.assertEqual(json.loads(Path(result["record"]).read_text())["actor"], f"local-uid-{os.geteuid()}")  # the bound principal; the typed --actor is only a label

    def test_replace_on_an_unchanged_server_refuses_when_the_new_source_cannot_be_read(self) -> None:
        status, out, _ = self.invoke(self.sources_argv("change", "--replace-sources", "--plan-only"))
        self.assertEqual(cli.EXIT_REFUSED, status)
        self.assertIn("SOURCE_UNREADABLE", out)


if __name__ == "__main__":
    unittest.main()
