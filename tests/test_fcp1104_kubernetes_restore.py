"""FC-P11-04: ``forgecommand setup kubernetes restore``.

Fakes only: a stateful fake ``kubectl`` and ``helm`` on a scratch PATH that record every argument list in order and keep the cluster's few facts in one JSON file.  No test reaches a
cluster, a registry, a network or a port.  The copy script is run for real with ``sh`` against scratch folders.
"""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_kubernetes as sk
from forgecommand import setup_kubernetes_restore as skr
from forgecommand.backups import KEEP_BESIDE_PATHS

FAKE = r'''#!PYTHON
import json, os, sys
from pathlib import Path

fake = Path(os.environ["FAKE_DIR"])
program = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(fake / "argv.log", "a") as handle:
    handle.write(json.dumps([program, *args]) + "\n")
state_path = fake / "state.json"
state = json.loads(state_path.read_text())


def save():
    state_path.write_text(json.dumps(state))


def fail(text, code=1):
    sys.stderr.write(text + "\n")
    sys.exit(code)


def opt(name):
    return args[args.index(name) + 1] if name in args else ""


rest = args[:]
while rest[:1] in (["--kubeconfig"], ["--context"], ["--kube-context"]):
    rest = rest[2:]
NEW = "forgecommand-restored"
if program == "kubectl":
    if rest[:2] == ["config", "current-context"]:
        print("dev-context")
    elif rest[:1] == ["get"]:
        kind, name = rest[1], rest[2]
        if kind == "statefulset":
            print(json.dumps({"spec": {"replicas": state["replicas"], "template": {"spec": {"containers": [{"name": "forgecommand", "image": "registry.example.test/forgecommand@sha256:" + "a" * 64}]}}}}))
        elif kind == "pod":
            if state["pods"].get(name):
                ready = state["ready"].get(name, True)
                print(json.dumps({"status": {"conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}}))
            else:
                fail('Error from server (NotFound): pods "%s" not found' % name)
        elif kind == "pvc":
            if name in state["claims"]:
                print(json.dumps(state["claims"][name]))
            else:
                fail('Error from server (NotFound): persistentvolumeclaims "%s" not found' % name)
        elif kind == "job":
            if name in state["jobs"]:
                print(json.dumps({"status": state["jobs"][name], "spec": {"template": {"spec": {"volumes": [{"name": "target", "persistentVolumeClaim": {"claimName": state.get("job_target", "state-forgecommand-restored-0")}}]}}}}))
            else:
                fail('Error from server (NotFound): jobs.batch "%s" not found' % name)
        else:
            fail("unexpected get " + kind)
    elif rest[:1] == ["scale"]:
        state["replicas"] = 0
        state["pods"]["forgecommand-0"] = False
        save()
    elif rest[:1] == ["wait"]:
        if "--for=condition=complete" in rest:
            if state.get("job_fails"):
                fail("error: timed out waiting for the condition")
            state["jobs"]["forgecommand-restore"] = {"succeeded": 1}
            save()
    elif rest[:1] == ["apply"]:
        body = json.loads(Path(rest[rest.index("-f") + 1]).read_text()) if rest[-1].endswith(".json") else None
        if body is not None:
            state["claims"][body["metadata"]["name"]] = body
            save()
        else:
            state["jobs"]["forgecommand-restore"] = {"active": 1}
            save()
    elif rest[:1] == ["run"]:
        name = rest[1]
        if name.endswith("restore-planner"):
            sys.stdout.write(state["plan_out"] + "\n")
        elif name.endswith("copy-state"):
            sys.stdout.write(state["copy_out"] + "\n")
            sys.exit(state.get("copy_rc", 0))
    elif rest[:1] == ["exec"]:
        if "status" in rest:
            sys.stdout.write(state.get("status_out", '{"emergency_stop": true}') + "\n")
        elif "sh" in rest and any("stat -c" in part for part in rest):
            sys.stdout.write(state.get("stat_out", "700 /var/lib/forgecommand/.runtime/state/machine-ca\n600 /var/lib/forgecommand/.runtime/state/credential-key") + "\n")
            if state.get("stat_rc"):
                sys.stderr.write("Defaulted container forgecommand\nstat: cannot statx: Permission denied\ncommand terminated with exit code 1\n")
                sys.exit(state["stat_rc"])
    elif rest[:1] == ["logs"]:
        print("restore log line")
    elif rest[:2] == ["delete", "job"]:
        state["jobs"].pop(rest[2], None)
        save()
    else:
        fail("unexpected kubectl " + " ".join(rest))
elif program == "helm":
    if rest[:1] == ["status"]:
        name = rest[1]
        if name in state["helm"]:
            print(json.dumps({"info": {"status": state["helm"][name]}}))
        else:
            fail("Error: release: not found")
    elif rest[:2] == ["get", "values"]:
        print(json.dumps(state.get("release_values", {}).get(rest[2], state["values"])))
    elif rest[:1] == ["template"]:
        print("apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: forgecommand-restore")
    elif rest[:1] == ["install"]:
        state.setdefault("release_values", {})[rest[1]] = json.loads(Path(rest[rest.index("-f") + 1]).read_text())
        state["helm"][rest[1]] = "deployed"
        state["pods"][rest[1] + "-0"] = True
        save()
    elif rest[:1] == ["uninstall"]:
        state["helm"].pop(rest[1], None)
        save()
    else:
        fail("unexpected helm " + " ".join(rest))
'''
SHA = "c" * 64
PLAN = json.dumps({"plan_digest": "d" * 64, "database_sha256": SHA, "starts_emergency_stopped": True, "copy_by_hand_from_the_old_runtime_directory": [".runtime/state/machine-ca"]})
COPY = "carried config/ from the old volume\ncopied .runtime/state/machine-ca"
BACKUP = ".runtime/backups/forgecommand-backup-1"


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.fake = base / "fake"
        self.fake.mkdir()
        for name in ("kubectl", "helm"):
            path = self.fake / name
            path.write_text(FAKE.replace("PYTHON", sys.executable, 1))
            path.chmod(0o755)
        self.chart = base / "chart"
        self.chart.mkdir()
        (self.chart / "Chart.yaml").write_text("name: forgecommand\n")
        self.state = base / "state"
        self.setup_root = base / "setup"
        self.env = {"PATH": f"{self.fake}:/usr/bin:/bin", "FAKE_DIR": str(self.fake), "HOME": str(base), "TERM": "dumb"}
        self.set_state(replicas=1, pods={"forgecommand-0": True}, ready={}, claims={"state-forgecommand-0": {"spec": {"resources": {"requests": {"storage": "10Gi"}}, "storageClassName": "standard"}}},
                       jobs={}, helm={"forgecommand": "deployed"}, values={"backup": {"enabled": True, "schedule": "17 3 * * *"}, "persistence": {"size": "10Gi"}},
                       plan_out=PLAN, copy_out=COPY)

    def set_state(self, **fields) -> None:
        path = self.fake / "state.json"
        current = json.loads(path.read_text()) if path.exists() else {}
        current.update(fields)
        path.write_text(json.dumps(current))

    def read_state(self) -> dict:
        return json.loads((self.fake / "state.json").read_text())

    def log(self) -> list[list[str]]:
        path = self.fake / "argv.log"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def answers(self, *, skip: tuple[str, ...] = ()) -> str:
        path = Path(self.tmp.name) / "answers.json"
        path.write_text(json.dumps({"schema_version": "1.0", "confirmations": {name: True for name in skr.STEP_NAMES if name not in skip}, "inputs": {}}))
        path.chmod(0o600)
        return str(path)

    def run_restore(self, *, answers: str | None = None, **extra) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        arguments = {"kubeconfig": None, "context": None, "namespace": "forge", "release": "forgecommand", "new_release": None, "backup_path": BACKUP, "expected_sha256": SHA,
                     "chart": str(self.chart), "answers_path": answers or self.answers(), "plain": True, "state_root": str(self.state), "setup_state_root": str(self.setup_root), "out": out, "err": err, "env": self.env,
                     "interactive": False}
        arguments.update(extra)
        code = skr.run_from_arguments(**arguments)
        return code, out.getvalue(), err.getvalue()

    def words(self) -> list[str]:
        """Every call as one searchable line, in order."""
        return [" ".join(call) for call in self.log()]

    def first(self, needle: str) -> int:
        for index, line in enumerate(self.words()):
            if needle in line:
                return index
        raise AssertionError(f"{needle!r} was never run:\n" + "\n".join(self.words()))


STAMP = "a1" * 16


def wizard_values(stamp: str = STAMP) -> dict:
    """What `forgecommand setup kubernetes` writes for a release with no worker listener and the pod check profile."""
    return sk.build_values(sk.Choices(namespace="forge", placement="none", sandbox="pod-profile", image={"repository": "registry.example.test/forgecommand", "digest": "sha256:" + "a" * 64}), stamp)


class HandoverCase(Case):
    """The old release is one the setup wizard made: its record is in the setup state folder and its values carry the record's stamp."""

    def setUp(self) -> None:
        super().setUp()
        self.setup_root.mkdir(mode=0o700)
        self.record = {"release": "forgecommand", "namespace": "forge", "context": "dev-context", "stamp": STAMP}
        (self.setup_root / "release-stamp.json").write_text(json.dumps(self.record))
        (self.setup_root / "values.yaml").write_text(json.dumps(wizard_values(), indent=2) + "\n")
        self.set_state(values=wizard_values())

    def handed(self) -> tuple[dict, str]:
        return json.loads((self.setup_root / "release-stamp.json").read_text()), (self.setup_root / "values.yaml").read_text()

    def setup_files(self) -> dict:
        return {path.name: path.read_bytes() for path in sorted(self.setup_root.iterdir())}


class HandoverTests(HandoverCase):
    def test_the_hand_over_installs_with_the_setup_shape_and_names_the_restored_release_in_the_setup_folder(self) -> None:
        code, out, err = self.run_restore()
        self.assertEqual(0, code, out + err)
        record, values_text = self.handed()
        self.assertEqual({"release": "forgecommand-restored", "namespace": "forge", "context": "dev-context"}, {key: record[key] for key in ("release", "namespace", "context")})
        self.assertNotEqual(STAMP, record["stamp"])
        installed = self.read_state()["release_values"]["forgecommand-restored"]
        self.assertEqual(record["stamp"], installed["podAnnotations"][sk.STAMP_ANNOTATION])
        self.assertEqual("forgecommand-projects", installed["projects"]["existingClaim"])
        self.assertNotIn("restore", installed)
        self.assertEqual(json.dumps(installed, indent=2) + "\n", values_text)
        self.assertEqual(sk.build_values(sk.Choices(namespace="forge", placement="none", sandbox="pod-profile", image=installed["image"], projects_claim="forgecommand-projects"), record["stamp"]), installed)
        self.assertEqual(self.record, json.loads((self.setup_root / "release-stamp.json.before-restore").read_text()))
        self.assertEqual(json.dumps(wizard_values(), indent=2) + "\n", (self.setup_root / "values.yaml.before-restore").read_text())
        for name in ("release-stamp.json", "values.yaml", "release-stamp.json.before-restore", "values.yaml.before-restore"):
            self.assertEqual(0o600, (self.setup_root / name).stat().st_mode & 0o777, name)
        self.assertIn("forgecommand setup kubernetes", out)

    def test_resume_after_the_install_but_before_the_hand_over_completes_it(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-uninstall-old",)))
        record, _text = self.handed()
        # as if the run stopped right after Helm: the setup folder is as it was before the hand-over
        (self.setup_root / "release-stamp.json").write_text(json.dumps(self.record))
        (self.setup_root / "values.yaml").write_text(json.dumps(wizard_values(), indent=2) + "\n")
        for name in ("release-stamp.json.before-restore", "values.yaml.before-restore"):
            (self.setup_root / name).unlink()
        installs = len([line for line in self.words() if "install forgecommand-restored" in line])
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(installs, len([line for line in self.words() if "install forgecommand-restored" in line]))
        again, _text = self.handed()
        self.assertEqual(record["stamp"], again["stamp"])          # the stamp the release carries, kept in the restore's own folder
        self.assertEqual("forgecommand-restored", again["release"])
        self.assertEqual(self.record, json.loads((self.setup_root / "release-stamp.json.before-restore").read_text()))

    def undo_hand_over(self) -> None:
        (self.setup_root / "release-stamp.json").write_text(json.dumps(self.record))
        (self.setup_root / "values.yaml").write_text(json.dumps(wizard_values(), indent=2) + "\n")
        for name in ("release-stamp.json.before-restore", "values.yaml.before-restore"):
            (self.setup_root / name).unlink()

    def test_resume_after_the_old_release_is_gone_still_completes_the_hand_over(self) -> None:
        self.run_restore()
        record, values_text = self.handed()
        self.assertNotIn("forgecommand", self.read_state()["helm"])
        self.undo_hand_over()            # as if the run stopped right after Helm and the old release was removed by hand
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertIn("nothing left to do", out)
        self.assertIn("is now the one `forgecommand setup kubernetes` manages", out)
        self.assertEqual((record, values_text), self.handed())
        self.assertEqual(self.record, json.loads((self.setup_root / "release-stamp.json.before-restore").read_text()))
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertNotIn("is now the one", out)

    def test_a_changed_restored_release_after_the_old_one_is_gone_is_not_handed_over(self) -> None:
        self.run_restore()
        self.undo_hand_over()
        state = self.read_state()
        changed = {**state["release_values"]["forgecommand-restored"], "resources": {"limits": {"cpu": "1"}}}
        self.set_state(release_values={**state["release_values"], "forgecommand-restored": changed})
        before = self.setup_files()
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(1, code, out + err)
        self.assertIn("was not handed over", err)
        self.assertNotIn("nothing left to do", out)
        self.assertEqual(before, self.setup_files())

    def test_a_second_run_never_overwrites_the_kept_copies(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-uninstall-old",)))
        before = self.setup_files()
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(before, self.setup_files())

    def test_a_decline_of_the_install_leaves_the_setup_folder_alone(self) -> None:
        before = self.setup_files()
        code, _out, _err = self.run_restore(answers=self.answers(skip=("restore-install",)))
        self.assertEqual(1, code)
        self.assertEqual(before, self.setup_files())
        self.assertFalse((self.state / "handover.json").exists())


class NoHandoverTests(Case):
    def note(self, out: str) -> None:
        self.assertIn("was not handed over to `forgecommand setup kubernetes`", out)
        self.assertIn("helm upgrade forgecommand-restored", out)

    def test_a_hand_installed_old_release_is_not_handed_over(self) -> None:
        code, out, err = self.run_restore()
        self.assertEqual(0, code, out + err)
        self.note(out)
        self.assertFalse(self.setup_root.exists())
        self.assertEqual({"enabled": False}, self.read_state()["release_values"]["forgecommand-restored"]["restore"])      # installed exactly as before this change

    def test_an_old_release_the_setup_folder_has_no_record_of_is_not_handed_over(self) -> None:
        self.set_state(values=wizard_values())
        code, out, err = self.run_restore()
        self.assertEqual(0, code, out + err)
        self.note(out)
        self.assertIn("--setup-state-root", out)
        self.assertFalse(self.setup_root.exists())

    def test_settings_that_are_not_what_the_setup_writes_are_not_handed_over(self) -> None:
        for label, values in (("extra key", {**wizard_values(), "resources": {"limits": {"cpu": "1"}}}), ("unparseable", {"podAnnotations": {sk.STAMP_ANNOTATION: STAMP}, "workerListener": "x"})):
            with self.subTest(label):
                self.setup_root.mkdir(mode=0o700, exist_ok=True)
                (self.setup_root / "release-stamp.json").write_text(json.dumps({"release": "forgecommand", "namespace": "forge", "context": "dev-context", "stamp": STAMP}))
                self.set_state(values=values, helm={"forgecommand": "deployed"}, release_values={}, replicas=1, pods={"forgecommand-0": True}, jobs={})
                before = {path.name: path.read_bytes() for path in self.setup_root.iterdir()}
                _code, out, _err = self.run_restore(new_release=None, state_root=str(self.state) + label[:1])
                self.note(out)
                self.assertEqual(before, {path.name: path.read_bytes() for path in self.setup_root.iterdir()})
                self.assertNotIn("handover", " ".join(path.name for path in self.setup_root.iterdir()))

    def test_a_new_release_whose_workload_would_have_another_name_is_not_handed_over(self) -> None:
        self.setup_root.mkdir(mode=0o700)
        (self.setup_root / "release-stamp.json").write_text(json.dumps({"release": "forgecommand", "namespace": "forge", "context": "dev-context", "stamp": STAMP}))
        self.set_state(values=wizard_values(), job_target="state-prod-0")
        before = self.setup_files()
        _code, out, _err = self.run_restore(new_release="prod")
        self.assertIn("was not handed over to `forgecommand setup kubernetes`", out)
        self.assertIn("helm upgrade prod", out)
        self.assertEqual(before, self.setup_files())

    def setup_files(self) -> dict:
        return {path.name: path.read_bytes() for path in sorted(self.setup_root.iterdir())}


class OrderTests(Case):
    def test_a_full_restore_runs_in_order_and_never_upgrades_the_old_release(self) -> None:
        code, out, err = self.run_restore()
        self.assertEqual(0, code, out + err)
        self.assertLess(self.first("scale statefulset/forgecommand --namespace forge --replicas=0"), self.first("wait --for=delete pod/forgecommand-0"))
        self.assertLess(self.first("wait --for=delete pod/forgecommand-0"), self.first("restore-planner"))
        self.assertLess(self.first("apply"), self.first("restore-planner"))                       # the claim exists before the plan pod mounts it
        self.assertLess(self.first("restore-planner"), self.first("template"))
        self.assertLess(self.first("wait --for=delete pod/forgecommand-0"), self.first("copy-state"))
        self.assertLess(self.first("--for=condition=complete"), self.first("copy-state"))
        self.assertLess(self.first("copy-state"), self.first("helm --kube-context dev-context install forgecommand-restored"))
        self.assertLess(self.first("install forgecommand-restored"), self.first("uninstall forgecommand "))
        for line in self.words():
            self.assertNotIn(" upgrade ", line)
            self.assertNotIn(" --set", line)
            self.assertNotIn(" install forgecommand ", line)
        self.assertIn("clear-emergency-stop", out)
        self.assertEqual("deployed", self.read_state()["helm"]["forgecommand-restored"])
        self.assertNotIn("forgecommand", self.read_state()["helm"])

    def test_the_restore_job_is_rendered_with_the_old_settings_and_the_digests(self) -> None:
        self.run_restore()
        values = json.loads((self.state / "restore-job-values.json").read_text())
        self.assertEqual({"enabled": True, "sourceClaim": "state-forgecommand-0", "targetClaim": "state-forgecommand-restored-0", "backupPath": BACKUP, "confirmDigest": "d" * 64, "expectedSha256": SHA},
                         values["restore"])
        self.assertEqual("17 3 * * *", values["backup"]["schedule"])
        render = next(call for call in self.log() if call[0] == "helm" and "template" in call)
        self.assertEqual("forgecommand", render[render.index("template") + 1])         # rendered as the old release, never upgraded
        self.assertEqual("templates/restore-job.yaml", render[render.index("--show-only") + 1])

    def test_the_restored_release_has_restore_and_backup_off_and_the_old_project_claim(self) -> None:
        self.run_restore()
        values = json.loads((self.state / "restored-values.json").read_text())
        self.assertEqual({"enabled": False}, values["restore"])
        self.assertIs(False, values["backup"]["enabled"])
        self.assertEqual("forgecommand-projects", values["projects"]["existingClaim"])
        self.assertEqual(0o600, (self.state / "restored-values.json").stat().st_mode & 0o777)

    def test_the_new_claim_is_as_large_as_the_old_one_with_the_same_class(self) -> None:
        self.run_restore()
        claim = self.read_state()["claims"]["state-forgecommand-restored-0"]
        self.assertEqual("10Gi", claim["spec"]["resources"]["requests"]["storage"])
        self.assertEqual("standard", claim["spec"]["storageClassName"])

    def test_every_call_names_the_context_and_no_call_is_a_shell_string(self) -> None:
        self.run_restore()
        for call in self.log():
            self.assertIn(call[0], ("kubectl", "helm"))
            self.assertTrue("--context" in call or "--kube-context" in call or call[1:3] == ["config", "current-context"], call)


class RefusalTests(Case):
    def test_a_digest_mismatch_stops_before_the_restore_job(self) -> None:
        self.set_state(plan_out=json.dumps({"plan_digest": "d" * 64, "database_sha256": "e" * 64}))
        code, out, err = self.run_restore()
        self.assertEqual(1, code)
        self.assertIn("this is not the backup you made", out + err)
        self.assertNotIn("template", " ".join(self.words()))
        self.assertNotIn("copy-state", " ".join(self.words()))

    def test_missing_arguments_are_refused_with_nothing_run(self) -> None:
        code, _out, err = self.run_restore(expected_sha256=None)
        self.assertEqual(1, code)
        self.assertIn("--expected-sha256", err)
        code, _out, err = self.run_restore(backup_path="../elsewhere")
        self.assertEqual(1, code)
        self.assertIn("--backup-path", err)
        code, _out, err = self.run_restore(new_release="forgecommand")
        self.assertEqual(1, code)
        self.assertEqual([], self.log())

    def test_a_claim_not_made_here_is_never_used(self) -> None:
        state = self.read_state()
        state["claims"]["state-forgecommand-restored-0"] = {"metadata": {}, "spec": {"resources": {"requests": {"storage": "10Gi"}}}}
        self.set_state(claims=state["claims"])
        code, out, err = self.run_restore()
        self.assertEqual(1, code)
        self.assertIn("was not made by this command", out + err)
        self.assertNotIn("restore-planner", " ".join(self.words()))

    def test_no_answer_for_a_step_stops_there_and_changes_nothing_after(self) -> None:
        code, _out, _err = self.run_restore(answers=self.answers(skip=("restore-run",)))
        self.assertEqual(1, code)
        self.assertNotIn("template", " ".join(self.words()))
        self.assertNotIn("copy-state", " ".join(self.words()))

    def test_an_unreadable_old_release_stops_before_any_step(self) -> None:
        self.set_state(helm={})
        code, _out, err = self.run_restore()
        self.assertEqual(1, code)
        self.assertIn("not installed", err)
        self.assertFalse([line for line in self.words() if "scale" in line])


class ResumeTests(Case):
    def test_resume_after_the_stop_skips_it_and_continues(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-claim",)))        # stops at the claim step after the stop step ran
        self.assertEqual(0, self.read_state()["replicas"])
        before = len([line for line in self.words() if line.startswith("kubectl") and " scale " in line])
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        after = len([line for line in self.words() if line.startswith("kubectl") and " scale " in line])
        self.assertEqual(before, after)                    # not scaled again: the first step was found done

    def test_resume_after_the_claim_and_the_plan_does_not_recreate_the_claim(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-run",)))
        applies = len([line for line in self.words() if " apply " in line])
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(applies + 1, len([line for line in self.words() if " apply " in line]))        # only the Job manifest is new

    def test_resume_after_the_job_goes_to_the_copy(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-copy",)))
        self.assertNotIn("copy-state", " ".join(self.words()))
        templates = len([line for line in self.words() if " template " in line])
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(templates, len([line for line in self.words() if " template " in line]))        # the Job was not run again
        self.assertIn("copy-state", " ".join(self.words()))

    def test_resume_after_the_copy_goes_to_the_install(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-install",)))
        self.assertNotIn("install forgecommand-restored", " ".join(self.words()))
        copies = len([line for line in self.words() if "copy-state" in line])
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(copies + 1, len([line for line in self.words() if "copy-state" in line]))      # a copy is idempotent, so it is repeated, never over restored files
        self.assertIn("install forgecommand-restored", " ".join(self.words()))

    def test_resume_after_the_install_only_checks_and_offers_the_uninstall(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-uninstall-old",)))
        self.assertIn("forgecommand", self.read_state()["helm"])
        installs = len([line for line in self.words() if "install forgecommand-restored" in line])
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(installs, len([line for line in self.words() if "install forgecommand-restored" in line]))
        self.assertNotIn("forgecommand", self.read_state()["helm"])

    def test_a_run_after_everything_is_done_says_so(self) -> None:
        self.run_restore()
        code, out, _err = self.run_restore(resume=True)
        self.assertEqual(0, code)
        self.assertIn("nothing left to do", out)


class JobTests(Case):
    def foreign(self) -> None:
        self.set_state(jobs={"forgecommand-restore": {"succeeded": 1}}, job_target="state-other-0")

    def test_a_finished_job_from_another_restore_is_refused_at_plan(self) -> None:
        self.foreign()
        code, out, err = self.run_restore()
        self.assertEqual(1, code)
        self.assertIn("from another restore", out + err)
        self.assertNotIn("restore-planner", " ".join(self.words()))
        self.assertNotIn("install forgecommand-restored", " ".join(self.words()))

    def test_a_job_from_another_restore_is_refused_at_run(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-run",)))
        self.foreign()
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(1, code)
        self.assertIn("from another restore", out + err)
        self.assertNotIn("template", " ".join(self.words()[self.first("restore-planner"):]))
        self.assertNotIn("install forgecommand-restored", " ".join(self.words()))

    def test_the_job_is_deleted_after_the_install_and_its_log_saved(self) -> None:
        code, out, err = self.run_restore(answers=self.answers(skip=("restore-uninstall-old",)))
        self.assertEqual(1, code, out + err)
        self.assertEqual({}, self.read_state()["jobs"])
        self.assertEqual("restore log line\n", (self.state / "restore-job.log").read_text())
        self.assertEqual(0o600, (self.state / "restore-job.log").stat().st_mode & 0o777)
        self.assertIn("restore-job.log", out)
        self.assertLess(self.first("install forgecommand-restored"), self.first("delete job forgecommand-restore"))

    def test_resume_after_the_job_is_deleted_still_sees_the_install_as_done(self) -> None:
        self.run_restore(answers=self.answers(skip=("restore-uninstall-old",)))
        planners = len([line for line in self.words() if "restore-planner" in line])
        code, out, err = self.run_restore(resume=True)
        self.assertEqual(0, code, out + err)
        self.assertEqual(planners, len([line for line in self.words() if "restore-planner" in line]))
        self.assertEqual(1, len([line for line in self.words() if " template " in line]))


class UninstallTests(Case):
    def test_uninstall_runs_only_after_its_own_yes(self) -> None:
        code, out, err = self.run_restore(answers=self.answers(skip=("restore-uninstall-old",)))
        self.assertEqual(1, code, out + err)
        self.assertFalse([line for line in self.words() if " uninstall " in line])
        self.assertEqual(0, self.read_state()["replicas"])
        self.assertIn("forgecommand", self.read_state()["helm"])

    def test_a_no_keeps_the_old_release_at_zero_and_says_why(self) -> None:
        from unittest.mock import patch
        with patch("forgecommand.setup_wizard.StepContext.confirm_plan", autospec=True) as confirm:
            confirm.side_effect = lambda context, question, **kw: not question.startswith("Uninstall")
            code, out, err = self.run_restore(answers=None, interactive=True)
        self.assertEqual(0, code, out + err)
        self.assertFalse([line for line in self.words() if " uninstall " in line])
        self.assertIn("must stay at zero", out)
        self.assertIn("state-forgecommand-0", out)


class CopyScriptTests(unittest.TestCase):
    def run_script(self, old: Path, target: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["sh", "-c", skr.copy_script(str(old), str(target))], capture_output=True, text=True, check=False)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old, self.target = Path(self.tmp.name) / "old", Path(self.tmp.name) / "target"
        self.old.mkdir()
        self.target.mkdir()

    def test_it_carries_every_keep_beside_item_and_never_overwrites_a_restored_file(self) -> None:
        (self.old / "config").mkdir()
        (self.old / "config" / "controller.json").write_text("old")
        (self.old / ".runtime/state/machine-ca").mkdir(parents=True)
        (self.old / ".runtime/state/machine-ca/ca.pem").write_text("old-ca")
        (self.old / ".runtime/state/backup-hmac.key").write_text("old-key")
        (self.target / ".runtime/state").mkdir(parents=True)
        (self.target / ".runtime/state/backup-hmac.key").write_text("restored-key")
        done = self.run_script(self.old, self.target)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("restored-key", (self.target / ".runtime/state/backup-hmac.key").read_text())
        self.assertIn("kept as restored: .runtime/state/backup-hmac.key", done.stdout)
        self.assertEqual("old-ca", (self.target / ".runtime/state/machine-ca/ca.pem").read_text())
        self.assertEqual("old", (self.target / "config/controller.json").read_text())
        for path in KEEP_BESIDE_PATHS:
            self.assertIn(path, done.stdout)                      # every path is named: copied, kept or not in the old volume

    def test_the_restored_config_is_never_overwritten_and_the_rest_is_listed(self) -> None:
        (self.old / "config").mkdir()
        (self.old / "config" / "controller.json").write_text("old")
        (self.old / "config" / "repositories.json").write_text("old-repos")
        (self.target / "config").mkdir()
        (self.target / "config" / "controller.json").write_text("restored")
        done = self.run_script(self.old, self.target)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("restored", (self.target / "config/controller.json").read_text())
        self.assertFalse((self.target / "config/repositories.json").exists())
        self.assertIn("config not copied: repositories.json", done.stdout)

    def test_neither_side_having_controller_json_stops_with_a_plain_message(self) -> None:
        done = self.run_script(self.old, self.target)
        self.assertEqual(1, done.returncode)
        self.assertIn("STOP: neither the backup nor the old volume has config/controller.json", done.stdout)
        self.assertFalse((self.target / ".runtime/state/machine-ca").exists())

    def test_a_stop_in_the_pod_is_a_plain_stop_in_the_command(self) -> None:
        case = Case("run_restore")
        case.setUp()
        self.addCleanup(case.tmp.cleanup)
        case.set_state(copy_out="STOP: neither the backup nor the old volume has config/controller.json", copy_rc=1)
        code, out, err = case.run_restore()
        self.assertEqual(1, code)
        self.assertIn("Neither the restored volume nor the old volume has config/controller.json", out + err)
        self.assertNotIn("install forgecommand-restored", " ".join(case.words()))

    def test_the_script_names_exactly_the_shared_list(self) -> None:
        script = skr.copy_script()
        for path in KEEP_BESIDE_PATHS:
            self.assertIn(path, script)


class HealthTests(Case):
    def test_a_loose_mode_is_not_healthy(self) -> None:
        self.set_state(stat_out="755 /var/lib/forgecommand/.runtime/state/machine-ca")
        code, out, err = self.run_restore()
        self.assertEqual(1, code)
        self.assertIn("not private", out + err)
        self.assertNotIn("uninstall forgecommand ", " ".join(self.words()))

    def test_a_controller_with_neither_private_path_yet_is_healthy(self) -> None:
        """A fresh controller has made no machine authority or credential key: the check lists nothing and passes (found on kind: stat's own 'No such file' text and kubectl's extra lines were parsed and failed it)."""
        self.set_state(stat_out="")
        code, out, err = self.run_restore()
        self.assertEqual(0, code, out + err)
        stat_calls = [words for words in self.log() if "sh" in words and any("stat -c" in part for part in words)]
        self.assertEqual(1, len(stat_calls))
        self.assertTrue(all(path in stat_calls[0] for path in skr.PRIVATE_PATHS))

    def test_a_stat_that_fails_is_not_healthy(self) -> None:
        self.set_state(stat_rc=1)
        code, out, err = self.run_restore()
        self.assertEqual(1, code)
        self.assertIn("could not be checked", out + err)


if __name__ == "__main__":
    unittest.main()


CHART_DIR = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "forgecommand"
MANIFEST_SHA = "f" * 64
UNVERIFIED = [{"path": "config/controller.json", "sha256": "1" * 64, "size": 10, "program_and_endpoint_settings": ["agent.command: /usr/bin/agent"]},
              {"path": "docs/policies/README.md", "sha256": "2" * 64, "size": 20}]


def unauthenticated_plan(**extra) -> str:
    plan = {"plan_digest": "d" * 64, "database_sha256": SHA, "manifest_sha256": MANIFEST_SHA, "starts_emergency_stopped": True,
            "authentication": {"authenticated": False, "reason": "no backup key here"}, "unverified_files": UNVERIFIED}
    plan.update(extra)
    return json.dumps(plan)


class RestoreJobChartTests(unittest.TestCase):
    """The restore Job renders --accept-unverified-config only when restore.acceptUnverifiedConfig is true (real ``helm template``; skipped when helm is not installed)."""

    def job_args(self, **restore) -> list[str]:
        import shutil
        if shutil.which("helm") is None:
            self.skipTest("helm is not installed")
        values = {"restore": {"enabled": True, "sourceClaim": "state-forgecommand-0", "targetClaim": "state-forgecommand-restored-0", "backupPath": BACKUP,
                              "confirmDigest": "d" * 64, "expectedSha256": SHA, **restore}}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "v.json"
            path.write_text(json.dumps(values))
            done = subprocess.run(["helm", "template", "forgecommand", str(CHART_DIR), "-f", str(path), "--show-only", "templates/restore-job.yaml"],
                                  capture_output=True, text=True, check=False, timeout=120)
        if done.returncode != 0:
            raise AssertionError(done.stderr)
        import yaml  # noqa: PLC0415 - only this test reads the chart's YAML
        (job,) = [item for item in yaml.safe_load_all(done.stdout) if item]
        (container,) = job["spec"]["template"]["spec"]["containers"]
        return container["args"]

    def test_the_flag_renders_only_when_the_key_is_true(self) -> None:
        self.assertNotIn("--accept-unverified-config", self.job_args())
        self.assertNotIn("--accept-unverified-config", self.job_args(acceptUnverifiedConfig=False))
        self.assertIn("--accept-unverified-config", self.job_args(acceptUnverifiedConfig=True))

    def test_the_manifest_sha256_is_passed_as_the_expected_value(self) -> None:
        args = self.job_args(expectedSha256=MANIFEST_SHA)
        self.assertEqual(MANIFEST_SHA, args[args.index("--expected-sha256") + 1])

    def test_values_file_and_schema_carry_the_key_default_false(self) -> None:
        schema = json.loads((CHART_DIR / "values.schema.json").read_text())
        self.assertEqual({"type": "boolean"}, schema["properties"]["restore"]["properties"]["acceptUnverifiedConfig"])
        self.assertRegex((CHART_DIR / "values.yaml").read_text(), r"\n  acceptUnverifiedConfig: false")
        self.assertIn("`restore.acceptUnverifiedConfig`", (CHART_DIR / "README.md").read_text())


class ManifestProofTests(Case):
    """The wizard accepts the manifest SHA-256 or the database SHA-256 as the person's value, and asks before it restores configuration nothing proves."""

    def job_values(self) -> dict:
        return json.loads((self.state / "restore-job-values.json").read_text())["restore"]

    def answers_with(self, inputs: dict) -> str:
        path = Path(self.tmp.name) / "answers-inputs.json"
        path.write_text(json.dumps({"schema_version": "1.0", "confirmations": {name: True for name in skr.STEP_NAMES}, "inputs": inputs}))
        path.chmod(0o600)
        return str(path)

    def test_the_manifest_sha256_is_accepted_and_passed_to_the_job(self) -> None:
        self.set_state(plan_out=unauthenticated_plan())
        code, out, err = self.run_restore(expected_sha256=MANIFEST_SHA)
        self.assertNotIn("this is not the backup you made", out + err)
        self.assertIn(" template ", " ".join(self.words()))
        values = self.job_values()
        self.assertEqual(MANIFEST_SHA, values["expectedSha256"])
        self.assertNotIn("acceptUnverifiedConfig", values)
        self.assertIn(f"manifest_sha256: {MANIFEST_SHA}", out)

    def test_a_value_matching_neither_digest_is_refused(self) -> None:
        self.set_state(plan_out=unauthenticated_plan())
        code, out, err = self.run_restore(expected_sha256="9" * 64)
        self.assertEqual(1, code)
        self.assertIn("this is not the backup you made", out + err)
        self.assertNotIn(" template ", " ".join(self.words()))

    def test_a_database_only_value_with_unverified_config_stops_without_a_terminal_and_names_the_guided_command(self) -> None:
        self.set_state(plan_out=unauthenticated_plan())
        code, out, err = self.run_restore()
        self.assertEqual(1, code)
        self.assertNotIn(" template ", " ".join(self.words()))
        self.assertIn("config/controller.json", out + err)
        self.assertIn("docs/policies/README.md", out + err)
        self.assertIn("setup kubernetes restore", out + err)
        self.assertNotIn("edit", (out + err).lower().replace("edited", ""))

    def test_a_yes_at_the_terminal_sets_the_values_key(self) -> None:
        from unittest.mock import patch
        self.set_state(plan_out=unauthenticated_plan())
        asked: list[str] = []
        with patch("forgecommand.setup_wizard.StepContext.confirm_plan", autospec=True) as confirm, \
                patch("forgecommand.setup_wizard.StepContext.confirm_each", autospec=True) as each:
            confirm.side_effect = lambda context, question, **kw: not question.startswith("Uninstall")
            each.side_effect = lambda context, question, key, **kw: asked.append(question) or True
            code, out, err = self.run_restore(answers=None, interactive=True)
        self.assertEqual(1, len(asked), out + err)
        self.assertIn("agent.command", out)
        self.assertTrue(self.job_values()["acceptUnverifiedConfig"])

    def test_a_no_at_the_terminal_restores_nothing(self) -> None:
        from unittest.mock import patch
        self.set_state(plan_out=unauthenticated_plan())
        with patch("forgecommand.setup_wizard.StepContext.confirm_plan", autospec=True) as confirm, \
                patch("forgecommand.setup_wizard.StepContext.confirm_each", autospec=True) as each:
            confirm.return_value = True
            each.return_value = False
            code, out, err = self.run_restore(answers=None, interactive=True)
        self.assertEqual(1, code)
        self.assertNotIn(" template ", " ".join(self.words()))

    def test_an_answers_file_must_name_the_key_to_accept(self) -> None:
        self.set_state(plan_out=unauthenticated_plan())
        self.run_restore(answers=self.answers_with({"restore-plan": {"accept_unverified_config": True}}))
        self.assertTrue(self.job_values()["acceptUnverifiedConfig"])

    def test_an_authenticated_backup_or_one_without_config_needs_no_question(self) -> None:
        self.set_state(plan_out=unauthenticated_plan(unverified_files=[]))
        self.run_restore()
        self.assertNotIn("acceptUnverifiedConfig", self.job_values())

    def test_an_older_plan_without_a_manifest_digest_still_compares_the_database(self) -> None:
        self.run_restore()
        self.assertEqual(SHA, self.job_values()["expectedSha256"])
