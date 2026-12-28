"""Issues 211 and 212: what a full Delete still leaves, and the closing words after it.

After Delete removes the program and the data, the product's other writings are listed in "ForgeCommand also made these" and removed only after the person types yes: the files
setup wrote in its state folder (plans, profile, inspection, Fleet and activation plans, the wizard note, the desktop notification state and its lock), the empty release parent
folder, an empty drop-in folder named after the removed service unit, and a disabled worker unit from an older version with its install folder.  Nothing outside the product's own
names is touched.  The closing words follow what happened.  Every test runs in a scratch HOME with an injected service manager and neutral machine names.
"""
from __future__ import annotations

import os
from pathlib import Path

from tests.test_delete_leftovers import OFFER, Leftovers

STATE_FILES = ("setup-profile.json", "setup-inspection.json", "setup-plan.json", "setup-service-plan.json", "setup-upgrade-plan.json",
               "activation-plan-fleet-one.json", "fleet-fleet-one.json")
WORKER_UNIT = "forgecommand-worker-machine-one.service"


class Scratch(Leftovers):
    def make_all(self) -> dict[str, Path]:
        folders = self.make()
        for name in STATE_FILES:
            (self.state / name).write_text("{}")
        (self.state / "notifications").mkdir()
        (self.state / "notifications" / "desktop-v1.json").write_text("{}")
        (self.state / "notifications" / ".desktop-v1.lock").write_text("")
        (self.state / "notes.txt").write_text("mine")                          # not a product name
        unit_folder = self.roots["unit"].parent
        dropin = unit_folder / (self.roots["unit"].name + ".d")
        dropin.mkdir()
        old = self.worker_root / "release-one"
        self.install_at(old)
        unit = unit_folder / WORKER_UNIT
        unit.write_text(f"[Service]\nExecStart={old}/venv/bin/forgecommand-worker --machine machine-one\n")
        return {**folders, "dropin": dropin, "old": old, "worker_unit": unit, "notes": self.state / "notes.txt"}

    @property
    def worker_root(self) -> Path:
        """The worker release folder the installer writes: ``forgecommand-worker`` beside the controller's release parent, under the data home."""
        return self.roots["releases"].parent / "forgecommand-worker"

    @staticmethod
    def install_at(folder: Path) -> None:
        (folder / "venv" / "bin").mkdir(parents=True)
        (folder / "venv" / "bin" / "forgecommand-worker").write_text("")
        (folder / "INSTALLED").write_text("marker\n")


class StateFolderTests(Scratch):
    def test_yes_removes_the_files_setup_wrote_and_nothing_else(self) -> None:
        folders = self.make_all()
        code, text, _prompts = self.delete(["yes"])
        self.assertEqual(0, code)
        for name in STATE_FILES:
            self.assertFalse(os.path.lexists(self.state / name), name)
            self.assertIn(str(self.state / name), text)
        self.assertFalse((self.state / "notifications").exists())
        self.assertTrue(folders["notes"].is_file())
        self.assertTrue(self.state.is_dir())                                    # it still holds a file that is not the product's
        self.assertNotIn(str(folders["notes"]), text)

    def test_the_state_folder_goes_when_nothing_else_is_in_it(self) -> None:
        self.make_all()
        os.unlink(self.state / "notes.txt")
        self.delete(["yes"])
        self.assertFalse(os.path.lexists(self.state))

    def test_any_other_answer_keeps_every_file(self) -> None:
        self.make_all()
        _code, text, _prompts = self.delete(["no"])
        for name in STATE_FILES:
            self.assertTrue((self.state / name).is_file(), name)
        self.assertTrue((self.state / "notifications" / ".desktop-v1.lock").is_file())
        self.assertIn(OFFER, text)
        self.assertIn("so these folders and files were kept", text)

    def test_a_link_with_a_product_name_is_neither_offered_nor_followed(self) -> None:
        self.make_all()
        target = self.base / "elsewhere.json"
        target.write_text("mine")
        os.unlink(self.state / "setup-plan.json")
        os.symlink(target, self.state / "setup-plan.json")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(target.is_file())
        self.assertTrue(os.path.islink(self.state / "setup-plan.json"))
        self.assertNotIn(str(self.state / "setup-plan.json"), text)


class EmptyFolderTests(Scratch):
    def test_yes_removes_the_empty_release_parent_and_the_empty_drop_in_folder(self) -> None:
        folders = self.make_all()
        _code, text, _prompts = self.delete(["yes"])
        self.assertFalse(os.path.lexists(self.roots["releases"]))
        self.assertFalse(os.path.lexists(folders["dropin"]))
        self.assertIn(str(folders["dropin"]), text)

    def test_a_drop_in_folder_with_a_file_in_it_is_not_offered(self) -> None:
        folders = self.make_all()
        (folders["dropin"] / "mine.conf").write_text("[Service]\n")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue((folders["dropin"] / "mine.conf").is_file())
        self.assertNotIn(str(folders["dropin"]), text)

    def test_a_release_parent_with_something_else_in_it_is_not_offered(self) -> None:
        self.make_all()
        self.roots["releases"].mkdir(parents=True, exist_ok=True)
        (self.roots["releases"] / "mine.txt").write_text("x")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue((self.roots["releases"] / "mine.txt").is_file())
        self.assertNotIn(str(self.roots["releases"]) + "  ", text)


class OlderWorkerTests(Scratch):
    def test_the_worker_unit_and_its_install_folder_are_listed_and_removed_only_after_yes(self) -> None:
        folders = self.make_all()
        _code, text, _prompts = self.delete(["no"])
        self.assertIn(str(folders["worker_unit"]), text)
        self.assertIn(str(folders["old"]), text)
        self.assertTrue(folders["worker_unit"].is_file() and folders["old"].is_dir())

    def test_yes_removes_both(self) -> None:
        folders = self.make_all()
        self.delete(["yes"])
        self.assertFalse(os.path.lexists(folders["worker_unit"]))
        self.assertFalse(os.path.lexists(folders["old"]))

    def test_an_enabled_worker_unit_is_neither_offered_nor_removed(self) -> None:
        folders = self.make_all()
        wants = self.roots["unit"].parent / "default.target.wants"
        wants.mkdir()
        os.symlink(folders["worker_unit"], wants / WORKER_UNIT)
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(folders["worker_unit"].is_file() and folders["old"].is_dir())
        self.assertNotIn(str(folders["worker_unit"]), text)

    def test_an_install_folder_without_its_marker_is_kept(self) -> None:
        folders = self.make_all()
        os.unlink(folders["old"] / "INSTALLED")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(folders["old"].is_dir())
        self.assertNotIn(str(folders["old"]), text)
        self.assertFalse(os.path.lexists(folders["worker_unit"]))              # the unit alone is still offered, and a yes removes it


class WorkerFolderScopeTests(Scratch):
    """Issue 213: the install folder goes only when it sits directly in the product's worker release folder."""
    NOT_OFFERED = "not offered because it is outside the product worker folder"

    def outside_unit(self, folder: Path) -> Path:
        self.install_at(folder)
        unit = self.roots["unit"].parent / "forgecommand-worker-machine-two.service"
        unit.write_text(f"[Service]\nExecStart={folder}/venv/bin/forgecommand-worker --machine machine-two\n")
        return unit

    def test_a_folder_outside_the_worker_root_is_not_offered_and_not_removed(self) -> None:
        folders = self.make_all()
        outside = self.base / "some-folder"
        unit = self.outside_unit(outside)
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(outside.is_dir() and (outside / "INSTALLED").is_file())
        self.assertNotIn(str(outside) + "  ", text)
        self.assertIn(str(unit), text)
        self.assertFalse(os.path.lexists(unit))                                  # the unit alone is still offered, and a yes removes it
        self.assertIn(self.NOT_OFFERED, text)
        self.assertFalse(os.path.lexists(folders["old"]))                        # the one inside the root still goes

    def test_a_folder_inside_the_worker_root_is_offered(self) -> None:
        folders = self.make_all()
        _code, text, _prompts = self.delete(["no"])
        self.assertIn(str(folders["old"]), text)
        self.assertNotIn(self.NOT_OFFERED, text)

    def test_a_folder_deeper_than_one_level_in_the_root_is_not_offered(self) -> None:
        self.make_all()
        deep = self.worker_root / "release-two" / "nested"
        self.outside_unit(deep)
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(deep.is_dir())
        self.assertIn(self.NOT_OFFERED, text)

    def test_a_folder_that_is_a_link_into_the_root_from_outside_is_not_offered(self) -> None:
        self.make_all()
        real = self.base / "real-install"
        self.install_at(real)
        link = self.worker_root / "release-link"
        os.symlink(real, link)
        unit = self.roots["unit"].parent / "forgecommand-worker-machine-three.service"
        unit.write_text(f"[Service]\nExecStart={link}/venv/bin/forgecommand-worker\n")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(real.is_dir() and (real / "INSTALLED").is_file())

    def test_a_root_that_is_a_link_elsewhere_offers_nothing_under_it(self) -> None:
        self.make_all()
        elsewhere = self.base / "elsewhere-root"
        (elsewhere / "release-x").parent.mkdir()
        self.install_at(elsewhere / "release-x")
        os.rename(self.worker_root, self.base / "moved-root")
        os.symlink(elsewhere, self.worker_root)
        unit = self.roots["unit"].parent / "forgecommand-worker-machine-four.service"
        unit.write_text(f"[Service]\nExecStart={self.worker_root}/release-x/venv/bin/forgecommand-worker\n")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue((elsewhere / "release-x" / "INSTALLED").is_file())

    def test_a_folder_name_that_is_not_a_release_name_is_not_offered(self) -> None:
        self.make_all()
        odd = self.worker_root / ".hidden-release"
        self.outside_unit(odd)
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(odd.is_dir())
        self.assertIn(self.NOT_OFFERED, text)


KUBERNETES_FILES = ("values.yaml", "values.carried.yaml", "values.upgrade.yaml", "repair-pending.json", "release-stamp.json", "wizard.json", "wizard.json.sha256",
                    "setup-plan.json", "activation-plan-fleet-one.json")
RESTORE_FILES = ("handover.json", "restored-claim.json", "restored-values.json", "restore-job.log", "restore-job-values.json", "restore-job.yaml")


class KubernetesRecordTests(Scratch):
    """Issue 213, item 2: the records the Kubernetes setup and its restore write in their own folders under the setup state folder."""

    def make_records(self) -> tuple[Path, Path]:
        self.make_all()
        install, restore = self.state / "kubernetes", self.state / "kubernetes-restore"
        for folder, names in ((install, KUBERNETES_FILES), (restore, RESTORE_FILES)):
            folder.mkdir()
            for name in names:
                (folder / name).write_text("x")
        return install, restore

    def test_the_names_match_the_ones_the_setup_writes(self) -> None:
        from forgecommand import setup_kubernetes as kube, setup_kubernetes_restore as restore, setup_wizard as wizard
        self.assertEqual(
            {kube.VALUES_NAME, kube.CARRIED_NAME, kube.REPAIR_RECORD, kube.STAMP_RECORD, wizard.RECORD_NAME, wizard.RECORD_NAME + wizard.DIGEST_NOTE_SUFFIX},
            {"values.yaml", "values.carried.yaml", "repair-pending.json", "release-stamp.json", "wizard.json", "wizard.json.sha256"})
        self.assertEqual("handover.json", restore.HANDOVER_RECORD)

    def test_yes_removes_the_records_and_their_empty_folders(self) -> None:
        install, restore = self.make_records()
        _code, text, _prompts = self.delete(["yes"])
        for folder, names in ((install, KUBERNETES_FILES), (restore, RESTORE_FILES)):
            for name in names:
                self.assertIn(str(folder / name), text)
            self.assertFalse(os.path.lexists(folder), folder)

    def test_any_other_answer_keeps_them(self) -> None:
        install, restore = self.make_records()
        _code, text, _prompts = self.delete(["no"])
        self.assertTrue((install / "values.yaml").is_file() and (restore / "restore-job.yaml").is_file())
        self.assertIn(str(install / "repair-pending.json"), text)

    def test_a_folder_with_another_name_in_it_keeps_that_file_and_the_folder(self) -> None:
        install, _restore = self.make_records()
        (install / "my-values.yaml").write_text("mine")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue((install / "my-values.yaml").is_file())
        self.assertNotIn(str(install / "my-values.yaml"), text)
        self.assertFalse((install / "values.yaml").exists())

    def test_a_link_with_a_record_name_is_neither_offered_nor_followed(self) -> None:
        install, _restore = self.make_records()
        target = self.base / "elsewhere.yaml"
        target.write_text("mine")
        os.unlink(install / "values.yaml")
        os.symlink(target, install / "values.yaml")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue(target.is_file() and os.path.islink(install / "values.yaml"))
        self.assertNotIn(str(install / "values.yaml"), text)

    def test_a_link_in_place_of_the_folder_is_not_entered(self) -> None:
        self.make_all()
        elsewhere = self.base / "elsewhere-kube"
        elsewhere.mkdir()
        (elsewhere / "values.yaml").write_text("mine")
        os.symlink(elsewhere, self.state / "kubernetes")
        _code, text, _prompts = self.delete(["yes"])
        self.assertTrue((elsewhere / "values.yaml").is_file())
        self.assertNotIn(str(self.state / "kubernetes" / "values.yaml"), text)


class ClosingWordsTests(Scratch):
    EVIDENCE_KEPT = "The setup evidence {} is kept"

    def test_after_yes_the_closing_says_the_evidence_was_removed(self) -> None:
        self.make_all()
        _code, text, _prompts = self.delete(["yes"])
        evidence = str(self.state / "setup")
        closing = text.split(OFFER)[-1]                                          # the plan shown before the removal has its own words
        self.assertNotIn(self.EVIDENCE_KEPT.format(evidence), closing)
        self.assertIn(f"The setup evidence {evidence} was removed", closing)
        self.assertIn("was deleted", closing)

    def test_after_any_other_answer_the_closing_says_the_evidence_is_kept(self) -> None:
        self.make_all()
        _code, text, _prompts = self.delete(["no"])
        closing = text.split(OFFER)[-1]
        self.assertIn(self.EVIDENCE_KEPT.format(self.state / "setup"), closing)
        self.assertNotIn("was removed", closing)
