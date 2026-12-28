"""after the service is confirmed, setup writes the model host's own services list (root-owned, via sudo) and only then names it in worker.json.

A pretend system root and a runner that carries out sudo's install, sha256sum, mv and rm inside it stand in for /etc and sudo (tests/services_world.py); no real sudo runs."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import setup as worker_setup
from forgecommand.worker.config import WorkerEndpoint, load_config
from forgecommand.worker.selftest import MODE_MODEL_HOST, MODE_WORK_MACHINE, run_self_test
from forgecommand.worker.services import MACHINE_SERVICES_ROOT, ServiceEntry, load_services, machine_services_path
from forgecommand.worker.services_write import ServicesTarget, planned_bytes, run_command
from tests.user_unit_world import STARTED_UNIT, fake_account
from tests.services_world import FakeSystem, fake_system
from tests.test_worker_setup import HostCase

SERVICE = {"unit": "example-model.service", "scope": "system"}
OTHER = json.dumps({"schema_version": "1.0", "services": [{"name": "other", "unit": "other.service", "scope": "user", "endpoint": "example-model"}]}, sort_keys=True, indent=2) + "\n"
MACHINE = "example-machine"


class WriteCase(HostCase):
    def setUp(self) -> None:
        super().setUp()
        self.system: FakeSystem = fake_system(self)
        self.asks: list[str] = []
        self.on_install_prompt = lambda: None
        self.install_answer = "y"
        self.enter = lambda: None

    def prepare(self, step: str = "service-found", service: dict | None = None, unit: dict | None = None) -> None:
        self.enrolled_root()
        load_config(self.root).with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),)).save()
        worker_setup.write_progress(self.root, step=step, mode=MODE_MODEL_HOST, machine_id=MACHINE, address="127.0.0.1", service=service or SERVICE, unit=unit)

    def go(self, target: ServicesTarget | None = None) -> int:
        def ask(prompt: str) -> str:
            self.asks.append(prompt)
            if prompt.startswith("Install "):
                self.on_install_prompt()
                return self.install_answer
            if prompt.startswith("Press Enter when"):
                self.enter()
            return ""
        args = argparse.Namespace(root=str(self.root), json=False, resume=True)
        with patch.object(worker_setup, "run_self_test", lambda config, quick=False, mode=MODE_WORK_MACHINE: run_self_test(config, quick=True, mode=mode)):
            return worker_setup.run_setup(args, enroll=self.enroll_stub, ask=ask, ask_secret=lambda _p: "", say=self.said.append, report=lambda _c, _b: (200, {}), fetch_models=lambda _h, _p: [],
                                          sleep=lambda _s: None, lookup=lambda _a, _p: self.fail("no lookup"), services_target=target or self.system.target, unit_target=fake_account(self).target)

    def progress(self) -> dict:
        return json.loads((self.root / worker_setup.PROGRESS_NAME).read_text(encoding="utf-8"))

    def planned(self) -> bytes:
        return planned_bytes("example-model", SERVICE)

    def put_existing(self, data: bytes) -> Path:
        self.system.make_dirs(MACHINE)
        path = self.system.dest(MACHINE)
        path.write_bytes(data)
        path.chmod(0o644)
        return path

    def leftovers(self) -> list[str]:
        found = [p.name for p in self.root.iterdir() if p.name.startswith(".services-staged-")]
        folder = self.system.dest(MACHINE).parent
        if folder.is_dir():
            found += [p.name for p in folder.iterdir() if p.name.startswith(".services.json.")]
        return found

    def services_file_setting(self):
        return load_config(self.root).services_file


class HappyPathTests(WriteCase):
    def test_the_list_is_written_with_sudo_read_back_and_only_then_named_in_worker_json(self) -> None:
        self.prepare()
        self.assertEqual(0, self.go(), self.text)
        dest = self.system.dest(MACHINE)
        expected = (json.dumps({"schema_version": "1.0", "services": [{"endpoint": "example-model", "name": "model-server", "scope": "system", "unit": "example-model.service"}]},
                               sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual(expected, dest.read_bytes())
        self.assertEqual(0o644, dest.stat().st_mode & 0o777)
        self.assertEqual((ServiceEntry("model-server", "example-model.service", "system", "example-model"),),
                         load_services(dest, owner_uid=os.getuid(), anchor=self.system.base))
        self.assertEqual(machine_services_path(MACHINE), self.services_file_setting())
        self.assertNotEqual(machine_services_path(MACHINE), str(dest))      # the setting is always the real path; the test's destination is only a stand-in
        self.assertEqual("worker-started", self.progress()["step"])
        self.assertEqual(SERVICE, self.progress()["service"])
        self.assertEqual([], self.leftovers())
        self.assertEqual(["install"] * 5 + ["sha256sum", "chmod", "mv"], self.system.names())      # one install -d for each missing folder, parent first, then the copy
        bin_dir = str(self.system.bin)
        self.assertTrue(all(call[:5] == [f"{bin_dir}/sudo", "--", f"{bin_dir}/env", "-i", "PATH=/usr/bin:/bin"] for call in self.system.calls))
        self.assertTrue(all(call[5].startswith(bin_dir + "/") and "--" in call[6:] for call in self.system.calls))
        folders = [call[-1] for call in self.system.calls[:4]]
        self.assertEqual([str(self.system.base / "etc"), str(self.system.etc), str(self.system.machines), str(dest.parent)], folders)
        self.assertTrue(all(call[6:13] == ["-d", "-o", "root", "-g", "root", "-m", "0755"] and call[13] == "--" for call in self.system.calls[:4]))
        copy = self.system.calls[4]
        self.assertEqual(["-o", "root", "-g", "root", "-m", "0600", "--"], copy[6:13])
        self.assertTrue(os.path.isabs(copy[13]))                         # the staged path is absolute
        self.assertEqual(0o600, self.system.modes["sha256sum"])        # private until the digest has been checked
        self.assertEqual(0o644, self.system.modes["mv"])
        self.assertEqual(["--", "0644", copy[-1]], self.system.calls[6][6:])
        self.assertEqual(str(dest.parent), os.path.dirname(copy[-1]))        # the copy is made in the destination's own folder, then moved
        self.assertEqual(["-f", "--", copy[-1], str(dest)], self.system.calls[7][6:])
        self.assertIn(str(dest), self.text)
        self.assertIn(hashlib.sha256(expected).hexdigest(), self.text)
        self.assertIn('"unit": "example-model.service"', self.text)

    def test_a_container_is_part_of_the_list(self) -> None:
        self.prepare(service={**SERVICE, "scope": "user", "container": "example-ctr"})
        self.assertEqual(0, self.go(), self.text)
        entries = load_services(self.system.dest(MACHINE), owner_uid=os.getuid(), anchor=self.system.base)
        self.assertEqual(("example-ctr", "user"), (entries[0].container, entries[0].scope))

    def test_the_staged_file_is_private_while_the_question_is_open_and_gone_after(self) -> None:
        self.prepare()
        seen: list[int] = []
        self.on_install_prompt = lambda: seen.extend(p.stat().st_mode & 0o777 for p in self.root.iterdir() if p.name.startswith(".services-staged-"))
        self.assertEqual(0, self.go(), self.text)
        self.assertEqual([0o600], seen)
        self.assertEqual([], self.leftovers())

    def test_resume_from_a_started_worker_with_the_list_in_place_does_not_write_again(self) -> None:
        self.prepare(step="worker-started", unit=STARTED_UNIT)
        self.put_existing(self.planned())
        load_config(self.root).with_changes(services_file=machine_services_path(MACHINE)).save()
        self.assertEqual(0, self.go(), self.text)
        self.assertEqual([], self.system.calls)
        self.assertEqual([], self.asks)
        self.assertIn("already done", self.text)
        self.assertIn(machine_services_path(MACHINE), self.text)

    def test_an_existing_directory_that_is_safe_is_left_as_it_is(self) -> None:
        self.prepare()
        self.system.make_dirs(MACHINE)
        self.assertEqual(0, self.go(), self.text)
        self.assertEqual(["install", "sha256sum", "chmod", "mv"], self.system.names())      # nothing to create, so no install -d

    def test_the_defaults_are_the_real_system_and_do_not_move(self) -> None:
        target = ServicesTarget()
        self.assertEqual((MACHINE_SERVICES_ROOT, 0, "/"), (target.machines_root, target.owner_uid, target.anchor))
        self.assertIs(run_command, target.run)
        self.assertEqual(("/usr/bin", "/bin", "/usr/sbin", "/sbin"), target.trusted_dirs)

    def test_nothing_else_under_the_pretend_etc_is_touched(self) -> None:
        self.prepare()
        self.system.make_dirs(MACHINE)
        system_list = self.system.etc / "services.json"
        system_list.write_bytes(OTHER.encode())
        system_list.chmod(0o644)
        (self.system.etc / "worker.json").write_text("{}\n", encoding="utf-8")
        before = {p.name: p.read_bytes() for p in self.system.etc.iterdir() if p.is_file()}
        self.assertEqual(0, self.go(), self.text)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.system.etc.iterdir() if p.is_file()})
        self.assertEqual({"machines", "services.json", "worker.json"}, {p.name for p in self.system.etc.iterdir()})


class ExistingFileTests(WriteCase):
    def test_an_identical_list_is_not_written_again_but_is_still_read_back_and_named(self) -> None:
        self.prepare()
        path = self.put_existing(self.planned())
        mtime = path.stat().st_mtime_ns
        self.assertEqual(0, self.go(), self.text)
        self.assertEqual([], self.system.calls)
        self.assertEqual([], [a for a in self.asks if a.startswith("Install this file")])
        self.assertEqual(mtime, path.stat().st_mtime_ns)
        self.assertIn("already holds exactly this list", self.text)
        self.assertEqual(machine_services_path(MACHINE), self.services_file_setting())
        self.assertEqual("worker-started", self.progress()["step"])

    def test_a_different_list_is_refused_with_both_shown_and_nothing_is_written(self) -> None:
        self.prepare()
        path = self.put_existing(OTHER.encode())
        self.assertEqual(1, self.go())
        self.assertEqual(OTHER.encode(), path.read_bytes())
        self.assertEqual([], self.system.calls)
        self.assertEqual([], [a for a in self.asks if a.startswith("Install this file")])
        self.assertIn(hashlib.sha256(OTHER.encode()).hexdigest(), self.text)
        self.assertIn(hashlib.sha256(self.planned()).hexdigest(), self.text)
        self.assertIn('"unit": "other.service"', self.text)
        self.assertIn('"unit": "example-model.service"', self.text)
        self.assertIn("setup --resume", self.text)
        self.assertIsNone(self.services_file_setting())
        self.assertEqual("service-found", self.progress()["step"])
        self.assertEqual([], self.leftovers())

    def test_a_file_that_is_not_root_owned_in_the_pretend_sense_is_not_trusted(self) -> None:
        self.prepare()
        path = self.put_existing(self.planned())
        path.chmod(0o666)
        self.assertEqual(1, self.go())
        self.assertEqual([], self.system.calls)
        self.assertIn("cannot be trusted", self.text)
        self.assertIsNone(self.services_file_setting())


class RefusalAndRaceTests(WriteCase):
    def test_no_at_the_question_writes_nothing(self) -> None:
        self.prepare()
        self.install_answer = "n"
        self.assertEqual(1, self.go())
        self.assertEqual([], self.system.calls)
        self.assertFalse(self.system.dest(MACHINE).exists())
        self.assertEqual([], self.leftovers())
        self.assertIsNone(self.services_file_setting())
        self.assertEqual("service-found", self.progress()["step"])
        self.assertIn("nothing was written", self.text)

    def test_only_y_or_yes_goes_on(self) -> None:
        for answer in ("", "maybe", "yes please", "ye"):
            with self.subTest(answer=answer):
                self.system.calls.clear()
                self.prepare()
                self.install_answer = answer
                self.assertEqual(1, self.go())
                self.assertEqual([], self.system.calls)
        self.install_answer = "YES"
        self.assertEqual(0, self.go(), self.text)

    def test_a_staged_file_swapped_while_the_question_is_open_never_reaches_the_destination(self) -> None:
        self.prepare()

        def swap() -> None:
            for staged in self.root.iterdir():
                if staged.name.startswith(".services-staged-"):
                    staged.write_text(OTHER, encoding="utf-8")
        self.on_install_prompt = swap
        self.assertEqual(1, self.go())
        self.assertFalse(self.system.dest(MACHINE).exists())
        self.assertEqual([], self.leftovers())
        self.assertIn("does not match the text shown", self.text)
        self.assertIsNone(self.services_file_setting())
        self.assertEqual("service-found", self.progress()["step"])
        self.assertIn("rm", self.system.names())
        self.assertNotIn("mv", self.system.names())

    def test_a_staged_file_replaced_by_a_link_is_caught_the_same_way(self) -> None:
        self.prepare()
        decoy = self.system.base / "decoy.json"
        decoy.write_text(OTHER, encoding="utf-8")

        def relink() -> None:
            for staged in self.root.iterdir():
                if staged.name.startswith(".services-staged-"):
                    staged.unlink()
                    staged.symlink_to(decoy)
        self.on_install_prompt = relink
        self.assertEqual(1, self.go())
        self.assertFalse(self.system.dest(MACHINE).exists())
        self.assertEqual([], self.leftovers())

    def test_a_staged_file_swapped_for_a_link_to_a_secret_never_leaves_a_copy_others_can_read(self) -> None:
        self.prepare()
        secret = self.system.base / "secret.txt"
        secret.write_text("not for others\n", encoding="utf-8")
        secret.chmod(0o600)

        def relink() -> None:
            for staged in self.root.iterdir():
                if staged.name.startswith(".services-staged-"):
                    staged.unlink()
                    staged.symlink_to(secret)
        self.on_install_prompt = relink
        seen: list[int] = []
        self.system.before["sha256sum"] = lambda argv: seen.append(Path(argv[-1]).stat().st_mode & 0o777)
        self.assertEqual(1, self.go())
        self.assertEqual([0o600], seen)
        self.assertEqual(0o600, self.system.modes["sha256sum"])
        self.assertNotIn("chmod", self.system.names())
        self.assertFalse(self.system.dest(MACHINE).exists())
        self.assertEqual([], self.leftovers())

    def test_a_failed_chmod_removes_the_copy_and_keeps_the_old_file(self) -> None:
        self.prepare()
        real = self.system.run

        def failing(argv: list[str], capture: bool) -> tuple[int, str]:
            if Path(argv[5]).name == "chmod":
                self.system.calls.append(list(argv))
                return 1, ""
            return real(argv, capture)
        self.assertEqual(1, self.go(ServicesTarget(**{**self.system.target.__dict__, "run": failing})))
        self.assertFalse(self.system.dest(MACHINE).exists())
        self.assertEqual([], self.leftovers())
        self.assertNotIn("mv", self.system.names())
        self.assertIn("The old file was kept", self.text)
        self.assertIsNone(self.services_file_setting())

    def test_a_copy_that_changes_before_it_is_checked_is_removed(self) -> None:
        self.prepare()
        self.system.after["install"] = lambda argv: Path(argv[-1]).write_text(OTHER, encoding="utf-8") if argv[-1].find(".services.json.") >= 0 else None
        self.assertEqual(1, self.go())
        self.assertFalse(self.system.dest(MACHINE).exists())
        self.assertEqual([], self.leftovers())

    def test_a_destination_that_changed_between_the_plan_and_the_move_is_refused_and_the_copy_removed(self) -> None:
        self.prepare()

        def interloper(_argv: list[str]) -> None:
            path = self.system.dest(MACHINE)
            path.write_text(OTHER, encoding="utf-8")
            path.chmod(0o644)
        self.system.before["sha256sum"] = interloper
        self.assertEqual(1, self.go())
        self.assertEqual(OTHER.encode(), self.system.dest(MACHINE).read_bytes())
        self.assertEqual([], self.leftovers())
        self.assertIn("changed while setup was working", self.text)
        self.assertIn(hashlib.sha256(OTHER.encode()).hexdigest(), self.text)
        self.assertIn(hashlib.sha256(self.planned()).hexdigest(), self.text)
        self.assertNotIn("mv", self.system.names())
        self.assertIsNone(self.services_file_setting())

    def test_a_failed_command_leaves_nothing_behind(self) -> None:
        self.prepare()
        real = self.system.run

        def failing(argv: list[str], capture: bool) -> tuple[int, str]:
            if Path(argv[5]).name == "mv":
                return 1, ""
            return real(argv, capture)
        self.assertEqual(1, self.go(ServicesTarget(**{**self.system.target.__dict__, "run": failing})))
        self.assertFalse(self.system.dest(MACHINE).exists())
        self.assertEqual([], self.leftovers())
        self.assertIsNone(self.services_file_setting())
        self.assertIn("The old file was kept", self.text)

    def test_a_read_back_that_differs_fails_closed_and_worker_json_is_unchanged(self) -> None:
        self.prepare()
        before = (self.root / "worker.json").read_bytes()

        def tamper(_argv: list[str]) -> None:
            path = self.system.dest(MACHINE)
            path.write_text(OTHER, encoding="utf-8")
            path.chmod(0o644)
        self.system.after["mv"] = tamper
        self.assertEqual(1, self.go())
        self.assertEqual(before, (self.root / "worker.json").read_bytes())
        self.assertIsNone(self.services_file_setting())
        self.assertEqual("service-found", self.progress()["step"])
        self.assertIn("reading it back failed", self.text)
        self.assertEqual([], self.leftovers())

    def test_a_read_back_of_a_file_the_worker_would_refuse_fails_closed(self) -> None:
        self.prepare()

        def loosen(_argv: list[str]) -> None:
            self.system.dest(MACHINE).chmod(0o666)
        self.system.after["mv"] = loosen
        self.assertEqual(1, self.go())
        self.assertIsNone(self.services_file_setting())
        self.assertEqual("service-found", self.progress()["step"])

    def test_a_list_the_worker_would_refuse_is_not_even_offered(self) -> None:
        from forgecommand.worker.services_write import write_machine_services
        self.root.mkdir(parents=True)
        ok = write_machine_services(root=self.root, machine_id=MACHINE, endpoint="bad name!", service=SERVICE, ask=lambda p: self.fail(p), say=self.said.append, target=self.system.target, resume="r")
        self.assertFalse(ok)
        self.assertEqual([], self.system.calls)
        self.assertIn("does not pass the worker's own check", self.text)
        self.assertEqual([], [p.name for p in self.root.iterdir()])


class NoSudoTests(WriteCase):
    def test_the_commands_are_printed_the_person_runs_them_and_setup_reads_the_file_back(self) -> None:
        self.system.sudo = False
        self.prepare()

        def as_root() -> None:
            install = next(line for line in self.said if "/install -o root" in line)
            parts = install.split()
            self.system.make_dirs(MACHINE)
            Path(parts[-1]).write_bytes(Path(parts[-2]).read_bytes())
            Path(parts[-1]).chmod(0o644)
            os.replace(parts[-1], self.system.dest(MACHINE))
        self.enter = as_root
        self.assertEqual(0, self.go(), self.text)
        self.assertEqual([], self.system.calls)
        self.assertIn("sudo was not found", self.text)
        printed = self.text.split("sudo was not found")[1]
        bin_dir = str(self.system.bin)
        env = f"{bin_dir}/env -i PATH=/usr/bin:/bin {bin_dir}"
        self.assertIn(f"    {env}/install -d -o root -g root -m 0755 -- ", printed)
        self.assertNotIn("sudo --", printed)
        self.assertNotIn(f"{bin_dir}/sudo", printed)
        self.assertIn("-m 0600 -- ", printed)
        self.assertIn(f"    {env}/sha256sum -- ", printed)
        self.assertIn("Compare it with the digest shown", printed)
        self.assertIn(f"    {env}/chmod -- 0644 ", printed)
        self.assertIn(f"    {env}/mv -f -- ", printed)
        self.assertIn(f"{env}/rm -f -- ", printed)          # the exact removal command is given too
        self.assertEqual(4, printed.count("/install -d -o root"))
        self.assertNotIn("-m 0644 /", printed)
        self.assertEqual([], [a for a in self.asks if a.startswith("Install this file")])
        self.assertEqual(1, len([a for a in self.asks if a.startswith("Press Enter when")]))
        self.assertEqual(self.planned(), self.system.dest(MACHINE).read_bytes())
        self.assertEqual("worker-started", self.progress()["step"])
        self.assertEqual(machine_services_path(MACHINE), self.services_file_setting())
        self.assertEqual([], self.leftovers())

    def test_commands_not_run_are_said_plainly_and_nothing_is_named(self) -> None:
        self.system.sudo = False
        self.prepare()
        self.assertEqual(1, self.go())
        self.assertIn("The services list is not in place", self.text)
        self.assertIn("setup --resume", self.text)
        self.assertIsNone(self.services_file_setting())
        self.assertEqual("service-found", self.progress()["step"])
        self.assertEqual([], self.leftovers())

    def test_a_wrong_file_put_there_by_hand_is_not_accepted(self) -> None:
        self.system.sudo = False
        self.prepare()

        def wrong() -> None:
            self.system.make_dirs(MACHINE)
            path = self.system.dest(MACHINE)
            path.write_text(OTHER, encoding="utf-8")
            path.chmod(0o644)
        self.enter = wrong
        self.assertEqual(1, self.go())
        self.assertIn("another digest", self.text)
        self.assertIsNone(self.services_file_setting())


class FolderSafetyTests(WriteCase):
    """S1: an existing folder on the way that someone else could have changed is refused, never repaired; only missing ones are made, one at a time, parent first; the chain is looked at again before the copy."""
    def refused(self, why: str) -> None:
        self.assertEqual(1, self.go(), self.text)
        self.assertEqual([], self.system.calls)            # not even an install -d "repair"
        self.assertEqual([], [a for a in self.asks if a.startswith("Install this file")])
        self.assertIn(why, self.text)
        self.assertIn("setup --resume", self.text)
        self.assertIsNone(self.services_file_setting())
        self.assertEqual("service-found", self.progress()["step"])
        self.assertEqual([], self.leftovers())

    def test_a_machines_folder_that_is_a_link_is_refused(self) -> None:
        self.prepare()
        self.system.make_dirs(MACHINE)
        elsewhere = self.system.base / "elsewhere"
        elsewhere.mkdir()
        elsewhere.chmod(0o755)
        (self.system.machines / MACHINE).rmdir()
        self.system.machines.rmdir()
        self.system.machines.symlink_to(elsewhere)
        self.refused("is a link or not a folder")
        self.assertEqual([], list(elsewhere.iterdir()))

    def test_the_machines_own_folder_as_a_link_or_a_file_is_refused(self) -> None:
        for kind in ("link", "file"):
            with self.subTest(kind=kind):
                self.system.calls.clear()
                self.said.clear()
                self.prepare()
                self.system.make_dirs(MACHINE)
                own = self.system.machines / MACHINE
                own.rmdir()
                if kind == "link":
                    own.symlink_to(self.system.base)
                else:
                    own.write_text("x", encoding="utf-8")
                self.refused("is a link or not a folder")
                self.assertEqual(MACHINE, own.name)
                own.unlink()

    def test_a_folder_that_others_can_write_is_refused_even_when_the_file_is_missing(self) -> None:
        for mode in (0o775, 0o757, 0o777):
            with self.subTest(mode=oct(mode)):
                self.system.calls.clear()
                self.said.clear()
                self.prepare()
                self.system.make_dirs(MACHINE)
                (self.system.machines / MACHINE).rmdir()               # the destination is missing, so only the parent checks can catch this
                self.system.machines.chmod(mode)
                self.refused("can be changed by someone other than its owner")
                self.assertFalse((self.system.machines / MACHINE).exists())

    def test_a_folder_not_owned_by_the_trusted_account_is_refused(self) -> None:
        self.prepare()
        self.system.make_dirs(MACHINE)
        target = ServicesTarget(**{**self.system.target.__dict__, "owner_uid": os.getuid() + 1})
        self.assertEqual(1, self.go(target), self.text)
        self.assertEqual([], self.system.calls)
        self.assertIn("is not owned by the trusted account", self.text)

    def test_only_the_missing_folders_are_made_one_at_a_time_parent_first(self) -> None:
        self.prepare()
        for folder in (self.system.etc.parent, self.system.etc):
            folder.mkdir(exist_ok=True)
            folder.chmod(0o755)
        self.assertEqual(0, self.go(), self.text)
        made = [call[-1] for call in self.system.calls if Path(call[5]).name == "install" and call[6] == "-d"]
        self.assertEqual([str(self.system.machines), str(self.system.dest(MACHINE).parent)], made)

    def test_a_folder_swapped_after_it_was_made_is_caught_before_the_copy(self) -> None:
        for swap in ("link", "writable"):
            with self.subTest(swap=swap):
                self.system.calls.clear()
                self.said.clear()
                self.prepare()

                def tamper(argv: list[str], swap: str = swap) -> None:
                    own = self.system.dest(MACHINE).parent
                    if argv[6] == "-d" and argv[-1] == str(own):          # the last folder has just been made; now someone changes it
                        if swap == "link":
                            own.rmdir()
                            own.symlink_to(self.system.base)
                        else:
                            own.chmod(0o777)
                self.system.after["install"] = tamper
                self.assertEqual(1, self.go(), self.text)
                self.assertNotIn("sha256sum", self.system.names())
                self.assertNotIn("rm", self.system.names())           # no root temporary was created, so none is removed
                self.assertTrue(all(call[6] == "-d" for call in self.system.calls))       # the copy was never started
                self.assertIn("Nothing was copied", self.text)
                self.assertIsNone(self.services_file_setting())
                self.system.after.clear()
                shutil.rmtree(self.system.etc.parent, ignore_errors=True)

    def test_a_folder_changed_while_the_question_was_open_is_caught_before_the_copy(self) -> None:
        self.prepare()
        self.system.make_dirs(MACHINE)

        def loosen() -> None:
            self.system.machines.chmod(0o777)
        self.on_install_prompt = loosen
        self.assertEqual(1, self.go(), self.text)
        self.assertEqual([], self.system.calls)
        self.assertIn("Nothing was copied", self.text)


class ToolPathTests(WriteCase):
    """S2: sudo and every privileged tool are found only in fixed system folders, verified, and used by absolute path with a minimal environment."""
    def test_a_tool_that_others_can_write_is_refused_before_any_command(self) -> None:
        for name in ("sudo", "install", "sha256sum", "chmod", "mv", "rm", "env"):
            with self.subTest(name=name):
                self.said.clear()
                self.prepare()
                (self.system.bin / name).chmod(0o775)
                self.assertEqual(1, self.go(), self.text)
                self.assertEqual([], self.system.calls)
                self.assertEqual([], [a for a in self.asks if a.startswith("Install this file")])
                self.assertIn(f"{self.system.bin}/{name} is not owned by the trusted account or can be changed by someone else", self.text)
                (self.system.bin / name).chmod(0o755)

    def test_a_missing_tool_a_non_program_and_an_unsafe_folder_are_refused(self) -> None:
        self.prepare()
        (self.system.bin / "mv").unlink()
        self.assertEqual(1, self.go(), self.text)
        self.assertIn("`mv` was not found", self.text)
        self.assertEqual([], self.system.calls)
        self.system.install_tools()
        (self.system.bin / "rm").chmod(0o644)
        self.said.clear()
        self.assertEqual(1, self.go(), self.text)
        self.assertIn("is not an ordinary program", self.text)
        (self.system.bin / "rm").chmod(0o755)
        self.system.bin.chmod(0o777)
        self.said.clear()
        self.assertEqual(1, self.go(), self.text)
        self.assertIn("is not owned by the trusted account or can be changed by someone else", self.text)
        self.assertEqual([], self.system.calls)

    def test_a_link_to_an_unsafe_program_is_refused_and_a_link_to_a_safe_one_is_used_by_its_own_name(self) -> None:
        self.prepare()
        real = self.system.base / "real-rm"
        real.write_text("#!/bin/sh\n", encoding="utf-8")
        real.chmod(0o777)
        (self.system.bin / "rm").unlink()
        (self.system.bin / "rm").symlink_to(real)
        self.assertEqual(1, self.go(), self.text)
        self.assertEqual([], self.system.calls)
        real.chmod(0o755)
        self.system.base.chmod(0o755)
        self.said.clear()
        self.assertEqual(0, self.go(), self.text)

    def test_path_is_never_used_to_find_sudo_or_a_tool(self) -> None:
        self.system.sudo = False
        decoy = self.system.base / "decoy"
        decoy.mkdir()
        for name in ("sudo", "install"):
            (decoy / name).write_text("#!/bin/sh\n", encoding="utf-8")
            (decoy / name).chmod(0o755)
        self.prepare()
        with patch.dict(os.environ, {"PATH": f"{decoy}:/usr/bin:/bin"}):
            self.assertEqual(1, self.go(), self.text)            # no sudo in the trusted folder: the commands are printed, nothing runs
        self.assertEqual([], self.system.calls)
        self.assertIn("sudo was not found", self.text)
        self.assertNotIn(str(decoy), self.text)

    def test_the_real_runner_gives_the_child_a_minimal_environment(self) -> None:
        seen: dict = {}

        def fake_run(argv, **kwargs):
            seen.update(kwargs)
            return type("Done", (), {"returncode": 0, "stdout": ""})()
        with patch.dict(os.environ, {"LD_PRELOAD": "/tmp/evil.so", "PATH": "/tmp/evil", "SECRET": "x"}), patch("forgecommand.worker.services_write.subprocess.run", fake_run):
            self.assertEqual((0, ""), run_command(["/usr/bin/sudo"], False))
        self.assertEqual({"PATH", "LC_ALL", "TERM"}, set(seen["env"]))
        self.assertEqual("/usr/bin:/bin", seen["env"]["PATH"])

    def test_the_real_tools_resolve_on_this_machine_when_they_are_trusted(self) -> None:
        from forgecommand.worker.services_write import ToolRefused, resolve_tool
        try:
            found = resolve_tool("rm", ServicesTarget())
        except ToolRefused:
            self.skipTest("this machine's system folders are not root-owned")
        self.assertTrue(found is None or os.path.isabs(found))


class ResumeRecheckTests(WriteCase):
    """S3: a "services-written" (or later) record is a cursor; resume looks at worker.json and the file again."""
    def planned_in_place(self) -> Path:
        path = self.put_existing(self.planned())
        load_config(self.root).with_changes(services_file=machine_services_path(MACHINE)).save()
        return path

    def test_every_later_step_with_no_file_and_no_setting_goes_back_to_the_install_step(self) -> None:
        for step, unit in (("services-written", None), ("unit-written", None), ("worker-started", STARTED_UNIT)):
            with self.subTest(step=step):
                self.said.clear()
                self.system.calls.clear()
                self.asks.clear()
                shutil_target = self.system.machines
                if shutil_target.exists():
                    shutil.rmtree(self.system.etc.parent)
                self.prepare(step=step, unit=unit)
                self.assertEqual(0, self.go(), self.text)
                self.assertIn("is not as it should be", self.text)
                self.assertTrue([a for a in self.asks if a.startswith("Install this file")])
                self.assertEqual(self.planned(), self.system.dest(MACHINE).read_bytes())

    def test_a_setting_that_names_another_file_goes_back(self) -> None:
        self.prepare(step="services-written")
        self.put_existing(self.planned())
        load_config(self.root).with_changes(services_file="/etc/forgecommand-worker/machines/other-machine/services.json").save()
        self.assertEqual(0, self.go(), self.text)
        self.assertIn("worker.json names /etc/forgecommand-worker/machines/other-machine/services.json", self.text)
        self.assertEqual(machine_services_path(MACHINE), self.services_file_setting())
        self.assertEqual([], self.system.calls)            # the file was already right, so it was only named again

    def test_a_file_that_changed_since_is_not_believed_and_is_shown_beside_the_plan(self) -> None:
        self.prepare(step="services-written")
        path = self.planned_in_place()
        path.write_text(OTHER, encoding="utf-8")
        self.assertEqual(1, self.go(), self.text)
        self.assertEqual(OTHER.encode(), path.read_bytes())
        self.assertIn("is not as it should be", self.text)
        self.assertIn("another digest", self.text)
        self.assertIn(hashlib.sha256(OTHER.encode()).hexdigest(), self.text)
        self.assertEqual([], self.system.calls)

    def test_a_file_someone_else_can_write_is_not_believed(self) -> None:
        self.prepare(step="unit-written")
        self.planned_in_place().chmod(0o666)
        self.assertEqual(1, self.go(), self.text)
        self.assertIn("is not as it should be", self.text)
        self.assertEqual([], self.system.calls)

    def test_a_file_that_is_a_link_is_not_believed(self) -> None:
        self.prepare(step="worker-started", unit=STARTED_UNIT)
        path = self.planned_in_place()
        copy = self.system.base / "copy.json"
        copy.write_bytes(path.read_bytes())
        copy.chmod(0o644)
        path.unlink()
        path.symlink_to(copy)
        self.assertEqual(1, self.go(), self.text)
        self.assertIn("is not as it should be", self.text)

    def test_a_file_that_is_in_place_is_believed_at_every_later_step(self) -> None:
        for step, unit in (("services-written", None), ("unit-written", None), ("worker-started", STARTED_UNIT)):
            with self.subTest(step=step):
                self.said.clear()
                self.prepare(step=step, unit=unit)
                self.planned_in_place()
                self.assertEqual(0, self.go(), self.text)
                self.assertNotIn("is not as it should be", self.text)
                self.assertEqual([], self.system.calls)


class StoppedCommandTests(WriteCase):
    """S4: a command that will not start, is interrupted or fails is said in plain words, with exit code 1, the resume line and no traceback; the root temporary is removed only if it may exist."""
    ORDER = ("install-d", "install", "sha256sum", "chmod", "mv")

    def faulty(self, which: str, kind: str, on_rm: str | None = None) -> ServicesTarget:
        real = self.system.run
        self.rm_calls: list[list[str]] = []

        def label(argv: list[str]) -> str:
            name = Path(argv[5]).name
            return "install-d" if name == "install" and argv[6] == "-d" else name

        def run(argv: list[str], capture: bool) -> tuple[int, str]:
            name = label(argv)
            if name == "rm":
                self.rm_calls.append(list(argv))
                if on_rm == "oserror":
                    raise FileNotFoundError(2, "No such file or directory")
                if on_rm == "interrupt":
                    raise KeyboardInterrupt
                if on_rm == "exit":
                    return 1, ""
            if name == which:
                self.system.calls.append(list(argv))
                if kind == "oserror":
                    raise PermissionError(13, "Permission denied")
                if kind == "interrupt":
                    raise KeyboardInterrupt
                return 1, ""
            return real(argv, capture)
        return ServicesTarget(**{**self.system.target.__dict__, "run": run})

    def test_each_privileged_call_that_fails_to_start_is_interrupted_or_exits_nonzero_is_handled(self) -> None:
        for which in self.ORDER:
            for kind in ("oserror", "interrupt", "exit"):
                with self.subTest(which=which, kind=kind):
                    self.said.clear()
                    self.system.calls.clear()
                    self.prepare()
                    shutil.rmtree(self.system.etc.parent, ignore_errors=True)
                    before = (self.root / "worker.json").read_bytes()
                    self.assertEqual(1, self.go(self.faulty(which, kind)), self.text)         # exit 1, and nothing escaped as a traceback or as Ctrl-C's 130
                    self.assertIn("setup --resume", self.text)
                    self.assertNotIn("Traceback", self.text)
                    self.assertEqual(before, (self.root / "worker.json").read_bytes())
                    self.assertIsNone(self.services_file_setting())
                    self.assertEqual("service-found", self.progress()["step"])
                    self.assertFalse(self.system.dest(MACHINE).exists())
                    self.assertEqual([], self.leftovers())
                    if kind == "oserror":
                        self.assertIn("could not be started", self.text)
                    elif kind == "interrupt":
                        self.assertIn("interrupted", self.text)
                    copy_started = which != "install-d" and not (which == "install" and kind == "oserror")
                    self.assertEqual(1 if copy_started else 0, len(self.rm_calls), self.text)         # cleanup only when the root temporary may exist
                    self.assertEqual([], [a for a in self.asks if a.startswith("Press Enter")])

    def test_a_cleanup_that_fails_says_which_file_is_left_and_the_exact_command(self) -> None:
        for how in ("exit", "oserror", "interrupt"):
            with self.subTest(how=how):
                self.said.clear()
                self.system.calls.clear()
                self.prepare()
                shutil.rmtree(self.system.etc.parent, ignore_errors=True)
                self.assertEqual(1, self.go(self.faulty("chmod", "exit", on_rm=how)), self.text)
                temporary = self.system.calls[4][-1]
                self.assertEqual(1, len(self.rm_calls))
                self.assertIn(f"The temporary copy {temporary} could not be removed", self.text)
                self.assertIn(f"Remove it as root with: {shlex.join(self.rm_calls[0])}", self.text)
                self.assertNotIn("was removed", self.text)
                self.assertTrue(Path(temporary).exists())            # said plainly because it really is still there

    def test_a_cleanup_that_works_is_said(self) -> None:
        self.prepare()
        self.assertEqual(1, self.go(self.faulty("chmod", "exit")), self.text)
        self.assertIn("was removed", self.text)

    def test_nothing_is_removed_after_the_move_succeeded(self) -> None:
        self.prepare()
        self.assertEqual(0, self.go(), self.text)
        self.assertNotIn("rm", self.system.names())


class RunAsRootTests(WriteCase):
    """S5: setup refuses to run as root, before any question or any state."""
    def test_effective_uid_zero_is_refused_before_anything_else(self) -> None:
        for resume in (False, True):
            with self.subTest(resume=resume):
                self.said.clear()
                missing = self.root / "never-made"
                args = argparse.Namespace(root=str(missing), json=False, resume=resume)
                asked: list[str] = []
                code = worker_setup.run_setup(args, enroll=lambda *a, **k: self.fail("enroll"), ask=lambda p: asked.append(p) or "", ask_secret=lambda p: asked.append(p) or "",
                                              say=self.said.append, euid=lambda: 0, services_target=self.system.target)
                self.assertEqual(1, code)
                self.assertEqual([], asked)
                self.assertFalse(missing.exists())
                self.assertIn("running as root", self.text)
                self.assertIn("ordinary account", self.text)
                self.assertEqual([], self.system.calls)

    def test_an_ordinary_account_is_not_refused(self) -> None:
        self.prepare(step="worker-started", unit=STARTED_UNIT)
        self.planned_in_place_for_root_test()
        self.assertEqual(0, self.go(), self.text)

    def planned_in_place_for_root_test(self) -> None:
        self.put_existing(self.planned())
        load_config(self.root).with_changes(services_file=machine_services_path(MACHINE)).save()


if __name__ == "__main__":
    unittest.main()
