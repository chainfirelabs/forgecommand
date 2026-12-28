"""FC-49c (Sol S8, FC-49b D4 proof): a real install, the real wizard from that install, Remove, and the removal of the very release that is running.

Nothing is faked about the program: `install.sh` builds a real virtual environment in a disposable HOME, the wizard's own install and configure steps write
the real launcher and service unit through the real `setup apply`, and the existing-install menu then runs from that same release.  Only the system's service
manager is replaced (a `systemctl` shim on a PATH that holds nothing else but `git`), so the real user manager and the real home are never touched.
The test skips when the install cannot run here (no network and no wheels).
"""
from __future__ import annotations

import json
import os
import pty
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IGNORED = shutil.ignore_patterns(".git", "__pycache__", ".venv", "venv", "*.pyc", ".mypy_cache", ".ruff_cache", ".pytest_cache")

SYSTEMCTL_SHIM = """#!/bin/sh
echo "systemctl $*" >> "$SHIM_LOG"
case "$*" in
  *" show "*)
    # Like systemd: a unit whose file is gone has no FragmentPath, and a stopped service says inactive.
    if [ -f "$SHIM_UNIT" ]; then fragment="$SHIM_UNIT"; else fragment=""; fi
    printf 'FragmentPath=%s\\nActiveState=inactive\\nUnitFileState=disabled\\nDropInPaths=\\n' "$fragment"; exit 0 ;;
  *is-active*) echo inactive; exit 3 ;;
  *is-enabled*) echo disabled; exit 1 ;;
esac
exit 0
"""

# The wizard's own install-and-configure step and service step, from the installed release; every other step needs a model server and is left out.
DRIVER = """
import sys
from forgecommand import setup_wizard as sw
from forgecommand.setup_wizard_steps import install_steps
steps = [step for step in install_steps(wait_seconds=1) if step.name in ("configure", "service")]
code = sw.run_from_arguments(resume=False, answers_path=sys.argv[1], plain=True, state_root=None, steps=steps)
# Only configure and service run here, so this run ends "not complete" (exit 1: it has no final check).  The fixture is a finished install, so the record is
# marked as a whole setup that ended Complete leaves it; an unfinished first run of this release carries on without the earlier-install menu.
if code == sw.EXIT_NOT_COMPLETE:
    import os
    from forgecommand.workstation_setup import default_setup_state_root
    root = default_setup_state_root(os.environ)
    record = sw.read_record(root)
    record.completed_at = "2026-11-29T20:00:00+00:00"
    sw.write_record(root, record)
sys.exit(code)
"""


def _drive_terminal(argv: list[str], env: dict[str, str], replies: list[tuple[str, str]], *, limit: float = 90.0) -> tuple[int, str]:
    """Run ``argv`` on a pseudo-terminal and answer each prompt: ``replies`` is (text to wait for, line to type), in order."""
    master, slave = pty.openpty()
    child = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)  # noqa: S603
    os.close(slave)
    seen = b""
    pending = list(replies)
    start = time.monotonic()
    try:
        while time.monotonic() - start < limit:
            ready, _w, _x = select.select([master], [], [], 0.3)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                seen += chunk
                text = seen.decode("utf-8", "replace")
                if pending and pending[0][0] in text.rsplit("\n", 40)[-1] + text[-400:]:
                    os.write(master, (pending.pop(0)[1] + "\n").encode())
                    seen += b"\n<<typed>>\n"
            elif child.poll() is not None:
                break
        else:
            child.kill()
        child.wait(timeout=20)
    finally:
        os.close(master)
        if child.poll() is None:
            child.kill()
            child.wait()
    return child.returncode, seen.decode("utf-8", "replace")


class RealVenvRemoveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if sys.version_info < (3, 12):
            raise unittest.SkipTest("the installer needs Python 3.12 or newer")
        if shutil.which("git") is None or shutil.which("bash") is None:
            raise unittest.SkipTest("git and bash are needed to install and run the wizard")
        cls._tmp = tempfile.TemporaryDirectory(prefix="fc49c-")
        cls.addClassCleanup(cls._tmp.cleanup)
        root = Path(cls._tmp.name).resolve()
        cls.root = root
        cls.home = root / "home"
        cls.src = root / "src"
        for folder in (cls.home, cls.home / "run", root / "tools"):
            folder.mkdir(parents=True, mode=0o700)
        shutil.copytree(REPO, cls.src, ignore=IGNORED)      # no .git: an install from an unpacked source folder, as an operator without Git history has
        shim = root / "tools" / "systemctl"
        shim.write_text(SYSTEMCTL_SHIM)
        shim.chmod(0o755)
        (root / "tools" / "git").symlink_to(shutil.which("git") or "/usr/bin/git")
        program = root / "omp"
        program.write_text("#!/bin/sh\necho agent 1.0\n")
        program.chmod(0o755)
        (cls.home / "agent-config").mkdir(mode=0o700)
        cls.log = root / "systemctl.log"
        base = {"HOME": str(cls.home), "XDG_CONFIG_HOME": str(cls.home / ".config"), "XDG_DATA_HOME": str(cls.home / ".local/share"),
                "XDG_STATE_HOME": str(cls.home / ".local/state"), "XDG_RUNTIME_DIR": str(cls.home / "run"), "SHIM_LOG": str(cls.log), "SHIM_UNIT": str(cls.home / ".config/systemd/user/forgecommand-workstation.service"),
                "LANG": "C.UTF-8", "TERM": "dumb"}
        cls.install_env = {**base, "PATH": f"{root / 'tools'}:/usr/bin:/bin"}
        cls.wizard_env = {**base, "PATH": str(root / "tools")}       # only the systemctl shim and git: nothing here can reach the real service manager
        cls.releases = cls.home / ".local/share/forgecommand"
        installed = subprocess.run(["./install.sh", "--", "--help"], cwd=cls.src, env=cls.install_env, stdin=subprocess.DEVNULL, capture_output=True,
                                   text=True, timeout=240, check=False)
        found = sorted(cls.releases.glob("forgecommand-*")) if cls.releases.is_dir() else []
        if installed.returncode != 0 or len(found) != 1 or not (found[0] / "venv/bin/python").exists():
            raise unittest.SkipTest("the install could not run here (no network or no wheels?): " + (installed.stdout + installed.stderr)[-300:].strip())
        cls.release = found[0]
        cls.launcher = cls.home / ".local/bin/forgecommand"
        cls.data = cls.home / ".local/state/forgecommand"
        answers = root / "answers.json"
        answers.write_text(json.dumps({"schema_version": "1.0", "confirmations": {"configure": True, "service": True},
                                       "inputs": {"configure": {"omp_executable": str(program), "omp_configuration_root": str(cls.home / "agent-config")}}}))
        answers.chmod(0o600)
        step = subprocess.run([str(cls.release / "venv/bin/python"), "-I", "-c", DRIVER, str(answers)], cwd=root, env=cls.wizard_env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=120, check=False)
        cls.first_run = step.stdout + step.stderr
        cls.pristine = root / "home-pristine"
        shutil.copytree(cls.home, cls.pristine, symlinks=True)       # every test starts from this finished install

    def setUp(self) -> None:
        if self.pristine.exists() and not self.launcher.exists():
            shutil.rmtree(self.home)
            shutil.copytree(self.pristine, self.home, symlinks=True)

    def test_remove_from_the_running_release_ends_the_wizard_and_keeps_the_data(self) -> None:
        # What the wizard's first run left: the real launcher, unit and configuration, written through the real apply.
        self.assertTrue(self.launcher.is_file(), self.first_run[-1500:])
        self.assertIn(str(self.release / "venv/bin/python"), self.launcher.read_text())
        self.assertTrue((self.home / ".config/systemd/user/forgecommand-workstation.service").is_file(), self.first_run[-1500:])
        self.assertTrue((self.data / "config/controller.json").is_file(), self.first_run[-1500:])
        self.assertIn("enable --now forgecommand-workstation.service", self.log.read_text(), "the service step did not reach the service manager's shim")

        # The second run: the launcher starts the wizard from that same release; it finds the install, shows the menu, and the person types S and yes.
        code, shown = _drive_terminal([str(self.launcher), "setup", "wizard", "--plain"], self.wizard_env,
                                      [("Type ", "R"), ("to remove exactly the items marked REMOVE", "yes")])
        tail = shown[-4000:]
        self.assertEqual(0, code, tail)
        self.assertIn("REMOVE  a release folder (the one the launcher names)", shown, tail)
        self.assertIn(f"removed: {self.release}", shown, tail)
        self.assertIn(f"removed: {self.launcher}", shown, tail)
        self.assertIn(f"kept: {self.data}", shown.replace("kept:  ", "kept: "), tail)
        self.assertIn("Start again with `./install.sh`", shown, tail)
        self.assertNotIn("problem:", shown, tail)
        self.assertNotRegex(shown, r"Step \d+ of \d+", "a wizard step ran after Remove")
        self.assertFalse(self.release.exists(), "the running release folder is still there")
        self.assertFalse(os.path.lexists(self.launcher), "the launcher is still there")
        self.assertTrue(self.data.is_dir(), "the controller data folder must stay")
        self.assertTrue((self.data / "config/controller.json").is_file())
        self.assertTrue(stat.S_ISDIR(os.lstat(self.data).st_mode))

    def _second_run(self, replies: list[tuple[str, str]]) -> tuple[int, str]:
        return _drive_terminal([str(self.launcher), "setup", "wizard", "--plain"], self.wizard_env, replies)

    def test_start_over_sets_the_data_folder_aside_and_the_next_install_finds_nothing(self) -> None:
        self.assertTrue((self.data / "config/controller.json").is_file())
        before = (self.data / "config/controller.json").read_bytes()
        code, shown = self._second_run([("Type ", "S"), ("REMOVE above and then", "yes")])
        tail = shown[-4000:]
        self.assertEqual(0, code, tail)
        self.assertIn("SET_ASIDE  the controller data folder", shown, tail)
        asides = sorted(self.data.parent.glob(self.data.name + "-removed_*"))
        self.assertEqual(1, len(asides), tail)
        aside = asides[0]
        self.assertRegex(aside.name, r"^forgecommand-removed_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")
        self.assertIn(f"set aside: your data folder {self.data} is now {aside}", shown, tail)
        self.assertIn(f"run: rm -rf --one-file-system -- {aside}", shown, tail)
        self.assertNotIn("problem:", shown, tail)
        self.assertFalse(os.path.lexists(self.data), "the old data folder must be gone from its place")
        self.assertEqual(before, (aside / "config/controller.json").read_bytes(), "the set-aside folder must hold the same data")
        self.assertFalse(self.release.exists() or os.path.lexists(self.launcher))
        from forgecommand import setup_existing
        found = setup_existing.detect(self.wizard_env, python="/usr/bin/python3")
        self.assertEqual("missing", found.controller_root, "the next install must find no old controller folder")
        self.assertFalse(found.previous_install)

    def test_delete_needs_the_typed_word_and_then_deletes_the_data(self) -> None:
        code, shown = self._second_run([("Type ", "D"), ("Type the word delete", "yes"), ("Type ", "X")])
        self.assertNotEqual(0, code, shown[-2000:])
        self.assertTrue((self.data / "config/controller.json").is_file(), "yes is not enough to delete the data")
        self.assertTrue(self.launcher.exists() and self.release.exists(), "nothing at all was removed")
        # issue 170: after the delete worked, one more question offers the product's other folders; "keep" is the default
        code, shown = self._second_run([("Type ", "D"), ("Type the word delete", "delete"), ("Type yes to remove all of these", "keep")])
        tail = shown[-4000:]
        self.assertEqual(0, code, tail)
        self.assertIn("ForgeCommand also made these folders", shown, tail)
        self.assertIn("so these folders and files were kept", shown, tail)
        self.assertIn(f"deleted: your data folder {self.data}", shown, tail)
        self.assertFalse(os.path.lexists(self.data))
        self.assertEqual([], sorted(self.data.parent.glob(self.data.name + "-removed_*")), "delete never sets a copy aside")


if __name__ == "__main__":
    unittest.main()
