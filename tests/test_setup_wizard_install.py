"""FC-41.2a: the setup wizard's "install and configure" and "service and readiness" steps.

Every test runs the real engine and the real steps against a fake ``forgecommand`` program on ``PATH`` (it logs each argument list and answers like
the real commands do) in a scratch HOME.  The one service command is an injected runner, so no test ever runs ``systemctl`` or touches a live
controller, a port or a network.  One test runs the REAL ``setup`` commands in the scratch HOME, to pin that the argument lists match them.
"""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import shlex
import socket
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from forgecommand import setup_reset
from forgecommand import setup_wizard as sw
from forgecommand import workstation_setup as ws
from tests import wizard_fakes as fakes
from forgecommand import setup_wizard_steps as steps_module

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
GUARD = ROOT.parent / "test-guard"
UNIT = "forgecommand-workstation.service"
IDS = ["PLAN_DIGEST", "CONFIGURATION_WRITE", "USER_LAUNCHER", "USER_SYSTEMD_UNIT"]

FAKE = r'''#!{python}
import hashlib, json, os, shlex, sys
from pathlib import Path

args = sys.argv[1:]
fake = Path(os.environ["FAKE_DIR"])
config = Path(os.environ["XDG_STATE_HOME"]) / "forgecommand" / "config"
with open(fake / "argv.log", "a") as handle:
    handle.write(json.dumps(args) + "\n")


def out(value, code=0):
    print(json.dumps(value))
    sys.exit(code)


def fail(message):
    out({{"error": {{"code": "SETUP_FAILURE", "message": message}}, "schema_version": "1.0"}}, 1)


def opt(name):
    return args[args.index(name) + 1] if name in args else None


if "--json" not in args:
    fail("the wizard always asks for JSON")
if args[:1] == ["status"]:
    if (fake / "started").exists():
        out({{"controller_version": "9.9.9", "rollout_mode": "SHADOW"}})
    out({{"error": {{"code": "DATABASE_MISSING", "message": "No controller database exists yet; start the controller to initialize it."}}, "schema_version": "1.0"}}, 1)
if args[:2] == ["setup", "profile"]:
    out({{"object_id": "profile", "payload": {{"kind": "profile"}}, "payload_sha256": "0" * 64, "schema_version": "1.0"}})
if args[:2] == ["setup", "inspect"]:
    program, folder = opt("--omp-executable"), opt("--omp-configuration-root")
    if not (Path(opt("--profile")).is_file() and all(item is None or os.path.isabs(item) for item in (program, folder))):
        fail("inspect needs the profile and, when given, absolute OMP paths")
    out({{"object_id": "inspection", "payload": {{"omp": program, "folder": folder}}, "payload_sha256": "1" * 64, "schema_version": "1.0"}})
if args[:2] == ["setup", "plan"]:
    inspection = json.loads(Path(opt("--inspection")).read_text())
    if opt("--mode") == "REPAIR" and opt("--only") == "service":
        home = Path(os.environ["HOME"])
        unit_base = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "systemd/user"
        mutations = [{{"action": "WRITE_FILE", "path": str(home / ".local/bin/forgecommand")}},
                     {{"action": "WRITE_FILE", "path": str(unit_base / "forgecommand-workstation.service")}}]
        if os.environ.get("FAKE_PLAN_EXTRA"):
            mutations.append({{"action": "WRITE_FILE", "path": str(config / os.environ["FAKE_PLAN_EXTRA"])}})
        digest = hashlib.sha256(b"repair-service").hexdigest()
        out({{"object_id": "plan", "payload": {{"kind": "WorkstationSetupPlan", "mode": "REPAIR", "scope": "SERVICE", "mutations": mutations, "confirmations": {ids}}},
              "payload_sha256": digest, "schema_version": "1.0"}})
    if opt("--mode") != "CLEAN":
        fail("only CLEAN and a service-only REPAIR are planned here")
    if (config / "controller.json").exists() or (Path(os.environ["HOME"]) / ".local/bin/forgecommand").exists():
        fail("setup: CLEAN requires every managed target to be absent")
    digest = hashlib.sha256(("plan:" + inspection["payload"]["omp"]).encode()).hexdigest()
    mutations = [{{"action": "WRITE_FILE", "path": str(config / "controller.json")}},
                 {{"action": "WRITE_FILE", "path": str(Path(os.environ["HOME"]) / ".local/bin/forgecommand")}}]
    out({{"object_id": "plan", "payload": {{"kind": "WorkstationSetupPlan", "mutations": mutations, "confirmations": {ids}}}, "payload_sha256": digest, "schema_version": "1.0"}})
if args[:3] == ["setup", "setting", "list"]:
    roots = json.loads((fake / "roots.json").read_text()) if (fake / "roots.json").exists() else []
    out({{"settings": [{{"key": "project_roots", "current": roots}}]}})
if args[:2] == ["account", "list"]:
    if not (fake / "accounts").exists():
        out({{"error": {{"code": "DATABASE_MISSING", "message": "No controller database exists."}}}}, 1)
    count = (fake / "accounts").read_text().strip()
    if count == "broken":
        fail("the database cannot be read")
    out({{"accounts": [{{"account_id": f"a{{i}}", "removed": False}} for i in range(int(count))]}})
if args[:3] == ["setup", "setting", "project_roots"]:
    allowed = opt("--allowed")
    if (fake / "setting-refuse").exists():
        fail("That folder cannot be used for project_roots. It is not owned by the controller's account.")
    digest = hashlib.sha256(("root:" + str(opt("--add")) + str(allowed)).encode()).hexdigest()
    if "--plan" in args:
        out({{"status": "PLAN", "digest": digest, "takes_effect": "for new work, at once", "key": "project_roots"}}, 4)
    if opt("--confirm") != digest:
        fail("That digest is not this change's digest.")
    (fake / "roots.json").write_text(json.dumps([{{"path": opt("--add"), "allowed": allowed}}]))
    out({{"status": "SETTING_CHANGED"}})
if args[:2] == ["repo", "add"]:
    if opt("--visibility") not in ("public", "private", "internal"):
        fail("Say whether the repository is public, private or internal (--visibility).")
    registry = config / "repositories.json"
    existing = sorted(json.loads(registry.read_text())["repositories"]) if registry.exists() else []
    entry = {{"local_checkout": args[2], "remote_url": "https://git.example.test/example/project.git", "default_branch": "main", "visibility": opt("--visibility"), "provider": "gitlab"}}
    digest = hashlib.sha256(("repo:" + args[2] + str(opt("--visibility"))).encode()).hexdigest()
    if "--plan" in args:
        out({{"status": "PLAN", "digest": digest, "entry": entry, "before": {{"repository_ids": existing}},
              "after": {{"repository_ids": sorted([*existing, "example/project"])}}}}, 4)
    if opt("--confirm") != digest:
        fail("That digest is not this change's digest.")
    if (fake / "controller-running").exists() and (fake / "control-socket").exists():      # FC-REPO-ADD-LIVE b2: registered through the running controller's control socket
        config.mkdir(parents=True, exist_ok=True)
        registry.write_text(json.dumps({{"repositories": {{"example/project": entry}}}}))
        out({{"status": "ADDED", "next": ["The running controller uses it from the next dispatch cycle."]}})
    if (fake / "controller-running").exists():
        code = "NO_CONTROL_SOCKET" if (fake / "serving").exists() else "CONTROLLER_RUNNING"
        out({{"error": {{"code": code, "message": "A ForgeCommand controller holds this controller's lock: process 1."}}, "schema_version": "1.0"}}, 1)
    config.mkdir(parents=True, exist_ok=True)
    registry.write_text(json.dumps({{"repositories": {{"example/project": entry}}}}))
    out({{"status": "ADDED"}})
if args[:2] == ["setup", "apply"]:
    plan = json.loads(Path(opt("--plan")).read_text())
    given = [args[i + 1] for i, word in enumerate(args) if word == "--confirm-id"]
    if opt("--confirm") != plan["payload_sha256"]:
        fail("setup: the confirmation does not match the plan digest")
    if sorted(given) != sorted(plan["payload"]["confirmations"]):
        fail("setup: exact setup confirmation IDs are required")
    if plan["payload"].get("scope") == "SERVICE":
        for item in plan["payload"]["mutations"]:
            Path(item["path"]).parent.mkdir(parents=True, exist_ok=True)
            if item["path"].endswith(".service"):
                launcher = [m["path"] for m in plan["payload"]["mutations"] if not m["path"].endswith(".service")][0]
                Path(item["path"]).write_text("[Service]\nEnvironment=PATH=/usr/bin:/bin\nExecStart=" + launcher + " serve --control-socket /srv/x/control.sock\n")
            else:
                Path(item["path"]).write_text("#!/bin/sh\nexec " + shlex.quote({python!r}) + " -B -P -m forgecommand.cli \"$@\"\n")
        out({{"status": "APPLIED"}})
    config.mkdir(parents=True, exist_ok=True)
    (config / "controller.json").write_text("{{}}\n")
    out({{"status": "APPLIED"}})
fail("unexpected command " + " ".join(args))
'''


class Clock:
    """A clock the injected ``sleep`` moves, so a 30-second wait takes no time."""

    def __init__(self, on_sleep: Callable[[int], None] | None = None) -> None:
        self.now = 0.0
        self.sleeps = 0
        self.on_sleep = on_sleep

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.sleeps += 1
        if self.on_sleep is not None:
            self.on_sleep(self.sleeps)


class Replies:
    """Scripted typed answers; running out is a test failure (a step must not ask more than the test expects)."""

    def __init__(self, *replies: str) -> None:
        self.replies = list(replies)
        self.prompts: list[str] = []

    def __call__(self, prompt: str) -> str:
        if prompt.startswith("Choose "):
            return "3"                                    # the failure menu: exit, which is what a test that is done with a step wants
        self.prompts.append(prompt)
        assert self.replies, f"unexpected question: {prompt}"
        return self.replies.pop(0)


class World(unittest.TestCase):
    def setUp(self) -> None:
        fakes.use_path_shim(self)
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        top = Path(self._temporary.name)
        self.base = top / "world"
        self.fake = top / "fake"
        self.bin = self.base / "bin"
        self.home = self.base / "home"
        self.state = self.base / "xdg-state"
        self.state_root = self.base / "wizard-state"
        self.config = self.state / "forgecommand" / "config"
        self.tool = self.bin / "agent-tool"
        self.folder = self.base / "agent-config"
        for path in (self.fake, self.bin, self.home, self.folder):
            path.mkdir(parents=True)
        self.write_program(self.bin / "forgecommand", FAKE.format(python=sys.executable, ids=json.dumps(IDS)))
        self.write_program(self.tool, "#!/bin/sh\nexit 0\n")
        self.write_program(self.bin / "git", "#!/bin/sh\nexit 0\n")        # the program setup resolves for the service PATH
        self.write_program(self.bin / "systemctl", "#!/bin/sh\nexit 99\n")        # present for `which`; the tests never run it

    @staticmethod
    def write_program(path: Path, body: str) -> None:
        path.write_text(body)
        path.chmod(0o755)

    def env(self) -> dict[str, str]:
        return {"PATH": str(self.bin), "HOME": str(self.home), "XDG_STATE_HOME": str(self.state), "FAKE_DIR": str(self.fake), "TERM": "dumb"}

    def calls(self) -> list[list[str]]:
        log = self.fake / "argv.log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def words(self, *prefix: str) -> list[list[str]]:
        return [call for call in self.calls() if call[: len(prefix)] == list(prefix)]

    def configured(self) -> None:
        self.config.mkdir(parents=True)
        (self.config / "controller.json").write_text("{}\n")

    def registered(self) -> None:
        (self.config / "repositories.json").write_text(json.dumps({"repositories": {"example/project": {}}}))

    def serviced(self) -> None:
        """The launcher and the user unit exist (an install that is whole)."""
        launcher, unit = self.service_paths()
        for path, text in ((launcher, self.launcher_text(sys.executable)), (unit, self.unit_text(launcher))):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    @staticmethod
    def launcher_text(python: object) -> str:
        return f"#!/bin/sh\nexec {shlex.quote(str(python))} -B -P -m forgecommand.cli \"$@\"\n"

    @staticmethod
    def unit_text(launcher: object) -> str:
        return f"[Unit]\nDescription=x\n\n[Service]\nEnvironment=PATH=/usr/bin:/bin\nExecStart={launcher} --root /srv/x serve --host 127.0.0.1 --control-socket /srv/x/control.sock\n"

    def service_paths(self) -> tuple[Path, Path]:
        return self.home / ".local/bin/forgecommand", self.home / ".config/systemd/user" / UNIT

    def start(self) -> None:
        (self.fake / "started").write_text("")

    def probe(self, argv: list[str], _env: dict[str, str]) -> tuple[int, str]:
        """``systemctl --user is-active``: active exactly when the fake service was started."""
        self.assertEqual(argv[1:], ["--user", "is-active", UNIT])
        self.probes = getattr(self, "probes", 0) + 1
        return (0, "active") if (self.fake / "started").exists() else (3, "inactive")

    def tree(self) -> set[Path]:
        return set(self.base.rglob("*"))

    def run_steps(self, steps: tuple[sw.Step, ...], *, answers: sw.Answers | None = None, reply: Replies | None = None, env: dict[str, str] | None = None,
                  offered: dict[str, str] | None = None) -> tuple[int, str]:
        out = io.StringIO()
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root, runner=sw.CommandRunner(env or self.env()),
                             answers=answers, interactive=answers is None, read_line=reply,
                             completion=lambda: sw.FactResult(True, "Test end."))
        session.offered.update(offered or {})
        code = sw.run_wizard(session)
        return code, out.getvalue()

    def configure(self) -> tuple[sw.Step, ...]:
        return steps_module.install_steps()[:1]

    def service(self, run: Callable[[list[str], dict[str, str]], tuple[int, str]], clock: Clock | None = None, wait: int = 30) -> tuple[sw.Step, ...]:
        clock = clock or Clock()
        return steps_module.install_steps(run=run, clock=clock, sleep=clock.sleep, wait_seconds=wait, probe=self.probe)[3:]

    def answers(self, *, confirm: dict[str, bool] | None = None, **inputs: dict[str, object]) -> sw.Answers:
        return sw.Answers(confirmations=confirm or {}, inputs=inputs)  # type: ignore[arg-type]

    def good_inputs(self, **more: object) -> dict[str, object]:
        return {"omp_executable": str(self.tool), "omp_configuration_root": str(self.folder), **more}

    def repo_inputs(self, **more: object) -> dict[str, object]:
        return {"repository_path": "/home/example/project", "repository_visibility": "private", "register_repository": True, **more}

    def assert_nothing_dangerous(self) -> None:
        for call in self.calls():
            self.assertNotIn("--yes", call)
            self.assertNotIn("-y", call)
            self.assertNotIn("sudo", call)


class RegistrationTests(unittest.TestCase):
    def test_the_two_steps_are_registered_in_their_phases_in_the_fixed_order(self) -> None:
        steps = sw.ordered_steps(sw.default_steps())
        names = [step.name for step in steps]
        self.assertEqual(names[:8], ["python", "git", "sandbox", "agent-program", "configure", "repository", "project-locations", "service"])
        phases = {step.name: step.phase for step in steps}
        self.assertEqual((phases["configure"], phases["repository"], phases["service"]), ("install and configure", "install and configure", "service and readiness"))
        self.assertLess(names.index("service"), names.index("model-server"))
        for name in ("configure", "repository", "service"):
            self.assertFalse(next(step for step in steps if step.name == name).never_in_answers)


class OwnConfigurationFolderTests(World):
    """R22: ForgeCommand writes each run's configuration itself, so the wizard asks for no agent configuration folder."""

    def own(self) -> Path:
        return self.state / "forgecommand" / "agent-tool-config"

    def inspected(self) -> str:
        words = self.words("setup", "inspect")[0]
        return words[words.index("--omp-configuration-root") + 1]

    def test_a_person_is_not_asked_and_an_empty_private_folder_is_made_after_the_yes(self) -> None:
        reply = Replies(str(self.tool), "yes")
        code, text = self.run_steps(self.configure(), reply=reply)
        self.assertEqual(code, 0, text)
        self.assertIn("ForgeCommand writes each run's configuration itself", text)
        self.assertFalse(any("configuration folder" in prompt for prompt in reply.prompts), reply.prompts)
        self.assertEqual(str(self.own()), self.inspected())
        self.assertIn(f"create folder: {self.own()}", text)
        self.assertEqual(stat.S_IMODE(self.own().stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.own().parent.stat().st_mode), 0o700)
        self.assertEqual([], list(self.own().iterdir()))

    def test_without_a_yes_no_folder_is_made(self) -> None:
        code, text = self.run_steps(self.configure(), reply=Replies(str(self.tool), "no"))
        self.assertEqual(code, 1, text)
        self.assertFalse(self.own().exists())

    def test_an_answers_file_without_the_key_uses_the_own_folder(self) -> None:
        code, text = self.run_steps(self.configure(), answers=self.answers(configure={"omp_executable": str(self.tool), "apply_setup": True}))
        self.assertEqual(code, 0, text)
        self.assertEqual(str(self.own()), self.inspected())
        self.assertTrue(self.own().is_dir())

    def test_a_link_in_the_folders_place_is_refused(self) -> None:
        self.own().parent.mkdir(parents=True)
        self.own().symlink_to(self.folder)
        code, text = self.run_steps(self.configure(), answers=self.answers(configure={"omp_executable": str(self.tool), "apply_setup": True}))
        self.assertEqual(code, 1)
        self.assertIn("it may be a link or a file", text)
        self.assertEqual(self.words("setup", "apply"), [])

    def test_an_earlier_recorded_folder_is_kept_without_asking(self) -> None:
        step = self.configure()[0]
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.state_root, runner=sw.CommandRunner(self.env()),
                             answers=None, interactive=True, read_line=Replies(str(self.tool), "yes"))
        context = sw.StepContext(session, step)
        context.previous = {"omp_configuration_root": str(self.folder)}
        step.act(context)
        self.assertEqual(str(self.folder), self.inspected())
        self.assertFalse(self.own().exists())

    def test_the_real_setup_accepts_the_folder_made_before_it_runs(self) -> None:
        from forgecommand import workstation_setup as ws
        env = {"HOME": str(self.home), "XDG_STATE_HOME": str(self.state)}
        own = self.own()
        steps_module._make_own_config_folder(own)
        config, state = ws.xdg_paths(env)
        inspection = ws.inspect(ws.deployment_profile(), config_root=config, state_root=state, env=env, omp_executable=self.tool, omp_configuration_root=own,
                                git_executable=self.bin / "git")
        plan = ws.plan(inspection, mode="CLEAN")
        payload = plan["payload"]
        ws.apply(plan, confirmation=plan["payload_sha256"], confirmation_ids=payload["confirmations"])
        body = json.loads((config / "controller.json").read_text())
        self.assertEqual(str(own), body["omp_configuration_root"])


class ConfigureTests(World):
    def test_answers_file_run_writes_only_in_the_state_root_and_applies_the_plans_own_digest(self) -> None:
        before = self.tree()
        answers = self.answers(configure=self.good_inputs(apply_setup=True))
        code, text = self.run_steps(self.configure(), answers=answers)
        self.assertEqual(code, 0, text)
        self.assertIn("Done: The controller's configuration was written to", text)
        plan = json.loads((self.state_root / "setup-plan.json").read_text())
        applied = self.words("setup", "apply")
        self.assertEqual(len(applied), 1)
        command = applied[0]
        self.assertEqual(command[command.index("--confirm") + 1], plan["payload_sha256"])
        self.assertEqual([command[i + 1] for i, word in enumerate(command) if word == "--confirm-id"], IDS)
        self.assertEqual(command[command.index("--plan") + 1], str(self.state_root / "setup-plan.json"))
        self.assertEqual([call[:2] for call in self.calls()].count(["setup", "plan"]), 1)
        plan_call = self.words("setup", "plan")[0]
        self.assertEqual(plan_call[plan_call.index("--mode") + 1], "CLEAN")
        inspect = self.words("setup", "inspect")[0]
        self.assertEqual(inspect[inspect.index("--omp-executable") + 1], str(self.tool))
        self.assertEqual(inspect[inspect.index("--omp-configuration-root") + 1], str(self.folder))
        # The wizard's own files are in its state root, readable only by the person; the only other new thing is what the (fake) apply wrote.
        for name in ("setup-profile.json", "setup-inspection.json", "setup-plan.json", "wizard.json"):
            mode = stat.S_IMODE((self.state_root / name).stat().st_mode)
            self.assertEqual(mode, 0o600, name)
        self.assertEqual(stat.S_IMODE(self.state_root.stat().st_mode), 0o700)
        for path in self.tree() - before:
            inside = self.state_root in path.parents or path == self.state_root or self.state in (path, *path.parents)
            self.assertTrue(inside, f"written outside the state root: {path}")
        self.assertEqual({path for path in self.tree() - before if self.state in (path, *path.parents)},
                         {self.state, self.state / "forgecommand", self.config, self.config / "controller.json"})
        self.assert_nothing_dangerous()

    def test_the_plan_is_shown_with_its_files_before_anything_is_written(self) -> None:
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)))
        self.assertEqual(code, 0, text)
        self.assertIn("Nothing has been written yet", text)
        self.assertIn(str(self.config / "controller.json"), text)
        self.assertIn(str(self.home / ".local/bin/forgecommand"), text)
        self.assertIn("the user service", text)

    def test_the_confirmation_of_the_step_name_counts_as_an_explicit_true(self) -> None:
        code, text = self.run_steps(self.configure(), answers=self.answers(confirm={"configure": True}, configure=self.good_inputs()))
        self.assertEqual(code, 0, text)
        self.assertEqual(len(self.words("setup", "apply")), 1)

    def test_without_an_explicit_true_nothing_is_applied_and_no_confirm_flag_is_used(self) -> None:
        for given in ({}, {"apply_setup": False}):
            with self.subTest(given=given):
                answers = self.answers(configure=self.good_inputs(**given))
                code, text = self.run_steps(self.configure(), answers=answers)
                self.assertEqual(code, 1)
                self.assertIn("Needs you", text)
                self.assertIn("apply_setup", text)
                self.assertIn("nothing was changed", text)
        self.assertEqual(self.words("setup", "apply"), [])
        self.assertFalse(any("--confirm" in call or "--confirm-id" in call for call in self.calls()))
        self.assertFalse((self.config / "controller.json").exists())
        self.assert_nothing_dangerous()

    def test_a_text_yes_in_the_answers_file_is_refused(self) -> None:
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup="yes")))
        self.assertEqual(code, 1)
        self.assertIn("must be exactly true or false", text)
        self.assertEqual(self.words("setup", "apply"), [])

    def test_the_answers_file_must_give_the_program(self) -> None:
        given = {key: value for key, value in self.good_inputs(apply_setup=True).items() if key != "omp_executable"}
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=given))
        self.assertEqual(code, 1)
        self.assertIn("no answer 'omp_executable'", text)
        self.assertEqual(self.calls(), [])

    def test_git_missing_from_path_is_refused_before_any_command_runs(self) -> None:
        env = {**self.env(), "PATH": str(self.base / "no-git-here")}
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)), env=env)
        self.assertEqual(code, 1)
        self.assertIn("Install Git, or put it on PATH, then choose retry", text)
        self.assertEqual(self.calls(), [])

    def test_the_resolved_git_is_passed_to_setup_inspect(self) -> None:
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)))
        self.assertEqual(code, 0, text)
        inspect = self.words("setup", "inspect")[0]
        self.assertTrue(inspect[inspect.index("--git-executable") + 1].startswith("/"))

    def test_bad_paths_are_refused_before_any_command_runs(self) -> None:
        plain = self.base / "not-runnable"
        plain.write_text("x")
        cases = {"relative": ("agent-tool", str(self.folder), "full path"), "missing program": (str(self.bin / "nope"), str(self.folder), "not a program that can be run"),
                 "not runnable": (str(plain), str(self.folder), "not a program that can be run"),
                 "relative folder": (str(self.tool), "agent-config", "full path"), "missing folder": (str(self.tool), str(self.base / "nope"), "does not exist"),
                 "folder is a file": (str(self.tool), str(plain), "is not a folder")}
        for label, (program, folder, words) in cases.items():
            with self.subTest(label):
                answers = self.answers(configure={"omp_executable": program, "omp_configuration_root": folder, "apply_setup": True})
                code, text = self.run_steps(self.configure(), answers=answers)
                self.assertEqual(code, 1)
                self.assertIn(words, text)
        self.assertEqual(self.calls(), [])

    def test_interactive_default_is_the_agent_program_answer_resolved_to_a_full_path(self) -> None:
        reply = Replies("", "yes")
        code, text = self.run_steps(self.configure(), reply=reply, offered={"agent_program": "agent-tool"})
        self.assertEqual(code, 0, text)
        self.assertIn(f"[{self.tool}]", reply.prompts[0])
        inspect = self.words("setup", "inspect")[0]
        self.assertEqual(inspect[inspect.index("--omp-executable") + 1], str(self.tool))

    def test_interactive_with_no_yes_changes_nothing(self) -> None:
        for answer in ("no", "", "yess", "y es"):
            with self.subTest(answer=answer):
                code, text = self.run_steps(self.configure(), reply=Replies(str(self.tool), *([answer] if answer == "no" else [answer, "no"])))    # an unknown reply is asked again
                self.assertEqual(code, 1)
                self.assertIn("You did not say yes, so nothing was changed", text)
        self.assertEqual(self.words("setup", "apply"), [])
        self.assertFalse(any("--confirm" in call for call in self.calls()))
        self.assertFalse((self.config / "controller.json").exists())
        self.assert_nothing_dangerous()

    def test_interactive_yes_applies_with_the_digest_and_the_plans_ids(self) -> None:
        code, text = self.run_steps(self.configure(), reply=Replies(str(self.tool), "yes"))
        self.assertEqual(code, 0, text)
        command = self.words("setup", "apply")[0]
        plan = json.loads((self.state_root / "setup-plan.json").read_text())
        self.assertEqual(command[command.index("--confirm") + 1], plan["payload_sha256"])
        self.assertEqual(command.count("--confirm"), 1)
        self.assertEqual(command.count("--confirm-id"), 4)
        self.assertNotIn("--actor", command)                     # ECO-D-286: the setup record keeps the signed-in account, so no label is passed
        self.assert_nothing_dangerous()

    def test_the_program_prompt_says_it_is_not_the_configuration(self) -> None:
        reply = Replies("", "yes")
        code, text = self.run_steps(self.configure(), reply=reply, offered={"agent_program": "agent-tool"})
        self.assertEqual(code, 0, text)
        self.assertIn("the program's path, not its configuration", reply.prompts[0])

    def test_one_true_statement_after_writing_never_already_configured(self) -> None:
        code, text = self.run_steps(self.configure(), reply=Replies(str(self.tool), "yes"))
        self.assertEqual(code, 0, text)
        self.assertIn("was written to", text)
        self.assertIn("Setup never starts a service", text)
        self.assertNotIn("already configured", text)
        self.assertNotIn("Written.", text)

    def given_folder(self, folder: Path, **more: object) -> sw.Answers:
        return self.answers(configure=self.good_inputs(omp_configuration_root=str(folder), apply_setup=True, **more))

    def test_an_absent_folder_inside_home_is_created_on_a_yes_with_mode_0700(self) -> None:
        folder = self.home / ".agent" / "settings"
        code, text = self.run_steps(self.configure(), answers=self.given_folder(folder, create_configuration_folder=True))
        self.assertEqual(code, 0, text)
        self.assertTrue(folder.is_dir())
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        self.assertIn(str(folder), self.words("setup", "inspect")[0])

    def test_an_absent_folder_is_not_created_on_a_no_or_outside_home(self) -> None:
        inside = self.home / ".agent"
        code, text = self.run_steps(self.configure(), answers=self.given_folder(inside, create_configuration_folder=False))
        self.assertEqual(code, 1)
        self.assertFalse(inside.exists())
        self.assertIn("you chose not to create it", text)
        outside = self.base / "elsewhere" / "settings"
        code, text = self.run_steps(self.configure(), answers=self.given_folder(outside))
        self.assertEqual(code, 1)
        self.assertFalse(outside.exists())
        self.assertIn("only creates folders inside your home folder", text)
        self.assertEqual(self.calls(), [])

    def test_a_recorded_folder_that_cannot_be_used_gives_way_to_the_own_folder_on_retry(self) -> None:
        step = self.configure()[0]
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.state_root, runner=sw.CommandRunner(self.env()),
                             answers=None, interactive=True, read_line=Replies(str(self.tool), "yes"))
        context = sw.StepContext(session, step)
        context.previous = {"omp_configuration_root": str(self.base / "gone" / "settings")}
        with self.assertRaisesRegex(sw.WizardError, "ForgeCommand uses a folder of its own instead"):
            step.act(context)
        step.act(context)
        words = self.words("setup", "inspect")[0]
        self.assertEqual(str(self.state / "forgecommand" / "agent-tool-config"), words[words.index("--omp-configuration-root") + 1])

    def test_an_answers_file_never_creates_the_folder_unasked(self) -> None:
        folder = self.home / ".agent"
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(omp_configuration_root=str(folder), apply_setup=True)))
        self.assertEqual(code, 1)
        self.assertFalse(folder.exists())

    def test_an_existing_install_is_done_and_never_planned_or_overwritten(self) -> None:
        self.configured()
        self.serviced()
        before = (self.config / "controller.json").read_bytes()
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)))
        self.assertEqual(code, 0, text)
        self.assertIn("already configured", text)
        self.assertIn("setup setting", text)
        self.assertIn("setup endpoint", text)
        self.assertNotIn("--mode REPAIR", text)
        self.assertNotIn("--resume", text)                   # the wizard is what is running: it never tells the person to run itself
        self.assertEqual(self.calls(), [["status", "--json"]])      # only the closing read of the pause and drain switches
        self.assertEqual((self.config / "controller.json").read_bytes(), before)
        self.assertFalse(self.state_root.joinpath("setup-plan.json").exists())

    def test_an_install_that_appears_before_the_act_is_refused_with_the_upgrade_words(self) -> None:
        self.configured()
        self.serviced()
        step = self.configure()[0]
        session = sw.Session(steps=(step,), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(self.env()), answers=self.answers(configure=self.good_inputs(apply_setup=True)), interactive=False)
        with self.assertRaises(sw.WizardError) as caught:
            step.act(sw.StepContext(session, step))
        self.assertIn("setup setting", str(caught.exception))
        self.assertNotIn("--resume", str(caught.exception))
        self.assertEqual(self.calls(), [])

    def test_a_partial_install_is_refused_by_the_plan_with_the_upgrade_words(self) -> None:
        launcher = self.home / ".local/bin/forgecommand"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\n")
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)))
        self.assertEqual(code, 1)
        self.assertIn("setup setting", text)
        self.assertNotIn("--resume", [line for line in text.splitlines() if line.startswith("Failed:")][0])
        self.assertEqual(self.words("setup", "apply"), [])
        self.assertFalse((self.config / "controller.json").exists())

    def test_forgecommand_root_is_honoured_and_read_only(self) -> None:
        elsewhere = self.base / "elsewhere"
        (elsewhere / "config").mkdir(parents=True)
        (elsewhere / "config" / "controller.json").write_text("{}")
        self.serviced()
        env = {**self.env(), "FORGECOMMAND_ROOT": str(elsewhere)}
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)), env=env)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.calls(), [["status", "--json"]])      # only the closing read of the pause and drain switches
        env["FORGECOMMAND_ROOT"] = "relative/root"
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)), env=env)
        self.assertEqual(code, 1)
        self.assertIn("absolute path", text)

    def test_a_command_that_fails_is_a_failed_step_with_its_own_words(self) -> None:
        (self.home / ".local/bin").mkdir(parents=True)
        self.write_program(self.home / ".local/bin/forgecommand", "#!/bin/sh\n")
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)))
        self.assertEqual(code, 1)
        self.assertIn("Failed:", text)
        self.assertNotIn("Complete:", text.replace("Not complete", ""))


class RepairServiceFilesTests(World):
    """After `setup reset` the configuration is kept but the launcher and the user unit are gone: the wizard offers a service-only REPAIR itself."""

    def repair_run(self, **kwargs: object) -> tuple[int, str]:
        if not (self.config / "controller.json").exists():
            self.configured()
        return self.run_steps(self.configure(), **kwargs)  # type: ignore[arg-type]

    def test_a_missing_unit_and_launcher_are_not_done_and_named_plainly(self) -> None:
        self.configured()
        code, text = self.run_steps(self.configure(), reply=Replies("no"))
        self.assertEqual(code, 1)
        launcher, unit = self.service_paths()
        self.assertIn("Not done: The controller's configuration exists", text)
        self.assertIn("the launcher and the service unit are missing", text)
        self.assertIn(str(launcher), text)
        self.assertIn(str(unit), text)
        self.assertIn("setup reset", text)
        self.serviced()
        unit.unlink()
        code, text = self.run_steps(self.configure(), reply=Replies("no"))
        self.assertIn("but the service unit is missing", text)
        self.assertNotIn("the launcher and the service unit are missing", text)

    def test_the_plan_is_shown_then_a_yes_applies_a_service_only_repair_with_the_plans_digest_and_ids(self) -> None:
        reply = Replies("yes")
        code, text = self.repair_run(reply=reply)
        self.assertEqual(code, 0, text)
        launcher, unit = self.service_paths()
        self.assertIn(f"The launcher: {launcher}", text)
        self.assertIn(f"The service unit: {unit}", text)
        self.assertIn("your configuration files are not touched", text)
        self.assertIn("Your answer", text)                       # the ask is set apart from the information above it
        self.assertEqual(len(reply.prompts), 1)
        self.assertTrue(reply.prompts[0].startswith("Write the launcher and the service unit?"), reply.prompts)
        plan_call = self.words("setup", "plan")[0]
        self.assertEqual(plan_call[plan_call.index("--mode") + 1], "REPAIR")
        self.assertEqual(plan_call[plan_call.index("--only") + 1], "service")
        inspect = self.words("setup", "inspect")[0]
        self.assertNotIn("--omp-executable", inspect)             # the agent tool's paths are not asked again for a plan that never writes controller.json
        apply_call = self.words("setup", "apply")[0]
        plan = json.loads((self.state_root / "setup-service-plan.json").read_text())
        self.assertEqual(apply_call[apply_call.index("--confirm") + 1], plan["payload_sha256"])
        self.assertEqual(apply_call.count("--confirm-id"), 4)
        self.assertNotIn("--actor", apply_call)                  # ECO-D-286: the repair apply passes no operator label either
        self.assertTrue(launcher.exists() and unit.exists())
        self.assertEqual((self.config / "controller.json").read_text(), "{}\n")       # untouched
        self.assertIn("were written again", text)
        self.assertIn("configuration at", text)
        self.assertIn("was not touched", text)
        self.assertNotIn("Nothing has been written yet. Applying this plan creates", text)
        self.assert_nothing_dangerous()

    def test_without_a_yes_nothing_is_applied_and_nothing_is_written(self) -> None:
        for given in ("no", ""):
            with self.subTest(answer=given):
                code, text = self.repair_run(reply=Replies(*([given] if given == "no" else [given, "no"])))
                self.assertEqual(code, 1)
                self.assertIn("You did not say yes, so nothing was changed", text)
        self.assertEqual(self.words("setup", "apply"), [])
        self.assertFalse(any("--confirm" in call for call in self.calls()))
        for path in self.service_paths():
            self.assertFalse(path.exists())

    def test_an_answers_file_needs_its_own_explicit_true(self) -> None:
        self.configured()
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)))
        self.assertEqual(code, 1)                                  # apply_setup is the first-install key, not this one
        self.assertIn("repair_service", text)
        self.assertEqual(self.words("setup", "apply"), [])
        code, text = self.run_steps(self.configure(), answers=self.answers(configure={"repair_service": True}))
        self.assertEqual(code, 0, text)
        self.assertEqual(len(self.words("setup", "apply")), 1)

    def test_a_plan_that_lists_anything_but_the_launcher_and_the_unit_is_refused_unseen(self) -> None:
        self.configured()
        env = {**self.env(), "FAKE_PLAN_EXTRA": "controller.json"}
        code, text = self.run_steps(self.configure(), reply=Replies(), env=env)             # no question is asked: the refusal comes first
        self.assertEqual(code, 1)
        self.assertIn("does not list exactly the launcher and the service unit", text)
        self.assertIn("never written by this step", text)
        self.assertEqual(self.words("setup", "apply"), [])
        self.assertEqual((self.config / "controller.json").read_text(), "{}\n")
        for path in self.service_paths():
            self.assertFalse(path.exists())

    def test_a_plan_that_is_not_service_scoped_is_refused(self) -> None:
        self.configured()
        original = steps_module._plan_parts

        def whole_plan(plan: dict[str, object]) -> tuple[str, list[str], list[dict[str, object]]]:
            plan["payload"]["scope"] = "ALL"                     # type: ignore[index]
            return original(plan)

        with mock.patch.object(steps_module, "_plan_parts", whole_plan):
            code, text = self.run_steps(self.configure(), reply=Replies())
        self.assertEqual(code, 1)
        self.assertIn("does not list exactly the launcher and the service unit", text)
        self.assertEqual(self.words("setup", "apply"), [])

    def test_both_files_present_is_done_with_todays_words_and_nothing_runs(self) -> None:
        self.configured()
        self.serviced()
        code, text = self.run_steps(self.configure(), reply=Replies("keep"))      # FC-49j1b: a configuration found from an earlier run asks keep or change
        self.assertEqual(code, 0, text)
        self.assertIn("Done: The controller's configuration exists at", text)
        self.assertIn("already configured here", text)
        self.assertEqual(self.calls(), [["status", "--json"]])      # only the closing read of the pause and drain switches

    def test_a_failed_apply_is_a_failed_step_with_its_own_words(self) -> None:
        self.configured()
        self.write_program(self.bin / "forgecommand", (self.bin / "forgecommand").read_text().replace('"setup", "apply"]', '"setup", "apply-never"]'))
        code, text = self.run_steps(self.configure(), reply=Replies("yes"))
        self.assertEqual(code, 1)
        self.assertIn("Failed:", text)
        for path in self.service_paths():
            self.assertFalse(path.exists())

    def test_the_service_step_reloads_before_it_enables_and_a_reload_failure_stops_it(self) -> None:
        self.configured()
        order: list[str] = []

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            order.append(argv[2])
            if argv[2] == "enable":
                self.start()
            return 0, ""

        clock = Clock()
        steps = steps_module.install_steps(run=run, clock=clock, sleep=clock.sleep, probe=self.probe)[3:]
        code, text = self.run_steps(steps, answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 0, text)
        self.assertEqual(order, ["daemon-reload", "enable"])
        (self.fake / "started").unlink()
        order.clear()

        def failing(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            order.append(argv[2])
            return 1, "Failed to reload: Access denied"

        steps = steps_module.install_steps(run=failing, clock=clock, sleep=clock.sleep, probe=self.probe)[3:]
        code, text = self.run_steps(steps, answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertEqual(order, ["daemon-reload"])                  # nothing is enabled after a failed reload
        self.assertIn("could not reload its unit files, so nothing was started", text)

    def test_no_user_manager_at_the_reload_gives_the_same_fix(self) -> None:
        self.configured()

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            return 1, "Failed to connect to bus: No medium found"

        steps = steps_module.install_steps(run=run, probe=self.probe)[3:]
        code, text = self.run_steps(steps, answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertIn("loginctl enable-linger $USER", text)

    def test_the_whole_reinstall_after_reset_reaches_the_service_without_a_second_configuration(self) -> None:
        self.configured()
        order: list[str] = []

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            order.append(argv[2])
            if argv[2] == "enable":
                self.start()
            return 0, ""

        clock = Clock()
        steps = steps_module.install_steps(run=run, clock=clock, sleep=clock.sleep, probe=self.probe)
        self.registered()
        answers = self.answers(configure={"repair_service": True}, service={"start_service": True})
        code, text = self.run_steps(steps, answers=answers)
        self.assertEqual(code, 0, text)
        self.assertEqual(order, ["daemon-reload", "enable"])
        self.assertEqual(self.words("setup", "plan")[0][-5:-1], ["--mode", "REPAIR", "--only", "service"])
        self.assertEqual((self.config / "controller.json").read_text(), "{}\n")


class StaleServiceFileTests(World):
    """A launcher or unit that exists but belongs to another release needs repair, shown as now/after, never written without the plan and a yes."""

    def stale_run(self, reply: Replies) -> tuple[int, str]:
        return self.run_steps(self.configure(), reply=reply)

    def test_a_launcher_naming_a_deleted_python_needs_repair_and_the_plan_shows_now_and_after(self) -> None:
        self.configured()
        self.serviced()
        launcher, _unit = self.service_paths()
        gone = self.base / "old-release/venv/bin/python"
        launcher.write_text(self.launcher_text(gone))
        code, text = self.stale_run(Replies("no"))
        self.assertEqual(code, 1)
        self.assertIn("Not done:", text)
        self.assertIn(f"now: {gone} (not found)", text)
        self.assertIn(f"after: {sys.executable}", text)
        self.assertIn("setup", [call[0] for call in self.calls()])
        self.assertEqual(launcher.read_text(), self.launcher_text(gone))      # nothing written without a yes
        code, text = self.stale_run(Replies("yes"))
        self.assertEqual(code, 0, text)
        self.assertIn("after: " + sys.executable, text)
        self.assertEqual((self.config / "controller.json").read_text(), "{}\n")

    def upgrade_text(self) -> tuple[str, Path, Path, Path]:
        """The upgrade form: both files exist, the launcher runs a Python that is gone and the unit has no control socket."""
        self.configured()
        self.serviced()
        launcher, unit = self.service_paths()
        gone = self.base / "old-release/venv/bin/python"
        launcher.write_text(self.launcher_text(gone))
        unit.write_text(self.unit_text(launcher).replace(" --control-socket /srv/x/control.sock", ""))
        code, text = self.stale_run(Replies("no"))
        self.assertEqual(code, 1)
        return text, launcher, unit, gone

    def test_the_upgrade_form_says_each_fact_once_and_asks_a_short_question(self) -> None:
        text, launcher, unit, gone = self.upgrade_text()
        outside_plan = "\n".join(line for line in text.splitlines() if "write file:" not in line)
        for path in (launcher, unit, gone, sys.executable):
            self.assertLessEqual(outside_plan.count(str(path)), 1, f"{path} is said more than once:\n{text}")
        self.assertEqual(outside_plan.count("so `repo add` cannot reach the running service"), 1, text)
        self.assertIn("starts the controller through", text)            # what the new unit does, not the launcher's path
        self.assertNotIn("A missing file is usual", text)               # both files exist: that sentence would be untrue
        self.assertNotIn("ForgeCommand is configured", text)            # a title above a Not done badge reads as a contradiction

    def test_the_consent_line_names_only_what_this_step_writes(self) -> None:
        text, _launcher, _unit, _gone = self.upgrade_text()
        self.assertNotIn("writing the configuration", text)             # the step leaves the configuration untouched, so the yes never names it
        yes = [line for line in text.splitlines() if line.strip().startswith("yes:")]
        self.assertEqual(len(yes), 1, text)
        self.assertIn("only the files listed", yes[0])
        self.assertIn("Write the launcher command", text)               # the numbered steps say what is written, in short plain lines
        self.assertIn("Write the user service", text)

    def test_a_unit_naming_another_releases_launcher_needs_repair(self) -> None:
        self.configured()
        self.serviced()
        launcher, unit = self.service_paths()
        other = self.base / "other-release/bin/forgecommand"
        unit.write_text(self.unit_text(other))
        code, text = self.stale_run(Replies("no"))
        self.assertEqual(code, 1)
        self.assertIn("the service unit needs to be written again", text)
        self.assertIn(f"now: starts {other}", text)
        self.assertIn("after: starts the controller through", text)
        self.assertNotIn("The launcher at", text)

    def test_an_unreadable_or_unparseable_file_needs_repair(self) -> None:
        self.configured()
        self.serviced()
        launcher, _unit = self.service_paths()
        launcher.write_text("#!/bin/sh\n# nothing to run\n")
        code, text = self.stale_run(Replies("no"))
        self.assertEqual(code, 1)
        self.assertIn("now: unreadable or not in the form setup writes", text)

    def test_correct_files_are_still_done(self) -> None:
        self.configured()
        self.serviced()
        code, text = self.stale_run(Replies("keep"))
        self.assertEqual(code, 0, text)
        self.assertEqual(self.words("setup", "plan"), [])


class ServiceTests(World):
    def runner(self, *, code: int = 0, text: str = "", start: bool = True) -> tuple[Callable[[list[str], dict[str, str]], tuple[int, str]], list[list[str]]]:
        seen: list[list[str]] = []

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            seen.append(argv)
            if argv[2] == "daemon-reload":
                return 0, ""
            if start and code == 0:
                self.start()
            return code, text

        return run, seen

    def test_a_readable_database_without_an_active_unit_is_not_done(self) -> None:
        self.configured()
        run, seen = self.runner(code=0)
        inactive = lambda argv, env: (3, "inactive")  # noqa: E731
        clock = Clock()
        steps = steps_module.install_steps(run=run, clock=clock, sleep=clock.sleep, wait_seconds=2, probe=inactive)[3:]
        self.start()                                  # the fake `status` answers, as it does from the database alone
        code, text = self.run_steps(steps, answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertIn("is not running", text)
        self.assertEqual(len(seen), 2)                # the step went on to reload and start the unit instead of calling it done

    def test_a_running_controller_is_done_and_nothing_is_started(self) -> None:
        self.configured()
        self.start()
        run, seen = self.runner()
        code, text = self.run_steps(self.service(run), answers=self.answers())
        self.assertEqual(code, 0, text)
        self.assertIn("Done: The controller answers (version 9.9.9", text)
        self.assertEqual(seen, [])

    def test_the_act_is_one_argument_list_after_an_explicit_true_never_a_shell_or_sudo(self) -> None:
        self.configured()
        run, seen = self.runner()
        code, text = self.run_steps(self.service(run), answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 0, text)
        systemctl = str(self.bin / "systemctl")
        self.assertEqual(seen, [[systemctl, "--user", "daemon-reload"], [systemctl, "--user", "enable", "--now", UNIT]])
        self.assertNotIn("sudo", " ".join(seen[0] + seen[1]))
        self.assertIn("systemctl --user daemon-reload", text)
        self.assertIn(f"systemctl --user enable --now {UNIT}", text)
        self.assertIn("Done: The controller answers", text)
        self.assert_nothing_dangerous()

    def test_the_default_runner_passes_a_list_and_never_a_shell(self) -> None:
        completed = subprocess.CompletedProcess(["x"], 0, b"", b"")
        with mock.patch.object(steps_module.subprocess, "run", return_value=completed) as patched:
            steps_module.run_systemctl(["/usr/bin/systemctl", "--user", "enable", "--now", UNIT], {"PATH": ""})
        argv = patched.call_args.args[0]
        self.assertIsInstance(argv, list)
        self.assertFalse(patched.call_args.kwargs.get("shell", False))
        self.assertNotIn("sudo", argv)
        self.assertIsNotNone(patched.call_args.kwargs.get("timeout"))

    def test_without_an_explicit_true_the_service_is_not_started(self) -> None:
        self.configured()
        for given in (self.answers(), self.answers(service={"start_service": False}), self.answers(confirm={"service": False})):
            run, seen = self.runner()
            code, text = self.run_steps(self.service(run), answers=given)
            self.assertEqual(code, 1)
            self.assertIn("Needs you", text)
            self.assertIn("start_service", text)
            self.assertEqual(seen, [])
        run, seen = self.runner()
        code, text = self.run_steps(self.service(run), answers=self.answers(service={"start_service": "true"}))
        self.assertEqual(code, 1)
        self.assertIn("must be exactly true or false", text)
        self.assertEqual(seen, [])

    def test_interactive_no_does_not_start_and_yes_does(self) -> None:
        self.configured()
        for answer in ("no", "", "later"):
            run, seen = self.runner()
            code, text = self.run_steps(self.service(run), reply=Replies(*([answer] if answer == "no" else [answer, "no"])))
            self.assertEqual(code, 1)
            self.assertIn("You did not say yes, so nothing was started", text)
            self.assertEqual(seen, [])
        run, seen = self.runner()
        code, text = self.run_steps(self.service(run), reply=Replies("yes"))
        self.assertEqual(code, 0, text)
        self.assertEqual(len(seen), 2)

    def test_an_unconfigured_install_is_refused_before_asking(self) -> None:
        run, seen = self.runner()
        reply = Replies()
        code, text = self.run_steps(self.service(run), reply=reply)
        self.assertEqual(code, 1)
        self.assertIn("not configured yet", text)
        self.assertEqual((seen, reply.prompts), ([], []))

    def test_no_user_service_manager_gives_the_plain_reason_and_the_exact_fix(self) -> None:
        self.configured()
        for message in ("Failed to connect to bus: No medium found", "Failed to connect to user scope bus via local transport: No such file or directory"):
            run, seen = self.runner(code=1, text=message)
            code, text = self.run_steps(self.service(run), answers=self.answers(service={"start_service": True}))
            self.assertEqual(code, 1)
            self.assertIn("could not reach a systemd user service manager", text)
            self.assertIn("loginctl enable-linger $USER", text)
            self.assertIn("log in through a normal session", text)
            self.assertNotIn("forgecommand serve", text)
            self.assertIn("choose retry", text)
            self.assertEqual(len(seen), 2)
        self.assertNotIn("sudo", text.replace("`sudo -u`", ""))

    def test_a_machine_without_systemctl_gives_the_same_fix(self) -> None:
        self.configured()
        (self.bin / "systemctl").unlink()
        run, seen = self.runner()
        code, text = self.run_steps(self.service(run), answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertIn("loginctl enable-linger $USER", text)
        self.assertNotIn("forgecommand serve", text)
        self.assertEqual(seen, [])

    def test_a_missing_unit_and_a_plain_failure_say_what_to_do(self) -> None:
        self.configured()
        for wording in (f"Failed to enable unit: Unit file {UNIT} does not exist.", f"Failed to enable unit: Unit {UNIT} does not exist.",
                        f"Unit {UNIT} could not be found.", f"Unit {UNIT} not found."):
            with self.subTest(wording=wording):
                run, _ = self.runner(code=1, text=wording)
                code, text = self.run_steps(self.service(run), answers=self.answers(service={"start_service": True}))
                self.assertEqual(code, 1)
                self.assertIn("its unit file is missing", text)
                self.assertIn("run the installer again", text)
                self.assertNotIn("Finish the install and configure step first", text)
                self.assertNotIn("journalctl", text)
        run, _ = self.runner(code=1, text="Job failed. See journal.")
        code, text = self.run_steps(self.service(run), answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertIn(f"journalctl --user -u {UNIT}", text)

    def test_a_failed_start_shows_the_last_service_log_lines(self) -> None:
        self.configured()
        self.write_program(self.bin / "journalctl", "#!/bin/sh\nexit 0\n")
        seen: list[list[str]] = []

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            seen.append(argv)
            if argv[0].endswith("journalctl"):
                return 0, "Nov 09 service[1]: no such file /old/venv/bin/python\nNov 09 service[1]: exited 203/EXEC\n"
            if argv[2] == "daemon-reload":
                return 0, ""
            return 1, "Job failed. See journal."

        code, text = self.run_steps(self.service(run), answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertIn("exited 203/EXEC", text)
        self.assertIn("no such file /old/venv/bin/python", text)
        self.assertIn(f"journalctl --user -u {UNIT}", text)
        self.assertEqual(seen[-1][1:], ["--user", "-u", UNIT, "-n", "20", "--no-pager"])
        (self.bin / "journalctl").unlink()
        run2, _ = self.runner(code=1, text="Job failed. See journal.")
        code, text = self.run_steps(self.service(run2), answers=self.answers(service={"start_service": True}))
        self.assertIn("journalctl is not installed here", text)
        self.assertIn("Job failed. See journal.", text)

    def test_the_wait_is_bounded_and_ends_with_a_plain_failure(self) -> None:
        self.configured()
        clock = Clock()
        run, seen = self.runner(start=False)
        code, text = self.run_steps(self.service(run, clock), answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertIn("did not answer within 30 seconds", text)
        self.assertEqual(len(seen), 2)
        self.assertLessEqual(clock.sleeps, 30)
        self.assertLessEqual(clock.now, 30.0)
        checks = self.probes                     # every look asks the service manager first; the unit never becomes active
        self.assertLessEqual(checks, 34)         # the first look, up to 31 waits, the engine's two looks
        self.assertGreaterEqual(checks, 3)

    def test_a_slow_start_is_waited_for_and_a_stuck_clock_still_ends(self) -> None:
        self.configured()
        clock = Clock(on_sleep=lambda count: self.start() if count == 3 else None)
        run, _ = self.runner(start=False)
        code, text = self.run_steps(self.service(run, clock), answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 0, text)
        self.assertEqual(clock.sleeps, 3)
        (self.fake / "started").unlink()
        stuck = Clock()
        stuck.sleep = lambda seconds: None                                   # type: ignore[method-assign]
        run, _ = self.runner(start=False)
        steps = steps_module.install_steps(run=run, clock=stuck, sleep=stuck.sleep, wait_seconds=30, probe=self.probe)[3:]
        code, text = self.run_steps(steps, answers=self.answers(service={"start_service": True}))
        self.assertEqual(code, 1)
        self.assertIn("did not answer within 30 seconds", text)


class WholeRunTests(World):
    def test_configure_then_service_from_one_answers_file_in_one_scratch_home(self) -> None:
        run_calls: list[list[str]] = []

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            run_calls.append(argv)
            if argv[2] == "enable":
                self.start()
            return 0, ""

        clock = Clock()
        steps = steps_module.install_steps(run=run, clock=clock, sleep=clock.sleep, probe=self.probe)
        answers = self.answers(configure=self.good_inputs(apply_setup=True), repository=self.repo_inputs(), service={"start_service": True})
        code, text = self.run_steps(steps, answers=answers)
        self.assertEqual(code, 0, text)
        self.assertLess(text.index("Configuration, command and service are in place"), text.index("The controller service is running"))
        self.assertEqual([call[2] for call in run_calls], ["daemon-reload", "enable"])
        self.assertEqual(len(self.words("setup", "apply")), 1)
        # --confirm appears on the two applies only (setup apply, repo add); --yes and -y never.
        self.assertEqual([call[0:2] for call in self.calls() if "--confirm" in call], [["setup", "apply"], ["repo", "add"]])
        self.assert_nothing_dangerous()

    def test_the_screen_and_files_never_carry_a_secret_or_an_escape_byte(self) -> None:
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)))
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", text)
        for name in ("setup-plan.json", "wizard.json"):
            body = (self.state_root / name).read_text().lower()
            for word in ("password", "passphrase", "api_key", "apikey"):
                self.assertNotIn(word, body)


class RealCommandsTests(World):
    """The real ``setup profile|inspect|plan|apply`` in a scratch HOME: the wizard's argument lists are the commands' own."""

    def test_the_real_commands_accept_the_wizards_argument_lists(self) -> None:
        shim = self.base / "realbin"
        shim.mkdir()
        self.write_program(shim / "forgecommand", f"#!{sys.executable}\nimport sys\nfrom forgecommand.cli import main\nsys.exit(main())\n")
        cfg = self.base / "xdg-config"
        env = {"PATH": f"{shim}{os.pathsep}/usr/bin{os.pathsep}/bin", "HOME": str(self.home), "XDG_STATE_HOME": str(self.state), "XDG_CONFIG_HOME": str(cfg),
               "PYTHONPATH": f"{SRC}{os.pathsep}{GUARD}", "TERM": "dumb"}
        answers = self.answers(configure=self.good_inputs(apply_setup=True))
        code, text = self.run_steps(self.configure(), answers=answers, env=env)
        self.assertEqual(code, 0, text)
        self.assertTrue((self.config / "controller.json").is_file())
        self.assertTrue((self.home / ".local/bin/forgecommand").is_file())
        self.assertTrue((cfg / "systemd/user" / UNIT).is_file())
        plan = json.loads((self.state_root / "setup-plan.json").read_text())
        self.assertEqual(plan["payload"]["confirmations"], IDS)
        again, text = self.run_steps(self.configure(), answers=answers, env=env)
        self.assertEqual(again, 0)
        self.assertIn("already configured", text)
        # After `setup reset` (configuration kept, launcher and unit gone) the real service-only REPAIR rewrites exactly those two files.
        kept = {path: path.read_bytes() for path in self.config.rglob("*") if path.is_file()}
        (self.home / ".local/bin/forgecommand").unlink()
        (cfg / "systemd/user" / UNIT).unlink()
        code, text = self.run_steps(self.configure(), answers=self.answers(configure={"repair_service": True}), env=env)
        self.assertEqual(code, 0, text)
        self.assertTrue((self.home / ".local/bin/forgecommand").is_file())
        self.assertTrue((cfg / "systemd/user" / UNIT).is_file())
        self.assertEqual({path: path.read_bytes() for path in self.config.rglob("*") if path.is_file()}, kept)
        self.assertIn("were written again", text)

    def test_the_repair_keeps_the_agent_programs_folder_on_the_service_path_or_says_it_cannot(self) -> None:
        shim = self.base / "realbin"
        shim.mkdir()
        self.write_program(shim / "forgecommand", f"#!{sys.executable}\nimport sys\nfrom forgecommand.cli import main\nsys.exit(main())\n")
        for folder in (self.bin, self.folder):
            folder.chmod(0o755)
        cfg = self.base / "xdg-config"
        env = {"PATH": f"{shim}{os.pathsep}/usr/bin{os.pathsep}/bin", "HOME": str(self.home), "XDG_STATE_HOME": str(self.state), "XDG_CONFIG_HOME": str(cfg),
               "PYTHONPATH": f"{SRC}{os.pathsep}{GUARD}", "TERM": "dumb"}
        unit = cfg / "systemd/user" / UNIT

        def path_line() -> str:
            return next(line for line in unit.read_text().splitlines() if line.startswith("Environment=PATH="))

        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)), env=env)
        self.assertEqual(code, 0, text)
        installed = path_line()
        self.assertIn(str(self.bin), installed)               # the agent program's folder
        unit.unlink()
        repair = self.answers(configure={"repair_service": True})
        code, text = self.run_steps(self.configure(), answers=repair, env=env)
        self.assertEqual(code, 0, text)
        self.assertEqual(installed, path_line(), "the service repair left the agent program's folder off the PATH")
        self.assertNotIn("agent program's folder", text)
        # The configured program is gone: nothing is carried, and the step says so with the commands that put the folder back.
        unit.unlink()
        self.tool.unlink()
        code, text = self.run_steps(self.configure(), answers=repair, env=env)
        self.assertEqual(code, 0, text)
        self.assertNotIn(str(self.bin), path_line())
        self.assertIn("The service unit this writes will not have the agent program's folder on its PATH", " ".join(text.split()))
        self.assertIn("is not there or cannot be run", " ".join(text.split()))
        self.assertIn("forgecommand setup inspect --omp-executable /full/path/to/agent-program --json > setup-inspection.json", text)
        self.assertIn("forgecommand setup plan --inspection setup-inspection.json --mode REPAIR --only service --json > setup-service-plan.json", text)

    def test_the_repair_applies_again_after_a_real_reset_of_the_repaired_install(self) -> None:
        """FC-49h: reset ends the apply record, so the same service-only REPAIR plan (same inspection) is applied again instead of refused."""
        from forgecommand import setup_reset
        from tests.test_setup_reset import FakeRunner
        shim = self.base / "realbin"
        shim.mkdir()
        self.write_program(shim / "forgecommand", f"#!{sys.executable}\nimport sys\nfrom forgecommand.cli import main\nsys.exit(main())\n")
        cfg = self.base / "xdg-config"
        env = {"PATH": f"{shim}{os.pathsep}/usr/bin{os.pathsep}/bin", "HOME": str(self.home), "XDG_STATE_HOME": str(self.state), "XDG_CONFIG_HOME": str(cfg),
               "PYTHONPATH": f"{SRC}{os.pathsep}{GUARD}", "TERM": "dumb"}
        launcher, unit = self.home / ".local/bin/forgecommand", cfg / "systemd/user" / UNIT
        code, text = self.run_steps(self.configure(), answers=self.answers(configure=self.good_inputs(apply_setup=True)), env=env)
        self.assertEqual(code, 0, text)
        repair = self.answers(configure={"repair_service": True})
        for round_ in (1, 2):
            with self.subTest(round=round_):
                reset_env = {**env, "XDG_DATA_HOME": str(self.base / "xdg-data")}
                plan = setup_reset.build_plan(reset_env, runner=FakeRunner())
                done = setup_reset.apply(reset_env, plan, FakeRunner())
                self.assertEqual([], done["problems"], done)
                self.assertFalse(launcher.exists() or unit.exists())
                code, text = self.run_steps(self.configure(), answers=repair, env=env)      # round 2 plans the very same REPAIR as round 1 (same inspection)
                self.assertEqual(code, 0, text)
                self.assertIn("were written again", text)
                self.assertTrue(launcher.is_file() and unit.is_file())
        journals = self.state / "forgecommand-setup/setup/journal"
        events = sorted(journals.glob("*/*-SUPERSEDED_BY_RESET.json"))
        self.assertEqual(2, len(events), events)          # one for the first install's record and one for the repair's record (the first reset covered the former only)
        # R11a: each plan now carries the moment it was made, so the same repair made again is a new plan with its own journal (and its own readable record name):
        # the install and the two repairs each start one chain.  The refusal still recognises it as the same plan (same facts), so it was applied, not refused.
        self.assertEqual(3, len(list(journals.glob("*/*-APPLY_STARTED.json"))))


class RepairDroppedListenerTests(World):
    """Issues row 117: a service repair that cannot carry the listener settings over names each one, and how to get it back, before the yes/no question.

    The real ``setup`` commands run in a scratch HOME.  ``systemctl`` and ``ip`` are stand-in programs first on ``PATH``; nothing is bound or contacted.
    """

    API, ORIGIN = "127.0.0.1:8799", "https://dash.example.test"
    OWN, MODEL = "192.0.2.10", "192.0.2.5"
    HEADER = "Listener settings this repair does not keep"

    def setUp(self) -> None:
        super().setUp()
        shim = self.base / "realbin"
        shim.mkdir()
        self.write_program(shim / "forgecommand", f"#!{sys.executable}\nimport sys\nfrom forgecommand.cli import main\nsys.exit(main())\n")
        self.write_program(shim / "systemctl", "#!/bin/sh\nexit 99\n")
        self.write_program(shim / "ip", "#!/bin/sh\ncase \"$*\" in\n*route*) echo '" + f"{self.MODEL} dev eth9 src {self.OWN} uid 1000" + "';;\n"
                           "*) echo '2: eth9    inet " + f"{self.OWN}/24 scope global eth9" + "';;\nesac\n")
        cfg = self.base / "xdg-config"
        self.real = {"PATH": f"{shim}{os.pathsep}/usr/bin{os.pathsep}/bin", "HOME": str(self.home), "XDG_STATE_HOME": str(self.state), "XDG_CONFIG_HOME": str(cfg),
                     "XDG_DATA_HOME": str(self.base / "xdg-data"), "PYTHONPATH": f"{SRC}{os.pathsep}{GUARD}", "TERM": "dumb"}
        self.launcher, self.unit = self.home / ".local/bin/forgecommand", cfg / "systemd/user" / UNIT
        with socket.create_server(("127.0.0.1", 0)) as free:          # a port the system picks, released again: nothing listens on it
            self.port = free.getsockname()[1]

    def install(self, **listeners: object) -> None:
        roots = setup_reset.setup_roots(self.real)
        inspection = ws.inspect(ws.deployment_profile(), omp_executable=str(self.tool), omp_configuration_root=str(self.folder), config_root=ws.xdg_paths(self.real)[0],
                                state_root=roots["state"], repository_roots=[], launcher_path=self.launcher, unit_path=self.unit, env=self.real, **listeners)  # type: ignore[arg-type]
        planned = ws.plan(inspection, mode="CLEAN")
        ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])

    def install_with_listeners(self) -> None:
        self.install(api_listen=self.API, api_allow_origins=[self.ORIGIN], worker_listen=f"{self.OWN}:9443", worker_names=[self.OWN], dashboard_port=self.port)

    def hand_edit(self) -> None:
        """Take the PATH line out by hand: the unit no longer matches setup's record, and the wizard offers a repair."""
        lines = [line for line in self.unit.read_text().splitlines() if not line.startswith(("Environment=PATH=", 'Environment="PATH='))]
        self.unit.write_text("\n".join(lines) + "\n")

    def ask(self, answer: str = "no", *, carry: str | None = None) -> str:
        """Run the repair at a terminal.  ``carry`` is the reply to the separate question about the recorded listeners, when the step asks it."""
        replies = Replies(*([] if carry is None else [carry]), answer)
        code, text = self.run_steps(self.configure(), reply=replies, env=self.real)
        self.assertEqual(code, 0 if answer == "yes" else 1, text)
        self.assertEqual([], replies.replies, "the step asked fewer questions than the test expects")
        self.prompts = replies.prompts
        return text

    def note(self, text: str) -> str:
        """What the step said about dropped settings, all of it before the answer was read."""
        self.assertIn(self.HEADER, text)
        said = text[text.index(self.HEADER):]
        return said[:said.index("Your answer")]

    def printed(self, said: str, start: str) -> list[str]:
        return [line.strip() for line in said.splitlines() if line.strip().startswith(start)]

    def shell(self, command: str) -> subprocess.CompletedProcess[str]:
        folder = self.base / "by-hand"
        folder.mkdir(exist_ok=True)
        return subprocess.run(["sh", "-c", command], cwd=folder, env=self.real, capture_output=True, text=True, timeout=60)

    def assert_all_named(self, said: str) -> None:
        for words in (f"authenticated listener on {self.API}", self.ORIGIN, f"worker listener on {self.OWN}:9443", f"dashboard on port {self.port}", "port 8765"):
            self.assertIn(words, said)
        self.assertEqual([f"forgecommand setup api-listener --address {self.API} --origin {self.ORIGIN} --plan"], self.printed(said, "forgecommand setup api-listener"))
        self.assertEqual([f"forgecommand setup worker-listener --model-host MODEL_HOST_IP --address {self.OWN}:9443 --name {self.OWN} --plan"],
                         self.printed(said, "forgecommand setup worker-listener"))

    def test_a_missing_unit_names_each_recorded_listener_before_the_question_and_the_commands_put_them_back(self) -> None:
        self.install_with_listeners()
        self.unit.unlink()
        said = self.note(self.ask("yes", carry="no"))
        self.assertIn("The service unit is missing", said)
        self.assertIn("setup's last record", said)
        self.assert_all_named(said)
        self.assertNotIn("--api-listen " + self.API, self.unit.read_text())          # the repair itself keeps what it kept before: nothing, for a missing unit
        # The printed commands, run as printed after the repair.
        port_commands = self.printed(said, "forgecommand setup profile") + self.printed(said, "forgecommand setup inspect") + self.printed(said, "forgecommand setup plan")
        self.assertEqual(3, len(port_commands), said)
        for command in port_commands:
            done = self.shell(command)
            self.assertEqual(0, done.returncode, command + done.stdout + done.stderr)
        [apply] = self.printed(said, "forgecommand setup apply")
        digest = json.loads((self.base / "by-hand/setup-service-plan.json").read_text())["payload_sha256"]
        done = self.shell(apply.replace("PAYLOAD_SHA256", digest))
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn(f"--port {self.port} ", self.unit.read_text())
        for start, value in (("forgecommand setup api-listener", ""), ("forgecommand setup worker-listener", self.MODEL)):
            [command] = self.printed(said, start)
            done = self.shell(command.replace("MODEL_HOST_IP", value))
            self.assertEqual(4, done.returncode, command + done.stdout + done.stderr)          # a plan, waiting for its digest

    # ECO-D-249: a separate yes/no question, default no, carries the recorded listeners over into the repair.
    CARRY = "Carry these listeners over"

    def carry_prompt(self) -> str:
        [prompt] = [prompt for prompt in self.prompts if self.CARRY in prompt]
        return prompt

    def plan_inputs(self) -> dict:
        return json.loads((self.state_root / "setup-service-plan.json").read_text())["payload"]["inspection"]["payload"]["inputs"]

    def assert_carried(self, text: str) -> None:
        unit = self.unit.read_text()
        for words in (f"--api-listen {self.API}", f"--api-allow-origin {self.ORIGIN}", f"--worker-listen {self.OWN}:9443", f"--port {self.port} "):
            self.assertIn(words, unit)
        self.assertEqual(self.API, self.plan_inputs()["api_listen"])
        self.assertNotIn(self.HEADER, text, "the step still lists as dropped a listener it carried over")

    def assert_not_carried(self) -> None:
        unit = self.unit.read_text()
        self.assertNotIn("--api-listen", unit)
        self.assertNotIn("--worker-listen", unit)
        self.assertNotIn("api_listen", self.plan_inputs())

    def apply_and_roll_back_listeners(self) -> None:
        """Turn both listeners on with a service-only apply, then roll it back: its record stays as evidence and is the newest one."""
        roots = setup_reset.setup_roots(self.real)
        inspection = ws.inspect(ws.deployment_profile(), omp_executable=str(self.tool), omp_configuration_root=str(self.folder), config_root=ws.xdg_paths(self.real)[0],
                                state_root=roots["state"], repository_roots=[], launcher_path=self.launcher, unit_path=self.unit, env=self.real,
                                api_listen=self.API, worker_listen=f"{self.OWN}:9443", worker_names=[self.OWN])
        planned = ws.plan(inspection, mode="REPAIR", scope="SERVICE")
        record = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["record"]
        self.assertIn("--api-listen " + self.API, self.unit.read_text())
        ws.rollback(planned, record, confirmation=record["payload_sha256"])
        self.assertNotIn("--api-listen", self.unit.read_text())

    def test_a_yes_to_the_separate_question_carries_the_recorded_listeners_into_the_repair(self) -> None:
        self.install_with_listeners()
        self.unit.unlink()
        text = self.ask("yes", carry="yes")
        prompt = self.carry_prompt()
        self.assertEqual(2, len(self.prompts), "the carry question is its own question, before the yes/no for the repair")
        self.assertIn("[no]", prompt)
        flat = " ".join(text.split())
        for words in ("opens network listeners", f"authenticated listener on {self.API}", f"worker listener on {self.OWN}:9443"):
            self.assertIn(words, prompt)
        self.assert_carried(text)
        self.assertIn(f"The repair keeps the recorded listeners: the authenticated listener on {self.API} and the worker listener on {self.OWN}:9443.", flat)

    def test_an_earlier_yes_is_never_the_default_next_time(self) -> None:
        self.install_with_listeners()
        self.unit.unlink()
        self.ask("no", carry="yes")          # carry yes, then no to the repair: nothing is written
        self.assertFalse(self.unit.exists())
        self.ask("no", carry="")
        self.assertIn("[no]", self.carry_prompt())

    def test_no_or_just_enter_keeps_todays_repair_the_list_and_the_restore_commands(self) -> None:
        def body(case: RepairDroppedListenerTests, reply: object) -> None:
            case.install_with_listeners()
            case.unit.unlink()
            said = case.note(case.ask("yes", carry=str(reply)))
            case.assert_all_named(said)
            case.assert_not_carried()
        self.each_case("test_no_or_just_enter_keeps_todays_repair_the_list_and_the_restore_commands", {"no": "no", "Enter": ""}, body)

    def each_case(self, name: str, cases: dict[str, object], body: Callable[["RepairDroppedListenerTests", object], None]) -> None:
        """Run ``body`` in a fresh scratch install per case: a repair writes a new record, so one case must not start from another's."""
        for label, value in cases.items():
            with self.subTest(label):
                case = type(self)(name)
                case.setUp()
                try:
                    body(case, value)
                finally:
                    case.doCleanups()

    def test_a_rolled_back_listener_is_never_offered_or_carried(self) -> None:
        def body(case: RepairDroppedListenerTests, by_file: object) -> None:
            case.install()
            case.apply_and_roll_back_listeners()
            case.unit.unlink()
            if by_file:          # an answers file that says yes to carrying cannot bring it back either
                code, text = case.run_steps(case.configure(), answers=case.answers(configure={"repair_service": True, "carry_recorded_listeners": True}), env=case.real)
                self.assertEqual(0, code, text)
            else:
                text = case.ask("yes")          # one question only: the repair's own
            self.assertNotIn(self.CARRY, text)
            self.assertNotIn(self.API, text)
            case.assert_not_carried()
        self.each_case("test_a_rolled_back_listener_is_never_offered_or_carried", {"at a terminal": False, "from an answers file": True}, body)

    def test_an_answers_file_carries_only_with_an_explicit_true(self) -> None:
        def body(case: RepairDroppedListenerTests, given: object) -> None:
            case.install_with_listeners()
            case.unit.unlink()
            code, text = case.run_steps(case.configure(), answers=case.answers(configure={"repair_service": True, **given}), env=case.real)  # type: ignore[dict-item]
            if given.get("carry_recorded_listeners") == "yes":  # type: ignore[attr-defined]
                self.assertNotEqual(0, code)
                self.assertIn("'carry_recorded_listeners' in the answers file must be exactly true or false", text)
                self.assertFalse(case.unit.exists())
            elif given.get("carry_recorded_listeners") is True:  # type: ignore[attr-defined]
                self.assertEqual(0, code, text)
                case.assert_carried(text)
            else:
                self.assertEqual(0, code, text)
                case.assert_not_carried()
                self.assertIn(self.HEADER, text)
                self.assertIn(f"authenticated listener on {self.API}", text)
        self.each_case("test_an_answers_file_carries_only_with_an_explicit_true",
                       {"no key": {}, "false": {"carry_recorded_listeners": False}, "true": {"carry_recorded_listeners": True},
                        "not true or false": {"carry_recorded_listeners": "yes"}}, body)

    def test_a_unit_changed_by_hand_names_what_it_listens_on_now_and_where_its_copy_goes(self) -> None:
        self.install_with_listeners()
        self.hand_edit()
        before = self.unit.read_text()
        said = self.note(self.ask())
        self.assertIn("cannot prove it wrote the service unit", said)
        self.assert_all_named(said)
        self.assertIn("answer no", said)
        [written] = [item for item in json.loads((self.state_root / "setup-service-plan.json").read_text())["payload"]["mutations"] if item["path"] == str(self.unit)]
        self.assertIn(written["backup"], said)
        self.assertEqual(before, self.unit.read_text())

    def test_a_unit_written_entirely_by_hand_is_read_from_disk(self) -> None:
        self.install()
        self.unit.write_text(f"[Service]\nExecStart={self.launcher} --root /srv/x serve --port={self.port} \\\n    --api-listen={self.API} --api-allow-origin={self.ORIGIN}\n")
        said = self.note(self.ask())
        self.assertIn(f"authenticated listener on {self.API}", said)
        self.assertIn(f"dashboard on port {self.port}", said)
        self.assertNotIn("worker listener", said)

    def test_a_unit_whose_start_line_cannot_be_read_says_setup_cannot_tell(self) -> None:
        self.install()
        self.unit.write_text("[Service]\nExecStart=/srv/x/start-controller.sh\n")
        said = self.note(self.ask())
        self.assertIn("cannot tell what it listens on", said)
        self.assertEqual(["forgecommand setup api-listener --plan"], self.printed(said, "forgecommand setup api-listener"))
        self.assertIn("answer no", said)

    def test_a_unit_that_cannot_be_read_says_so_and_nothing_is_written(self) -> None:
        self.install_with_listeners()
        self.hand_edit()
        kept = self.base / "kept.service"
        self.unit.rename(kept)
        self.unit.symlink_to(kept)
        code, text = self.run_steps(self.configure(), reply=Replies(), env=self.real)
        self.assertEqual(code, 1, text)
        self.assertIn("(it is a link), so it cannot tell what it listens on", text)
        self.assertIn("The unit was left as it is", text)
        self.assertTrue(self.unit.is_symlink())

    def test_a_missing_unit_with_unusable_records_says_setup_cannot_tell(self) -> None:
        self.install_with_listeners()
        self.unit.unlink()
        for saved in (setup_reset.setup_roots(self.real)["state"] / "setup/plans").iterdir():
            saved.rename(self.base / saved.name)
        said = self.note(self.ask())
        self.assertIn("cannot tell what it listened on", said)

    def test_a_missing_unit_with_only_the_controllers_own_report_names_what_it_reported(self) -> None:
        self.install()
        self.unit.unlink()
        applies = setup_reset.setup_roots(self.real)["state"] / "setup/applies"
        applies.rename(self.base / "applies-set-aside")
        from forgecommand.config import Settings
        from forgecommand.intents import write_api_listener_record
        state = Path(Settings.from_root(self.config.parent).database).parent
        state.mkdir(parents=True, exist_ok=True)
        write_api_listener_record(state, address=self.API, allowed_origins=(self.ORIGIN,), allowed_hosts=())
        said = self.note(self.ask())
        self.assertIn("cannot tell what it listened on", said)
        self.assertIn(f"authenticated listener on {self.API}", said)

    def test_no_note_when_nothing_is_dropped(self) -> None:
        cases = {"a fresh folder with no record": None, "a missing unit whose record had no listener": "plain",
                 "a proven unit": "launcher", "a unit changed by hand with no listener": "edited"}
        for name, kind in cases.items():
            with self.subTest(name):
                case = type(self)("test_no_note_when_nothing_is_dropped")
                case.setUp()
                try:
                    if kind is None:
                        case.configured()
                    elif kind == "launcher":
                        case.install_with_listeners()
                        case.launcher.unlink()
                    else:
                        case.install()
                        case.unit.unlink() if kind == "plain" else case.hand_edit()
                    text = case.ask()
                    self.assertIn("Your answer", text)
                    self.assertNotIn(self.HEADER, text)
                finally:
                    case.doCleanups()


if __name__ == "__main__":
    unittest.main()


class RepositoryStepTests(World):
    def repository(self) -> tuple[sw.Step, ...]:
        return steps_module.install_steps()[1:2]

    def test_a_missing_empty_or_broken_registry_is_not_done_and_a_listed_one_names_its_ids(self) -> None:
        step = self.repository()[0]
        self.configured()
        for body in (None, "", "{", "[]", json.dumps({"repositories": {}}), json.dumps({"repositories": []})):
            path = self.config / "repositories.json"
            path.unlink(missing_ok=True)
            if body is not None:
                path.write_text(body)
            code, text = self.run_steps((step,), answers=self.answers())
            self.assertNotIn("Done:", text, body)
            self.assertNotIn("Traceback", text)
        (self.config / "repositories.json").write_text(json.dumps({"repositories": {"example/project": {}, "example/other": {}}}))
        code, text = self.run_steps((step,), answers=self.answers())
        self.assertEqual(code, 0, text)
        self.assertIn("2 repositories are registered: example/other, example/project.", text)
        self.assertEqual(self.words("repo"), [])

    def test_configure_repository_service_in_one_answers_run_registers_before_the_service_and_never_stops_it(self) -> None:
        seen: list[list[str]] = []

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            seen.append(argv)
            self.assertTrue((self.config / "repositories.json").exists(), "the registry must exist before the service runner's first call")
            if argv[2] == "enable":
                self.start()
            return 0, ""

        clock = Clock()
        steps = steps_module.install_steps(run=run, clock=clock, sleep=clock.sleep, probe=self.probe)
        answers = self.answers(configure=self.good_inputs(apply_setup=True), repository=self.repo_inputs(), service={"start_service": True})
        code, text = self.run_steps(steps, answers=answers)
        self.assertEqual(code, 0, text)
        self.assertEqual([call[2] for call in seen], ["daemon-reload", "enable"])
        self.assertTrue(all("stop" not in call for call in seen))
        add = self.words("repo", "add")
        self.assertEqual([call[call.index("--plan") if "--plan" in call else call.index("--confirm")] for call in add], ["--plan", "--confirm"])
        self.assertEqual(add[1][add[1].index("--confirm") + 1], hashlib_digest("/home/example/project", "private"))

    def test_without_register_repository_true_it_stops_before_any_write(self) -> None:
        self.configured()
        inputs = self.repo_inputs()
        del inputs["register_repository"]
        code, text = self.run_steps(self.repository(), answers=self.answers(repository=inputs))
        self.assertEqual(code, 1, text)
        self.assertIn("register_repository", text)
        self.assertFalse((self.config / "repositories.json").exists())
        self.assertEqual([call for call in self.words("repo", "add") if "--confirm" in call], [])

    def test_a_wrong_visibility_or_relative_path_is_refused_before_any_command(self) -> None:
        self.configured()
        for bad in ({"repository_visibility": "secret"}, {"repository_path": "project"}):
            code, text = self.run_steps(self.repository(), answers=self.answers(repository=self.repo_inputs(**bad)))
            self.assertEqual(code, 1, text)
            self.assertEqual(self.words("repo"), [])

    def test_a_running_controller_gives_the_three_commands_and_leaves_the_registry_unchanged(self) -> None:
        self.configured()
        (self.fake / "controller-running").write_text("")
        code, text = self.run_steps(self.repository(), answers=self.answers(repository=self.repo_inputs()))
        self.assertEqual(code, 1, text)
        self.assertIn(f"systemctl --user stop {UNIT}", text)
        self.assertIn("repo add /home/example/project --visibility private --plan", text)
        self.assertIn("--confirm DIGEST", text)
        self.assertIn(f"systemctl --user start {UNIT}", text)
        self.assertFalse((self.config / "repositories.json").exists())

    def test_a_controller_with_a_control_socket_registers_with_no_stop_or_start_shown(self) -> None:
        self.configured()
        (self.fake / "controller-running").write_text("")
        (self.fake / "control-socket").write_text("")
        code, text = self.run_steps(self.repository(), answers=self.answers(repository=self.repo_inputs()))
        self.assertEqual(code, 0, text)
        self.assertNotIn("systemctl", text)
        self.assertNotIn(" stop", text)
        self.assertIn("example/project", (self.config / "repositories.json").read_text())

    def test_a_serving_controller_without_a_control_socket_gets_the_same_three_commands(self) -> None:
        self.configured()
        (self.fake / "controller-running").write_text("")
        (self.fake / "serving").write_text("")
        code, text = self.run_steps(self.repository(), answers=self.answers(repository=self.repo_inputs()))
        self.assertEqual(code, 1, text)
        self.assertIn(f"systemctl --user stop {UNIT}", text)
        self.assertIn(f"systemctl --user start {UNIT}", text)
        self.assertFalse((self.config / "repositories.json").exists())

    # FC-47g1: with the wizard's own service running, a yes stops it, registers, starts it and checks it answers.
    def stop_world(self, *, stop_fails: bool = False, start_fails: bool = False, release: bool = True, journal: bool = False):
        self.configured()
        self.start()
        (self.fake / "controller-running").write_text("")
        if journal:
            self.write_program(self.bin / "journalctl", "#!/bin/sh\nexit 0\n")
        events: list[str] = []

        def confirms() -> int:
            return len([call for call in self.words("repo", "add") if "--confirm" in call])

        def run(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            if argv[0].endswith("journalctl"):
                events.append("journal")
                return 0, "Nov 09 service[1]: exited 203/EXEC\n"
            verb = argv[2]
            events.append(f"{verb}@{confirms()}")
            if verb == "stop":
                if stop_fails:
                    return 1, "Failed to stop: Interactive authentication required."
                (self.fake / "started").unlink()
                if release:
                    (self.fake / "controller-running").unlink()
                return 0, ""
            if verb == "start":
                if start_fails:
                    return 1, "Job failed. See journal."
                self.start()
                return 0, ""
            raise AssertionError(argv)

        def probe(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
            events.append("is-active")
            return self.probe(argv, env)

        clock = Clock()
        steps = steps_module.install_steps(run=run, clock=clock, sleep=clock.sleep, probe=probe)[1:2]
        return steps, events

    def test_yes_checks_the_unit_then_stops_registers_starts_and_checks_it_answers(self) -> None:
        steps, events = self.stop_world()
        answers = self.answers(repository=self.repo_inputs(stop_controller_for_change=True))
        code, text = self.run_steps(steps, answers=answers)
        self.assertEqual(code, 0, text)
        self.assertEqual(events[0], "is-active")
        self.assertEqual(events[1:4], ["stop@1", "start@2", "is-active"])        # one refused apply, then the stop, the apply (its confirm is the 2nd) and the start
        self.assertEqual(events[-1], "is-active")
        self.assertIn("stop forgecommand-workstation.service, register the repository, start", text)
        self.assertIn("The repository was registered and the controller is running again.", text)
        self.assertTrue((self.config / "repositories.json").exists())
        confirms = [call for call in self.words("repo", "add") if "--confirm" in call]
        self.assertEqual(confirms[0][confirms[0].index("--confirm") + 1], confirms[1][confirms[1].index("--confirm") + 1])

    def test_no_or_an_absent_answer_never_stops_the_service_and_shows_the_hand_commands(self) -> None:
        for inputs in (self.repo_inputs(stop_controller_for_change=False), self.repo_inputs()):
            steps, events = self.stop_world()
            code, text = self.run_steps(steps, answers=self.answers(repository=inputs))
            self.assertEqual(code, 1, text)
            self.assertEqual(events, ["is-active"])
            self.assertIn(f"systemctl --user stop {UNIT}", text)
            self.assertIn(f"systemctl --user start {UNIT}", text)
            self.assertFalse((self.config / "repositories.json").exists())
            self.tearDown()
            self.setUp()

    def test_a_lock_held_by_something_else_gets_no_offer_and_no_stop(self) -> None:
        steps, events = self.stop_world()
        (self.fake / "started").unlink()                 # the wizard's unit is not active
        code, text = self.run_steps(steps, answers=self.answers(repository=self.repo_inputs(stop_controller_for_change=True)))
        self.assertEqual(code, 1, text)
        self.assertEqual(events, ["is-active"])
        self.assertNotIn("If you say yes", text)
        self.assertIn(f"systemctl --user stop {UNIT}", text)

    def test_a_failed_stop_registers_nothing_and_does_not_start(self) -> None:
        steps, events = self.stop_world(stop_fails=True)
        code, text = self.run_steps(steps, answers=self.answers(repository=self.repo_inputs(stop_controller_for_change=True)))
        self.assertEqual(code, 1, text)
        self.assertEqual(events, ["is-active", "stop@1"])
        self.assertIn("Interactive authentication required", text)
        self.assertIn("nothing else was changed", text)
        self.assertEqual(len([call for call in self.words("repo", "add") if "--confirm" in call]), 1)

    def test_an_apply_that_fails_after_the_stop_still_starts_the_service_and_reports_both(self) -> None:
        steps, events = self.stop_world(release=False)        # something still holds the lock after the stop
        code, text = self.run_steps(steps, answers=self.answers(repository=self.repo_inputs(stop_controller_for_change=True)))
        self.assertEqual(code, 1, text)
        self.assertEqual(events[1:3], ["stop@1", "start@2"])
        self.assertIn("holds this controller's lock", text)
        self.assertIn("started again", text)
        self.assertFalse((self.config / "repositories.json").exists())

    def test_a_start_that_fails_shows_the_last_log_lines_and_the_look_further_command(self) -> None:
        steps, events = self.stop_world(start_fails=True, journal=True)
        code, text = self.run_steps(steps, answers=self.answers(repository=self.repo_inputs(stop_controller_for_change=True)))
        self.assertEqual(code, 1, text)
        self.assertIn("The repository was registered, but the service did not start again", text)
        self.assertIn("Job failed. See journal.", text)
        self.assertIn("exited 203/EXEC", text)
        self.assertIn(f"journalctl --user -u {UNIT}", text)

    def test_interactive_no_changes_nothing_and_yes_registers(self) -> None:
        self.configured()
        code, text = self.run_steps(self.repository(), reply=Replies("/home/example/project", "private", "no"))
        self.assertNotEqual(code, 0)
        self.assertFalse((self.config / "repositories.json").exists())
        code, text = self.run_steps(self.repository(), reply=Replies("/home/example/project", "private", "yes"))
        self.assertEqual(code, 0, text)
        self.assertTrue((self.config / "repositories.json").exists())


class ProjectLocationsStepTests(World):
    def step(self) -> tuple[sw.Step, ...]:
        return steps_module.install_steps()[2:3]

    def test_it_sits_after_the_repository_step_and_is_skipped_when_no_path_is_given(self) -> None:
        names = [item.name for item in steps_module.install_steps()]
        self.assertEqual(names[names.index("repository") + 1], "project-locations")
        for given in ({}, {"project_root_path": ""}, {"project_root_path": "   "}):
            code, text = self.run_steps(self.step(), answers=self.answers(**{"project-locations": given}))
            self.assertEqual(code, 0, text)
            self.assertIn("Skipped by your choice", text)
        self.assertEqual(self.words("setup", "setting", "project_roots"), [])

    def test_the_found_line_names_each_approved_location_and_who_may_use_it(self) -> None:
        (self.fake / "roots.json").write_text(json.dumps([{"path": "/srv/projects", "allowed": "everyone"}, {"path": "/srv/team", "allowed": ["a1", "a2"]}]))
        code, text = self.run_steps(self.step(), reply=Replies("keep"))
        self.assertEqual(code, 0, text)
        self.assertIn("2 approved locations are already set", text)
        self.assertIn("/srv/projects: everyone may add projects from it", text)
        self.assertIn("/srv/team: only a1, a2 may add projects from it", text)

    def test_many_approved_locations_are_capped_with_and_more(self) -> None:
        (self.fake / "roots.json").write_text(json.dumps([{"path": f"/srv/p{i}", "allowed": "everyone"} for i in range(8)]))
        code, text = self.run_steps(self.step(), reply=Replies("keep"))
        self.assertEqual(code, 0, text)
        self.assertIn("/srv/p4:", text)
        self.assertNotIn("/srv/p5:", text)
        self.assertIn("and 3 more", text)

    def test_one_account_defaults_to_everyone_with_no_question(self) -> None:
        for count in (None, "1"):
            (self.fake / "roots.json").unlink(missing_ok=True)
            if count:
                (self.fake / "accounts").write_text(count)
            answers = self.answers(**{"project-locations": {"project_root_path": "/srv/projects", "approve_project_root": True}})
            code, text = self.run_steps(self.step(), answers=answers)
            self.assertEqual(code, 0, text)
            self.assertIn("no question about who is needed", text)
            self.assertIn("Note: anyone allowed here can add any folder in it as their own project", text)      # told, never asked
            self.assertEqual(json.loads((self.fake / "roots.json").read_text()), [{"path": "/srv/projects", "allowed": "everyone"}])
        self.assert_nothing_dangerous()

    def test_two_accounts_ask_and_everyone_shows_the_warning(self) -> None:
        (self.fake / "accounts").write_text("2")
        base = {"project_root_path": "/srv/projects", "approve_project_root": True}
        code, text = self.run_steps(self.step(), answers=self.answers(**{"project-locations": base}))
        self.assertNotEqual(code, 0, text)
        self.assertFalse((self.fake / "roots.json").exists(), "no answer for who may add: nothing is written")
        code, text = self.run_steps(self.step(), answers=self.answers(**{"project-locations": {**base, "project_root_allowed": "everyone"}}))
        self.assertEqual(code, 0, text)
        self.assertIn("anyone allowed here can add any folder in it as their own project", text)
        (self.fake / "roots.json").unlink()
        code, text = self.run_steps(self.step(), answers=self.answers(**{"project-locations": {**base, "project_root_allowed": "a1,a2"}}))
        self.assertEqual(code, 0, text)
        self.assertNotIn("anyone allowed here", text)
        self.assertEqual(json.loads((self.fake / "roots.json").read_text())[0]["allowed"], "a1,a2")

    def test_unreadable_accounts_ask_instead_of_assuming_everyone(self) -> None:
        (self.fake / "accounts").write_text("broken")
        answers = self.answers(**{"project-locations": {"project_root_path": "/srv/projects", "approve_project_root": True}})
        self.run_steps(self.step(), answers=answers)
        self.assertFalse((self.fake / "roots.json").exists())

    def test_a_refusal_is_passed_through_in_plain_words_and_nothing_is_written(self) -> None:
        (self.fake / "accounts").write_text("1")
        (self.fake / "setting-refuse").write_text("")
        answers = self.answers(**{"project-locations": {"project_root_path": "/srv/projects", "approve_project_root": True}})
        code, text = self.run_steps(self.step(), answers=answers)
        self.assertEqual(code, 1, text)
        self.assertIn("It is not owned by the controller's account", text)
        self.assertFalse((self.fake / "roots.json").exists())

    def test_a_relative_path_is_refused_before_any_command_and_a_set_location_is_kept(self) -> None:
        code, text = self.run_steps(self.step(), answers=self.answers(**{"project-locations": {"project_root_path": "projects"}}))
        self.assertEqual(code, 1, text)
        self.assertEqual(self.words("setup", "setting", "project_roots"), [])
        (self.fake / "roots.json").write_text(json.dumps([{"path": "/srv/projects", "allowed": "everyone"}]))
        code, text = self.run_steps(self.step(), answers=self.answers())
        self.assertEqual(code, 0, text)
        self.assertIn("1 approved location is already set", text)

    def test_kubernetes_says_admin_settings_and_skips(self) -> None:
        env = {**self.env(), "FORGECOMMAND_KUBERNETES": "1"}
        code, text = self.run_steps(self.step(), answers=self.answers(**{"project-locations": {"project_root_path": "/srv/projects"}}), env=env)
        self.assertEqual(code, 0, text)
        self.assertIn("Admin > Settings", text)
        self.assertEqual(self.words("setup", "setting", "project_roots"), [])


def hashlib_digest(path: str, visibility: str) -> str:
    import hashlib
    return hashlib.sha256(("repo:" + path + visibility).encode()).hexdigest()
