"""FC-41.3a1: container mode in the setup wizard (contract decisions D2 to D6).

Fakes only: a fake ``forgecommand`` on a scratch PATH (it logs each argument list), injected service runners that fail the test if they are ever called, and a scratch
HOME.  No test runs Docker, ``systemctl``, a live controller, a network or a port.  The mode is ``FORGECOMMAND_CONTAINER=1`` in the wizard's own environment and nothing else.
"""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand import workstation_setup as ws
from tests import test_setup_wizard_install as base

COMPOSE = "docker compose"
FORBIDDEN_PROGRAMS = ("systemctl", "journalctl", "sudo", "docker", "loginctl")

# In front of the install tests' fake: ``health`` answers as the image's probe does (one plain line, exit 0 or 1); everything else goes to that fake.
HEALTH_FRONT = r'''#!{python}
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
fake = Path(os.environ["FAKE_DIR"])
if args[:1] == ["health"]:
    with open(fake / "argv.log", "a") as handle:
        handle.write(json.dumps(args) + "\n")
    if (fake / "healthy").exists():
        print("ok: schema 87, integrity quick_check passed, rollout SHADOW")
        sys.exit(0)
    print("unhealthy: no live controller holds the controller lock")
    sys.exit(1)
os.execv({real!r}, [{real!r}, *args])
'''


class Volume(base.World):
    """The install tests' scratch world, with a state volume and the container signal."""

    def setUp(self) -> None:
        super().setUp()
        real = self.bin / "forgecommand-real"
        (self.bin / "forgecommand").rename(real)
        self.write_program(self.bin / "forgecommand", HEALTH_FRONT.format(python=sys.executable, real=str(real)))
        self.volume = self.base / "volume"
        self.vconfig = self.volume / "config"
        self.omp = self.volume / "omp-config"
        self.vconfig.mkdir(parents=True)
        self.volume.chmod(0o700)

    def container_env(self, **more: str) -> dict[str, str]:
        return {**self.env(), "FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_ROOT": str(self.volume), **more}

    def seed(self, *, omp: Path | None = None, make_folder: bool = True, policy: bool = True) -> bytes:
        folder = omp or self.omp
        if policy:      # FC-41.3d9: the image's seed carries the Beta 2.0 execution policy
            (self.vconfig / "deployment-profiles").mkdir(mode=0o700, exist_ok=True)
            (self.vconfig / ws.BETA_POLICY_RELATIVE).write_text(ws.beta_execution_policy_text(), encoding="utf-8")
        body = (json.dumps({"omp_executable": "/usr/local/bin/omp", "omp_configuration_root": str(folder), "rollout_mode": "SHADOW"}, indent=2) + "\n").encode()
        (self.vconfig / "controller.json").write_bytes(body)
        if make_folder:
            folder.mkdir(parents=True, exist_ok=True)
        return body

    def never(self, argv: list[str], env: dict[str, str]) -> tuple[int, str]:
        raise AssertionError("a service command was run: " + " ".join(argv))


class Guarded(Volume):
    """Container mode with tripwires: the service manager, sudo, Docker and the listener command must never be reached."""

    def setUp(self) -> None:
        super().setUp()
        # Nothing may reach a service manager: the default runner, the listener command's helper and any `which` for one are tripwires.
        self.reached: list[str] = []
        self.addCleanup(self.assert_no_service_manager)
        for target, name in ((steps_module, "run_systemctl"), (steps_module.subprocess, "run")):
            original = getattr(target, name)
            patcher = mock.patch.object(target, name, self.guarded(original, name))
            patcher.start()
            self.addCleanup(patcher.stop)
        which = steps_module.shutil.which
        patcher = mock.patch.object(steps_module.shutil, "which", lambda cmd, *a, **k: self.note(cmd) or which(cmd, *a, **k))
        patcher.start()
        self.addCleanup(patcher.stop)

    def note(self, program: object) -> None:
        if os.path.basename(str(program)) in FORBIDDEN_PROGRAMS:
            self.reached.append(str(program))

    def guarded(self, original, name):
        def wrapper(argv, *args, **kwargs):
            first = argv[0] if isinstance(argv, list) else argv
            self.note(first)
            if name == "run_systemctl":
                self.reached.append("run_systemctl")
                raise AssertionError("the service runner was called in container mode")
            return original(argv, *args, **kwargs)
        return wrapper

    def assert_no_service_manager(self) -> None:
        self.assertEqual(self.reached, [], "a service manager, sudo or Docker was reached")
        for call in self.calls():
            self.assertNotIn("sudo", call)
            self.assertFalse(call[:2] == ["setup", "apply"], call)
            self.assertFalse(call[:2] == ["setup", "worker-listener"], call)

    def container_install(self) -> tuple[sw.Step, ...]:
        return steps_module.install_steps(run=self.never, probe=self.never)


class ModeSignalTests(unittest.TestCase):
    def test_only_the_exact_text_one_turns_it_on(self) -> None:
        for value, expected in (("1", True), ("", False), ("0", False), ("true", False), ("yes", False), (" 1", False), ("1 ", False), ("11", False)):
            with self.subTest(value=value):
                self.assertEqual(ws.container_mode({"FORGECOMMAND_CONTAINER": value}), expected)
        self.assertFalse(ws.container_mode({}))

    def test_nothing_is_guessed_from_the_machine(self) -> None:
        def refuse(*_a: object, **_k: object) -> None:
            raise AssertionError("the mode looked at the machine")
        with mock.patch("builtins.open", refuse), mock.patch("os.stat", refuse), mock.patch("os.path.exists", refuse), mock.patch("pathlib.Path.exists", refuse):
            self.assertFalse(ws.container_mode({"HOME": "/home/example"}))
            self.assertTrue(ws.container_mode({"FORGECOMMAND_CONTAINER": "1"}))

    def test_the_dockerfile_sets_the_signal_and_nothing_else_names_the_machine(self) -> None:
        text = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text()
        self.assertIn("FORGECOMMAND_CONTAINER=1", text)
        function = Path(ws.__file__).read_text().split("def container_mode", 1)[1].split("def default_setup_state_root", 1)[0]
        code = function.split('"""')[2]                  # after the docstring
        self.assertEqual(code.strip(), 'return (os.environ if env is None else env).get(CONTAINER_ENVIRONMENT_VARIABLE) == "1"')


class RuntimeImagePipTests(unittest.TestCase):
    """R14-DEP-APPLY-2: the runtime stage carries no pip; the build stage keeps it."""

    def _stages(self) -> tuple[str, str]:
        text = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text()
        head, runtime = text.split(" AS runtime", 1)
        return head, runtime

    def test_the_runtime_stage_removes_pip_after_its_last_use(self) -> None:
        build, runtime = self._stages()
        self.assertIn("python -m pip install", build)
        self.assertIn("python -m pip uninstall -y pip", runtime)

    def test_nothing_after_the_removal_runs_pip(self) -> None:
        _build, runtime = self._stages()
        self.assertEqual(runtime.count("-m pip"), 1)


class ProjectsVolumeTests(unittest.TestCase):
    """FC-41.4-W1a: projects in the image live on their own volume, not in the throwaway HOME."""

    def _default(self, env: dict[str, str]) -> Path:
        from forgecommand import config
        with mock.patch.dict(os.environ, env, clear=False):
            if "FORGECOMMAND_CONTAINER" not in env:
                os.environ.pop("FORGECOMMAND_CONTAINER", None)
            return config.default_workspace_root()

    def test_the_default_follows_the_exact_signal(self) -> None:
        self.assertEqual(Path("/var/lib/forgecommand-projects"), self._default({"FORGECOMMAND_CONTAINER": "1"}))
        for env in ({}, {"FORGECOMMAND_CONTAINER": "true"}, {"FORGECOMMAND_CONTAINER": ""}):
            with self.subTest(env=env):
                self.assertEqual(Path.home() / "dev" / "projects", self._default(env))

    def test_an_explicit_workspace_root_wins_and_the_protected_folders_follow_the_default(self) -> None:
        from types import SimpleNamespace
        from forgecommand import config
        for signal in ("1", "0"):
            with self.subTest(signal=signal), mock.patch.dict(os.environ, {"FORGECOMMAND_CONTAINER": signal}):
                chosen = Path("/srv/example-projects")
                self.assertEqual(chosen, config.Settings.workspace_directory(SimpleNamespace(workspace_root=chosen)))
                default = config.Settings.workspace_directory(SimpleNamespace(workspace_root=None))
                self.assertEqual(config.default_workspace_root().resolve(), default)
                shown = [path for label, path, _ in config._protected_folders(Path("/var/lib/forgecommand"), None) if label == "the workspace root"]
                self.assertIn(str(config.default_workspace_root()), shown)

    def test_the_image_and_compose_give_projects_their_own_private_volume(self) -> None:
        source = Path(__file__).resolve().parents[1]
        docker = (source / "Dockerfile").read_text()
        self.assertIn('VOLUME ["/var/lib/forgecommand", "/var/lib/forgecommand-projects"]', docker)
        self.assertIn("install -d -o 10001 -g 10001 -m 0700 /var/lib/forgecommand-projects", docker)
        compose = (source / "deploy" / "compose" / "compose.yaml").read_text()
        self.assertIn("- forgecommand-projects:/var/lib/forgecommand-projects", compose)
        self.assertIn("\n  forgecommand-projects: {}", compose)


class StateRootTests(Volume):
    def test_off_is_the_xdg_folder_exactly_as_before(self) -> None:
        env = {"HOME": str(self.home), "XDG_STATE_HOME": str(self.state), "FORGECOMMAND_ROOT": str(self.volume)}
        self.assertEqual(ws.default_setup_state_root(env), self.state / "forgecommand-setup")
        self.assertEqual(ws.default_setup_state_root({**env, "FORGECOMMAND_CONTAINER": "true"}), self.state / "forgecommand-setup")

    def test_on_it_is_setup_state_on_the_volume(self) -> None:
        self.assertEqual(ws.default_setup_state_root(self.container_env()), self.volume / "setup-state")

    def test_on_without_a_usable_root_is_refused_not_guessed(self) -> None:
        for env in ({"HOME": str(self.home), "FORGECOMMAND_CONTAINER": "1"}, {"HOME": str(self.home), "FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_ROOT": "relative/dir"}):
            with self.subTest(env=env), self.assertRaises(Exception) as caught:
                ws.default_setup_state_root(env)
            self.assertIn("FORGECOMMAND_ROOT", str(caught.exception))

    def run_default(self, *arguments: str | None, env: dict[str, str]) -> int:
        step = sw.Step(name="probe", title="A probe", phase="install and configure", check=lambda _c: sw.FactResult(True, "Fine."), act=lambda _c: None)
        return sw.run_from_arguments(resume=False, answers_path=None, plain=True, state_root=arguments[0] if arguments else None, out=io.StringIO(), err=io.StringIO(),
                                     env=env, steps=[step], completion=lambda: sw.FactResult(True, "Test end."), interactive=False)

    def test_the_wizard_saves_its_record_in_a_private_folder_on_the_volume(self) -> None:
        self.assertEqual(self.run_default(env=self.container_env()), 0)
        folder = self.volume / "setup-state"
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((folder / "wizard.json").stat().st_mode), 0o600)
        self.assertEqual(self.files_elsewhere(), [])

    def files_elsewhere(self) -> list[Path]:
        return [path for path in self.base.rglob("*") if path.is_file() and self.volume / "setup-state" not in path.parents and self.fake not in path.parents and self.bin not in path.parents]

    def test_state_root_still_wins(self) -> None:
        chosen = self.base / "chosen"
        self.assertEqual(self.run_default(str(chosen), env=self.container_env()), 0)
        self.assertTrue((chosen / "wizard.json").is_file())
        self.assertFalse((self.volume / "setup-state").exists())


class ConfigureTests(Guarded):
    def run_configure(self, *, answers: sw.Answers | None = None) -> tuple[int, str]:
        return self.run_steps(self.container_install()[:1], answers=answers, env=self.container_env())

    def test_a_present_seed_and_folder_pass_with_no_command_and_no_rewrite(self) -> None:
        body = self.seed()
        before = {path: path.stat().st_mtime_ns for path in self.volume.rglob("*")}
        code, text = self.run_configure(answers=self.answers())
        self.assertEqual(code, 0, text)
        self.assertIn("Done: The container's seeded configuration", text)
        self.assertNotIn("Keep it, or change it", text)
        self.assertEqual(self.calls(), [["status", "--json"]])  # + the switches read after Complete (fed7670c, row 71)
        self.assertEqual((self.vconfig / "controller.json").read_bytes(), body)
        self.assertEqual({path: path.stat().st_mtime_ns for path in self.volume.rglob("*") if path in before}, before)

    def test_a_missing_seed_is_a_plain_error_naming_the_volume_and_the_entrypoint(self) -> None:
        code, text = self.run_configure(answers=self.answers(confirm={"configure": True}))
        self.assertEqual(code, 1, text)
        self.assertIn("There is no controller.json", text)
        self.assertIn(str(self.volume), text)
        self.assertIn("forgecommand-entrypoint", text)
        self.assertFalse((self.vconfig / "controller.json").exists())
        self.assertEqual(self.calls(), [])

    def test_a_missing_folder_is_created_private_after_a_yes_and_nothing_else_is_written(self) -> None:
        body = self.seed(make_folder=False)
        code, text = self.run_configure(answers=self.answers(configure={"create_agent_config_folder": True}))
        self.assertEqual(code, 0, text)
        self.assertTrue(self.omp.is_dir())
        self.assertEqual(stat.S_IMODE(self.omp.stat().st_mode), 0o700)
        self.assertEqual((self.vconfig / "controller.json").read_bytes(), body)
        self.assertEqual(self.calls(), [["status", "--json"]])  # + the switches read after Complete (fed7670c, row 71)
        self.assertEqual(sorted(path.name for path in self.vconfig.iterdir()), ["controller.json", "deployment-profiles"])

    def test_without_the_yes_nothing_is_created(self) -> None:
        self.seed(make_folder=False)
        code, text = self.run_configure(answers=self.answers())
        self.assertEqual(code, 1, text)
        self.assertFalse(self.omp.exists())
        self.assertEqual(self.calls(), [])

    def test_a_seed_that_is_not_readable_or_names_no_folder_fails_closed(self) -> None:
        for body in (b"not json", b"[]", json.dumps({"omp_configuration_root": "relative"}).encode(), json.dumps({"rollout_mode": "SHADOW"}).encode()):
            with self.subTest(body=body):
                (self.vconfig / "controller.json").write_bytes(body)
                code, text = self.run_configure(answers=self.answers(confirm={"configure": True}))
                self.assertEqual(code, 1, text)
                self.assertEqual((self.vconfig / "controller.json").read_bytes(), body)
        self.assertEqual(self.calls(), [])



class ServiceTests(Guarded):
    def run_service(self) -> tuple[int, str]:
        return self.run_steps(self.container_install()[3:], answers=self.answers(), env=self.container_env())

    def test_the_check_is_the_health_probe_through_the_command_seam(self) -> None:
        self.seed()
        (self.fake / "healthy").write_text("")
        code, text = self.run_service()
        self.assertEqual(code, 0, text)
        self.assertIn("Done: The controller answers (ok: schema 87", text)
        self.assertEqual(self.calls(), [["health", "--probe", "--require-controller", "--json"], ["status", "--json"]])  # + the switches read after Complete (fed7670c, row 71)

    def test_not_answering_says_the_host_commands_and_starts_nothing(self) -> None:
        self.seed()
        code, text = self.run_service()
        self.assertEqual(code, 1, text)
        self.assertIn("main process", text)
        self.assertIn(f"{COMPOSE} logs forgecommand", text)
        self.assertIn(f"{COMPOSE} up -d", text)
        self.assertIn("choose retry", text)
        self.assertNotIn("systemctl", text)
        self.assertNotIn("sudo", text)
        self.assertEqual(self.calls(), [["health", "--probe", "--require-controller", "--json"]] * 2)     # the check, then the check after the act



class RepositoryTests(Guarded):
    def test_a_controller_without_a_control_socket_hands_off_a_recreate_and_resume(self) -> None:
        # P4-06: a controller that serves its control socket registers live (repo_register), so the hand-off is only reached when it serves none; the wizard then
        # says how to put a checkout in the projects volume, and hands off one recreate (which starts the socket) and the resume, never a stop, a one-off run or a DIGEST.
        self.seed()
        (self.fake / "controller-running").write_text("")
        answers = self.answers(repository=self.repo_inputs())
        code, text = self.run_steps(self.container_install()[1:2], answers=answers, env=self.container_env())
        self.assertEqual(code, 1, text)
        self.assertIn("under /var/lib/forgecommand-projects", text)
        self.assertIn(f"{COMPOSE} exec forgecommand git clone ADDRESS /var/lib/forgecommand-projects/project", text)
        for command in (f"{COMPOSE} up -d --force-recreate forgecommand", f"{COMPOSE} exec forgecommand forgecommand setup wizard --resume"):
            self.assertIn(command, text)
        self.assertIn("FORGECOMMAND_CONTROL_SOCKET=off", text)
        for gone in ("stop forgecommand", "run --rm", "DIGEST"):
            self.assertNotIn(gone, text)
        self.assertIn("Needs you:", text)
        self.assertIn("your place is saved", text)
        self.assertNotIn("systemctl", text)
        self.assertNotIn("stop the controller service", text.lower())
        record = json.loads((self.state_root / "wizard.json").read_text())
        self.assertEqual(record["reached_step"], "repository")
        self.assertEqual(len(self.words("repo", "add")), 2)      # the plan, then one refused apply; no retry, no stop
        self.assertFalse((self.vconfig / "repositories.json").exists())



class RestartTests(Guarded):
    """``_offer_restart`` after a model server on another machine was declared (D6)."""

    def restart_step(self, answer_key_runs: list[str]) -> sw.Step:
        def act(context: sw.StepContext) -> None:
            steps_module._offer_restart(context, "10.0.0.20:8770", (self.never, lambda _h, _p: True))
            answer_key_runs.append("returned")
        return sw.Step(name="restart-probe", title="A restart probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."), act=act)

    def test_in_a_container_it_hands_off_the_host_restart_and_the_resume_command(self) -> None:
        ran: list[str] = []
        code, text = self.run_steps((self.restart_step(ran),), answers=self.answers(), env=self.container_env())
        self.assertEqual(code, 1, text)
        self.assertEqual(ran, [])
        self.assertIn(f"{COMPOSE} restart forgecommand", text)
        self.assertIn(f"{COMPOSE} exec forgecommand forgecommand setup wizard --resume", text)
        self.assertIn("Needs you:", text)
        self.assertNotIn("systemctl", text)
        self.assertEqual(json.loads((self.state_root / "wizard.json").read_text())["reached_step"], "restart-probe")

    def test_after_the_restart_the_person_says_so_and_the_wizard_goes_on(self) -> None:
        ran: list[str] = []
        code, text = self.run_steps((self.restart_step(ran),), answers=self.answers(**{"restart-probe": {"controller_restarted": True}}), env=self.container_env())
        self.assertEqual(ran, ["returned"], text)
        self.assertNotIn("restart forgecommand", text)



class RefusedInContainerTests(Guarded):
    def probe_step(self, call) -> sw.Step:
        return sw.Step(name="refused-probe", title="A probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."), act=call)

    def test_the_listener_command_is_never_run(self) -> None:
        code, text = self.run_steps((self.probe_step(lambda c: steps_module._turn_on_listener(c, {"url": "http://10.0.0.20:8000"})),), answers=self.answers(),
                                    env=self.container_env())
        self.assertEqual(code, 1, text)
        self.assertIn("settings.sh plan --overlay worker-listener", text)      # FC-41.3d8: a hand-off to the host, no longer a refusal
        self.assertIn("docker compose up -d", text)
        self.assertIn("setup wizard --resume", text)
        self.assertEqual(self.calls(), [])

    def test_a_local_model_check_is_never_run(self) -> None:
        code, text = self.run_steps((self.probe_step(lambda c: steps_module._record_local(c, "example-model", "")),), answers=self.answers(), env=self.container_env())
        self.assertEqual(code, 1, text)
        self.assertIn("this container itself", text)
        self.assertEqual(self.calls(), [])


class WholeWizardTests(Guarded):
    def test_no_step_of_the_default_wizard_reaches_a_service_manager_sudo_apply_or_docker(self) -> None:
        self.seed()
        steps = sw.ordered_steps(sw.default_steps())
        self.assertGreater(len(steps), 10)
        seen: list[list[str]] = []
        real = subprocess.run

        def record(argv, *args, **kwargs):
            seen.append([str(item) for item in argv] if isinstance(argv, (list, tuple)) else [str(argv)])
            return real(argv, *args, **kwargs)

        with mock.patch.object(subprocess, "run", record):
            for step in steps:
                with self.subTest(step=step.name):
                    self.run_steps((step,), answers=self.answers(confirm={step.name: True}), env=self.container_env())
        for argv in seen:
            self.assertNotIn(os.path.basename(argv[0]), FORBIDDEN_PROGRAMS, argv)
            self.assertNotIn("setup apply", " ".join(argv))
        self.assertTrue(seen)



class OffModeTests(Volume):
    """The signal is absent or not exactly ``1``: every step is today's, with today's commands (the install tests that exist pass unchanged as well)."""

    def not_exactly_one(self) -> dict[str, str]:
        return {**self.env(), "FORGECOMMAND_CONTAINER": "true"}

    def test_configure_writes_through_setup_apply_as_before(self) -> None:
        code, text = self.run_steps(steps_module.install_steps()[:1], answers=self.answers(configure=self.good_inputs(apply_setup=True)), env=self.not_exactly_one())
        self.assertEqual(code, 0, text)
        self.assertNotIn("seeded configuration", text)
        self.assertEqual(len(self.words("setup", "apply")), 1)

    def test_the_service_step_asks_the_service_manager_and_status(self) -> None:
        self.start()
        code, text = self.run_steps(self.service(run=self.never), answers=self.answers(), env=self.env())
        self.assertEqual(code, 0, text)
        self.assertEqual(self.calls(), [["status", "--json"], ["status", "--json"]])  # + the switches read after Complete (fed7670c, row 71)
        self.assertEqual(self.probes, 1)
        self.assertNotIn("main process", text)

    def test_the_repository_step_still_offers_the_systemd_stop(self) -> None:
        self.serviced()
        self.configured()
        (self.fake / "controller-running").write_text("")
        code, text = self.run_steps(steps_module.install_steps(run=self.never, probe=lambda argv, env: (3, "inactive"))[1:2], answers=self.answers(repository=self.repo_inputs()))
        self.assertEqual(code, 1, text)
        self.assertIn("systemctl --user stop", text)
        self.assertNotIn("docker compose", text)

    def test_the_restart_question_is_the_ordinary_one(self) -> None:
        ran: list[str] = []

        def act(context: sw.StepContext) -> None:
            steps_module._offer_restart(context, "10.0.0.20:8770", (self.never, lambda _h, _p: True))
            ran.append("returned")
        step = sw.Step(name="restart-probe", title="A restart probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."), act=act)
        code, text = self.run_steps((step,), answers=self.answers(), env=self.env())
        self.assertEqual(ran, ["returned"], text)
        self.assertIn("The service was not restarted", text)
        self.assertIn("systemctl --user restart forgecommand-workstation.service", text)
        self.assertNotIn("docker compose", text)


if __name__ == "__main__":
    unittest.main()
