"""USE-06: a model server on this machine must be run by one systemd service, and the guided install says so at the model server step, not only at qualification.

* Every refusal of the service lookup ends in a next step that names the one-line ``systemd-run --user`` command.
* The model server step looks up the service for a server on this machine (a seam here, never ``ss``) and refuses before anything is declared.
* The wizard can write the model server's user service unit itself: it shows the unit, asks, writes it into the user unit folder (a scratch folder here) and starts it
  through the service-manager seam.  It never replaces a unit it did not write, or one changed since it wrote it.
* The two guides state the rule and the offer.
"""
from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_endpoint as se, setup_wizard as sw, setup_wizard_steps as steps_module
from forgecommand.config import Settings
from forgecommand.worker.service_lookup import LookupRefused, ServiceFound
from forgecommand.worker.user_unit import UnitTarget
from tests import test_fc49r4c2c_local_record as local_record
from tests import test_setup_wizard_models as models
from tests import test_worker_service_lookup as lookup_world

DOCKER_REASON = "The process is part of Docker itself (a container's process or Docker's own service), not a service that runs the model server."

ROOT = Path(__file__).resolve().parents[1]
COMMAND = "systemd-run --user"
SERVER = "/usr/local/bin/model-server --host 127.0.0.1 --port 8882"
NAME = "forgecommand-model-local-1.service"


class FakeManager:
    """The service-manager seam: records each ``systemctl --user`` call; nothing real is run."""

    def __init__(self, fail: str | None = None) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail

    def __call__(self, argv: list[str], capture: bool) -> tuple[int, str]:
        assert capture is True, argv                  # every call reads the service manager's answer
        self.calls.append(list(argv))
        return (1, "failed") if self.fail and self.fail in argv else (0, "")


class Lookup:
    """The service lookup seam: refuses until the unit is started, then names it."""

    def __init__(self, manager: FakeManager | None = None, *, always: bool = False) -> None:
        self.manager = manager
        self.always = always
        self.asked: list[tuple[str, int]] = []

    def __call__(self, address: str, port: int) -> ServiceFound:
        self.asked.append((address, port))
        started = self.manager is not None and any("enable" in call for call in self.manager.calls)
        if self.always or not started:
            raise LookupRefused("Process 497 is not in a system service or in this account's user service manager (its control group is /init.scope), so setup cannot name a service for it.")
        return ServiceFound(unit=NAME, scope="user", pid=497, executable="/usr/local/bin/model-server")


def scratch_target(home: Path, manager: FakeManager) -> UnitTarget:
    return UnitTarget(home=lambda: home, env={}, uid=lambda: 1000, user=lambda: "example", run=manager, sleep=lambda _seconds: None)


class LookupWordsTests(lookup_world.LookupCase):
    def listener(self, cgroup: str, pid: int = 497) -> None:
        self.world.process(pid, cgroup=cgroup)
        self.world.listen(f"127.0.0.1:{lookup_world.PORT}", pid)

    def test_each_cgroup_refusal_names_the_command(self) -> None:
        for pid, path in enumerate(("/init.scope", "/user.slice/user-1000.slice/session-3.scope", "/user.slice/user-1000.slice/user@1000.service/app.slice/terminal-1.scope"), 500):
            self.world.lines.clear()
            self.listener(path, pid)
            self.assertIn(COMMAND, self.world.refused("127.0.0.1"), path)

    def test_a_transient_user_service_is_accepted(self) -> None:
        self.listener("/user.slice/user-1000.slice/user@1000.service/app.slice/model-server.service")
        found = self.world.find("127.0.0.1")
        self.assertEqual(("model-server.service", "user"), (found.unit, found.scope))


class TelemetryNextTests(local_record.Local):
    def test_every_refusal_reaching_the_local_plan_names_a_command(self) -> None:
        for reason in ("Two services publish this port, so setup cannot tell which one runs the model server.", DOCKER_REASON):
            self.answer = LookupRefused(reason)
            with self.assertRaises(se.mc.ModelChangeRefusal) as caught:
                se.build_telemetry_local(Settings.from_root(self.root), endpoint_id="local-model", reason="scratch")
            self.assertIn(COMMAND, str(caught.exception))
            self.assertNotIn("no unit name is asked for here", str(caught.exception))


class UnitFileTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.manager = FakeManager()
        self.target = scratch_target(self.home, self.manager)
        self.folder = self.home / ".config" / "systemd" / "user"

    def test_the_plan_shows_the_unit_in_the_user_unit_folder_and_writes_nothing(self) -> None:
        plan = se.plan_model_unit("local-1", SERVER, self.target)
        self.assertEqual(str(self.folder / NAME), plan["path"])
        self.assertEqual("absent", plan["state"])
        self.assertTrue(plan["text"].startswith(se.MODEL_UNIT_MARKER))
        self.assertIn(f"ExecStart={SERVER}\n", plan["text"])
        self.assertIn("WantedBy=default.target", plan["text"])
        self.assertFalse(self.folder.exists())
        self.assertEqual([], self.manager.calls)

    def test_start_writes_the_unit_and_starts_it_through_the_service_manager(self) -> None:
        plan = se.plan_model_unit("local-1", SERVER, self.target)
        se.start_model_unit(plan, self.target)
        self.assertEqual(plan["text"], (self.folder / NAME).read_text())
        self.assertEqual([["systemctl", "--user", "show-environment"], ["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", NAME]], self.manager.calls)
        again = se.plan_model_unit("local-1", SERVER, self.target)
        self.assertEqual("same", again["state"])

    def test_a_unit_it_wrote_and_nobody_changed_is_replaced(self) -> None:
        se.start_model_unit(se.plan_model_unit("local-1", SERVER, self.target), self.target)
        plan = se.plan_model_unit("local-1", SERVER + " --threads 4", self.target)
        self.assertEqual("ours", plan["state"])
        se.start_model_unit(plan, self.target)
        self.assertIn("--threads 4", (self.folder / NAME).read_text())

    def test_a_unit_it_did_not_write_or_one_changed_since_is_never_replaced(self) -> None:
        self.folder.mkdir(parents=True)
        mine = self.folder / NAME
        for text in ("[Service]\nExecStart=/usr/local/bin/model-server\n", se.plan_model_unit("local-1", SERVER, self.target)["text"] + "Environment=EXTRA=1\n"):
            mine.write_text(text)
            with self.assertRaises(se.ModelUnitRefused) as caught:
                se.plan_model_unit("local-1", SERVER + " --threads 4", self.target)
            self.assertIn("will not replace", str(caught.exception))
            self.assertEqual(text, mine.read_text())
        self.assertEqual([], self.manager.calls)

    def test_a_command_the_unit_cannot_hold_safely_is_refused(self) -> None:
        for text in ("model-server --port 8882", "/usr/local/bin/model-server --name $HOME", "/usr/local/bin/model-server --p %h", "", "/usr/local/bin/model-server 'a b'"):
            with self.assertRaises(se.ModelUnitRefused, msg=text):
                se.plan_model_unit("local-1", text, self.target)

    def test_a_service_manager_that_fails_is_reported_with_the_unit_kept(self) -> None:
        manager = FakeManager(fail="enable")
        target = scratch_target(self.home, manager)
        with self.assertRaises(se.ModelUnitRefused) as caught:
            se.start_model_unit(se.plan_model_unit("local-1", SERVER, target), target)
        self.assertIn("systemctl --user enable --now", str(caught.exception))


class WizardStepTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "state"
        self.root.mkdir()
        self.home = Path(temporary.name) / "home"
        self.manager = FakeManager()

    def run_step(self, inputs: dict[str, object], lookup: Lookup, declared: bool = False) -> tuple[int, str, models.FakeRunner]:
        runner = models.FakeRunner()
        if declared:
            runner.endpoints.append({"endpoint_id": "local-1", "url": "http://127.0.0.1:8882/v1", "model_roles": ["implementation"]})
        out = io.StringIO()
        given = {**models.LIMITS, "endpoint_id": "local-1", "server": "127.0.0.1:8882", **inputs}
        answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": given})
        session = sw.Session(steps=steps_module.local_model_steps(models.fake_resolver([]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root,
                             runner=runner, answers=answers, interactive=False, model_service=se.ModelServiceSeam(find=lookup, target=scratch_target(self.home, self.manager)))
        return sw.run_wizard(session), out.getvalue(), runner

    def test_a_server_no_service_runs_is_refused_at_the_model_server_step_with_the_command(self) -> None:
        lookup = Lookup(always=True)
        _code, text, runner = self.run_step({}, lookup)
        self.assertEqual([("127.0.0.1", 8882)], lookup.asked[:1])
        self.assertIn(COMMAND, text)
        self.assertEqual([], runner.endpoints)                       # refused before anything is declared
        self.assertFalse(any("add" in command for command in runner.argv))
        self.assertEqual([], self.manager.calls)

    def test_the_wizard_writes_the_unit_starts_it_and_then_declares_the_server(self) -> None:
        lookup = Lookup(self.manager)
        _code, text, runner = self.run_step({"write_model_service": True, "server_command": SERVER, "confirm_model_service": True}, lookup)
        unit = self.home / ".config" / "systemd" / "user" / NAME
        self.assertTrue(unit.read_text().startswith(se.MODEL_UNIT_MARKER))
        self.assertIn(f"ExecStart={SERVER}", text)                    # the unit was shown before the yes
        self.assertIn(["systemctl", "--user", "enable", "--now", NAME], self.manager.calls)
        self.assertEqual(["local-1"], [row["endpoint_id"] for row in runner.endpoints])
        self.assertIn("Done: The model server 'local-1' is declared", text)

    def test_without_the_units_own_yes_nothing_is_written(self) -> None:
        lookup = Lookup(self.manager)
        _code, _text, runner = self.run_step({"write_model_service": True, "server_command": SERVER}, lookup)
        self.assertFalse((self.home / ".config").exists())
        self.assertEqual([], self.manager.calls)
        self.assertEqual([], runner.endpoints)

    def test_a_declared_server_no_service_runs_is_not_done(self) -> None:
        lookup = Lookup(always=True)
        _code, text, _runner = self.run_step({}, lookup, declared=True)
        self.assertEqual([("127.0.0.1", 8882)], lookup.asked[:1])
        self.assertIn(COMMAND, text)
        self.assertNotIn("Done: The model server 'local-1'", text)


class GuideTests(unittest.TestCase):
    def test_the_guides_state_the_rule_and_the_offer(self) -> None:
        for name in ("setup-wizard.md", "install.md"):
            text = (ROOT / "docs" / "guides" / name).read_text(encoding="utf-8")
            self.assertIn("must be run by one systemd service", text, name)
            self.assertIn(COMMAND, text, name)
            self.assertIn("write a user service unit", text.replace("writes a user service unit", "write a user service unit"), name)
            self.assertIn("never replaces a unit it did not write", text, name)


if __name__ == "__main__":
    unittest.main()
