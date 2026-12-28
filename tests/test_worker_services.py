"""Stage 18c: the worker's own list of restartable model services (owned by root, in folders only root can write), the polkit rule printed for it, and the one restart it runs (a fake
``systemctl`` records the exact arguments)."""
from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import main as worker_main
from forgecommand.worker import services
from forgecommand.worker.services import ServiceEntry, ServiceRunner, ServicesError, load_services, polkit_rule, restart_argv
from tests.ssh_world import FakeSystemd, write_services_file

ENTRY = {"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model"}


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.trusted = dict(owner_uid=os.getuid(), anchor=self.root)

    def listing(self, *entries: dict) -> Path:
        return write_services_file(self.root / "etc", list(entries) or [ENTRY])


class FileSafetyTests(Base):
    def test_a_safe_file_is_read(self) -> None:
        loaded = load_services(self.listing(ENTRY, {**ENTRY, "name": "model-b", "unit": "model-b.service", "scope": "user"}), **self.trusted)
        self.assertEqual(["model-a", "model-b"], [item.name for item in loaded])
        self.assertEqual("user", loaded[1].scope)

    def test_no_file_is_nothing_to_restart(self) -> None:
        self.assertEqual((), load_services(self.root / "missing.json", **self.trusted))

    def test_a_file_that_is_not_owned_by_root_is_refused_with_the_fix(self) -> None:
        path = self.listing()
        with self.assertRaises(ServicesError) as caught:
            load_services(path, owner_uid=os.getuid() + 1, anchor=self.root)
        self.assertIn("is not owned by", str(caught.exception))
        self.assertIn("chown root:root", str(caught.exception))
        with self.assertRaises(ServicesError) as real:
            load_services(path, anchor=self.root)          # (the real rule: owned by root; a test file is owned by the test's user)
        self.assertIn("not owned by root", str(real.exception))

    def test_a_file_someone_else_can_write_is_refused(self) -> None:
        path = self.listing()
        for mode in (0o664, 0o646, 0o666):
            os.chmod(path, mode)
            with self.assertRaises(ServicesError) as caught:
                load_services(path, **self.trusted)
            self.assertIn("can be written by someone other than its owner", str(caught.exception), oct(mode))

    def test_a_folder_above_it_that_someone_else_can_write_is_refused(self) -> None:
        path = self.listing()
        os.chmod(path.parent, 0o775)
        with self.assertRaises(ServicesError) as caught:
            load_services(path, **self.trusted)
        self.assertIn("folder", str(caught.exception))
        self.assertIn("above it can be written", str(caught.exception))
        os.chmod(path.parent, 0o777 | stat.S_ISVTX)           # (the sticky bit does not excuse a folder anyone can write)
        with self.assertRaises(ServicesError):
            load_services(path, **self.trusted)
        os.chmod(path.parent, 0o755)
        os.chmod(self.root, 0o775)
        with self.assertRaises(ServicesError) as grand:
            load_services(path, owner_uid=os.getuid(), anchor=self.root)
        self.assertIn(str(self.root), str(grand.exception))
        os.chmod(self.root, 0o755)
        self.assertEqual(1, len(load_services(path, **self.trusted)))

    def test_a_link_is_not_followed(self) -> None:
        path = self.listing()
        link = path.parent / "link.json"
        link.symlink_to(path)
        with self.assertRaises(ServicesError):
            load_services(link, **self.trusted)

    def test_a_malformed_file_is_refused_and_nothing_from_it_is_used(self) -> None:
        folder = self.root / "bad"
        folder.mkdir()
        os.chmod(folder, 0o755)
        cases = {
            "not json": "{",
            "wrong version": json.dumps({"schema_version": "2.0", "services": []}),
            "extra key": json.dumps({"schema_version": "1.0", "services": [], "more": 1}),
            "unit without .service": json.dumps({"schema_version": "1.0", "services": [{**ENTRY, "unit": "model-a.socket"}]}),
            "unit with a space": json.dumps({"schema_version": "1.0", "services": [{**ENTRY, "unit": "a b.service"}]}),
            "unit that is an option": json.dumps({"schema_version": "1.0", "services": [{**ENTRY, "unit": "--now.service"}]}),
            "bad scope": json.dumps({"schema_version": "1.0", "services": [{**ENTRY, "scope": "global"}]}),
            "bad name": json.dumps({"schema_version": "1.0", "services": [{**ENTRY, "name": "Model A"}]}),
            "missing endpoint": json.dumps({"schema_version": "1.0", "services": [{key: value for key, value in ENTRY.items() if key != "endpoint"}]}),
            "twice": json.dumps({"schema_version": "1.0", "services": [ENTRY, ENTRY]}),
            "a note field": json.dumps({"schema_version": "1.0", "services": [{**ENTRY, "start": "yes"}]}),
        }
        for label, text in cases.items():
            path = folder / "services.json"
            path.write_text(text, encoding="utf-8")
            os.chmod(path, 0o644)
            with self.assertRaises(ServicesError, msg=label):
                load_services(path, **self.trusted)


class PolkitTests(Base):
    def test_the_rule_names_exactly_the_system_units_and_the_account(self) -> None:
        entries = load_services(self.listing(ENTRY, {**ENTRY, "name": "model-b", "unit": "model-b.service"}, {**ENTRY, "name": "model-c", "unit": "model-c.service", "scope": "user"}), **self.trusted)
        rule = polkit_rule(entries, "forgecommand-worker")
        self.assertIn('subject.user == "forgecommand-worker"', rule)
        self.assertIn('action.lookup("verb") == "restart"', rule)
        self.assertIn('["model-a.service", "model-b.service"].indexOf(action.lookup("unit")) >= 0', rule)
        self.assertNotIn("model-c.service", rule, "a user unit is the account's own and needs no rule")
        self.assertIn("org.freedesktop.systemd1.manage-units", rule)
        self.assertNotIn("sudo", rule)
        self.assertIn("/etc/polkit-1/rules.d/", rule)

    def test_no_system_unit_means_no_rule(self) -> None:
        entries = load_services(self.listing({**ENTRY, "scope": "user"}), **self.trusted)
        self.assertIn("no rule is needed", polkit_rule(entries, "forgecommand-worker"))
        with self.assertRaises(ServicesError):
            polkit_rule(entries, "bad user")

    def test_the_command_prints_the_rule_and_changes_nothing(self) -> None:
        path = self.listing()
        before = sorted(item.name for item in self.root.rglob("*"))
        out, err = io.StringIO(), io.StringIO()
        with patch.object(worker_main, "load_services", lambda given: load_services(given, **self.trusted)), redirect_stdout(out), redirect_stderr(err):
            code = worker_main.main(["service-rules", "--print", "--services-file", str(path), "--user", "forgecommand-worker"])
        self.assertEqual(0, code)
        self.assertIn('subject.user == "forgecommand-worker"', out.getvalue())
        self.assertEqual(before, sorted(item.name for item in self.root.rglob("*")))
        with self.assertRaises(SystemExit):
            with redirect_stderr(io.StringIO()):
                worker_main.main(["service-rules"])         # --print is required: this command never installs anything


class RestartTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.systemd = FakeSystemd(self.root / "systemd", {"model-a.service": 1000, "model-c.service": 2000})
        self.entries = load_services(self.listing(ENTRY, {**ENTRY, "name": "model-c", "unit": "model-c.service", "scope": "user", "endpoint": "other-model"}), **self.trusted)
        self.now = [1_000_000.0]
        self.runner = self.make_runner()

    def make_runner(self, **changes) -> ServiceRunner:
        options = {"systemctl": str(self.systemd.systemctl), "reader": lambda entry: json.loads(self.systemd.state.read_text())[entry.unit], "probe": lambda endpoint: True,
                   "clock": lambda: self.now[0], "sleep": lambda seconds: self.now.__setitem__(0, self.now[0] + seconds), "settle_seconds": 5.0}
        options.update(changes)
        return ServiceRunner(self.entries, self.root / "state.json", **options)

    def command(self, service: str = "model-a", number: int = 1, **extra) -> dict:
        return {"command_id": number, "command": "restart-service", "service": service, **extra}

    def test_the_only_thing_run_is_systemctl_restart_of_the_allowed_unit_with_a_cleared_environment(self) -> None:
        result = self.runner.restart(self.command(), busy_endpoints=set())
        self.assertEqual("restarted", result["outcome"], result)
        calls = self.systemd.calls()
        self.assertEqual([["--no-ask-password", "restart", "--", "model-a.service"]], [call["argv"] for call in calls], "exactly one call, exactly this")
        self.assertLessEqual(set(calls[0]["env"]), {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "PWD", "SHLVL", "_", "XDG_RUNTIME_DIR"}, "a cleared environment")
        self.assertEqual({"PATH", "LANG", "LC_ALL"}, set(calls[0]["env"]) & {"PATH", "LANG", "LC_ALL", "HOME", "USER", "SSH_AUTH_SOCK", "PYTHONPATH"})
        self.assertEqual(("active", 1001), (result["unit_state"]["active"], result["unit_state"]["main_pid"]))

    def test_a_user_unit_is_restarted_with_user_and_its_own_runtime_folder(self) -> None:
        self.assertEqual(["/x/systemctl", "--user", "--no-ask-password", "restart", "--", "model-c.service"], restart_argv("/x/systemctl", self.entries[1]))
        self.assertEqual(["/x/systemctl", "--no-ask-password", "restart", "--", "model-a.service"], restart_argv("/x/systemctl", self.entries[0]))
        self.assertEqual(f"/run/user/{os.getuid()}", services.environment_for("user")["XDG_RUNTIME_DIR"])
        self.assertNotIn("XDG_RUNTIME_DIR", services.environment_for("system"))
        result = self.runner.restart(self.command("model-c"), busy_endpoints=set())
        self.assertEqual("restarted", result["outcome"])
        self.assertEqual(["--user", "--no-ask-password", "restart", "--", "model-c.service"], self.systemd.calls()[0]["argv"])

    def test_a_service_the_machines_own_list_does_not_name_is_refused_and_nothing_is_run(self) -> None:
        for command in (self.command("model-z"), {"command_id": 2, "command": "restart-service", "service": "model-a; rm -rf /"}, {"command_id": 3, "command": "stop-service", "service": "model-a"},
                        {"command_id": 4, "command": "restart-service"}):
            result = self.runner.restart(command, busy_endpoints=set())
            self.assertEqual("refused", result["outcome"], command)
        self.assertEqual([], self.systemd.calls())

    def test_a_service_in_use_waits_unless_the_controller_says_now(self) -> None:
        refused = self.runner.restart(self.command(), busy_endpoints={"local-model"})
        self.assertEqual("refused", refused["outcome"])
        self.assertIn("a step is still using", refused["detail"])
        self.assertEqual([], self.systemd.calls())
        forced = self.runner.restart(self.command(number=2, force_now=True), busy_endpoints={"local-model"})
        self.assertEqual("restarted", forced["outcome"])

    def test_at_most_one_restart_per_service_every_ten_minutes_even_across_a_restart_of_the_worker(self) -> None:
        self.assertEqual("restarted", self.runner.restart(self.command(), busy_endpoints=set())["outcome"])
        self.now[0] += 100
        again = self.runner.restart(self.command(number=2), busy_endpoints=set())
        self.assertEqual("failed", again["outcome"], "a limit is a failure, never 'nothing ran': the controller keeps the endpoint held")
        self.assertIn("at most once every ten minutes", again["detail"])
        self.assertEqual(1, len(self.systemd.calls()))
        fresh = self.make_runner()                    # a new process of the worker reads the rate limit from disk
        self.assertEqual("failed", fresh.restart(self.command(number=3), busy_endpoints=set())["outcome"])
        self.assertEqual("restarted", fresh.restart(self.command("model-c", number=4), busy_endpoints=set())["outcome"], "another service has its own limit")
        self.now[0] += 600
        self.assertEqual("restarted", fresh.restart(self.command(number=5), busy_endpoints=set())["outcome"])

    def test_one_restart_at_a_time(self) -> None:
        slow = FakeSystemd(self.root / "slow", {"model-a.service": 1000}, delay=1.5)
        runner = ServiceRunner(self.entries, self.root / "slow-state.json", systemctl=str(slow.systemctl), reader=lambda entry: json.loads(slow.state.read_text()).get(entry.unit, {"active": "inactive"}),
                               probe=lambda endpoint: True, settle_seconds=5.0, sleep=lambda seconds: time.sleep(0.1))
        results: list[dict] = []
        thread = threading.Thread(target=lambda: results.append(runner.restart(self.command(), busy_endpoints=set())))
        thread.start()
        time.sleep(0.5)
        second = runner.restart(self.command("model-c", number=2), busy_endpoints=set())
        thread.join()
        self.assertEqual("refused", second["outcome"])
        self.assertIn("another restart is in progress", second["detail"])
        self.assertEqual("restarted", results[0]["outcome"])

    def test_a_refusal_by_the_system_is_a_failure_with_the_polkit_hint(self) -> None:
        self.systemd.fail_next_calls()
        result = self.runner.restart(self.command(), busy_endpoints=set())
        self.assertEqual("failed", result["outcome"])
        self.assertIn("Access denied", result["detail"])
        self.assertIn("polkit", result["detail"])

    def test_a_unit_that_does_not_come_back_or_whose_endpoint_does_not_answer_is_a_failure(self) -> None:
        silent = self.make_runner(probe=lambda endpoint: False)
        result = silent.restart(self.command(), busy_endpoints=set())
        self.assertEqual("failed", result["outcome"])
        self.assertIn("model endpoint did not answer", result["detail"])

    def test_what_is_reported_about_the_units_is_read_never_changed(self) -> None:
        states = self.runner.states()
        self.assertEqual({"model-a", "model-c"}, {item["name"] for item in states})
        a = next(item for item in states if item["name"] == "model-a")
        self.assertEqual(("model-a.service", "system", "local-model", "active", 1000), (a["unit"], a["scope"], a["endpoint"], a["active"], a["main_pid"]))
        self.assertEqual([], self.systemd.calls())
        broken = self.make_runner(reader=lambda entry: (_ for _ in ()).throw(RuntimeError("no")))
        self.assertTrue(all(item["active"] == "unknown" for item in broken.states()))

    def test_the_real_unit_state_reader_asks_only_systemctl_show(self) -> None:
        calls: list[list[str]] = []

        def run(command, **kwargs):
            calls.append(command)
            import subprocess
            return subprocess.CompletedProcess(command, 0, "ActiveState=active\nMainPID=4242\nActiveEnterTimestamp=Wed 2026-10-14 10:00:00 UTC\n", "")
        state = services.read_unit_state(self.entries[0], systemctl="/x/systemctl", run=run)
        self.assertEqual(["/x/systemctl", "show", "-p", "ActiveState", "-p", "MainPID", "-p", "ActiveEnterTimestamp", "-p", "NRestarts", "-p", "ControlGroup", "--", "model-a.service"], calls[0])
        self.assertEqual(("active", 4242), (state["active"], state["main_pid"]))


class RunnerCommandTests(Base):
    """What the worker's service loop does with a command the controller sends: run it once, whatever number of times it is repeated, and report its result until the controller has it."""

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.worker.client import Response
        from forgecommand.worker.config import WorkerConfig
        from forgecommand.worker.runner import WorkerRunner
        self.calls: list[dict] = []
        self.posts: list[tuple[str, dict]] = []
        outer = self

        class Stub:
            entries = {"model-a": ServiceEntry("model-a", "model-a.service", "system", "local-model")}

            def restart(self, command, *, busy_endpoints):
                outer.calls.append({"command": dict(command), "busy": set(busy_endpoints)})
                return {"command_id": command["command_id"], "outcome": "restarted", "detail": "ok"}

            def states(self):
                return [{"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model", "active": "active", "main_pid": 1, "since": None}]

        class Client:
            def post_json(self, path, body, *, timeout=None):
                outer.posts.append((path, body))
                return Response(200, {}, json.dumps({"state": "APPROVED", "recorded": True}).encode())

        config = WorkerConfig(root=self.root / "worker")
        self.runner = WorkerRunner(config, quick_self_test=True, services=Stub())
        self.runner.transport = Client()
        self.patch = patch("forgecommand.worker.runner.COMMAND_FOLLOW_UP_SECONDS", 0.05)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.runner.stopping.set)

    def wait_for(self, condition) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not condition():
            time.sleep(0.05)
        self.assertTrue(condition())

    def test_a_command_repeated_by_the_controller_is_run_once_and_its_result_is_reported_until_taken(self) -> None:
        command = {"command_id": 7, "command": "restart-service", "service": "model-a", "force_now": False}
        self.runner.handle_commands([command, command])
        self.wait_for(lambda: any("command_results" in body for _path, body in self.posts))
        self.runner.handle_commands([command])
        time.sleep(0.3)
        self.assertEqual(1, len(self.calls), "run once, however often the controller repeats it")
        reported = [body["command_results"] for _path, body in self.posts if "command_results" in body]
        self.assertEqual([{"command_id": 7, "outcome": "restarted", "detail": "ok", "command": "restart-service"}], reported[0])      # (PX-R9 B1-a: every result names its command)
        self.assertEqual("model-a", [body for _path, body in self.posts if "services" in body][0]["services"][0]["name"], "every report carries the unit state of the declared services")
        self.runner.report_once()
        self.assertNotIn("command_results", self.posts[-1][1], "once the controller took the result it is not sent again")

    def test_the_service_in_use_is_told_to_the_restart(self) -> None:
        class Job:
            grant = {"endpoint": "local-model"}

            def alive(self):
                return True
        self.runner.jobs = {"job-1": Job()}
        self.runner.handle_commands([{"command_id": 8, "command": "restart-service", "service": "model-a", "force_now": False}])
        self.wait_for(lambda: self.calls)
        self.assertEqual({"local-model"}, self.calls[0]["busy"])

    def test_a_machine_with_no_list_of_its_own_refuses_every_command_and_runs_nothing(self) -> None:
        self.runner.services = None
        self.runner.handle_commands([{"command_id": 9, "command": "restart-service", "service": "model-a", "force_now": False}])
        self.wait_for(lambda: ("restart-service", 9) in self.runner._command_results or any("command_results" in body for _path, body in self.posts))
        sent = [item for _path, body in self.posts for item in body.get("command_results", [])] or list(self.runner._command_results.values())
        self.assertEqual("refused", sent[0]["outcome"])
        self.assertEqual([], self.calls)


class RootTests(Base):
    """A worker's folder is either a worker that connects out or an SSH machine's worker, and one process of it runs at a time."""

    def tearDown(self) -> None:
        for descriptor in worker_main._ROOT_LOCKS:
            os.close(descriptor)
        worker_main._ROOT_LOCKS.clear()

    def test_the_second_process_of_a_root_is_refused_in_plain_words(self) -> None:
        root = self.root / "worker"
        worker_main.hold_root(root, "ssh")
        with self.assertRaises(worker_main.ConductorError) as caught:
            worker_main.hold_root(root, "ssh")
        self.assertIn("already has a session open", str(caught.exception))
        self.assertEqual("ssh", (root / "transport").read_text().strip())
        self.assertEqual(0o700, stat.S_IMODE(root.stat().st_mode))

    def test_a_root_is_never_both(self) -> None:
        listener, ssh = self.root / "listener-root", self.root / "ssh-root"
        worker_main.hold_root(ssh, "ssh")
        with self.assertRaises(worker_main.ConductorError) as caught:
            worker_main.hold_root(ssh, "listener")
        self.assertIn("belongs to an SSH machine's worker", str(caught.exception))
        (listener / "identity").mkdir(parents=True)
        (listener / "transport").write_text("listener\n")
        with self.assertRaises(worker_main.ConductorError) as other:
            worker_main.hold_root(listener, "ssh")
        self.assertIn("belongs to a worker that connects out", str(other.exception))
        out = io.StringIO()
        with patch("sys.stdout", out):
            code = worker_main.main(["--root", str(ssh), "enroll", "--controller", "worker.example.test:9443", "--code", "fcw1.abc123." + "q" * 16 + "." + "f" * 64])
        self.assertEqual(1, code)
        self.assertIn("belongs to an SSH machine's worker", out.getvalue())


if __name__ == "__main__":
    unittest.main()
