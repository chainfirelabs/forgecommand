"""FC-49r4c r4c2b: a local qualification of a unit whose model server runs in a container is judged on that container's own memory group.

* R9: the local entry of ``qualification_service_units`` may name a ``container``; it round-trips, and a bad name or a container on a machine entry is refused.
* R10: the local read gives the worker's reading shape, judged by the same parser and verdict as a remote machine; a named container passes on small swap-out and fails on 300 MB.
* R13: a unit that starts a container, with none named, is unknown in the exact words, whose next step is the setup wizard, never a file.
* R2: a replaced container is unknown.  R10: the recorded unit, scope and container must still be the ones that serve the endpoint's address and port.
* The machine's own oom and swap numbers appear only in ``host_context``, never in the verdict.
"""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import cli, qualification_run as run
from forgecommand.config import ConfigurationError, LocalUnitSource, Settings
from forgecommand.qualification_run import QualificationRefusal, RunRequest, Seams, TelemetryReaders, telemetry_violations
from forgecommand.worker.service_lookup import LookupRefused, ServiceFound

REPO = Path(__file__).resolve().parents[1]
BOUND = 268435456
POLICY = {"max_restarts": 0, "max_latency_ms": 60000, "max_swap_delta_bytes": BOUND}
GEN_A, GEN_B = "0123456789abcdef", "fedcba9876543210"
MB = 1024 * 1024
UNIT = "model-server.service"
BOX = "box-a"


def reading(swap: int, oom: int = 0, generation: str = GEN_A) -> dict:
    return {"memory_generation": generation, "unit_swap_out_bytes": swap, "unit_oom_kills": oom}


class World(unittest.TestCase):
    """Fakes for the three host readers and the container reader; the test sets what each next reading says."""

    def setUp(self) -> None:
        self.unit: dict = {"ActiveState": "active", "NRestarts": 0, "MainPID": 42, "ActiveEnterTimestamp": "x", "ContainerClient": True}
        self.box: dict | Exception = reading(0)
        self.host = {"oom": 0, "used": 1000, "out": 0}
        self.asked: list[str] = []

    def unit_state(self, unit: str, system: bool) -> dict:
        return dict(self.unit)

    def container_memory(self, name: str) -> dict:
        self.asked.append(name)
        if isinstance(self.box, Exception):
            raise self.box
        return dict(self.box)

    def seams(self) -> Seams:
        return Seams(readers=TelemetryReaders(self.unit_state, lambda: self.host["oom"], lambda: self.host["used"], lambda: self.host["out"], self.container_memory))

    def request(self, container: str | None = BOX) -> RunRequest:
        return RunRequest(root=Path("/nonexistent"), endpoint_id="local-model", fleet_id="fleet-x", actor="op", reason="check", service_unit=UNIT, system_service=False, container=container)

    def window(self, before: dict | Exception, after: dict | Exception, *, container: str | None = BOX, host_after: dict | None = None) -> tuple[dict, dict]:
        seams, request = self.seams(), self.request(container)
        self.box = before
        first = run.telemetry_snapshot(seams, request)
        self.box = after
        if host_after:
            self.host.update(host_after)
        return run.derive_telemetry(first, run.telemetry_snapshot(seams, request), 1200)


class ContainerVerdictTests(World):
    def test_the_containers_own_small_swap_out_passes(self) -> None:
        telemetry, detail = self.window(reading(1000), reading(1000 + 9 * MB))
        self.assertEqual((False, 9 * MB), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        self.assertIn("container memory group", detail["caveat"])
        self.assertEqual([BOX, BOX], self.asked)

    def test_the_containers_own_300_mb_swap_out_fails(self) -> None:
        telemetry, detail = self.window(reading(0), reading(300 * MB))
        self.assertEqual(300 * MB, telemetry["swap_delta_bytes"])
        self.assertEqual(1, len([reason for reason in telemetry_violations(telemetry, POLICY, detail) if "own swap-out (its container's memory group)" in reason]))

    def test_the_containers_own_oom_kill_fails(self) -> None:
        telemetry, _ = self.window(reading(0, oom=1), reading(0, oom=2))
        self.assertIs(True, telemetry["oom"])
        self.assertTrue(telemetry_violations(telemetry, POLICY))

    def test_the_machines_numbers_are_context_only(self) -> None:
        """The machine swaps hard and kills something else; the container is quiet: the verdict is the container's, the machine's numbers sit in host_context."""
        self.host.update(oom=0, used=1000, out=0)
        telemetry, detail = self.window(reading(5), reading(5), host_after={"oom": 4, "used": 10**9, "out": 10**10})
        self.assertEqual((False, 0), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertEqual([], telemetry_violations(telemetry, POLICY))
        self.assertEqual({"oom_kill_rose": True, "swap_used_bytes_delta": 10**9 - 1000, "swap_out_bytes_delta": 10**10}, detail["host_context"])

    def test_a_replaced_container_is_unknown(self) -> None:
        telemetry, detail = self.window(reading(0), reading(0, generation=GEN_B))
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertTrue(any("container was replaced during the window" in note for note in detail["notes"]))

    def test_a_lower_swap_out_counter_is_unknown_never_zero(self) -> None:
        telemetry, _ = self.window(reading(5 * MB), reading(1 * MB))
        self.assertIsNone(telemetry["swap_delta_bytes"])
        self.assertIs(False, telemetry["oom"])

    def test_a_problem_reading_is_unknown_in_words(self) -> None:
        for code, words in (("container_not_found", "container was not found"), ("cgroup_v1", "cgroup v1"), ("engine_not_local", "on another machine")):
            with self.subTest(code):
                telemetry, detail = self.window({"memory_problem": code}, {"memory_problem": code})
                self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
                self.assertTrue(any(words in note for note in detail["notes"]), detail["notes"])

    def test_numbers_beside_a_problem_or_a_reader_that_fails_are_unknown(self) -> None:
        for broken in ({"memory_problem": "container_changed", "unit_swap_out_bytes": 5}, {"unit_swap_out_bytes": 5}, {}, OSError("docker is gone")):
            with self.subTest(str(broken)):
                telemetry, detail = self.window(reading(0), broken)
                self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
                self.assertTrue(detail["notes"])
                self.assertIn("host_context", detail)

    def test_a_missing_container_reader_is_unknown(self) -> None:
        seams = Seams(readers=TelemetryReaders(self.unit_state, lambda: 0, lambda: 0))
        shot = run.telemetry_snapshot(seams, self.request())
        telemetry, detail = run.derive_telemetry(shot, shot, 10)
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertTrue(detail["notes"])


class NoContainerNamedTests(World):
    def test_a_container_client_with_no_container_named_is_unknown_in_the_exact_words(self) -> None:
        telemetry, detail = self.window(reading(0), reading(0), container=None)
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertEqual([], self.asked)
        words = ("this model server runs in a container, and its telemetry source does not name the container, so its own memory can't be read: run `forgecommand setup wizard` and choose the qualification step "
                 "(it finds the container and asks you to confirm it) or, on the Admin page, Fleet, Change the telemetry source, then run again")
        self.assertEqual(words, run.NO_CONTAINER_NAMED)
        self.assertIn(words, detail["notes"])
        self.assertNotIn("controller.json", words)
        self.assertTrue(telemetry_violations(telemetry, POLICY))

    def test_a_unit_that_holds_the_server_is_judged_on_its_own_cgroup_numbers(self) -> None:
        self.unit.pop("ContainerClient")
        first = {**self.unit, "Memory": {"memory_source": "unit", **reading(10)}}
        later = {**self.unit, "Memory": {"memory_source": "unit", **reading(10 + 9 * MB)}}
        states = iter([first, later])
        seams = Seams(readers=TelemetryReaders(lambda unit, system: dict(next(states)), lambda: 0, lambda: 0))
        before = run.telemetry_snapshot(seams, self.request(None))
        telemetry, detail = run.derive_telemetry(before, run.telemetry_snapshot(seams, self.request(None)), 10)
        self.assertEqual((False, 9 * MB), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertIn("unit memory group", detail["caveat"])
        self.assertNotIn("Memory", before["unit"])

    def test_a_local_unit_reading_with_no_memory_fields_never_says_to_upgrade_a_worker(self) -> None:
        """No worker is involved locally, so the remote 'worker too old' words must not appear (wording batch, 2026-11-12)."""
        self.unit.pop("ContainerClient")
        states = iter([{**self.unit, "Memory": {}}, {**self.unit, "Memory": {}}])
        seams = Seams(readers=TelemetryReaders(lambda unit, system: dict(next(states)), lambda: 0, lambda: 0))
        before = run.telemetry_snapshot(seams, self.request(None))
        telemetry, detail = run.derive_telemetry(before, run.telemetry_snapshot(seams, self.request(None)), 10)
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertIn(run.LOCAL_UNIT_NO_MEMORY, detail["notes"])
        self.assertFalse(any("upgrade the worker" in note for note in detail["notes"]))

    def test_a_unit_with_no_own_numbers_is_unknown_not_judged_on_the_machine(self) -> None:
        self.unit.pop("ContainerClient")
        telemetry, detail = self.window(reading(0), reading(0), container=None, host_after={"oom": 0, "used": 5000})
        self.assertEqual((None, None), (telemetry["oom"], telemetry["swap_delta_bytes"]))
        self.assertIn(run.LOCAL_MEMORY_NOT_READ, detail["notes"])
        self.assertIn("never judge", detail["caveat"])


class BindingTests(unittest.TestCase):
    def pre(self, container: str = BOX) -> SimpleNamespace:
        return SimpleNamespace(container=container, service_unit=UNIT, system_service=False, endpoint=SimpleNamespace(url="http://127.0.0.1:18080/v1"))

    def problem(self, found, container: str = BOX):
        seen: list[tuple] = []

        def find(address, port):
            seen.append((address, port))
            if isinstance(found, Exception):
                raise found
            return found
        return run.bound_container_problem(self.pre(container), SimpleNamespace(find_service=find)), seen

    def test_the_same_unit_scope_and_container_binds(self) -> None:
        problem, seen = self.problem(ServiceFound(UNIT, "user", 7, "/usr/bin/docker", BOX))
        self.assertIsNone(problem)
        self.assertEqual([("127.0.0.1", 18080)], seen)

    def test_a_different_unit_scope_or_container_is_unknown(self) -> None:
        for found in (ServiceFound("other.service", "user", 7, "x", BOX), ServiceFound(UNIT, "system", 7, "x", BOX), ServiceFound(UNIT, "user", 7, "x", "box-b"), ServiceFound(UNIT, "user", 7, "x", None)):
            with self.subTest(found):
                problem = self.problem(found)[0]
                self.assertTrue(problem.startswith("the model server's telemetry source changed since it was recorded (recorded: user unit model-server.service, container box-a;"), problem)
                self.assertIn(f"now leads to {found.scope} unit {found.unit}, container {found.container or 'none'}", problem)
                self.assertTrue(problem.endswith(run.SOURCE_CHANGED_FIX), problem)

    def test_a_unit_recorded_without_its_type_binds_to_the_lookups_name(self) -> None:
        """FC-M2-POLISH P1: ``--service-unit model-server`` is ``model-server.service``, the name the listener lookup reports, so the source has not changed."""
        pre = SimpleNamespace(container=BOX, service_unit="model-server", system_service=False, endpoint=SimpleNamespace(url="http://127.0.0.1:18080/v1"))
        self.assertIsNone(run.bound_container_problem(pre, SimpleNamespace(find_service=lambda a, p: ServiceFound(UNIT, "user", 7, "/usr/bin/docker", BOX))))

    def test_a_unit_name_without_a_type_becomes_a_service(self) -> None:
        self.assertEqual(UNIT, RunRequest(Path("/r"), "e", "f", "a", "r", service_unit="model-server").service_unit)
        for kept in (UNIT, "model-server.socket", "box@1.service", None, "", "-rf", "bad name"):
            with self.subTest(kept):
                self.assertEqual(kept, run.canonical_unit_name(kept))
        self.assertEqual("box@1.service", run.canonical_unit_name("box@1"))

    def test_the_health_next_step_for_a_changed_source_names_an_action(self) -> None:
        problem = self.problem(ServiceFound("other.service", "user", 7, "x", BOX))[0]
        words = run.health_next({"oom": None, "swap_delta_bytes": None, "restart_count": 0, "latency_ms": 1}, {"max_restarts": 0, "max_latency_ms": 10, "max_swap_delta_bytes": 0},
                                {"memory_notes": [problem]}, None)
        self.assertTrue(words.endswith("Change the telemetry source, then run again."), words)

    def test_a_listener_that_cannot_be_named_is_unknown(self) -> None:
        problem, _ = self.problem(LookupRefused("More than one process listens"))
        self.assertTrue(problem.startswith("the model server's telemetry source changed since it was recorded"))
        self.assertIn("More than one process", problem)
        self.assertTrue(self.problem(RuntimeError("boom"))[0].startswith("the model server's telemetry source changed"))

    def test_no_container_named_means_no_lookup(self) -> None:
        problem, seen = self.problem(RuntimeError("never called"), container="")
        self.assertEqual((None, []), (problem, seen))

    def test_a_default_port_is_taken_from_the_scheme(self) -> None:
        pre = self.pre()
        pre.endpoint.url = "https://model.example.test/v1"
        seen = []
        run.bound_container_problem(pre, SimpleNamespace(find_service=lambda address, port: seen.append((address, port)) or ServiceFound(UNIT, "user", 7, "x", BOX)))
        self.assertEqual([("model.example.test", 443)], seen)

    def test_the_run_start_default_is_the_workers_lookup(self) -> None:
        self.assertIs(run.find_service, Seams().find_service)


class ConfigTests(unittest.TestCase):
    def settings(self, units) -> Settings:
        body = json.loads((REPO / "examples" / "config" / "controller.json").read_text())
        body.update(omp_executable="/opt/test/bin/omp", omp_configuration_root="/opt/test/omp-config")
        body["qualification_service_units"] = units
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        (root / "config").mkdir()
        (root / "config" / "controller.json").write_text(json.dumps(body), encoding="utf-8")
        return Settings.from_root(root)

    def endpoint(self) -> str:
        return "local-small"        # an endpoint of the example configuration

    def test_a_container_round_trips_and_the_three_part_tuple_is_unchanged(self) -> None:
        name = self.endpoint()
        settings = self.settings({name: {"unit": UNIT, "system": True, "container": BOX}})
        self.assertEqual(LocalUnitSource(UNIT, True, BOX), settings.telemetry_source(name))
        self.assertEqual(BOX, settings.service_container(name))
        self.assertEqual(((name, UNIT, True),), settings.qualification_service_units)
        self.assertEqual(((name, BOX),), settings.qualification_service_containers)

    def test_an_entry_without_a_container_is_as_before(self) -> None:
        name = self.endpoint()
        settings = self.settings({name: {"unit": UNIT}})
        self.assertEqual(LocalUnitSource(UNIT, False, None), settings.telemetry_source(name))
        self.assertIsNone(settings.service_container(name))
        self.assertEqual((), settings.qualification_service_containers)
        self.assertEqual(((name, UNIT, False),), settings.qualification_service_units)

    def test_a_bad_container_name_is_refused(self) -> None:
        name = self.endpoint()
        for bad in ("", "-box", "box name", "box/a", "a" * 129, 5, None, ["box"], True):
            with self.subTest(bad), self.assertRaises(ConfigurationError) as caught:
                self.settings({name: {"unit": UNIT, "container": bad}})
            self.assertIn("container name", str(caught.exception))

    def test_a_container_beside_a_machine_is_refused(self) -> None:
        name = self.endpoint()
        with self.assertRaises(ConfigurationError):
            self.settings({name: {"machine": "example-machine", "service": "model-a", "container": BOX}})

    def test_an_unknown_key_is_still_refused(self) -> None:
        name = self.endpoint()
        with self.assertRaises(ConfigurationError):
            self.settings({name: {"unit": UNIT, "containers": BOX}})

    def test_the_request_container_is_checked_and_resolved(self) -> None:
        name = self.endpoint()
        settings = self.settings({name: {"unit": UNIT, "system": True, "container": BOX}})

        def ask(**changes):
            return run.local_container(RunRequest(root=settings.root, endpoint_id=name, fleet_id="f", actor="op", reason="r", **changes), settings, False)
        self.assertEqual(BOX, ask(service_unit=UNIT, system_service=True), "requalify and model change read it from the entry")
        self.assertEqual("box-b", ask(service_unit=UNIT, system_service=True, container="box-b"), "a flag wins")
        self.assertEqual("", ask(service_unit=UNIT, system_service=False), "another scope is not the recorded entry")
        self.assertEqual("", ask(service_unit="other.service", system_service=True))
        for changes in ({"container": BOX}, {"container": "bad name", "service_unit": UNIT}):
            with self.subTest(changes), self.assertRaises(QualificationRefusal) as caught:
                ask(**changes)
            self.assertIn(caught.exception.code, ("CONTAINER_NEEDS_SERVICE_UNIT", "CONTAINER_NAME_INVALID"))
        with self.assertRaises(QualificationRefusal):
            run.local_container(RunRequest(root=settings.root, endpoint_id=name, fleet_id="f", actor="op", reason="r", service_unit=UNIT, container=BOX), settings, True)


class CliTests(unittest.TestCase):
    def cli(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()), tempfile.TemporaryDirectory() as root:
            code = cli.main(["--root", root, "--json", "qualification", "run", "--endpoint", "local-model", "--fleet-id", "fleet-x", *args, "--actor", "op", "--reason", "check"])
        return code, out.getvalue()

    def test_a_container_without_a_service_unit_is_refused_in_plain_words(self) -> None:
        with patch("forgecommand.qualification_run.execute") as execute:
            code, out = self.cli("--container", BOX)
        self.assertNotEqual(0, code)
        error = json.loads(out)["error"]
        self.assertEqual("CONTAINER_NEEDS_SERVICE_UNIT", error["code"])
        self.assertIn("--service-unit", error["message"])
        execute.assert_not_called()

    def test_a_container_beside_a_machine_flag_is_refused(self) -> None:
        with patch("forgecommand.qualification_run.execute") as execute:
            code, out = self.cli("--telemetry-machine", "example-machine", "--machine-service", "model-a", "--container", BOX)
        self.assertNotEqual(0, code)
        self.assertEqual("CONTAINER_NEEDS_SERVICE_UNIT", json.loads(out)["error"]["code"])
        execute.assert_not_called()

    def test_a_container_with_a_service_unit_reaches_the_request(self) -> None:
        seen: list[RunRequest] = []

        def execute(request, seams=None):
            seen.append(request)
            return 0, {"status": "RECORDED", "next": []}
        with patch("forgecommand.qualification_run.execute", execute), patch("forgecommand.cli._readable_database"), patch("forgecommand.cli._fleet_id", return_value="fleet-x"), \
                patch("forgecommand.cli._runtime_components", return_value=(None, SimpleNamespace(from_root=lambda *a, **k: None))):
            code, _ = self.cli("--service-unit", UNIT, "--container", BOX)
        self.assertEqual(0, code)
        self.assertEqual([(UNIT, BOX)], [(item.service_unit, item.container) for item in seen])

    def test_the_two_dashboard_messages_name_the_wizard_not_a_file(self) -> None:
        from forgecommand import fleet_requalify as fr
        import inspect
        source = inspect.getsource(fr)
        self.assertNotIn("config/controller.json on the workstation", source)
        self.assertNotIn("add qualification_service_units to config/controller.json", source)
        self.assertIn("forgecommand setup", source)


if __name__ == "__main__":
    unittest.main()
