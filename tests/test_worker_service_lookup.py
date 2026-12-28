"""the systemd service that runs the model server is found from the answering address and the granted port; anything unclear is refused in plain words."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from forgecommand.worker.service_lookup import LookupRefused, ServiceFound, find_service

UID = 1000
PORT = 49321


class World:
    """A fake /proc tree and a fake ``ss`` / ``systemctl`` under a temporary folder."""

    def __init__(self, root: Path) -> None:
        self.proc = root / "proc"
        self.lines: list[str] = []
        self.triggered: dict[str, str] = {}
        self.calls: list[list[str]] = []
        self.ss_fails = False
        self.containers: list[dict] = []
        self.docker_fails: str | None = None   # "exit", "missing" or "json"
        (self.proc / "self" / "ns").mkdir(parents=True)
        os.symlink("net:[4026531840]", self.proc / "self" / "ns" / "net")

    def process(self, pid: int, *, exe: str = "/usr/bin/example-server", cgroup: str = "/system.slice/example-model.service", netns: str = "net:[4026531840]") -> None:
        folder = self.proc / str(pid)
        (folder / "ns").mkdir(parents=True)
        os.symlink(netns, folder / "ns" / "net")
        os.symlink(exe, folder / "exe")
        (folder / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")

    def listen(self, local: str, *pids: int) -> None:
        users = "users:(" + ",".join(f'("example",pid={pid},fd=3)' for pid in pids) + ")" if pids else ""
        self.lines.append(f"LISTEN 0      4096   {local}   0.0.0.0:*   {users}".rstrip())

    def container(self, name: str = "example-ctr", *, ip: str = "0.0.0.0", port: int = PORT, restart: str = "no", labels: dict | None = None, ident: str | None = None) -> None:
        self.containers.append({"Id": ident or ("a" * 63 + str(len(self.containers))), "Name": "/" + name, "HostConfig": {"RestartPolicy": {"Name": restart}}, "Config": {"Labels": labels or {}},
                                "NetworkSettings": {"Ports": {f"{port}/tcp": [{"HostIp": ip, "HostPort": str(port)}], "9999/tcp": None}}})

    def cli(self, pid: int, *args: str, cgroup: str = "/system.slice/example-ctr.service", exe: str = "docker") -> None:
        folder = self.proc / str(pid)
        folder.mkdir(parents=True)
        (folder / "cmdline").write_bytes(b"\0".join(item.encode() for item in (exe, *args)) + b"\0")
        (folder / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")

    def run(self, argv, **_kw):
        self.calls.append(list(argv))
        if argv[0].endswith("ss"):
            return subprocess.CompletedProcess(argv, 1 if self.ss_fails else 0, "\n".join(self.lines) + "\n", "")
        if argv[0].endswith("docker"):
            if self.docker_fails == "missing":
                raise FileNotFoundError(argv[0])
            if self.docker_fails == "exit":
                return subprocess.CompletedProcess(argv, 1, "", "permission denied")
            if argv[1] == "ps":
                return subprocess.CompletedProcess(argv, 0, "".join(item["Id"] + "\n" for item in self.containers), "")
            return subprocess.CompletedProcess(argv, 0, "not json" if self.docker_fails == "json" else json.dumps(self.containers), "")
        unit = argv[-1]
        return subprocess.CompletedProcess(argv, 0, self.triggered.get(unit, "") + "\n", "")

    def find(self, address: str = "192.0.2.10", port: int = PORT, uid: int = UID) -> ServiceFound:
        return find_service(address, port, run=self.run, proc_root=self.proc, uid=uid, ss="/usr/bin/ss", systemctl="/usr/bin/systemctl",
                            docker="/usr/bin/docker")

    def refused(self, address: str = "192.0.2.10", port: int = PORT, uid: int = UID) -> str:
        with self_case.assertRaises(LookupRefused) as caught:
            self.find(address, port, uid)
        return caught.exception.reason


self_case = unittest.TestCase()


class LookupCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.world = World(Path(temp.name))


class PassTests(LookupCase):
    def test_a_system_unit_passes(self) -> None:
        self.world.process(500)
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.assertEqual(ServiceFound("example-model.service", "system", 500, "/usr/bin/example-server"), self.world.find())
        self.assertIn("--", self.world.calls[-1])
        self.assertNotIn("--user", self.world.calls[-1])

    def test_a_user_unit_of_this_account_passes(self) -> None:
        self.world.process(501, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/example-model.service")
        self.world.listen(f"192.0.2.10:{PORT}", 501)
        found = self.world.find()
        self.assertEqual(("example-model.service", "user"), (found.unit, found.scope))
        self.assertIn("--user", self.world.calls[-1])

    def test_an_exact_address_beats_a_wildcard(self) -> None:
        self.world.process(500)
        self.world.process(502, exe="/usr/bin/other", cgroup="/system.slice/other.service")
        self.world.listen(f"0.0.0.0:{PORT}", 502)
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.assertEqual("example-model.service", self.world.find().unit)

    def test_a_wildcard_is_used_only_when_no_exact_listener_exists(self) -> None:
        self.world.process(502, exe="/usr/bin/other", cgroup="/system.slice/other.service")
        self.world.listen(f"0.0.0.0:{PORT}", 502)
        self.assertEqual("other.service", self.world.find().unit)
        self.world.lines.clear()
        self.world.listen(f"[::]:{PORT}", 502)
        self.assertEqual("other.service", self.world.find("2001:db8::1").unit)

    def test_a_wildcard_of_the_other_family_does_not_match(self) -> None:
        self.world.process(502)
        self.world.listen(f"0.0.0.0:{PORT}", 502)
        self.assertIn("Nothing is listening", self.world.refused("2001:db8::1"))

    def test_a_forwarder_on_another_address_with_the_same_port_does_not_matter(self) -> None:
        self.world.process(600, exe="/usr/bin/socat", cgroup="/system.slice/forward.service")
        self.world.process(500)
        self.world.listen(f"192.0.2.99:{PORT}", 600)
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.assertEqual("example-model.service", self.world.find().unit)

    def test_ipv4_and_ipv6_sockets_of_one_process_are_one_owner(self) -> None:
        self.world.process(500)
        self.world.listen(f"[::]:{PORT}", 500)
        self.world.listen(f"0.0.0.0:{PORT}", 500)
        self.assertEqual(500, self.world.find().pid)

    def test_a_bracketed_loopback_address_matches(self) -> None:
        self.world.process(500)
        self.world.listen(f"[::1]:{PORT}", 500)
        self.assertEqual(500, self.world.find("[::1]").pid)


class RefuseTests(LookupCase):
    def test_two_owning_processes_refuse(self) -> None:
        self.world.process(500)
        self.world.process(501)
        self.world.listen(f"192.0.2.10:{PORT}", 500, 501)
        self.assertIn("More than one process", self.world.refused())
        self.world.lines.clear()
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.world.listen(f"0.0.0.0:{PORT}", 501)
        self.assertEqual(500, self.world.find().pid)  # the exact one is the only candidate
        self.world.lines.clear()
        self.world.listen(f"*:{PORT}", 500)
        self.world.listen(f"0.0.0.0:{PORT}", 501)
        self.assertIn("More than one process", self.world.refused())

    def test_an_invisible_listener_refuses_and_says_who_must_look(self) -> None:
        self.world.listen(f"192.0.2.10:{PORT}")
        text = self.world.refused()
        self.assertIn("cannot see which process", text)
        self.assertIn("root", text)

    def test_nothing_listening_refuses(self) -> None:
        self.assertIn("Nothing is listening", self.world.refused())

    def test_another_network_namespace_refuses(self) -> None:
        self.world.process(500, netns="net:[4026532999]")
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.assertIn("another network namespace", self.world.refused())

    def test_an_unreadable_process_refuses(self) -> None:
        self.world.listen(f"192.0.2.10:{PORT}", 777)
        self.assertIn("could not read", self.world.refused())

    def test_forwarders_refuse(self) -> None:
        for name in ("socat", "socat1", "haproxy", "nginx", "ssh", "sshd", "systemd-socket-proxyd"):
            with self.subTest(name):
                self.world = World(self.world.proc.parent / name)
                self.world.process(500, exe=f"/usr/bin/{name}")
                self.world.listen(f"192.0.2.10:{PORT}", 500)
                self.assertIn(f"is {name}", self.world.refused())

    def test_a_scope_is_not_a_service(self) -> None:
        self.world.process(500, cgroup="/system.slice/example.scope")
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        text = self.world.refused()
        self.assertIn("not run as one systemd service", text)
        self.assertIn("memory kills", text)
        self.world.process(501, cgroup="/user.slice/user-1000.slice/session-3.scope")
        self.world.lines[:] = [f"LISTEN 0 1 192.0.2.10:{PORT} 0.0.0.0:* users:((\"x\",pid=501,fd=3))"]
        self.assertIn("not in a system service or", self.world.refused())

    def test_a_service_with_a_sub_group_or_nested_services_refuses(self) -> None:
        for path in ("/system.slice/example.service/sub", "/system.slice/a.service/b.service", "/", "/init.scope", "/machine.slice/example.service"):
            with self.subTest(path):
                self.world = World(self.world.proc.parent / path.replace("/", "_"))
                self.world.process(500, cgroup=path)
                self.world.listen(f"192.0.2.10:{PORT}", 500)
                self.world.refused()

    def test_a_socket_activated_unit_refuses(self) -> None:
        self.world.process(500)
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.world.triggered["example-model.service"] = "example-model.socket"
        self.assertIn("socket unit", self.world.refused())

    def test_pid_one_refuses(self) -> None:
        self.world.process(1, exe="/usr/lib/systemd/systemd", cgroup="/init.scope")
        self.world.listen(f"192.0.2.10:{PORT}", 1)
        self.assertIn("socket activation", self.world.refused())

    def test_a_user_unit_of_another_account_refuses(self) -> None:
        self.world.process(500, cgroup="/user.slice/user-1001.slice/user@1001.service/app.slice/example-model.service")
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.assertIn("another account", self.world.refused())

    def test_a_unit_name_that_fails_the_services_pattern_refuses(self) -> None:
        self.world.process(500, cgroup="/system.slice/bad\\x2dname.service")
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.assertIn("not one this worker can use", self.world.refused())

    def test_docker_itself_is_not_a_service_for_the_model_server(self) -> None:
        for group in ("/system.slice/docker.service", "/system.slice/containerd.service"):
            with self.subTest(group=group):
                self.world = World(self.world.proc.parent / group.replace("/", "_"))
                self.world.process(500, exe="/usr/bin/example-server", cgroup=group)
                self.world.listen(f"192.0.2.10:{PORT}", 500)
                self.assertIn("no running container", self.world.refused())   # a Docker cgroup listener maps by container, none is published here
        with self.assertRaises(LookupRefused) as caught:
            from forgecommand.worker import service_lookup
            service_lookup._unit_from_cgroup("/system.slice/docker.service", 1, UID)
        self.assertIn("part of Docker itself", caught.exception.reason)

    def test_a_failing_ss_or_systemctl_refuses(self) -> None:
        self.world.process(500)
        self.world.listen(f"192.0.2.10:{PORT}", 500)
        self.world.ss_fails = True
        self.assertIn("`ss` failed", self.world.refused())
        self.world.ss_fails = False
        original = self.world.run
        self.world.run = lambda argv, **kw: subprocess.CompletedProcess(argv, 1, "", "") if argv[-1].endswith(".service") else original(argv, **kw)  # type: ignore[method-assign]
        self.assertIn("did not answer", self.world.refused())

    def test_the_commands_are_run_without_a_shell_and_with_a_cleared_environment(self) -> None:
        seen: list[dict] = []
        self.world.process(500)
        self.world.listen(f"192.0.2.10:{PORT}", 500)

        def run(argv, **kw):
            seen.append({"argv": argv, **kw})
            return self.world.run(argv, **kw)
        find_service("192.0.2.10", PORT, run=run, proc_root=self.world.proc, uid=UID, ss="/usr/bin/ss", systemctl="/usr/bin/systemctl")
        self.assertEqual(2, len(seen))
        for call in seen:
            self.assertIsInstance(call["argv"], list)
            self.assertNotIn("shell", call)
            self.assertIn("timeout", call)
            self.assertNotIn("HOME", call["env"])
            self.assertTrue(call["argv"][0].startswith("/"))


@unittest.skipUnless(shutil.which("socat") and shutil.which("ss"), "socat and ss are needed")
class RealProcessTests(unittest.TestCase):
    def test_a_real_socat_forwarder_is_refused(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        socat = subprocess.Popen([shutil.which("socat") or "socat", f"TCP-LISTEN:{port},bind=127.0.0.1,fork,reuseaddr", "TCP:192.0.2.1:9"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(socat.wait)
        self.addCleanup(socat.terminate)
        for _ in range(50):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        with self.assertRaises(LookupRefused) as caught:
            find_service("127.0.0.1", port)
        self.assertIn("is socat", caught.exception.reason, caught.exception.reason)


if __name__ == "__main__":
    unittest.main()


class DockerTests(LookupCase):
    RUN = ("run", "--rm", "-p", f"{PORT}:{PORT}", "--name", "example-ctr", "example/image:1", "--serve", "-d")

    def setUp(self) -> None:
        super().setUp()
        self.world.process(700, exe="/usr/bin/docker-proxy", cgroup="/system.slice/docker.service")
        self.world.listen(f"0.0.0.0:{PORT}", 700)
        self.world.container()

    def test_a_proxy_listener_and_a_user_unit_running_docker_run_pass(self) -> None:
        self.world.cli(800, *self.RUN, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/example-ctr.service")
        found = self.world.find()
        self.assertEqual(("example-ctr.service", "user", "example-ctr", 800), (found.unit, found.scope, found.container, found.pid))
        self.assertIn("--user", self.world.calls[-1])
        docker = [call for call in self.world.calls if call[0].endswith("docker")]
        self.assertEqual([["/usr/bin/docker", "ps", "-q", "--no-trunc"], ["/usr/bin/docker", "inspect", "a" * 63 + "0"]], docker)

    def test_a_listener_nobody_can_be_seen_for_maps_to_the_container(self) -> None:
        self.world.lines.clear()
        self.world.listen(f"0.0.0.0:{PORT}")
        self.world.cli(800, *self.RUN)
        self.assertEqual("example-ctr", self.world.find().container)
        self.world.containers.clear()
        self.assertIn("cannot see which process", self.world.refused())   # no container: it is just a hidden listener

    def test_a_system_unit_running_docker_start_a_passes_by_name_or_full_id(self) -> None:
        for argument in ("example-ctr", "a" * 63 + "0"):
            with self.subTest(argument=argument):
                self.world = World(self.world.proc.parent / ("w" + argument[:3]))
                self.world.process(700, exe="/usr/bin/docker-proxy", cgroup="/system.slice/docker.service")
                self.world.listen(f"0.0.0.0:{PORT}", 700)
                self.world.container()
                self.world.cli(801, "start", "-a", argument, exe="/usr/bin/docker")
                found = self.world.find()
                self.assertEqual(("example-ctr.service", "system"), (found.unit, found.scope))

    def test_a_detached_or_unnamed_or_other_run_is_not_a_unit(self) -> None:
        for args in (("run", "-d", "--name", "example-ctr", "img"), ("run", "-itd", "--name=example-ctr", "img"), ("run", "--detach", "--name", "example-ctr", "img"), ("run", "img"),
                     ("run", "--name", "other", "img"), ("start", "example-ctr"), ("start", "-a", "other"), ("exec", "example-ctr", "sh")):
            with self.subTest(args=args):
                self.world = World(self.world.proc.parent / ("x" + "_".join(args)))
                self.world.process(700, exe="/usr/bin/docker-proxy", cgroup="/system.slice/docker.service")
                self.world.listen(f"0.0.0.0:{PORT}", 700)
                self.world.container()
                self.world.cli(802, *args)
                self.assertIn("No systemd service runs the container example-ctr", self.world.refused())

    def test_no_unit_at_all_refuses_and_tells_how(self) -> None:
        text = self.world.refused()
        self.assertIn("docker run --name example-ctr", text)

    def test_two_units_refuse(self) -> None:
        self.world.cli(800, *self.RUN)
        self.world.cli(801, "start", "-a", "example-ctr", cgroup="/system.slice/other.service")
        self.assertIn("More than one service", self.world.refused())

    def test_two_processes_of_one_unit_are_one_unit(self) -> None:
        self.world.cli(800, *self.RUN)
        self.world.cli(801, "start", "-a", "example-ctr")
        self.assertEqual("example-ctr.service", self.world.find().unit)

    def test_socat_in_front_of_the_container_refuses(self) -> None:
        self.world.lines.clear()
        self.world.process(600, exe="/usr/bin/socat", cgroup="/system.slice/forward.service")
        self.world.listen(f"192.0.2.10:{PORT}", 600)
        self.world.cli(800, *self.RUN)
        self.assertIn("passes connections on", self.world.refused())

    def test_a_restart_policy_refuses_and_no_policy_spellings_pass(self) -> None:
        self.world.cli(800, *self.RUN)
        self.world.containers[0]["HostConfig"]["RestartPolicy"]["Name"] = "unless-stopped"
        text = self.world.refused()
        self.assertIn("Docker, not the service manager", text)
        for name in ("", "no"):
            self.world.containers[0]["HostConfig"]["RestartPolicy"]["Name"] = name
            self.assertEqual("example-ctr", self.world.find().container)

    def test_a_compose_container_refuses(self) -> None:
        self.world.cli(800, *self.RUN)
        self.world.containers[0]["Config"]["Labels"] = {"com.docker.compose.project": "example"}
        self.assertIn("Compose", self.world.refused())

    def test_no_docker_access_refuses_in_plain_words(self) -> None:
        self.world.cli(800, *self.RUN)
        for how in ("exit", "missing", "json"):
            with self.subTest(how=how):
                self.world.docker_fails = how
                text = self.world.refused()
                self.assertIn("cannot ask Docker", text)
                self.assertIn("by hand", text)

    def test_two_containers_on_the_address_and_port_refuse(self) -> None:
        self.world.cli(800, *self.RUN)
        self.world.container("second")
        self.assertIn("More than one Docker container", self.world.refused())

    def test_an_exact_host_ip_beats_a_wildcard_and_the_wrong_one_is_ignored(self) -> None:
        self.world.containers.clear()
        self.world.container("wild", ip="0.0.0.0")
        self.world.container("exact", ip="192.0.2.10")
        self.world.container("elsewhere", ip="192.0.2.99")
        self.world.container("empty-ip", ip="")
        self.world.cli(800, "start", "-a", "exact")
        self.assertEqual("exact", self.world.find().container)
        self.world.containers.pop(1)   # no exact one: the wildcard and the empty IP both count, so there are two
        self.assertIn("More than one Docker container", self.world.refused())
        self.world.containers.pop(2)
        self.world.cli(801, "start", "-a", "wild", cgroup="/system.slice/wild.service")
        self.assertEqual("wild", self.world.find().container)

    def test_a_started_by_socket_unit_still_refuses(self) -> None:
        self.world.cli(800, *self.RUN)
        self.world.triggered["example-ctr.service"] = "example.socket"
        self.assertIn("socket unit", self.world.refused())
