"""Slice 12B packaging: Dockerfile, Compose, wheelhouse and offline bundle, Helm chart, opt-in Docker smoke test.

Static and Helm tests are deterministic and need no cluster.  The Helm tests need the ``helm`` binary and
PyYAML and are skipped (visibly) without them.  The Docker smoke test runs only with FORGECOMMAND_DOCKER_TESTS=1.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - optional test dependency
    yaml = None

SOURCE = Path(__file__).resolve().parents[1]
CHART = SOURCE / "deploy" / "helm" / "forgecommand"
HELM = shutil.which("helm")
SECRET_PATTERNS = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"\bgh[pousr]_[A-Za-z0-9]{20,}", r"\bsk-[A-Za-z0-9]{20,}",
    r"AKIA[0-9A-Z]{16}", r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9+/_-]{12,}",
]


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, SOURCE / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class DockerfileStaticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = (SOURCE / "Dockerfile").read_text()
        self.lines = [line.strip() for line in self.text.splitlines()]

    def test_multi_stage_from_the_cached_base_image(self) -> None:
        froms = [line for line in self.lines if line.startswith("FROM ")]
        self.assertEqual(2, len(froms))
        # FR-26: the base is pinned by digest, not by a movable tag.
        self.assertTrue(any(re.fullmatch(r"ARG PYTHON_IMAGE=python:3\.12-slim@sha256:[0-9a-f]{64}", line) for line in self.lines), self.lines[:12])
        self.assertTrue(all("${PYTHON_IMAGE}" in line for line in froms))

    def test_offline_bundle_builds_from_the_dockerfiles_pinned_base_image(self) -> None:
        bundle = load_script("build_offline_bundle")
        base = bundle.dockerfile_base_image()
        self.assertRegex(base, r"^python:3\.12-slim@sha256:[0-9a-f]{64}$")
        self.assertIn(f"ARG PYTHON_IMAGE={base}", self.lines)

    def test_runs_as_the_fixed_unprivileged_uid_with_one_state_volume(self) -> None:
        self.assertIn("USER 10001:10001", self.lines)
        self.assertIn("--uid 10001 --gid 10001", self.text.replace("\\\n", " ").replace("  ", " "))
        self.assertIn('VOLUME ["/var/lib/forgecommand", "/var/lib/forgecommand-projects"]', self.lines)
        self.assertIn("install -d -o 10001 -g 10001 -m 0700 /var/lib/forgecommand-projects", self.text)     # FC-41.4-W1a
        self.assertEqual(1, len([line for line in self.lines if line.startswith("VOLUME")]))
        self.assertLess(self.lines.index("USER 10001:10001"), self.lines.index('ENTRYPOINT ["/usr/local/bin/forgecommand-entrypoint"]'))

    def test_runtime_stage_links_usr_bin_python3_before_dropping_root(self) -> None:
        link = "RUN ln -s /usr/local/bin/python3 /usr/bin/python3 && /usr/bin/python3 -I -S -c pass"
        self.assertIn(link, self.lines)
        self.assertLess(self.lines.index(link), self.lines.index("USER 10001:10001"))
        worker = [line.strip() for line in (SOURCE / "deploy" / "docker" / "Dockerfile.worker").read_text().splitlines()]
        self.assertIn(link, worker)
        self.assertLess(worker.index(link), worker.index("USER 10001:10001"))

    def test_runtime_stage_keeps_the_interpreter_library_where_the_sandbox_loader_looks(self) -> None:
        """The worker sandbox has no loader cache, so the relay interpreter finds libpython only in the system library folder (RC-S5i)."""
        copy = "RUN cp -p /usr/local/lib/libpython3.12.so.1.0 /usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0"
        self.assertIn(copy, self.lines)
        self.assertLess(self.lines.index(copy), self.lines.index("USER 10001:10001"))
        link = "RUN ln -s /usr/local/bin/python3 /usr/bin/python3 && /usr/bin/python3 -I -S -c pass"
        worker = [line.strip() for line in (SOURCE / "deploy" / "docker" / "Dockerfile.worker").read_text().splitlines()]
        self.assertIn(copy, worker)
        self.assertLess(worker.index(link), worker.index(copy))
        self.assertLess(worker.index(copy), worker.index("USER 10001:10001"))

    def test_both_images_share_one_base_digest_and_snapshot_upgrade_before_install_and_drop_pip(self) -> None:
        controller = self.text
        worker = (SOURCE / "deploy" / "docker" / "Dockerfile.worker").read_text()
        digests, snapshots = [], []
        for name, text in (("Dockerfile", controller), ("Dockerfile.worker", worker)):
            digest = re.search(r"(?m)^ARG PYTHON_IMAGE=python:3\.12-slim@(sha256:[0-9a-f]{64})$", text)
            snapshot = re.search(r"(?m)^ARG DEBIAN_SNAPSHOT=(\d{8}T\d{6}Z)$", text)
            self.assertIsNotNone(digest, name)
            self.assertIsNotNone(snapshot, name)
            digests.append(digest.group(1))
            snapshots.append(snapshot.group(1))
            runtime = text.split("AS runtime", 1)[1]
            upgrade = runtime.find("apt-get -y --no-install-recommends upgrade")
            install = runtime.find("apt-get install -y --no-install-recommends")
            self.assertGreater(runtime.find("apt-get update"), -1, name)
            self.assertGreater(upgrade, runtime.find("apt-get update"), name)
            self.assertGreater(install, upgrade, f"{name}: the upgrade runs before the install")
            self.assertIn("python -m pip uninstall -y pip", runtime, name)
            self.assertNotIn("python -m pip uninstall", text.split("AS runtime", 1)[0], f"{name}: the build stage keeps its pip")
        self.assertEqual(digests[0], digests[1], "both images name the same base image digest")
        self.assertEqual(snapshots[0], snapshots[1], "both images name the same Debian snapshot")

    def test_exec_healthcheck_and_entrypoint(self) -> None:
        flat = " ".join(self.lines)
        self.assertRegex(flat, r'HEALTHCHECK .*CMD \["forgecommand", "--root", "/var/lib/forgecommand", "health", "--probe", "--require-controller"\]')
        self.assertIn('CMD ["serve"]', self.lines)
        entrypoint = (SOURCE / "deploy" / "docker" / "entrypoint.sh").read_text()
        self.assertIn('exec forgecommand --root "$root" "$@"', entrypoint)
        # ECO-D-115 S1: the script is argument-agnostic.  Seeding is the CLI's decision after it parsed the whole command line (cli._bootstrap_config_seed, the
        # atomic forgecommand.config_seed module; behaviour: EntrypointRestoreDetectionTests and tests/test_tls_bind.py EntrypointIsArgumentAgnostic).
        code = "\n".join(line for line in entrypoint.splitlines() if not line.lstrip().startswith("#"))
        for word in ("config_seed", "migrate_init", "case ", "$1", "$2", "${1", "${2", "restore", "upgrade", "migrate", "--json", "cp -R"):
            self.assertNotIn(word, code)

    def test_offline_python_install_and_runtime_packages(self) -> None:
        pip_lines = [line for line in self.lines if ("pip" in line and "install" in line and "uninstall" not in line) or "pip wheel" in line]
        self.assertTrue(pip_lines)
        for line in pip_lines:
            self.assertIn("--no-index", line)
        self.assertIn("--require-hashes", self.text)
        self.assertRegex(self.text, r"apt-get install -y --no-install-recommends git bubblewrap ca-certificates openssh-client")
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", self.text)
        self.assertNotIn("--pull", "\n".join(line for line in self.lines if not line.startswith("#")))

    def test_no_secrets_baked_in(self) -> None:
        for path in (SOURCE / "Dockerfile", SOURCE / ".dockerignore", SOURCE / "deploy" / "docker" / "entrypoint.sh",
                     SOURCE / "deploy" / "compose" / "compose.yaml"):
            content = path.read_text()
            for pattern in SECRET_PATTERNS:
                self.assertIsNone(re.search(pattern, content), f"{path.name} matches {pattern}")
        self.assertNotRegex(self.text, r"(?m)^\s*(ENV|ARG)\s+\w*(TOKEN|SECRET|PASSWORD|KEY)\w*\s*[= ]\S")
        self.assertNotIn("COPY . ", self.text)

    def test_dockerignore_is_an_allow_list_without_state_or_history(self) -> None:
        rules = (SOURCE / ".dockerignore").read_text().splitlines()
        self.assertIn("*", rules)
        allowed = {rule[1:] for rule in rules if rule.startswith("!")}
        self.assertEqual({"pyproject.toml", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md", "bin/", "src/", "config/", "deploy/docker/", "deploy/wheelhouse/"}, allowed)

    def test_seed_config_is_container_safe_and_loadable(self) -> None:
        make_seed = load_script_from(SOURCE / "deploy" / "docker" / "make_seed.py", "make_seed")
        from forgecommand.config import Settings
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "root"
            make_seed.make_seed(SOURCE / "config", root / "config")
            settings = Settings.from_root(root)
            self.assertEqual("SHADOW", settings.rollout_mode)
            self.assertEqual("explicit", settings.schema_upgrade)
            self.assertTrue((root / "config" / "retention-policy.json").is_file())
            self.assertEqual(root.resolve() / ".runtime", settings.runtime_dir)
            body = json.loads((root / "config" / "controller.json").read_text())
            self.assertNotIn("/home/example-user", json.dumps(body))
            registry = json.loads((root / "config" / "repositories.json").read_text())
            self.assertEqual({}, registry["repositories"])


def load_script_from(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The REAL CLI (this source tree) as the image's `forgecommand`, recording its arguments: the CLI decides whether to seed (ECO-D-115 S1).  A seeded serve here stops
# right after seeding with a usage error (FORGECOMMAND_CONTROL_SOCKET=relative, exit 2) instead of starting a controller.
REAL_CLI = ('#!/bin/sh\nif [ -n "${{FC_ARGS:-}}" ]; then printf "%s\\n" "$*" > "$FC_ARGS"; fi\n'
            'PYTHONPATH={src}${{PYTHONPATH:+:$PYTHONPATH}} exec {python} -P -c "import sys; from forgecommand.entry import cli; sys.exit(cli())" "$@"\n')
STOP_AFTER_SEEDING = {"FORGECOMMAND_CONTROL_SOCKET": "relative/stop.sock"}


def entrypoint_bin(bin_dir: Path, stub: str | None = None) -> None:
    """The ``forgecommand`` the entrypoint execs (the real CLI unless a stub is given) plus a ``python`` on this interpreter and src."""
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "forgecommand").write_text(stub or REAL_CLI.format(src=SOURCE / "src", python=sys.executable))
    (bin_dir / "python").write_text(f'#!/bin/sh\nPYTHONPATH={SOURCE / "src"}${{PYTHONPATH:+:$PYTHONPATH}} exec {sys.executable} "$@"\n')
    for name in ("forgecommand", "python"):
        (bin_dir / name).chmod(0o755)


class EntrypointRestoreDetectionTests(unittest.TestCase):
    """ECO-D-113 W2 / ECO-D-115 S1: through the real entrypoint and the REAL CLI, only serve (or no command), migrate-with-backup and upgrade apply are seeded, with or
    without a leading `--json`.  Restore in any spelling (`--root PATH restore` into the entrypoint's own root included) and every other maintenance command are never
    seeded.  Exit codes of the commands themselves (an empty volume) are not the point here; seeding is."""

    def run_entrypoint(self, *args: str, seed_present: bool = True) -> tuple[Path, str, subprocess.CompletedProcess]:
        scratch = Path(tempfile.mkdtemp(prefix="fc-entrypoint-"))
        self.addCleanup(shutil.rmtree, scratch, True)
        root, seed, bin_dir = scratch / "root", scratch / "seed", scratch / "bin"
        root.mkdir()
        if seed_present:
            seed.mkdir(); (seed / "controller.json").write_text("{}\n")
        entrypoint_bin(bin_dir)
        args_file = scratch / "args"
        env = {k: v for k, v in os.environ.items() if not k.startswith("FORGECOMMAND_")}
        env.update({"PATH": f"{bin_dir}:{os.environ['PATH']}", "FORGECOMMAND_ROOT": str(root), "FORGECOMMAND_SEED": str(seed), "FC_ARGS": str(args_file), **STOP_AFTER_SEEDING})
        # migrate-with-backup execs the real migration runner (it needs no stub): give it the source tree too.
        env["PYTHONPATH"] = os.pathsep.join([str(SOURCE / "src"), *filter(None, [os.environ.get("PYTHONPATH")])])
        done = subprocess.run(["sh", str(SOURCE / "deploy" / "docker" / "entrypoint.sh"), *args], env=env, capture_output=True, text=True, timeout=60, check=False)
        return root, (args_file.read_text().strip() if args_file.exists() else ""), done

    def test_restore_and_maintenance_commands_are_never_seeded(self) -> None:
        for args in (("restore", "plan"), ("--json", "restore", "plan"), ("--root", "ROOT", "restore", "plan"), ("--root", "ROOT", "--json", "restore", "apply"),
                     ("--json", "--root", "ROOT", "restore", "plan"), ("status",), ("--json", "status"), ("upgrade", "plan"), ("--json", "upgrade", "plan"),
                     ("backup", "create"), ("health", "--probe")):
            with self.subTest(args=args):
                root, passed, done = self.run_entrypoint(*args)
                self.assertNotIn("cannot seed", done.stderr)
                self.assertFalse((root / "config").exists(), "a restore or maintenance command must not be seeded")
                self.assertTrue(passed.endswith(" ".join(args)), passed)

    def test_restore_with_root_pointing_at_the_entrypoints_own_root_is_not_seeded(self) -> None:
        scratch = Path(tempfile.mkdtemp(prefix="fc-entrypoint-own-"))
        self.addCleanup(shutil.rmtree, scratch, True)
        root, seed, bin_dir = scratch / "root", scratch / "seed", scratch / "bin"
        root.mkdir(); seed.mkdir()
        (seed / "controller.json").write_text("{}\n")
        entrypoint_bin(bin_dir)
        env = {k: v for k, v in os.environ.items() if not k.startswith("FORGECOMMAND_")}
        env.update({"PATH": f"{bin_dir}:{os.environ['PATH']}", "FORGECOMMAND_ROOT": str(root), "FORGECOMMAND_SEED": str(seed)})
        for leading in (["--root", str(root)], ["--json", "--root", str(root)], ["--root", str(root), "--json"]):
            with self.subTest(leading=leading):
                subprocess.run(["sh", str(SOURCE / "deploy" / "docker" / "entrypoint.sh"), *leading, "restore", "plan", "--from", str(scratch / "none"), "--into", str(root)],
                               env=env, check=False, timeout=60, capture_output=True)
                self.assertEqual([], list(root.iterdir()))

    def test_serve_and_the_init_steps_are_seeded_with_or_without_json(self) -> None:
        for args in ((), ("serve",), ("--json", "serve"), ("serve", "--api-listen", "127.0.0.1:1"), ("upgrade", "apply"), ("--json", "upgrade", "apply", "--confirm", "x")):
            with self.subTest(args=args):
                root, passed, done = self.run_entrypoint(*args)
                self.assertNotIn("cannot seed", done.stderr)
                self.assertEqual("{}\n", (root / "config" / "controller.json").read_text())
                self.assertTrue(passed.endswith(" ".join(args) or "serve"), passed)

    def test_migrate_with_backup_is_seeded_before_the_migration_runner(self) -> None:
        root, _passed, done = self.run_entrypoint("migrate-with-backup")
        self.assertTrue((root / "config" / "controller.json").is_file(), done.stderr)
        self.assertNotIn("cannot seed", done.stderr)

    def test_a_missing_seed_fails_the_start_closed_and_the_controller_never_runs(self) -> None:
        for args in ((), ("serve",), ("upgrade", "apply")):
            with self.subTest(args=args):
                root, passed, done = self.run_entrypoint(*args, seed_present=False)
                self.assertEqual(78, done.returncode)
                self.assertIn("cannot seed the configuration", done.stderr)
                self.assertIn("missing or cannot be read", done.stderr)
                self.assertFalse(any(root.rglob("controller.sqlite3*")), "the controller must not start without its configuration")
                self.assertNotIn("controller started", done.stderr)
        _root, passed, done = self.run_entrypoint("status", seed_present=False)
        self.assertNotIn("cannot seed", done.stderr, "a command that is not seeded does not need the seed")


class EntrypointAgentProgramTests(unittest.TestCase):
    """FC-41.4 (AP1): the first seeding of controller.json points the agent program at the pod's one fixed place, only in Kubernetes mode, only on a fresh seed."""

    def seeded(self, extra: dict[str, str], *, root_name: str = "root", prepare=None) -> tuple[Path, object]:
        from forgecommand.config import Settings
        make_seed = load_script_from(SOURCE / "deploy" / "docker" / "make_seed.py", "make_seed_ap1")
        scratch = Path(tempfile.mkdtemp(prefix="fc-entrypoint-ap1-"))
        self.addCleanup(shutil.rmtree, scratch, True)
        root, seed, bin_dir = scratch / root_name, scratch / "seed", scratch / "bin"
        root.mkdir()
        make_seed.make_seed(SOURCE / "config", seed)
        if prepare is not None:
            prepare(root)
        entrypoint_bin(bin_dir)
        env = {k: v for k, v in os.environ.items() if not k.startswith("FORGECOMMAND_")}
        env.update({"PATH": f"{bin_dir}:{os.environ['PATH']}", "FORGECOMMAND_ROOT": str(root), "FORGECOMMAND_SEED": str(seed), **STOP_AFTER_SEEDING, **extra})
        done = subprocess.run(["sh", str(SOURCE / "deploy" / "docker" / "entrypoint.sh"), "serve"], env=env, check=False, timeout=60, capture_output=True, text=True)
        self.assertEqual(2, done.returncode, done.stderr)      # seeded, then stopped by the usage error before any controller started
        return root, Settings.from_root(root)

    def test_kubernetes_mode_points_the_agent_program_at_the_fixed_path_and_keeps_it_on_restart(self) -> None:
        from forgecommand.agent_program_receive import program_path
        root, settings = self.seeded({"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "1"})
        self.assertEqual(str(program_path(root.resolve())), settings.omp_executable)
        # A restart (second start on the same volume) neither rewrites it nor reseeds it.
        before = (root / "config" / "controller.json").read_bytes()
        again = subprocess.run(["sh", str(SOURCE / "deploy" / "docker" / "entrypoint.sh"), "serve"], check=False, timeout=60, capture_output=True, text=True,
                               env={**os.environ, "FORGECOMMAND_ROOT": str(root), "FORGECOMMAND_SEED": str(root.parent / "seed"), "FORGECOMMAND_KUBERNETES": "1",
                                    "PATH": f"{root.parent / 'bin'}:{os.environ['PATH']}", **STOP_AFTER_SEEDING})
        self.assertEqual(2, again.returncode, again.stderr)
        self.assertEqual(before, (root / "config" / "controller.json").read_bytes())
        from forgecommand.config import Settings
        self.assertEqual(str(program_path(root.resolve())), Settings.from_root(root).omp_executable)

    def test_a_path_with_sed_special_characters_is_written_literally(self) -> None:
        root, settings = self.seeded({"FORGECOMMAND_KUBERNETES": "1"}, root_name="a&b|c")
        self.assertEqual(str(root.resolve() / "agent-program" / "agent"), settings.omp_executable)

    def test_compose_and_other_values_leave_the_image_default(self) -> None:
        for extra in ({"FORGECOMMAND_CONTAINER": "1"}, {}, {"FORGECOMMAND_KUBERNETES": "true"}, {"FORGECOMMAND_KUBERNETES": ""}):
            with self.subTest(extra=extra):
                _root, settings = self.seeded(extra)
                self.assertEqual("/usr/local/bin/omp", settings.omp_executable)

    def test_an_existing_controller_json_is_never_rewritten(self) -> None:
        def prepare(root: Path) -> None:
            make_seed = load_script_from(SOURCE / "deploy" / "docker" / "make_seed.py", "make_seed_ap1b")
            make_seed.make_seed(SOURCE / "config", root / "config")
            path = root / "config" / "controller.json"
            path.write_text(path.read_text().replace("/usr/local/bin/omp", "/opt/chosen/agent"))
        _root, settings = self.seeded({"FORGECOMMAND_KUBERNETES": "1"}, prepare=prepare)
        self.assertEqual("/opt/chosen/agent", settings.omp_executable)


class ComposeStaticTests(unittest.TestCase):
    def test_compose_service_is_locked_down(self) -> None:
        document = yaml.safe_load((SOURCE / "deploy" / "compose" / "compose.yaml").read_text())
        service = document["services"]["forgecommand"]
        self.assertIs(True, service["read_only"])
        self.assertIs(False, service["privileged"])
        self.assertEqual(["ALL"], service["cap_drop"])
        self.assertNotIn("cap_add", service)
        self.assertIn("no-new-privileges:true", service["security_opt"])
        self.assertEqual("10001:10001", service["user"])
        self.assertTrue(any(item.startswith("/tmp") for item in service["tmpfs"]))
        self.assertEqual(["forgecommand-state:/var/lib/forgecommand", "forgecommand-projects:/var/lib/forgecommand-projects"], service["volumes"])
        for port in service["ports"]:
            self.assertTrue(port.startswith("127.0.0.1:"), port)
        self.assertNotIn("network_mode", service)
        self.assertNotIn("pid", service)
        self.assertNotIn("devices", service)
        self.assertNotIn("env_file", service)
        self.assertEqual({"forgecommand-state": {"name": "${FORGECOMMAND_STATE_VOLUME:-${COMPOSE_PROJECT_NAME:-forgecommand}_forgecommand-state}"}, "forgecommand-projects": {}}, document["volumes"])


    def test_default_compose_keeps_docker_default_profiles_and_the_override_changes_only_three_settings(self) -> None:
        base = yaml.safe_load((SOURCE / "deploy" / "compose" / "compose.yaml").read_text())["services"]["forgecommand"]
        for entry in base["security_opt"]:
            self.assertFalse(entry.startswith(("seccomp", "apparmor", "systempaths")), entry)
        path = SOURCE / "deploy" / "compose" / "compose.check-sandbox.yaml"
        override = yaml.safe_load(path.read_text())
        self.assertEqual({"services"}, set(override))
        self.assertEqual({"forgecommand"}, set(override["services"]))
        service = override["services"]["forgecommand"]
        self.assertEqual({"security_opt"}, set(service), "the override must not touch privileges, capabilities, volumes or ports")
        seccomp, apparmor, systempaths = service["security_opt"]
        self.assertEqual("seccomp=../security/seccomp/forgecommand-check-sandbox.json", seccomp)
        self.assertTrue((path.parent / seccomp.split("=", 1)[1]).resolve().is_file())
        self.assertEqual("apparmor=${FORGECOMMAND_APPARMOR_PROFILE:-forgecommand-check-sandbox}", apparmor)
        self.assertEqual("systempaths=unconfined", systempaths)
        self.assertIn("profile forgecommand-check-sandbox ", (SOURCE / "deploy" / "security" / "apparmor" / "forgecommand-check-sandbox").read_text())


class SecurityProfileStaticTests(unittest.TestCase):
    """The shipped seccomp and AppArmor profiles allow what bubblewrap needs and nothing that widens the container otherwise."""

    SECCOMP = SOURCE / "deploy" / "security" / "seccomp" / "forgecommand-check-sandbox.json"
    APPARMOR = SOURCE / "deploy" / "security" / "apparmor" / "forgecommand-check-sandbox"
    EXTRA = {"clone", "mount", "pivot_root", "umount2", "unshare"}

    def allowed(self) -> set[str]:
        profile = json.loads(self.SECCOMP.read_text())
        names: set[str] = set()
        for entry in profile["syscalls"]:
            if entry["action"] == "SCMP_ACT_ALLOW" and "args" not in entry:
                names.update(entry["names"])
        return names

    def test_seccomp_profile_is_default_deny_with_exactly_the_bubblewrap_additions(self) -> None:
        profile = json.loads(self.SECCOMP.read_text())
        self.assertEqual("SCMP_ACT_ERRNO", profile["defaultAction"])
        self.assertIn("SCMP_ARCH_X86_64", profile["architectures"])
        last = profile["syscalls"][-1]
        self.assertEqual(("SCMP_ACT_ALLOW", self.EXTRA), (last["action"], set(last["names"])))
        self.assertNotIn("args", last)
        # Ordinary container syscalls stay allowed; the kernel-facing ones Docker withholds without CAP_SYS_ADMIN stay denied.
        allowed = self.allowed()
        for name in ("read", "write", "openat", "execve", "futex", "prctl", "capset", "close_range", "eventfd2"):
            self.assertIn(name, allowed)
        for name in ("setns", "chroot", "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module", "bpf", "perf_event_open",
                     "reboot", "swapon", "swapoff", "open_by_handle_at", "mount_setattr", "move_mount", "open_tree", "fsopen", "fsmount", "keyctl",
                     "add_key", "request_key", "acct", "settimeofday", "clock_settime", "iopl", "ioperm", "syslog", "sethostname", "setdomainname"):
            self.assertNotIn(name, allowed, name)
        # clone3 keeps Docker's "not implemented" answer so libc falls back to clone.
        clone3 = [entry for entry in profile["syscalls"] if entry["names"] == ["clone3"]]
        self.assertEqual([{"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38}], clone3)

    def test_apparmor_profile_is_dockers_default_plus_userns_mount_and_pivot_root(self) -> None:
        text = self.APPARMOR.read_text()
        rules = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
        for needed in ("userns,", "mount,", "pivot_root,", "umount,", "network,", "capability,", "file,"):
            self.assertIn(needed, rules)
        self.assertNotIn("deny mount,", rules)
        for kept in ("deny @{PROC}/sysrq-trigger rwklx,", "deny @{PROC}/kcore rwklx,", "deny /sys/firmware/** rwklx,", "deny /sys/kernel/security/** rwklx,",
                     "deny @{PROC}/* w,"):
            self.assertTrue(any(line.startswith(kept) for line in rules), kept)
        self.assertEqual(1, sum(1 for line in rules if line.startswith("profile ")))
        self.assertTrue(any(line.startswith("profile forgecommand-check-sandbox ") for line in rules))
        self.assertNotIn("sys_admin", text.lower().replace("deny", ""))


class SystemdTemplateTests(unittest.TestCase):
    def test_unit_is_a_machine_neutral_template(self) -> None:
        text = (SOURCE / "systemd" / "forgecommand.service").read_text()
        self.assertNotIn("/home/", text)
        self.assertIn("ExecStart=@FORGECOMMAND_ROOT@/bin/forgecommand serve", text)
        self.assertIn("NoNewPrivileges=true", text)
        # These force a user namespace in a user unit, which blocks the per-check sandbox.
        for directive in ("PrivateTmp=", "ProtectSystem=", "ProtectHome=", "ReadWritePaths="):
            self.assertNotIn("\n" + directive, text)


class WheelhouseAndBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_script("build_offline_bundle")

    def test_locks_manifest_and_dependency_range_agree(self) -> None:
        manifest = self.bundle.parse_sums((SOURCE / "deploy" / "wheelhouse" / "MANIFEST.sha256").read_text())
        lock_hashes = set()
        for name in ("build.lock", "runtime.lock"):
            text = (SOURCE / "deploy" / "wheelhouse" / name).read_text()
            lock_hashes.update(re.findall(r"--hash=sha256:([0-9a-f]{64})", text))
            self.assertTrue(re.search(r"^[A-Za-z0-9_.-]+==[0-9][^\s\\]*", text, re.M))
        # Every pinned wheel is in a lock; a lock may also name PyPI's own wheel for a source install (pyrsistent's compiled cp312 wheel).
        self.assertLessEqual(set(manifest.values()), lock_hashes)
        self.assertTrue(all(name.endswith(".whl") for name in manifest))
        # D1 (FC-49): the wheelhouse is pure Python, so one bundle serves every CPython 3.12 or newer.
        self.assertTrue(all(name.endswith("-py3-none-any.whl") for name in manifest), sorted(manifest))
        sdist = (SOURCE / "deploy" / "wheelhouse" / "sdist.lock").read_text()
        pins = self.bundle.sdist_pins()
        self.assertEqual({"pyrsistent"}, set(pins))
        self.assertEqual("4c48f78f62ab596c679086084d0dd13254ae4f3d6c72a83ffdf5ebdef8f265a4", pins["pyrsistent"][1])
        self.assertTrue(pins["pyrsistent"][2].startswith("https://"))
        self.assertNotIn(pins["pyrsistent"][1], lock_hashes)
        self.assertIn("pyrsistent==0.20.0", sdist)
        runtime = (SOURCE / "deploy" / "wheelhouse" / "runtime.lock").read_text()
        version = re.search(r"^jsonschema==(\d+)\.(\d+)\.(\d+)", runtime, re.M)
        self.assertIsNotNone(version)
        self.assertGreaterEqual(tuple(map(int, version.groups())), (4, 10, 0))
        self.assertLess(int(version.group(1)), 5)
        self.assertIn('jsonschema>=4.10,<5', (SOURCE / "pyproject.toml").read_text())

    def test_source_archive_with_the_wrong_hash_is_refused_and_not_kept(self) -> None:
        from unittest import mock

        def fake_pip(argv, **_kwargs):  # pip itself is stood in for: it leaves the archive in the -d folder
            (Path(argv[argv.index("-d") + 1]) / "demo-1.0.tar.gz").write_bytes(b"not the locked archive")
            return subprocess.CompletedProcess(argv, 0, "", "")
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(self.bundle.subprocess, "run", side_effect=fake_pip):
            target = Path(temp) / "out"
            target.mkdir()
            pin = ("1.0", "0" * 64, "https://example.test/demo-1.0.tar.gz")
            with self.assertRaises(self.bundle.BundleError) as caught:
                self.bundle.fetch_sdist("demo", pin, target)
            self.assertIn("does not match", str(caught.exception))
            self.assertEqual([], list(target.iterdir()))
            good = ("1.0", hashlib.sha256(b"not the locked archive").hexdigest(), "https://example.test/demo-1.0.tar.gz")
            self.assertEqual("demo-1.0.tar.gz", self.bundle.fetch_sdist("demo", good, target).name)

    def test_sdist_lock_needs_one_hash_and_one_url_per_package(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lock = Path(temp) / "sdist.lock"
            lock.write_text("demo==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
            with self.assertRaises(self.bundle.BundleError):
                self.bundle.sdist_pins(lock)
            lock.write_text("# url demo https://example.test/demo-1.0.tar.gz\ndemo==1.0 \\\n    --hash=sha256:" + "a" * 64 + "\n")
            self.assertEqual({"demo": ("1.0", "a" * 64, "https://example.test/demo-1.0.tar.gz")}, self.bundle.sdist_pins(lock))

    def make_wheelhouse(self, directory: Path) -> None:
        manifest = self.bundle.parse_sums((SOURCE / "deploy" / "wheelhouse" / "MANIFEST.sha256").read_text())
        directory.mkdir(parents=True)
        # Content that matches the pinned digests cannot be synthesized, so verification is exercised on mismatch and omission.
        for name in manifest:
            (directory / name).write_bytes(b"not the real wheel")

    def test_wheelhouse_verification_rejects_wrong_missing_and_extra_wheels(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "wh"
            self.make_wheelhouse(directory)
            problems = self.bundle.verify_wheelhouse(directory)
            self.assertTrue(all("mismatch" in problem for problem in problems) and len(problems) == 4)
            first = sorted(directory.iterdir())[0]
            first.unlink()
            (directory / "evil-1.0-py3-none-any.whl").write_bytes(b"x")
            problems = self.bundle.verify_wheelhouse(directory)
            self.assertTrue(any("missing" in problem for problem in problems))
            self.assertTrue(any("not pinned" in problem for problem in problems))

    def test_digest_pinned_base_image_is_resolved_and_verified_when_the_store_cannot_inspect_it(self) -> None:
        digest = "sha256:" + "a" * 64
        pinned = f"python:3.12-slim@{digest}"
        calls: list[str] = []

        def runner_for(answers: dict[str, str]):
            def runner(argv: list[str]) -> str:
                calls.append(argv[3])
                if argv[3] not in answers:
                    raise self.bundle.BundleError(f"docker image inspect failed (1): No such image: {argv[3]}")
                return answers[argv[3]]
            return runner

        # A store that inspects the pinned reference directly is used as before.
        self.assertEqual("sha256:idd", self.bundle.resolve_base_image_id(pinned, runner_for({pinned: "sha256:idd\n"})))
        # The containerd store: name:tag@digest fails, name@digest answers.
        calls.clear()
        answer = f"sha256:id1\n[\"docker.io/library/python@{digest}\"]\n"
        self.assertEqual("sha256:id1", self.bundle.resolve_base_image_id(pinned, runner_for({f"python@{digest}": answer})))
        self.assertEqual([pinned, f"python@{digest}"], calls)
        # Only the tag answers; it is used because its repository digest is the pinned one.
        self.assertEqual("sha256:id2", self.bundle.resolve_base_image_id(
            pinned, runner_for({"python:3.12-slim": f"sha256:id2\n[\"python@{digest}\"]\n"})))
        # The image id is the pinned digest itself (the containerd store names an image by its index digest).
        self.assertEqual(digest, self.bundle.resolve_base_image_id(pinned, runner_for({f"python@{digest}": f"{digest}\nnull\n"})))
        # The tag now names other bytes: fail closed with the next step, never record the wrong base.
        with self.assertRaises(self.bundle.BundleError) as caught:
            self.bundle.resolve_base_image_id(pinned, runner_for({"python:3.12-slim": f"sha256:id3\n[\"python@sha256:{'b' * 64}\"]\n"}))
        self.assertIn("cannot be confirmed locally by its pinned digest", str(caught.exception))
        self.assertIn(f"docker pull {pinned}", str(caught.exception))
        # Same digest under another repository does not count.
        with self.assertRaises(self.bundle.BundleError):
            self.bundle.resolve_base_image_id(pinned, runner_for({"python:3.12-slim": f"sha256:id4\n[\"evil/python@{digest}\"]\n"}))
        # Nothing local at all.
        with self.assertRaises(self.bundle.BundleError) as caught:
            self.bundle.resolve_base_image_id(pinned, runner_for({}))
        self.assertIn("no local image answers", str(caught.exception))
        # A reference with no digest keeps the plain inspect error.
        with self.assertRaises(self.bundle.BundleError) as caught:
            self.bundle.resolve_base_image_id("python:3.12-slim", runner_for({}))
        self.assertIn("No such image", str(caught.exception))
        # A registry with a port keeps its port in the repository name.
        self.assertEqual("registry.example.test:5000/team/python", self.bundle.repository_name("registry.example.test:5000/team/python:3.12"))

    def test_bundle_manifest_verification(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)
            (bundle / "images").mkdir()
            (bundle / "images" / "image.tar").write_bytes(b"image bytes")
            (bundle / "charts").mkdir()
            (bundle / "charts" / "chart.tgz").write_bytes(b"chart bytes")
            lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(bundle)}" for p in sorted(bundle.rglob("*")) if p.is_file()]
            (bundle / "SHA256SUMS").write_text("\n".join(lines) + "\n")
            self.assertEqual([], self.bundle.verify_directory(bundle))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, self.bundle.main(["verify", str(bundle)]))
            # The listing is compatible with sha256sum --check.
            if shutil.which("sha256sum"):
                self.assertEqual(0, subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"], cwd=bundle, capture_output=True).returncode)
            (bundle / "images" / "image.tar").write_bytes(b"tampered")
            self.assertTrue(any("mismatch" in p for p in self.bundle.verify_directory(bundle)))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(1, self.bundle.main(["verify", str(bundle)]))
            (bundle / "images" / "image.tar").write_bytes(b"image bytes")
            (bundle / "extra.txt").write_text("unlisted")
            self.assertTrue(any("not listed" in p for p in self.bundle.verify_directory(bundle)))
            (bundle / "extra.txt").unlink()
            (bundle / "charts" / "chart.tgz").unlink()
            self.assertTrue(any("missing" in p for p in self.bundle.verify_directory(bundle)))
            (bundle / "SHA256SUMS").write_text("../outside  " + "\n")
            self.assertTrue(self.bundle.verify_directory(bundle))
            (bundle / "SHA256SUMS").unlink()
            self.assertEqual(["SHA256SUMS is missing"], self.bundle.verify_directory(bundle))

    def test_bundle_verify_accepts_an_operator_supplied_sums_digest(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)
            (bundle / "a.bin").write_bytes(b"payload")
            sums = bundle / "SHA256SUMS"
            sums.write_text(f"{hashlib.sha256(b'payload').hexdigest()}  a.bin\n")
            expected = hashlib.sha256(sums.read_bytes()).hexdigest()
            self.assertEqual([], self.bundle.verify_directory(bundle, expected_sha256=expected))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(0, self.bundle.main(["verify", str(bundle), "--expected-sha256", expected]))
            # An attacker who rewrites the payload and the list together keeps the plain check green but not the pinned one.
            (bundle / "a.bin").write_bytes(b"evil")
            sums.write_text(f"{hashlib.sha256(b'evil').hexdigest()}  a.bin\n")
            self.assertEqual([], self.bundle.verify_directory(bundle))
            self.assertTrue(any("does not match the SHA-256 you supplied" in problem for problem in self.bundle.verify_directory(bundle, expected_sha256=expected)))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(1, self.bundle.main(["verify", str(bundle), "--expected-sha256", expected]))
            self.assertTrue(self.bundle.verify_directory(bundle, expected_sha256="nothex"))

    def test_bundle_path_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "b"
            bundle.mkdir()
            outside = Path(temp) / "outside.txt"
            outside.write_text("x")
            (bundle / "SHA256SUMS").write_text(f"{hashlib.sha256(b'x').hexdigest()}  ../outside.txt\n")
            self.assertTrue(any("escapes" in p for p in self.bundle.verify_directory(bundle)))

    def test_build_refuses_a_non_empty_output_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "old").write_text("x")
            with self.assertRaises(self.bundle.BundleError):
                self.bundle.build(Path(temp), image_tag="forgecommand-test-none", wheel_source=None, platform="x", remove_image=False, base_image="python:3.12-slim")

    def test_staged_build_context_contains_only_allow_listed_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            context = Path(temp)
            self.bundle.stage_context(context, Path(temp) / "no-wheels")
            top = {p.name for p in context.iterdir()}
            self.assertEqual({"Dockerfile", ".dockerignore", "pyproject.toml", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md", "bin", "src", "config", "deploy"}, top)
            self.assertEqual({"docker", "wheelhouse"}, {p.name for p in (context / "deploy").iterdir()})
            self.assertFalse(list(context.rglob("*.egg-info")) or list(context.rglob("__pycache__")))


def helm_render(*arguments: str) -> list[dict]:
    completed = subprocess.run([HELM, "template", "rel", str(CHART), *arguments], capture_output=True, text=True, timeout=120)
    if completed.returncode != 0:
        raise AssertionError(completed.stderr)
    return [item for item in yaml.safe_load_all(completed.stdout) if item]


def by_kind(items: list[dict], kind: str) -> list[dict]:
    return [item for item in items if item["kind"] == kind]


KUBERNETES_ENV = ("FORGECOMMAND_KUBERNETES", "FORGECOMMAND_KUBERNETES_RELEASE", "FORGECOMMAND_KUBERNETES_NAMESPACE", "FORGECOMMAND_KUBERNETES_STATEFULSET", "FORGECOMMAND_KUBERNETES_POD")


def other_env(container: dict) -> list[dict]:
    """The controller container's env entries other than the FC-41.4 Kubernetes-mode ones (which every render carries)."""
    return [item for item in container.get("env", []) if item["name"] not in KUBERNETES_ENV]


# FC-38.1 (D-200): the LICENSE is the unmodified Apache License 2.0 text (the copy in /usr/share/common-licenses/Apache-2.0).
APACHE_LICENSE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
# The operator's trademark line (2026-11-16): NOTICE and README both carry it word for word.
TRADEMARK_LINE = ("The ChainFire Labs name and logo are trademarks of ChainFire Labs. "
                  "The Apache License 2.0 does not grant permission to use them.")
NOTICE_TEXT = ("ForgeCommand\nCopyright 2026 ChainFire Labs\n\n"
               "This product includes software developed at ChainFire Labs (https://chainfirelabs.com).\n"
               "Third-party components and their licenses are listed in THIRD-PARTY-NOTICES.md.\n"
               "\n" + TRADEMARK_LINE + "\n")


def pep639_setuptools() -> bool:
    """PEP 639 licence metadata (the SPDX `license` string) needs setuptools 77 or newer."""
    from importlib import metadata
    try:
        match = re.match(r"(\d+)\.(\d+)", metadata.version("setuptools"))
    except metadata.PackageNotFoundError:
        return False
    return bool(match) and (int(match.group(1)), int(match.group(2))) >= (77, 0)


def assert_apache_text(test: unittest.TestCase, text: str) -> None:
    first = next(line for line in text.splitlines() if line.strip())  # the Debian copy opens with a blank line
    test.assertEqual("                                 Apache License", first)
    test.assertIn("Version 2.0, January 2004", text)
    test.assertIn("END OF TERMS AND CONDITIONS", text)
    test.assertEqual(APACHE_LICENSE_SHA256, hashlib.sha256(text.encode()).hexdigest())

COPYLEFT = re.compile(r"(?i)\b(?:a|l)?gpl\b|general public licen[cs]e|lesser general|affero")
# Components whose copyleft licence has been reviewed and accepted: separate programs the image installs and runs as ordinary processes,
# never linked into or redistributed with ForgeCommand's own code.  No Python package belongs here; adding one needs a written review.
REVIEWED_COPYLEFT = {"git", "bubblewrap", "ca-certificates"}
BRAND_FILES = (
    "assets/brand/chainfire-icon.svg", "assets/brand/favicon.ico", "assets/brand/favicon-16.png", "assets/brand/favicon-32.png", "assets/brand/favicon-48.png",
    "assets/brand/apple-touch-icon.png", "assets/brand/icon-192.png", "assets/brand/icon-512.png", "assets/brand/icon-maskable-512.png",
    "assets/fonts/InterVariable.woff2", "assets/fonts/Inter-OFL.txt", "theme.js", "manifest.webmanifest",
)


def notice_rows(heading: str) -> list[list[str]]:
    """The table rows under one heading of THIRD-PARTY-NOTICES.md, as lists of cells."""
    text = (SOURCE / "THIRD-PARTY-NOTICES.md").read_text()
    section = re.search(rf"(?ms)^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text).group(1)
    rows = [[cell.strip() for cell in line.strip().strip("|").split("|")] for line in section.splitlines() if line.startswith("|")]
    return [row for row in rows[2:]]  # drop the header and the divider


def locked_packages() -> dict[str, str]:
    pins = {}
    for name in ("runtime.lock", "build.lock"):
        for package, version in re.findall(r"(?m)^([A-Za-z0-9_.-]+)==([^\s\\]+)", (SOURCE / "deploy" / "wheelhouse" / name).read_text()):
            pins[package.lower().replace("_", "-")] = version
    return pins


class LicenceAndNoticeTests(unittest.TestCase):
    """FC-38.1 (D-200): ForgeCommand is Apache-2.0; what it bundles keeps its own licence, and nothing copyleft ships unreviewed."""

    def test_the_licence_file_is_the_apache_2_0_text(self) -> None:
        assert_apache_text(self, (SOURCE / "LICENSE").read_text())

    def test_the_notice_file_names_the_copyright_holder(self) -> None:
        self.assertEqual(NOTICE_TEXT, (SOURCE / "NOTICE").read_text())

    def test_the_readme_states_the_trademark_line(self) -> None:
        self.assertIn(TRADEMARK_LINE, (SOURCE / "README.md").read_text())

    def test_apache_2_0_is_declared_for_forgecommand_in_pep_639_form(self) -> None:
        pyproject = (SOURCE / "pyproject.toml").read_text()
        self.assertIn('license = "Apache-2.0"', pyproject)
        self.assertIn('requires = ["setuptools>=77"]', pyproject)  # the first PEP 639 release
        self.assertNotIn("Proprietary", pyproject)
        self.assertNotIn("License ::", pyproject)  # PEP 639 forbids a licence classifier beside the SPDX expression
        self.assertNotIn("Private ::", pyproject)
        self.assertNotRegex(pyproject, r"(?i)\bMIT\b|OSI Approved|\bBSD\b|\bGPL")
        self.assertIn('Homepage = "https://chainfirelabs.com"', pyproject)
        self.assertIn('license-files = ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"]', pyproject)
        for name in ("COPYING", "LICENSE-MIT", "LICENSE-APACHE", "LICENSE.md", "LICENSE.txt"):
            self.assertFalse((SOURCE / name).exists(), name)

    def test_every_locked_package_is_listed_with_its_version_and_licence(self) -> None:
        listed = {row[0].lower().replace("_", "-"): row for row in notice_rows("Python packages in the offline wheelhouse")}
        pins = locked_packages()
        self.assertEqual({"attrs", "jsonschema", "pyrsistent", "setuptools"}, set(pins))
        self.assertEqual(set(pins), set(listed), "THIRD-PARTY-NOTICES.md must list exactly the wheelhouse packages")
        for package, version in pins.items():
            self.assertEqual(version, listed[package][1], package)
            self.assertTrue(listed[package][2], package)

    def test_the_wheelhouse_ships_no_copyleft_package_unless_it_is_reviewed(self) -> None:
        for row in notice_rows("Python packages in the offline wheelhouse"):
            package, licence = row[0].lower(), row[2]
            if package not in REVIEWED_COPYLEFT:
                self.assertIsNone(COPYLEFT.search(licence), f"{package} is {licence}: copyleft needs a written review before it ships")
        # The packages installed here carry their own licence metadata; a copyleft one would be caught even if the notice were wrong.
        from importlib import metadata
        for package in locked_packages():
            try:
                info = metadata.metadata(package)
            except metadata.PackageNotFoundError:
                continue
            declared = " ".join([info.get("License") or "", info.get("License-Expression") or "", *(c for c in info.get_all("Classifier") or [] if c.startswith("License"))])
            self.assertIsNone(COPYLEFT.search(declared), f"{package} declares {declared}")
        # ForgeCommand's own dependency list names nothing outside the notices.
        declared_dependencies = re.findall(r'"([A-Za-z0-9_.-]+)[><=!~ ]', re.search(r"(?m)^dependencies = \[(.*)\]", (SOURCE / "pyproject.toml").read_text()).group(1))
        self.assertEqual(["jsonschema"], declared_dependencies)

    def test_the_copyleft_checker_catches_a_copyleft_licence(self) -> None:
        for licence in ("GPL-3.0-only", "AGPL-3.0", "LGPL-2.1-or-later", "GNU General Public License v2", "GNU Lesser General Public License", "GPL"):
            self.assertIsNotNone(COPYLEFT.search(licence), licence)
        for licence in ("MIT", "Apache-2.0", "BSD-3-Clause", "PSF-2.0", "SIL Open Font License 1.1", "MPL-2.0"):
            self.assertIsNone(COPYLEFT.search(licence), licence)

    def test_system_tools_in_the_image_are_listed_and_every_copyleft_one_is_reviewed(self) -> None:
        rows = {row[0].split()[0].lower(): row for row in notice_rows("System tools in the container image")}
        installed = re.search(r"apt-get install -y --no-install-recommends ([^&\\]+)", (SOURCE / "Dockerfile").read_text()).group(1).split()
        for package in installed:
            self.assertIn(package, rows, f"the image installs {package} but THIRD-PARTY-NOTICES.md does not list it")
        for name, row in rows.items():
            if COPYLEFT.search(row[1]):
                self.assertIn(name, REVIEWED_COPYLEFT, f"{name} is copyleft and has not been reviewed")
                self.assertTrue(row[3].lower().startswith("yes"), name)

    def test_the_font_and_its_licence_are_recorded(self) -> None:
        text = (SOURCE / "THIRD-PARTY-NOTICES.md").read_text()
        self.assertIn("SIL Open Font License 1.1", text)
        self.assertIn("Inter-OFL.txt", text)
        self.assertTrue((SOURCE / "src" / "forgecommand" / "templates" / "assets" / "fonts" / "Inter-OFL.txt").exists())

    def test_the_icon_licence_is_recorded(self) -> None:
        """FC-31.0 (D-087): the interface icons follow the shapes of Lucide (ISC); the notice ships with the wheel and the pages fetch no icon from the internet."""
        text = (SOURCE / "THIRD-PARTY-NOTICES.md").read_text()
        self.assertIn("## Bundled icons", text)
        self.assertIn("Lucide", text)
        self.assertRegex(text, r"\| ISC \|")
        self.assertIn("Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted", text)

    def test_the_image_and_the_chart_name_the_maker(self) -> None:
        dockerfile = (SOURCE / "Dockerfile").read_text()
        labels = dict(re.findall(r'org\.opencontainers\.image\.(\w+)="([^"]*)"', dockerfile))
        self.assertEqual("ForgeCommand", labels["title"])
        self.assertEqual("ChainFire Labs", labels["vendor"])
        self.assertEqual("https://chainfirelabs.com", labels["url"])
        self.assertEqual("Apache-2.0", labels["licenses"])
        self.assertTrue(labels["description"])
        self.assertGreater(dockerfile.index("org.opencontainers.image.title"), dockerfile.index("AS runtime"))  # on the image that ships, not the build stage
        chart = (CHART / "Chart.yaml").read_text()
        self.assertIn("home: https://chainfirelabs.com", chart)
        self.assertIn("- name: ChainFire Labs\n    url: https://chainfirelabs.com", chart)
        self.assertNotIn("icon:", chart)  # no packaged file can be pointed at from a chart, so there is none to name

    def test_the_licence_files_go_into_the_image_build(self) -> None:
        self.assertIn("COPY pyproject.toml LICENSE NOTICE THIRD-PARTY-NOTICES.md ./", (SOURCE / "Dockerfile").read_text())
        self.assertIn("COPY pyproject.toml LICENSE NOTICE THIRD-PARTY-NOTICES.md ./", (SOURCE / "deploy" / "docker" / "Dockerfile.worker").read_text())
        self.assertIn("!NOTICE", (SOURCE / ".dockerignore").read_text().splitlines())


@unittest.skipUnless(importlib.util.find_spec("setuptools") and importlib.util.find_spec("wheel") and pep639_setuptools(),
                     "setuptools 77 or newer (PEP 639 licence metadata) and wheel are needed to build the wheel offline")
class BuiltWheelTests(unittest.TestCase):
    """Stage 16d and FC-38.1: the real wheel carries the brand assets, the licence files and the PEP 639 metadata."""

    @classmethod
    def setUpClass(cls) -> None:
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        tree, out = Path(scratch.name) / "tree", Path(scratch.name) / "out"
        tree.mkdir()
        out.mkdir()
        ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info", ".runtime")
        for name in ("pyproject.toml", "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"):
            shutil.copy2(SOURCE / name, tree / name)
        for name in ("bin", "src"):
            shutil.copytree(SOURCE / name, tree / name, ignore=ignore)
        done = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--no-index", "--quiet", "-w", str(out), str(tree)],
                              capture_output=True, text=True, timeout=300, env={**os.environ, "PIP_DISABLE_PIP_VERSION_CHECK": "1"})
        assert done.returncode == 0, done.stdout[-1500:] + done.stderr[-1500:]
        wheels = list(out.glob("forgecommand-*.whl"))
        assert len(wheels) == 1, wheels
        cls.archive = zipfile.ZipFile(wheels[0])
        cls.addClassCleanup(cls.archive.close)
        cls.names = set(cls.archive.namelist())

    def metadata(self) -> str:
        return self.archive.read(next(name for name in self.names if name.endswith(".dist-info/METADATA"))).decode()

    def test_every_brand_asset_is_in_the_wheel_and_unchanged(self) -> None:
        for name in BRAND_FILES:
            with self.subTest(name):
                member = f"forgecommand/templates/{name}"
                self.assertIn(member, self.names)
                self.assertEqual((SOURCE / "src" / member).read_bytes(), self.archive.read(member))

    def test_the_pages_and_scripts_the_service_loads_are_in_the_wheel(self) -> None:
        for name in ("dashboard.html", "dashboard.css", "dashboard.js", "review.html", "review.js", "status.html", "status.js", "agent-map.html", "agent-map.js", "agent-map.css", "admin.html", "admin.js", "chrome.html", "shell.js", "sidebar.js", "docs.html", "docs.js",
                     "sign-in.html", "sign-in.js", "account.html", "account.js"):
            self.assertIn(f"forgecommand/templates/{name}", self.names, name)
        self.assertIn("forgecommand/data/common-passwords.txt", self.names)     # Stage 17a.4: the bundled list of common passwords (no network is needed to check one)

    def test_the_licence_files_travel_with_the_wheel(self) -> None:
        licences = {name.rsplit("/", 1)[1]: name for name in self.names if ".dist-info/" in name}
        assert_apache_text(self, self.archive.read(licences["LICENSE"]).decode())
        self.assertEqual(NOTICE_TEXT, self.archive.read(licences["NOTICE"]).decode())
        self.assertIn("THIRD-PARTY-NOTICES.md", licences)

    def test_the_wheel_metadata_is_apache_2_0_and_names_the_maker(self) -> None:
        metadata = self.metadata()
        self.assertRegex(metadata, r"(?m)^License-Expression: Apache-2\.0$")
        for name in ("LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"):
            self.assertRegex(metadata, rf"(?m)^License-File: {re.escape(name)}$")
        self.assertNotIn("Proprietary", metadata)
        self.assertNotIn("Classifier: License ::", metadata)
        self.assertNotIn("Private :: Do Not Upload", metadata)
        self.assertIn("Project-URL: Homepage, https://chainfirelabs.com", metadata)
        self.assertRegex(metadata, r"(?m)^(?:Author|Maintainer)(?:-email)?: .*ChainFire Labs")
        self.assertNotRegex(metadata, r"\bMIT\b|OSI Approved")
        requires = re.findall(r"(?m)^Requires-Dist: (.*)$", metadata)
        self.assertEqual(1, len(requires), requires)
        self.assertRegex(requires[0], r"^jsonschema\s*(?:<5,>=4\.10|>=4\.10,<5)$")


@unittest.skipIf(HELM is None or yaml is None, "helm and PyYAML are required")
class HelmChartTests(unittest.TestCase):
    FULL = {
        "image": {"registry": "reg.example.internal", "repository": "forgecommand", "tag": "9.9.9",
                  "digest": "sha256:" + "a" * 64},
        "imagePullSecrets": [{"name": "pull"}],
        "listener": {"enabled": True, "allowOrigins": ["https://ops.example.internal"], "tokenStore": {"existingSecret": "fc-token"}},
        "credentials": [{"name": "github", "existingSecret": "fc-github"}],
        "networkPolicy": {"ingress": {"from": [{"namespaceSelector": {"matchLabels": {"team": "ops"}}}]},
                          "egress": {"restrict": True, "rules": [{"to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}]}},
        "backup": {"enabled": True},
        "restore": {"enabled": True, "sourceClaim": "backups", "targetClaim": "fresh", "backupPath": ".runtime/backups/forgecommand-backup-1", "confirmDigest": "b" * 64,
                    "expectedSha256": "d" * 64},
        "migration": {"mode": "upgrade-apply", "planDigest": "c" * 64},
    }

    def values_file(self, values: dict) -> str:
        temp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
        self.addCleanup(os.unlink, temp.name)
        json.dump(values, temp)
        temp.close()
        return temp.name

    def assert_restricted(self, spec: dict, containers_key: str = "containers") -> None:
        self.assertIs(False, spec["automountServiceAccountToken"])
        pod = spec["securityContext"]
        self.assertIs(True, pod["runAsNonRoot"])
        self.assertEqual(10001, pod["runAsUser"])
        self.assertEqual("RuntimeDefault", pod["seccompProfile"]["type"])
        for container in spec.get("initContainers", []) + spec[containers_key]:
            context = container["securityContext"]
            self.assertIs(False, context["allowPrivilegeEscalation"], container["name"])
            self.assertIs(True, context["readOnlyRootFilesystem"], container["name"])
            self.assertIs(True, context["runAsNonRoot"], container["name"])
            self.assertEqual(["ALL"], context["capabilities"]["drop"], container["name"])
            self.assertNotIn("add", context["capabilities"])
            self.assertIs(False, context["privileged"])
            self.assertEqual("RuntimeDefault", context["seccompProfile"]["type"])
        for volume in spec.get("volumes", []):
            self.assertNotIn("hostPath", volume)
        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            self.assertNotIn(flag, spec)

    def test_lint_default_and_full(self) -> None:
        for arguments in ([], ["-f", self.values_file(self.FULL)]):
            completed = subprocess.run([HELM, "lint", str(CHART), *arguments], capture_output=True, text=True, timeout=120)
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)

    def test_default_render_is_single_writer_restricted_and_closed(self) -> None:
        items = helm_render()
        kinds = sorted(item["kind"] for item in items)
        self.assertEqual(["NetworkPolicy", "PersistentVolumeClaim", "Service", "ServiceAccount", "StatefulSet"], kinds)
        for forbidden in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Secret", "Ingress", "CronJob", "Job", "Deployment", "DaemonSet"):
            self.assertEqual([], by_kind(items, forbidden), forbidden)
        (stateful,) = by_kind(items, "StatefulSet")
        self.assertEqual(1, stateful["spec"]["replicas"])
        spec = stateful["spec"]["template"]["spec"]
        self.assert_restricted(spec)
        (account,) = by_kind(items, "ServiceAccount")
        self.assertIs(False, account["automountServiceAccountToken"])
        claims = stateful["spec"]["volumeClaimTemplates"]
        self.assertEqual(1, len(claims))
        self.assertEqual(["ReadWriteOnce"], claims[0]["spec"]["accessModes"])
        (container,) = spec["containers"]
        for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
            self.assertEqual("forgecommand", container[probe]["exec"]["command"][0], probe)
            self.assertIn("--require-controller", container[probe]["exec"]["command"])
        self.assertIn("requests", container["resources"])
        self.assertIn("limits", container["resources"])
        self.assertEqual("forgecommand:1.0.0", container["image"])
        self.assertNotIn("ports", container)  # no listener port by default
        self.assertEqual(["serve"], container["args"])
        init = spec["initContainers"][0]
        self.assertEqual(["upgrade", "apply"], init["args"], "POSTM2-P4-09B: the chart never forces the quiesce check by default")
        # Row 6b: the init container seeds controller.json, so it carries the Kubernetes signal the entrypoint's agent-path rewrite reads (AP1).
        self.assertEqual([{"name": "FORGECOMMAND_KUBERNETES", "value": "1"}], init["env"])
        self.assertIn({"name": "FORGECOMMAND_KUBERNETES", "value": "1"}, container["env"])
        mounts = {mount["mountPath"] for mount in container["volumeMounts"]}
        self.assertEqual({"/var/lib/forgecommand", "/var/lib/forgecommand-projects", "/tmp"}, mounts)
        tmp = next(v for v in spec["volumes"] if v["name"] == "tmp")
        self.assertEqual("Memory", tmp["emptyDir"]["medium"])
        (policy,) = by_kind(items, "NetworkPolicy")
        self.assertEqual(["Ingress"], policy["spec"]["policyTypes"])
        self.assertEqual([], policy["spec"]["ingress"])
        self.assertNotIn("egress", policy["spec"])
        (service,) = by_kind(items, "Service")
        self.assertEqual("None", service["spec"]["clusterIP"])
        self.assertNotIn("ports", service["spec"])
        serialized = json.dumps(items)
        self.assertNotIn("0.0.0.0", serialized)
        self.assertNotIn("serviceAccountToken", serialized)

    def test_force_quiesce_is_opt_in_and_typed(self) -> None:
        """POSTM2-P4-09B: ``migration.forceQuiesce`` (default false) is the only way the init container gets ``--force-quiesce``; it is a boolean."""
        def init_args(**migration: object) -> list[str]:
            items = helm_render("-f", self.values_file({"migration": {"mode": "upgrade-apply", "planDigest": "c" * 64, **migration}}))
            (stateful,) = by_kind(items, "StatefulSet")
            return stateful["spec"]["template"]["spec"]["initContainers"][0]["args"]
        self.assertEqual(["upgrade", "apply", "--confirm", "c" * 64], init_args())
        self.assertEqual(["upgrade", "apply", "--confirm", "c" * 64], init_args(forceQuiesce=False))
        self.assertEqual(["upgrade", "apply", "--force-quiesce", "--confirm", "c" * 64], init_args(forceQuiesce=True))
        result = subprocess.run([HELM, "template", "rel", str(CHART), "-f", self.values_file({"migration": {"forceQuiesce": "yes"}})], capture_output=True, text=True, timeout=60, check=False)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("forceQuiesce", result.stdout + result.stderr)

    def test_listener_allow_plain_http_is_an_env_variable_only_and_typed(self) -> None:
        """ECO-D-114: ``listener.allowPlainHttp`` (default false) sets FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1 on the controller container and never the flag."""
        def controller(*values: dict) -> dict:
            arguments = ["-f", self.values_file({"listener": {"enabled": True, **values[0]}})] if values else []
            (stateful,) = by_kind(helm_render(*arguments), "StatefulSet")
            return stateful["spec"]["template"]["spec"]["containers"][0]
        opened = controller({"allowPlainHttp": True})
        self.assertIn({"name": "FORGECOMMAND_API_ALLOW_PLAIN_HTTP", "value": "1"}, opened["env"])
        self.assertNotIn("--api-allow-plain-http", opened["args"])
        for closed in (controller({"allowPlainHttp": False}), controller({}), controller()):
            self.assertNotIn("FORGECOMMAND_API_ALLOW_PLAIN_HTTP", [item["name"] for item in closed["env"]])
            self.assertNotIn("--api-allow-plain-http", closed["args"])
        result = subprocess.run([HELM, "template", "rel", str(CHART), "-f", self.values_file({"listener": {"allowPlainHttp": "yes"}})], capture_output=True, text=True, timeout=60, check=False)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("allowPlainHttp", result.stdout + result.stderr)

    def test_full_render_wires_listener_credentials_policy_backup_and_restore(self) -> None:
        items = helm_render("-f", self.values_file(self.FULL))
        (stateful,) = by_kind(items, "StatefulSet")
        spec = stateful["spec"]["template"]["spec"]
        self.assert_restricted(spec)
        (container,) = spec["containers"]
        expected = "reg.example.internal/forgecommand:9.9.9@sha256:" + "a" * 64
        self.assertEqual(expected, container["image"])
        self.assertEqual(expected, spec["initContainers"][0]["image"])
        self.assertEqual([{"name": "pull"}], spec["imagePullSecrets"])
        self.assertEqual(["serve", "--api-listen", "0.0.0.0:8766", "--api-allow-unspecified-bind", "--api-allow-origin", "https://ops.example.internal"], container["args"])
        secrets_used = {volume["secret"]["secretName"]: volume["secret"]["defaultMode"] for volume in spec["volumes"] if "secret" in volume}
        self.assertEqual({"fc-github": 0o400}, secrets_used, "the listener needs no Secret; an old tokenStore value is ignored")
        self.assertNotIn("listener-token", [volume["name"] for volume in spec["volumes"]])
        for mount in container["volumeMounts"]:
            if mount["mountPath"].startswith("/var/run/secrets/forgecommand"):
                self.assertIs(True, mount["readOnly"])
        services = {item["metadata"]["name"]: item for item in by_kind(items, "Service")}
        api = services["rel-forgecommand-api"]
        self.assertEqual("ClusterIP", api["spec"]["type"])
        self.assertEqual(8766, api["spec"]["ports"][0]["port"])
        policies = {item["metadata"]["name"]: item for item in by_kind(items, "NetworkPolicy")}
        self.assertEqual({"rel-forgecommand", "rel-forgecommand-jobs"}, set(policies))
        policy = policies["rel-forgecommand"]
        self.assertEqual(["Ingress", "Egress"], policy["spec"]["policyTypes"])
        self.assertEqual(8766, policy["spec"]["ingress"][0]["ports"][0]["port"])
        self.assertEqual([53, 53], [port["port"] for port in policy["spec"]["egress"][0]["ports"]])
        self.assertEqual("10.0.0.0/8", policy["spec"]["egress"][1]["to"][0]["ipBlock"]["cidr"])
        self.assertEqual(2, len(policy["spec"]["egress"]))
        (cron,) = by_kind(items, "CronJob")
        pod = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assert_restricted(pod)
        self.assertEqual("state-rel-forgecommand-0", pod["volumes"][0]["persistentVolumeClaim"]["claimName"])
        self.assertEqual(["backup", "create", "--include-config"], pod["containers"][0]["args"])
        self.assertEqual(["upgrade", "apply", "--confirm", "c" * 64], spec["initContainers"][0]["args"])
        (job,) = by_kind(items, "Job")
        restore_pod = job["spec"]["template"]["spec"]
        self.assert_restricted(restore_pod)
        claims = {volume["name"]: volume["persistentVolumeClaim"] for volume in restore_pod["volumes"] if "persistentVolumeClaim" in volume}
        self.assertEqual({"target": {"claimName": "fresh"}, "source": {"claimName": "backups", "readOnly": True}}, claims)
        self.assertEqual(["restore", "apply", "--into", "/var/lib/forgecommand", "--from", "/backup/.runtime/backups/forgecommand-backup-1", "--confirm", "b" * 64,
                          "--expected-sha256", "d" * 64],
                         restore_pod["containers"][0]["args"])
        for forbidden in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Secret"):
            self.assertEqual([], by_kind(items, forbidden))

    def test_backup_and_restore_job_pods_are_selected_by_a_deny_all_policy(self) -> None:
        """FR-26: Job pods carry their own labels, so the controller's policy never selected them."""
        items = [item for item in helm_render("-f", self.values_file(self.FULL)) if item]
        (cron,) = by_kind(items, "CronJob")
        (job,) = by_kind(items, "Job")
        job_policy = next(item for item in by_kind(items, "NetworkPolicy") if item["metadata"]["name"].endswith("-jobs"))["spec"]
        self.assertEqual({"Ingress", "Egress"}, set(job_policy["policyTypes"]))
        self.assertEqual(([], []), (job_policy["ingress"], job_policy["egress"]))
        (expression,) = job_policy["podSelector"]["matchExpressions"]
        selected = set(expression["values"])
        for pod in (cron["spec"]["jobTemplate"]["spec"]["template"], job["spec"]["template"]):
            labels = pod["metadata"]["labels"]
            self.assertIn(labels["app.kubernetes.io/name"], selected)
            self.assertEqual(job_policy["podSelector"]["matchLabels"]["app.kubernetes.io/instance"], labels["app.kubernetes.io/instance"])
        # The controller pod must not be caught by the job policy.
        (statefulset,) = by_kind(items, "StatefulSet")
        self.assertNotIn(statefulset["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/name"], selected)
        # A custom off-cluster backup command can be given explicit egress rules; the default stays closed.
        rules = [{"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}]}]
        allowed = [item for item in helm_render("-f", self.values_file({"backup": {"enabled": True}, "networkPolicy": {"jobs": {"egress": {"rules": rules}}}})) if item]
        allowed_policy = next(item for item in by_kind(allowed, "NetworkPolicy") if item["metadata"]["name"].endswith("-jobs"))["spec"]
        self.assertEqual(rules, allowed_policy["egress"])
        # No Jobs, no job policy; and a disabled network policy renders neither.
        plain = [item for item in helm_render() if item]
        self.assertEqual(["rel-forgecommand"], [item["metadata"]["name"] for item in by_kind(plain, "NetworkPolicy")])
        off = [item for item in helm_render("-f", self.values_file({"backup": {"enabled": True}, "networkPolicy": {"enabled": False}})) if item]
        self.assertEqual([], by_kind(off, "NetworkPolicy"))

    def test_notes_warn_when_the_image_is_not_pinned_by_digest(self) -> None:
        def notes(values: dict) -> str:
            empty = tempfile.NamedTemporaryFile(suffix=".kubeconfig", delete=False)
            empty.close()
            self.addCleanup(os.unlink, empty.name)
            done = subprocess.run([HELM, "install", "rel", str(CHART), "-f", self.values_file(values), "--dry-run=client"], capture_output=True, text=True,
                                  timeout=120, env={**os.environ, "KUBECONFIG": empty.name})
            self.assertEqual(0, done.returncode, done.stderr)
            return done.stdout.split("NOTES:", 1)[1]
        unpinned = notes({})
        self.assertIn("WARNING: image.digest is not set", unpinned)
        self.assertIn("forgecommand:1.0.0", unpinned)
        self.assertNotIn("WARNING: image.digest is not set", notes({"image": {"digest": "sha256:" + "a" * 64}}))

    def test_restore_job_renders_expected_sha_or_the_explicit_unauthenticated_acceptance_with_a_warning(self) -> None:
        base = {"enabled": True, "sourceClaim": "backups", "targetClaim": "fresh", "backupPath": "b", "confirmDigest": "b" * 64}

        def render(restore: dict) -> tuple[list[str], str]:
            values = self.values_file({"restore": restore})
            items = [item for item in helm_render("-f", values) if item]
            (job,) = by_kind(items, "Job")
            # A client-side dry run renders NOTES without a cluster; an empty scratch kubeconfig keeps any real one out of reach.
            empty_kubeconfig = tempfile.NamedTemporaryFile(suffix=".kubeconfig", delete=False)
            empty_kubeconfig.close()
            self.addCleanup(os.unlink, empty_kubeconfig.name)
            dry_run = subprocess.run([HELM, "install", "rel", str(CHART), "-f", values, "--dry-run=client"], capture_output=True, text=True, timeout=120,
                                     env={**os.environ, "KUBECONFIG": empty_kubeconfig.name})
            self.assertEqual(0, dry_run.returncode, dry_run.stderr)
            notes = dry_run.stdout.split("NOTES:", 1)[1]
            return job["spec"]["template"]["spec"]["containers"][0]["args"], notes

        args, notes = render({**base, "expectedSha256": "e" * 64})
        self.assertEqual(["--expected-sha256", "e" * 64], args[-2:])
        self.assertNotIn("--accept-unauthenticated", args)
        self.assertNotIn("WARNING: restore.acceptUnauthenticated", notes)
        args, notes = render({**base, "acceptUnauthenticated": True})
        self.assertEqual("--accept-unauthenticated", args[-1])
        self.assertNotIn("--expected-sha256", args)
        self.assertIn("WARNING: restore.acceptUnauthenticated=true", notes)
        self.assertIn("WITHOUT checking the backup's authentication code", notes)
        args, _ = render({**base, "expectedSha256": "e" * 64, "acceptUnauthenticated": True})
        self.assertEqual(["--expected-sha256", "e" * 64, "--accept-unauthenticated"], args[-3:])

    def test_restore_job_template_itself_refuses_a_custom_values_bypass(self) -> None:
        """The template re-checks what the schema checks, so a schema skipped with --skip-schema-validation still fails closed."""
        values = self.values_file({"restore": {"enabled": True, "sourceClaim": "a", "targetClaim": "b", "backupPath": "p", "confirmDigest": "b" * 64}})
        completed = subprocess.run([HELM, "template", "rel", str(CHART), "-f", values, "--skip-schema-validation"], capture_output=True, text=True, timeout=120)
        self.assertNotEqual(0, completed.returncode)
        self.assertIn("restore.expectedSha256 is required", completed.stderr)

    def test_the_projects_volume_is_a_standalone_kept_claim_mounted_in_the_controller(self) -> None:
        items = helm_render()
        (claim,) = by_kind(items, "PersistentVolumeClaim")
        self.assertEqual("rel-forgecommand-projects", claim["metadata"]["name"])
        self.assertEqual("keep", claim["metadata"]["annotations"]["helm.sh/resource-policy"])
        self.assertEqual(["ReadWriteOnce"], claim["spec"]["accessModes"])
        self.assertEqual("10Gi", claim["spec"]["resources"]["requests"]["storage"])
        self.assertNotIn("storageClassName", claim["spec"])
        (stateful,) = by_kind(items, "StatefulSet")
        self.assertEqual(["state"], [t["metadata"]["name"] for t in stateful["spec"]["volumeClaimTemplates"]])      # templates are immutable: never add one
        pod = stateful["spec"]["template"]["spec"]
        self.assertIn({"name": "projects", "persistentVolumeClaim": {"claimName": "rel-forgecommand-projects"}}, pod["volumes"])
        controller = next(c for c in pod["containers"] if c["name"] == "forgecommand")
        self.assertIn({"name": "projects", "mountPath": "/var/lib/forgecommand-projects"}, controller["volumeMounts"])
        self.assertEqual(10001, pod["securityContext"]["fsGroup"])
        sized = by_kind(helm_render("--set", "projects.size=50Gi,projects.storageClassName=fast"), "PersistentVolumeClaim")[0]
        self.assertEqual(("50Gi", "fast"), (sized["spec"]["resources"]["requests"]["storage"], sized["spec"]["storageClassName"]))

    def test_an_existing_projects_claim_is_used_and_no_claim_is_rendered(self) -> None:
        items = helm_render("--set", "projects.existingClaim=my-projects")
        self.assertEqual([], by_kind(items, "PersistentVolumeClaim"))
        (stateful,) = by_kind(items, "StatefulSet")
        self.assertIn({"name": "projects", "persistentVolumeClaim": {"claimName": "my-projects"}}, stateful["spec"]["template"]["spec"]["volumes"])

    def test_schema_rejects_unsafe_or_incomplete_values(self) -> None:
        def rejected(values: dict, text: str) -> None:
            completed = subprocess.run([HELM, "template", "rel", str(CHART), "-f", self.values_file(values)], capture_output=True, text=True, timeout=120)
            self.assertNotEqual(0, completed.returncode, values)
            self.assertIn(text, completed.stderr)

        rejected({"replicaCount": 2}, "/replicaCount")
        rejected({"replicaCount": 0}, "/replicaCount")
        rejected({"persistence": {"accessModes": ["ReadWriteMany"]}}, "accessModes")
        rejected({"projects": {"size": "lots"}}, "size")
        rejected({"projects": {"volume": "x"}}, "volume")
        rejected({"listener": {"enabled": True, "unknownKey": 1}}, "unknownKey")
        rejected({"restore": {"enabled": True}}, "restore")
        rejected({"restore": {"enabled": True, "sourceClaim": "a", "targetClaim": "b", "backupPath": "p"}}, "confirmDigest")
        rejected({"restore": {"enabled": True, "sourceClaim": "a", "targetClaim": "b", "backupPath": "p", "confirmDigest": "short"}}, "confirmDigest")
        # G1: an unauthenticatable backup needs its recorded database digest, or an explicit acceptance of the risk.
        restore = {"enabled": True, "sourceClaim": "a", "targetClaim": "b", "backupPath": "p", "confirmDigest": "b" * 64}
        rejected({"restore": restore}, "restore")
        rejected({"restore": {**restore, "acceptUnauthenticated": False}}, "restore")
        rejected({"restore": {**restore, "expectedSha256": "short"}}, "expectedSha256")
        rejected({"restore": {**restore, "expectedSha256": "D" * 64}}, "expectedSha256")
        rejected({"restore": {**restore, "acceptUnauthenticated": "yes"}}, "acceptUnauthenticated")
        rejected({"migration": {"mode": "implicit"}}, "mode")
        rejected({"migration": {"mode": "upgrade-apply", "planDigest": "nothex"}}, "planDigest")
        rejected({"image": {"repository": "forgecommand", "digest": "latest"}}, "digest")
        rejected({"unknownKey": True}, "unknownKey")
        rejected({"credentials": [{"name": "Bad Name", "existingSecret": "s"}]}, "name")
        # FR-26: the credential name becomes a volume name ("credential-<name>"), so it must be a DNS label of at most 52 characters.
        for bad in ("under_score", "-leading", "trailing-", "a" * 53, "UPPER", ""):
            rejected({"credentials": [{"name": bad, "existingSecret": "s"}]}, "name")

    def test_legacy_migrate_with_backup_mode_is_still_accepted(self) -> None:
        items = helm_render("-f", self.values_file({"migration": {"mode": "migrate-with-backup"}}))
        (stateful,) = by_kind(items, "StatefulSet")
        self.assertEqual(["migrate-with-backup"], stateful["spec"]["template"]["spec"]["initContainers"][0]["args"])

    # P8-04 b1a-2b: the chart renders the Job fallback only with a digest-pinned check image.
    JOB_FALLBACK = {"image": {"digest": "sha256:" + "a" * 64}, "verification": {"jobFallback": {"enabled": True}}}

    def test_job_fallback_adds_only_namespace_scoped_job_rights_and_a_token_for_the_controller_container(self) -> None:
        items = helm_render("-f", self.values_file(self.JOB_FALLBACK))
        for forbidden in ("ClusterRole", "ClusterRoleBinding", "Secret", "Ingress", "CronJob", "Job", "Deployment", "DaemonSet"):
            self.assertEqual([], by_kind(items, forbidden), forbidden)
        (role,) = by_kind(items, "Role")
        self.assertEqual([
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create", "get", "list", "watch", "delete"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
            {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]},
        ], role["rules"])
        (binding,) = by_kind(items, "RoleBinding")
        launcher = "rel-forgecommand-check-launcher"
        self.assertEqual({"kind": "Role", "name": launcher, "apiGroup": "rbac.authorization.k8s.io"}, binding["roleRef"])
        self.assertEqual([{"kind": "ServiceAccount", "name": launcher, "namespace": "default"}], binding["subjects"])
        accounts = {item["metadata"]["name"]: item for item in by_kind(items, "ServiceAccount")}
        self.assertEqual({"rel-forgecommand", launcher}, set(accounts))
        for account in accounts.values():
            self.assertIs(False, account["automountServiceAccountToken"])
        (stateful,) = by_kind(items, "StatefulSet")
        spec = stateful["spec"]["template"]["spec"]
        self.assertEqual(launcher, spec["serviceAccountName"])
        self.assertIs(False, spec["automountServiceAccountToken"])  # the pod does not auto-mount; one container gets a projected token
        self.assert_restricted(spec)
        (container,) = spec["containers"]
        init = spec["initContainers"][0]
        self.assertIn("kube-api", {mount["name"] for mount in container["volumeMounts"]})
        self.assertNotIn("kube-api", {mount["name"] for mount in init["volumeMounts"]})
        projected = next(volume for volume in spec["volumes"] if volume["name"] == "kube-api")["projected"]
        self.assertEqual(["serviceAccountToken", "configMap", "downwardAPI"], [next(iter(source)) for source in projected["sources"]])
        self.assertEqual(3600, projected["sources"][0]["serviceAccountToken"]["expirationSeconds"])
        (variable,) = other_env(container)
        self.assertEqual("FORGECOMMAND_CHECK_JOBS_CONFIG", variable["name"])
        config = json.loads(variable["value"])
        self.assertEqual("state-rel-forgecommand-0", config["claim"])
        self.assertEqual("forgecommand:1.0.0@sha256:" + "a" * 64, config["image"])  # the Job runs the digest-pinned image (P8-04 b1a-2b)
        self.assertEqual({"app.kubernetes.io/name": "forgecommand", "app.kubernetes.io/instance": "rel"}, config["selectorLabels"])
        self.assertEqual("forgecommand-check", config["name"])
        self.assertIn("limits", config["resources"])
        self.assertEqual([{"name": "FORGECOMMAND_KUBERNETES", "value": "1"}], init["env"], "the init container gets the Kubernetes signal only, never the check-Job settings")
        policies = {item["metadata"]["name"]: item for item in by_kind(items, "NetworkPolicy")}
        checks = policies["rel-forgecommand-checks"]
        self.assertEqual(["Ingress", "Egress"], checks["spec"]["policyTypes"])
        self.assertEqual(([], []), (checks["spec"]["ingress"], checks["spec"]["egress"]))
        self.assertEqual({"app.kubernetes.io/instance": "rel", "app.kubernetes.io/name": "forgecommand-check"}, checks["spec"]["podSelector"]["matchLabels"])
        # The controller's own policy must not select the check pods.
        self.assertNotEqual(policies["rel-forgecommand"]["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"], "forgecommand-check")

    def test_job_fallback_needs_the_network_policy_that_denies_the_check_pods_their_network(self) -> None:
        completed = subprocess.run([HELM, "template", "rel", str(CHART), "-f", self.values_file({**self.JOB_FALLBACK, "networkPolicy": {"enabled": False}})],
                                   capture_output=True, text=True, timeout=120)
        self.assertNotEqual(0, completed.returncode)
        self.assertIn("networkPolicy.enabled=true", completed.stderr)

    def test_job_fallback_values_are_validated_and_off_by_default(self) -> None:
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        self.assertIs(False, defaults["verification"]["jobFallback"]["enabled"])
        self.assertEqual("", defaults["security"]["checkSandbox"]["profile"])
        self.assertIn("limits", defaults["verification"]["jobFallback"]["resources"])
        for values, text in (
            ({"verification": {"jobFallback": {"maxSeconds": 5}}}, "maxSeconds"),
            ({"verification": {"jobFallback": {"enabled": "yes"}}}, "enabled"),
            ({"verification": {"jobFallback": {"resources": {"limits": None}}}}, "limits"),
            ({"verification": {"jobFallback": {"unknown": 1}}}, "unknown"),
            ({"verification": {"other": 1}}, "other"),
            ({"security": {"checkSandbox": {"profile": "../../etc/shadow"}}}, "profile"),
            ({"security": {"checkSandbox": {"profile": "profile.txt"}}}, "profile"),
            ({"security": {"checkSandbox": {"appArmorProfile": "bad name"}}}, "appArmorProfile"),
            ({"security": {"checkSandbox": {"privileged": True}}}, "privileged"),
        ):
            completed = subprocess.run([HELM, "template", "rel", str(CHART), "-f", self.values_file(values)], capture_output=True, text=True, timeout=120)
            self.assertNotEqual(0, completed.returncode, values)
            self.assertIn(text, completed.stderr)

    def test_check_sandbox_profile_changes_only_the_controller_container(self) -> None:
        values = {"security": {"checkSandbox": {"profile": "forgecommand/check-sandbox.json", "appArmorProfile": "forgecommand-check-sandbox"}}}
        items = helm_render("-f", self.values_file(values))
        (stateful,) = by_kind(items, "StatefulSet")
        spec = stateful["spec"]["template"]["spec"]
        self.assertIs(False, spec["hostUsers"])
        (container,) = spec["containers"]
        context = container["securityContext"]
        self.assertEqual("Unmasked", context["procMount"])
        self.assertEqual({"type": "Localhost", "localhostProfile": "forgecommand/check-sandbox.json"}, context["seccompProfile"])
        self.assertEqual({"type": "Localhost", "localhostProfile": "forgecommand-check-sandbox"}, context["appArmorProfile"])
        # Everything else about the container stays restricted.
        self.assertIs(False, context["allowPrivilegeEscalation"])
        self.assertIs(False, context["privileged"])
        self.assertIs(True, context["readOnlyRootFilesystem"])
        self.assertEqual(["ALL"], context["capabilities"]["drop"])
        self.assertNotIn("add", context["capabilities"])
        self.assertEqual(10001, context["runAsUser"])
        init = spec["initContainers"][0]["securityContext"]
        self.assertEqual("RuntimeDefault", init["seccompProfile"]["type"])
        self.assertNotIn("procMount", init)
        self.assertEqual("RuntimeDefault", spec["securityContext"]["seccompProfile"]["type"])
        # No Role, token or API client appears just because the pod profile is on.
        for kind in ("Role", "RoleBinding"):
            self.assertEqual([], by_kind(items, kind))
        self.assertNotIn("serviceAccountToken", json.dumps(items))
        # Without an AppArmor name none is rendered.
        items = helm_render("--set", "security.checkSandbox.profile=forgecommand/check-sandbox.json")
        (stateful,) = by_kind(items, "StatefulSet")
        self.assertNotIn("appArmorProfile", stateful["spec"]["template"]["spec"]["containers"][0]["securityContext"])

    def test_the_controller_pod_carries_the_kubernetes_mode_signal_and_only_non_secret_names(self) -> None:
        """FC-41.4 (D3): exactly ``1``, plus release, namespace, StatefulSet name and the pod's own name from the downward API; nothing else is added by default."""
        (stateful,) = by_kind(helm_render(), "StatefulSet")
        (container,) = stateful["spec"]["template"]["spec"]["containers"]
        env = {item["name"]: item for item in container["env"]}
        self.assertEqual(sorted(KUBERNETES_ENV), sorted(env))
        self.assertEqual(
            {"FORGECOMMAND_KUBERNETES": "1", "FORGECOMMAND_KUBERNETES_RELEASE": "rel", "FORGECOMMAND_KUBERNETES_NAMESPACE": "default", "FORGECOMMAND_KUBERNETES_STATEFULSET": "rel-forgecommand"},
            {name: item["value"] for name, item in env.items() if "value" in item})
        self.assertEqual({"fieldRef": {"fieldPath": "metadata.name"}}, env["FORGECOMMAND_KUBERNETES_POD"]["valueFrom"])

    def test_default_render_has_no_profile_no_user_namespace_and_no_api_client(self) -> None:
        (stateful,) = by_kind(helm_render(), "StatefulSet")
        spec = stateful["spec"]["template"]["spec"]
        self.assertNotIn("hostUsers", spec)
        (container,) = spec["containers"]
        self.assertNotIn("procMount", container["securityContext"])
        self.assertEqual([], other_env(container))
        self.assertEqual("rel-forgecommand", spec["serviceAccountName"])
        self.assertNotIn("kube-api", {volume["name"] for volume in spec["volumes"]})

    def test_chart_never_templates_secret_values(self) -> None:
        for path in (CHART / "templates").iterdir():
            self.assertNotIn("kind: Secret", path.read_text())
        values = (CHART / "values.yaml").read_text()
        for pattern in SECRET_PATTERNS:
            self.assertIsNone(re.search(pattern, values))

    def test_notes_document_access_and_the_unsafe_rollback(self) -> None:
        completed = subprocess.run([HELM, "template", "rel", str(CHART), "--show-only", "templates/NOTES.txt"], capture_output=True, text=True)
        notes = (CHART / "templates" / "NOTES.txt").read_text()
        self.assertIn("port-forward", notes)
        self.assertIn("helm rollback", notes)
        self.assertIn("UNSAFE", notes)
        self.assertIn("upgrade apply", notes)
        del completed

    # ---- Stage 18a: the worker listener, Stage 18b: agents as Kubernetes pods (H-1)
    WORKER = {"workerListener": {"enabled": True, "names": ["worker.example.test", "10.0.0.5"]}}
    PODS = {"workerListener": {"enabled": True, "names": ["worker.example.test"]}, "kubernetesWorkers": {"enabled": True}}

    def template_error(self, values: dict) -> str:
        completed = subprocess.run([HELM, "template", "rel", str(CHART), "-f", self.values_file(values)], capture_output=True, text=True, timeout=120)
        self.assertNotEqual(0, completed.returncode, "the values were accepted")
        return completed.stderr

    @staticmethod
    def triples(rules: list[dict]) -> set[tuple[str, str, str]]:
        return {(group, resource, verb) for rule in rules for group in rule["apiGroups"] for resource in rule["resources"] for verb in rule["verbs"]}

    def test_the_chart_version_moves_with_the_chart_and_the_app_version_is_the_products(self) -> None:
        from forgecommand import __version__
        chart = yaml.safe_load((CHART / "Chart.yaml").read_text())
        self.assertEqual(__version__, chart["appVersion"], "the image tag defaults to the product's version")
        self.assertEqual("1.0.0", chart["version"], "the first public release gives the chart and the product one number")

    def test_both_features_render_nothing_when_they_are_off(self) -> None:
        items = helm_render()
        self.assertEqual(["NetworkPolicy", "PersistentVolumeClaim", "Service", "ServiceAccount", "StatefulSet"], sorted(item["kind"] for item in items))
        (stateful,) = by_kind(items, "StatefulSet")
        (container,) = stateful["spec"]["template"]["spec"]["containers"]
        self.assertEqual(["serve"], container["args"])
        self.assertNotIn("ports", container)
        self.assertEqual([], other_env(container))
        self.assertEqual([], by_kind(items, "NetworkPolicy")[0]["spec"]["ingress"])
        self.assertEqual({"rel-forgecommand-headless"}, {item["metadata"]["name"] for item in by_kind(items, "Service")})
        explicit_off = helm_render("-f", self.values_file({"workerListener": {"enabled": False, "names": ["worker.example.test"]}, "kubernetesWorkers": {"enabled": False, "namespace": "agents"}}))
        self.assertEqual(items, explicit_off, "settings under a feature that is off change nothing")

    def test_the_worker_listener_renders_its_flags_its_service_and_its_policy_rule_and_never_an_ingress(self) -> None:
        items = helm_render("-f", self.values_file(self.WORKER))
        for forbidden in ("Ingress", "Role", "RoleBinding", "ClusterRole", "Secret"):
            self.assertEqual([], by_kind(items, forbidden), forbidden)
        (stateful,) = by_kind(items, "StatefulSet")
        spec = stateful["spec"]["template"]["spec"]
        (container,) = spec["containers"]
        self.assertEqual(["serve"], container["args"], "serve resolves the worker settings from the environment; the chart passes no worker argument, so none repeat")
        self.assertEqual([{"name": "FORGECOMMAND_POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}},
                          {"name": "FORGECOMMAND_WORKER_LISTEN", "value": "$(FORGECOMMAND_POD_IP):9443"}, {"name": "FORGECOMMAND_WORKER_NAMES", "value": "worker.example.test 10.0.0.5"},
                          {"name": "FORGECOMMAND_WORKER_ADDRESS", "value": "worker.example.test:9443"}], other_env(container))
        self.assertEqual([{"name": "worker", "containerPort": 9443, "protocol": "TCP"}], container["ports"])
        self.assertEqual({"/var/lib/forgecommand", "/var/lib/forgecommand-projects", "/tmp"}, {mount["mountPath"] for mount in container["volumeMounts"]},
                         "the machine authority is under the state volume, which is the persistent claim, and no other volume holds it")
        self.assertEqual("state", next(mount for mount in container["volumeMounts"] if mount["mountPath"] == "/var/lib/forgecommand")["name"])
        self.assertEqual(["state"], [claim["metadata"]["name"] for claim in stateful["spec"]["volumeClaimTemplates"]])
        services = {item["metadata"]["name"]: item for item in by_kind(items, "Service")}
        worker = services["rel-forgecommand-worker"]
        self.assertEqual("ClusterIP", worker["spec"]["type"])
        self.assertEqual([{"name": "worker", "port": 9443, "targetPort": "worker", "protocol": "TCP"}], worker["spec"]["ports"])
        (policy,) = by_kind(items, "NetworkPolicy")
        self.assertEqual([{"ports": [{"protocol": "TCP", "port": 9443}]}], policy["spec"]["ingress"])
        self.assert_restricted(spec)

    def test_the_worker_listener_options_are_rendered_as_asked(self) -> None:
        values = {"workerListener": {"enabled": True, "port": 9555, "names": ["worker.example.test"], "bindAllInterfaces": True, "service": {"type": "NodePort", "nodePort": 30943},
                                      "allowFrom": [{"namespaceSelector": {"matchLabels": {"team": "ops"}}}]}, "listener": {"enabled": True, "tokenStore": {"existingSecret": "fc-token"}},
                  "networkPolicy": {"ingress": {"from": [{"ipBlock": {"cidr": "10.1.0.0/16"}}]}}}
        items = helm_render("-f", self.values_file(values))
        (stateful,) = by_kind(items, "StatefulSet")
        (container,) = stateful["spec"]["template"]["spec"]["containers"]
        self.assertFalse([arg for arg in container["args"] if arg.startswith("--worker")], "worker settings come from the environment serve resolves, never chart arguments")
        env = {item["name"]: item.get("value") for item in container["env"]}
        self.assertEqual("0.0.0.0:9555", env["FORGECOMMAND_WORKER_LISTEN"])
        self.assertEqual("worker.example.test", env["FORGECOMMAND_WORKER_NAMES"])
        self.assertEqual("1", env["FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND"])
        self.assertEqual({"api", "worker"}, {port["name"] for port in container["ports"]})
        services = {item["metadata"]["name"]: item for item in by_kind(items, "Service")}
        self.assertEqual("NodePort", services["rel-forgecommand-worker"]["spec"]["type"])
        self.assertEqual(30943, services["rel-forgecommand-worker"]["spec"]["ports"][0]["nodePort"])
        (policy,) = by_kind(items, "NetworkPolicy")
        self.assertEqual([
            {"from": [{"ipBlock": {"cidr": "10.1.0.0/16"}}], "ports": [{"protocol": "TCP", "port": 8766}]},
            {"from": [{"namespaceSelector": {"matchLabels": {"team": "ops"}}}], "ports": [{"protocol": "TCP", "port": 9555}]},
        ], policy["spec"]["ingress"])
        self.assertEqual([], by_kind(items, "Ingress"))

    def test_the_listener_renders_with_no_token_store_and_an_old_token_store_value_is_still_accepted(self) -> None:
        for values in ({"listener": {"enabled": True}}, {"listener": {"enabled": True, "tokenStore": {"existingSecret": "old", "key": "token"}}},
                       {"listener": {"enabled": True, "tokenStore": {"existingSecret": ""}}}):
            items = helm_render("-f", self.values_file(values))
            (stateful,) = by_kind(items, "StatefulSet")
            spec = stateful["spec"]["template"]["spec"]
            self.assertEqual([], [volume for volume in spec.get("volumes", []) if "secret" in volume], values)
            self.assertNotIn("/var/run/secrets/forgecommand/listener", [mount["mountPath"] for mount in spec["containers"][0]["volumeMounts"]])
            self.assertTrue(any(item["metadata"]["name"].endswith("-api") for item in by_kind(items, "Service")), values)

    def test_the_listener_off_renders_none_of_its_variables_or_arguments(self) -> None:
        (stateful,) = by_kind(helm_render("-f", self.values_file({"workerListener": {"enabled": False, "names": ["worker.example.test"], "bindAllInterfaces": True}})), "StatefulSet")
        (container,) = stateful["spec"]["template"]["spec"]["containers"]
        self.assertEqual(["serve"], container["args"])
        names = {item["name"] for item in container["env"]}
        self.assertFalse({"FORGECOMMAND_WORKER_LISTEN", "FORGECOMMAND_WORKER_NAMES", "FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND", "FORGECOMMAND_WORKER_ADDRESS"} & names)

    def test_serve_turns_the_rendered_listener_environment_into_one_listen_and_its_names(self) -> None:
        """ECO-D-113: the rendered variables reach `forgecommand serve` (the real parser and serve branch; the serve loop recorded), which resolves them once."""
        from tests import test_fc413d8_worker_listener as d8

        for bind_all in (False, True):
            with self.subTest(bind_all=bind_all):
                values = {"workerListener": {"enabled": True, "names": ["worker.example.test", "10.0.0.5"], "bindAllInterfaces": bind_all}}
                (stateful,) = by_kind(helm_render("-f", self.values_file(values)), "StatefulSet")
                (container,) = stateful["spec"]["template"]["spec"]["containers"]
                env = {item["name"]: item["value"].replace("$(FORGECOMMAND_POD_IP)", "10.1.2.3") for item in container["env"] if "value" in item and item["name"].startswith("FORGECOMMAND_WORKER_")}
                case = d8.ServeEnvironmentTests("test_unset_is_nothing_configured")
                case.setUp()
                self.addCleanup(case.doCleanups)
                self.assertEqual("serve", container["args"][0])
                code, served, error = case.run_cli(*container["args"][1:], **env)
                self.assertEqual((0, 1), (code, len(served)), error)
                listen = "0.0.0.0:9443" if bind_all else "10.1.2.3:9443"
                self.assertEqual((listen, ("worker.example.test", "10.0.0.5"), bind_all),
                                 (served[0]["worker_listen"], served[0]["worker_names"], served[0]["worker_allow_unspecified"]))

    def worker_address(self, service: dict) -> str:
        items = helm_render("-f", self.values_file({"workerListener": {"enabled": True, "port": 9555, "names": ["worker.example.test"], "service": service}}))
        (stateful,) = by_kind(items, "StatefulSet")
        (container,) = stateful["spec"]["template"]["spec"]["containers"]
        return next(item["value"] for item in container["env"] if item["name"] == "FORGECOMMAND_WORKER_ADDRESS")

    def test_a_node_port_service_needs_its_node_port_and_the_address_machines_are_told_uses_it(self) -> None:
        message = self.template_error({"workerListener": {"enabled": True, "names": ["worker.example.test"], "service": {"type": "NodePort"}}})
        self.assertIn("workerListener.service.nodePort is required", message)
        self.assertIn("port on every node", message)
        self.assertEqual("worker.example.test:30943", self.worker_address({"type": "NodePort", "nodePort": 30943}))
        items = helm_render("-f", self.values_file({"workerListener": {"enabled": True, "port": 9555, "names": ["worker.example.test"], "service": {"type": "NodePort", "nodePort": 31000}}}))
        (service,) = [item for item in by_kind(items, "Service") if item["metadata"]["name"].endswith("-worker")]
        self.assertEqual([{"name": "worker", "port": 9555, "targetPort": "worker", "protocol": "TCP", "nodePort": 31000}], service["spec"]["ports"])
        for bad in (0, 65536, "30943", 3.5):
            self.template_error({"workerListener": {"enabled": True, "names": ["worker.example.test"], "service": {"type": "NodePort", "nodePort": bad}}})

    def test_the_other_service_types_keep_the_listener_port_in_the_address_and_render_no_node_port(self) -> None:
        for service in ({"type": "ClusterIP"}, {"type": "LoadBalancer"}):
            self.assertEqual("worker.example.test:9555", self.worker_address(service))
            items = helm_render("-f", self.values_file({"workerListener": {"enabled": True, "names": ["worker.example.test"], "service": service}}))
            (rendered,) = [item for item in by_kind(items, "Service") if item["metadata"]["name"].endswith("-worker")]
            self.assertNotIn("nodePort", rendered["spec"]["ports"][0])

    def test_the_worker_listener_needs_names_for_its_certificate_and_sane_values(self) -> None:
        self.assertIn("names", self.template_error({"workerListener": {"enabled": True}}))
        self.assertIn("names", self.template_error({"workerListener": {"enabled": True, "names": []}}))
        self.template_error({"workerListener": {"enabled": True, "names": ["worker.example.test"], "port": 80}})
        self.template_error({"workerListener": {"enabled": True, "names": ["not a name"]}})
        self.template_error({"workerListener": {"enabled": True, "names": ["worker.example.test"], "service": {"type": "ExternalName"}}})
        self.template_error({"workerListener": {"enabled": True, "names": ["worker.example.test"], "unknown": 1}})

    def test_agents_as_pods_render_exactly_the_role_that_the_code_prints_and_nothing_wider(self) -> None:
        from forgecommand.kube_pod_spec import REQUIRED_PERMISSIONS, build_rbac
        items = helm_render("-f", self.values_file(self.PODS))
        for forbidden in ("ClusterRole", "ClusterRoleBinding", "Secret", "Ingress", "CronJob", "Job", "Namespace"):
            self.assertEqual([], by_kind(items, forbidden), forbidden)
        (role,) = by_kind(items, "Role")
        printed = build_rbac("default", "rel-forgecommand-pod-launcher")
        self.assertEqual(set(REQUIRED_PERMISSIONS), self.triples(role["rules"]), "the Role grants exactly the permissions that `cluster rbac --print` lists")
        self.assertEqual(printed[0]["rules"], role["rules"], "the same rules in the same shape, so the two cannot drift")
        self.assertEqual("default", role["metadata"]["namespace"])
        self.assertFalse([item for item in role["rules"] if "secrets" in item["resources"] or "*" in item["resources"] or "*" in item["verbs"] or "roles" in item["resources"]])
        (binding,) = by_kind(items, "RoleBinding")
        self.assertEqual({"kind": "Role", "name": "rel-forgecommand-pods", "apiGroup": "rbac.authorization.k8s.io"}, binding["roleRef"])
        self.assertEqual([{"kind": "ServiceAccount", "name": "rel-forgecommand-pod-launcher", "namespace": "default"}], binding["subjects"])
        accounts = {item["metadata"]["name"] for item in by_kind(items, "ServiceAccount")}
        self.assertEqual({"rel-forgecommand", "rel-forgecommand-pod-launcher"}, accounts)
        (stateful,) = by_kind(items, "StatefulSet")
        spec = stateful["spec"]["template"]["spec"]
        self.assertEqual("rel-forgecommand-pod-launcher", spec["serviceAccountName"])
        self.assertIs(False, spec["automountServiceAccountToken"])
        (container,) = spec["containers"]
        self.assertIn("kube-api", {mount["name"] for mount in container["volumeMounts"]})
        self.assertNotIn("kube-api", {mount["name"] for mount in spec["initContainers"][0]["volumeMounts"]}, "the token reaches the controller container only")
        self.assertNotIn("FORGECOMMAND_CHECK_JOBS_CONFIG", {item["name"] for item in container["env"]}, "the check Job fallback stays off")
        self.assertEqual("1", next(item["value"] for item in container["env"] if item["name"] == "FORGECOMMAND_KUBERNETES"))
        self.assert_restricted(spec)

    def test_the_role_can_be_placed_in_the_namespace_the_pods_run_in(self) -> None:
        from forgecommand.kube_pod_spec import build_rbac
        values = {**self.PODS, "kubernetesWorkers": {"enabled": True, "namespace": "agents"}}
        items = helm_render("-f", self.values_file(values))
        (role,) = by_kind(items, "Role")
        (binding,) = by_kind(items, "RoleBinding")
        self.assertEqual("agents", role["metadata"]["namespace"])
        self.assertEqual("agents", binding["metadata"]["namespace"])
        self.assertEqual(build_rbac("agents", "x")[0]["rules"], role["rules"])
        self.assertEqual([{"kind": "ServiceAccount", "name": "rel-forgecommand-pod-launcher", "namespace": "default"}], binding["subjects"], "the account is the controller's own, in the release namespace")
        self.template_error({**self.PODS, "kubernetesWorkers": {"enabled": True, "namespace": "Not A Namespace"}})

    def test_agents_as_pods_need_the_worker_listener(self) -> None:
        message = self.template_error({"kubernetesWorkers": {"enabled": True}})
        self.assertIn("workerListener", message)

    def test_the_worker_pods_network_policy_is_never_rendered_by_the_chart(self) -> None:
        for values in (self.PODS, {**self.PODS, "image": {"digest": "sha256:" + "a" * 64}, "verification": {"jobFallback": {"enabled": True}}}):
            items = helm_render("-f", self.values_file(values))
            names = {item["metadata"]["name"] for item in by_kind(items, "NetworkPolicy")}
            self.assertLessEqual(names, {"rel-forgecommand", "rel-forgecommand-checks"}, "the operator applies `forgecommand cluster policy --print`; the controller verifies it")
            self.assertNotIn("forgecommand-agent", json.dumps(by_kind(items, "NetworkPolicy")))
        notes = (CHART / "templates" / "NOTES.txt").read_text() + (CHART / "README.md").read_text()
        for command in ("forgecommand --root /var/lib/forgecommand cluster policy --print --cluster-id example-cluster", "cluster check --cluster-id example-cluster", "cluster add --cluster-id example-cluster"):
            self.assertIn(command, notes)

    def test_with_the_check_job_fallback_as_well_the_two_roles_merge_cleanly(self) -> None:
        from forgecommand.kube_pod_spec import build_rbac
        both = {**self.PODS, "image": {"digest": "sha256:" + "a" * 64}, "verification": {"jobFallback": {"enabled": True}}}
        # the same namespace: one Role, the pods' (a superset of the check Role), not a duplicate and not wider than the printed list
        items = helm_render("-f", self.values_file(both))
        (role,) = by_kind(items, "Role")
        self.assertEqual(build_rbac("default", "x")[0]["rules"], role["rules"])
        check_rules = self.triples([{"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create", "get", "list", "watch", "delete"]}, {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
                                    {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"]}])
        self.assertLessEqual(check_rules, self.triples(role["rules"]), "the one Role still covers the check Jobs")
        (binding,) = by_kind(items, "RoleBinding")
        launcher = "rel-forgecommand-check-launcher"
        self.assertEqual([{"kind": "ServiceAccount", "name": launcher, "namespace": "default"}], binding["subjects"])
        self.assertEqual({"rel-forgecommand", launcher}, {item["metadata"]["name"] for item in by_kind(items, "ServiceAccount")}, "one controller account, not two")
        (stateful,) = by_kind(items, "StatefulSet")
        self.assertEqual(launcher, stateful["spec"]["template"]["spec"]["serviceAccountName"])
        # another namespace: two Roles, each in its own namespace, the check Role unchanged
        items = helm_render("-f", self.values_file({**both, "kubernetesWorkers": {"enabled": True, "namespace": "agents"}}))
        roles = {(item["metadata"].get("namespace"), item["metadata"]["name"]): item for item in by_kind(items, "Role")}
        self.assertEqual({(None, launcher), ("agents", "rel-forgecommand-pods")}, set(roles))
        self.assertEqual(self.triples(roles[(None, launcher)]["rules"]), check_rules, "the check Role is exactly what it was")
        self.assertEqual(2, len(by_kind(items, "RoleBinding")))

    def test_the_default_render_still_has_no_role_and_the_job_fallback_alone_is_unchanged(self) -> None:
        self.assertEqual([], by_kind(helm_render(), "Role"))
        items = helm_render("-f", self.values_file(self.JOB_FALLBACK))
        (role,) = by_kind(items, "Role")
        self.assertNotIn("events", json.dumps(role), "the check Role gained nothing")
        self.assertIsNone(role["metadata"].get("namespace"))


@unittest.skipUnless(os.environ.get("FORGECOMMAND_DOCKER_TESTS") == "1", "set FORGECOMMAND_DOCKER_TESTS=1 to build and run throwaway containers")
class DockerSmokeTests(unittest.TestCase):
    """Builds a throwaway image and runs one container; every object created is removed."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.suffix = secrets.token_hex(4)
        cls.name = f"forgecommand-test-{cls.suffix}"
        cls.created: list[tuple[str, str]] = []
        cls.bundle = load_script("build_offline_bundle")
        cls.scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.scratch.cleanup)
        cls.addClassCleanup(cls.remove_everything)
        wheels = Path(cls.scratch.name) / "wheels"
        wheels.mkdir()
        cls.bundle.fetch_wheels(wheels, "manylinux2014_x86_64")
        assert not cls.bundle.verify_wheelhouse(wheels)
        context = Path(cls.scratch.name) / "context"
        context.mkdir()
        cls.bundle.stage_context(context, wheels)
        cls.created.append(("image", cls.name))
        network = os.environ.get("FORGECOMMAND_DOCKER_BUILD_NETWORK")
        argv = ["docker", "build", "--pull=false", *(["--network", network] if network else []), "-t", cls.name, str(context)]
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=900)
        assert completed.returncode == 0, completed.stderr[-2000:]

    @classmethod
    def remove_everything(cls) -> None:
        for kind, name in reversed(cls.created):
            command = {
                "image": ["docker", "rmi", name], "container": ["docker", "rm", "-f", name], "volume": ["docker", "volume", "rm", name],
                "compose": ["docker", "compose", "-p", name, "-f", str(SOURCE / "deploy" / "compose" / "compose.yaml"),
                            "-f", str(SOURCE / "deploy" / "compose" / "compose.check-sandbox.yaml"), "down", "-v", "--remove-orphans"],
            }[kind]
            subprocess.run(command, capture_output=True, text=True, timeout=180)

    def docker(self, *arguments: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
        completed = subprocess.run(["docker", *arguments], capture_output=True, text=True, timeout=timeout)
        if check:
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        return completed

    def test_container_runs_non_root_read_only_with_working_probe_and_failing_closed_sandbox(self) -> None:
        cls = type(self)
        volume, container = f"{cls.name}-vol", f"{cls.name}-c"
        self.docker("volume", "create", volume)
        cls.created.append(("volume", volume))
        self.docker("run", "-d", "--name", container, "--pull=never", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "-v", f"{volume}:/var/lib/forgecommand", cls.name)
        cls.created.append(("container", container))
        probe = ["exec", container, "forgecommand", "--root", "/var/lib/forgecommand", "health", "--probe", "--require-controller"]
        healthy = None
        for _ in range(30):
            healthy = self.docker(*probe, check=False)
            if healthy.returncode == 0:
                break
            time.sleep(1)
        self.assertEqual(0, healthy.returncode, healthy.stdout + healthy.stderr + self.docker("logs", container, check=False).stdout)
        self.assertRegex(healthy.stdout.strip(), r"^ok: schema \d+, integrity quick_check passed")
        self.assertEqual("10001:10001", self.docker("exec", container, "id", "-u").stdout.strip() + ":" + self.docker("exec", container, "id", "-g").stdout.strip())
        self.assertRegex(self.docker("exec", container, "forgecommand", "--version").stdout, r"^ForgeCommand \d+\.\d+\.\d+")
        config = json.loads(self.docker("inspect", container).stdout)[0]
        self.assertIs(True, config["HostConfig"]["ReadonlyRootfs"])
        self.assertFalse(config["HostConfig"]["Privileged"])
        self.assertEqual("10001", config["Config"]["User"].split(":")[0])
        # The root filesystem really is read-only; the state volume is the only writable path besides tmpfs.
        self.assertNotEqual(0, self.docker("exec", container, "sh", "-c", "touch /usr/forgecommand-write-test", check=False).returncode)
        self.docker("exec", container, "sh", "-c", "touch /tmp/ok && touch /var/lib/forgecommand/ok")
        # A second controller is refused naming the holder.
        second = self.docker("exec", container, "forgecommand", "--root", "/var/lib/forgecommand", "serve", "--port", "0", check=False)
        # Slice B (FR-37) gave refusals their own exit code (1); 2 now means only a bad command line.  This opt-in test still expected 2.
        self.assertEqual(1, second.returncode)
        self.assertIn("already owns this state directory", second.stdout)
        # Controller-owned checks cannot start a sandbox in a default container and fail closed.
        doctor = json.loads(self.docker("exec", container, "forgecommand", "--root", "/var/lib/forgecommand", "doctor", "--json", check=False).stdout)
        item = next(check for check in doctor["checks"] if check["check_id"] == "sandbox.controller_checks")
        self.assertEqual("DEGRADED", item["status"])
        self.assertFalse(item["evidence"]["available"])
        self.assertEqual("unavailable", item["evidence"]["path"])
        self.assertIn("fail closed", item["reason"])
        self.assertIn("settings.sh plan --overlay check-sandbox", item["remediation"])
        # Operations commands work in the restricted container.
        root = ["exec", container, "forgecommand", "--root", "/var/lib/forgecommand", "--json"]
        plan = json.loads(self.docker(*root, "upgrade", "plan").stdout)
        self.assertEqual("UP_TO_DATE", plan["status"])
        created = json.loads(self.docker(*root, "backup", "create", "--include-config").stdout)
        self.assertTrue(created["backup"].startswith("/var/lib/forgecommand/.runtime/backups/forgecommand-backup_"))
        self.assertTrue(json.loads(self.docker(*root, "backup", "verify", created["backup"]).stdout)["verified"])
        restore = json.loads(self.docker(*root, "restore", "plan", "--from", created["backup"], "--into", "/tmp/restore-target").stdout)
        self.assertTrue(restore["starts_emergency_stopped"])
        applied = json.loads(self.docker(*root, "restore", "apply", "--from", created["backup"], "--into", "/tmp/restore-target", "--confirm", restore["plan_digest"]).stdout)
        self.assertTrue(applied["emergency_stop"])
        self.assertEqual("ok", json.loads(self.docker(*root, "diagnose", "bundle", "--out", "/tmp/diag.tar").stdout)["members"] and "ok")
        self.assertEqual([], json.loads(self.docker(*root, "gc", "plan").stdout)["delete"])
        # Config was seeded once; an operator edit survives a restart (copy-if-absent), and the restarted controller is healthy.
        retry = "/var/lib/forgecommand/config/retry-policy.json"
        self.docker("exec", container, "sh", "-c", f"printf '\\n' >> {retry}")
        before = self.docker("exec", container, "sha256sum", retry).stdout.split()[0]
        self.docker("restart", "-t", "30", container, timeout=90)
        for _ in range(30):
            healthy = self.docker(*probe, check=False)
            if healthy.returncode == 0:
                break
            time.sleep(1)
        self.assertEqual(0, healthy.returncode, healthy.stdout + healthy.stderr)
        self.assertEqual(before, self.docker("exec", container, "sha256sum", retry).stdout.split()[0])
        self.assertIn("10001", self.docker("exec", container, "ls", "-ln", "/var/lib/forgecommand").stdout)
        self.docker("stop", "-t", "30", container, timeout=60)
        self.assertEqual(0, int(self.docker("inspect", container, "--format", "{{.State.ExitCode}}").stdout.strip()))

    # ------------------------------------------------------------------ Stage 15b part S1: the check sandbox with the shipped profiles
    # AppArmor: the shipped profile has to be loaded into the host kernel first (sudo apparmor_parser -r -W
    # deploy/security/apparmor/forgecommand-check-sandbox), which these tests never do.  They use ``unconfined`` for AppArmor
    # unless FORGECOMMAND_APPARMOR_PROFILE names a profile you loaded yourself; the seccomp profile and the unmasked /proc
    # are always the shipped ones.
    CHECK_SCRIPT = r'''
import json, subprocess
from pathlib import Path
from forgecommand.verification import run_checks
root = Path("/tmp/candidate")
subprocess.run(["git", "init", "-q", str(root)], check=True)
(root / "hello.txt").write_text("hello\n")
def one(command, timeout=60):
    result = run_checks(root, [command], timeout=timeout)[0]
    return {"command": command, "passed": result.passed, "returncode": result.returncode, "output": result.output, "timed_out": result.timed_out}
print(json.dumps([
    one("cat hello.txt"),
    one("id -u"),
    one("touch should-not-write"),
    one("ls /var/lib/forgecommand"),
    one("grep -qa bwrap /proc/1/cmdline && echo private-pid-namespace"),
    one("bash -c 'exec 3<>/dev/tcp/127.0.0.1/8765'"),
    one("sleep 30", timeout=2),
]))
'''

    def apparmor_profile(self) -> str:
        return os.environ.get("FORGECOMMAND_APPARMOR_PROFILE", "unconfined")

    def assert_checks_run_in_the_sandbox(self, exec_prefix: list[str]) -> None:
        doctor = json.loads(self.docker(*exec_prefix, "forgecommand", "--root", "/var/lib/forgecommand", "doctor", "--json", check=False).stdout)
        item = next(check for check in doctor["checks"] if check["check_id"] == "sandbox.controller_checks")
        self.assertEqual("HEALTHY", item["status"], item)
        self.assertEqual("in-process-sandbox", item["evidence"]["path"])
        self.assertIn("in-process sandbox", item["reason"])
        results = json.loads(self.docker(*exec_prefix, "python", "-c", self.CHECK_SCRIPT, timeout=180).stdout)
        by_command = {entry["command"]: entry for entry in results}
        self.assertEqual((True, "hello\n"), (by_command["cat hello.txt"]["passed"], by_command["cat hello.txt"]["output"]))
        self.assertEqual((True, "10001"), (by_command["id -u"]["passed"], by_command["id -u"]["output"].strip()))
        self.assertFalse(by_command["touch should-not-write"]["passed"], "the candidate is mounted read-only")
        self.assertFalse(by_command["ls /var/lib/forgecommand"]["passed"], "controller state is not visible to a check")
        self.assertTrue(by_command["grep -qa bwrap /proc/1/cmdline && echo private-pid-namespace"]["passed"], "the check runs in its own pid namespace")
        self.assertFalse(by_command["bash -c 'exec 3<>/dev/tcp/127.0.0.1/8765'"]["passed"], "a check has no network, not even the container loopback")
        timeout = by_command["sleep 30"]
        self.assertEqual((False, True, 124), (timeout["passed"], timeout["timed_out"], timeout["returncode"]))

    def test_shipped_seccomp_profile_lets_the_check_sandbox_run_without_widening_the_container(self) -> None:
        cls = type(self)
        volume, container = f"{cls.name}-pvol", f"{cls.name}-p"
        self.docker("volume", "create", volume)
        cls.created.append(("volume", volume))
        profile = SOURCE / "deploy" / "security" / "seccomp" / "forgecommand-check-sandbox.json"
        self.docker("run", "-d", "--name", container, "--pull=never", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={profile}", "--security-opt", f"apparmor={self.apparmor_profile()}",
                    "--security-opt", "systempaths=unconfined", "-v", f"{volume}:/var/lib/forgecommand", cls.name)
        cls.created.append(("container", container))
        probe = ["exec", container, "forgecommand", "--root", "/var/lib/forgecommand", "health", "--probe", "--require-controller"]
        for _ in range(30):
            if self.docker(*probe, check=False).returncode == 0:
                break
            time.sleep(1)
        self.assertEqual(0, self.docker(*probe, check=False).returncode, self.docker("logs", container, check=False).stdout)
        config = json.loads(self.docker("inspect", container).stdout)[0]["HostConfig"]
        self.assertFalse(config["Privileged"])
        self.assertTrue(config["ReadonlyRootfs"])
        self.assertEqual(["ALL"], config["CapDrop"])
        self.assertFalse(config["CapAdd"])
        self.assert_checks_run_in_the_sandbox(["exec", container])
        # The container itself still cannot do what the profile does not grant: no capabilities, no mount outside a user namespace it made.
        self.assertNotEqual(0, self.docker("exec", container, "mount", "-t", "tmpfs", "tmpfs", "/mnt", check=False).returncode)
        self.assertEqual("10001", self.docker("exec", container, "id", "-u").stdout.strip())
        self.assertEqual("0000000000000000", self.docker("exec", container, "sh", "-c", "grep CapEff /proc/self/status").stdout.split()[1])
        self.docker("stop", "-t", "30", container, timeout=60)

    def test_compose_override_turns_the_check_sandbox_on_with_the_shipped_profiles(self) -> None:
        cls = type(self)
        project = f"{cls.name}-compose"
        compose = ["docker", "compose", "-p", project, "-f", str(SOURCE / "deploy" / "compose" / "compose.yaml"),
                   "-f", str(SOURCE / "deploy" / "compose" / "compose.check-sandbox.yaml")]
        environment = {**os.environ, "FORGECOMMAND_IMAGE": cls.name, "FORGECOMMAND_APPARMOR_PROFILE": self.apparmor_profile(), "FORGECOMMAND_PUBLISH_PORT": "0"}
        cls.created.append(("compose", project))

        def run(*arguments: str, check: bool = True) -> subprocess.CompletedProcess:
            completed = subprocess.run([*compose, *arguments], capture_output=True, text=True, timeout=240, env=environment)
            if check:
                self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            return completed

        rendered = yaml.safe_load(run("config").stdout)["services"]["forgecommand"]
        self.assertIn("systempaths=unconfined", rendered["security_opt"])
        self.assertIn(f"apparmor={self.apparmor_profile()}", rendered["security_opt"])
        self.assertIn("no-new-privileges:true", rendered["security_opt"])
        self.assertTrue(any(item.startswith("seccomp=") and item.endswith("forgecommand-check-sandbox.json") for item in rendered["security_opt"]), rendered["security_opt"])
        self.assertEqual(["ALL"], rendered["cap_drop"])
        self.assertIs(True, rendered["read_only"])
        run("up", "-d", "--no-build", "--pull", "never")
        container = run("ps", "-q", "forgecommand").stdout.strip()
        self.assertTrue(container)
        probe = ["exec", container, "forgecommand", "--root", "/var/lib/forgecommand", "health", "--probe", "--require-controller"]
        for _ in range(40):
            if self.docker(*probe, check=False).returncode == 0:
                break
            time.sleep(1)
        self.assertEqual(0, self.docker(*probe, check=False).returncode, run("logs", check=False).stdout[-2000:])
        self.assert_checks_run_in_the_sandbox(["exec", container])
        run("down", "-v", "--remove-orphans")
        self.assertEqual("", self.docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}").stdout.strip())
        self.assertEqual("", self.docker("volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}").stdout.strip())


if __name__ == "__main__":
    unittest.main()
